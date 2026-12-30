// MIT License
//
// Copyright (c) 2026 Slawomir Koszewski
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/keytype"
)

// fakeCA is the issuing CA servers of a serve that signs: its key and certificate, the revoked
// certificates of its CRL, the age of the certificates it signs, and the numbers of certificates
// signed and of setup codes exchanged.
type fakeCA struct {
	*httptest.Server
	key           crypto.Signer
	cert          *x509.Certificate
	revoked       []x509.RevocationListEntry
	age           time.Duration
	signed, codes int
}

// newKey gives the CA a new key of keyType and a certificate of it.
func (ca *fakeCA) newKey(t *testing.T, keyType string) {
	t.Helper()
	var err error
	if ca.key, err = keytype.New(keyType); err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().AddDate(-5, 0, 0), NotAfter: time.Now().AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ca.key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	if ca.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
}

func newFakeCA(t *testing.T, keyType string) *fakeCA {
	t.Helper()
	ca := &fakeCA{}
	ca.newKey(t, keyType)
	ca.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/servers/ca_cert.pem":
			pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
		case "/servers/crl.pem":
			der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(),
				NextUpdate: time.Now().Add(time.Hour), RevokedCertificateEntries: ca.revoked}, ca.cert, ca.key)
			if err != nil {
				t.Error(err)
			}
			pem.Encode(w, &pem.Block{Type: "X509 CRL", Bytes: der})
		case "/api/token-setup":
			ca.codes++
			json.NewEncoder(w).Encode(map[string]string{"token": "tok-code"})
		case "/servers/api/sign":
			var body struct {
				CSR  string
				Days int
			}
			json.NewDecoder(r.Body).Decode(&body)
			block, _ := pem.Decode([]byte(body.CSR))
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				t.Error(err)
				return
			}
			ca.signed++
			start := time.Now().UTC().Add(-ca.age)
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(int64(100 + ca.signed)),
				Subject: csr.Subject, DNSNames: csr.DNSNames, NotBefore: start, NotAfter: start.AddDate(0, 0, body.Days)},
				ca.cert, csr.PublicKey, ca.key)
			if err != nil {
				t.Error(err)
				return
			}
			crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			json.NewEncoder(w).Encode(map[string]string{"serial": "01", "certificate": crt,
				"chain": crt + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ca.Close)
	return ca
}

// request runs request-cert for web.example.com and www.example.com with options in dir.
func (ca *fakeCA) request(t *testing.T, dir string, options ...string) error {
	t.Helper()
	return runWith(t, "tok", append(append([]string{"--out-dir", dir}, options...), ca.URL+"/servers", "web.example.com", "www.example.com")...)
}

// certFiles returns the contents of the key, the certificate and the chain of web.example.com in dir.
func certFiles(t *testing.T, dir string) (files [3]string) {
	t.Helper()
	for i, name := range []string{"key", "cert", "chain"} {
		b, err := os.ReadFile(filepath.Join(dir, "web.example.com_"+name+".pem"))
		if err != nil {
			t.Fatal(err)
		}
		files[i] = string(b)
	}
	return files
}

func TestExistingKey(t *testing.T) {
	for _, keyType := range keytype.Types {
		ca, dir := newFakeCA(t, keyType), t.TempDir()
		for _, c := range []struct {
			name             string
			age              time.Duration
			options          []string
			request, sameKey bool
		}{
			{"the first certificate", 0, []string{"--if-needed"}, true, false},
			{"--if-needed", 0, []string{"--if-needed"}, false, true},
			{"--if-needed --force", 0, []string{"--if-needed", "--force"}, false, true},
			{"no option", 0, nil, true, true},
			{"--force", 300 * 24 * time.Hour, []string{"--force"}, true, false},
			{"--if-needed of a due certificate", 300 * 24 * time.Hour, []string{"--if-needed"}, true, true},
			{"--if-needed --force of a due certificate", 0, []string{"--if-needed", "--force"}, true, false},
		} {
			var before [3]string
			if ca.signed > 0 {
				before = certFiles(t, dir)
			}
			signed := ca.signed
			ca.age = c.age
			if err := ca.request(t, dir, c.options...); err != nil {
				t.Fatalf("%s, %s: %v", keyType, c.name, err)
			}
			after := certFiles(t, dir)
			if requested := ca.signed > signed; requested != c.request || (after[1] != before[1]) != c.request ||
				(after[2] != before[2]) != c.request {
				t.Errorf("%s, %s: requested %t, want %t and the files to match", keyType, c.name, requested, c.request)
			}
			if same := after[0] == before[0]; same != c.sameKey {
				t.Errorf("%s, %s: same key %t, want %t", keyType, c.name, same, c.sameKey)
			}
			if got := pemKeyType(t, []byte(after[0])); got != keyType {
				t.Errorf("%s, %s: a %s key", keyType, c.name, got)
			}
		}
	}
}

func TestIfNeeded(t *testing.T) {
	const day = 24 * time.Hour
	write := func(name, content string) func(*testing.T, *fakeCA, string) {
		return func(t *testing.T, ca *fakeCA, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "web.example.com_"+name+".pem"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	remove := func(name string) func(*testing.T, *fakeCA, string) {
		return func(t *testing.T, ca *fakeCA, dir string) {
			if err := os.Remove(filepath.Join(dir, "web.example.com_"+name+".pem")); err != nil {
				t.Fatal(err)
			}
		}
	}
	revoke := func(reason int) func(*testing.T, *fakeCA, string) {
		return func(t *testing.T, ca *fakeCA, dir string) {
			ca.revoked = []x509.RevocationListEntry{{SerialNumber: big.NewInt(101), RevocationTime: time.Now(), ReasonCode: reason}}
		}
	}
	otherKey, err := keytype.New("ec")
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	// refused is the error without --force, empty when the certificate is requested or kept.
	for name, c := range map[string]struct {
		age     time.Duration
		change  func(*testing.T, *fakeCA, string)
		options []string
		names   []string
		request bool
		refused string
	}{
		"unchanged":                   {},
		"more than a third left":      {age: 243 * day},
		"less than a third left":      {age: 244 * day, request: true},
		"expired":                     {age: 400 * day, request: true},
		"no certificate":              {change: remove("cert"), request: true},
		"an unreadable certificate":   {change: write("cert", "CERT\n"), request: true},
		"no chain":                    {change: remove("chain"), request: true},
		"a chain of another":          {change: write("chain", "CHAIN\n"), request: true},
		"no key":                      {change: remove("key"), request: true},
		"another key":                 {change: write("key", otherPEM), request: true},
		"an unreadable key":           {change: write("key", "KEY\n"), request: true, refused: "use --force"},
		"another name":                {names: []string{"api.example.com"}, request: true},
		"a name less":                 {names: []string{}, request: true},
		"the names in another order":  {names: []string{"www.example.com", "web.example.com"}},
		"other days":                  {options: []string{"--days", "90"}, request: true},
		"the key type of the key":     {options: []string{"--key-type", "ec"}},
		"another key type":            {options: []string{"--key-type", "mldsa65"}, request: true, refused: "not of the type mldsa65"},
		"another CA key":              {change: func(t *testing.T, ca *fakeCA, dir string) { ca.newKey(t, "ec") }, request: true},
		"another type of the CA key":  {change: func(t *testing.T, ca *fakeCA, dir string) { ca.newKey(t, "mldsa65") }, request: true},
		"superseded":                  {change: revoke(4), request: true},
		"key compromise":              {change: revoke(1), request: true, refused: "revoked for key compromise"},
		"key compromise, expired too": {age: 400 * day, change: revoke(1), request: true, refused: "revoked for key compromise"},
		"key compromise, other names": {change: revoke(1), names: []string{"api.example.com"}, request: true, refused: "revoked for key compromise"},
	} {
		for _, force := range []bool{false, true} {
			ca, dir := newFakeCA(t, "ec"), t.TempDir()
			ca.age = c.age
			if err := ca.request(t, dir); err != nil {
				t.Fatal(err)
			}
			ca.age = 0
			if c.change != nil {
				c.change(t, ca, dir)
			}
			args := append([]string{"--if-needed", "--out-dir", dir}, c.options...)
			want := ""
			if force {
				args = append(args, "--force")
			} else {
				want = c.refused
			}
			names := c.names
			if names == nil {
				names = []string{"www.example.com"}
			}
			err := runWith(t, "tok", append(append(args, ca.URL+"/servers", "web.example.com"), names...)...)
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, force %t: %v, want an error with %q", name, force, err, want)
			}
			if requested := ca.signed == 2; requested != (c.request && want == "") {
				t.Errorf("%s, force %t: requested %t", name, force, requested)
			}
			// The files after a request are kept by the next run.
			if c.request && want == "" {
				if err := runWith(t, "tok", append(append(args, ca.URL+"/servers", "web.example.com"), names...)...); err != nil || ca.signed != 2 {
					t.Errorf("%s, force %t: the run after the request: %v, %d certificates, want 2", name, force, err, ca.signed)
				}
			}
		}
	}
}

func TestIfNeededCAUnreachable(t *testing.T) {
	ca, dir := newFakeCA(t, "ec"), t.TempDir()
	if err := ca.request(t, dir); err != nil {
		t.Fatal(err)
	}
	before := certFiles(t, dir)
	ca.Close()
	if err := ca.request(t, dir, "--if-needed"); err == nil {
		t.Error("--if-needed with a CA that does not answer succeeded, want an error")
	}
	if certFiles(t, dir) != before {
		t.Error("--if-needed with a CA that does not answer changed the files")
	}
}

func TestSetupCodeFiles(t *testing.T) {
	ca, dir := newFakeCA(t, "ec"), t.TempDir()
	tokenFile := filepath.Join(dir, "web.token")
	request := func(options ...string) error {
		return runWith(t, "", append(append([]string{"--out-dir", dir, "--setup-code", "CODE", "--token-file", tokenFile}, options...),
			ca.URL+"/servers", "web.example.com", "www.example.com")...)
	}
	if err := request("--if-needed"); err != nil || ca.codes != 1 || ca.signed != 1 {
		t.Fatalf("the first certificate: %v, %d codes, %d certificates", err, ca.codes, ca.signed)
	}
	// A kept certificate uses no code.
	if err := request("--if-needed"); err != nil || ca.codes != 1 || ca.signed != 1 {
		t.Errorf("a kept certificate: %v, %d codes, %d certificates, want 1 and 1", err, ca.codes, ca.signed)
	}
	// An existing token file is refused before the code is used, and overwritten with --force.
	if err := request(); err == nil || !strings.Contains(err.Error(), "web.token") || ca.codes != 1 {
		t.Errorf("an existing token file: %v, %d codes, want an error and 1", err, ca.codes)
	}
	if err := os.WriteFile(tokenFile, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := certFiles(t, dir)[0]
	if err := request("--force"); err != nil || ca.codes != 2 || ca.signed != 2 {
		t.Errorf("--force: %v, %d codes, %d certificates, want 2 and 2", err, ca.codes, ca.signed)
	}
	if b, err := os.ReadFile(tokenFile); err != nil || string(b) != "tok-code\n" || certFiles(t, dir)[0] == key {
		t.Errorf("--force: token file %q, %v, same key %t, want a new token and a new key", b, err, certFiles(t, dir)[0] == key)
	}
}

func TestIfNeededOIDC(t *testing.T) {
	f, ca, dir := newFakeOIDC(t), newFakeCA(t, "ec"), t.TempDir()
	if err := runWith(t, "", "--oidc", "--if-needed", "--out-dir", dir, f.URL); err == nil || !strings.Contains(err.Error(), "--name") {
		t.Errorf("--oidc --if-needed without --name: %v, want an error asking for it", err)
	}
	request := func() error {
		return runWith(t, "", "--oidc", "--if-needed", "--type", "user", "--name", "web.example.com", "--out-dir", dir, f.URL)
	}
	if err := ca.request(t, dir); err != nil {
		t.Fatal(err)
	}
	if err := request(); err != nil || f.auth != nil {
		t.Errorf("a valid certificate: %v, signed in %t, want no sign-in", err, f.auth != nil)
	}
	ca.age = 300 * 24 * time.Hour
	if err := ca.request(t, dir); err != nil {
		t.Fatal(err)
	}
	key := certFiles(t, dir)[0]
	if err := request(); err != nil || f.auth == nil {
		t.Errorf("a due certificate: %v, signed in %t, want a sign-in", err, f.auth != nil)
	}
	if files := certFiles(t, dir); files[0] != key || files[1] != "CERT\n" {
		t.Errorf("a due certificate: same key %t, certificate %q, want the same key and a new certificate", files[0] == key, files[1])
	}
}
