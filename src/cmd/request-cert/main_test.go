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
	"flag"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/keytype"
)

// runWith runs request-cert with args, a new command line and the token token, and returns its
// error.
func runWith(t *testing.T, token string, args ...string) error {
	t.Helper()
	t.Setenv("SIMPLE_CA_TOKEN", token)
	t.Setenv("SIMPLE_CA_TOKEN_FILE", "")
	t.Setenv("SIMPLE_CA_TYPE", "")
	t.Setenv("SIMPLE_CA_DAYS", "")
	savedArgs, savedCommandLine := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = savedArgs, savedCommandLine })
	os.Args = append([]string{"request-cert"}, args...)
	flag.CommandLine = flag.NewFlagSet("request-cert", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	return run()
}

func TestCAURLRefused(t *testing.T) {
	for caURL, want := range map[string]string{
		"https://pki.example.com/a/b":      `CA_URL: "https://pki.example.com/a/b" has the path "/a/b", not /NAME`,
		"https://pki.example.com/?x=1":     `CA_URL: "https://pki.example.com/?x=1" has a query`,
		"https://pki.example.com/\nforged": `CA_URL: "https://pki.example.com/\nforged" is not a URL`,
		"pki.example.com":                  `CA_URL: "pki.example.com" is not an http or https URL`,
	} {
		dir := t.TempDir()
		err := runWith(t, "tok", "--out-dir", dir, caURL, "web.example.com")
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("CA_URL %q: %v, want %s", caURL, err, want)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("CA_URL %q left %v", caURL, entries)
		}
	}
}

func TestNoIssuingCA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
	}))
	defer srv.Close()
	dir := t.TempDir()
	err := runWith(t, "tok", "--out-dir", dir, srv.URL+"/nosuch", "web.example.com")
	if want := strconv.Quote(srv.URL) + " has no issuing CA nosuch"; err == nil || err.Error() != want {
		t.Errorf("error %v, want %s", err, want)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a refused request left %v", entries)
	}
}

// caCertPEM returns a self-signed CA certificate in PEM with a new key of keyType.
func caCertPEM(t *testing.T, keyType string) []byte {
	t.Helper()
	key, err := keytype.New(keyType)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// pemKeyType returns the key type of the first PEM block of data, a PKCS#8 private key or a
// certificate signing request.
func pemKeyType(t *testing.T, data []byte) string {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("no PEM block in %q", data)
	}
	if block.Type == "CERTIFICATE REQUEST" {
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return keytype.Of(csr.PublicKey)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return keytype.Of(key.(crypto.Signer).Public())
}

func TestRequestCert(t *testing.T) {
	// The key is of the type of the CA key, unless --key-type gives one.
	for _, c := range []struct {
		caKey string
		args  []string
		want  string
	}{
		{"rsa", nil, "rsa"},
		{"ec", nil, "ec"},
		{"ec", []string{"--key-type", "mldsa65"}, "mldsa65"},
	} {
		caPEM := caCertPEM(t, c.caKey)
		var path, auth string
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/servers/ca_cert.pem" {
				w.Write(caPEM)
				return
			}
			path, auth = r.URL.Path, r.Header.Get("Authorization")
			json.NewDecoder(r.Body).Decode(&body)
			json.NewEncoder(w).Encode(map[string]string{"serial": "01", "certificate": "CERT\n", "chain": "CHAIN\n"})
		}))
		dir := t.TempDir()
		err := runWith(t, "tok", append(append([]string{"--out-dir", dir}, c.args...), srv.URL+"/servers/", "web.example.com")...)
		srv.Close()
		if err != nil {
			t.Fatalf("CA key %s, %v: %v", c.caKey, c.args, err)
		}
		if path != "/servers/api/sign" || auth != "Bearer tok" || body["type"] != "server" || body["name"] != "web.example.com" {
			t.Errorf("request to %q with %q, body %v", path, auth, body)
		}
		csr, _ := body["csr"].(string)
		if got := pemKeyType(t, []byte(csr)); got != c.want {
			t.Errorf("CA key %s, %v: request of a %s key, want %s", c.caKey, c.args, got, c.want)
		}
		for name, want := range map[string]string{"web.example.com_cert.pem": "CERT\n", "web.example.com_chain.pem": "CHAIN\n"} {
			if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
				t.Errorf("%s: %q, %v, want %q", name, b, err, want)
			}
		}
		keyPath := filepath.Join(dir, "web.example.com_key.pem")
		b, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := pemKeyType(t, b); got != c.want {
			t.Errorf("CA key %s, %v: key file of a %s key, want %s", c.caKey, c.args, got, c.want)
		}
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("key mode %o, want 600", info.Mode().Perm())
		}
	}

	// A key type that is not one of keytype.Types is refused before a request.
	if err := runWith(t, "tok", "--key-type", "dsa", "http://127.0.0.1:1/servers", "web.example.com"); err == nil ||
		!strings.Contains(err.Error(), `--key-type "dsa" must be one of rsa, ec, mldsa65`) {
		t.Errorf("--key-type dsa: %v", err)
	}
}
