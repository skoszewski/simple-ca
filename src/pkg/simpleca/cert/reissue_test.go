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

package cert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

// TestRecreateKeepsExtensions re-creates a root certificate holding extensions and a subject that
// ca create does not write.
func TestRecreateKeepsExtensions(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	custom := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 99}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{Country: []string{"PL"}, Organization: []string{"Old"}, CommonName: "Old Root"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1,
		KeyUsage:            x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomains: []string{"example.com"},
		ExtraExtensions:     []pkix.Extension{{Id: custom, Value: []byte{5, 0}}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string][]byte{
		"ca_cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"ca_key.pem":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		indexFile:     nil,
	} {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	crt, err := RecreateCA(dir, 3650, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(crt.RawSubject, old.RawSubject) || !bytes.Equal(crt.SubjectKeyId, old.SubjectKeyId) ||
		crt.KeyUsage != old.KeyUsage || crt.MaxPathLen != -1 || !slices.Equal(crt.PermittedDNSDomains, old.PermittedDNSDomains) {
		t.Errorf("the new certificate: %s, key usage %v, path length %d, domains %q",
			crt.Subject, crt.KeyUsage, crt.MaxPathLen, crt.PermittedDNSDomains)
	}
	for _, e := range old.Extensions {
		if !slices.ContainsFunc(crt.Extensions, func(n pkix.Extension) bool {
			return n.Id.Equal(e.Id) && bytes.Equal(n.Value, e.Value)
		}) && !e.Id.Equal(oidBasicConstraints) && !e.Id.Equal(oidAuthorityKeyID) {
			t.Errorf("the extension %v is not kept", e.Id)
		}
	}
	if err := crt.CheckSignatureFrom(old); err != nil {
		t.Errorf("the new certificate is not signed with the key: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "ca_cert.pem")); err != nil ||
		!bytes.Equal(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		t.Errorf("RecreateCA changed ca_cert.pem: %v", err)
	}
}

// TestExternalCA signs the certificate of an external CA with the root CA, and checks which
// directories count as external.
func TestExternalCA(t *testing.T) {
	root := t.TempDir()
	if err := CreateCA(root, "Root", 3650, "", "", "ec", -1, false); err != nil {
		t.Fatal(err)
	}
	if err := CreateCA(root, "Sub", 0, "sub", "", "ec", -1, false); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{Organization: []string{"ignored"}, CommonName: "External"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})

	if _, err := SignCACSR(root, "external", "", csr, 0, 1, false); err == nil {
		t.Error("path length 1 signed by a root CA of path length 1")
	}
	for _, name := range []string{"Bad_Name", NewCertsDir} {
		if _, err := SignCACSR(root, name, "", csr, 0, -1, false); err == nil {
			t.Errorf("the name %q is accepted", name)
		}
	}
	if _, err := SignCACSR(root, "sub", "", csr, 0, -1, true); err == nil ||
		!strings.Contains(err.Error(), "never writes over") {
		t.Errorf("--csr over a CA with a key: %v", err)
	}

	crt, err := SignCACSR(root, "external", "Given Name", csr, 0, -1, false)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "external")
	if DirExists(dir) {
		t.Fatal("SignCACSR made the directory")
	}
	if err := InstallCACert(dir, root, crt); err != nil {
		t.Fatal(err)
	}
	if crt.Subject.String() != "CN=Given Name" {
		t.Errorf("the subject is %s, want the CN given alone", crt.Subject)
	}
	verifyCert(t, filepath.Join(root, "ca_bundle.pem"), filepath.Join(dir, "ca_cert.pem"))
	if entries, err := ReadIndex(root); err != nil || !slices.ContainsFunc(entries, func(e IndexEntry) bool {
		return e.Serial == SerialHex(crt.SerialNumber)
	}) {
		t.Errorf("index.txt of the root CA does not record the certificate: %v", err)
	}

	// The root CA and an issuing CA with an index.txt stay operable without their keys.
	for _, d := range []string{root, filepath.Join(root, "sub")} {
		if err := os.Remove(filepath.Join(d, "ca_key.pem")); err != nil {
			t.Fatal(err)
		}
		if err := simpleca.CheckOperable(d); err != nil {
			t.Errorf("CheckOperable(%s) without the key: %v", d, err)
		}
	}
	if err := simpleca.CheckOperable(dir); err == nil {
		t.Error("CheckOperable of an external CA: no error")
	}
	if ids := simpleca.CAIDs(root); !slices.Equal(ids, []string{"", "sub"}) {
		t.Errorf("CAIDs = %q", ids)
	}
	if _, err := simpleca.CheckCAURL(root, "http://pki.example.com/external"); err == nil {
		t.Error("the CA URL of an external CA is accepted")
	}
}
