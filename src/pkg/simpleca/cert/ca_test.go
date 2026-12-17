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
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/keytype"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

func TestStandaloneCA(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if !simpleca.FileExists(filepath.Join(caDir, "ca_cert.pem")) {
		t.Fatal("ca_cert.pem not created")
	}
	if !simpleca.FileExists(filepath.Join(caDir, "ca_bundle.pem")) {
		t.Fatal("ca_bundle.pem not created")
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), filepath.Join(caDir, "ca_cert.pem"))

	if _, err := MakeCert("test", []string{"test.example.com", "127.0.0.1"}, caDir, "", "server", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	certPath := filepath.Join(caDir, "test_cert.pem")
	if !simpleca.FileExists(certPath) {
		t.Fatal("test_cert.pem not created in caDir")
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
}

func TestTwoLevelCA(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test Root CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA root: %v", err)
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), filepath.Join(caDir, "ca_cert.pem"))

	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	issuingCert := filepath.Join(caDir, "issuing-ca", "ca_cert.pem")
	if !simpleca.FileExists(issuingCert) {
		t.Fatal("issuing-ca/ca_cert.pem not created")
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), issuingCert)

	if _, err := MakeCert("test", []string{"test.example.com", "127.0.0.1"}, filepath.Join(caDir, "issuing-ca"), "", "server", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	certPath := filepath.Join(caDir, "issuing-ca", "test_cert.pem")
	if !simpleca.FileExists(certPath) {
		t.Fatal("issuing-ca/test_cert.pem not created")
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
	assertEKU(t, certPath, "TLS Web Server Authentication")
	assertEKU(t, certPath, "TLS Web Client Authentication")

	if err := MakePFX(certPath, filepath.Join(caDir, "issuing-ca"), "s3cr3t", false); err != nil {
		t.Fatalf("makePFX: %v", err)
	}
	if err := MakePFX(certPath, filepath.Join(caDir, "issuing-ca"), "s3cr3t", false); err == nil ||
		!strings.Contains(err.Error(), `test.pfx" already exists; use --force to overwrite it`) {
		t.Errorf("an existing PFX file: %v", err)
	}
	if err := MakePFX(certPath, filepath.Join(caDir, "issuing-ca"), "s3cr3t", true); err != nil {
		t.Errorf("makePFX with force: %v", err)
	}
	pfxPath := filepath.Join(caDir, "issuing-ca", "test.pfx")
	if !simpleca.FileExists(pfxPath) {
		t.Fatal("issuing-ca/test.pfx not created")
	}
	out, err := exec.Command("openssl", "pkcs12", "-in", pfxPath, "-noout", "-info",
		"-password", "pass:s3cr3t").CombinedOutput()
	if err != nil {
		t.Fatalf("PFX verification failed:\n%s", out)
	}
}

func TestCAKeyType(t *testing.T) {
	// keyTypeOf returns the key type of the CA certificate in dir.
	keyTypeOf := func(dir string) string {
		t.Helper()
		crt, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return keytype.Of(crt.PublicKey)
	}

	// A root CA without a key type is RSA.
	caDir := t.TempDir()
	if err := MakeCA(caDir, "Root", 3650, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if got := keyTypeOf(caDir); got != "rsa" {
		t.Errorf("root CA without a key type: %s, want rsa", got)
	}

	// An issuing CA without a key type has that of its root CA; a key type given wins.
	for _, c := range []struct{ root, issuing, want string }{
		{"ec", "", "ec"},
		{"mldsa65", "", "mldsa65"},
		{"ec", "rsa", "rsa"},
	} {
		caDir := t.TempDir()
		if err := MakeCA(caDir, "Root", 3650, "", "", c.root); err != nil {
			t.Fatal(err)
		}
		if err := MakeCA(caDir, "Issuing", 0, "issuing", "", c.issuing); err != nil {
			t.Fatal(err)
		}
		if got := keyTypeOf(filepath.Join(caDir, "issuing")); got != c.want {
			t.Errorf("issuing CA of key type %q under a %s root CA: %s, want %s", c.issuing, c.root, got, c.want)
		}
	}

	// A key type that is not one of keytype.Types is refused.
	if err := MakeCA(t.TempDir(), "Root", 3650, "", "", "dsa"); err == nil || !strings.Contains(err.Error(), `--key-type "dsa"`) {
		t.Errorf("key type dsa: %v, want an error", err)
	}
}

func TestRootExists(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err == nil ||
		!strings.Contains(err.Error(), "already exists; --force") {
		t.Fatalf("makeCA second run: %v, want an error", err)
	}
}

func TestPublishURLs(t *testing.T) {
	caDir := t.TempDir()
	base := "http://pki.example.com"

	if err := MakeCA(caDir, "Test CA", 3650, "", base, "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	cfg, err := simpleca.LoadConfig(caDir)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.CAPublishBaseURL != base {
		t.Fatalf("%s holds base URL %q, want %q", simpleca.ConfigFile, cfg.CAPublishBaseURL, base)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	if _, err := MakeCert("test", nil, filepath.Join(caDir, "issuing-ca"), "", "server", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}

	issuing, err := simpleca.LoadCert(filepath.Join(caDir, "issuing-ca", "ca_cert.pem"))
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	if !slices.Equal(issuing.IssuingCertificateURL, []string{base + "/ca_cert.crt"}) ||
		!slices.Equal(issuing.CRLDistributionPoints, []string{base + "/crl.crl"}) {
		t.Fatalf("issuing CA URLs: AIA %v CDP %v", issuing.IssuingCertificateURL, issuing.CRLDistributionPoints)
	}

	leaf, err := simpleca.LoadCert(filepath.Join(caDir, "issuing-ca", "test_cert.pem"))
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	if !slices.Equal(leaf.IssuingCertificateURL, []string{base + "/issuing-ca/ca_cert.crt"}) ||
		!slices.Equal(leaf.CRLDistributionPoints, []string{base + "/issuing-ca/crl.crl"}) {
		t.Fatalf("leaf URLs: AIA %v CDP %v", leaf.IssuingCertificateURL, leaf.CRLDistributionPoints)
	}
}

func TestCADirRoles(t *testing.T) {
	caDir := t.TempDir()
	issuingDir := filepath.Join(caDir, "issuing-ca")

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	if err := MakeCA(issuingDir, "Nested CA", 3650, "nested", "", "rsa"); err == nil {
		t.Fatal("expected ca create to refuse an issuing CA directory")
	}

	if err := RevokeCert(filepath.Join(issuingDir, "ca_cert.pem"), caDir, ""); err != nil {
		t.Fatalf("revokeCert of the issuing CA: %v", err)
	}
	if err := MakeCRL(caDir, 30); err != nil {
		t.Fatalf("makeCRL root: %v", err)
	}
	out, err := exec.Command("openssl", "verify", "-crl_check", "-CAfile", filepath.Join(caDir, "ca_cert.pem"),
		"-CRLfile", filepath.Join(caDir, "crl.pem"), filepath.Join(issuingDir, "ca_cert.pem")).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "revoked") {
		t.Fatalf("expected the issuing CA to be reported revoked:\n%s", out)
	}
}

func TestInitialCRL(t *testing.T) {
	caDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(caDir, simpleca.ConfigFile), []byte(`{"days": {"crl": 7}}`), 0o644); err != nil {
		t.Fatalf("write %s: %v", simpleca.ConfigFile, err)
	}
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	for _, dir := range []string{caDir, filepath.Join(caDir, "issuing-ca")} {
		ca, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem"))
		if err != nil {
			t.Fatalf("loadCert: %v", err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "crl.pem"))
		if err != nil {
			t.Fatalf("ca create wrote no CRL in %s: %v", dir, err)
		}
		block, _ := pem.Decode(b)
		if block == nil {
			t.Fatalf("no PEM block in the CRL of %s", dir)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Fatalf("ParseRevocationList: %v", err)
		}
		if err := crl.CheckSignatureFrom(ca); err != nil {
			t.Fatalf("the CRL of %s is not signed by its CA: %v", dir, err)
		}
		if crl.Number.Int64() != 1 || len(crl.RevokedCertificateEntries) != 0 {
			t.Fatalf("the first CRL of %s has number %d and %d entries", dir, crl.Number, len(crl.RevokedCertificateEntries))
		}
		if days := crl.NextUpdate.Sub(crl.ThisUpdate).Hours() / 24; days != 7 {
			t.Fatalf("the first CRL of %s is valid for %v days, want days.crl, 7", dir, days)
		}
	}
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err == nil {
		t.Fatal("makeCA second run: no error")
	}
	if crls, err := LoadCRLDatabase(caDir); err != nil || len(crls.CRLs) != 1 || crls.Next().Int64() != 2 {
		t.Fatalf("ca create of an existing CA changed its CRLs: %+v, %v", crls, err)
	}
}

func TestKebabCaseNames(t *testing.T) {
	caDir := t.TempDir()
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	for _, name := range []string{"Servers", "lab_servers", "lab--servers", "-lab", "lab-", "lab.servers"} {
		if err := MakeCA(caDir, "Bad CA", 3650, name, "", "rsa"); err == nil || !strings.Contains(err.Error(), "kebab-case") {
			t.Fatalf("makeCA --issuing-ca %q: %v, want a kebab-case error", name, err)
		}
	}
	if err := MakeCA(caDir, "Lab Servers CA", 0, "lab-servers2", "", "rsa"); err != nil {
		t.Fatalf("makeCA --issuing-ca lab-servers2: %v", err)
	}
	issuingDir := filepath.Join(caDir, "lab-servers2")

	// A kebab-case type works with cert create.
	if err := os.WriteFile(filepath.Join(caDir, simpleca.ConfigFile),
		[]byte(`{"types": {"web-server": {"key_usage": ["digitalSignature"], "ext_key_usage": ["serverAuth"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	crt, err := MakeCert("web.example.com", nil, issuingDir, "", "web-server", 30, nil, nil, "", "")
	if err != nil {
		t.Fatalf("makeCert --type web-server: %v", err)
	}
	assertEKU(t, filepath.Join(issuingDir, NewCertsDir, SerialHex(crt.SerialNumber)+".pem"), "TLS Web Server Authentication")
}

func TestCAPathLength(t *testing.T) {
	pathLen := func(dir string) int {
		t.Helper()
		crt, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return crt.MaxPathLen
	}

	// The defaults are 1 for the root CA and 0 for an issuing CA.
	caDir := t.TempDir()
	if err := MakeCA(caDir, "Root", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if err := MakeCA(caDir, "Servers", 0, "servers", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if got := pathLen(caDir); got != 1 {
		t.Errorf("default root path length %d, want 1", got)
	}
	if got := pathLen(filepath.Join(caDir, "servers")); got != 0 {
		t.Errorf("default issuing path length %d, want 0", got)
	}
	// An issuing CA of path length 1 needs a root CA of path length 2.
	if err := CreateCA(caDir, "Sub", 0, "sub", "", "ec", 1, false); err == nil || !strings.Contains(err.Error(), "path length 2") {
		t.Errorf("path length 1 under a root of path length 1: %v, want an error", err)
	}

	for _, n := range []int{0, 3} {
		if err := CreateCA(t.TempDir(), "Root", 3650, "", "", "ec", n, false); err == nil {
			t.Errorf("root path length %d accepted", n)
		}
	}

	// A root CA of path length 2 has issuing CAs of path length 0 and 1, never 2.
	caDir = t.TempDir()
	if err := CreateCA(caDir, "Root", 3650, "", "", "ec", 2, false); err != nil {
		t.Fatal(err)
	}
	if got := pathLen(caDir); got != 2 {
		t.Errorf("root path length %d, want 2", got)
	}
	if err := CreateCA(caDir, "Sub", 0, "sub", "", "ec", 2, false); err == nil {
		t.Error("issuing path length 2 accepted")
	}
	if err := CreateCA(caDir, "Sub", 0, "sub", "", "ec", 1, false); err != nil {
		t.Fatal(err)
	}
	if err := CreateCA(caDir, "Leaves", 0, "leaves", "", "ec", -1, false); err != nil {
		t.Fatal(err)
	}
	if got := pathLen(filepath.Join(caDir, "sub")); got != 1 {
		t.Errorf("issuing path length %d, want 1", got)
	}
	leaves, err := simpleca.LoadCert(filepath.Join(caDir, "leaves", "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if leaves.MaxPathLen != 0 || !leaves.MaxPathLenZero {
		t.Errorf("default issuing CA under a root of path length 2: %d, want 0", leaves.MaxPathLen)
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), filepath.Join(caDir, "sub", "ca_cert.pem"))
}
