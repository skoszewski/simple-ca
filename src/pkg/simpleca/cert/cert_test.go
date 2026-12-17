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
	"crypto"
	"crypto/x509"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

func TestUserCert(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}

	if _, err := MakeCert("Alice Example", []string{"alice@example.com"}, filepath.Join(caDir, "issuing-ca"), "", "user", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert user: %v", err)
	}
	certPath := filepath.Join(caDir, "issuing-ca", "Alice_Example_cert.pem")
	if !simpleca.FileExists(certPath) {
		t.Fatal("Alice_Example_cert.pem not created")
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
	assertEKU(t, certPath, "TLS Web Client Authentication")
	assertEKU(t, certPath, "E-mail Protection")
	assertEKU(t, certPath, "Code Signing")
}

// TestMakeCertConcurrent checks that of the certificates of one name made at once one is made and
// recorded, and the others are refused with ErrCertExists.
func TestMakeCertConcurrent(t *testing.T) {
	caDir := t.TempDir()
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	const runs = 6
	errs := make(chan error, runs)
	var wg sync.WaitGroup
	for range runs {
		wg.Go(func() {
			_, err := MakeCert("web", []string{"web.example.com"}, caDir, "", "server", 30, nil, nil, "", "")
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	made := 0
	for err := range errs {
		switch {
		case err == nil:
			made++
		case !errors.Is(err, ErrCertExists):
			t.Errorf("MakeCert: %v, want nil or ErrCertExists", err)
		}
	}
	if made != 1 {
		t.Fatalf("%d certificates made, want 1", made)
	}
	crt, err := simpleca.LoadCert(filepath.Join(caDir, "web_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := LoadDatabase(caDir)
	if err != nil || len(db.Certificates) != 1 || db.Find(SerialHex(crt.SerialNumber)) == nil {
		t.Fatalf("the database %+v, %v, want the certificate made alone", db, err)
	}
	key, err := simpleca.LoadKey(filepath.Join(caDir, "web_key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(crt.PublicKey) {
		t.Error("web_key.pem is not the key of web_cert.pem")
	}
	entries, err := os.ReadDir(caDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("%s is left", e.Name())
		}
	}
}

func TestCertDirOverride(t *testing.T) {
	caDir := t.TempDir()
	certDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if _, err := MakeCert("test", []string{"test.example.com"}, caDir, certDir, "server", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	certPath := filepath.Join(certDir, "test_cert.pem")
	if !simpleca.FileExists(certPath) {
		t.Fatal("test_cert.pem not created in certDir override")
	}
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
}

func TestServerSANs(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if _, err := MakeCert("web.example.com", []string{"web", "www.example.com", "192.0.2.1", "2001:db8::1", "1.3.6.1.4.1.99999.1"},
		caDir, "", "server", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	certPath := filepath.Join(caDir, "web_cert.pem")
	verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
	crt, err := simpleca.LoadCert(certPath)
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	if crt.Subject.CommonName != "web.example.com" || !slices.Equal(crt.DNSNames, []string{"web.example.com", "web", "www.example.com"}) {
		t.Fatalf("CN %q, DNS names %v", crt.Subject.CommonName, crt.DNSNames)
	}
	if len(crt.IPAddresses) != 2 || crt.IPAddresses[0].String() != "192.0.2.1" || crt.IPAddresses[1].String() != "2001:db8::1" {
		t.Fatalf("IP addresses %v", crt.IPAddresses)
	}
	out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-text").CombinedOutput()
	if err != nil {
		t.Fatalf("openssl x509 -text:\n%s", out)
	}
	if !strings.Contains(string(out), "Registered ID:1.3.6.1.4.1.99999.1") {
		t.Fatalf("registeredID SAN missing:\n%s", out)
	}
	var b bytes.Buffer
	if err := ShowCert(&b, certPath); err != nil {
		t.Fatalf("showCert: %v", err)
	}
	if !strings.Contains(b.String(), "1.3.6.1.4.1.99999.1") {
		t.Fatalf("info lacks the registeredID SAN:\n%s", b.String())
	}

	for _, c := range []struct {
		cn   string
		sans []string
	}{
		{"192.0.2.1", nil},
		{"1.3.6.1.4.1.99999.1", nil},
		{"Web Server", nil},
		{"host.example.com", []string{"admin@example.com"}},
		{"host.example.com", []string{"fe80::1%en0"}},
		{"host.example.com", []string{"under_score.example.com"}},
	} {
		if _, err := MakeCert(c.cn, c.sans, caDir, "", "server", 365, nil, nil, "", ""); err == nil {
			t.Fatalf("expected an error for CN %q and SANs %v", c.cn, c.sans)
		}
	}
}

func TestUserSubjects(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	for _, c := range []struct {
		args    []string
		file    string
		subject string
		emails  []string
		oid     string
	}{
		{[]string{"Alice Example", "alice@example.com", "a.example@example.org", "1.3.6.1.4.1.99999.2"}, "Alice_Example",
			"/CN=Alice Example/emailAddress=alice@example.com", []string{"alice@example.com", "a.example@example.org"}, "1.3.6.1.4.1.99999.2"},
		{[]string{"bob@example.com", "Bob"}, "Bob", "/CN=Bob/emailAddress=bob@example.com", []string{"bob@example.com"}, ""},
		{[]string{"carol@example.com"}, "carol", "/emailAddress=carol@example.com", []string{"carol@example.com"}, ""},
		{[]string{"Dave"}, "Dave", "/CN=Dave", nil, ""},
		{[]string{"../Frank Example", "frank@example.com"}, "Frank_Example",
			"/CN=../Frank Example/emailAddress=frank@example.com", []string{"frank@example.com"}, ""},
		{[]string{"g.example@example.com"}, "g_example", "/emailAddress=g.example@example.com", []string{"g.example@example.com"}, ""},
	} {
		if _, err := MakeCert(c.args[0], c.args[1:], caDir, "", "user", 365, nil, nil, "", ""); err != nil {
			t.Fatalf("makeCert %v: %v", c.args, err)
		}
		certPath := filepath.Join(caDir, c.file+"_cert.pem")
		verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
		crt, err := simpleca.LoadCert(certPath)
		if err != nil {
			t.Fatalf("loadCert %s: %v", certPath, err)
		}
		if got := NameString(crt.Subject); got != c.subject {
			t.Fatalf("subject of %v is %q, want %q", c.args, got, c.subject)
		}
		if !slices.Equal(crt.EmailAddresses, c.emails) {
			t.Fatalf("email SANs of %v are %v, want %v", c.args, crt.EmailAddresses, c.emails)
		}
		if c.oid != "" {
			out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-text").CombinedOutput()
			if err != nil {
				t.Fatalf("openssl x509 -text:\n%s", out)
			}
			if !strings.Contains(string(out), "Registered ID:"+c.oid) {
				t.Fatalf("registeredID SAN of %v missing:\n%s", c.args, out)
			}
		}
	}

	for _, args := range [][]string{
		{"Eve", "Eve Example"},
		{"eve@example.com", "eve2@example.com"},
		{"Eve", "1.3.6.1.4.1.99999.3"},
		{"Eve", "eve@example.com", "Eve Example"},
		{"Eve", "eve@example.com", "eve.example.com"},
		{"Eve", "eve@example.com", "192.0.2.1"},
		{"..."},
	} {
		if _, err := MakeCert(args[0], args[1:], caDir, "", "user", 365, nil, nil, "", ""); err == nil {
			t.Fatalf("expected an error for %v", args)
		}
	}
}

func TestInvalidIPSAN(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if _, err := MakeCert("test", []string{"999.1.1.1"}, caDir, "", "server", 365, nil, nil, "", ""); err == nil {
		t.Fatal("expected error for invalid IPv4 SAN")
	}
}

func TestListAndInfo(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, err := MakeCert(name, nil, filepath.Join(caDir, "issuing-ca"), "", "server", 365, nil, nil, "", ""); err != nil {
			t.Fatalf("makeCert %s: %v", name, err)
		}
	}
	if err := RevokeCert(filepath.Join(caDir, "issuing-ca", "alice_cert.pem"), filepath.Join(caDir, "issuing-ca"), ""); err != nil {
		t.Fatalf("revokeCert: %v", err)
	}
	if err := MakeCRL(filepath.Join(caDir, "issuing-ca"), 30); err != nil {
		t.Fatalf("makeCRL: %v", err)
	}

	for _, c := range []struct {
		statuses  []string
		want, not []string
	}{
		{nil, []string{"/CN=alice", "/CN=bob"}, nil},
		{[]string{"revoked"}, []string{"revoked", "/CN=alice"}, []string{"/CN=bob"}},
		{[]string{"valid"}, []string{"valid", "/CN=bob"}, []string{"/CN=alice"}},
		{[]string{"expired"}, nil, []string{"/CN=alice", "/CN=bob"}},
	} {
		var out bytes.Buffer
		if err := ListCerts(&out, filepath.Join(caDir, "issuing-ca"), c.statuses); err != nil {
			t.Fatalf("listCerts %v: %v", c.statuses, err)
		}
		for _, s := range c.want {
			if !strings.Contains(out.String(), s) {
				t.Fatalf("list %v lacks %q:\n%s", c.statuses, s, out.String())
			}
		}
		for _, s := range c.not {
			if strings.Contains(out.String(), s) {
				t.Fatalf("list %v holds %q:\n%s", c.statuses, s, out.String())
			}
		}
	}

	var out bytes.Buffer
	if err := ShowInfo(&out, filepath.Join(caDir, "issuing-ca")); err != nil {
		t.Fatalf("showInfo issuing: %v", err)
	}
	for _, s := range []string{"CN=Issuing CA", "yes, path length 0", "1 valid, 1 revoked, 0 expired", "CRL:", "number 2, 1 revoked", "Next CRL number:"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("info of the issuing CA lacks %q:\n%s", s, out.String())
		}
	}
	out.Reset()
	if err := ShowInfo(&out, caDir); err != nil {
		t.Fatalf("showInfo root: %v", err)
	}
	for _, s := range []string{"root CA", "yes, path length 1", "1 valid, 0 revoked, 0 expired", "CRL:", "number 1, 0 revoked", "Issuing CAs:", "issuing-ca"} {
		if !strings.Contains(out.String(), s) {
			t.Fatalf("info of the root CA lacks %q:\n%s", s, out.String())
		}
	}
}

func TestShowCert(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "http://pki.example.com", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	if _, err := MakeCert("Alice Example", []string{"alice@example.com"}, filepath.Join(caDir, "issuing-ca"), "", "user", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	certPath := filepath.Join(caDir, "issuing-ca", "Alice_Example_cert.pem")
	crt, err := simpleca.LoadCert(certPath)
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	derPath := filepath.Join(t.TempDir(), "alice.der")
	if err := os.WriteFile(derPath, crt.Raw, 0o644); err != nil {
		t.Fatalf("write DER: %v", err)
	}
	out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-fingerprint", "-sha256").Output()
	if err != nil {
		t.Fatalf("openssl x509 -fingerprint: %v", err)
	}
	_, fingerprint, _ := strings.Cut(strings.TrimSpace(string(out)), "=")

	for _, path := range []string{certPath, derPath} {
		var b bytes.Buffer
		if err := ShowCert(&b, path); err != nil {
			t.Fatalf("showCert %s: %v", path, err)
		}
		for _, s := range []string{"CN=Alice Example", "CN=Issuing CA", "valid", "RSA 4096 bits", "CA:", "no",
			"digitalSignature, contentCommitment", "clientAuth, emailProtection, codeSigning",
			"alice@example.com", "http://pki.example.com/issuing-ca/crl.crl", fingerprint} {
			if !strings.Contains(b.String(), s) {
				t.Fatalf("info of %s lacks %q:\n%s", path, s, b.String())
			}
		}
	}

	var b bytes.Buffer
	if err := ShowCert(&b, filepath.Join(caDir, "ca_bundle.pem")); err != nil {
		t.Fatalf("showCert bundle: %v", err)
	}
	for _, s := range []string{"1 of 2", "2 of 2", "CN=Test CA", "CN=Issuing CA"} {
		if !strings.Contains(b.String(), s) {
			t.Fatalf("info of the bundle lacks %q:\n%s", s, b.String())
		}
	}

	if err := ShowCert(&b, filepath.Join(caDir, "issuing-ca", "Alice_Example_key.pem")); err == nil {
		t.Fatal("expected an error for a file without a certificate")
	}
}

func TestEKU(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if _, err := MakeCert("device01.example.com", nil, caDir, "", "server", 365,
		[]string{"clientAuth", "1.3.6.1.4.1.99999.10"}, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	certPath := filepath.Join(caDir, "device01_cert.pem")
	crt, err := simpleca.LoadCert(certPath)
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	if !slices.Equal(crt.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) ||
		len(crt.UnknownExtKeyUsage) != 1 || crt.UnknownExtKeyUsage[0].String() != "1.3.6.1.4.1.99999.10" {
		t.Fatalf("EKUs %v, unknown EKUs %v", crt.ExtKeyUsage, crt.UnknownExtKeyUsage)
	}
	out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-ext", "extendedKeyUsage").CombinedOutput()
	if err != nil {
		t.Fatalf("openssl x509 -ext extendedKeyUsage:\n%s", out)
	}
	for _, s := range []string{"TLS Web Server Authentication", "TLS Web Client Authentication", "1.3.6.1.4.1.99999.10"} {
		if !strings.Contains(string(out), s) {
			t.Fatalf("extended key usage lacks %q:\n%s", s, out)
		}
	}

	if _, err := MakeCert("Signer", nil, caDir, "", "user", 365, []string{"TIMESTAMPING", "codeSigning"}, nil, "", ""); err != nil {
		t.Fatalf("makeCert user: %v", err)
	}
	signer, err := simpleca.LoadCert(filepath.Join(caDir, "Signer_cert.pem"))
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	if !slices.Equal(signer.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection,
		x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageTimeStamping}) {
		t.Fatalf("EKUs of the signer %v", signer.ExtKeyUsage)
	}

	for _, eku := range []string{"deviceAuth", "3.1.2", "1.3.6.1.4.1.99999.x"} {
		if _, err := MakeCert("bad.example.com", nil, caDir, "", "server", 365, []string{eku}, nil, "", ""); err == nil {
			t.Fatalf("expected an error for EKU %q", eku)
		}
	}
}

func TestKeyUsageAndNone(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	for _, c := range []struct {
		cn, certType string
		ekus, kus    []string
		keyUsage     x509.KeyUsage
		extKeyUsage  []x509.ExtKeyUsage
	}{
		{"bare.example.com", "none", nil, nil, 0, nil},
		{"agree.example.com", "none", []string{"clientAuth"}, []string{"digitalSignature", "KEYAGREEMENT"},
			x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{"Mail User", "user", nil, []string{"keyEncipherment", "digitalSignature"},
			x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment,
			[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageCodeSigning}},
	} {
		if _, err := MakeCert(c.cn, nil, caDir, "", c.certType, 365, c.ekus, c.kus, "", ""); err != nil {
			t.Fatalf("makeCert %s: %v", c.cn, err)
		}
		name, _, _ := strings.Cut(strings.ReplaceAll(c.cn, " ", "_"), ".")
		certPath := filepath.Join(caDir, name+"_cert.pem")
		verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
		crt, err := simpleca.LoadCert(certPath)
		if err != nil {
			t.Fatalf("loadCert %s: %v", certPath, err)
		}
		if crt.KeyUsage != c.keyUsage || !slices.Equal(crt.ExtKeyUsage, c.extKeyUsage) {
			t.Fatalf("%s has key usage %b and EKUs %v, want %b and %v", c.cn, crt.KeyUsage, crt.ExtKeyUsage, c.keyUsage, c.extKeyUsage)
		}
	}

	bare, err := simpleca.LoadCert(filepath.Join(caDir, "bare_cert.pem"))
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	for _, ext := range bare.Extensions {
		if id := ext.Id.String(); id == "2.5.29.15" || id == "2.5.29.37" {
			t.Fatalf("a none certificate without --ku and --eku has the extension %s", id)
		}
	}
	out, err := exec.Command("openssl", "x509", "-in", filepath.Join(caDir, "agree_cert.pem"), "-noout", "-ext", "keyUsage").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Digital Signature, Key Agreement") {
		t.Fatalf("openssl x509 -ext keyUsage:\n%s", out)
	}

	for _, c := range []struct {
		certType string
		sans     []string
		kus      []string
	}{
		{"server", nil, []string{"keyCertSign"}},
		{"none", nil, []string{"signing"}},
		{"none", []string{"admin@example.com"}, nil},
		{"device", nil, nil},
	} {
		if _, err := MakeCert("bad.example.com", c.sans, caDir, "", c.certType, 365, nil, c.kus, "", ""); err == nil {
			t.Fatalf("expected an error for type %s, SANs %v and key usages %v", c.certType, c.sans, c.kus)
		}
	}
}
