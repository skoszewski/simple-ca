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
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

func TestConcurrentCRLs(t *testing.T) {
	caDir := t.TempDir()
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	crlPath, numberPath := filepath.Join(caDir, "crl.pem"), filepath.Join(caDir, CRLNumberFile)
	if runtime.GOOS != "windows" {
		for _, path := range []string{crlPath, numberPath} {
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A CA made without the DER files gets them with its next CRL.
	derCRL, derCert := filepath.Join(caDir, "crl.crl"), filepath.Join(caDir, "ca_cert.crt")
	for _, path := range []string{derCRL, derCert} {
		if err := os.Remove(path); err != nil {
			t.Fatalf("ca create wrote no DER file: %v", err)
		}
	}
	// A lock file left behind does not hold the lock.
	if err := os.WriteFile(numberPath+".lock", []byte("999999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The CA has made CRL 1, so the next number is 2.
	readCRL := func() int64 {
		b, err := os.ReadFile(crlPath)
		if err != nil {
			t.Error(err)
			return 0
		}
		block, _ := pem.Decode(b)
		if block == nil {
			t.Errorf("crl.pem holds no whole PEM block: %q", b)
			return 0
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Error(err)
			return 0
		}
		return crl.Number.Int64()
	}

	done := make(chan struct{})
	var reader, writers sync.WaitGroup
	reader.Go(func() {
		for last := int64(0); ; {
			number := readCRL()
			if number < last {
				t.Errorf("CRL number %d after %d", number, last)
				return
			}
			last = number
			select {
			case <-done:
				return
			default:
			}
		}
	})
	const runs = 20
	for range runs {
		writers.Go(func() {
			if err := MakeCRL(caDir, 30); err != nil {
				t.Error(err)
			}
		})
	}
	writers.Wait()
	close(done)
	reader.Wait()

	if number := readCRL(); number != runs+1 {
		t.Errorf("CRL number %d after %d runs, want %d", number, runs, runs+1)
	}
	if b, err := os.ReadFile(numberPath); err != nil || string(b) != "16\n" {
		t.Errorf("crlnumber %q, %v, want 16, hex of %d", b, err, runs+2)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{crlPath, numberPath, derCRL} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
				t.Errorf("%s: %v, %v, want mode 640, that of crl.pem", path, info, err)
			}
		}
	}

	b, err := os.ReadFile(derCRL)
	if err != nil {
		t.Fatal(err)
	}
	if crl, err := x509.ParseRevocationList(b); err != nil || crl.Number.Int64() != runs+1 {
		t.Errorf("crl.crl is not the DER of the last CRL: %v", err)
	}
	caCert, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(derCert); err != nil || !bytes.Equal(b, caCert.Raw) {
		t.Errorf("ca_cert.crt is not the DER of the CA certificate: %v", err)
	}

	// index.txt is read under its lock: a CRL is not made while a writer of the database holds it.
	wait := simpleca.TokensLockWait
	simpleca.TokensLockWait = 100 * time.Millisecond
	defer func() { simpleca.TokensLockWait = wait }()
	unlock, err := simpleca.LockFile(filepath.Join(caDir, indexFile))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := MakeCRL(caDir, 30); err == nil || !strings.Contains(err.Error(), "is locked by process") {
		t.Errorf("MakeCRL while index.txt is locked: %v, want a lock error", err)
	}
}

func TestDERFileLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	caDir, publishDir := t.TempDir(), t.TempDir()
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	derCRL, derCert := filepath.Join(caDir, "crl.crl"), filepath.Join(caDir, "ca_cert.crt")
	link := func(target, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	// A link to a PEM file gives way to the DER file; any other link stays.
	link("ca_cert.pem", derCert)
	published := filepath.Join(publishDir, "crl.crl")
	if err := os.Rename(derCRL, published); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(published, derCRL); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"", "crl.pem"} {
		if target != "" {
			link(target, derCRL)
		}
		if err := MakeCRL(caDir, 30); err != nil {
			t.Fatal(err)
		}
		caCert, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
		if err != nil {
			t.Fatalf("ca_cert.pem is lost: %v", err)
		}
		if b, err := os.ReadFile(derCert); err != nil || !bytes.Equal(b, caCert.Raw) {
			t.Errorf("ca_cert.crt is not the DER of the CA certificate: %v", err)
		}
		if b, err := os.ReadFile(filepath.Join(caDir, "crl.pem")); err != nil || !bytes.HasPrefix(b, []byte("-----BEGIN X509 CRL-----")) {
			t.Errorf("crl.pem is not a PEM CRL: %v", err)
		}
		b, err := os.ReadFile(derCRL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x509.ParseRevocationList(b); err != nil {
			t.Errorf("crl.crl is not a DER CRL: %v", err)
		}
		info, err := os.Lstat(derCRL)
		if err != nil {
			t.Fatal(err)
		}
		if isLink := info.Mode()&os.ModeSymlink != 0; isLink != (target == "") {
			t.Errorf("crl.crl linked to %q: a link %v", target, isLink)
		}
	}
}

func TestNewCerts(t *testing.T) {
	t.Setenv("SIMPLE_CA_KEY_PASSWORD", "")
	t.Setenv("SIMPLE_CA_KEY_PASSWORD_FILE", "")
	caDir, certDir := t.TempDir(), t.TempDir()
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if err := MakeCA(caDir, "Servers CA", 0, "servers", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if err := MakeCA(caDir, "Bad CA", 0, NewCertsDir, "", "ec"); err == nil {
		t.Fatalf("an issuing CA named %s was made", NewCertsDir)
	}
	issuingDir := filepath.Join(caDir, "servers")

	// The same name is issued again after the first, with its key, is moved away.
	var issued []*x509.Certificate
	for _, dir := range []string{certDir, issuingDir} {
		crt, err := MakeCert("web.example.com", nil, issuingDir, dir, "server", 30, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		issued = append(issued, crt)
	}
	csr, err := os.ReadFile(writeTestCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		crt, err := RequestCert(issuingDir, csr, "server", 30, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := StoreCert(issuingDir, filepath.Join(issuingDir, "api_cert.pem"), crt); err != nil {
			t.Fatal(err)
		}
		issued = append(issued, crt)
	}
	servers, err := simpleca.LoadCert(filepath.Join(issuingDir, "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}

	for dir, certs := range map[string][]*x509.Certificate{issuingDir: issued, caDir: {servers}} {
		var want []string
		for _, crt := range certs {
			name := SerialHex(crt.SerialNumber) + ".pem"
			want = append(want, name)
			stored, err := simpleca.LoadCert(filepath.Join(dir, NewCertsDir, name))
			if err != nil || !stored.Equal(crt) {
				t.Errorf("%s of %s: %v, want the certificate issued", name, dir, err)
			}
		}
		entries, err := os.ReadDir(filepath.Join(dir, NewCertsDir))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
			if b, err := os.ReadFile(filepath.Join(dir, NewCertsDir, e.Name())); err != nil || strings.Contains(string(b), "PRIVATE KEY") {
				t.Errorf("%s: %v, want no private key", e.Name(), err)
			}
		}
		slices.Sort(want)
		if !slices.Equal(names, want) {
			t.Errorf("%s of %s holds %v, want %v", NewCertsDir, dir, names, want)
		}
	}
	if ids := simpleca.CAIDs(caDir); !slices.Equal(ids, []string{"", "servers"}) {
		t.Errorf("CAs %q, want the root CA and servers", ids)
	}

	// openssl ca writes its certificate there too, and makes no use of the CA directory for it.
	if err := os.RemoveAll(filepath.Join(issuingDir, NewCertsDir)); err != nil {
		t.Fatal(err)
	}
	conf, err := WriteOpenSSLConf(issuingDir)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "openssl_cert.pem")
	if b, err := exec.Command("openssl", "ca", "-batch", "-config", conf, "-in", writeTestCSR(t), "-out", out).CombinedOutput(); err != nil {
		t.Fatalf("openssl ca: %v\n%s", err, b)
	}
	crt, err := simpleca.LoadCert(out)
	if err != nil {
		t.Fatal(err)
	}
	if !simpleca.FileExists(filepath.Join(issuingDir, NewCertsDir, SerialHex(crt.SerialNumber)+".pem")) {
		t.Errorf("openssl ca wrote no %s.pem to %s", SerialHex(crt.SerialNumber), NewCertsDir)
	}
}

// writeTestCSR writes a certificate signing request of api.example.com and returns its path.
func writeTestCSR(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.csr")
	if out, err := exec.Command("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
		"-keyout", os.DevNull, "-subj", "/CN=api.example.com", "-out", path).CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v\n%s", err, out)
	}
	return path
}
