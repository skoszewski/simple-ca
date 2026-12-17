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
	"errors"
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
	"github.com/skoszewski/simple-storage"
	"github.com/skoszewski/simple-storage/files/localfs"
)

func TestConcurrentCRLs(t *testing.T) {
	caDir := t.TempDir()
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	crlPath, numberPath := filepath.Join(caDir, "crl.pem"), filepath.Join(caDir, CRLDatabaseFile)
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
	// The CA has made CRL 1, so the next number is 2.
	readCRL := func() int64 {
		b, err := os.ReadFile(crlPath)
		// Windows refuses to open a file in the moment another process replaces it.
		for try := 0; err != nil && runtime.GOOS == "windows" && try < 1000; try++ {
			time.Sleep(time.Millisecond)
			b, err = os.ReadFile(crlPath)
		}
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
	if crls, err := LoadCRLDatabase(caDir); err != nil || len(crls.CRLs) != runs+1 || crls.Next().Int64() != runs+2 {
		t.Errorf("%s: %+v, %v, want %d CRLs and the next number %d", CRLDatabaseFile, crls, err, runs+1, runs+2)
	} else {
		for i, c := range crls.CRLs {
			if c.Number.Int64() != int64(i+1) {
				t.Errorf("CRL %d recorded with the number %d", i+1, c.Number)
			}
		}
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

	// The certificate database is read as it was committed, also while a writer holds its lock;
	// a CRL is made while no other holds the lock of crl.pem.
	savedFS, opts := simpleca.FS, simpleca.FileOptions
	opts.LockTimeout = 100 * time.Millisecond
	simpleca.FS = localfs.NewOS(opts)
	defer func() { simpleca.FS = savedFS }()
	held, err := simpleca.FS.OpenFile(filepath.Join(caDir, DatabaseFile), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := MakeCRL(caDir, 30); err != nil {
		t.Errorf("MakeCRL while %s is locked: %v", DatabaseFile, err)
	}
	if err := held.Discard(); err != nil {
		t.Fatal(err)
	}
	if held, err = simpleca.FS.OpenFile(filepath.Join(caDir, "crl.pem"), os.O_RDWR, 0); err != nil {
		t.Fatal(err)
	}
	defer held.Discard()
	if err := MakeCRL(caDir, 30); err == nil || !strings.Contains(err.Error(), "held by process") {
		t.Errorf("MakeCRL while crl.pem is locked: %v, want a lock error", err)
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
	// A link at a DER file, to a PEM file of the CA or to a file elsewhere, stops the CRL before
	// anything is written.
	published := filepath.Join(publishDir, "crl.crl")
	if err := os.Rename(derCRL, published); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ path, target string }{
		{derCert, "ca_cert.pem"},
		{derCRL, published},
		{derCRL, "crl.pem"},
	} {
		link(tt.target, tt.path)
		before := map[string][]byte{}
		for _, name := range []string{"crl.pem", "crl-db.json", "ca_cert.pem"} {
			b, err := os.ReadFile(filepath.Join(caDir, name))
			if err != nil {
				t.Fatal(err)
			}
			before[name] = b
		}
		if err := MakeCRL(caDir, 30); !errors.Is(err, storage.ErrSymlink) || !strings.Contains(err.Error(), tt.path) {
			t.Errorf("MakeCRL with %s linked to %s: %v, want ErrSymlink naming it", tt.path, tt.target, err)
		}
		for name, b := range before {
			if after, _ := os.ReadFile(filepath.Join(caDir, name)); !bytes.Equal(after, b) {
				t.Errorf("%s changed by the refused CRL", name)
			}
		}
		if info, err := os.Lstat(tt.path); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link %s: %v, %v, want it kept", tt.path, info, err)
		}
		// With the link replaced by a file the CRL is made again.
		if err := os.Remove(tt.path); err != nil {
			t.Fatal(err)
		}
		if err := MakeCRL(caDir, 30); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(derCRL); err != nil {
		t.Fatal(err)
	} else if _, err := x509.ParseRevocationList(b); err != nil {
		t.Errorf("crl.crl is not a DER CRL: %v", err)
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
		crt, err := MakeCert("web.example.com", nil, issuingDir, dir, "server", 30, nil, nil, "", "")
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
		if err := StoreCert(issuingDir, filepath.Join(issuingDir, "api_cert.pem"), crt, "api-token"); err != nil {
			t.Fatal(err)
		}
		issued = append(issued, crt)
	}
	if db, err := LoadDatabase(issuingDir); err != nil || db.Find(SerialHex(issued[0].SerialNumber)).Token != "" ||
		db.Find(SerialHex(issued[2].SerialNumber)).Token != "api-token" {
		t.Errorf("the tokens of the records: %v, want none for MakeCert and api-token for StoreCert", err)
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
