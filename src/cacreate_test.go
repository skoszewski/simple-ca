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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

// TestSubordinateAuthority hands a CA to an authority keeping its own key, under a root CA that
// had no room for one: the root certificate is re-created with its key and a longer path length,
// the certificates issued before still verify, and the new CA is only shown and published.
func TestSubordinateAuthority(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	t.Setenv("SIMPLE_CA_DIR", "")
	root := t.TempDir()
	docker, partners, k8s := filepath.Join(root, "docker"), filepath.Join(root, "partners"), filepath.Join(root, "k8s")
	work := t.TempDir()

	must := func(args ...string) {
		t.Helper()
		if err := run(args); err != nil {
			t.Fatalf("run %q: %v", args, err)
		}
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if err := run(args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("run %q: %v, want %q", args, err, want)
		}
	}
	load := func(path string) *x509.Certificate {
		t.Helper()
		crt, err := simpleca.LoadCert(path)
		if err != nil {
			t.Fatal(err)
		}
		return crt
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// verify checks leaf against the root certificate in anchor through the intermediates.
	verify := func(anchor, leaf string, intermediates ...string) error {
		t.Helper()
		var chain []byte
		for _, path := range intermediates {
			chain = append(chain, read(path)...)
		}
		untrusted := filepath.Join(work, "untrusted.pem")
		if err := os.WriteFile(untrusted, chain, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("openssl", "verify", "-x509_strict", "-CAfile", anchor, "-untrusted", untrusted,
			leaf).CombinedOutput()
		if err != nil {
			t.Logf("openssl verify %s: %s", leaf, out)
		}
		return err
	}

	must("ca", "create", "--ca-dir", root, "--key-type", "ec", "Test Root CA")
	must("ca", "create", "--ca-dir", root, "--issuing-ca", "docker", "--key-type", "ec", "Docker CA")
	must("cert", "create", "--ca-dir", docker, "docker-client")
	client := filepath.Join(docker, "docker-client_cert.pem")
	refused("path length 2", "ca", "create", "--ca-dir", root, "--issuing-ca", "partners", "--path-length", "1",
		"Partners CA")

	rootCertPath := filepath.Join(root, "ca_cert.pem")
	old, oldKey := load(rootCertPath), read(filepath.Join(root, "ca_key.pem"))
	oldPEM := read(rootCertPath)

	// The question answered no, or not at all, changes nothing.
	input := cli.Input
	t.Cleanup(func() { cli.Input = input })
	cli.Input = strings.NewReader("n\n")
	refused("was not signed", "ca", "create", "--recreate", "--ca-dir", root, "--path-length", "2")
	if !bytes.Equal(read(rootCertPath), oldPEM) {
		t.Fatal("the root certificate changed without confirmation")
	}
	backup := filepath.Join(root, cert.SerialHex(old.SerialNumber)+"-ca_cert.pem")
	if simpleca.FileExists(backup) {
		t.Fatal("a copy was made without confirmation")
	}

	refused("not given together", "ca", "create", "--recreate", "--csr", "x.csr", "--ca-dir", root)
	refused("--force", "ca", "create", "--recreate", "--force", "--ca-dir", root)
	refused("--yes needs", "ca", "create", "--yes", "--ca-dir", root, "Test Root CA")
	refused("needs --issuing-ca", "ca", "create", "--csr", "x.csr", "--ca-dir", root)
	refused("neither", "ca", "create", "--csr", "x.csr", "--issuing-ca", "k8s", "--write-conf", "--ca-dir", root)
	refused("keeps the subject", "ca", "create", "--recreate", "--ca-dir", root, "Other CA")
	refused("not the type", "ca", "create", "--recreate", "--key-type", "rsa", "--ca-dir", root)
	refused("before the", "ca", "create", "--recreate", "--days", "1", "--ca-dir", root)

	cli.Input = strings.NewReader("y\n")
	must("ca", "create", "--recreate", "--ca-dir", root, "--path-length", "2", "Test Root CA")
	renewed := load(rootCertPath)
	switch {
	case renewed.MaxPathLen != 2:
		t.Fatalf("path length %d, want 2", renewed.MaxPathLen)
	case !bytes.Equal(renewed.RawSubject, old.RawSubject) || !bytes.Equal(renewed.SubjectKeyId, old.SubjectKeyId):
		t.Fatal("the subject or the subject key identifier changed")
	case renewed.SerialNumber.Cmp(old.SerialNumber) == 0:
		t.Fatal("the serial number is not new")
	case !bytes.Equal(read(filepath.Join(root, "ca_key.pem")), oldKey):
		t.Fatal("--recreate wrote the key")
	case !bytes.Equal(read(backup), oldPEM):
		t.Fatal("the copy is not the certificate replaced")
	case !bytes.Contains(read(filepath.Join(root, "ca_bundle.pem")), read(rootCertPath)):
		t.Fatal("ca_bundle.pem does not hold the new root certificate")
	case !bytes.Equal(read(filepath.Join(root, "ca_cert.crt")), renewed.Raw):
		t.Fatal("ca_cert.crt is not the new root certificate")
	}
	if err := verify(rootCertPath, client, filepath.Join(docker, "ca_cert.pem")); err != nil {
		t.Fatalf("a certificate issued before the new root certificate: %v", err)
	}
	for file := range cert.CertFiles(root) {
		if cert.BackupCertRE.MatchString(filepath.Base(file)) {
			t.Errorf("CertFiles lists the copy %s", file)
		}
	}

	must("ca", "create", "--ca-dir", root, "--issuing-ca", "partners", "--key-type", "ec", "--path-length", "1",
		"Partners CA")
	refused("too short", "ca", "create", "--recreate", "--yes", "--ca-dir", root, "--path-length", "1")

	// An issuing CA is re-created by the root CA, which records the new certificate.
	dockerOld := load(filepath.Join(docker, "ca_cert.pem"))
	must("ca", "create", "--recreate", "--yes", "--ca-dir", root, "--issuing-ca", "docker")
	dockerNew := load(filepath.Join(docker, "ca_cert.pem"))
	if dockerNew.SerialNumber.Cmp(dockerOld.SerialNumber) == 0 || !dockerNew.NotAfter.Equal(renewed.NotAfter) {
		t.Errorf("the new certificate of docker: serial %v, ends %v", dockerNew.SerialNumber, dockerNew.NotAfter)
	}
	if !strings.Contains(string(read(filepath.Join(root, "index.txt"))), cert.SerialHex(dockerNew.SerialNumber)) {
		t.Error("index.txt of the root CA does not record the new certificate of docker")
	}
	if err := verify(rootCertPath, client, filepath.Join(docker, "ca_cert.pem")); err != nil {
		t.Fatalf("a certificate issued before the new certificate of its CA: %v", err)
	}

	// The authority keeps its key and hands over a certificate signing request.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Kubernetes CA"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := filepath.Join(work, "k8s.csr")
	if err := os.WriteFile(csr, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("signs no CA", "ca", "create", "--csr", csr, "--yes", "--ca-dir", docker, "--issuing-ca", "k8s")
	refused("never writes over", "ca", "create", "--csr", csr, "--yes", "--force", "--ca-dir", partners,
		"--issuing-ca", "docker")
	must("ca", "create", "--csr", csr, "--yes", "--ca-dir", partners, "--issuing-ca", "k8s")
	k8sCertPath := filepath.Join(k8s, "ca_cert.pem")
	k8sCert := load(k8sCertPath)
	if k8sCert.Subject.CommonName != "Kubernetes CA" || !k8sCert.IsCA || k8sCert.MaxPathLen != 0 || !k8sCert.MaxPathLenZero {
		t.Fatalf("the certificate of k8s: %s, path length %d", k8sCert.Subject, k8sCert.MaxPathLen)
	}
	if simpleca.FileExists(filepath.Join(k8s, "ca_key.pem")) || simpleca.FileExists(filepath.Join(k8s, "index.txt")) {
		t.Fatal("--csr made a key or a database")
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "kubelet"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, k8sCert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(work, "kubelet_cert.pem")
	if err := os.WriteFile(leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	partnersCert := filepath.Join(partners, "ca_cert.pem")
	if err := verify(rootCertPath, leaf, partnersCert, k8sCertPath); err != nil {
		t.Fatalf("a certificate of the authority: %v", err)
	}
	if err := verify(backup, leaf, partnersCert, k8sCertPath); err == nil {
		t.Error("a certificate of the authority verifies against the former root certificate")
	}

	// A new certificate of the external CA needs --force and keeps a copy.
	refused("already exists", "ca", "create", "--csr", csr, "--yes", "--ca-dir", partners, "--issuing-ca", "k8s")
	must("ca", "create", "--csr", csr, "--yes", "--force", "--ca-dir", partners, "--issuing-ca", "k8s")
	if !simpleca.FileExists(filepath.Join(k8s, cert.SerialHex(k8sCert.SerialNumber)+"-ca_cert.pem")) {
		t.Error("no copy of the former certificate of k8s")
	}

	if ids := simpleca.CAIDs(root); slices.Contains(ids, "k8s") || !slices.Contains(ids, "partners") {
		t.Errorf("CAIDs = %q", ids)
	}
	const external = "holds the external CA"
	value := filepath.Join(work, "value")
	if err := os.WriteFile(value, []byte("value"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"cert", "create", "--ca-dir", k8s, "node"},
		{"cert", "revoke", "--ca-dir", k8s, client},
		{"crl", "create", "--ca-dir", k8s},
		{"key", "encrypt", "--ca-dir", k8s},
		{"ca", "create", "--recreate", "--yes", "--ca-dir", k8s},
		{"token", "create", "--ca-dir", k8s, "--domain", "example.com", "deploy"},
		{"token", "issue", "--ca-dir", k8s, "--token-type", "google", "deploy"},
		{"token", "list", "--ca-dir", k8s},
		{"token", "revoke", "--ca-dir", k8s, "deploy"},
		{"token", "renew", "--ca-dir", k8s, "deploy"},
		{"token", "purge", "--ca-dir", k8s},
		{"token", "jwks", "--ca-dir", k8s},
		{"secret", "create", "--ca-dir", k8s, "--file", value, "password"},
		{"secret", "list", "--ca-dir", k8s},
		{"secret", "revoke", "--ca-dir", k8s, "password"},
		{"cert", "list", "--ca-dir", k8s},
		{"crl", "create", "--all", "--ca-dir", k8s},
		{"key", "decrypt", "--all", "--ca-dir", k8s},
		{"audit", "list", "--ca-dir", k8s},
		{"database", "setup", "--ca-dir", k8s},
		{"serve", "--ca-dir", k8s},
		{"token", "describe", "--ca-dir", k8s, "--token-file", value},
		{"ca", "create", "--ca-dir", root, "--issuing-ca", "k8s", "--key-type", "ec", "New CA"},
		{"ca", "create", "--ca-dir", root, "--issuing-ca", "k8s", "--key-type", "ec", "--force", "New CA"},
		{"ca", "create", "--ca-dir", k8s, "--force", "New CA"},
		{"ca", "create", "--ca-dir", k8s, "--issuing-ca", "nested", "New CA"},
		{"ca", "create", "--csr", csr, "--yes", "--ca-dir", k8s, "--issuing-ca", "nested"},
	} {
		refused(external, args...)
	}
	must("ca", "show", "--ca-dir", k8s)
	must("cert", "show", k8sCertPath)
	// A CRL put in its directory is not published.
	if err := os.WriteFile(filepath.Join(k8s, "crl.pem"), read(filepath.Join(partners, "crl.pem")), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"tokens-db.json", "secrets-db.json"} {
		if simpleca.FileExists(filepath.Join(k8s, file)) {
			t.Errorf("%s was made for an external CA", file)
		}
	}

	server := httptest.NewServer(newServeMux(root, false, true))
	defer server.Close()
	client404 := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/k8s/ca_cert.pem", http.StatusOK},
		{"GET", "/k8s/ca_cert.crt", http.StatusOK},
		{"GET", "/k8s", http.StatusFound},
		{"GET", "/", http.StatusOK},
		{"GET", "/k8s/crl.pem", http.StatusNotFound},
		{"GET", "/k8s/crl.crl", http.StatusNotFound},
		{"GET", "/partners/crl.pem", http.StatusOK},
		{"GET", "/k8s/acme/directory", http.StatusNotFound},
		{"POST", "/k8s/api/sign", http.StatusNotFound},
		{"POST", "/k8s/api/sign-ca", http.StatusNotFound},
		{"POST", "/k8s/api/federation-token", http.StatusNotFound},
		{"GET", "/k8s/sign", http.StatusNotFound},
		{"GET", "/k8s/jwks.json", http.StatusNotFound},
	} {
		req, err := http.NewRequest(c.method, server.URL+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client404.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.status {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, resp.StatusCode, c.status)
		}
	}

	resp, err := client404.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Contains(page, []byte("External CA")) || bytes.Contains(page, []byte(`href="/k8s/crl`)) {
		t.Errorf("the index page of the external CA: %v", err)
	}

	// The signer revokes the certificate of the external CA.
	must("cert", "revoke", "--ca-dir", partners, k8sCertPath)
	must("crl", "create", "--ca-dir", partners)

	// --force replaces a CA with one of a new key, keeping copies of its files.
	partnersOld := load(partnersCert)
	partnersKey := read(filepath.Join(partners, "ca_key.pem"))
	refused("already exists", "ca", "create", "--ca-dir", root, "--issuing-ca", "partners", "--key-type", "ec",
		"Partners CA")
	must("ca", "create", "--ca-dir", root, "--issuing-ca", "partners", "--key-type", "ec", "--force", "Partners CA")
	prefix := filepath.Join(partners, cert.SerialHex(partnersOld.SerialNumber)+"-")
	if !bytes.Equal(read(prefix+"ca_key.pem"), partnersKey) ||
		bytes.Equal(read(filepath.Join(partners, "ca_key.pem")), partnersKey) {
		t.Error("--force did not replace the key, keeping a copy")
	}
	for _, file := range []string{"ca_cert.pem", "index.txt", "crlnumber", "crl.pem"} {
		if !simpleca.FileExists(prefix + file) {
			t.Errorf("--force kept no copy of %s", file)
		}
	}

	// --write-conf of a CA that exists writes openssl.cnf alone.
	before := read(rootCertPath)
	must("ca", "create", "--ca-dir", root, "--write-conf", "Test Root CA")
	if !simpleca.FileExists(filepath.Join(root, "openssl.cnf")) || !bytes.Equal(read(rootCertPath), before) {
		t.Error("--write-conf of an existing CA")
	}
}

// TestCAExistingFiles checks that each file ca create would write stops it, leaving it as it is.
func TestCAExistingFiles(t *testing.T) {
	t.Setenv("SIMPLE_CA_DIR", "")
	files := []string{"ca_cert.pem", "ca_key.pem", "ca_cert.crt", "index.txt", "index.txt.attr", "crlnumber", "crl.pem",
		"crl.crl"}
	for _, issuing := range []string{"", "sub"} {
		checked := files
		if issuing == "" {
			checked = append(slices.Clone(files), "ca_bundle.pem")
		}
		for _, file := range checked {
			root := t.TempDir()
			args := []string{"ca", "create", "--ca-dir", root, "--key-type", "ec", "New CA"}
			if issuing != "" {
				if err := run(args); err != nil {
					t.Fatal(err)
				}
				args = []string{"ca", "create", "--ca-dir", root, "--issuing-ca", issuing, "--key-type", "ec", "New CA"}
			}
			dir := filepath.Join(root, issuing)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, file)
			if err := os.WriteFile(path, []byte("kept"), 0o600); err != nil {
				t.Fatal(err)
			}
			// The certificate of the CA directory is read before the files are looked for.
			want := "already exists"
			if issuing == "" && file == "ca_cert.pem" {
				want = "no CERTIFICATE PEM block"
			}
			if err := run(args); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%q with %s: %v", args, file, err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != "kept" {
				t.Errorf("%q changed %s: %q, %v", args, file, b, err)
			}
			for _, other := range files {
				if other != file && simpleca.FileExists(filepath.Join(dir, other)) {
					t.Errorf("%q with %s wrote %s", args, file, other)
				}
			}
		}
	}
}
