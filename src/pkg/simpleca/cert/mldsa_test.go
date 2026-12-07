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
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"software.sslmate.com/src/go-pkcs12"
)

func TestMLDSAHierarchies(t *testing.T) {
	algorithms := map[string]x509.PublicKeyAlgorithm{"rsa": x509.RSA, "ec": x509.ECDSA, "mldsa65": x509.MLDSA}
	serverUsages := map[string]x509.KeyUsage{"rsa": x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		"ec": x509.KeyUsageDigitalSignature, "mldsa65": x509.KeyUsageDigitalSignature}
	for _, c := range []struct{ root, issuing, leaf string }{
		{"mldsa65", "mldsa65", ""},
		{"mldsa65", "ec", "mldsa65"},
		{"ec", "mldsa65", ""},
		{"rsa", "mldsa65", "ec"},
	} {
		name := c.root + "-" + c.issuing
		caDir := t.TempDir()
		if err := MakeCA(caDir, "Root CA", 3650, "", "", c.root); err != nil {
			t.Fatalf("%s: root CA: %v", name, err)
		}
		if err := MakeCA(caDir, "Issuing CA", 0, "issuing", "", c.issuing); err != nil {
			t.Fatalf("%s: issuing CA: %v", name, err)
		}
		issuingDir := filepath.Join(caDir, "issuing")
		root, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		issuing, err := simpleca.LoadCert(filepath.Join(issuingDir, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if issuing.PublicKeyAlgorithm != algorithms[c.issuing] || issuing.SignatureAlgorithm != root.SignatureAlgorithm ||
			issuing.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || issuing.CheckSignatureFrom(root) != nil {
			t.Errorf("%s: issuing CA with key %v, signature %v, key usage %b, want key %v signed as the root %v",
				name, issuing.PublicKeyAlgorithm, issuing.SignatureAlgorithm, issuing.KeyUsage, algorithms[c.issuing], root.SignatureAlgorithm)
		}
		if c.root == "mldsa65" && (root.SignatureAlgorithm != x509.MLDSA65 || KeyOf(root).String() != "ML-DSA-65") {
			t.Errorf("%s: root CA signed with %v, key %s, want ML-DSA-65", name, root.SignatureAlgorithm, KeyOf(root))
		}

		leafType := c.leaf
		if leafType == "" {
			leafType = c.issuing
		}
		leaf, err := MakeCert("web.example.com", nil, issuingDir, "", "server", 365, nil, nil, c.leaf)
		if err != nil {
			t.Fatalf("%s: leaf: %v", name, err)
		}
		if leaf.PublicKeyAlgorithm != algorithms[leafType] || leaf.KeyUsage != serverUsages[leafType] ||
			leaf.CheckSignatureFrom(issuing) != nil {
			t.Errorf("%s: leaf with key %v, key usage %b, want key %v with %b", name, leaf.PublicKeyAlgorithm, leaf.KeyUsage,
				algorithms[leafType], serverUsages[leafType])
		}
		leafPath := filepath.Join(issuingDir, "web_cert.pem")
		if out, err := exec.Command("openssl", "verify", "-x509_strict", "-CAfile", filepath.Join(caDir, "ca_cert.pem"),
			"-untrusted", filepath.Join(issuingDir, "ca_cert.pem"), leafPath).CombinedOutput(); err != nil {
			t.Errorf("%s: openssl verify: %v\n%s", name, err, out)
		}

		bundle, err := EncodePFX(leafPath, issuingDir, "secret")
		if err != nil {
			t.Fatalf("%s: PKCS#12: %v", name, err)
		}
		if _, pfxCert, chain, err := pkcs12.DecodeChain(bundle, "secret"); err != nil || !pfxCert.Equal(leaf) || len(chain) != 2 {
			t.Errorf("%s: PKCS#12 decoded: %v, want the leaf and the chain", name, err)
		}
		pfxPath := filepath.Join(t.TempDir(), "web.pfx")
		if err := os.WriteFile(pfxPath, bundle, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("openssl", "pkcs12", "-in", pfxPath, "-passin", "pass:secret", "-nodes").CombinedOutput(); err != nil ||
			!strings.Contains(string(out), "BEGIN PRIVATE KEY") {
			t.Errorf("%s: openssl pkcs12: %v\n%s", name, err, out)
		}

		if err := RevokeCert(leafPath, issuingDir, ""); err != nil {
			t.Fatalf("%s: revoke: %v", name, err)
		}
		if err := MakeCRL(issuingDir, 30); err != nil {
			t.Fatalf("%s: CRL: %v", name, err)
		}
		crlPEM, err := os.ReadFile(filepath.Join(issuingDir, "crl.pem"))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(crlPEM)
		if block == nil {
			t.Fatalf("%s: no PEM block in crl.pem", name)
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil || crl.CheckSignatureFrom(issuing) != nil || len(crl.RevokedCertificateEntries) != 1 {
			t.Errorf("%s: CRL: %v, want one entry signed by the issuing CA", name, err)
		}
		if out, err := exec.Command("openssl", "crl", "-in", filepath.Join(issuingDir, "crl.pem"), "-noout", "-verify",
			"-CAfile", filepath.Join(issuingDir, "ca_cert.pem")).CombinedOutput(); err != nil {
			t.Errorf("%s: openssl crl -verify: %v\n%s", name, err, out)
		}

		if c.root == "mldsa65" {
			recreated, err := RecreateCA(caDir, 3650, -1, "")
			if err != nil || recreated.SignatureAlgorithm != x509.MLDSA65 || recreated.CheckSignatureFrom(recreated) != nil ||
				!recreated.PublicKey.(*mldsa.PublicKey).Equal(root.PublicKey) {
				t.Errorf("%s: recreated root CA: %v, want one self-signed with the ML-DSA-65 key it has", name, err)
			}
		}
		if c.issuing == "ec" {
			if err := CreateCA(caDir, "Issuing CA", 0, "issuing", "", "mldsa65", -1, true); err != nil {
				t.Fatalf("%s: issuing CA replaced: %v", name, err)
			}
			if replaced, err := simpleca.LoadCert(filepath.Join(issuingDir, "ca_cert.pem")); err != nil ||
				replaced.PublicKeyAlgorithm != x509.MLDSA || replaced.Equal(issuing) {
				t.Errorf("%s: replaced issuing CA: %v, want a new ML-DSA-65 CA", name, err)
			}
			continue
		}
		if c.issuing != "mldsa65" {
			continue
		}
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		csrPath := filepath.Join(t.TempDir(), "ossl.csr")
		if err := os.WriteFile(csrPath, testCSR(t, "ossl.example.com", key), 0o644); err != nil {
			t.Fatal(err)
		}
		conf, err := WriteOpenSSLConf(issuingDir)
		if err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "ossl_cert.pem")
		if b, err := exec.Command("openssl", "ca", "-batch", "-config", conf, "-in", csrPath, "-out", out).CombinedOutput(); err != nil {
			t.Fatalf("%s: openssl ca: %v\n%s", name, err, b)
		}
		if crt, err := simpleca.LoadCert(out); err != nil || crt.SignatureAlgorithm != x509.MLDSA65 || crt.CheckSignatureFrom(issuing) != nil {
			t.Errorf("%s: certificate of openssl ca: %v, want one signed with ML-DSA-65 by the issuing CA", name, err)
		}
	}
}
