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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

// testCSR returns a PEM certificate signing request of the common name cn signed by key.
func testCSR(t *testing.T, cn string, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatalf("CSR of %s: %v", cn, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestLeafKeyUsageOfSignatureKeys(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []struct {
		name      string
		key       crypto.Signer
		algorithm x509.PublicKeyAlgorithm
		openssl   string
	}{
		{"mldsa", mldsaKey, x509.MLDSA, "ML-DSA-65"},
		{"ed25519", edKey, x509.Ed25519, "ED25519"},
	}

	for _, caKeyType := range []string{"rsa", "ec"} {
		caDir := t.TempDir()
		if err := MakeCA(caDir, "Test CA", 3650, "", "", caKeyType); err != nil {
			t.Fatalf("makeCA %s: %v", caKeyType, err)
		}
		caCert, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			for _, c := range []struct {
				certType string
				kus      []string
				want     x509.KeyUsage
			}{
				{"server", nil, x509.KeyUsageDigitalSignature},
				{"user", nil, x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment},
				{"none", []string{"digitalSignature", "keyAgreement"}, x509.KeyUsageDigitalSignature},
			} {
				name := k.name + "-" + c.certType + "-" + caKeyType
				crt, err := RequestCert(caDir, testCSR(t, name+".example.com", k.key), c.certType, 30, nil, c.kus)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if crt.KeyUsage != c.want || crt.PublicKeyAlgorithm != k.algorithm ||
					crt.SignatureAlgorithm != caCert.SignatureAlgorithm {
					t.Errorf("%s: key usage %b, key %v, signature %v; want %b, %v, %v", name, crt.KeyUsage,
						crt.PublicKeyAlgorithm, crt.SignatureAlgorithm, c.want, k.algorithm, caCert.SignatureAlgorithm)
				}
				if err := crt.CheckSignatureFrom(caCert); err != nil {
					t.Errorf("%s: %v", name, err)
				}
				if c.certType != "server" {
					continue
				}
				certPath := filepath.Join(t.TempDir(), name+".pem")
				if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Raw}), 0o644); err != nil {
					t.Fatal(err)
				}
				verifyCert(t, filepath.Join(caDir, "ca_bundle.pem"), certPath)
				out, err := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-text").CombinedOutput()
				if err != nil {
					t.Fatalf("openssl x509 %s: %v\n%s", name, err, out)
				}
				text := string(out)
				if !strings.Contains(text, k.openssl) || !strings.Contains(text, "Digital Signature") ||
					strings.Contains(text, "Key Encipherment") || strings.Contains(text, "Key Agreement") {
					t.Errorf("openssl x509 %s, want a %s key with Digital Signature alone:\n%s", name, k.openssl, text)
				}
			}
			if _, err := RequestCert(caDir, testCSR(t, "wrap.example.com", k.key), "none", 30, nil, []string{"keyEncipherment"}); err == nil ||
				!strings.Contains(err.Error(), "no key usage") {
				t.Errorf("%s under %s with keyEncipherment alone: %v, want an error", k.name, caKeyType, err)
			}
		}

		crt, err := RequestCert(caDir, testCSR(t, "ec.example.com", ecKey), "none", 30, nil, []string{"digitalSignature", "keyAgreement", "keyEncipherment"})
		if err != nil {
			t.Fatal(err)
		}
		if want := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement; crt.KeyUsage != want {
			t.Errorf("EC key under %s: key usage %b, want %b", caKeyType, crt.KeyUsage, want)
		}
	}
}
