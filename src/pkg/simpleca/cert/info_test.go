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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteCertFieldsEscapes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: "evil\nSubject:\t/CN=forged \x1b[31m"},
		EmailAddresses: []string{"a\nEmail address:\tforged@example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	WriteCertFields(&b, cert, time.Now())
	out := b.String()
	for _, want := range []string{
		"Subject:\t/CN=evil\\nSubject:\\t/CN=forged \\x1b[31m\n",
		"Issuer:\t/CN=evil\\nSubject:\\t/CN=forged \\x1b[31m\n",
		"Email address:\ta\\nEmail address:\\tforged@example.com\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fields:\n%s\nwant %q", out, want)
		}
	}
	if strings.Count(out, "Subject:\t") != 1 || strings.Count(out, "Email address:\t") != 1 || strings.Contains(out, "\x1b") {
		t.Errorf("fields:\n%s\nwant no line forged by the subject or the email address", out)
	}
}

func TestFindCert(t *testing.T) {
	caDir := t.TempDir()
	servers := filepath.Join(caDir, "servers")
	if err := MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if err := MakeCA(caDir, "Servers CA", 0, "servers", "", "ec"); err != nil {
		t.Fatal(err)
	}
	web, err := MakeCert("web.example.com", nil, servers, "", "server", 365, nil, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	away, err := MakeCert("away.example.com", nil, servers, t.TempDir(), "server", 365, nil, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	webPath := filepath.Join(servers, "web_cert.pem")
	awaySerial := SerialHex(away.SerialNumber)
	for _, c := range []struct {
		sel, want string
	}{
		{webPath, webPath},
		{"web_cert.pem", webPath},
		{"ca_cert.pem", filepath.Join(servers, "ca_cert.pem")},
		{"web", webPath},
		{" web ", webPath},
		{SerialHex(web.SerialNumber), webPath},
		{strings.ToLower(SerialHex(web.SerialNumber)), webPath},
		{awaySerial, filepath.Join(servers, NewCertsDir, awaySerial+".pem")},
		{"ca", ""},
		{"nosuch", ""},
		{"", ""},
	} {
		got, err := FindCert(servers, c.sel)
		if c.want == "" {
			if err == nil {
				t.Errorf("FindCert(%q) = %q, want an error", c.sel, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("FindCert(%q) = %q, %v; want %q", c.sel, got, err, c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(servers, NewCertsDir, awaySerial+".pem")); err != nil {
		t.Fatalf("no newcerts copy of a certificate written elsewhere: %v", err)
	}
}
