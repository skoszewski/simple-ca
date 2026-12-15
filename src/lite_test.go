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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

// randomParts are the parts of the output and of the files that differ from one run to another,
// with what stands for each of them.
var randomParts = []struct {
	re   *regexp.Regexp
	with string
}{
	// A key hash comes first, before the serial.
	{regexp.MustCompile(`\b[0-9a-f]{64}\b`), "KEYHASH"},
	{regexp.MustCompile(`\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?( UTC|Z)?`), "DATE"},
	{regexp.MustCompile(`\b\d{12}Z`), "DATE"},
	{regexp.MustCompile(`([0-9A-F]{2}:){15,}[0-9A-F]{2}`), "FINGERPRINT"},
	{regexp.MustCompile(`[0-9A-F]{14,}`), "SERIAL"},
	// cert list pads a serial number shorter than the others.
	{regexp.MustCompile(`SERIAL +`), "SERIAL "},
	{regexp.MustCompile(`simple-ca-lite`), "simple-ca"},
}

// normalize returns text with the random parts, and the directory work of its run, replaced.
func normalize(text, work string) string {
	text = strings.ReplaceAll(text, strings.ReplaceAll(work, `\`, `\\`), "WORK")
	text = strings.ReplaceAll(text, work, "WORK")
	for _, p := range randomParts {
		text = p.re.ReplaceAllString(text, p.with)
	}
	return text
}

// describeFile returns what has to be the same in the file path of two runs: the properties of a
// certificate or a CRL, the PEM type of a key, the text of a text file, and nothing for the rest.
func describeFile(t *testing.T, path, work string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	switch filepath.Ext(path) {
	case ".crt", ".crl", ".pfx", ".lock":
		return ""
	}
	block, _ := pem.Decode(b)
	switch {
	case block == nil:
		return normalize(string(b), work)
	case block.Type == "CERTIFICATE":
		var text strings.Builder
		for rest := b; ; {
			if block, rest = pem.Decode(rest); block == nil {
				return text.String()
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			var extensions []string
			for _, e := range c.Extensions {
				extensions = append(extensions, fmt.Sprintf("%v critical=%v", e.Id, e.Critical))
			}
			fmt.Fprintf(&text, "subject=%s issuer=%s days=%.0f ca=%v pathlen=%d usage=%d eku=%v dns=%q ip=%v email=%q "+
				"aia=%q cdp=%q key=%v signature=%v extensions=%q\n", c.Subject, c.Issuer,
				math.Round(c.NotAfter.Sub(c.NotBefore).Hours()/24), c.IsCA, c.MaxPathLen, c.KeyUsage, c.ExtKeyUsage,
				c.DNSNames, c.IPAddresses, c.EmailAddresses, c.IssuingCertificateURL, c.CRLDistributionPoints,
				c.PublicKeyAlgorithm, c.SignatureAlgorithm, extensions)
		}
	case block.Type == "X509 CRL":
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var reasons []int
		for _, e := range crl.RevokedCertificateEntries {
			reasons = append(reasons, e.ReasonCode)
		}
		return fmt.Sprintf("issuer=%s number=%v days=%.0f reasons=%v\n", crl.Issuer, crl.Number,
			math.Round(crl.NextUpdate.Sub(crl.ThisUpdate).Hours()/24), reasons)
	}
	return block.Type + "\n"
}

// snapshot describes every file of the CA directory in work with its mode, in an order that does
// not depend on the serial numbers in the names.
func snapshot(t *testing.T, work string) string {
	t.Helper()
	var files []string
	root := filepath.Join(work, "ca")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		name, err := filepath.Rel(work, path)
		if err != nil {
			return err
		}
		content := ""
		if !d.IsDir() {
			content = describeFile(t, path, work)
		}
		files = append(files, fmt.Sprintf("== %v %s\n%s", info.Mode(), normalize(filepath.ToSlash(name), work), content))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	return strings.Join(files, "")
}

// TestLiteParity runs the certificate commands with simple-ca and with simple-ca-lite, each on a
// CA of its own, and compares after every command its output, its exit status and the files of the
// CA, audit.log among them.
func TestLiteParity(t *testing.T) {
	lite := filepath.Join(t.TempDir(), "simple-ca-lite")
	if runtime.GOOS == "windows" {
		lite += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", lite, "./cmd/simple-ca-lite").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	full, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// The requests of a server and of the CA of another authority are the same for both programs.
	requests := map[string][]byte{}
	for file, cn := range map[string]string{"api.example.com.csr": "api.example.com", "external.csr": "External CA"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
		if err != nil {
			t.Fatal(err)
		}
		requests[file] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	}
	var works [2]string
	for i := range works {
		if works[i], err = filepath.EvalSymlinks(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(works[i], "ca"), 0o755); err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{"ca/simple-ca.json": []byte(`{"days": {"cert": 40, "crl": 7}, "audit": {"file": "records.log"},
			"context": {"values": {"days": ["30"]}}}`)}
		maps.Copy(files, requests)
		for file, data := range files {
			if err := os.WriteFile(filepath.Join(works[i], file), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// No setting of the machine running the test reaches the programs.
	env := slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "SIMPLE_CA_") })
	env = append(env, "SIMPLE_CA_PRIVATE_GROUP_WRITE=1")

	// A step with refused set is one both programs have to fail with.
	type step struct {
		line, input, password string
		refused               bool
	}
	steps := []step{
		{line: "ca create --ca-dir ca --key-type ec --days 3650 --ca-url http://pki.example.com Root"},
		{line: "ca create --ca-dir ca --issuing-ca servers --key-type ec --days 365 Servers"},
		{line: "ca create --ca-dir ca --key-type ec Root", refused: true},
		{line: "cert create --ca-dir ca/servers --key-type ec web.example.com 192.0.2.1"},
		{line: "cert create --ca-dir ca/servers --key-type ec --type user alice@example.com"},
		{line: "cert sign --ca-dir ca/servers api.example.com.csr", input: "y\n"},
		{line: "cert pfx --ca-dir ca/servers --password secret ca/servers/web_cert.pem"},
		{line: "cert revoke --ca-dir ca/servers --reason superseded ca/servers/web_cert.pem"},
		{line: "crl create --ca-dir ca/servers"},
		{line: "crl create --all --ca-dir ca"},
		{line: "cert list --ca-dir ca/servers"},
		{line: "cert show ca/servers/alice_cert.pem"},
		{line: "cert show --ca-dir ca/servers alice"},
		{line: "cert show --ca-dir ca/servers web_cert.pem"},
		{line: "cert pfx --ca-dir ca/servers --password secret --force alice"},
		{line: "cert show --ca-dir ca/servers nosuch", refused: true},
		{line: "ca show --ca-dir ca/servers"},
		{line: "ca create --recreate --ca-dir ca --days 3650 --path-length 2", input: "n\n", refused: true},
		{line: "ca create --recreate --ca-dir ca --days 3650 --path-length 2 --yes"},
		{line: "ca create --recreate --ca-dir ca --issuing-ca servers --days 365 --yes"},
		{line: "ca create --ca-dir ca --issuing-ca partners --path-length 1 --key-type ec Partners"},
		{line: "ca create --csr external.csr --ca-dir ca/partners --issuing-ca external --days 20 --yes"},
		{line: "ca create --csr external.csr --ca-dir ca/partners --issuing-ca external --days 20 --yes --force"},
		{line: "ca show --ca-dir ca/external"},
		{line: "cert list --ca-dir ca/external", refused: true},
		{line: "crl create --ca-dir ca/external", refused: true},
		{line: "cert revoke --ca-dir ca/partners ca/external/ca_cert.pem"},
		{line: "ca create --ca-dir ca --issuing-ca servers --key-type ec --days 365 --force Servers"},
		{line: "ca create --ca-dir ca --issuing-ca pq --key-type mldsa65 --days 365 PQ"},
		{line: "cert create --ca-dir ca/pq pq.example.com"},
		{line: "cert create --ca-dir ca/pq --key-type ec mixed.example.com"},
		{line: "cert pfx --ca-dir ca/pq --password secret ca/pq/pq_cert.pem"},
		{line: "cert revoke --ca-dir ca/pq mixed"},
		{line: "crl create --ca-dir ca/pq"},
		{line: "ca show --ca-dir ca/pq"},
		{line: "ca create --csr external.csr --ca-dir ca/partners --issuing-ca outside --key-type mldsa65 --days 20 --yes",
			refused: true},
		{line: "key encrypt --all --ca-dir ca", password: "key-secret"},
		{line: "cert create --ca-dir ca/pq locked-pq.example.com", password: "key-secret"},
		{line: "cert create --ca-dir ca/servers --key-type ec locked.example.com", password: "key-secret"},
		{line: "key decrypt --all --ca-dir ca", password: "key-secret"},
	}

	// Every certificate command has a step.
	for _, group := range cli.CertGroups() {
		for _, command := range group.Sub {
			if !slices.ContainsFunc(steps, func(s step) bool {
				return strings.HasPrefix(s.line+" ", group.Name+" "+command.Name+" ")
			}) {
				t.Errorf("no step runs %s %s", group.Name, command.Name)
			}
		}
	}

	for _, step := range steps {
		var results [2]string
		for i, program := range []string{full, lite} {
			cmd := exec.Command(program, strings.Fields(step.line)...)
			cmd.Dir = works[i]
			cmd.Env = append(slices.Clone(env), "SIMPLE_CA_KEY_PASSWORD="+step.password)
			if program == full {
				cmd.Env = append(cmd.Env, "SIMPLE_CA_TEST_MAIN=1")
			}
			cmd.Stdin = strings.NewReader(step.input)
			out, err := cmd.CombinedOutput()
			status := 0
			var exit *exec.ExitError
			switch {
			case errors.As(err, &exit):
				status = exit.ExitCode()
			case err != nil:
				t.Fatalf("%s %s: %v", program, step.line, err)
			}
			if (status != 0) != step.refused {
				t.Fatalf("%s %s: status %d\n%s", program, step.line, status, out)
			}
			results[i] = fmt.Sprintf("status %d\n%s%s", status, normalize(string(out), works[i]), snapshot(t, works[i]))
		}
		if results[0] != results[1] {
			a, b := strings.Split(results[0], "\n"), strings.Split(results[1], "\n")
			n := 0
			for n < len(a) && n < len(b) && a[n] == b[n] {
				n++
			}
			t.Fatalf("%s differs from line %d:\nsimple-ca:\n%s\nsimple-ca-lite:\n%s", step.line, n+1,
				strings.Join(a[n:min(n+5, len(a))], "\n"), strings.Join(b[n:min(n+5, len(b))], "\n"))
		}
	}
	if records, err := os.ReadFile(filepath.Join(works[0], "ca", "records.log")); err != nil ||
		!strings.Contains(string(records), "subject=PQ days=365 key_type=mldsa65") {
		t.Errorf("audit log: %v, want the key type mldsa65 of ca create of PQ", err)
	}
}
