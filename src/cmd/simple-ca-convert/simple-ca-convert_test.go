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
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// fixture is a root CA and its issuing CA servers in the layout of openssl ca: index.txt,
// index.txt.attr, crlnumber and openssl.cnf in place of the JSON files, with the databases the
// conversion has to give.
type fixture struct {
	root, servers string
	want          map[string]*cert.Database
	wantCRLs      map[string]*cert.CRLDatabase
}

// utcTime returns t as the UTCTime of index.txt.
func utcTime(t time.Time) string {
	return t.UTC().Format("060102150405Z")
}

// newFixture makes the fixture: in servers, certificates valid, expired (E), revoked for
// keyCompromise, superseded, no reason and keyTime of openssl ca, and the serial abc, of no file,
// expiring in 2051; a CRL of each CA, with crlnumber following it.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	t.Setenv("SIMPLE_CA_DIR", "")
	t.Setenv("SIMPLE_CA_KEY_PASSWORD", "")
	t.Setenv("SIMPLE_CA_KEY_PASSWORD_FILE", "")
	f := &fixture{root: t.TempDir(), want: map[string]*cert.Database{}, wantCRLs: map[string]*cert.CRLDatabase{}}
	f.servers = filepath.Join(f.root, "servers")
	if err := cert.MakeCA(f.root, "Root CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if err := cert.MakeCA(f.root, "Servers CA", 0, "servers", "", "ec"); err != nil {
		t.Fatal(err)
	}
	var issued []*x509.Certificate
	for i := range 6 {
		crt, err := cert.MakeCert(fmt.Sprintf("host%d.example.com", i), nil, f.servers, "", "server", 30, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		issued = append(issued, crt)
	}
	if err := cert.MakeCRL(f.servers, 30); err != nil {
		t.Fatal(err)
	}

	revoked := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	record := func(crt *x509.Certificate) *cert.Record {
		return cert.NewRecord(crt)
	}
	var lines []string
	want := &cert.Database{}
	for i, c := range []struct{ status, revocation, reason string }{
		{"V", "", ""},
		{"E", "", ""},
		{"R", ",keyCompromise", "keyCompromise"},
		{"R", ",Superseded", "superseded"},
		{"R", "", ""},
		{"R", ",keyTime,20260101000000Z", "keyCompromise"},
	} {
		crt := issued[i]
		r := record(crt)
		revocation := ""
		if c.status == "R" {
			revocation = utcTime(revoked) + c.revocation
			r.Status, r.Revoked, r.Reason = "revoked", revoked, c.reason
		}
		lines = append(lines, strings.Join([]string{c.status, utcTime(crt.NotAfter), revocation, cert.SerialHex(crt.SerialNumber),
			"unknown", cert.NameString(crt.Subject)}, "\t"))
		want.Certificates = append(want.Certificates, r)
	}
	lines = append(lines, "V\t20510101000000Z\t\tabc\tunknown\t/CN=gone.example.com")
	want.Certificates = append(want.Certificates, &cert.Record{Serial: "0ABC", Status: "valid",
		Expires: time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC), Subject: "/CN=gone.example.com"})
	f.want[f.servers] = want

	serversCert, err := simpleca.LoadCert(filepath.Join(f.servers, "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	f.want[f.root] = &cert.Database{Certificates: []*cert.Record{record(serversCert)}}
	rootLines := []string{strings.Join([]string{"V", utcTime(serversCert.NotAfter), "", cert.SerialHex(serversCert.SerialNumber),
		"unknown", cert.NameString(serversCert.Subject)}, "\t")}

	for dir, index := range map[string][]string{f.root: rootLines, f.servers: lines} {
		crls, err := cert.LoadCRLDatabase(dir)
		if err != nil {
			t.Fatal(err)
		}
		last := crls.CRLs[len(crls.CRLs)-1]
		f.wantCRLs[dir] = &cert.CRLDatabase{CRLs: []*cert.CRLRecord{last}}
		for _, name := range []string{cert.DatabaseFile, cert.CRLDatabaseFile} {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		for name, content := range map[string]string{
			indexFile:     strings.Join(index, "\n") + "\n",
			indexAttrFile: "unique_subject = no\n",
			crlNumberFile: cert.SerialHex(new(big.Int).Add(last.Number, big.NewInt(1))) + "\n",
			opensslConf:   "[ simple_ca ]\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return f
}

// jsonOf returns v as the JSON files are written.
func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// convert runs simple-ca-convert with --yes and args, with a stdin that is not a terminal, and
// returns its output.
func convert(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(append([]string{"--yes"}, args...), strings.NewReader(""), &out, io.Discard)
	return out.String(), err
}

func TestConvert(t *testing.T) {
	f := newFixture(t)
	out, err := convert(t, "--ca-dir", f.servers)
	if err != nil {
		t.Fatalf("convert: %v\n%s", err, out)
	}
	for _, want := range []string{f.servers + ": 7 certificates, 1 without key data, next CRL number 3\n",
		f.servers + ": converted, index.txt renamed to index.txt.converted"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q, want %q", out, want)
		}
	}

	for _, dir := range []string{f.root, f.servers} {
		for name, want := range map[string]string{cert.DatabaseFile: jsonOf(t, f.want[dir]), cert.CRLDatabaseFile: jsonOf(t, f.wantCRLs[dir])} {
			if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
				t.Errorf("%s of %s:\n%s, %v, want\n%s", name, dir, b, err, want)
			}
		}
		for _, name := range []string{indexFile, indexAttrFile, crlNumberFile} {
			if simpleca.FileExists(filepath.Join(dir, name)) || !simpleca.FileExists(filepath.Join(dir, name+convertedSuffix)) {
				t.Errorf("%s of %s is not renamed to %s%s", name, dir, name, convertedSuffix)
			}
		}
		if simpleca.FileExists(filepath.Join(dir, opensslConf)) {
			t.Errorf("%s of %s is not removed", opensslConf, dir)
		}
		if err := simpleca.CheckOperable(dir); err != nil {
			t.Errorf("CheckOperable(%s): %v", dir, err)
		}
		if _, err := cert.LoadDatabase(dir); err != nil {
			t.Errorf("LoadDatabase(%s): %v", dir, err)
		}
	}

	// The next CRL follows the converted one and lists the revoked certificates with their codes.
	if err := cert.MakeCRL(f.servers, 30); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(f.servers, "crl.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var codes []int
	for _, e := range crl.RevokedCertificateEntries {
		codes = append(codes, e.ReasonCode)
	}
	if crl.Number.Int64() != 3 || fmt.Sprint(codes) != "[1 4 0 1]" {
		t.Errorf("CRL number %s with reason codes %v, want 3 with [1 4 0 1]", crl.Number, codes)
	}

	if out, err := convert(t, "--ca-dir", f.root); err != nil || out != fmt.Sprintf("nothing to convert in %q\n", f.root) {
		t.Errorf("second run: %q, %v, want nothing to convert", out, err)
	}
}

func TestConvertConfirmation(t *testing.T) {
	f := newFixture(t)
	var out bytes.Buffer
	err := run([]string{"--ca-dir", f.root}, strings.NewReader("y\n"), &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("convert without --yes and a terminal: %v, want an error naming --yes", err)
	}
	if !strings.Contains(out.String(), f.servers+": 7 certificates") {
		t.Errorf("output %q, want the summary before the refusal", out.String())
	}
	for _, dir := range []string{f.root, f.servers} {
		if simpleca.FileExists(filepath.Join(dir, cert.DatabaseFile)) || !simpleca.FileExists(filepath.Join(dir, indexFile)) {
			t.Errorf("%s changed without a confirmation", dir)
		}
	}
}

func TestConvertLeftovers(t *testing.T) {
	// A JSON database beside index.txt stops the conversion.
	f := newFixture(t)
	if err := os.WriteFile(filepath.Join(f.servers, cert.DatabaseFile), []byte(`{"certificates": []}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := convert(t, "--ca-dir", f.root); err == nil || !strings.Contains(err.Error(), "holds both index.txt and "+cert.DatabaseFile) {
		t.Fatalf("convert with %s beside index.txt: %v, want an error", cert.DatabaseFile, err)
	}

	// A file of openssl ca without index.txt stops it.
	f = newFixture(t)
	if err := os.Remove(filepath.Join(f.servers, indexFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := convert(t, "--ca-dir", f.root); err == nil || !strings.Contains(err.Error(), "no index.txt") {
		t.Fatalf("convert without index.txt: %v, want an error", err)
	}
	if simpleca.FileExists(filepath.Join(f.root, cert.DatabaseFile)) {
		t.Error("a refused conversion wrote the root CA")
	}
}

func TestConvertRefused(t *testing.T) {
	for _, c := range []struct {
		name, file, content, want string
	}{
		{"bad row", indexFile, "V\t270101000000Z\tAB\n", "3 fields, want 6"},
		{"bad status", indexFile, "X\t270101000000Z\t\tAB\tunknown\t/CN=x\n", "invalid status"},
		{"bad reason", indexFile, "R\t270101000000Z\t260101000000Z,bogus\tAB\tunknown\t/CN=x\n", "unknown revocation reason"},
		{"crlnumber", crlNumberFile, "07\n", "must follow"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			if err := os.WriteFile(filepath.Join(f.servers, c.file), []byte(c.content), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := convert(t, "--ca-dir", f.root); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("convert: %v, want %q", err, c.want)
			}
			// No CA of the tree is converted, the root CA included.
			for _, dir := range []string{f.root, f.servers} {
				if simpleca.FileExists(filepath.Join(dir, cert.DatabaseFile)) || !simpleca.FileExists(filepath.Join(dir, indexFile)) {
					t.Errorf("%s changed by a refused conversion", dir)
				}
			}
		})
	}

	f := newFixture(t)
	if err := os.WriteFile(filepath.Join(f.servers, indexFile+convertedSuffix), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := convert(t, "--ca-dir", f.root); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("convert with an existing %s%s: %v, want an error", indexFile, convertedSuffix, err)
	}

	if _, err := convert(t, "--ca-dir", f.root, "extra"); !errors.Is(err, errUsage) {
		t.Errorf("convert with an argument: %v, want a usage error", err)
	}
	if _, err := convert(t, "--bogus"); !errors.Is(err, errUsage) {
		t.Errorf("convert with an unknown option: %v, want a usage error", err)
	}
}
