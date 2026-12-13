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

// Command simple-ca-convert converts the CAs of a simple-ca tree from the database of openssl ca,
// index.txt and crlnumber, to certificates-db.json and crl-db.json.
package main

import (
	"bufio"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
	"golang.org/x/term"
)

const (
	indexFile     = "index.txt"
	indexAttrFile = "index.txt.attr"
	crlNumberFile = "crlnumber"
	opensslConf   = "openssl.cnf"
	// convertedSuffix is appended to the name of a file of openssl ca that is converted.
	convertedSuffix = ".converted"
)

// errUsage reports wrong arguments, after the usage has been printed.
var errUsage = errors.New("usage")

// opensslReasons are the pseudo reasons openssl ca writes with an extra field, by the reason of
// cert.CRLReasons they stand for.
var opensslReasons = map[string]string{
	"holdinstruction": "certificateHold",
	"keytime":         "keyCompromise",
	"cakeytime":       "CACompromise",
}

// conversion is a CA directory to convert: the databases read from its files of openssl ca, and
// the number of certificates whose file was not found.
type conversion struct {
	dir     string
	certs   *cert.Database
	crls    *cert.CRLDatabase
	missing int
}

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	switch {
	case errors.Is(err, errUsage):
		os.Exit(2)
	case err != nil:
		fmt.Fprintln(os.Stderr, "simple-ca-convert:", err)
		os.Exit(1)
	}
}

// run converts every CA of the tree of --ca-dir that still holds index.txt. It reads and checks all
// of them, shows what it converts and asks on stdin, a terminal, unless --yes is given; then it
// writes and renames the files plainly. The operator backs up the tree first.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("simple-ca-convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: simple-ca-convert [--ca-dir DIR] [--yes]

Converts the root CA of DIR and its issuing CAs from index.txt and crlnumber of openssl ca to
certificates-db.json and crl-db.json, renames index.txt, index.txt.attr and crlnumber to
NAME.converted and removes openssl.cnf. Back up the CA tree and stop serve and the CRL timer
first. It asks before it converts; without a terminal, --yes is needed.

Options:
`)
		fs.PrintDefaults()
	}
	caDir := fs.String("ca-dir", "", "`directory` of a CA of the tree (default: SIMPLE_CA_DIR, else the working directory)")
	yes := fs.Bool("yes", false, "convert without asking")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(fs.Output(), "simple-ca-convert: no arguments are taken")
		fs.Usage()
		return errUsage
	}
	rootDir, _, err := simpleca.LocateCA(cli.ResolveCADir(*caDir))
	if err != nil {
		return err
	}

	// The root CA and every CA directory under it that holds files of openssl ca.
	dirs := []string{rootDir}
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && simpleca.FileExists(filepath.Join(rootDir, e.Name(), "ca_cert.pem")) {
			dirs = append(dirs, filepath.Join(rootDir, e.Name()))
		}
	}
	var todo []string
	for _, dir := range dirs {
		for _, name := range []string{indexFile, indexAttrFile, crlNumberFile, opensslConf} {
			if simpleca.FileExists(filepath.Join(dir, name)) {
				todo = append(todo, dir)
				break
			}
		}
	}
	if len(todo) == 0 {
		fmt.Fprintf(stdout, "nothing to convert in %q\n", rootDir)
		return nil
	}

	// The tree is read and checked before anything is written.
	var conversions []*conversion
	for _, dir := range todo {
		c, err := read(dir)
		if err != nil {
			return err
		}
		conversions = append(conversions, c)
		fmt.Fprintf(stdout, "%s: %d certificates, %d without key data, next CRL number %s\n", c.dir,
			len(c.certs.Certificates), c.missing, c.crls.Next())
	}

	// The operator confirms on a terminal, or gives --yes.
	if !*yes {
		if f, ok := stdin.(*os.File); !ok || !term.IsTerminal(int(f.Fd())) {
			return errors.New("stdin is not a terminal; back up the CA tree and run again with --yes")
		}
		fmt.Fprint(stderr, "Back up the CA tree before it is converted. Convert it? [y/N] ")
		answer, _ := bufio.NewReader(stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return errors.New("nothing was converted")
		}
	}

	for _, c := range conversions {
		for _, db := range []struct {
			name string
			v    any
		}{{cert.DatabaseFile, c.certs}, {cert.CRLDatabaseFile, c.crls}} {
			b, err := json.MarshalIndent(db.v, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(c.dir, db.name), append(b, '\n'), 0o644); err != nil {
				return err
			}
		}
		done := []string{"converted"}
		for _, name := range []string{indexFile, indexAttrFile, crlNumberFile} {
			path := filepath.Join(c.dir, name)
			if !simpleca.FileExists(path) {
				continue
			}
			if err := os.Rename(path, path+convertedSuffix); err != nil {
				return err
			}
			done = append(done, name+" renamed to "+name+convertedSuffix)
		}
		if err := os.Remove(filepath.Join(c.dir, opensslConf)); err == nil {
			done = append(done, opensslConf+" removed")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintf(stdout, "%s: %s\n", c.dir, strings.Join(done, ", "))
	}
	return nil
}

// read converts index.txt, crl.pem and crlnumber of the CA directory dir into its databases. It
// refuses a directory without index.txt, one that already holds a JSON database, and an existing
// NAME.converted.
func read(dir string) (*conversion, error) {
	for _, name := range []string{indexFile, indexAttrFile, crlNumberFile} {
		if simpleca.FileExists(filepath.Join(dir, name)) && simpleca.FileExists(filepath.Join(dir, name+convertedSuffix)) {
			return nil, fmt.Errorf("%q exists; nothing is converted", filepath.Join(dir, name+convertedSuffix))
		}
	}
	if !simpleca.FileExists(filepath.Join(dir, indexFile)) {
		return nil, fmt.Errorf("%q holds files of openssl ca but no index.txt; nothing is converted", dir)
	}
	for _, name := range []string{cert.DatabaseFile, cert.CRLDatabaseFile} {
		if simpleca.FileExists(filepath.Join(dir, name)) {
			return nil, fmt.Errorf("%q holds both index.txt and %s; nothing is converted", dir, name)
		}
	}
	c := &conversion{dir: dir}

	b, err := os.ReadFile(filepath.Join(dir, indexFile))
	if err != nil {
		return nil, err
	}
	c.certs = &cert.Database{Certificates: []*cert.Record{}}
	files := certificateFiles(dir)
	for i, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		r, err := parseIndexLine(line)
		if err != nil {
			return nil, fmt.Errorf("%q:%d: %w", filepath.Join(dir, indexFile), i+1, err)
		}
		if c.certs.Find(r.Serial) != nil {
			return nil, fmt.Errorf("%q:%d: serial %s is listed twice", filepath.Join(dir, indexFile), i+1, r.Serial)
		}
		if path, ok := files[r.Serial]; ok {
			crt, err := simpleca.LoadCert(path)
			if err != nil {
				return nil, err
			}
			key := cert.NewRecord(crt)
			r.KeyID, r.KeySHA256 = key.KeyID, key.KeySHA256
		} else {
			c.missing++
		}
		c.certs.Certificates = append(c.certs.Certificates, r)
	}

	if c.crls, err = readCRLs(dir); err != nil {
		return nil, err
	}

	return c, nil
}

// parseIndexLine returns the record of a line of index.txt: six fields separated by tabs, the
// status V, E or R, the expiry and the revocation date as UTCTime or GeneralizedTime, the reason
// after a comma with an extra field of openssl ca dropped, the serial in hex and the subject.
func parseIndexLine(line string) (*cert.Record, error) {
	f := strings.Split(line, "\t")
	if len(f) != 6 {
		return nil, fmt.Errorf("%d fields, want 6", len(f))
	}
	n, ok := new(big.Int).SetString(f[3], 16)
	if !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("invalid serial %q", f[3])
	}
	r := &cert.Record{Serial: cert.SerialHex(n), Subject: f[5]}
	expires, err := parseTime(f[1])
	if err != nil {
		return nil, fmt.Errorf("invalid expiry of serial %s: %w", r.Serial, err)
	}
	r.Expires = expires
	switch f[0] {
	case "V", "E":
		if f[2] != "" {
			return nil, fmt.Errorf("the certificate %s of status %s has a revocation", r.Serial, f[0])
		}
		r.Status = "valid"
	case "R":
		date, rest, _ := strings.Cut(f[2], ",")
		if r.Revoked, err = parseTime(date); err != nil {
			return nil, fmt.Errorf("invalid revocation date of serial %s: %w", r.Serial, err)
		}
		name, _, _ := strings.Cut(rest, ",")
		if r.Reason, err = reasonName(name); err != nil {
			return nil, fmt.Errorf("serial %s: %w", r.Serial, err)
		}
		r.Status = "revoked"
	default:
		return nil, fmt.Errorf("invalid status %q of serial %s", f[0], r.Serial)
	}
	return r, nil
}

// parseTime parses a date of index.txt, GeneralizedTime or UTCTime, as UTC.
func parseTime(s string) (time.Time, error) {
	layout := "060102150405Z"
	if len(s) == len("20060102150405Z") {
		layout = "20060102150405Z"
	}
	t, err := time.Parse(layout, s)
	return t.UTC(), err
}

// reasonName returns the name in cert.CRLReasons of the reason name of index.txt, in any letter
// case, with the pseudo reasons of openssl ca mapped, and "" for none.
func reasonName(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	if mapped, ok := opensslReasons[strings.ToLower(name)]; ok {
		return mapped, nil
	}
	for _, r := range cert.CRLReasons {
		if strings.EqualFold(r.Name, name) {
			return r.Name, nil
		}
	}
	return "", fmt.Errorf("unknown revocation reason %q", name)
}

// certificateFiles returns the paths of the certificates of the CA directory dir by their serial
// numbers: the NAME_cert.pem files, the ca_cert.pem of the CAs below it, and the copies of
// cert.NewCertsDir, which win.
func certificateFiles(dir string) map[string]string {
	files := cert.CertFiles(dir)
	var paths []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if path := filepath.Join(dir, e.Name(), "ca_cert.pem"); e.IsDir() && simpleca.FileExists(path) {
			paths = append(paths, path)
		}
	}
	copies, _ := os.ReadDir(filepath.Join(dir, cert.NewCertsDir))
	for _, e := range copies {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".pem") {
			paths = append(paths, filepath.Join(dir, cert.NewCertsDir, e.Name()))
		}
	}
	for _, path := range paths {
		if crt, err := simpleca.LoadCert(path); err == nil {
			files[cert.SerialHex(crt.SerialNumber)] = path
		}
	}
	return files
}

// readCRLs returns the CRL database of the CA directory dir: the CRL of crl.pem, whose number
// crlnumber must follow, or none when there is no crl.pem and crlnumber is missing or 1.
func readCRLs(dir string) (*cert.CRLDatabase, error) {
	db := &cert.CRLDatabase{CRLs: []*cert.CRLRecord{}}
	next := big.NewInt(1)
	b, err := os.ReadFile(filepath.Join(dir, crlNumberFile))
	switch {
	case err == nil:
		if _, ok := next.SetString(strings.TrimSpace(string(b)), 16); !ok {
			return nil, fmt.Errorf("invalid CRL number in %q", filepath.Join(dir, crlNumberFile))
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}

	crlPath := filepath.Join(dir, "crl.pem")
	b, err = os.ReadFile(crlPath)
	if errors.Is(err, os.ErrNotExist) {
		if next.Cmp(big.NewInt(1)) != 0 {
			return nil, fmt.Errorf("%q has no crl.pem, and its crlnumber is %s, not 1", dir, next)
		}
		return db, nil
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "X509 CRL" {
		return nil, fmt.Errorf("no X509 CRL PEM block in %q", crlPath)
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("could not read %q: %w", crlPath, err)
	}
	if crl.Number == nil {
		return nil, fmt.Errorf("%q has no CRL number", crlPath)
	}
	if want := new(big.Int).Add(crl.Number, big.NewInt(1)); next.Cmp(want) != 0 {
		return nil, fmt.Errorf("%q: crlnumber is %s, and the CRL of crl.pem is number %s; the next CRL number must follow it",
			dir, next, crl.Number)
	}
	db.CRLs = append(db.CRLs, cert.NewCRLRecord(crl))
	return db, nil
}
