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

// Command simple-ca-trust adds the root CA and the issuing CAs of a simple-ca CA to the system
// trust store of Linux, removes them, and lists them.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"
)

// buildVersion is the version a release build is given at link time with
// -ldflags "-X main.buildVersion=...", empty otherwise.
var buildVersion string

// errUsage reports wrong arguments, after the usage has been printed.
var errUsage = errors.New("usage")

// layout is the trust store of a Linux distribution: the directory of the trust anchors the
// administrator adds, and the command that rebuilds the trust store from it.
type layout struct {
	dir     string
	refresh []string
}

// layouts are the trust stores simple-ca-trust knows, the first one whose directory exists used.
var layouts = []layout{
	{"/usr/local/share/ca-certificates", []string{"update-ca-certificates"}},
	{"/etc/pki/ca-trust/source/anchors", []string{"update-ca-trust", "extract"}},
}

// goos is the operating system simple-ca-trust runs on.
var goos = runtime.GOOS

// stdin is where add reads the answer to its question whether the root CA is to be added.
var stdin io.Reader = os.Stdin

const usage = `Usage: simple-ca-trust add [--machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure]] [--fingerprint SHA256]
       simple-ca-trust remove [--machine] [--ca-dir DIR | --file FILE | --ca-url URL [--insecure] | --fingerprint SHA256]
       simple-ca-trust list [--machine]
       simple-ca-trust --version

Commands:
  add     adds the root CA and the issuing CAs of the CA to the system trust store, once its
          fingerprint is confirmed
  remove  removes them, or with --fingerprint the CA it added with that fingerprint
  list    lists the CAs it added

add and remove change the system trust store and need root; run them with sudo.

Options:
  --machine             the system trust store, the default; needs root
  --ca-dir DIR          the root or an issuing CA directory (default: SIMPLE_CA_DIR, else .)
  --file FILE           the root CA certificate or a CA bundle, PEM or DER
  --ca-url URL          the URL of simple-ca serve, whose ca_bundle.pem is downloaded
  --insecure            does not verify the TLS certificate of the server of --ca-url
  --fingerprint SHA256  add: the fingerprint the root CA must have, instead of the question;
                        remove: the CA to remove
`

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errUsage
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Print(usage)
		return nil
	case "-version", "--version":
		version := buildVersion
		if info, ok := debug.ReadBuildInfo(); version == "" && ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		if version == "" {
			version = "dev"
		}
		fmt.Println("simple-ca-trust", version)
		return nil
	case "add", "remove", "list":
	default:
		fmt.Fprintf(os.Stderr, "simple-ca-trust: unknown command %q\n\n%s", args[0], usage)
		return errUsage
	}

	command := args[0]
	flags := flag.NewFlagSet("simple-ca-trust "+command, flag.ContinueOnError)
	flags.Usage = func() { fmt.Fprint(flags.Output(), usage) }
	flags.Bool("machine", true, "change the system trust store, the only one of Linux")
	user := flags.Bool("user", false, "the store of the current user, which Linux does not have")
	caDir := flags.String("ca-dir", "", "directory of the root CA or of one of its issuing CAs")
	file := flags.String("file", "", "the root CA certificate or a CA bundle, instead of --ca-dir")
	caURL := flags.String("ca-url", "", "the URL of simple-ca serve, whose ca_bundle.pem is downloaded")
	insecure := flags.Bool("insecure", false, "do not verify the TLS certificate of the server of --ca-url")
	wanted := flags.String("fingerprint", "", "the SHA-256 fingerprint of the root CA added, or of the CA removed")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errUsage
	}
	if command == "list" && (*wanted != "" || *caDir != "" || *file != "" || *caURL != "" || *insecure) {
		fmt.Fprintf(os.Stderr, "simple-ca-trust list: --ca-dir, --file, --ca-url, --insecure and --fingerprint are options of add and remove\n\n%s", usage)
		return errUsage
	}
	if *wanted != "" && command == "remove" && (*caDir != "" || *file != "" || *caURL != "") {
		fmt.Fprintf(os.Stderr, "simple-ca-trust remove: --fingerprint cannot be given with --ca-dir, --file or --ca-url\n\n%s", usage)
		return errUsage
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "simple-ca-trust %s: wrong number of arguments\n\n%s", command, usage)
		return errUsage
	}
	if len(slices.DeleteFunc([]string{*caDir, *file, *caURL}, func(s string) bool { return s == "" })) > 1 {
		fmt.Fprintf(os.Stderr, "simple-ca-trust %s: only one of --ca-dir, --file and --ca-url can be given\n\n%s", command, usage)
		return errUsage
	}
	if *insecure && *caURL == "" {
		fmt.Fprintf(os.Stderr, "simple-ca-trust %s: --insecure is an option of --ca-url\n\n%s", command, usage)
		return errUsage
	}
	// The server of --ca-url: the URL of serve, or that of one of its issuing CAs, /NAME.
	var server *url.URL
	if *caURL != "" {
		u, err := url.Parse(*caURL)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" ||
			u.Fragment != "" || strings.Contains(strings.Trim(u.Path, "/"), "/") {
			fmt.Fprintf(os.Stderr, "simple-ca-trust %s: --ca-url %q is not the URL of a server or of one of its issuing CAs, "+
				"such as https://pki.example.com or https://pki.example.com/NAME\n\n%s", command, *caURL, usage)
			return errUsage
		}
		server = &url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/ca_bundle.pem"}
	}
	if *user {
		fmt.Fprintln(os.Stderr, "simple-ca-trust: Linux has only the system trust store; --user is not available")
		return errUsage
	}
	if goos != "linux" {
		return errors.New("this is the Linux version of simple-ca-trust; Windows and macOS have their own, " +
			"built from trust/windows and trust/macos")
	}

	var store *layout
	for i := range layouts {
		if info, err := os.Stat(layouts[i].dir); err == nil && info.IsDir() {
			store = &layouts[i]
			break
		}
	}
	if store == nil {
		return fmt.Errorf("no known trust store: neither %s nor %s exists", layouts[0].dir, layouts[1].dir)
	}

	if command == "list" {
		return list(store.dir)
	}
	plain := func(s string) string { return strings.ToUpper(strings.NewReplacer(":", "", " ", "").Replace(s)) }
	// The CAs added or removed: those of the CA's bundle, or with remove --fingerprint the stored CA.
	var cas []*x509.Certificate
	if command == "remove" && *wanted != "" {
		// The file name of a stored CA holds the first 16 hexadecimal digits of its fingerprint.
		want := plain(*wanted)
		if _, err := hex.DecodeString(want); err != nil || len(want) != 2*sha256.Size {
			fmt.Fprintf(os.Stderr, "simple-ca-trust remove: --fingerprint %q is not a SHA-256 fingerprint\n\n%s", *wanted, usage)
			return errUsage
		}
		stored, err := readCerts(filepath.Join(store.dir, "simple-ca-"+strings.ToLower(want[:16])+".crt"))
		if errors.Is(err, fs.ErrNotExist) || err == nil && plain(fingerprint(stored[0])) != want {
			return fmt.Errorf("%s holds no CA with the fingerprint %s that simple-ca-trust added", store.dir, *wanted)
		}
		if err != nil {
			return err
		}
		cas = stored[:1]
	} else {
		path := *file
		var data []byte
		if server != nil {
			path = server.String()
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: *insecure}
			client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
			resp, err := client.Get(path)
			if err != nil {
				return err
			}
			data, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("%s: %s", path, resp.Status)
			}
		} else if path == "" {
			dir := *caDir
			if dir == "" {
				dir = os.Getenv("SIMPLE_CA_DIR")
			}
			if dir == "" {
				dir = "."
			}
			dir, err := filepath.Abs(dir)
			if err != nil {
				return err
			}

			// The directory of an issuing CA is in that of its root CA.
			if certs, err := readCerts(filepath.Join(dir, "ca_cert.pem")); err == nil && !isRoot(certs[0]) {
				dir = filepath.Dir(dir)
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			path = filepath.Join(dir, "ca_bundle.pem")
		}
		if data == nil {
			var err error
			if data, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		root, issuing, err := loadCAs(path, data)
		if err != nil {
			return err
		}
		if command == "add" {
			fmt.Printf("root CA %s, SHA-256 fingerprint %s\n", printable(root.Subject.String()), fingerprint(root))
			if *wanted != "" && plain(*wanted) != plain(fingerprint(root)) {
				return fmt.Errorf("the root CA in %q does not have the fingerprint of --fingerprint; nothing was added", path)
			}
			// Without --fingerprint, the user compares the fingerprint with that of the CA.
			if *wanted == "" {
				fmt.Fprint(os.Stderr, "Add this root CA? [y/N] ")
				answer, _ := bufio.NewReader(stdin).ReadString('\n')
				if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
					return errors.New("the root CA was not confirmed; nothing was added")
				}
			}
		}
		cas = append([]*x509.Certificate{root}, issuing...)
	}
	changed := false
	for _, cert := range cas {
		role := "issuing CA"
		if isRoot(cert) {
			role = "root CA"
		}
		path := filepath.Join(store.dir, fileName(cert))
		var err error
		if command == "add" {
			if _, err := os.Stat(path); err == nil {
				fmt.Printf("%s %s is trusted already\n", role, printable(cert.Subject.String()))
				continue
			}
			err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644)
		} else {
			err = os.Remove(path)
			if errors.Is(err, fs.ErrNotExist) {
				fmt.Printf("%s %s is not trusted by simple-ca-trust\n", role, printable(cert.Subject.String()))
				continue
			}
		}
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("%s: permission denied; changing the system trust store needs root, run it with sudo", store.dir)
		}
		if err != nil {
			return err
		}
		changed = true
		if command == "add" {
			fmt.Printf("%s %s added as %s\n", role, printable(cert.Subject.String()), path)
		} else {
			fmt.Printf("%s %s removed\n", role, printable(cert.Subject.String()))
		}
	}
	if !changed {
		return nil
	}
	// The refresh command is run from the system directories, not from PATH.
	systemDirs := []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	i := slices.IndexFunc(systemDirs, func(dir string) bool {
		info, err := os.Stat(filepath.Join(dir, store.refresh[0]))
		return err == nil && !info.IsDir()
	})
	if i < 0 {
		return fmt.Errorf("%s not found in %s", store.refresh[0], strings.Join(systemDirs, ", "))
	}
	refresh := exec.Command(filepath.Join(systemDirs[i], store.refresh[0]), store.refresh[1:]...)
	refresh.Stdout, refresh.Stderr = os.Stderr, os.Stderr
	if err := refresh.Run(); err != nil {
		return fmt.Errorf("%s: %w", store.refresh[0], err)
	}
	return nil
}

// fingerprint returns the SHA-256 fingerprint of cert as simple-ca ca show writes it.
func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	pairs := make([]string, len(sum))
	for i, b := range sum {
		pairs[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(pairs, ":")
}

// isRoot reports whether cert is a root CA: it has a subject key identifier, and its authority key
// identifier is absent or the same.
func isRoot(cert *x509.Certificate) bool {
	return len(cert.SubjectKeyId) > 0 && (len(cert.AuthorityKeyId) == 0 || bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId))
}

// loadCAs returns the root CA in the PEM or DER data of path and its issuing CAs. The data must
// hold CA certificates alone, exactly one of them a root CA, which cannot be verified but by its
// fingerprint. Every other certificate must be an issuing CA of the root CA: its authority key
// identifier is the subject key identifier of the root CA, and it is verified with the root CA as
// its only trust anchor.
func loadCAs(path string, data []byte) (*x509.Certificate, []*x509.Certificate, error) {
	certs, err := parseCerts(path, data)
	if err != nil {
		return nil, nil, err
	}
	var root *x509.Certificate
	for _, cert := range certs {
		if !cert.IsCA {
			return nil, nil, fmt.Errorf("%q: %q is not a CA certificate", path, cert.Subject)
		}
		if isRoot(cert) {
			if root != nil {
				return nil, nil, fmt.Errorf("%q: more than one root CA: %q and %q", path, root.Subject, cert.Subject)
			}
			root = cert
		}
	}
	if root == nil {
		return nil, nil, fmt.Errorf("%q: no root CA, a CA certificate whose authority key identifier is its own", path)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	var issuing []*x509.Certificate
	for _, cert := range certs {
		if cert == root {
			continue
		}
		if !bytes.Equal(cert.AuthorityKeyId, root.SubjectKeyId) {
			return nil, nil, fmt.Errorf("%q: %q is not issued by the root CA %q", path, cert.Subject, root.Subject)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return nil, nil, fmt.Errorf("%q: %q is not verified by the root CA %q: %w", path, cert.Subject, root.Subject, err)
		}
		issuing = append(issuing, cert)
	}
	return root, issuing, nil
}

// readCerts returns the certificates of the PEM file at path, or of the DER file holding one.
func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCerts(path, b)
}

// parseCerts returns the certificates of the PEM data b of path, or of b in DER holding one.
func parseCerts(path string, b []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := b; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", path, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		cert, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, fmt.Errorf("%q: no PEM or DER certificate", path)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// fileName returns the name cert is stored under in the trust store: simple-ca- and the first 16
// hexadecimal digits of its SHA-256 fingerprint, with the .crt extension Debian requires.
func fileName(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "simple-ca-" + hex.EncodeToString(sum[:8]) + ".crt"
}

// list writes the CAs simple-ca-trust added to the trust store in dir: their role, subject,
// expiry and SHA-256 fingerprint, written as simple-ca ca show writes it.
func list(dir string) error {
	paths, err := filepath.Glob(filepath.Join(dir, "simple-ca-*.crt"))
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ROLE\tSUBJECT\tEXPIRES\tSHA-256")
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(b)
		if block == nil {
			return fmt.Errorf("%q: no PEM certificate", path)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%q: %w", path, err)
		}
		role := "issuing CA"
		if isRoot(cert) {
			role = "root CA"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", role, printable(cert.Subject.String()), cert.NotAfter.UTC().Format(time.DateTime+" UTC"),
			fingerprint(cert))
	}
	return tw.Flush()
}

// printable returns s for a listing, without quotes: each rune that is not printable, such as a
// line end, a tab, an escape or an invalid byte, is written as Go writes it in a quoted string,
// such as \n, \x1b or \u and four hexadecimal digits; the other runes, a backslash too, are kept.
func printable(s string) string {
	var b strings.Builder
	for i, r := range s {
		var q string
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], string(utf8.RuneError)):
			q = strconv.Quote(s[i : i+1])
		case unicode.IsPrint(r):
			b.WriteRune(r)
			continue
		default:
			q = strconv.QuoteRune(r)
		}
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}

func main() {
	err := run(os.Args[1:])
	switch {
	case err == nil:
	case errors.Is(err, errUsage):
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}
}
