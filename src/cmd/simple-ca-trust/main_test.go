package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// testCert returns a certificate for cn, a CA with ca, signed by parent and its key, or self-signed
// when parent is nil, and its key. It is valid from an hour ago for a day, or from validity[0] to
// validity[1].
func testCert(t *testing.T, cn string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey,
	validity ...time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(validity) == 0 {
		validity = []time.Time{time.Now().Add(-time.Hour), time.Now().Add(24 * time.Hour)}
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             validity[0],
		NotAfter:              validity[1],
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// writePEM writes certs to a PEM file in a temporary directory and returns its path.
func writePEM(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()
	var b []byte
	for _, cert := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	path := filepath.Join(t.TempDir(), "ca_bundle.pem")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// load returns loadCAs of the file at path.
func load(t *testing.T, path string) (*x509.Certificate, []*x509.Certificate, error) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return loadCAs(path, data)
}

func TestLoadCAs(t *testing.T) {
	root, rootKey := testCert(t, "Root CA", true, nil, nil)
	issuing, _ := testCert(t, "Issuing CA", true, root, rootKey)
	expired, _ := testCert(t, "Expired CA", true, root, rootKey, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	leaf, _ := testCert(t, "web.example.com", false, root, rootKey)
	other, otherKey := testCert(t, "Other Root CA", true, nil, nil)
	foreign, _ := testCert(t, "Foreign CA", true, other, otherKey)
	future, _ := testCert(t, "Future Root CA", true, nil, nil, time.Now().Add(time.Hour), time.Now().Add(24*time.Hour))

	gotRoot, gotIssuing, err := load(t, writePEM(t, issuing, root))
	if err != nil || gotRoot.Subject.CommonName != "Root CA" || len(gotIssuing) != 1 || gotIssuing[0].Subject.CommonName != "Issuing CA" {
		t.Fatalf("loadCAs of the bundle: %v, %v, %v; want the root and its issuing CA", gotRoot, gotIssuing, err)
	}
	der := filepath.Join(t.TempDir(), "ca_cert.crt")
	if err := os.WriteFile(der, root.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if gotRoot, gotIssuing, err := load(t, der); err != nil || gotRoot.Subject.CommonName != "Root CA" || len(gotIssuing) != 0 {
		t.Errorf("loadCAs of the DER root: %v, %v, %v; want the root alone", gotRoot, gotIssuing, err)
	}
	if gotRoot, _, err := load(t, writePEM(t, future)); err != nil || gotRoot.Subject.CommonName != "Future Root CA" {
		t.Errorf("loadCAs of a root CA alone, not valid yet: %v, %v; want the root, which is not verified", gotRoot, err)
	}
	for name, test := range map[string]struct {
		certs []*x509.Certificate
		want  string
	}{
		"a leaf":                 {[]*x509.Certificate{root, leaf}, "is not a CA certificate"},
		"two roots":              {[]*x509.Certificate{root, other}, "more than one root CA"},
		"no root":                {[]*x509.Certificate{issuing}, "no root CA"},
		"another root's CA":      {[]*x509.Certificate{root, foreign}, "is not issued by the root CA"},
		"an expired issuing CA":  {[]*x509.Certificate{root, expired}, "is not verified by the root CA"},
		"a CA with another root": {[]*x509.Certificate{foreign, other, root}, "more than one root CA"},
	} {
		if _, _, err := load(t, writePEM(t, test.certs...)); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("loadCAs of %s: %v, want an error saying %q", name, err, test.want)
		}
	}
}

func TestAddListRemove(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux store runs the tools in /usr/bin")
	}
	dir := t.TempDir()
	savedLayouts, savedGOOS, savedStdin := layouts, goos, stdin
	layouts, goos = []layout{{filepath.Join(t.TempDir(), "missing"), []string{"false"}}, {dir, []string{"true"}}}, "linux"
	t.Cleanup(func() { layouts, goos, stdin = savedLayouts, savedGOOS, savedStdin })
	answer := func(s string) { stdin = strings.NewReader(s) }

	root, rootKey := testCert(t, "Root CA", true, nil, nil)
	issuing, _ := testCert(t, "Issuing CA", true, root, rootKey)
	caDir := filepath.Dir(writePEM(t, root, issuing))
	issuingDir := filepath.Join(caDir, "issuing-ca")
	if err := os.Mkdir(issuingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(issuingDir, "ca_cert.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuing.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{"n\n", ""} {
		answer(input)
		if err := run([]string{"add", "--ca-dir", caDir}); err == nil || !strings.Contains(err.Error(), "not confirmed") {
			t.Errorf("add answered %q: %v, want the root CA not confirmed", input, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Fatalf("add not confirmed wrote %v", left)
	}
	answer("Yes\n")
	if err := run([]string{"add", "--ca-dir", caDir}); err != nil {
		t.Fatalf("add: %v", err)
	}
	for _, cert := range []*x509.Certificate{root, issuing} {
		b, err := os.ReadFile(filepath.Join(dir, fileName(cert)))
		if block, _ := pem.Decode(b); err != nil || block == nil || string(block.Bytes) != string(cert.Raw) {
			t.Errorf("add wrote no PEM %s for %s: %v", fileName(cert), cert.Subject, err)
		}
	}
	t.Setenv("SIMPLE_CA_DIR", caDir)
	answer("")
	if err := run([]string{"add", "--fingerprint", strings.ToLower(fingerprint(root))}); err != nil {
		t.Errorf("add again from SIMPLE_CA_DIR: %v, want the CAs left as they are", err)
	}
	if err := run([]string{"list"}); err != nil {
		t.Errorf("list: %v", err)
	}
	if err := run([]string{"remove", "--machine", "--ca-dir", issuingDir}); err != nil {
		t.Fatalf("remove from the issuing CA's directory: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("remove left %v", left)
	}
	if err := run([]string{"add", "--ca-dir", t.TempDir()}); err == nil || !strings.Contains(err.Error(), "ca_bundle.pem") {
		t.Errorf("add from a directory without ca_bundle.pem: %v, want an error naming it", err)
	}

	// --file names the root CA certificate or a bundle directly.
	rootFile := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(rootFile, root.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	answer("y\n")
	if err := run([]string{"add", "--file", rootFile}); err != nil {
		t.Fatalf("add --file of the DER root CA: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 1 || filepath.Base(left[0]) != fileName(root) {
		t.Errorf("add --file of the root CA wrote %v, want %s alone", left, fileName(root))
	}
	if err := run([]string{"remove", "--file", filepath.Join(caDir, "ca_bundle.pem")}); err != nil {
		t.Fatalf("remove --file of the bundle: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("remove --file left %v", left)
	}

	// --ca-url downloads ca_bundle.pem of serve, over TLS with --insecure.
	bundle, err := os.ReadFile(filepath.Join(caDir, "ca_bundle.pem"))
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ca_bundle.pem" {
			http.NotFound(w, r)
			return
		}
		w.Write(bundle)
	})
	plainServer, tlsServer := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	t.Cleanup(plainServer.Close)
	t.Cleanup(tlsServer.Close)
	if err := run([]string{"add", "--ca-url", plainServer.URL + "/servers", "--fingerprint", "00"}); err == nil ||
		!strings.Contains(err.Error(), "does not have the fingerprint") {
		t.Errorf("add --ca-url with another fingerprint: %v, want the fingerprint refused", err)
	}
	if err := run([]string{"add", "--ca-url", tlsServer.URL, "--fingerprint", fingerprint(root)}); err == nil {
		t.Errorf("add --ca-url of a server with an unknown TLS certificate: no error, want it refused")
	}
	if err := run([]string{"add", "--ca-url", tlsServer.URL + "/", "--insecure", "--fingerprint", fingerprint(root)}); err != nil {
		t.Fatalf("add --ca-url --insecure: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 2 {
		t.Errorf("add --ca-url wrote %v, want the root and the issuing CA", left)
	}
	if err := run([]string{"remove", "--ca-url", plainServer.URL}); err != nil {
		t.Fatalf("remove --ca-url: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("remove --ca-url left %v", left)
	}
	notFound := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(notFound.Close)
	if err := run([]string{"add", "--ca-url", notFound.URL, "--fingerprint", fingerprint(root)}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("add --ca-url of a server without the bundle: %v, want the 404", err)
	}

	for _, args := range [][]string{{"add", "--user"}, {"add", caDir}, {"list", "extra"}, {"trust"},
		{"add", "--ca-dir", caDir, "--file", rootFile}, {"add", "--ca-dir", caDir, "--ca-url", plainServer.URL},
		{"add", "--insecure"}, {"add", "--ca-url", "ftp://pki.example.com"}, {"add", "--ca-url", "https://pki.example.com/a/b"},
		{"add", "--ca-url", "https://pki.example.com?x=1"}, {"remove", "--ca-url", plainServer.URL, "--fingerprint", fingerprint(root)},
		{"list", "--ca-url", plainServer.URL}} {
		if err := run(args); err != errUsage {
			t.Errorf("run %v: %v, want the usage", args, err)
		}
	}
	goos = "darwin"
	if err := run([]string{"add", "--ca-dir", caDir}); err == nil || !strings.Contains(err.Error(), "Linux version") {
		t.Errorf("add on darwin: %v, want an error naming the Linux version", err)
	}
}

func TestListEscapesSubject(t *testing.T) {
	dir := t.TempDir()
	root, _ := testCert(t, "Evil\nroot CA \x1b[31mred", true, nil, nil)
	if err := os.WriteFile(filepath.Join(dir, fileName(root)),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	err = list(dir)
	os.Stdout = stdout
	writer.Close()
	printed, _ := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(printed), "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], `CN=Evil\nroot CA \x1b[31mred`) || strings.Contains(lines[1], "\x1b") {
		t.Errorf("list: %q, want the subject on one line, escaped", printed)
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"CN=web.example.com, O=Lab": "CN=web.example.com, O=Lab",
		"a\nb\tc":                   `a\nb\tc`,
		"red\x1b[31m":               `red\x1b[31m`,
		"zero\u200bwidth":           `zero\u200bwidth`,
		"bad\xffbyte":               `bad\xffbyte`,
		`C:\Users\ca`:               `C:\Users\ca`,
		"\uFFFD replacement":        "\uFFFD replacement",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
}
