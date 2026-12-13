package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

func TestServe(t *testing.T) {
	caDir := t.TempDir()
	server := httptest.NewServer(newServeMux(caDir, false, false))
	defer server.Close()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	if err := cert.MakeCA(caDir, "Test CA", 3650, "", server.URL, "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := cert.MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	if _, err := cert.MakeCert("web.example.com", nil, filepath.Join(caDir, "issuing-ca"), "", "server", 365, nil, nil, ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}

	get := func(method, path string) (int, string, []byte) {
		req, err := http.NewRequest(method, server.URL+path, nil)
		if err != nil {
			t.Fatalf("NewRequest %s: %v", path, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), body
	}

	leaf, err := simpleca.LoadCert(filepath.Join(caDir, "issuing-ca", "web_cert.pem"))
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	issuing, err := simpleca.LoadCert(filepath.Join(caDir, "issuing-ca", "ca_cert.pem"))
	if err != nil {
		t.Fatalf("loadCert: %v", err)
	}
	aia := strings.TrimPrefix(leaf.IssuingCertificateURL[0], server.URL)
	if status, typ, body := get("GET", aia); status != http.StatusOK || typ != "application/pkix-cert" || !bytes.Equal(body, issuing.Raw) {
		t.Fatalf("GET %s: %d %s, the DER of the issuing CA: %v", aia, status, typ, bytes.Equal(body, issuing.Raw))
	}
	cdp := strings.TrimPrefix(leaf.CRLDistributionPoints[0], server.URL)
	if status, _, _ := get("GET", cdp); status != http.StatusOK {
		t.Fatalf("GET %s, the first CRL of ca create: %d, want 200", cdp, status)
	}
	if err := cert.MakeCA(caDir, "Short CA", 10, "short-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA short: %v", err)
	}
	status, typ, page := get("GET", "/")
	if status != http.StatusOK || typ != "text/html; charset=utf-8" {
		t.Fatalf("GET /: %d %s", status, typ)
	}
	fingerprint := sha256.Sum256(issuing.Raw)
	for _, s := range []string{"<title>Test CA - simple-ca</title>", `font-semibold">Test CA</h1>`, "served by simple-ca",
		"<dd>/CN=Issuing CA</dd>", `<span data-subject="[[&#34;CN&#34;,&#34;Issuing CA&#34;]]">Issuing CA</span>`,
		`font-semibold">Issuing CA</h2>`, `text-subtle-ink">Root CA</span>`, `text-subtle-ink">Subordinate CA</span>`,
		"<dd>/CN=Test CA</dd>", cert.SerialHex(issuing.SerialNumber),
		`<span class="whitespace-nowrap">` + cert.ColonHex(fingerprint[:8]) + `:</span><span class="whitespace-nowrap">` +
			cert.ColonHex(fingerprint[8:16]) + `:</span><span class="whitespace-nowrap">` + cert.ColonHex(fingerprint[16:24]) +
			`:</span><span class="whitespace-nowrap">` + cert.ColonHex(fingerprint[24:]) + `</span>`,
		"RSA 4096 bits", `<time datetime="` + issuing.NotBefore.UTC().Format(time.RFC3339) + `">` +
			issuing.NotBefore.UTC().Format(cert.DisplayTimeFormat) + "</time>", "3650 days left",
		`bg-warn text-warn-ink">10 days left`, `href="/ca_cert.crt"`, `href="/issuing-ca/ca_cert.pem"`,
		"<dd>number 1, 0 revoked, next update <time datetime=\"", `href="/issuing-ca/crl.crl"`, `<script src="` + tailwindPath + `">`,
		`<button type="button" data-info="info-1"`, `<dialog id="info-1"`, `<script src="/assets/webui/index.js">`} {
		if !strings.Contains(string(page), s) {
			t.Fatalf("the index page lacks %q:\n%s", s, page)
		}
	}
	// Tailwind is loaded once, after the theme style it compiles.
	if strings.Count(string(page), `<script src="`+tailwindPath+`">`) != 1 ||
		strings.Index(string(page), `<script src="`+tailwindPath+`">`) < strings.Index(string(page), "</style>") {
		t.Fatalf("the index page loads Tailwind other than once after its theme style:\n%s", page)
	}
	if strings.Contains(string(page), "https://") {
		t.Fatalf("the index page loads a resource from another site:\n%s", page)
	}
	// The index page is drawn by the server; a reload refreshes it.
	if strings.Contains(string(page), `id="refresh"`) || strings.Contains(string(page), `id="settings"`) {
		t.Fatalf("the index page has Refresh or its settings:\n%s", page)
	}
	if !strings.Contains(string(page), `<tr id="issuing-ca" `) {
		t.Fatalf("the index page has no row with the ID issuing-ca:\n%s", page)
	}

	// /CA and /CA/ of an issuing CA redirect to its section of the index page.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, c := range []struct {
		method, path, location string
		want                   int
	}{
		{"GET", "/issuing-ca", "/#issuing-ca", http.StatusFound},
		{"GET", "/issuing-ca/", "/#issuing-ca", http.StatusFound},
		{"HEAD", "/issuing-ca", "/#issuing-ca", http.StatusFound},
		{"GET", "/nosuch", "", http.StatusNotFound},
		{"GET", "/nosuch/", "", http.StatusNotFound},
	} {
		req, err := http.NewRequest(c.method, server.URL+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want || resp.Header.Get("Location") != c.location {
			t.Fatalf("%s %s: %d to %q, want %d to %q", c.method, c.path, resp.StatusCode, resp.Header.Get("Location"), c.want, c.location)
		}
	}
	bundleAt := strings.Index(string(page), `href="/ca_bundle.pem"`)
	if bundleAt < 0 || bundleAt > strings.Index(string(page), "<main") {
		t.Fatalf("the index page does not offer the CA bundle above the CAs:\n%s", page)
	}
	status, typ, script := get("GET", tailwindPath)
	if status != http.StatusOK || typ != "text/javascript; charset=utf-8" || !bytes.Equal(script, tailwindJS) ||
		!bytes.Contains(script, []byte(`"4.3.3"`)) {
		t.Fatalf("GET %s: %d %s, %d bytes", tailwindPath, status, typ, len(script))
	}
	if status, _, _ := get("GET", "/assets/"); status != http.StatusNotFound {
		t.Fatalf("GET /assets/: %d, want 404", status)
	}
	if err := cert.MakeCRL(filepath.Join(caDir, "issuing-ca"), 30); err != nil {
		t.Fatalf("makeCRL: %v", err)
	}
	if _, _, page := get("GET", "/"); !strings.Contains(string(page), "<dd>number 2, 0 revoked, next update ") {
		t.Fatalf("the index page lacks the second CRL of the issuing CA:\n%s", page)
	}
	status, typ, body := get("GET", "/issuing-ca/crl.pem")
	if status != http.StatusOK || typ != "application/x-pem-file" {
		t.Fatalf("GET /issuing-ca/crl.pem: %d %s", status, typ)
	}
	if block, _ := pem.Decode(body); block == nil || block.Type != "X509 CRL" {
		t.Fatalf("GET /issuing-ca/crl.pem is not a PEM CRL:\n%s", body)
	}
	status, typ, body = get("GET", cdp)
	if status != http.StatusOK || typ != "application/pkix-crl" {
		t.Fatalf("GET %s: %d %s", cdp, status, typ)
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil || crl.CheckSignatureFrom(issuing) != nil {
		t.Fatalf("the DER CRL does not parse or is not signed by the issuing CA: %v", err)
	}

	bundle, err := os.ReadFile(filepath.Join(caDir, "ca_bundle.pem"))
	if err != nil {
		t.Fatalf("read ca_bundle.pem: %v", err)
	}
	if status, _, body := get("GET", "/ca_bundle.pem"); status != http.StatusOK || !bytes.Equal(body, bundle) {
		t.Fatalf("GET /ca_bundle.pem: %d", status)
	}
	status, typ, body = get("GET", "/ca_bundle.p7b")
	if status != http.StatusOK || typ != "application/x-pkcs7-certificates" {
		t.Fatalf("GET /ca_bundle.p7b: %d %s", status, typ)
	}
	p7bPath := filepath.Join(t.TempDir(), "ca_bundle.p7b")
	if err := os.WriteFile(p7bPath, body, 0o644); err != nil {
		t.Fatalf("write %s: %v", p7bPath, err)
	}
	out, err := exec.Command("openssl", "pkcs7", "-inform", "DER", "-in", p7bPath, "-print_certs").CombinedOutput()
	if err != nil {
		t.Fatalf("openssl pkcs7: %v\n%s", err, out)
	}
	var p7bCerts, bundleCerts [][]byte
	for rest := out; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		p7bCerts = append(p7bCerts, block.Bytes)
	}
	for rest := bundle; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		bundleCerts = append(bundleCerts, block.Bytes)
	}
	if len(bundleCerts) < 2 || !slices.EqualFunc(p7bCerts, bundleCerts, bytes.Equal) {
		t.Fatalf("ca_bundle.p7b holds %d certificates, want the %d of ca_bundle.pem", len(p7bCerts), len(bundleCerts))
	}

	// The Apple configuration profile holds the certificates of ca_bundle.pem, with identifiers and
	// version 8 UUIDs from the hashes of their keys.
	status, typ, body = get("GET", "/trust.mobileconfig")
	if status != http.StatusOK || typ != "application/x-apple-aspen-config" {
		t.Fatalf("GET /trust.mobileconfig: %d %s", status, typ)
	}
	if _, _, again := get("GET", "/trust.mobileconfig"); !bytes.Equal(again, body) {
		t.Fatal("GET /trust.mobileconfig: a second request returned another profile")
	}
	if _, err := exec.LookPath("plutil"); err == nil {
		profilePath := filepath.Join(t.TempDir(), "trust.mobileconfig")
		if err := os.WriteFile(profilePath, body, 0o644); err != nil {
			t.Fatalf("write %s: %v", profilePath, err)
		}
		if out, err := exec.Command("plutil", "-lint", profilePath).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint: %v\n%s", err, out)
		}
	}
	type plistNode struct {
		XMLName xml.Name
		Text    string      `xml:",chardata"`
		Nodes   []plistNode `xml:",any"`
	}
	var plist plistNode
	if err := xml.Unmarshal(body, &plist); err != nil || len(plist.Nodes) != 1 || plist.Nodes[0].XMLName.Local != "dict" {
		t.Fatalf("trust.mobileconfig is no plist with a dict: %v", err)
	}
	dict := func(n plistNode) map[string]plistNode {
		m := map[string]plistNode{}
		for i := 0; i+1 < len(n.Nodes); i += 2 {
			m[n.Nodes[i].Text] = n.Nodes[i+1]
		}
		return m
	}
	rootCert, err := x509.ParseCertificate(bundleCerts[0])
	if err != nil {
		t.Fatalf("parse the root CA: %v", err)
	}
	rootHash := sha256.Sum256(rootCert.RawSubjectPublicKeyInfo)
	profileID := "simple-ca." + hex.EncodeToString(rootHash[:8])
	uuidPattern := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-8[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$`)
	top := dict(plist.Nodes[0])
	uuids := []string{top["PayloadUUID"].Text}
	if top["PayloadType"].Text != "Configuration" || top["PayloadIdentifier"].Text != profileID ||
		top["PayloadDisplayName"].Text != "Test CA" || top["PayloadVersion"].Text != "1" {
		t.Fatalf("trust.mobileconfig: type %q, identifier %q, name %q, version %q", top["PayloadType"].Text,
			top["PayloadIdentifier"].Text, top["PayloadDisplayName"].Text, top["PayloadVersion"].Text)
	}
	var profileCerts [][]byte
	payloadNames := []string{"root", "issuing-ca", "short-ca"}
	for i, n := range top["PayloadContent"].Nodes {
		p := dict(n)
		wantType, wantID := "com.apple.security.root", profileID+".root"
		if i > 0 {
			wantType = "com.apple.security.pkcs1"
		}
		if i < len(payloadNames) {
			wantID = profileID + "." + payloadNames[i]
		}
		if p["PayloadType"].Text != wantType || p["PayloadIdentifier"].Text != wantID {
			t.Fatalf("trust.mobileconfig payload %d: %q %q, want %q %q", i, p["PayloadType"].Text,
				p["PayloadIdentifier"].Text, wantType, wantID)
		}
		der, err := base64.StdEncoding.DecodeString(p["PayloadContent"].Text)
		if err != nil {
			t.Fatalf("trust.mobileconfig payload %d: %v", i, err)
		}
		profileCerts = append(profileCerts, der)
		uuids = append(uuids, p["PayloadUUID"].Text)
	}
	if !slices.EqualFunc(profileCerts, bundleCerts, bytes.Equal) {
		t.Fatalf("trust.mobileconfig holds %d certificates, want the %d of ca_bundle.pem", len(profileCerts), len(bundleCerts))
	}
	for i, u := range uuids {
		if !uuidPattern.MatchString(u) || slices.Index(uuids, u) != i {
			t.Fatalf("trust.mobileconfig: UUID %q is no version 8 UUID or is not unique in %v", u, uuids)
		}
	}
	rec := httptest.NewRecorder()
	newServeMux(t.TempDir(), false, false).ServeHTTP(rec, httptest.NewRequest("GET", "/trust.mobileconfig", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /trust.mobileconfig with no ca_bundle.pem: %d, want 404", rec.Code)
	}
	if status, _, _ := get("HEAD", "/ca_cert.pem"); status != http.StatusOK {
		t.Fatalf("HEAD /ca_cert.pem: %d", status)
	}

	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/ca_key.pem", http.StatusNotFound},
		{"GET", "/issuing-ca/ca_key.pem", http.StatusNotFound},
		{"GET", "/issuing-ca/web_cert.pem", http.StatusNotFound},
		{"GET", "/missing/ca_cert.crt", http.StatusNotFound},
		{"GET", "/issuing-ca/../ca_key.pem", http.StatusNotFound},
		{"GET", "/crl.pem", http.StatusOK},
		{"POST", "/ca_cert.crt", http.StatusMethodNotAllowed},
		{"POST", "/trust.mobileconfig", http.StatusMethodNotAllowed},
		{"GET", "/acme/directory", http.StatusNotFound},
		{"GET", "/issuing-ca/acme/directory", http.StatusNotFound},
	} {
		if status, _, _ := get(c.method, c.path); status != c.status {
			t.Fatalf("%s %s: %d, want %d", c.method, c.path, status, c.status)
		}
	}
}

func TestServeAddress(t *testing.T) {
	if err := run([]string{"serve", "--address", ""}); !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("serve --address \"\": %v, want a usage error", err)
	}
}

func TestClientAddr(t *testing.T) {
	trustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	t.Cleanup(func() { trustedProxies = nil })
	for _, c := range []struct {
		peer    string
		headers []string
		want    string
	}{
		{"192.0.2.1:5000", []string{"203.0.113.7"}, "192.0.2.1"},
		{"10.0.0.1:5000", nil, "10.0.0.1"},
		{"10.0.0.1:5000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"10.0.0.1:5000", []string{"198.51.100.9, 203.0.113.7, 10.0.0.2"}, "203.0.113.7"},
		{"10.0.0.1:5000", []string{"198.51.100.9", "203.0.113.7"}, "203.0.113.7"},
		{"10.0.0.1:5000", []string{"10.0.0.5, 10.0.0.2"}, "10.0.0.5"},
		{"10.0.0.1:5000", []string{"nonsense, 203.0.113.7"}, "203.0.113.7"},
		{"10.0.0.1:5000", []string{"203.0.113.7, nonsense"}, "10.0.0.1"},
		{"[::ffff:10.0.0.1]:5000", []string{"2001:db8::7"}, "2001:db8::7"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/sign", nil)
		r.RemoteAddr = c.peer
		for _, h := range c.headers {
			r.Header.Add("X-Forwarded-For", h)
		}
		if got := clientAddr(r).String(); got != c.want {
			t.Fatalf("clientAddr from %s with %q = %s, want %s", c.peer, c.headers, got, c.want)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/api/sign", nil)
	r.RemoteAddr = "10.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	trustedProxies = nil
	if got := clientAddr(r).String(); got != "10.0.0.1" {
		t.Fatalf("clientAddr without trusted proxies = %s, want the peer 10.0.0.1", got)
	}
}

func TestHelpPage(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	caDir := t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	for _, name := range []string{"help", "docs", "tokens", "certificates"} {
		if err := cert.MakeCA(caDir, "Pages CA", 3650, name, "", "rsa"); err == nil || !strings.Contains(err.Error(), "taken") {
			t.Fatalf("makeCA --issuing-ca %s: %v, want it refused", name, err)
		}
	}

	get := func(server *httptest.Server, path string) (int, string) {
		resp, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return resp.StatusCode, string(body)
	}

	// The help is a page at /help/ with the origin of the request in its commands, linked from the
	// index page and the form, and /help redirects to it.
	without := httptest.NewServer(newServeMux(caDir, false, false))
	defer without.Close()
	status, page := get(without, "/help/")
	for _, want := range []string{"SERVER=" + without.URL + "\n", "CA_URL=" + without.URL + "\n",
		"API=" + without.URL + "/api/sign\n", "curl -s " + without.URL + "/ca_bundle.pem",
		"<title>Requesting a certificate - Test CA - simple-ca</title>", `id="errors"`, `href="#errors"`,
		`id="without-the-command-line"`, `href="#without-the-command-line"`, `data-copy="SERVER=` + without.URL,
		"/assets/webui/copy.js"} {
		if status != http.StatusOK || !strings.Contains(page, want) {
			t.Errorf("/help/: status %d, want 200 with %q", status, want)
		}
	}
	for _, path := range []string{"/", "/sign", "/help/"} {
		if _, body := get(without, path); !strings.Contains(body, `href="/help/">Signing help</a>`) {
			t.Errorf("%s does not link to /help/ in the same tab", path)
		}
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := noRedirect.Get(without.URL + "/help"); err != nil || resp.StatusCode != http.StatusTemporaryRedirect ||
		resp.Header.Get("Location") != helpPath {
		t.Errorf("/help: %v, want a redirect to %s", err, helpPath)
	} else {
		resp.Body.Close()
	}
	if status, _ := get(without, "/help/index.md"); status != http.StatusNotFound {
		t.Errorf("/help/index.md: status %d, want 404", status)
	}
	// The routes of the CAs stand beside the help.
	if status, _ := get(without, "/ca_cert.pem"); status != http.StatusOK {
		t.Errorf("/ca_cert.pem beside /help/: status %d, want 200", status)
	}

	// The token and certificate pages are served with webui alone. The index page links to no page
	// itself: its links come from /api/links, and its login dialog is there with webui alone.
	for _, path := range []string{tokensPath, certsPath} {
		if status, _ := get(without, path); status != http.StatusNotFound {
			t.Errorf("%s without webui: status %d, want 404", path, status)
		}
	}
	if _, body := get(without, "/"); !strings.Contains(body, `<div id="links"`) || strings.Contains(body, `id="login"`) ||
		strings.Contains(body, "login.js") {
		t.Error("the index page without webui: want the links box and no login dialog")
	}
	withWebUI := httptest.NewServer(newServeMux(caDir, false, true))
	defer withWebUI.Close()
	for _, path := range []string{tokensPath, certsPath} {
		if status, body := get(withWebUI, path); status != http.StatusOK || !strings.Contains(body, `href="/">All CAs</a>`) ||
			!strings.Contains(body, `id="login-cancel"`) || !strings.Contains(body, "/assets/webui/login.js") {
			t.Errorf("%s with webui: status %d, want the page linking to the index page, with the login dialog", path, status)
		}
	}
	_, body := get(withWebUI, "/")
	for _, path := range []string{tokensPath, certsPath, auditPagePath} {
		if strings.Contains(body, `href="`+path+`"`) {
			t.Errorf("the index page links to %s in its HTML", path)
		}
	}
	for _, want := range []string{`<dialog id="login"`, `id="login-open"`, `>Login with token</button>`, `id="login-cancel"`,
		"/assets/webui/oidc.js", "/assets/webui/login.js"} {
		if !strings.Contains(body, want) {
			t.Errorf("the index page with webui has no %s", want)
		}
	}

	// The guides are served with --docs alone, from the pages of docsSite, and the pages link to them.
	site := docsSite
	t.Cleanup(func() { docsSite = site })
	docsSite = fstest.MapFS{
		"index.html": {Data: []byte(`<!doctype html><title>Guides - {{.Title}} - simple-ca</title>{{template "theme" .Theme}}` +
			`<ul><li><a href="usage.html">Usage</a></li></ul>{{template "version"}}<script src="/assets/webui/copy.js"></script>`)},
		"usage.html": {Data: []byte(`<!doctype html><title>Usage - {{.Title}} - simple-ca</title>{{template "theme" .Theme}}` +
			`<h2 id="ca-create">ca create</h2><pre>{{"{{"}}.Name}}</pre>{{template "version"}}`)},
		"workload-identity/google.html": {Data: []byte(`<title>Google</title><p>federation</p>`)},
	}
	if status, _ := get(without, "/docs/"); status != http.StatusNotFound {
		t.Errorf("/docs/ without --docs: status %d, want 404", status)
	}
	for _, path := range []string{"/", "/sign", "/help/"} {
		if _, body := get(without, path); strings.Contains(body, `href="/docs/"`) {
			t.Errorf("%s links to the guides without --docs", path)
		}
	}
	withDocs := httptest.NewServer(newServeMux(caDir, true, false))
	defer withDocs.Close()
	for path, wants := range map[string][]string{
		"/docs/":                              {"<title>Guides - Test CA - simple-ca</title>", `href="usage.html"`, "/assets/webui/copy.js"},
		"/docs/usage.html":                    {"<title>Usage - Test CA - simple-ca</title>", `id="ca-create"`, "<pre>{{.Name}}</pre>"},
		"/docs/workload-identity/google.html": {"<p>federation</p>"},
		"/assets/webui/outline.js":            {"outlineMark"},
	} {
		status, body := get(withDocs, path)
		for _, want := range wants {
			if status != http.StatusOK || !strings.Contains(body, want) {
				t.Errorf("%s with --docs: status %d, want 200 with %q", path, status, want)
			}
		}
	}
	for _, path := range []string{"/docs/missing.html", "/docs/usage.md", "/docs/usage"} {
		if status, _ := get(withDocs, path); status != http.StatusNotFound {
			t.Errorf("%s with --docs: status %d, want 404", path, status)
		}
	}
	if resp, err := noRedirect.Get(withDocs.URL + "/docs"); err != nil || resp.StatusCode != http.StatusTemporaryRedirect ||
		resp.Header.Get("Location") != docsPath {
		t.Errorf("/docs: %v, want a redirect to %s", err, docsPath)
	} else {
		resp.Body.Close()
	}
	for _, path := range []string{"/", "/sign", "/help/", "/docs/"} {
		if _, body := get(withDocs, path); !strings.Contains(body, `href="/docs/" target="_blank" rel="noopener">Documentation</a>`) {
			t.Errorf("%s does not link to the guides with --docs", path)
		}
	}
	docsSite = fstest.MapFS{"usage.html": {Data: []byte("<p>no index</p>")}}
	if _, err := docsPages(docsSite); !errors.Is(err, errNoGuides) {
		t.Errorf("docsPages without index.html: %v, want %v", err, errNoGuides)
	}
}

// TestDocsEmbedded renders every page of the guides embedded by ./build.py docs, each with the menu of
// the guides, when there are any.
func TestDocsEmbedded(t *testing.T) {
	if _, err := fs.Stat(docsSite, "index.html"); err != nil {
		t.Skip("no guides embedded; ./build.py docs writes them")
	}
	pages, err := docsPages(docsSite)
	if err != nil {
		t.Fatalf("docsPages: %v", err)
	}
	caDir := t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	server := httptest.NewServer(newServeMux(caDir, true, false))
	defer server.Close()
	for name := range pages {
		path := docsPath + name
		if name == "index.html" {
			path = docsPath
		}
		resp, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `<nav aria-label="Guides"`) ||
			!strings.Contains(string(body), `aria-current="page"`) {
			t.Errorf("%s: status %d, want the page of the guide with the menu marking it", path, resp.StatusCode)
		}
	}
}
