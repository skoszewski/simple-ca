package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

func TestServeSite(t *testing.T) {
	caDir, site, outside := t.TempDir(), t.TempDir(), t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	for name, data := range map[string]string{
		"docs/index.html": "<p>the guides</p>", "docs/usage.html": "<p>usage</p>",
		"downloads/index.html": "<p>the archives</p>", "downloads/a.tar.gz": "archive data",
		"apt/index.html": "<p>the repository</p>", "apt/Packages": "Package: simple-ca\n",
		"index.html": "<p>the landing page</p>",
	} {
		p := filepath.Join(site, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("secret data"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlink := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(site, "docs", "escape")) == nil
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(server *httptest.Server, path string) (*http.Response, string) {
		t.Helper()
		resp, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return resp, string(body)
	}
	t.Cleanup(func() { siteDir, siteURL = "", "" })

	// With a site directory, its docs/, downloads/ and apt/ are served below their routes, the root
	// page shows the introduction with the buttons, and the header links start with the guides.
	siteDir = site
	server := httptest.NewServer(newServeMux(caDir, false))
	defer server.Close()
	for path, want := range map[string]string{
		"/docs/": "<p>the guides</p>", "/docs/usage.html": "<p>usage</p>", "/downloads/": "<p>the archives</p>",
		"/downloads/a.tar.gz": "archive data", "/apt/": "<p>the repository</p>", "/apt/Packages": "Package: simple-ca\n",
	} {
		if resp, body := get(server, path); resp.StatusCode != http.StatusOK || body != want {
			t.Errorf("%s: status %d, body %q, want 200 with %q", path, resp.StatusCode, body, want)
		}
	}
	for _, path := range []string{"/docs", "/downloads", "/apt"} {
		if resp, _ := get(server, path); resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != path+"/" {
			t.Errorf("%s: status %d, location %q, want a redirect to %s/", path, resp.StatusCode, resp.Header.Get("Location"), path)
		}
	}
	if resp, _ := get(server, "/docs/missing.html"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("/docs/missing.html: status %d, want 404", resp.StatusCode)
	}
	if resp, body := get(server, "/"); resp.StatusCode != http.StatusOK || strings.Contains(body, "the landing page") ||
		!strings.Contains(body, `href="/downloads/"`) || !strings.Contains(body, `href="/apt/"`) ||
		!strings.Contains(body, "sm:grid-cols-[repeat(2,minmax(0,33rem))]") || strings.Contains(body, "Documentation") {
		t.Errorf("/ with a site directory: status %d, want the introduction with the buttons and no footer link", resp.StatusCode)
	}
	if _, body := get(server, "/api/links"); !strings.HasPrefix(body, `{"links":[{"label":"Documentation","href":"/docs/"},{"label":"Set up a token"`) {
		t.Errorf("/api/links with a site directory: %s, want the guides first", body)
	}
	// The pages of the site take the colours of theme.json of the root CA, read on each request.
	if resp, body := get(server, siteThemePath); resp.StatusCode != http.StatusOK || body != "" ||
		resp.Header.Get("Content-Type") != "text/css; charset=utf-8" {
		t.Errorf("%s without theme.json: status %d, %q, %q, want an empty stylesheet", siteThemePath, resp.StatusCode,
			resp.Header.Get("Content-Type"), body)
	}
	if err := os.WriteFile(filepath.Join(caDir, themeFile), []byte(`{"light": {"head": "#7c2d12"}, "dark": {"head": "#431407"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, body := get(server, siteThemePath); !strings.Contains(body, `:root:not([data-theme="dark"]) { --head: #7c2d12; }`) ||
		!strings.Contains(body, `:root:root[data-theme="dark"] { --head: #431407; }`) {
		t.Errorf("%s with theme.json: %q, want its colours", siteThemePath, body)
	}
	if symlink {
		if resp, body := get(server, "/docs/escape"); resp.StatusCode == http.StatusOK || strings.Contains(body, "secret data") {
			t.Errorf("/docs/escape: status %d, want a link out of the site refused", resp.StatusCode)
		}
	}

	// With the address of a site on another web server, nothing more is served, and the footer of the
	// pages links its guides, downloads and apt repository.
	siteDir, siteURL = "", "https://site.example.com/simple-ca/"
	linked := httptest.NewServer(newServeMux(caDir, false))
	defer linked.Close()
	for _, path := range []string{"/docs/", "/downloads/a.tar.gz", "/apt/Packages", siteThemePath} {
		if resp, _ := get(linked, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s with a site address: status %d, want 404", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/", "/sign", "/help/"} {
		_, body := get(linked, path)
		for _, want := range []string{`href="https://site.example.com/simple-ca/docs/">Documentation</a>`,
			`href="https://site.example.com/simple-ca/downloads/">Downloads</a>`, `href="https://site.example.com/simple-ca/apt/">Apt</a>`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s with a site address lacks %s", path, want)
			}
		}
	}
	if _, body := get(linked, "/"); strings.Contains(body, "minmax(0,33rem)") {
		t.Error("/ with a site address shows the introduction")
	}
	if _, body := get(linked, "/api/links"); strings.Contains(body, "Documentation") {
		t.Errorf("/api/links with a site address: %s, want no guides", body)
	}
}
