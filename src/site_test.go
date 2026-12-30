package main

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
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
		"dnf/index.html": "<p>the RPM repository</p>", "dnf/repodata/repomd.xml": "<repomd/>",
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
	t.Cleanup(func() { siteDir, siteURL, siteURLParts = "", "", nil })

	// With a site directory, its docs/, downloads/, apt/ and dnf/ are served below their routes, the root
	// page shows the introduction with the buttons, and the header links start with the guides.
	siteDir = site
	server := httptest.NewServer(newServeMux(caDir, false))
	defer server.Close()
	for path, want := range map[string]string{
		"/docs/": "<p>the guides</p>", "/docs/usage.html": "<p>usage</p>", "/downloads/": "<p>the archives</p>",
		"/downloads/a.tar.gz": "archive data", "/apt/": "<p>the repository</p>", "/apt/Packages": "Package: simple-ca\n",
		"/dnf/": "<p>the RPM repository</p>", "/dnf/repodata/repomd.xml": "<repomd/>",
	} {
		if resp, body := get(server, path); resp.StatusCode != http.StatusOK || body != want {
			t.Errorf("%s: status %d, body %q, want 200 with %q", path, resp.StatusCode, body, want)
		}
	}
	for _, path := range []string{"/docs", "/downloads", "/apt", "/dnf"} {
		if resp, _ := get(server, path); resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != path+"/" {
			t.Errorf("%s: status %d, location %q, want a redirect to %s/", path, resp.StatusCode, resp.Header.Get("Location"), path)
		}
	}
	if resp, _ := get(server, "/docs/missing.html"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("/docs/missing.html: status %d, want 404", resp.StatusCode)
	}
	if resp, body := get(server, "/"); resp.StatusCode != http.StatusOK || strings.Contains(body, "the landing page") ||
		!strings.Contains(body, `href="/downloads/"`) || !strings.Contains(body, `href="/apt/"`) ||
		!strings.Contains(body, `href="/dnf/"`) || strings.Contains(body, "Documentation") {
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
	if err := os.WriteFile(filepath.Join(caDir, simpleca.ThemeFile), []byte(`{"light": {"head": "#7c2d12"}, "dark": {"head": "#431407"}}`), 0o644); err != nil {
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

	// A site of the guides alone, read on each request, serves no downloads or repositories and
	// shows no introduction; given them back one by one, it shows each that is there.
	binaries := t.TempDir()
	for _, dir := range []string{"downloads", "apt", "dnf"} {
		if err := os.Rename(filepath.Join(site, dir), filepath.Join(binaries, dir)); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/downloads/", "/downloads", "/apt/Packages", "/apt", "/dnf/", "/dnf"} {
		if resp, _ := get(server, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s of a site of the guides alone: status %d, want 404", path, resp.StatusCode)
		}
	}
	if _, body := get(server, "/"); strings.Contains(body, "creates and manages") {
		t.Error("/ of a site of the guides alone shows the introduction")
	}
	if _, body := get(server, "/api/links"); !strings.Contains(body, `"href":"/docs/"`) {
		t.Errorf("/api/links of a site of the guides alone: %s, want the guides", body)
	}
	there := map[string]bool{}
	for _, dir := range []string{"dnf", "downloads", "apt"} {
		if err := os.Rename(filepath.Join(binaries, dir), filepath.Join(site, dir)); err != nil {
			t.Fatal(err)
		}
		there[dir] = true
		_, body := get(server, "/")
		for _, part := range siteParts {
			if shown := strings.Contains(body, `href="`+part+`"`); shown != there[strings.Trim(part, "/")] {
				t.Errorf("/ of a site with %v: button of %s %v", slices.Collect(maps.Keys(there)), part, shown)
			}
		}
	}

	// checkSiteURL asks a site on another web server which downloads and repositories it has.
	remote := http.NewServeMux()
	for _, path := range []string{"/full/downloads/", "/full/apt/", "/full/dnf/", "/some/dnf/", "/broken/apt/"} {
		remote.HandleFunc("GET "+path+"{$}", func(w http.ResponseWriter, r *http.Request) {})
	}
	remote.HandleFunc("GET /broken/downloads/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "broken", http.StatusInternalServerError)
	})
	other := httptest.NewServer(remote)
	defer other.Close()
	siteDir = ""
	for path, want := range map[string]struct {
		parts map[string]bool
		err   string
	}{
		"/full/":   {map[string]bool{downloadsPath: true, aptPath: true, dnfPath: true}, ""},
		"/some/":   {map[string]bool{dnfPath: true}, ""},
		"/guides/": {map[string]bool{}, ""},
		"/broken/": {map[string]bool{aptPath: true}, "500 Internal Server Error"},
	} {
		siteURL = other.URL + path
		got, err := checkSiteURL()
		if !maps.Equal(got, want.parts) || (want.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want.err)) {
			t.Errorf("checkSiteURL of %s: %v, %v, want %v, %q", path, got, err, want.parts, want.err)
		}
	}

	// With the address of a site on another web server, nothing more is served, and the footer of the
	// pages links its guides, and its downloads and repositories when it has them.
	siteURL = "https://site.example.com/simple-ca/"
	siteURLParts = map[string]bool{downloadsPath: true, aptPath: true, dnfPath: true}
	linked := httptest.NewServer(newServeMux(caDir, false))
	defer linked.Close()
	for _, path := range []string{"/docs/", "/downloads/a.tar.gz", "/apt/Packages", "/dnf/", siteThemePath} {
		if resp, _ := get(linked, path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s with a site address: status %d, want 404", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/", "/sign", "/help/"} {
		_, body := get(linked, path)
		for _, want := range []string{`href="https://site.example.com/simple-ca/docs/">Documentation</a>`,
			`href="https://site.example.com/simple-ca/downloads/">Downloads</a>`, `href="https://site.example.com/simple-ca/apt/">Apt</a>`,
			`href="https://site.example.com/simple-ca/dnf/">Dnf</a>`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s with a site address lacks %s", path, want)
			}
		}
	}
	if _, body := get(linked, "/"); strings.Contains(body, "creates and manages") {
		t.Error("/ with a site address shows the introduction")
	}
	if _, body := get(linked, "/api/links"); strings.Contains(body, "Documentation") {
		t.Errorf("/api/links with a site address: %s, want no guides", body)
	}
	siteURLParts = map[string]bool{dnfPath: true}
	if _, body := get(linked, "/"); !strings.Contains(body, ">Dnf</a>") || strings.Contains(body, ">Downloads</a>") || strings.Contains(body, ">Apt</a>") {
		t.Error("/ with the address of a site with the dnf repository alone: want its link alone")
	}
	siteURLParts = nil
	for _, path := range []string{"/", "/sign", "/help/"} {
		if _, body := get(linked, path); !strings.Contains(body, `href="https://site.example.com/simple-ca/docs/">Documentation</a>`) ||
			strings.Contains(body, ">Downloads</a>") || strings.Contains(body, ">Apt</a>") || strings.Contains(body, ">Dnf</a>") {
			t.Errorf("%s with the address of a site of the guides alone: want Documentation alone", path)
		}
	}
}
