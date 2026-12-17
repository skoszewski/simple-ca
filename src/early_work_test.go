package main

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// freshGuard gives the routes that check credentials a guard without the refusals of other tests,
// and free refusals in a row before a client is held back.
func freshGuard(t *testing.T, free int) {
	t.Helper()
	shared, was := guard, authFreeFailures
	guard, authFreeFailures = newAuthGuard(), free
	t.Cleanup(func() { guard, authFreeFailures = shared, was })
}

// post sends body as application/json to url and returns the status and the text of the answer.
func post(t *testing.T, url, body string, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("POST", url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(text)
}

// TestNoDatabaseNoWork checks that the routes that take a token, a setup code or a secret code
// from anyone answer a tree with none of them as before, and that they make no file for it.
func TestNoDatabaseNoWork(t *testing.T) {
	freshGuard(t, 100)
	caDir := secretCA(t)
	server := httptest.NewServer(newServeMux(caDir, false))
	defer server.Close()
	listing := func() []string {
		var names []string
		filepath.WalkDir(caDir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && d.Name() != "audit.log" {
				rel, _ := filepath.Rel(caDir, path)
				names = append(names, rel)
			}
			return nil
		})
		slices.Sort(names)
		return names
	}
	before := listing()

	for path, body := range map[string]string{
		"/api/token-setup":    `{"code": "x"}`,
		"/api/get-secret":     `{"code": "x"}`,
		"/api/token-describe": `{"token": "x.y.z"}`,
	} {
		if status, text := post(t, server.URL+path, body); status != http.StatusUnauthorized {
			t.Errorf("POST %s: %d %s, want 401", path, status, text)
		}
	}
	req, err := http.NewRequest("GET", server.URL+"/api/links", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer x.y.z")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/links with a token no CA holds: %d, want 401", resp.StatusCode)
	}
	if after := listing(); !slices.Equal(before, after) {
		t.Errorf("the files after the requests:\n%v\nwant those before:\n%v", after, before)
	}

	token, err := tokens.MakeToken(caDir, "alice", time.Hour, []string{"certs"}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status, text := post(t, server.URL+"/api/token-describe", `{"token": "`+token+`"}`); status != http.StatusOK {
		t.Errorf("describe of a token of a CA with tokens-db.json: %d %s, want 200", status, text)
	}
	if status, text := post(t, server.URL+"/api/token-describe", `{"token": "`+token+`x"}`); status != http.StatusUnauthorized {
		t.Errorf("describe of a forged token: %d %s, want 401", status, text)
	}
}

// TestScriptsOfFeatures checks that the scripts of the pages that serve does not serve answer 404,
// and that no script is left out of the lists that decide it.
func TestScriptsOfFeatures(t *testing.T) {
	caDir := t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	entries, err := webuiScripts.ReadDir("assets/webui")
	if err != nil {
		t.Fatal(err)
	}
	always := []string{"copy.js", "get-secret.js", "index.js", "oidc.js", "picker.js", "self-cert.js", "setup.js",
		"sign.js", "theme.js", "time.js", "token-describe.js"}
	for _, e := range entries {
		name := e.Name()
		if !slices.Contains(always, name) && !slices.Contains(webuiOnlyScripts, name) && !slices.Contains(siteOnlyScripts, name) {
			t.Errorf("%s is in none of the lists of the scripts served by default, with --webui or with --site", name)
		}
	}

	t.Cleanup(func() { siteDir = "" })
	for _, c := range []struct {
		webui, site bool
	}{{false, false}, {true, false}, {false, true}, {true, true}} {
		if !c.site {
			siteDir = ""
		} else {
			siteDir = t.TempDir()
		}
		server := httptest.NewServer(newServeMux(caDir, c.webui))
		for _, e := range entries {
			name := e.Name()
			want := http.StatusOK
			if slices.Contains(webuiOnlyScripts, name) && !c.webui || slices.Contains(siteOnlyScripts, name) && !c.site {
				want = http.StatusNotFound
			}
			resp, err := http.Get(server.URL + "/assets/webui/" + name)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("webui %v site %v: /assets/webui/%s: %d, want %d", c.webui, c.site, name, resp.StatusCode, want)
			}
		}
		server.Close()
	}
}

// TestCredentialBeforeBody checks that the routes of the signing API answer a request whose
// credential is refused or missing with 401, and a client held back with 429, whatever its body,
// and a bad body of an accepted token with 400 or 413 as before.
func TestCredentialBeforeBody(t *testing.T) {
	caDir := t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	token, err := tokens.MakeToken(caDir, "signer", time.Hour, []string{"sign", "crl"}, []string{"*"}, []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{"/api/sign": "{not json", "/api/crl": "{not json", "/api/federation-token": `{"x": 1}`}
	big := `{"csr": "` + strings.Repeat("A", signMaxBody) + `"}`
	run := func(free int) *httptest.Server {
		freshGuard(t, free)
		return httptest.NewServer(newServeMux(caDir, false))
	}

	server := run(100)
	defer server.Close()
	for path, body := range bad {
		for name, c := range map[string]struct {
			header []string
			want   int
		}{
			"no token":       {nil, http.StatusUnauthorized},
			"a forged token": {[]string{"Authorization", "Bearer " + token + "x"}, http.StatusUnauthorized},
		} {
			header := append([]string{"Content-Type", "application/json"}, c.header...)
			if status, text := post(t, server.URL+path, body, header...); status != c.want {
				t.Errorf("POST %s with %s and a bad body: %d %s, want %d", path, name, status, text, c.want)
			}
		}
	}
	header := []string{"Authorization", "Bearer " + token}
	for path, want := range map[string]int{"/api/sign": http.StatusBadRequest, "/api/crl": http.StatusBadRequest,
		"/api/federation-token": http.StatusForbidden} {
		if status, text := post(t, server.URL+path, bad[path], header...); status != want {
			t.Errorf("POST %s with a token and a bad body: %d %s, want %d", path, status, text, want)
		}
	}
	for _, path := range []string{"/api/sign", "/api/crl"} {
		if status, text := post(t, server.URL+path, big, header...); status != http.StatusRequestEntityTooLarge {
			t.Errorf("POST %s with a token and a large body: %d %s, want 413", path, status, text)
		}
	}
	if status, text := post(t, server.URL+"/api/crl", `{"days": 1}`, header...); status != http.StatusOK {
		t.Errorf("POST /api/crl with a token and a good body: %d %s, want 200", status, text)
	}

	held := run(1)
	defer held.Close()
	for range 2 {
		post(t, held.URL+"/api/sign", `{}`, "Authorization", "Bearer x")
	}
	for path, body := range bad {
		if status, text := post(t, held.URL+path, body, header...); status != http.StatusTooManyRequests {
			t.Errorf("POST %s of a held client with a bad body: %d %s, want 429", path, status, text)
		}
	}
}
