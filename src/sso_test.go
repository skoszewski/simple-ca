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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/oidc"
)

// ssoTestProvider starts a test OIDC provider, which signs ID tokens of the client simple-ca for
// users named by preferred_username, and returns it with the function making them.
func ssoTestProvider(t *testing.T) (*httptest.Server, func(user string) string) {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks"})
		case "/jwks":
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig",
				"n": b64(key.N.Bytes()), "e": "AQAB"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idp.Close)
	return idp, func(user string) string {
		now := time.Now().Unix()
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		payload, _ := json.Marshal(map[string]any{"iss": idp.URL, "aud": "simple-ca", "sub": "subject-" + user,
			"iat": now, "exp": now + 300, "nonce": simpleca.RandomID(), "preferred_username": user})
		signed := b64(header) + "." + b64(payload)
		digest := sha256.Sum256([]byte(signed))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return signed + "." + b64(sig)
	}
}

func TestSSOProviders(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	rootDir := t.TempDir()
	if err := cert.MakeCA(rootDir, "Root CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	first, firstToken := ssoTestProvider(t)
	second, secondToken := ssoTestProvider(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()

	server := httptest.NewServer(newServeMux(rootDir, true))
	defer server.Close()
	do := func(method, target string, body any) (int, any) {
		t.Helper()
		j, _ := json.Marshal(body)
		req, err := http.NewRequest(method, server.URL+target, bytes.NewReader(j))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		defer resp.Body.Close()
		var answer any
		json.NewDecoder(resp.Body).Decode(&answer)
		return resp.StatusCode, answer
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(rootDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(oidc.UsersFile, `{"profiles": [{"name": "ca-admin", "token": {"valid": "8h", "scopes": ["tokens", "certs"]}}],
  "rules": [{"users": ["alice", "bob"], "profile": "ca-admin"}]}`)

	// Without the sign-in, /api/sso is off.
	if status, _ := do("GET", "/api/sso", nil); status != http.StatusNotFound {
		t.Errorf("GET /api/sso without a provider: %d, want 404", status)
	}

	config := func(providers string) {
		t.Helper()
		write(simpleca.ConfigFile, `{"sso_providers": [`+providers+`]}`)
	}
	provider := func(id, label, kind string, idp *httptest.Server) string {
		return fmt.Sprintf(`{"id": %q, "label": %q, "provider": %q, "issuer": %q, "client_id": "simple-ca"}`, id, label, kind, idp.URL)
	}
	config(provider("staff", "Staff", "keycloak", first) + "," + provider("partners", "Partners", "entra", second))
	status, answer := do("GET", "/api/sso", nil)
	list, _ := answer.([]any)
	if status != http.StatusOK || len(list) != 2 {
		t.Fatalf("GET /api/sso: %d %v, want two providers", status, answer)
	}
	for i, want := range [][3]string{{"staff", "Staff", "Keycloak"}, {"partners", "Partners", "Microsoft Entra ID"}} {
		got, _ := list[i].(map[string]any)
		if got["id"] != want[0] || got["label"] != want[1] || got["vendor"] != want[2] {
			t.Errorf("provider %d of /api/sso: %v, want id %s, label %s, vendor %s", i, got, want[0], want[1], want[2])
		}
	}
	if status, answer := do("GET", "/api/oidc", nil); status != http.StatusOK || answer.(map[string]any)["id"] != "staff" {
		t.Errorf("GET /api/oidc: %d %v, want the first provider", status, answer)
	}

	// The ID token of a provider is exchanged at that provider; without one, at the default.
	exchange := func(provider, raw string) (int, any) {
		body := map[string]string{"id_token": raw}
		if provider != "" {
			body["provider"] = provider
		}
		return do("POST", "/api/oidc-token", body)
	}
	if status, answer := exchange("partners", secondToken("alice")); status != http.StatusOK {
		t.Errorf("sign-in of alice at partners: %d %v, want 200", status, answer)
	}
	if status, answer := exchange("staff", secondToken("bob")); status != http.StatusUnauthorized {
		t.Errorf("an ID token of partners at staff: %d %v, want 401", status, answer)
	}
	if status, answer := exchange("", firstToken("bob")); status != http.StatusOK {
		t.Errorf("sign-in of bob without a provider: %d %v, want 200 at the first provider", status, answer)
	}
	if status, answer := exchange("nobody", firstToken("bob")); status != http.StatusBadRequest {
		t.Errorf("sign-in at an unknown provider: %d %v, want 400", status, answer)
	}

	// A provider that cannot be reached is left out of the list.
	config(provider("staff", "Staff", "keycloak", first) + "," + provider("gone", "Gone", "generic", dead))
	status, answer = do("GET", "/api/sso", nil)
	list, _ = answer.([]any)
	if status != http.StatusOK || len(list) != 1 || list[0].(map[string]any)["id"] != "staff" {
		t.Errorf("GET /api/sso with a provider gone: %d %v, want the provider staff alone", status, answer)
	}

	// oidc and sso_providers exclude each other.
	write(simpleca.ConfigFile, `{"oidc": {"issuer": "`+first.URL+`", "client_id": "simple-ca"}, "sso_providers": [`+
		provider("staff", "Staff", "keycloak", first)+`]}`)
	if status, _ := do("GET", "/api/sso", nil); status != http.StatusInternalServerError {
		t.Errorf("GET /api/sso with oidc and sso_providers: %d, want 500", status)
	}
}
