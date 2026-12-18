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

package tokens

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/jose"
	"github.com/skoszewski/simple-storage/files"
	"github.com/skoszewski/simple-storage/files/localfs"
)

// loadToken returns the token name of tokens-db.json of caDir.
func loadToken(t *testing.T, caDir, name string) *APIToken {
	t.Helper()
	db, err := LoadTokens(caDir)
	if err != nil || db.Tokens[name] == nil {
		t.Fatalf("the token %s of %s: %v", name, caDir, err)
	}
	return db.Tokens[name]
}

func TestMakeToken(t *testing.T) {
	for _, keyType := range []string{"rsa", "ec"} {
		root := newRoot(t, keyType)
		jwt, err := MakeToken(root.dir, "deploy", time.Hour, []string{"sign"}, []string{"server", "user"}, []string{"Example.COM."}, nil, nil)
		if err != nil {
			t.Fatalf("MakeToken: %v", err)
		}
		info, err := os.Stat(filepath.Join(root.dir, TokensFile))
		if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, want mode 0600", TokensFile, err)
		}
		if simpleca.FileExists(filepath.Join(root.dir, TokensFile+".lock")) || simpleca.FileExists(filepath.Join(root.dir, TokensFile+".tmp")) {
			t.Fatalf("MakeToken left the lock or the temporary file of %s", TokensFile)
		}
		tok := loadToken(t, root.dir, "deploy")
		if !slices.Equal(tok.Domains, []string{"example.com"}) || !slices.Equal(tok.Types, []string{"server", "user"}) ||
			!slices.Equal(tok.Scopes, []string{"sign"}) || tok.Expires.Sub(tok.Issued) != time.Hour || tok.ID == "" ||
			!tok.Active(time.Now()) {
			t.Fatalf("token entry %+v, want the domains, types and validity given and the scope sign", tok)
		}

		// The JWT holds the token, signed with the CA key.
		jwks, err := CAJWKS(root.dir)
		if err != nil {
			t.Fatal(err)
		}
		header, claims := verifyJWT(t, jwt, jwks)
		if header["alg"] != jose.JWTAlg(root.key.Public()) || claims["jti"] != tok.ID || claims["sub"] != "deploy" ||
			claims["scope"] != "sign" || claims["iat"] != float64(tok.Issued.Unix()) ||
			claims["exp"] != float64(tok.Expires.Unix()) || claims["iss"] != nil || claims["aud"] != nil {
			t.Fatalf("JWT %v %v, want the claims of the token deploy", header, claims)
		}
	}
}

func TestMakeTokenRefused(t *testing.T) {
	root := newRoot(t, "ec")
	if _, err := MakeToken(root.dir, "deploy", time.Hour, []string{"sign"}, []string{"server"}, []string{"example.com"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	type tokenArgs struct {
		name                                 string
		valid                                time.Duration
		scopes, types, domains, ips, clients []string
	}
	type refusal struct {
		args tokenArgs
		want string
	}
	cases := []refusal{
		{tokenArgs{name: "deploy", types: []string{"server"}, domains: []string{"example.com"}}, `token "deploy" exists`},
		{tokenArgs{name: "bad name", types: []string{"server"}, domains: []string{"example.com"}}, "kebab-case"},
		{tokenArgs{name: "other", types: []string{"nosuch"}, domains: []string{"example.com"}}, `unknown type "nosuch"`},
		{tokenArgs{name: "other", types: []string{"server"}}, "needs a domain or an IP address"},
		{tokenArgs{name: "other", types: []string{"server"}, domains: []string{"192.0.2.1"}}, "is not a domain name"},
		{tokenArgs{name: "scoped", scopes: []string{"admin"}}, `unknown scope "admin"`},
		{tokenArgs{name: "scoped", scopes: []string{"tokens"}, domains: []string{"example.com"}}, "need the scope sign"},
		{tokenArgs{name: "scoped", scopes: []string{"tokens"}, types: []string{"server"}}, "need the scope sign"},
		{tokenArgs{name: "all", scopes: []string{"*", "tokens"}}, "must be given alone"},
		{tokenArgs{name: "all", types: []string{"*", "server"}}, "must be given alone"},
		{tokenArgs{name: "all", scopes: []string{"*"}}, "needs a domain or an IP address"},
		{tokenArgs{name: "ips", domains: []string{"*"}, clients: []string{"*"}}, `client "*"`},
		{tokenArgs{name: "short", valid: time.Millisecond, domains: []string{"example.com"}}, "at least 1s"},
	}
	for _, name := range []string{"Servers", "lab_servers", "lab--servers", "-lab", "lab-", "lab.servers"} {
		cases = append(cases, refusal{tokenArgs{name: name, types: []string{"server"}, domains: []string{"example.com"}}, "kebab-case"})
	}
	for _, ips := range [][]string{{"300.1.2.3"}, {"10.0.0.0/33"}, {"fe80::1%en0"}, {"example.com"}} {
		cases = append(cases,
			refusal{tokenArgs{name: "ips", types: []string{"server"}, ips: ips}, "is not an IP address"},
			refusal{tokenArgs{name: "ips", types: []string{"server"}, domains: []string{"*"}, clients: ips}, "is not an IP address"})
	}
	for _, c := range cases {
		valid := c.args.valid
		if valid == 0 {
			valid = time.Hour
		}
		// A case without scopes is a token of the scope sign, the default of token create.
		scopes := c.args.scopes
		if scopes == nil {
			scopes = []string{"sign"}
		}
		_, err := MakeToken(root.dir, c.args.name, valid, scopes, c.args.types, c.args.domains, c.args.ips, c.args.clients)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("MakeToken %+v: %v, want an error with %q", c.args, err, c.want)
		}
	}
	if db, err := LoadTokens(root.dir); err != nil || !slices.Equal(slices.Sorted(maps.Keys(db.Tokens)), []string{"deploy"}) {
		t.Errorf("tokens after the refused ones: %v, want deploy alone", err)
	}
}

func TestMakeTokenScopesAndAddresses(t *testing.T) {
	root := newRoot(t, "ec")
	if _, err := MakeToken(root.dir, "all", time.Hour, []string{"*"}, []string{"*"}, []string{"example.com"}, nil, nil); err != nil {
		t.Fatalf("MakeToken --scope * --type *: %v", err)
	}
	if all := loadToken(t, root.dir, "all"); !all.HasScope("certs") || !all.HasScope("crl") || !Allows(all.Types, "user") ||
		!slices.Equal(all.Scopes, []string{"*"}) {
		t.Errorf("the token all: %+v, want every scope and every type", all)
	}
	if _, err := MakeToken(root.dir, "ips", time.Hour, []string{"sign"}, []string{"server"}, []string{"*"},
		[]string{"192.0.2.10", "10.1.2.3/8", "2001:db8::/32", "*"}, []string{"192.168.1.4", "172.16.1.0/12"}); err != nil {
		t.Fatalf("MakeToken with * and IP addresses: %v", err)
	}
	if ips := loadToken(t, root.dir, "ips"); !slices.Equal(ips.IPs, []string{"192.0.2.10/32", "10.0.0.0/8", "2001:db8::/32", "*"}) ||
		!slices.Equal(ips.Domains, []string{"*"}) || !slices.Equal(ips.Clients, []string{"192.168.1.4/32", "172.16.0.0/12"}) {
		t.Errorf("token entry %+v, want the IP prefixes and the clients masked and the domain *", ips)
	}

	// Scopes are kept in the order of TokenScopes; a token without sign needs no names.
	if _, err := MakeToken(root.dir, "pages", time.Hour, []string{"audit", "crl", "tokens", "certs"}, nil, nil, nil, nil); err != nil {
		t.Fatalf("MakeToken of page scopes: %v", err)
	}
	if pages := loadToken(t, root.dir, "pages"); !slices.Equal(pages.Scopes, []string{"tokens", "certs", "crl", "audit"}) ||
		pages.HasScope("sign") {
		t.Errorf("the token pages: %+v, want the scopes tokens, certs, crl and audit", pages)
	}
}

func TestMakeTokenOfIssuingCA(t *testing.T) {
	root := newRoot(t, "rsa")
	issuing := newIssuing(t, root, "lab-servers2", "ec")
	writeConfig(t, root.dir, `{"types": {"web-server": {"key_usage": ["digitalSignature"], "ext_key_usage": ["serverAuth"]}}}`)
	jwt, err := MakeToken(issuing.dir, "web", time.Hour, []string{"sign"}, []string{"web-server"}, []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatalf("MakeToken of a type of the root simple-ca.json in an issuing CA: %v", err)
	}
	jwks, err := CAJWKS(issuing.dir)
	if err != nil {
		t.Fatal(err)
	}
	if header, _ := verifyJWT(t, jwt, jwks); header["alg"] != "ES256" {
		t.Errorf("JWT of the issuing CA: %v, want ES256", header)
	}
	loadToken(t, issuing.dir, "web")
	if simpleca.FileExists(filepath.Join(root.dir, TokensFile)) {
		t.Errorf("the token of the issuing CA is in %s of the root CA", TokensFile)
	}
}

func TestMakeTokenOutsideCA(t *testing.T) {
	if _, err := MakeToken(t.TempDir(), "deploy", time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil); err == nil {
		t.Error("MakeToken outside a CA succeeded, want an error")
	}
	root := newRoot(t, "ec")
	copied := t.TempDir()
	b, err := os.ReadFile(filepath.Join(root.dir, "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copied, "ca_cert.pem"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := MakeToken(copied, "deploy", time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "not a CA directory") {
		t.Errorf("MakeToken with a CA certificate alone: %v, want an error", err)
	}
}

func TestAddTokenSetupCode(t *testing.T) {
	root := newRoot(t, "rsa")
	issuing := newIssuing(t, root, "issuing-ca", "rsa")
	for _, c := range []struct {
		setupValid   time.Duration
		setupClients []string
		want         string
	}{
		{0, []string{"10.0.0.0/8"}, "need a setup code"},
		{-time.Hour, nil, "need a setup code"},
		{500 * time.Millisecond, nil, "at least 1s"},
		{time.Hour, []string{"10.0.0.0/33"}, "setup code network"},
	} {
		if _, err := AddToken(issuing.dir, "bad", nil, time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil,
			c.setupValid, c.setupClients); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("AddToken with a setup code of %v %v: %v, want an error with %q", c.setupValid, c.setupClients, err, c.want)
		}
	}

	// A token with a setup code is pending: it has its JWT ID but no JWT, and expires with the code.
	code, err := AddToken(issuing.dir, "remote", nil, 8*time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil, time.Hour, nil)
	if err != nil {
		t.Fatalf("AddToken with a setup code: %v", err)
	}
	if ok, _ := regexp.MatchString(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`, code); !ok {
		t.Fatalf("setup code %q, want four groups of four base32 characters", code)
	}
	tok := loadToken(t, issuing.dir, "remote")
	if !tok.Pending() || tok.Revoked() || tok.ID == "" || tok.Setup.Code != SetupCodeHash(code) || tok.Setup.Clients != nil ||
		tok.Setup.Valid != "8h" || tok.Expires.Sub(tok.Issued) != time.Hour || tok.Active(time.Now()) {
		t.Fatalf("the pending token: %+v %+v, want a setup code valid for 1h and a JWT ID", tok, tok.Setup)
	}
	if valid, err := tok.Setup.Validity(); err != nil || valid != 8*time.Hour {
		t.Errorf("the validity after the exchange: %v, %v, want 8h", valid, err)
	}
	if _, err := AddToken(issuing.dir, "far", nil, time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil, time.Hour,
		[]string{"10.1.2.3/8", "192.0.2.7"}); err != nil {
		t.Fatal(err)
	}
	if far := loadToken(t, issuing.dir, "far"); !slices.Equal(far.Setup.Clients, []string{"10.0.0.0/8", "192.0.2.7/32"}) {
		t.Errorf("the networks of the setup code: %v, want them masked", far.Setup.Clients)
	}
}

func TestSetupCodeHash(t *testing.T) {
	setup, code, err := NewTokenSetup(2*time.Hour, time.Minute, nil)
	if err != nil || setup == nil || setup.Valid != "2h" {
		t.Fatalf("NewTokenSetup: %+v, %v", setup, err)
	}
	want := setup.Code
	for _, given := range []string{code, strings.ToLower(code), strings.ReplaceAll(code, "-", ""),
		" " + strings.ReplaceAll(code, "-", " ") + " "} {
		if got := SetupCodeHash(given); got != want {
			t.Errorf("SetupCodeHash(%q) = %s, want %s", given, got, want)
		}
	}
	if ok, _ := regexp.MatchString(`^[0-9a-f]{64}$`, want); !ok || SetupCodeHash("AAAA-BBBB-CCCC-DDDD") == want {
		t.Errorf("SetupCodeHash = %s, want the hex SHA-256 of the code alone", want)
	}
	if setup, code, err := NewTokenSetup(time.Hour, 0, nil); setup != nil || code != "" || err != nil {
		t.Errorf("NewTokenSetup without a setup code: %+v, %q, %v, want none", setup, code, err)
	}
}

func TestTokenSetupValidity(t *testing.T) {
	for valid, want := range map[string]time.Duration{"8h": 8 * time.Hour, "30": 30 * time.Minute, "1h0m0s": time.Hour,
		"90m0s": 90 * time.Minute} {
		if got, err := (&TokenSetup{Valid: valid}).Validity(); err != nil || got != want {
			t.Errorf("Validity of %q = %v, %v, want %v", valid, got, err, want)
		}
	}
	if _, err := (&TokenSetup{Valid: "8 hours"}).Validity(); err == nil {
		t.Error("Validity of \"8 hours\" succeeded, want an error")
	}
}

func TestTokenStates(t *testing.T) {
	now := time.Now()
	active := &APIToken{ID: "id", Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour)}
	expired := &APIToken{ID: "id", Issued: now.Add(-2 * time.Hour), Expires: now.Add(-time.Hour)}
	revoked := &APIToken{Expires: now.Add(-time.Minute)}
	pending := &APIToken{Setup: &TokenSetup{Code: "x", Valid: "1h"}, Expires: now.Add(time.Hour)}
	for _, c := range []struct {
		name                     string
		tok                      *APIToken
		active, revoked, pending bool
	}{
		{"active", active, true, false, false},
		{"expired", expired, false, false, false},
		{"revoked", revoked, false, true, false},
		{"pending", pending, false, false, true},
	} {
		if c.tok.Active(now) != c.active || c.tok.Revoked() != c.revoked || c.tok.Pending() != c.pending {
			t.Errorf("the %s token: active %v, revoked %v, pending %v", c.name, c.tok.Active(now), c.tok.Revoked(), c.tok.Pending())
		}
	}

	if slices.ContainsFunc(ScopeNames(nil), active.HasScope) {
		t.Error("a token without scopes, want no scope")
	}
	if all := (&APIToken{Scopes: []string{"*"}}); !all.HasScope("audit") || !all.HasScope("federate") {
		t.Error("a token of the scope *, want every scope")
	}
	if certs := (&APIToken{Scopes: []string{"certs"}}); certs.HasScope("sign") || !certs.HasScope("certs") {
		t.Error("a token of the scope certs, want certs alone")
	}
	if !Allows([]string{"server"}, "server") || Allows([]string{"server"}, "user") || !Allows([]string{"*"}, "user") || Allows(nil, "x") {
		t.Error("Allows gives the values and * wrong")
	}

	limited := &APIToken{Clients: []string{"10.0.0.0/8", "2001:db8::/32"}}
	for addr, want := range map[string]bool{"10.1.2.3": true, "192.168.1.1": false, "2001:db8::1": true, "2001:db9::1": false} {
		if got := limited.ClientAllowed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("ClientAllowed(%s) = %v, want %v", addr, got, want)
		}
	}
	if !active.ClientAllowed(netip.MustParseAddr("192.168.1.1")) {
		t.Error("a token without clients refuses a client, want any allowed")
	}

	owner := &TokenOIDC{Issuer: "https://idp.example.com", Subject: "alice", User: "alice@example.com"}
	if active.OwnedBy(owner) {
		t.Error("a token without an OIDC user is owned by one")
	}
	made := &APIToken{OIDC: &TokenOIDC{Issuer: owner.Issuer, Subject: owner.Subject, User: "renamed"}}
	if !made.OwnedBy(owner) || made.OwnedBy(&TokenOIDC{Issuer: owner.Issuer, Subject: "bob"}) ||
		made.OwnedBy(&TokenOIDC{Issuer: "https://other.example.com", Subject: "alice"}) {
		t.Error("OwnedBy compares the issuer and the subject wrong")
	}

	claims := &JWTClaims{ID: "id", Subject: "deploy", Scope: "sign tokens", IssuedAt: 1000, ExpiresAt: 4600}
	if tok := claims.Token(); tok.ID != "id" || !slices.Equal(tok.Scopes, []string{"sign", "tokens"}) ||
		tok.Issued.Unix() != 1000 || tok.Expires.Unix() != 4600 {
		t.Errorf("Token of the claims %+v", tok)
	}
}

func TestLoadTokens(t *testing.T) {
	dir := t.TempDir()
	db, err := LoadTokens(dir)
	if err != nil || db.Tokens == nil || len(db.Tokens) != 0 {
		t.Fatalf("LoadTokens without %s: %+v, %v, want an empty database", TokensFile, db, err)
	}
	path := filepath.Join(dir, TokensFile)
	if err := os.WriteFile(path, []byte(`{"version": 1, "tokens": null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if db, err := LoadTokens(dir); err != nil || db.Tokens == nil {
		t.Fatalf("LoadTokens of null tokens: %+v, %v, want an empty map", db, err)
	}
	if err := os.WriteFile(path, []byte(`{"tokens": [`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(dir); err == nil || !strings.Contains(err.Error(), strconv.Quote(path)) {
		t.Fatalf("LoadTokens of bad JSON: %v, want an error naming the file", err)
	}

	if err := Update(dir, func(*TokensDB) error { return nil }); err == nil || !strings.Contains(err.Error(), strconv.Quote(path)) {
		t.Fatalf("Update of bad JSON: %v, want an error naming the file", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	issued := time.Date(2026, 11, 11, 10, 0, 0, 0, time.UTC)
	err = Update(dir, func(db *TokensDB) error {
		db.Tokens["deploy"] = &APIToken{ID: "id", Scopes: []string{"sign"}, Domains: []string{"example.com"}, Issued: issued,
			Expires: issued.Add(time.Hour), Federate: &TokenFederate{Type: "google", Audience: "aud"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, left := range []string{path + ".tmp", path + ".lock"} {
		if simpleca.FileExists(left) {
			t.Errorf("Update left %s", left)
		}
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("%s after Update: %v, want mode 0600", TokensFile, err)
	}
	if tok := loadToken(t, dir, "deploy"); tok.ID != "id" || !tok.Issued.Equal(issued) || tok.Federate == nil ||
		tok.Federate.Audience != "aud" {
		t.Errorf("the token saved and read: %+v", tok)
	}
}

// TestUpdateKeepsFile checks that Update keeps the mode of tokens-db.json, and its content when
// its function fails, skips the write or the write fails.
func TestUpdateKeepsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TokensFile)
	add := func(name string) func(*TokensDB) error {
		return func(db *TokensDB) error {
			db.Tokens[name] = &APIToken{ID: name}
			return nil
		}
	}
	if err := Update(dir, add("first")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := Update(dir, func(*TokensDB) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
			t.Errorf("%s after Update: %v, %v, want mode 640 kept", TokensFile, info, err)
		}
	}
	failed := fmt.Errorf("refused")
	err := Update(dir, func(db *TokensDB) error {
		db.Tokens["refused"] = &APIToken{ID: "refused"}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Errorf("Update whose function fails: %v, want its error", err)
	}
	err = Update(dir, func(db *TokensDB) error {
		db.Tokens["skipped"] = &APIToken{ID: "skipped"}
		return files.SkipWrite
	})
	if err != nil {
		t.Errorf("Update skipping the write: %v", err)
	}
	// A directory that is not empty at PATH.tmp cannot be replaced, on every system and as root.
	if err := os.MkdirAll(filepath.Join(path+".tmp", "kept"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Update(dir, add("second")); err == nil {
		t.Fatal("Update with a directory at PATH.tmp succeeded, want an error")
	}
	if read, err := LoadTokens(dir); err != nil || len(read.Tokens) != 1 || read.Tokens["first"] == nil {
		t.Errorf("the tokens after the failed updates: %+v, %v, want the first one alone", read, err)
	}
}

// TestUnreadableCA checks that the tokens of a CA whose certificate cannot be read are an error and
// not an empty database.
func TestUnreadableCA(t *testing.T) {
	root := newRoot(t, "ec")
	if err := os.WriteFile(filepath.Join(root.dir, TokensFile), []byte(`{"version": 1, "tokens": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(root.dir); err != nil {
		t.Errorf("LoadTokens of an empty file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root.dir, "ca_cert.pem"), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokens(root.dir); err == nil {
		t.Error("LoadTokens with a CA certificate that cannot be read succeeded, want an error")
	}
}

func TestUpdateLock(t *testing.T) {
	root := newRoot(t, "ec")
	savedFS, opts := simpleca.FS, simpleca.FileOptions
	opts.LockTimeout = 200 * time.Millisecond
	simpleca.FS = localfs.NewOS(opts)
	t.Cleanup(func() { simpleca.FS = savedFS })
	path := filepath.Join(root.dir, TokensFile)
	lockPath := path + ".lock"

	held, err := simpleca.FS.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("OpenFile of %s: %v", TokensFile, err)
	}
	if b, err := os.ReadFile(lockPath); err != nil || !strings.HasPrefix(string(b), fmt.Sprintf("%d ", os.Getpid())) {
		t.Fatalf("%s: %q, %v, want the PID of the locker first", lockPath, b, err)
	}

	// A held lock makes the others wait and then fail, naming the locker.
	locked := fmt.Sprintf("held by process %d", os.Getpid())
	if err := Update(root.dir, func(*TokensDB) error { return nil }); err == nil || !strings.Contains(err.Error(), locked) ||
		!strings.Contains(err.Error(), path) {
		t.Fatalf("Update while locked: %v, want a lock error naming this process and the file", err)
	}
	if _, err := MakeToken(root.dir, "deploy", time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), locked) {
		t.Fatalf("MakeToken while locked: %v, want a lock error", err)
	}
	if err := held.Discard(); err != nil {
		t.Fatal(err)
	}
	if simpleca.FileExists(lockPath) {
		t.Fatalf("%s left after unlocking", lockPath)
	}
	if _, err := MakeToken(root.dir, "deploy", time.Hour, []string{"sign"}, nil, []string{"example.com"}, nil, nil); err != nil {
		t.Fatalf("MakeToken after unlocking: %v", err)
	}

	// A lock released while waiting is taken.
	opts.LockTimeout = 5 * time.Second
	simpleca.FS = localfs.NewOS(opts)
	if held, err = simpleca.FS.OpenFile(path, os.O_RDWR, 0); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		held.Discard()
	}()
	if err := Update(root.dir, func(*TokensDB) error { return nil }); err != nil {
		t.Fatalf("Update of a lock released while waiting: %v", err)
	}
	if err := Update(filepath.Join(root.dir, "missing"), func(*TokensDB) error { return nil }); err == nil ||
		strings.Contains(err.Error(), "held by") {
		t.Errorf("Update in a missing directory: %v, want the error of opening it", err)
	}
}

func TestSignToken(t *testing.T) {
	for _, keyType := range []string{"rsa", "ec"} {
		root := newRoot(t, keyType)
		issued := time.Now().UTC().Truncate(time.Second)
		tok := &APIToken{ID: "token-id", Scopes: []string{"sign", "certs"}, Issued: issued, Expires: issued.Add(time.Hour)}
		jwt, err := SignToken(root.key, "deploy", tok)
		if err != nil {
			t.Fatalf("SignToken with an %s key: %v", keyType, err)
		}
		jwks, err := CAJWKS(root.dir)
		if err != nil {
			t.Fatal(err)
		}
		header, claims := verifyJWT(t, jwt, jwks)
		if want := map[string]string{"rsa": "RS256", "ec": "ES256"}[keyType]; header["alg"] != want ||
			jose.JWTAlg(root.key.Public()) != want {
			t.Errorf("the algorithm of an %s key: %v, want %s", keyType, header["alg"], want)
		}
		if claims["jti"] != "token-id" || claims["sub"] != "deploy" || claims["scope"] != "sign certs" ||
			claims["iat"] != float64(issued.Unix()) || claims["exp"] != float64(issued.Add(time.Hour).Unix()) {
			t.Errorf("claims %v, want those of the token", claims)
		}
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignToken(edKey, "deploy", &APIToken{ID: "id"}); err == nil {
		t.Error("SignToken with an Ed25519 key succeeded, want an error")
	}
}

func TestPrepareTokenFederate(t *testing.T) {
	root := newRoot(t, "ec")
	writeFederation(t, root.dir, `{"issuer": "https://ca.example.com"}`)
	azure := &TokenFederate{Type: "azure", Claims: map[string]string{"deploy_env": "prod"}}
	if _, _, err := PrepareToken(root.dir, "wif", azure, time.Hour, []string{"tokens"}, nil, nil, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "need the scope federate") {
		t.Errorf("PrepareToken of a token type without the scope federate: %v, want an error", err)
	}
	tok, key, err := PrepareToken(root.dir, "wif", azure, time.Hour, []string{"federate"}, nil, nil, nil, nil)
	if err != nil || tok.Federate != azure || !slices.Equal(tok.Scopes, []string{"federate"}) || !samePublic(key, root.key) {
		t.Fatalf("PrepareToken of a token type: %+v, %v, want the token and the CA key", tok, err)
	}
	if db, err := LoadTokens(root.dir); err != nil || len(db.Tokens) != 0 {
		t.Errorf("PrepareToken saved the token: %v", err)
	}
	for _, c := range []struct {
		fed  *TokenFederate
		want string
	}{
		{&TokenFederate{Type: "nosuch"}, `unknown token type "nosuch"`},
		{&TokenFederate{Type: "google"}, "needs an audience"},
		{&TokenFederate{Type: "azure", Claims: map[string]string{"sub": "x"}}, "reserved"},
	} {
		if _, _, err := PrepareToken(root.dir, "wif", c.fed, time.Hour, []string{"federate"}, nil, nil, nil, nil); err == nil ||
			!strings.Contains(err.Error(), c.want) {
			t.Errorf("PrepareToken of %+v: %v, want an error with %q", c.fed, err, c.want)
		}
	}
	if _, _, err := PrepareToken(root.dir, "page", nil, time.Hour, []string{"federate"}, nil, nil, nil, nil); err != nil {
		t.Errorf("PrepareToken of the scope federate without a token type: %v", err)
	}
	if _, err := AddToken(root.dir, "wif", azure, time.Hour, []string{"federate"}, nil, nil, nil, nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	if fed := loadToken(t, root.dir, "wif").Federate; fed == nil || fed.Type != "azure" || fed.Claims["deploy_env"] != "prod" {
		t.Errorf("the token type of the token saved: %+v", fed)
	}
}

func TestSelfCertScope(t *testing.T) {
	for _, c := range []struct {
		scopes []string
		want   bool
	}{
		{[]string{"*"}, false},
		{nil, false},
		{[]string{"certs"}, false},
		{[]string{SelfCert}, true},
		{[]string{"certs", SelfCert}, true},
	} {
		if got := (&APIToken{Scopes: c.scopes}).HasScope(SelfCert); got != c.want {
			t.Errorf("HasScope(self-cert) of %v: %v, want %v", c.scopes, got, c.want)
		}
	}
}

func TestSignCAScope(t *testing.T) {
	for _, c := range []struct {
		scopes []string
		want   bool
	}{
		{[]string{"*"}, false},
		{nil, false},
		{[]string{"sign"}, false},
		{[]string{SignCA}, true},
	} {
		if got := (&APIToken{Scopes: c.scopes}).HasScope(SignCA); got != c.want {
			t.Errorf("HasScope(sign-ca) of %v: %v, want %v", c.scopes, got, c.want)
		}
	}

	// The scope is given only to a token of an issuing CA of path length 1, also with a setup code.
	caDir := t.TempDir()
	if err := cert.CreateCA(caDir, "Root", 3650, "", "", "ec", 2, false); err != nil {
		t.Fatal(err)
	}
	if err := cert.CreateCA(caDir, "Sub", 0, "sub", "", "ec", 1, false); err != nil {
		t.Fatal(err)
	}
	if err := cert.CreateCA(caDir, "Leaves", 0, "leaves", "", "ec", 0, false); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{caDir, filepath.Join(caDir, "leaves")} {
		if _, err := MakeToken(dir, "sub-ca", time.Hour, []string{SignCA}, nil, nil, nil, nil); err == nil ||
			!strings.Contains(err.Error(), "path length 1") {
			t.Errorf("sign-ca of %s: %v, want an error", dir, err)
		}
	}
	subDir := filepath.Join(caDir, "sub")
	if _, err := MakeToken(subDir, "sub-ca", time.Hour, []string{SignCA}, nil, nil, nil, nil); err != nil {
		t.Fatalf("sign-ca of the issuing CA of path length 1: %v", err)
	}
	if _, err := AddToken(subDir, "sub-ca-otc", nil, time.Hour, []string{SignCA}, nil, nil, nil, nil, time.Hour, nil); err != nil {
		t.Fatalf("sign-ca with a setup code: %v", err)
	}
	if tok := loadToken(t, subDir, "sub-ca-otc"); !tok.Pending() || !tok.HasScope(SignCA) {
		t.Errorf("the token of the setup code: %+v, want pending with the scope sign-ca", tok)
	}
}

// TestScopeTable pins the scopes, their order, which a token holds them in, and their attributes,
// and how HasScope reads them from a token that names a scope, holds *, or holds none.
func TestScopeTable(t *testing.T) {
	want := []Scope{
		{"sign", true, true}, {SignCA, false, true}, {"tokens", true, true}, {"certs", true, true},
		{"crl", true, true}, {"audit", true, true}, {"secrets", true, true}, {"federate", true, true},
		{SelfCert, false, false},
	}
	if !slices.Equal(TokenScopes, want) {
		t.Fatalf("TokenScopes = %v, want %v", TokenScopes, want)
	}
	for _, s := range TokenScopes {
		if !(&APIToken{Scopes: []string{s.Name}}).HasScope(s.Name) {
			t.Errorf("a token of the scope %s does not have it", s.Name)
		}
		if got := (&APIToken{Scopes: []string{"*"}}).HasScope(s.Name); got != s.Wildcard {
			t.Errorf("a token of the scope * has the scope %s: %v, want %v", s.Name, got, s.Wildcard)
		}
		if (&APIToken{}).HasScope(s.Name) {
			t.Errorf("a token without scopes has the scope %s", s.Name)
		}
	}
	if (&APIToken{Scopes: []string{"*"}}).HasScope("unknown") {
		t.Error("the scope * stands for an unknown scope")
	}
	if _, err := AddToken(t.TempDir(), "x", nil, time.Hour, []string{SelfCert}, nil, nil, nil, nil, 0, nil); err == nil ||
		!strings.Contains(err.Error(), "self-cert is given by the OIDC sign-in alone") {
		t.Errorf("AddToken of the scope self-cert: %v, want a refusal", err)
	}
}

// TestSignTokenRefusesInternal checks that a token of an internal name gets no JWT.
func TestSignTokenRefusesInternal(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if !Hidden("acme:abc") || Hidden("web-deploy") {
		t.Fatal("Hidden reads the internal names wrong")
	}
	if _, err := SignToken(key, "acme:abc", &APIToken{ID: "x"}); err == nil {
		t.Error("SignToken signed an internal token")
	}
	if _, err := SignToken(key, "web-deploy", &APIToken{ID: "x", Scopes: []string{"sign"}}); err != nil {
		t.Errorf("SignToken of a token: %v", err)
	}
}

// TestInternalTokens checks that LoadTokens and Update do not show the internal tokens, Update
// keeps them, and LoadAll and UpdateAll see them.
func TestInternalTokens(t *testing.T) {
	root := newRoot(t, "ec")
	account := ACMEName("Xk3nA9vQ2bR7cT1mL8pW4z")
	err := UpdateAll(root.dir, func(db *TokensDB) error {
		db.Tokens[account] = &APIToken{ID: "acme-id", Issued: time.Now().UTC().Truncate(time.Second),
			ACME: &TokenACME{Key: json.RawMessage(`{"kty":"EC"}`), Thumbprint: "tp", Status: "valid"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MakeToken(root.dir, "deploy", time.Hour, []string{"sign"}, []string{"server"}, []string{"example.com"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	err = Update(root.dir, func(db *TokensDB) error {
		if _, ok := db.Tokens[account]; ok {
			t.Error("Update shows the internal token")
		}
		delete(db.Tokens, "deploy")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if db, err := LoadTokens(root.dir); err != nil || len(db.Tokens) != 0 {
		t.Errorf("LoadTokens: %v, %v, want no token", db, err)
	}
	all, err := LoadAll(root.dir)
	if err != nil || len(all.Tokens) != 1 || all.Tokens[account].ACME.Thumbprint != "tp" || all.Version != TokensVersion {
		t.Fatalf("LoadAll: %+v, %v, want the account token alone", all, err)
	}
	b, err := os.ReadFile(filepath.Join(root.dir, TokensFile))
	if err != nil || strings.Contains(string(b), `"expires"`) || !strings.Contains(string(b), `"version": 1`) {
		t.Errorf("%s:\n%s\n%v, want the version and no expiry of the account token", TokensFile, b, err)
	}
	if (&APIToken{ID: "x"}).Active(time.Now()) {
		t.Error("a token without an expiry time is active")
	}
}

// TestTokensVersion checks that a tokens-db.json without the version TokensVersion is refused.
func TestTokensVersion(t *testing.T) {
	root := newRoot(t, "ec")
	for content, want := range map[string]string{
		`{"tokens": {}}`: "has no version",
		`{"tokens": {"a": {"id": "x", "certs": ["01"]}}}`: "has no version",
		`{"version": 2, "tokens": {}}`:                    "is of the version 2",
		`{"version": 1, "tokens": {}, "bogus": 1}`:        `unknown field "bogus"`,
		`{"version": 1, "tokens": {"a": {"certs": []}}}`:  `unknown field "certs"`,
	} {
		if err := os.WriteFile(filepath.Join(root.dir, TokensFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadTokens(root.dir)
		if err == nil || !strings.Contains(err.Error(), want) ||
			(strings.Contains(want, "version") && !strings.Contains(err.Error(), "MIGRATIONS.md")) {
			t.Errorf("LoadTokens of %s: %v, want a refusal with %s, naming MIGRATIONS.md for a version", content, err, want)
		}
		if err := Update(root.dir, func(*TokensDB) error { return nil }); err == nil {
			t.Errorf("Update of %s succeeded, want a refusal", content)
		}
	}
}

// TestPendingTokenID checks that a pending token has its JWT ID from its creation and is not
// revoked.
func TestPendingTokenID(t *testing.T) {
	root := newRoot(t, "ec")
	if _, err := AddToken(root.dir, "remote", nil, time.Hour, []string{"sign"}, []string{"server"}, []string{"example.com"},
		nil, nil, time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if tok := loadToken(t, root.dir, "remote"); tok.ID == "" || !tok.Pending() || tok.Revoked() {
		t.Errorf("the pending token: %+v, want a JWT ID, pending and not revoked", tok)
	}
	if _, err := AddToken(root.dir, "bare", nil, time.Hour, nil, nil, nil, nil, nil, 0, nil); err != nil {
		t.Fatalf("AddToken without scopes: %v", err)
	}
	if tok := loadToken(t, root.dir, "bare"); len(tok.Scopes) != 0 {
		t.Errorf("a token made without scopes has the scopes %v", tok.Scopes)
	}
}
