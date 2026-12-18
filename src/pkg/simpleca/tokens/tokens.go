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

// Package tokens holds the tokens of the signing API, their setup codes, and the token types
// of the JWTs for workload identity federation.
package tokens

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/jose"
	"github.com/skoszewski/simple-storage/files"
)

// TokensFile is the file of a CA directory holding the tokens of its signing API.
const TokensFile = "tokens-db.json"

// TokensVersion is the version of the format of TokensFile the programs read and write.
const TokensVersion = 1

// Scope is a scope a token may have: its name, whether the scope * stands for it, and whether
// token create, the token page and the token of an OIDC profile may give it.
type Scope struct {
	Name      string
	Wildcard  bool
	Grantable bool
}

// TokenScopes are the scopes a token may have, in the order a token holds them: sign for the
// signing API and the signing form, SignCA, tokens for the token page of serve --webui, certs for
// its certificate page, crl for the CRLs made at /api/crl, audit for its audit page, secrets for
// its secret page, federate for the JWTs of a token type at /api/federation-token, and SelfCert.
var TokenScopes = []Scope{
	{Name: "sign", Wildcard: true, Grantable: true},
	{Name: SignCA, Grantable: true},
	{Name: "tokens", Wildcard: true, Grantable: true},
	{Name: "certs", Wildcard: true, Grantable: true},
	{Name: "crl", Wildcard: true, Grantable: true},
	{Name: "audit", Wildcard: true, Grantable: true},
	{Name: "secrets", Wildcard: true, Grantable: true},
	{Name: "federate", Wildcard: true, Grantable: true},
	{Name: SelfCert},
}

// LookupScope returns the scope of TokenScopes named name.
func LookupScope(name string) (Scope, bool) {
	i := slices.IndexFunc(TokenScopes, func(s Scope) bool { return s.Name == name })
	if i < 0 {
		return Scope{}, false
	}
	return TokenScopes[i], true
}

// ScopeNames returns the names of the scopes of TokenScopes keep reports, in their order; a nil
// keep reports all.
func ScopeNames(keep func(Scope) bool) []string {
	var names []string
	for _, s := range TokenScopes {
		if keep == nil || keep(s) {
			names = append(names, s.Name)
		}
	}
	return names
}

// Hidden reports whether the token name is the name of an internal token, of the form
// {type}:{identifier}: it is never listed, found by its name, purged or signed into a JWT.
func Hidden(name string) bool {
	return strings.Contains(name, ":")
}

// SignCA is the scope of the CA certificates of path length 0 an issuing CA of path length 1
// signs at /CA/api/sign-ca. Only a token of such a CA has it, and the scope * does not stand for it.
const SignCA = "sign-ca"

// SelfCert is the scope of the user certificate of the OIDC user a token was made for, at
// /api/self-cert. The OIDC sign-in alone gives it, and the scope * does not stand for it.
const SelfCert = "self-cert"

// Allows reports whether values, the scopes or the certificate types of a token, hold value or *,
// which stands for every value.
func Allows(values []string, value string) bool {
	return slices.Contains(values, value) || slices.Contains(values, "*")
}

// checkAll returns an error, naming what values are, when values hold * with other values.
func checkAll(what string, values []string) error {
	if slices.Contains(values, "*") && len(values) > 1 {
		return fmt.Errorf("the %s * stands for every %s and must be given alone", what, what)
	}
	return nil
}

// APIToken is a token of a CA: its JWT ID, its scopes, the certificate types, the domains and the
// IP address prefixes it allows with the scope sign, each "*" for any, the prefixes of the client
// addresses it is used from, any without them, its validity, the setup code it waits for, the
// OIDC user it was made for, the JWT of a token type it gets with the scope federate, and the
// ACME account an internal token of the name ACMEName gives is. A token without a JWT ID and a
// setup code is revoked: it expired when it was revoked, and is kept to be renewed until it is
// purged. A token with a setup code is pending: it has no JWT until the code is exchanged, and
// expires with the code. A token without an expiry time has expired.
type APIToken struct {
	ID       string         `json:"id,omitempty"`
	Scopes   []string       `json:"scopes,omitempty"`
	Types    []string       `json:"types,omitempty"`
	Domains  []string       `json:"domains,omitempty"`
	IPs      []string       `json:"ips,omitempty"`
	Clients  []string       `json:"clients,omitempty"`
	Issued   time.Time      `json:"issued"`
	Expires  time.Time      `json:"expires,omitzero"`
	Setup    *TokenSetup    `json:"setup,omitempty"`
	OIDC     *TokenOIDC     `json:"oidc,omitempty"`
	Federate *TokenFederate `json:"federate,omitempty"`
	ACME     *TokenACME     `json:"acme,omitempty"`
}

// TokenACME is the ACME account of an internal token: the account public key as a JWK of its
// public members, the thumbprint of that key, the contact URIs, and the status, valid or
// deactivated.
type TokenACME struct {
	Key        json.RawMessage `json:"key"`
	Thumbprint string          `json:"thumbprint"`
	Contact    []string        `json:"contact,omitempty"`
	Status     string          `json:"status"`
}

// ACMEName returns the name of the internal token of the ACME account of the ID account.
func ACMEName(account string) string {
	return "acme:" + account
}

// TokenOIDC is the OIDC user a token was made for: the id of the SSO provider, issuer, subject and
// user claim, and, of a token with the scope self-cert, the profile, the verified email address and
// the name of the user certificate.
type TokenOIDC struct {
	Provider string `json:"provider,omitempty"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
	User     string `json:"user"`
	Profile  string `json:"profile,omitempty"`
	Email    string `json:"email,omitempty"`
	Name     string `json:"name,omitempty"`
}

// TokenSetup is the one-time setup code a pending token waits for: the SHA-256 of the code, in
// hex, the prefixes of the client addresses it is exchanged from, any without them, and the
// validity of the token, a duration such as 8h, which starts at the exchange.
type TokenSetup struct {
	Code    string   `json:"code"`
	Clients []string `json:"clients,omitempty"`
	Valid   string   `json:"valid"`
}

// Revoked reports whether the token is revoked, having neither a JWT ID nor a setup code.
func (t *APIToken) Revoked() bool {
	return t.ID == "" && t.Setup == nil
}

// Pending reports whether the token waits for its setup code.
func (t *APIToken) Pending() bool {
	return t.Setup != nil
}

// SetupCodeHash returns the hex SHA-256 of the setup code, as NormalSetupCode gives it, as it is
// stored.
func SetupCodeHash(code string) string {
	sum := sha256.Sum256([]byte(NormalSetupCode(code)))
	return fmt.Sprintf("%x", sum)
}

// NormalSetupCode returns the setup code in upper case, without dashes and spaces.
func NormalSetupCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// NewTokenSetup returns, for a setupValid, the setup of a token valid for valid once its new
// setup code is exchanged from the client addresses setupClients, any without them, and the code;
// for no setupValid, nil and no code.
func NewTokenSetup(valid, setupValid time.Duration, setupClients []string) (*TokenSetup, string, error) {
	switch {
	case setupValid < 0 || (setupValid == 0 && len(setupClients) > 0):
		return nil, "", errors.New("the validity and the networks of a setup code need a setup code")
	case setupValid == 0:
		return nil, "", nil
	case setupValid < time.Second:
		return nil, "", errors.New("the validity of a setup code must be at least 1s")
	}
	prefixes, err := ToPrefixes("setup code network", setupClients, false)
	if err != nil {
		return nil, "", err
	}
	code := NewSetupCode()
	return &TokenSetup{Code: SetupCodeHash(code), Clients: prefixes, Valid: simpleca.DurationText(valid)}, code, nil
}

// NewSetupCode returns a new one-time code of 80 random bits, such as ABCD-EFGH-IJKL-MNOP, the
// setup code of a token or the code of a secret.
func NewSetupCode() string {
	b := make([]byte, 10)
	rand.Read(b)
	s := base32.StdEncoding.EncodeToString(b)
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// ToPrefixes returns the addresses and prefixes of values, what they are named in its error, as
// masked prefixes, an address as the prefix of that address alone; with any, "*" is kept.
func ToPrefixes(what string, values []string, any bool) ([]string, error) {
	var prefixes []string
	for _, s := range values {
		if s == "*" && any {
			prefixes = append(prefixes, s)
			continue
		}
		prefix, ok := simpleca.ParsePrefix(s)
		if !ok {
			return nil, fmt.Errorf("%s %q is not an IP address or a prefix such as 10.0.0.0/8", what, s)
		}
		prefixes = append(prefixes, prefix.String())
	}
	return prefixes, nil
}

// HasScope reports whether the token has the scope, named, or by the scope * when * stands for it.
func (t *APIToken) HasScope(scope string) bool {
	return CoversScope(t.Scopes, scope)
}

// CoversScope reports whether scopes hold the scope, named, or by the scope * when * stands for it.
func CoversScope(scopes []string, scope string) bool {
	if slices.Contains(scopes, scope) {
		return true
	}
	s, ok := LookupScope(scope)
	return ok && s.Wildcard && slices.Contains(scopes, "*")
}

// ClientAllowed reports whether the token is used from the address client: one in its client
// prefixes, or any without them.
func (t *APIToken) ClientAllowed(client netip.Addr) bool {
	return len(t.Clients) == 0 || slices.ContainsFunc(t.Clients, func(s string) bool {
		prefix, err := netip.ParsePrefix(s)
		return err == nil && prefix.Contains(client)
	})
}

// TokensDB is tokens-db.json of a CA directory: the version of its format, TokensVersion, and the
// tokens of its signing API by name.
type TokensDB struct {
	Version int                  `json:"version"`
	Tokens  map[string]*APIToken `json:"tokens"`
}

// JWTClaims are the claims of a token: its ID, its name, its scopes, separated by spaces, and when
// it was issued and expires, in seconds since the epoch; and the issuer and the audience of a JWT
// of a token type, which a token never has.
type JWTClaims struct {
	ID        string          `json:"jti"`
	Issuer    string          `json:"iss,omitempty"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud,omitempty"`
	Scope     string          `json:"scope,omitempty"`
	IssuedAt  int64           `json:"iat"`
	ExpiresAt int64           `json:"exp"`
}

// Token returns the token the claims hold, without what tokens-db.json alone holds.
func (c *JWTClaims) Token() *APIToken {
	return &APIToken{ID: c.ID, Scopes: strings.Fields(c.Scope), Issued: time.Unix(c.IssuedAt, 0),
		Expires: time.Unix(c.ExpiresAt, 0)}
}

// checkTokensCA returns an error when caDir holds a CA whose tokens cannot be kept: a CA
// certificate that cannot be read, or an external CA; a directory without a CA keeps its own.
func checkTokensCA(caDir string) error {
	if _, _, err := simpleca.LocateCA(caDir); err != nil {
		if !simpleca.FileExists(filepath.Join(caDir, "ca_cert.pem")) {
			return nil
		}
		return err
	}
	return simpleca.CheckOperable(caDir)
}

// Store names tokens-db.json of caDir, where its tokens are kept.
func Store(caDir string) string {
	return fmt.Sprintf("%q", filepath.Join(caDir, TokensFile))
}

// Exists reports whether caDir has its tokens-db.json.
func Exists(caDir string) bool {
	return simpleca.FileExists(filepath.Join(caDir, TokensFile))
}

// LoadTokens reads tokens-db.json of caDir, an empty database when it does not exist, without its
// internal tokens.
func LoadTokens(caDir string) (*TokensDB, error) {
	db, err := LoadAll(caDir)
	if err != nil {
		return nil, err
	}
	maps.DeleteFunc(db.Tokens, func(name string, _ *APIToken) bool { return Hidden(name) })
	return db, nil
}

// LoadAll reads tokens-db.json of caDir, an empty database when it does not exist, with its
// internal tokens.
func LoadAll(caDir string) (*TokensDB, error) {
	if err := checkTokensCA(caDir); err != nil {
		return nil, err
	}
	path := filepath.Join(caDir, TokensFile)
	b, err := simpleca.FS.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &TokensDB{Version: TokensVersion, Tokens: map[string]*APIToken{}}, nil
	}
	if err != nil {
		return nil, err
	}
	return parseTokens(path, b)
}

// parseTokens reads the content b of the tokens-db.json at path, of the version TokensVersion and
// without members it does not know; empty content is an empty database. The version is read
// first, so that a file of another version is refused for its version.
func parseTokens(path string, b []byte) (*TokensDB, error) {
	db := &TokensDB{Version: TokensVersion, Tokens: map[string]*APIToken{}}
	if len(bytes.TrimSpace(b)) == 0 {
		return db, nil
	}
	var v struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("could not read %q: %w", path, err)
	}
	switch v.Version {
	case TokensVersion:
	case 0:
		return nil, fmt.Errorf("%q has no version of %s: migrate the CA tree as MIGRATIONS.md describes", path, TokensFile)
	default:
		return nil, fmt.Errorf("%q is of the version %d of %s, not %d: migrate the CA tree as MIGRATIONS.md describes",
			path, v.Version, TokensFile, TokensVersion)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(db); err != nil {
		return nil, fmt.Errorf("could not read %q: %w", path, err)
	}
	if db.Tokens == nil {
		db.Tokens = map[string]*APIToken{}
	}
	return db, nil
}

/*
Update reads tokens-db.json of caDir under its lock, an empty database when it does not exist,
lets fn change the tokens but the internal ones, which fn does not see and which are kept, and
writes them as UpdateAll does. An error of fn writes nothing and is returned, except
files.SkipWrite, which writes nothing.
*/
func Update(caDir string, fn func(db *TokensDB) error) error {
	return UpdateAll(caDir, func(db *TokensDB) error {
		hidden := map[string]*APIToken{}
		for name, t := range db.Tokens {
			if Hidden(name) {
				hidden[name] = t
				delete(db.Tokens, name)
			}
		}
		if err := fn(db); err != nil {
			return err
		}
		if db.Tokens == nil {
			db.Tokens = map[string]*APIToken{}
		}
		maps.Copy(db.Tokens, hidden)
		return nil
	})
}

/*
UpdateAll reads tokens-db.json of caDir under its lock, an empty database when it does not exist,
lets fn change the tokens, the internal ones too, and writes them, of the version TokensVersion,
indented by two spaces, a new file of the private mode. An error of fn writes nothing and is
returned, except files.SkipWrite, which writes nothing.
*/
func UpdateAll(caDir string, fn func(db *TokensDB) error) error {
	if err := checkTokensCA(caDir); err != nil {
		return err
	}
	path := filepath.Join(caDir, TokensFile)
	return files.UpdateJSON(simpleca.FS, path, simpleca.PrivateMode(), func(b []byte) (*TokensDB, error) {
		return parseTokens(path, b)
	}, fn)
}

// MakeToken adds the token name to tokens-db.json of the CA in caDir and returns its JWT, as
// AddToken does without a setup code and the scope federate.
func MakeToken(caDir, name string, valid time.Duration, scopes, certTypes, domains, ips, clients []string) (string, error) {
	return AddToken(caDir, name, nil, valid, scopes, certTypes, domains, ips, clients, 0, nil)
}

// AddToken adds the token name, valid for valid, with the scopes, none without them, used from
// the client addresses clients, to tokens-db.json of the CA in caDir, and returns its JWT, signed
// with the CA key. With the scope sign, it allows the certificate types certTypes, the domains and
// the IP addresses ips, which belong to that scope alone. A scope, a type, a domain or an IP
// address "*" allows any; an IP address or a client address is an address or a prefix, kept as a
// prefix, and no clients allow any client. With a setupValid, the token is pending instead: it
// gets no JWT, and AddToken returns a setup code, valid for setupValid and exchanged from the
// client addresses setupClients, any without them, for the JWT. With the scope federate, fed is
// the JWT of a token type the token gets, which belongs to that scope alone.
func AddToken(caDir, name string, fed *TokenFederate, valid time.Duration, scopes, certTypes, domains, ips, clients []string,
	setupValid time.Duration, setupClients []string) (string, error) {
	for _, name := range scopes {
		if s, ok := LookupScope(name); ok && !s.Grantable {
			return "", fmt.Errorf("the scope %s is given by the OIDC sign-in alone", name)
		}
	}
	setup, code, err := NewTokenSetup(valid, setupValid, setupClients)
	if err != nil {
		return "", err
	}
	tok, caKey, err := PrepareToken(caDir, name, fed, valid, scopes, certTypes, domains, ips, clients)
	if err != nil {
		return "", err
	}
	result := code
	err = Update(caDir, func(db *TokensDB) error {
		if _, ok := db.Tokens[name]; ok {
			return fmt.Errorf("token %q exists", name)
		}
		if setup != nil {
			tok.Expires, tok.Setup = tok.Issued.Add(setupValid), setup
		} else {
			var err error
			if result, err = SignToken(caKey, name, tok); err != nil {
				return err
			}
		}
		db.Tokens[name] = tok
		return nil
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

// PrepareToken validates and returns the token name of the CA in caDir, with the JWT of a token
// type fed of the scope federate, unsaved, and the CA key; fed needs a CA key CheckFederationKey
// accepts.
func PrepareToken(caDir, name string, fed *TokenFederate, valid time.Duration, scopes, certTypes, domains, ips, clients []string) (*APIToken, crypto.Signer, error) {
	if valid < time.Second {
		return nil, nil, errors.New("the validity of a token must be at least 1s")
	}
	if !simpleca.KebabCaseRE.MatchString(name) {
		return nil, nil, fmt.Errorf("token name %q is not a kebab-case name, such as web-deploy", name)
	}
	for _, s := range scopes {
		if _, ok := LookupScope(s); !ok && s != "*" {
			return nil, nil, fmt.Errorf("unknown scope %q: must be one of %s or *", s, strings.Join(ScopeNames(nil), ", "))
		}
	}
	if err := cmp.Or(checkAll("scope", scopes), checkAll("type", certTypes)); err != nil {
		return nil, nil, err
	}
	if !slices.Contains(scopes, "*") {
		scopes = ScopeNames(func(s Scope) bool { return slices.Contains(scopes, s.Name) })
	}
	switch {
	case !Allows(scopes, "sign") && len(certTypes)+len(domains)+len(ips) > 0:
		return nil, nil, errors.New("certificate types, domains, IP addresses and localhost need the scope sign")
	case !Allows(scopes, "sign"):
	case len(domains) == 0 && len(ips) == 0:
		return nil, nil, errors.New("a token with the scope sign needs a domain or an IP address")
	}
	// A token with the scope federate and no token type gets no JWTs; it grants the scope on the
	// token page.
	if !Allows(scopes, "federate") && fed != nil {
		return nil, nil, errors.New("a token type, an audience and claims need the scope federate")
	}
	var names []string
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if d != "*" && !simpleca.IsHostname(d) {
			return nil, nil, fmt.Errorf("domain %q is not a domain name or *", d)
		}
		names = append(names, d)
	}
	prefixes, err := ToPrefixes("IP address", ips, true)
	if err != nil {
		return nil, nil, err
	}
	clientPrefixes, err := ToPrefixes("client", clients, false)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := simpleca.LoadRootConfig(caDir)
	if err != nil {
		return nil, nil, err
	}
	types, err := cert.Types(cfg)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range certTypes {
		if _, ok := types[t]; !ok && t != "*" {
			return nil, nil, fmt.Errorf("unknown type %q: must be one of %s or *", t, cert.TypeNames(types))
		}
	}
	if err := simpleca.CheckOperable(caDir); err != nil {
		return nil, nil, err
	}
	caKeyPath := filepath.Join(caDir, "ca_key.pem")
	if !simpleca.FileExists(filepath.Join(caDir, "ca_cert.pem")) || !simpleca.FileExists(caKeyPath) {
		return nil, nil, fmt.Errorf("CA certificate and key not found in %q, which is not a CA directory", caDir)
	}
	if slices.Contains(scopes, SignCA) {
		if err := CheckSignCA(caDir); err != nil {
			return nil, nil, err
		}
	}
	caKey, err := simpleca.LoadKey(caKeyPath)
	if err != nil {
		return nil, nil, err
	}
	if fed != nil {
		if err := CheckFederationKey(caKey.Public()); err != nil {
			return nil, nil, err
		}
		_, caID, err := simpleca.LocateCA(caDir)
		if err != nil {
			return nil, nil, err
		}
		fc, err := LoadFederation(caDir)
		if err != nil {
			return nil, nil, err
		}
		if _, err := fed.Resolve(fc, cfg, caID, name); err != nil {
			return nil, nil, err
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	return &APIToken{ID: simpleca.RandomID(), Scopes: scopes, Types: certTypes, Domains: names, IPs: prefixes,
		Clients: clientPrefixes, Issued: now, Expires: now.Add(valid), Federate: fed}, caKey, nil
}

// CheckSignCA returns an error unless the CA in caDir is an issuing CA whose certificate has the
// path length 1, the CA a token of the scope SignCA belongs to.
func CheckSignCA(caDir string) error {
	_, caID, err := simpleca.LocateCA(caDir)
	if err != nil {
		return err
	}
	crt, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
	if err != nil {
		return err
	}
	if caID == "" || crt.MaxPathLen != 1 {
		return fmt.Errorf("the scope %s needs an issuing CA of path length 1, created with ca create --issuing-ca "+
			"--path-length 1 under a root CA of path length 2", SignCA)
	}
	return nil
}

// Active reports whether the token is neither revoked, pending nor expired at now.
func (t *APIToken) Active(now time.Time) bool {
	return !t.Revoked() && !t.Pending() && now.Before(t.Expires)
}

// OwnedBy reports whether the token was made for the OIDC user owner.
func (t *APIToken) OwnedBy(owner *TokenOIDC) bool {
	return t.OIDC != nil && t.OIDC.Issuer == owner.Issuer && t.OIDC.Subject == owner.Subject
}

// SignToken returns the JWT of the token name, its claims signed with caKey; an internal token has
// none.
func SignToken(caKey crypto.Signer, name string, tok *APIToken) (string, error) {
	if Hidden(name) {
		return "", fmt.Errorf("the token %q is internal and has no JWT", name)
	}
	claims, err := json.Marshal(JWTClaims{ID: tok.ID, Subject: name, Scope: strings.Join(tok.Scopes, " "),
		IssuedAt: tok.Issued.Unix(), ExpiresAt: tok.Expires.Unix()})
	if err != nil {
		return "", err
	}
	return jose.SignJWT(caKey, claims)
}

// Validity returns the validity a pending token gets at the exchange of its setup code, stored
// as simpleca.ParseDuration reads it, or as Go writes a duration, such as 1h0m0s.
func (s *TokenSetup) Validity() (time.Duration, error) {
	d, err := simpleca.ParseDuration(s.Valid)
	if err != nil {
		if d, goErr := time.ParseDuration(s.Valid); goErr == nil {
			return d, nil
		}
	}
	return d, err
}
