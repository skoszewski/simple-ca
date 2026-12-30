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

package simpleca

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/weburl"
	"github.com/skoszewski/simple-storage/files"
)

const (
	ConfigFile = "simple-ca.json"
)

// DaysConfig holds the default validity periods in days.
type DaysConfig struct {
	CA   int `json:"ca,omitempty"`
	Cert int `json:"cert,omitempty"`
	CRL  int `json:"crl,omitempty"`
}

// TypeConfig is a certificate type of simple-ca.json; a field left out keeps the value of the
// built-in type of the same name.
type TypeConfig struct {
	Names       string    `json:"names,omitempty"`
	KeyUsage    *[]string `json:"key_usage,omitempty"`
	ExtKeyUsage *[]string `json:"ext_key_usage,omitempty"`
}

// ACMEConfig holds the ACME settings of serve: the domains whose names, and the names below them,
// the ACME server issues certificates for, ACME being off without them, and the validity of its
// certificates in days; and its limits: the accounts of a CA, the orders of the last 7 days and
// the contacts of an account, the names of an order, and the unused nonces of the server.
type ACMEConfig struct {
	Domains     []string `json:"domains,omitempty"`
	Days        int      `json:"days,omitempty"`
	MaxAccounts int      `json:"max_accounts,omitempty"`
	MaxOrders   int      `json:"max_orders,omitempty"`
	MaxNames    int      `json:"max_names,omitempty"`
	MaxContacts int      `json:"max_contacts,omitempty"`
	MaxNonces   int      `json:"max_nonces,omitempty"`
}

// ServeConfig holds the settings of serve: the addresses and prefixes of the proxies whose
// X-Forwarded-For header names the client of a request, whether each request is logged, and the
// site of the guides, the downloads and the apt and dnf repositories: a directory serve serves them
// from, or the http:// or https:// address of the site on another web server.
type ServeConfig struct {
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	RequestLog     bool     `json:"request_log,omitempty"`
	Site           string   `json:"site,omitempty"`
}

// TokensConfig holds the defaults of token create, each replaced by the option of the same name:
// the validity, a duration such as 8h, the scopes, the certificate types, the domains, the IP
// addresses, and the client addresses and prefixes; and how long serve keeps an expired token, a
// duration, kept until token purge without it.
type TokensConfig struct {
	Valid       string   `json:"valid,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
	Types       []string `json:"types,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	IPs         []string `json:"ips,omitempty"`
	Hosts       []string `json:"hosts,omitempty"`
	Networks    []string `json:"networks,omitempty"`
	KeepExpired string   `json:"keep_expired,omitempty"`
}

// AuditConfig holds the audit log settings: the path of the file, relative to the root CA
// directory, AuditFile by default.
type AuditConfig struct {
	File string `json:"file,omitempty"`
}

// OIDCConfig is the oidc section of simple-ca.json, or an entry of its sso_providers, the OIDC
// sign-in of serve, off without an issuer. ID names an entry of sso_providers. ClientID is the
// public client of the pages, and CLIClientID, when given, the public client of request-cert, which
// asks for CLIScopes. Each claim is a list of dotted paths of claims of an ID token.
type OIDCConfig struct {
	ID          string   `json:"id,omitempty"`
	Provider    string   `json:"provider,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	ClientID    string   `json:"client_id,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
	Label       string   `json:"label,omitempty"`
	UserClaim   []string `json:"user_claim,omitempty"`
	GroupsClaim []string `json:"groups_claim,omitempty"`
	RolesClaim  []string `json:"roles_claim,omitempty"`
	EmailClaim  []string `json:"email_claim,omitempty"`
	NameClaim   []string `json:"name_claim,omitempty"`
	ReuseToken  bool     `json:"reuse_token,omitempty"`
	CLIClientID string   `json:"cli_client_id,omitempty"`
	CLIScopes   []string `json:"cli_scopes,omitempty"`
}

// ContextConfig is the context section of simple-ca.json: the option values of the commands of
// the root CA, by the snake_case name of the option, and those of each issuing CA under cas.
type ContextConfig struct {
	Values map[string][]string  `json:"values,omitempty"`
	CAs    map[string]ContextCA `json:"cas,omitempty"`
}

// ContextCA holds the option values of the commands of one issuing CA.
type ContextCA struct {
	Values map[string][]string `json:"values,omitempty"`
}

// ContextValues returns the option values of the CA caID, the root CA for "", and nil without
// any.
func (c *Config) ContextValues(caID string) map[string][]string {
	if caID == "" {
		return c.Context.Values
	}
	return c.Context.CAs[caID].Values
}

// SetContextValues replaces the option values of the CA caID, the root CA for "", removing its
// entry when values is empty.
func (c *Config) SetContextValues(caID string, values map[string][]string) {
	if len(values) == 0 {
		values = nil
	}
	if caID == "" {
		c.Context.Values = values
		return
	}
	if values == nil {
		delete(c.Context.CAs, caID)
		if len(c.Context.CAs) == 0 {
			c.Context.CAs = nil
		}
		return
	}
	if c.Context.CAs == nil {
		c.Context.CAs = map[string]ContextCA{}
	}
	c.Context.CAs[caID] = ContextCA{Values: values}
}

// Config is the simple-ca.json file of a root CA directory, the settings of the root CA and its
// issuing CAs.
type Config struct {
	Path             string                `json:"-"`
	CAPublishBaseURL string                `json:"ca_publish_base_url,omitempty"`
	Days             DaysConfig            `json:"days,omitzero"`
	Types            map[string]TypeConfig `json:"types,omitempty"`
	ACME             ACMEConfig            `json:"acme,omitzero"`
	Serve            ServeConfig           `json:"serve,omitzero"`
	Tokens           TokensConfig          `json:"tokens,omitzero"`
	OIDC             OIDCConfig            `json:"oidc,omitzero"`
	SSOProviders     []OIDCConfig          `json:"sso_providers,omitempty"`
	Audit            AuditConfig           `json:"audit,omitzero"`
	Context          ContextConfig         `json:"context,omitzero"`
}

// LoadConfig reads simple-ca.json of caDir, refusing unknown settings, or returns an empty config
// when the file does not exist.
func LoadConfig(caDir string) (*Config, error) {
	path := filepath.Join(caDir, ConfigFile)
	b, err := FS.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{Path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	return parseConfig(path, b)
}

/*
UpdateConfig reads simple-ca.json of caDir under its lock, an empty config when it does not
exist, lets fn change it, and writes it, indented by two spaces; an error of fn writes nothing and
is returned, except files.SkipWrite, which writes nothing.
*/
func UpdateConfig(caDir string, fn func(*Config) error) error {
	path := filepath.Join(caDir, ConfigFile)
	return files.UpdateJSON(FS, path, 0o644, func(b []byte) (*Config, error) { return parseConfig(path, b) }, fn)
}

// parseConfig reads the content b of the simple-ca.json at path, refusing unknown settings; empty
// content is an empty config.
func parseConfig(path string, b []byte) (*Config, error) {
	cfg := &Config{Path: path}
	if len(bytes.TrimSpace(b)) == 0 {
		return cfg, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("could not read %q: %w", cfg.Path, err)
	}
	if cfg.CAPublishBaseURL != "" {
		if _, err := weburl.Server(cfg.CAPublishBaseURL, false); err != nil {
			return nil, fmt.Errorf("ca_publish_base_url of %q: %w", cfg.Path, err)
		}
	}
	return cfg, nil
}

// LoadRootConfig loads simple-ca.json of the root CA of the CA in caDir.
func LoadRootConfig(caDir string) (*Config, error) {
	rootDir, _, err := LocateCA(caDir)
	if err != nil {
		return nil, err
	}
	return LoadConfig(rootDir)
}
