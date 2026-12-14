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

package oidc

import (
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

func TestOIDCResolved(t *testing.T) {
	const path = "simple-ca.json"
	if c, on, err := Resolved(simpleca.OIDCConfig{ClientID: "x"}, path); err != nil || on || c.Provider != "" {
		t.Errorf("Resolved without an issuer: %+v, %v, %v, want it off", c, on, err)
	}
	for _, c := range []struct {
		in                  simpleca.OIDCConfig
		label               string
		scopes              []string
		user, groups, roles []string
	}{
		{simpleca.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "simple-ca"}, "OIDC",
			[]string{"openid", "profile", "email"}, []string{"sub"}, []string{"groups"}, []string{"roles"}},
		{simpleca.OIDCConfig{Provider: "keycloak", Issuer: "http://idp.example.com/realms/lab", ClientID: "simple-ca"}, "Keycloak",
			[]string{"openid", "profile", "email"}, []string{"preferred_username"}, []string{"groups"},
			[]string{"realm_access.roles", "resource_access.CLIENT_ID.roles"}},
		{simpleca.OIDCConfig{Provider: "entra", Issuer: "https://login.example.com/tenant/v2.0", ClientID: "simple-ca",
			Scopes: []string{"email"}}, "Entra ID",
			[]string{"openid", "email"}, []string{"preferred_username"}, []string{"groups"}, []string{"roles"}},
		{simpleca.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "simple-ca", Scopes: []string{"profile", "openid"},
			Label: "Lab", UserClaim: []string{"email"}, GroupsClaim: []string{"teams"}, RolesClaim: []string{"app.roles"}},
			"Lab", []string{"profile", "openid"}, []string{"email"}, []string{"teams"}, []string{"app.roles"}},
	} {
		got, on, err := Resolved(c.in, path)
		if err != nil || !on || got.Label != c.label || !slices.Equal(got.Scopes, c.scopes) ||
			!slices.Equal(got.UserClaim, c.user) || !slices.Equal(got.GroupsClaim, c.groups) ||
			!slices.Equal(got.RolesClaim, c.roles) {
			t.Errorf("Resolved of %+v: %+v, %v, %v", c.in, got, on, err)
		}
	}
	// The email and name claims of each provider, and the scopes of the client of request-cert.
	got, _, err := Resolved(simpleca.OIDCConfig{Provider: "entra", Issuer: "https://idp.example.com", ClientID: "simple-ca",
		CLIClientID: "simple-ca-cli"}, path)
	if err != nil || !slices.Equal(got.EmailClaim, []string{"email", "preferred_username"}) ||
		!slices.Equal(got.NameClaim, []string{"name"}) || !slices.Equal(got.CLIScopes, []string{"openid", "profile", "email"}) {
		t.Errorf("Resolved of Entra ID with a CLI client: %+v, %v", got, err)
	}
	got, _, err = Resolved(simpleca.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "simple-ca", CLIClientID: "cli",
		CLIScopes: []string{"email"}, EmailClaim: []string{"mail"}}, path)
	if err != nil || !slices.Equal(got.EmailClaim, []string{"mail"}) || !slices.Equal(got.CLIScopes, []string{"openid", "email"}) {
		t.Errorf("Resolved with CLI scopes and an email claim: %+v, %v", got, err)
	}
	if got, _, _ := Resolved(simpleca.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "simple-ca"}, path); got.CLIScopes != nil {
		t.Errorf("Resolved without a CLI client: CLI scopes %v, want none", got.CLIScopes)
	}
	for _, c := range []struct {
		in   simpleca.OIDCConfig
		want string
	}{
		{simpleca.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "x", CLIClientID: "x"}, "oidc.cli_client_id"},
		{simpleca.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "x", CLIScopes: []string{"openid"}}, "oidc.cli_scopes"},
		{simpleca.OIDCConfig{Provider: "other", Issuer: "https://idp.example.com", ClientID: "x"}, "must be one of entra, generic, keycloak"},
		{simpleca.OIDCConfig{Issuer: "https://idp.example.com"}, "oidc.client_id"},
		{simpleca.OIDCConfig{Issuer: "idp.example.com", ClientID: "x"}, "not an http or https URL"},
		{simpleca.OIDCConfig{Issuer: "https://idp.example.com/realms/lab#x", ClientID: "x"}, "has a fragment"},
	} {
		if _, on, err := Resolved(c.in, path); err == nil || on || !strings.Contains(err.Error(), c.want) ||
			!strings.Contains(err.Error(), path) {
			t.Errorf("Resolved of %+v: %v, want an error with %q", c.in, err, c.want)
		}
	}
}

func TestResolvedAll(t *testing.T) {
	const idp = "https://idp.example.com"
	entry := func(id string) simpleca.OIDCConfig {
		return simpleca.OIDCConfig{ID: id, Issuer: idp + "/" + id, ClientID: "simple-ca"}
	}
	cfg := func(old simpleca.OIDCConfig, list ...simpleca.OIDCConfig) *simpleca.Config {
		return &simpleca.Config{Path: "simple-ca.json", OIDC: old, SSOProviders: list}
	}

	// Nothing is configured: the sign-in is off.
	if all, err := ResolvedAll(cfg(simpleca.OIDCConfig{})); err != nil || len(all) != 0 {
		t.Errorf("ResolvedAll without a provider: %v, %v, want none", all, err)
	}
	// The oidc section is the provider oidc.
	all, err := ResolvedAll(cfg(simpleca.OIDCConfig{Provider: "keycloak", Issuer: idp, ClientID: "simple-ca"}))
	if err != nil || len(all) != 1 || all[0].ID != OldID || all[0].Label != "Keycloak" || Vendor(all[0]) != "Keycloak" {
		t.Errorf("ResolvedAll of oidc: %+v, %v, want the provider %q", all, err, OldID)
	}
	// The entries of sso_providers keep their order and their ids.
	staff, partners := entry("staff"), entry("partners")
	partners.Provider = "entra"
	all, err = ResolvedAll(cfg(simpleca.OIDCConfig{}, staff, partners))
	if err != nil || len(all) != 2 || all[0].ID != "staff" || all[1].ID != "partners" || Vendor(all[1]) != "Microsoft Entra ID" ||
		Vendor(all[0]) != "OpenID Connect" {
		t.Errorf("ResolvedAll of sso_providers: %+v, %v, want staff and partners", all, err)
	}
	if got := Default(all); got.ID != "staff" {
		t.Errorf("Default without a CLI client: %q, want staff", got.ID)
	}
	partners.CLIClientID = "cli"
	all, _ = ResolvedAll(cfg(simpleca.OIDCConfig{}, staff, partners))
	if got := Default(all); got.ID != "partners" {
		t.Errorf("Default with a CLI client at partners: %q, want partners", got.ID)
	}

	for name, c := range map[string]struct {
		cfg  *simpleca.Config
		want string
	}{
		"both keys":    {cfg(simpleca.OIDCConfig{Issuer: idp, ClientID: "x"}, staff), "exclude each other"},
		"oidc.id":      {cfg(simpleca.OIDCConfig{ID: "x", Issuer: idp, ClientID: "x"}), "oidc.id"},
		"no id":        {cfg(simpleca.OIDCConfig{}, entry("")), "kebab case"},
		"a bad id":     {cfg(simpleca.OIDCConfig{}, entry("Staff Login")), "kebab case"},
		"a repeat":     {cfg(simpleca.OIDCConfig{}, staff, staff), `repeats "staff"`},
		"no issuer":    {cfg(simpleca.OIDCConfig{}, simpleca.OIDCConfig{ID: "staff", ClientID: "x"}), "issuer"},
		"no client":    {cfg(simpleca.OIDCConfig{}, simpleca.OIDCConfig{ID: "staff", Issuer: idp}), "client_id"},
		"bad provider": {cfg(simpleca.OIDCConfig{}, simpleca.OIDCConfig{ID: "staff", Provider: "x", Issuer: idp, ClientID: "x"}), "unknown provider"},
	} {
		if _, err := ResolvedAll(c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("ResolvedAll with %s: %v, want an error with %q", name, err, c.want)
		}
	}
}
