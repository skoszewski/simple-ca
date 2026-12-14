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
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// oidcProviders are the label, the vendor and the claim defaults of each provider.
var oidcProviders = map[string]struct {
	label, vendor                    string
	user, groups, roles, email, name []string
}{
	"generic": {"OIDC", "OpenID Connect", []string{"sub"}, []string{"groups"}, []string{"roles"}, []string{"email"}, []string{"name"}},
	"keycloak": {"Keycloak", "Keycloak", []string{"preferred_username"}, []string{"groups"},
		[]string{"realm_access.roles", "resource_access.CLIENT_ID.roles"}, []string{"email"}, []string{"name"}},
	"entra": {"Entra ID", "Microsoft Entra ID", []string{"preferred_username"}, []string{"groups"}, []string{"roles"},
		[]string{"email", "preferred_username"}, []string{"name"}},
}

// Vendor returns the vendor of the provider of c, which Resolved has given its name.
func Vendor(c simpleca.OIDCConfig) string {
	return oidcProviders[c.Provider].vendor
}

// OldID is the id of the provider of the oidc section of simple-ca.json.
const OldID = "oidc"

// ResolvedAll returns the SSO providers of cfg, each validated by Resolved: the oidc section as the
// provider OldID, or the entries of sso_providers, each with a unique id in kebab case, which
// exclude each other. It returns none when the sign-in is off.
func ResolvedAll(cfg *simpleca.Config) ([]simpleca.OIDCConfig, error) {
	switch {
	case cfg.OIDC.Issuer != "" && len(cfg.SSOProviders) > 0:
		return nil, fmt.Errorf("oidc and sso_providers of %q exclude each other", cfg.Path)
	case cfg.OIDC.ID != "":
		return nil, fmt.Errorf("oidc.id of %q is not used: the id of the oidc section is %q", cfg.Path, OldID)
	case len(cfg.SSOProviders) == 0:
		c, on, err := Resolved(cfg.OIDC, cfg.Path)
		if err != nil || !on {
			return nil, err
		}
		c.ID = OldID
		return []simpleca.OIDCConfig{c}, nil
	}
	var all []simpleca.OIDCConfig
	for i, p := range cfg.SSOProviders {
		switch {
		case !simpleca.KebabCaseRE.MatchString(p.ID):
			return nil, fmt.Errorf("sso_providers[%d].id of %q must be a name in kebab case, not %q", i, cfg.Path, p.ID)
		case slices.ContainsFunc(all, func(o simpleca.OIDCConfig) bool { return o.ID == p.ID }):
			return nil, fmt.Errorf("sso_providers[%d].id of %q repeats %q", i, cfg.Path, p.ID)
		case p.Issuer == "":
			return nil, fmt.Errorf("sso_providers[%d].issuer of %q is required", i, cfg.Path)
		}
		c, _, err := Resolved(p, cfg.Path)
		if err != nil {
			return nil, fmt.Errorf("sso_providers %q: %w", p.ID, err)
		}
		all = append(all, c)
	}
	return all, nil
}

// Default returns the provider of all that a client without a provider id uses: the first one with a
// client for request-cert, else the first one.
func Default(all []simpleca.OIDCConfig) simpleca.OIDCConfig {
	if i := slices.IndexFunc(all, func(c simpleca.OIDCConfig) bool { return c.CLIClientID != "" }); i != -1 {
		return all[i]
	}
	return all[0]
}

// Resolved returns c validated, with the defaults of its provider, and false when it is off.
func Resolved(c simpleca.OIDCConfig, path string) (simpleca.OIDCConfig, bool, error) {
	if c.Issuer == "" {
		return c, false, nil
	}
	if c.Provider == "" {
		c.Provider = "generic"
	}
	if _, err := weburl.Endpoint(c.Issuer, false); err != nil {
		return c, false, fmt.Errorf("oidc.issuer of %q: %w", path, err)
	}
	preset, ok := oidcProviders[c.Provider]
	switch {
	case !ok:
		return c, false, fmt.Errorf("oidc.provider of %q: unknown provider %q: must be one of %s", path, c.Provider,
			strings.Join(slices.Sorted(maps.Keys(oidcProviders)), ", "))
	case c.ClientID == "":
		return c, false, fmt.Errorf("oidc.client_id of %q is required with oidc.issuer", path)
	case c.CLIClientID != "" && c.CLIClientID == c.ClientID:
		return c, false, fmt.Errorf("oidc.cli_client_id of %q must name another client than oidc.client_id", path)
	case c.CLIClientID == "" && len(c.CLIScopes) > 0:
		return c, false, fmt.Errorf("oidc.cli_scopes of %q needs oidc.cli_client_id", path)
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "profile", "email"}
	}
	if !slices.Contains(c.Scopes, "openid") {
		c.Scopes = append([]string{"openid"}, c.Scopes...)
	}
	if c.Label == "" {
		c.Label = preset.label
	}
	if len(c.UserClaim) == 0 {
		c.UserClaim = preset.user
	}
	if len(c.GroupsClaim) == 0 {
		c.GroupsClaim = preset.groups
	}
	if len(c.RolesClaim) == 0 {
		c.RolesClaim = preset.roles
	}
	if len(c.EmailClaim) == 0 {
		c.EmailClaim = preset.email
	}
	if len(c.NameClaim) == 0 {
		c.NameClaim = preset.name
	}
	if c.CLIClientID != "" && len(c.CLIScopes) == 0 {
		c.CLIScopes = slices.Clone(c.Scopes)
	}
	if c.CLIClientID != "" && !slices.Contains(c.CLIScopes, "openid") {
		c.CLIScopes = append([]string{"openid"}, c.CLIScopes...)
	}
	return c, true, nil
}
