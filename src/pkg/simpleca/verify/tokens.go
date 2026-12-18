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

package verify

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/oidc"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// tokensStore is the tokens of a CA, the internal ones included: compatible when they read, of
// the current version and without unknown members; consistent when their JWT IDs are unique, an
// internal token is an ACME account, their scopes are known, their token types and SSO providers
// are those of the settings, and the scope sign-ca is on a CA that may hold it.
var tokensStore = Store{
	Name: "tokens",
	Compatibility: func(rootDir, caID string) error {
		_, err := tokens.LoadAll(caDir(rootDir, caID))
		return err
	},
	Consistency: func(rootDir, caID string) error {
		dir := caDir(rootDir, caID)
		db, err := tokens.LoadAll(dir)
		if err != nil {
			return err
		}
		cfg, err := simpleca.LoadConfig(rootDir)
		if err != nil {
			return err
		}
		providers, err := oidc.ResolvedAll(cfg)
		if err != nil {
			return err
		}
		fc, err := tokens.LoadFederation(dir)
		if err != nil {
			return err
		}
		path := tokens.Store(dir)
		var errs []error
		ids := map[string]string{}
		signCA := false
		for _, name := range slices.Sorted(maps.Keys(db.Tokens)) {
			t := db.Tokens[name]
			where := fmt.Sprintf("token %q of %s", name, path)
			if t.ID != "" {
				if other, ok := ids[t.ID]; ok {
					errs = append(errs, fmt.Errorf("%s has the JWT ID of the token %q", where, other))
				}
				ids[t.ID] = name
			}
			switch {
			case tokens.Hidden(name) && !strings.HasPrefix(name, tokens.ACMEName("")):
				errs = append(errs, fmt.Errorf("%s is an internal token of a type it does not know", where))
			case tokens.Hidden(name) && t.ACME == nil:
				errs = append(errs, fmt.Errorf("%s is an ACME account without its acme member", where))
			case !tokens.Hidden(name) && t.ACME != nil:
				errs = append(errs, fmt.Errorf("%s has an acme member and is not an ACME account", where))
			}
			for _, s := range t.Scopes {
				if _, ok := tokens.LookupScope(s); !ok && s != "*" {
					errs = append(errs, fmt.Errorf("%s has the unknown scope %q", where, s))
				}
			}
			signCA = signCA || slices.Contains(t.Scopes, tokens.SignCA)
			if t.Federate != nil {
				if _, err := t.Federate.Resolve(fc, cfg, caID, name); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", where, err))
				}
			}
			if t.OIDC != nil && t.OIDC.Provider != "" &&
				!slices.ContainsFunc(providers, func(p simpleca.OIDCConfig) bool { return p.ID == t.OIDC.Provider }) {
				errs = append(errs, fmt.Errorf("%s names the SSO provider %q, which the settings do not have", where, t.OIDC.Provider))
			}
		}
		if signCA {
			if err := tokens.CheckSignCA(dir); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", path, err))
			}
		}
		return errors.Join(errs...)
	},
}
