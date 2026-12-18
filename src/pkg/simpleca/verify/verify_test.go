package verify

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/secrets"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// newTree makes a root CA with the issuing CA servers, a token of the root CA, a pending token and
// a secret of the issuing CA and a certificate of each, and returns the root CA directory.
func newTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := cert.MakeCA(root, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	servers := filepath.Join(root, "servers")
	if err := cert.MakeCA(root, "Servers CA", 0, "servers", "", "ec"); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.MakeToken(root, "deploy", time.Hour, []string{"sign"}, []string{"server"}, []string{"example.com"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.AddToken(servers, "remote", nil, time.Hour, []string{"sign"}, []string{"server"}, []string{"example.com"},
		nil, nil, time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Add(servers, "password", []byte("value"), time.Hour, nil, "test"); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, servers} {
		if _, err := cert.MakeCert("web", []string{"web.example.com"}, dir, t.TempDir(), "server", 30, nil, nil, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// check returns the errors of both checks of every store of every CA of the tree of root, the
// consistency of a store only when it is compatible, joined in one text.
func check(root string) string {
	var b strings.Builder
	for _, id := range simpleca.CAIDs(root) {
		for _, s := range Stores {
			if s.RootOnly && id != "" {
				continue
			}
			var err error
			if s.Compatibility != nil {
				err = s.Compatibility(root, id)
			}
			if err == nil && s.Consistency != nil {
				err = s.Consistency(root, id)
			}
			if err != nil {
				fmt.Fprintf(&b, "%s: %v\n", s.Name, err)
			}
		}
	}
	return b.String()
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSoundTree(t *testing.T) {
	root := newTree(t)
	if err := Compatibility(root); err != nil {
		t.Errorf("Compatibility of a sound tree: %v", err)
	}
	if got := check(root); got != "" {
		t.Errorf("checks of a sound tree:\n%s", got)
	}
}

// TestCompatibility checks that a store this version does not read fails Compatibility, which
// names the problem.
func TestCompatibility(t *testing.T) {
	for _, c := range []struct {
		file, content, want string
	}{
		{simpleca.ConfigFile, `{"bogus": 1}`, `unknown field "bogus"`},
		{"servers/" + simpleca.ThemeFile, `{"light": {"nosuch": "#000"}}`, `unknown role "nosuch"`},
		{"servers/" + tokens.FederationFile, `{"bogus": 1}`, `unknown field "bogus"`},
		{"servers/" + cert.DatabaseFile, `{"certificates": [], "bogus": 1}`, `unknown field "bogus"`},
		{cert.CRLDatabaseFile, `{"crls": [], "bogus": 1}`, `unknown field "bogus"`},
		{tokens.TokensFile, `{"tokens": {}}`, "has no version"},
		{"servers/" + secrets.SecretsFile, `{"secrets": {}, "bogus": 1}`, `unknown field "bogus"`},
		{"servers/acme.json", `{"accounts": {}, "orders": {}, "authzs": {}}`, "simple-ca-migration-1.42.0"},
	} {
		root := newTree(t)
		write(t, filepath.Join(root, c.file), c.content)
		if err := Compatibility(root); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Compatibility with %s of %s: %v, want %q", c.file, c.content, err, c.want)
		}
	}
}

// TestOptionalStore checks that an oidc-users.json this version does not read passes
// Compatibility, which serve and a session start on, and fails the check of its store.
func TestOptionalStore(t *testing.T) {
	root := newTree(t)
	write(t, filepath.Join(root, "oidc-users.json"), `{"bogus": 1}`)
	if err := Compatibility(root); err != nil {
		t.Errorf("Compatibility with a bogus oidc-users.json: %v", err)
	}
	if err := oidcStore.Compatibility(root, ""); err == nil || !strings.Contains(err.Error(), `unknown field "bogus"`) {
		t.Errorf("the check of oidc-users: %v, want the unknown field", err)
	}
}

// TestConsistency checks that each relation the loaders do not check is reported by the
// consistency check of its store, of a tree that is compatible.
func TestConsistency(t *testing.T) {
	for _, c := range []struct {
		name   string
		damage func(t *testing.T, root string)
		want   string
	}{
		{"config", func(t *testing.T, root string) {
			write(t, filepath.Join(root, simpleca.ConfigFile), `{"oidc": {"issuer": "https://idp.example.com", "client_id": "a"},
				"sso_providers": [{"id": "b", "issuer": "https://idp.example.com", "client_id": "b"}]}`)
		}, "exclude each other"},
		{"certificates", func(t *testing.T, root string) {
			db, err := cert.LoadDatabase(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(root, cert.NewCertsDir, db.Certificates[0].Serial+".pem")); err != nil {
				t.Fatal(err)
			}
		}, "certificate "},
		{"crls", func(t *testing.T, root string) {
			write(t, filepath.Join(root, cert.CRLDatabaseFile),
				`{"crls": [{"number": 99, "issued": "2026-01-01T00:00:00Z", "next_update": "2026-02-01T00:00:00Z", "revoked": 0}]}`)
		}, "records CRL 99 last"},
		{"crls", func(t *testing.T, root string) {
			write(t, filepath.Join(root, cert.CRLDatabaseFile), `{"crls": [
				{"number": 2, "issued": "2026-01-01T00:00:00Z", "next_update": "2026-02-01T00:00:00Z", "revoked": 0},
				{"number": 1, "issued": "2026-01-01T00:00:00Z", "next_update": "2026-02-01T00:00:00Z", "revoked": 0}]}`)
		}, "CRL 1 follows CRL 2"},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) {
				twin := *db.Tokens["deploy"]
				db.Tokens["twin"] = &twin
			})
		}, "has the JWT ID of the token"},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) { db.Tokens["deploy"].Scopes = []string{"nosuch"} })
		}, `unknown scope "nosuch"`},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) { db.Tokens["other:x"] = &tokens.APIToken{ID: "x"} })
		}, "internal token of a type"},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) { db.Tokens[tokens.ACMEName("x")] = &tokens.APIToken{ID: "x"} })
		}, "without its acme member"},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) { db.Tokens["deploy"].ACME = &tokens.TokenACME{} })
		}, "is not an ACME account"},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) {
				db.Tokens["deploy"].OIDC = &tokens.TokenOIDC{Provider: "nosuch", Issuer: "https://idp.example.com"}
			})
		}, `SSO provider "nosuch"`},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) {
				db.Tokens["deploy"].Scopes = append(db.Tokens["deploy"].Scopes, "federate")
				db.Tokens["deploy"].Federate = &tokens.TokenFederate{Type: "nosuch"}
			})
		}, `unknown token type "nosuch"`},
		{"tokens", func(t *testing.T, root string) {
			edit(t, root, func(db *tokens.TokensDB) { db.Tokens["deploy"].Scopes = []string{tokens.SignCA} })
		}, "path length 1"},
		{"secrets", func(t *testing.T, root string) {
			servers := filepath.Join(root, "servers")
			db, err := tokens.LoadAll(servers)
			if err != nil {
				t.Fatal(err)
			}
			code := db.Tokens["remote"].Setup.Code
			if err := secrets.Update(servers, func(sdb *secrets.SecretsDB) error {
				sdb.Secrets["password"].Code = code
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}, `has the code of the token "remote"`},
		{"acme", func(t *testing.T, root string) {
			write(t, filepath.Join(root, "servers", "acme.json"), `{"orders": {"o1": {"account": "nosuch", "status": "pending",
				"expires": "2100-01-01T00:00:00Z", "names": ["a.example.com"], "authzs": ["z1"]}}, "authzs": {}}`)
		}, `names the account "nosuch"`},
		{"acme", func(t *testing.T, root string) {
			write(t, filepath.Join(root, "servers", "acme.json"), `{"orders": {"o1": {"account": "nosuch", "status": "pending",
				"expires": "2100-01-01T00:00:00Z", "names": ["a.example.com"], "authzs": ["z1"]}}, "authzs": {}}`)
		}, "lists the authorization z1"},
	} {
		root := newTree(t)
		c.damage(t, root)
		if err := Compatibility(root); err != nil {
			t.Errorf("%s: Compatibility of a tree broken for %q: %v, want none", c.name, c.want, err)
			continue
		}
		if got := check(root); !strings.Contains(got, c.name+": ") || !strings.Contains(got, c.want) {
			t.Errorf("%s: checks of a broken tree:\n%s\nwant %q", c.name, got, c.want)
		}
	}
}

// TestWarning checks that a record without the copy of its certificate is a Warning, and a copy
// of another certificate an error, each a problem of its own.
func TestWarning(t *testing.T) {
	root := newTree(t)
	db, err := cert.LoadDatabase(root)
	if err != nil || len(db.Certificates) < 2 {
		t.Fatalf("certificates of the root CA: %+v, %v, want two", db, err)
	}
	first := filepath.Join(root, cert.NewCertsDir, db.Certificates[0].Serial+".pem")
	content, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, cert.NewCertsDir, db.Certificates[1].Serial+".pem"), string(content))
	problems := Problems(certificatesStore.Consistency(root, ""))
	if len(problems) != 2 {
		t.Fatalf("problems: %v, want 2", problems)
	}
	if _, ok := problems[0].(Warning); !ok || !strings.Contains(problems[0].Error(), db.Certificates[0].Serial) {
		t.Errorf("problem of the missing copy: %v, want a Warning", problems[0])
	}
	if _, ok := problems[1].(Warning); ok || !strings.Contains(problems[1].Error(), "holds the serial") {
		t.Errorf("problem of a copy of another certificate: %v, want an error", problems[1])
	}
	if got := Problems(nil); got != nil {
		t.Errorf("Problems(nil): %v", got)
	}
}

// edit changes the tokens of the root CA of the tree of root, the internal ones included.
func edit(t *testing.T, root string, fn func(db *tokens.TokensDB)) {
	t.Helper()
	if err := tokens.UpdateAll(root, func(db *tokens.TokensDB) error {
		fn(db)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
