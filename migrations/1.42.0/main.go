// Command simple-ca-migration-1.42.0 migrates the CA tree of a root CA directory from simple-ca
// 1.41 to 1.42.0.
//
// It reads and checks every CA of the tree before it writes anything:
//
//   - tokens-db.json without a version gets the version 1, its tokens lose certs, the serials of
//     their certificates, and a pending token without a JWT ID gets one;
//   - acme.json loses accounts and certs: each account becomes the internal token acme:ACCOUNT of
//     tokens-db.json;
//   - the record of each certificate that a token or an account issued gets the JWT ID of that
//     token: a serial is looked up in the CA of its token first, then in the other CAs of the tree.
//
// It refuses what it cannot convert without losing data. The serials of a token without a JWT ID,
// and those found in no CA, are dropped. The migration is offline: stop serve and the CRL timer
// and back up the tree first.
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/skoszewski/simple-ca/migrations/lib"
)

// tokensVersion is the version of tokens-db.json of 1.42.0.
const tokensVersion = 1

// tokensDB is tokens-db.json of 1.41 and of 1.42.0, of the version 0 and 1.
type tokensDB struct {
	Version int               `json:"version"`
	Tokens  map[string]*token `json:"tokens"`
}

// token is a token of tokens-db.json: certs is of 1.41 alone and acme of 1.42.0.
type token struct {
	ID       string          `json:"id,omitempty"`
	Scopes   json.RawMessage `json:"scopes,omitempty"`
	Types    json.RawMessage `json:"types,omitempty"`
	Domains  json.RawMessage `json:"domains,omitempty"`
	IPs      json.RawMessage `json:"ips,omitempty"`
	Clients  json.RawMessage `json:"clients,omitempty"`
	Issued   string          `json:"issued,omitempty"`
	Expires  string          `json:"expires,omitempty"`
	Setup    json.RawMessage `json:"setup,omitempty"`
	OIDC     json.RawMessage `json:"oidc,omitempty"`
	Federate json.RawMessage `json:"federate,omitempty"`
	ACME     *account        `json:"acme,omitempty"`
	Certs    []string        `json:"certs,omitempty"`
}

// account is an ACME account of acme.json of 1.41.
type account struct {
	Key        json.RawMessage `json:"key"`
	Thumbprint string          `json:"thumbprint"`
	Contact    json.RawMessage `json:"contact,omitempty"`
	Status     string          `json:"status"`
}

// state is acme.json of 1.41 and of 1.42.0, which has no accounts and certs.
type state struct {
	Accounts map[string]*account `json:"accounts,omitempty"`
	Orders   json.RawMessage     `json:"orders,omitempty"`
	Authzs   json.RawMessage     `json:"authzs,omitempty"`
	Certs    map[string]string   `json:"certs,omitempty"`
}

// database is certificates-db.json, its records kept whole.
type database struct {
	Certificates []map[string]any `json:"certificates"`
}

// ca is a CA directory of the tree and its files to write, nil for those that do not change.
type ca struct {
	path    string
	tokens  *tokensDB
	state   *state
	records *database
	changed bool // records has to be written
}

// claim is a certificate serial that the token of the JWT ID id of a CA issued.
type claim struct {
	ca         *ca
	serial, id string
}

// find returns the record of serial in certificates-db.json, or nil.
func (c *ca) find(serial string) (map[string]any, error) {
	if c.records == nil {
		c.records = &database{}
		if _, err := lib.ReadJSON(filepath.Join(c.path, "certificates-db.json"), c.records); err != nil {
			return nil, err
		}
	}
	for _, record := range c.records.Certificates {
		if record["serial"] == serial {
			return record, nil
		}
	}
	return nil, nil
}

// convert converts tokens-db.json and acme.json of c in memory and returns the owner claims of its
// certificates.
func (c *ca) convert() ([]claim, error) {
	path := filepath.Join(c.path, "tokens-db.json")
	db := &tokensDB{}
	found, err := lib.ReadJSON(path, db)
	if err != nil {
		return nil, err
	}
	if db.Version != 0 && db.Version != tokensVersion {
		return nil, fmt.Errorf("%q is of the version %d, which this migration does not convert", path, db.Version)
	}
	if found && db.Version == 0 {
		c.tokens = db
	}
	db.Version = tokensVersion
	if db.Tokens == nil {
		db.Tokens = map[string]*token{}
	}
	var claims []claim
	for name, t := range db.Tokens {
		if t == nil {
			return nil, fmt.Errorf("the token %q of %q is null", name, path)
		}
		if t.Setup != nil && t.ID == "" {
			t.ID = rand.Text()
		}
		for _, serial := range t.Certs {
			if t.ID != "" {
				claims = append(claims, claim{c, serial, t.ID})
			}
		}
		t.Certs = nil
	}

	path = filepath.Join(c.path, "acme.json")
	s := &state{}
	if _, err := lib.ReadJSON(path, s); err != nil {
		return nil, err
	}
	if s.Accounts == nil && s.Certs == nil {
		return claims, nil
	}
	ids, keys := map[string]string{}, map[string]bool{}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, id := range slices.Sorted(maps.Keys(s.Accounts)) {
		record, name := s.Accounts[id], "acme:"+id
		if record == nil || keys[record.Thumbprint] || db.Tokens[name] != nil {
			return nil, fmt.Errorf("%q: the account %q is null, has the key of another account or has a token already",
				path, id)
		}
		keys[record.Thumbprint] = true
		ids[id] = rand.Text()
		db.Tokens[name] = &token{ID: ids[id], Issued: now, ACME: record}
	}
	for serial, id := range s.Certs {
		if ids[id] == "" {
			return nil, fmt.Errorf("%q: the certificate %s is of the unknown account %q", path, serial, id)
		}
		claims = append(claims, claim{c, serial, ids[id]})
	}
	s.Accounts, s.Certs = nil, nil
	c.tokens, c.state = db, s
	return claims, nil
}

// resolve writes the JWT ID of each claim into the record of its certificate.
func resolve(cas []*ca, claims []claim) error {
	for _, cl := range claims {
		target := cl.ca
		record, err := target.find(cl.serial)
		if err != nil {
			return err
		}
		if record == nil {
			for _, other := range cas {
				r, err := other.find(cl.serial)
				if err != nil {
					return err
				}
				if r != nil && record != nil {
					return fmt.Errorf("the certificate %s of a token of %q is in more than one other CA", cl.serial, cl.ca.path)
				}
				if r != nil {
					target, record = other, r
				}
			}
		}
		if record == nil {
			continue
		}
		if record["token"] != nil && record["token"] != cl.id {
			return fmt.Errorf("the certificate %s of %q is of two tokens", cl.serial, target.path)
		}
		target.changed = target.changed || record["token"] == nil
		record["token"] = cl.id
	}
	return nil
}

// write writes the changed files of c and reports whether there were any.
func (c *ca) write() (bool, error) {
	// The mode of a new private file, as simple-ca 1.42.0 gives it.
	private := os.FileMode(0o600)
	if os.Getenv("SIMPLE_CA_PRIVATE_GROUP_WRITE") != "" {
		private = 0o660
	}
	if c.changed {
		if err := lib.WriteJSON(filepath.Join(c.path, "certificates-db.json"), c.records, 0o644); err != nil {
			return false, err
		}
	}
	if c.tokens != nil {
		if err := lib.WriteJSON(filepath.Join(c.path, "tokens-db.json"), c.tokens, private); err != nil {
			return false, err
		}
	}
	if c.state != nil {
		if err := lib.WriteJSON(filepath.Join(c.path, "acme.json"), c.state, private); err != nil {
			return false, err
		}
	}
	return c.changed || c.tokens != nil, nil
}

// run migrates the tree of the root CA directory root.
func run(root string) error {
	dirs, err := lib.CADirs(root)
	if err != nil {
		return err
	}
	var cas []*ca
	var claims []claim
	for _, dir := range dirs {
		c := &ca{path: dir}
		own, err := c.convert()
		if err != nil {
			return fmt.Errorf("%w; nothing is migrated", err)
		}
		cas, claims = append(cas, c), append(claims, own...)
	}
	if err := resolve(cas, claims); err != nil {
		return fmt.Errorf("%w; nothing is migrated", err)
	}
	migrated := false
	for _, c := range cas {
		written, err := c.write()
		if err != nil {
			return fmt.Errorf("%w; the tree is partly migrated, restore the backup", err)
		}
		if written {
			migrated = true
			fmt.Println("migrated", c.path)
		}
	}
	if !migrated {
		fmt.Println("nothing to migrate in", root)
	}
	return nil
}

func main() {
	lib.Main("simple-ca-migration-1.42.0", "Migrates the CA tree of a root CA directory from simple-ca 1.41 to 1.42.0. The migration is\n"+
		"offline: stop serve and the CRL timer and back up the tree first.", run)
}
