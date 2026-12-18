// Command simple-ca-migration-1.42.0 migrates the CA tree of a root CA directory from simple-ca
// 1.41 to 1.42.0.
//
// It reads and checks every CA of the tree, the root CA directory and its subdirectories with
// ca_cert.pem, before it writes anything:
//
//   - tokens-db.json without a version gets the version 1, its tokens lose certs, the serials of
//     their certificates, and a pending token without a JWT ID gets one;
//   - acme.json with accounts or certs loses them: each account becomes the internal token
//     acme:ACCOUNT of tokens-db.json, with a new JWT ID, the time of the migration as its issue
//     time and the account record as its member acme;
//   - the record of each certificate of certificates-db.json that a token or an account issued
//     gets token, the JWT ID of that token: a serial is looked up in the CA of its token first,
//     then in the other CAs of the tree.
//
// It refuses a tokens-db.json of another version, a member it does not know, an account key of
// two accounts, a token of the name of an account, a certificate of an account that acme.json
// does not hold, a certificate of two tokens and a serial found in more than one other CA. The
// serials of a token without a JWT ID, and those found in no CA, are dropped and counted. The
// migration is offline: stop serve and the CRL timer and back up the tree first; a run that fails
// while it writes leaves the tree partly migrated, and the backup is restored.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	program       = "simple-ca-migration-1.42.0"
	tokensFile    = "tokens-db.json"
	acmeFile      = "acme.json"
	certsFile     = "certificates-db.json"
	tokensVersion = 1
)

var (
	// tokenMembers are the members of a token of tokens-db.json of 1.41.
	tokenMembers = []string{"id", "scopes", "types", "domains", "ips", "clients", "issued", "expires", "certs",
		"setup", "oidc", "federate"}
	// acmeMembers and accountMembers are the members of acme.json of 1.41, and of an account of it.
	acmeMembers    = []string{"accounts", "orders", "authzs", "certs"}
	accountMembers = []string{"key", "thumbprint", "contact", "status"}
)

// object is a JSON object that keeps the order of its members.
type object struct {
	keys   []string
	values map[string]any
}

// newObject returns an object of the members given as name and value in turn.
func newObject(members ...any) *object {
	o := &object{values: map[string]any{}}
	for i := 0; i < len(members); i += 2 {
		o.set(members[i].(string), members[i+1])
	}
	return o
}

// set gives the member name the value, a new member after the others.
func (o *object) set(name string, value any) {
	if _, ok := o.values[name]; !ok {
		o.keys = append(o.keys, name)
	}
	o.values[name] = value
}

// pop removes the member name and returns its value, nil without one.
func (o *object) pop(name string) any {
	value, ok := o.values[name]
	if ok {
		delete(o.values, name)
		o.keys = slices.DeleteFunc(o.keys, func(key string) bool { return key == name })
	}
	return value
}

// decode returns the next value of d: an object, a []any, a string, a json.Number, a bool or nil.
func decode(d *json.Decoder) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		o := newObject()
		for d.More() {
			name, err := d.Token()
			if err != nil {
				return nil, err
			}
			value, err := decode(d)
			if err != nil {
				return nil, err
			}
			o.set(name.(string), value)
		}
		_, err = d.Token()
		return o, err
	case json.Delim('['):
		list := []any{}
		for d.More() {
			value, err := decode(d)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		_, err = d.Token()
		return list, err
	}
	return token, nil
}

// encode writes value to b as compact JSON, escaping in strings only what JSON requires.
func encode(b *bytes.Buffer, value any) {
	switch v := value.(type) {
	case *object:
		b.WriteByte('{')
		for i, name := range v.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			encode(b, name)
			b.WriteByte(':')
			encode(b, v.values[name])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			encode(b, item)
		}
		b.WriteByte(']')
	case string:
		b.WriteByte('"')
		for _, r := range v {
			switch r {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if r < 0x20 {
					fmt.Fprintf(b, `\u%04x`, r)
				} else {
					b.WriteRune(r)
				}
			}
		}
		b.WriteByte('"')
	case nil:
		b.WriteString("null")
	default:
		fmt.Fprint(b, v)
	}
}

// empty reports whether value holds nothing: nil, false, zero, or an empty string, list or object.
func empty(value any) bool {
	switch v := value.(type) {
	case *object:
		return len(v.keys) == 0
	case []any:
		return len(v) == 0
	case string:
		return v == ""
	case json.Number:
		f, err := v.Float64()
		return err == nil && f == 0
	case bool:
		return !v
	}
	return value == nil
}

// members returns value as an object, an empty one for an empty value; what names it in a refusal.
func members(what string, value any) (*object, error) {
	if empty(value) {
		return newObject(), nil
	}
	o, ok := value.(*object)
	if !ok {
		return nil, fmt.Errorf("%s is not a JSON object", what)
	}
	return o, nil
}

// unknown refuses the members of o that are not in known.
func unknown(what string, o *object, known []string) error {
	var extra []string
	for _, name := range o.keys {
		if !slices.Contains(known, name) {
			extra = append(extra, name)
		}
	}
	if extra == nil {
		return nil
	}
	slices.Sort(extra)
	return fmt.Errorf("%s has the members %s, which 1.41 does not write", what, strings.Join(extra, ", "))
}

// readJSON returns the JSON content of path, nil for a missing or empty file.
func readJSON(path string) (any, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("could not read %s: not UTF-8", path)
	}
	var whole json.RawMessage
	if err := json.Unmarshal(data, &whole); err != nil {
		return nil, fmt.Errorf("could not read %s: %w", path, err)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	value, err := decode(d)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", path, err)
	}
	return value, nil
}

// writeJSON writes value to path in place, keeping its mode and owner; a new file gets createMode.
func writeJSON(path string, value any, createMode os.FileMode) error {
	var compact, text bytes.Buffer
	encode(&compact, value)
	if err := json.Indent(&text, compact.Bytes(), "", "  "); err != nil {
		return err
	}
	text.WriteByte('\n')
	if _, err := os.Stat(path); err != nil {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, createMode)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Chmod(createMode), f.Close()); err != nil {
			return err
		}
	}
	return os.WriteFile(path, text.Bytes(), createMode)
}

// randomID returns a JWT ID as simple-ca makes it: 16 random bytes in base64 URL without padding.
func randomID() string {
	id := make([]byte, 16)
	rand.Read(id)
	return base64.RawURLEncoding.EncodeToString(id)
}

// isFile reports whether path is a regular file.
func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// ca is a CA directory of the tree, its files as read and changed, and the counts of its changes.
type ca struct {
	path                                     string
	tokens, acme, certs                      *object
	records                                  map[string]*object
	tokensChanged, acmeChanged, certsChanged bool
	accounts, pending, named, dropped        int
}

// claim is a certificate serial that a token of a CA issued.
type claim struct {
	ca                     *ca
	serial, tokenID, owner string
}

// file returns the path of the file name of the CA directory.
func (c *ca) file(name string) string {
	return filepath.Join(c.path, name)
}

// record returns the record of serial in certificates-db.json, or nil.
func (c *ca) record(serial string) (*object, error) {
	if c.records == nil {
		path := c.file(certsFile)
		value, err := readJSON(path)
		if err != nil {
			return nil, err
		}
		if empty(value) {
			value = newObject("certificates", []any{})
		}
		certs, err := members(path, value)
		if err != nil {
			return nil, err
		}
		list, ok := certs.values["certificates"].([]any)
		if !ok && !empty(certs.values["certificates"]) {
			return nil, fmt.Errorf("the certificates of %s are not a JSON array", path)
		}
		records := map[string]*object{}
		for _, item := range list {
			record, ok := item.(*object)
			if !ok {
				return nil, fmt.Errorf("a certificate of %s is not a JSON object", path)
			}
			number, ok := record.values["serial"].(string)
			if !ok {
				return nil, fmt.Errorf("a certificate of %s has no serial", path)
			}
			records[number] = record
		}
		c.certs, c.records = certs, records
	}
	return c.records[serial], nil
}

// migrateTokens migrates tokens-db.json of c and returns the owner claims of the serials of its
// tokens.
func migrateTokens(c *ca) ([]claim, error) {
	path := c.file(tokensFile)
	value, err := readJSON(path)
	if err != nil || value == nil {
		return nil, err
	}
	db, ok := value.(*object)
	if !ok {
		return nil, fmt.Errorf("%s is not a JSON object", path)
	}
	if version, ok := db.values["version"]; ok {
		number, _ := version.(json.Number)
		if f, err := number.Float64(); err != nil || f != tokensVersion {
			var text bytes.Buffer
			encode(&text, version)
			return nil, fmt.Errorf("%s is of the version %s, which this migration does not convert", path, &text)
		}
		c.tokens = db
		return nil, nil
	}
	if err := unknown(path, db, []string{"tokens"}); err != nil {
		return nil, err
	}
	tokens, err := members("the tokens of "+path, db.values["tokens"])
	if err != nil {
		return nil, err
	}
	var claims []claim
	for _, name := range slices.Sorted(slices.Values(tokens.keys)) {
		owner := fmt.Sprintf("the token %s of %s", name, path)
		token, ok := tokens.values[name].(*object)
		if !ok {
			return nil, fmt.Errorf("%s is not a JSON object", owner)
		}
		if err := unknown(owner, token, tokenMembers); err != nil {
			return nil, err
		}
		certs := token.pop("certs")
		serials, ok := certs.([]any)
		if !ok && !empty(certs) {
			return nil, fmt.Errorf("the certs of %s are not a JSON array", owner)
		}
		if token.values["setup"] != nil && empty(token.values["id"]) {
			token.set("id", randomID())
			c.pending++
		}
		id, ok := token.values["id"].(string)
		if !ok && !empty(token.values["id"]) {
			return nil, fmt.Errorf("the id of %s is not a string", owner)
		}
		for _, item := range serials {
			serial, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("a serial of %s is not a string", owner)
			}
			if id != "" {
				claims = append(claims, claim{c, serial, id, owner})
			} else {
				c.dropped++
			}
		}
	}
	c.tokens = newObject("version", tokensVersion, "tokens", tokens)
	c.tokensChanged = true
	return claims, nil
}

// migrateACME migrates acme.json of c: its accounts become tokens, and its certificates the owner
// claims it returns.
func migrateACME(c *ca, now string) ([]claim, error) {
	path := c.file(acmeFile)
	value, err := readJSON(path)
	if err != nil {
		return nil, err
	}
	state, ok := value.(*object)
	if !ok {
		return nil, nil
	}
	_, hasAccounts := state.values["accounts"]
	_, hasCerts := state.values["certs"]
	if !hasAccounts && !hasCerts {
		return nil, nil
	}
	if err := unknown(path, state, acmeMembers); err != nil {
		return nil, err
	}
	if c.tokens == nil {
		c.tokens = newObject("version", tokensVersion, "tokens", newObject())
	}
	if _, ok := c.tokens.values["tokens"]; !ok {
		c.tokens.set("tokens", newObject())
	}
	tokens, isObject := c.tokens.values["tokens"].(*object)
	accounts, err := members("the accounts of "+path, state.pop("accounts"))
	if err != nil {
		return nil, err
	}
	tokenIDs, thumbprints := map[string]string{}, map[string]string{}
	for _, account := range slices.Sorted(slices.Values(accounts.keys)) {
		what := fmt.Sprintf("the account %s of %s", account, path)
		record, ok := accounts.values[account].(*object)
		if !ok {
			return nil, fmt.Errorf("%s is not a JSON object", what)
		}
		if err := unknown(what, record, accountMembers); err != nil {
			return nil, err
		}
		var thumbprint bytes.Buffer
		encode(&thumbprint, record.values["thumbprint"])
		if other, ok := thumbprints[thumbprint.String()]; ok {
			return nil, fmt.Errorf("%s: the accounts %s and %s have one key", path, other, account)
		}
		if !isObject {
			return nil, fmt.Errorf("the tokens of %s are not a JSON object", c.file(tokensFile))
		}
		name := "acme:" + account
		if _, ok := tokens.values[name]; ok {
			return nil, fmt.Errorf("%s holds the token %s of %s", c.file(tokensFile), name, what)
		}
		thumbprints[thumbprint.String()] = account
		tokenIDs[account] = randomID()
		tokens.set(name, newObject("id", tokenIDs[account], "issued", now, "acme", record))
		c.accounts++
	}
	issued, err := members("the certs of "+path, state.pop("certs"))
	if err != nil {
		return nil, err
	}
	var claims []claim
	for _, serial := range slices.Sorted(slices.Values(issued.keys)) {
		account, isString := issued.values[serial].(string)
		id, ok := tokenIDs[account]
		if !isString || !ok {
			var text bytes.Buffer
			if isString {
				text.WriteString(account)
			} else {
				encode(&text, issued.values[serial])
			}
			return nil, fmt.Errorf("%s: the certificate %s is of the account %s, which it does not hold", path, serial,
				&text)
		}
		claims = append(claims, claim{c, serial, id, fmt.Sprintf("the account %s of %s", account, path)})
	}
	c.acme = state
	c.tokensChanged, c.acmeChanged = true, true
	return claims, nil
}

// resolve writes the JWT ID of each owner claim into the record of its certificate.
func resolve(cas []*ca, claims []claim) error {
	owners := map[[2]string]claim{}
	for _, cl := range claims {
		target := cl.ca
		record, err := target.record(cl.serial)
		if err != nil {
			return err
		}
		if record == nil {
			var found []string
			for _, other := range cas {
				if other == cl.ca {
					continue
				}
				r, err := other.record(cl.serial)
				if err != nil {
					return err
				}
				if r != nil {
					target, record = other, r
					found = append(found, other.path)
				}
			}
			if len(found) > 1 {
				return fmt.Errorf("the certificate %s of %s is in %d CAs: %s", cl.serial, cl.owner, len(found),
					strings.Join(found, ", "))
			}
			if found == nil {
				cl.ca.dropped++
				continue
			}
		}
		key := [2]string{target.path, cl.serial}
		if other, ok := owners[key]; ok && other.tokenID != cl.tokenID {
			return fmt.Errorf("the certificate %s of %s is of %s and of %s", cl.serial, target.path, other.owner,
				cl.owner)
		}
		owners[key] = cl
		if record.values["token"] != cl.tokenID {
			record.set("token", cl.tokenID)
			target.certsChanged = true
			target.named++
		}
	}
	return nil
}

// read returns the CAs of the tree of root, migrated in memory.
func read(root string) ([]*ca, error) {
	if !isFile(filepath.Join(root, "ca_cert.pem")) {
		return nil, fmt.Errorf("no CA certificate in %s", root)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	cas := []*ca{{path: root}}
	for _, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		if isFile(filepath.Join(dir, "ca_cert.pem")) {
			cas = append(cas, &ca{path: dir})
		}
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	var claims []claim
	for _, c := range cas {
		ofTokens, err := migrateTokens(c)
		if err != nil {
			return nil, err
		}
		ofACME, err := migrateACME(c, now)
		if err != nil {
			return nil, err
		}
		claims = slices.Concat(claims, ofTokens, ofACME)
	}
	return cas, resolve(cas, claims)
}

// write writes the changed files of c.
func write(c *ca) error {
	// The mode of a new private file, as simpleca.PrivateMode gives it.
	private := os.FileMode(0o600)
	if os.Getenv("SIMPLE_CA_PRIVATE_GROUP_WRITE") != "" {
		private = 0o660
	}
	if c.certsChanged {
		if err := writeJSON(c.file(certsFile), c.certs, 0o644); err != nil {
			return err
		}
	}
	if c.tokensChanged {
		if err := writeJSON(c.file(tokensFile), c.tokens, private); err != nil {
			return err
		}
	}
	if c.acmeChanged {
		return writeJSON(c.file(acmeFile), c.acme, private)
	}
	return nil
}

// run migrates the tree of the root CA directory root.
func run(root string) error {
	cas, err := read(root)
	if err != nil {
		return fmt.Errorf("%w; nothing is migrated", err)
	}
	migrated := false
	for _, c := range cas {
		if !c.tokensChanged && !c.acmeChanged && !c.certsChanged {
			continue
		}
		migrated = true
		if err := write(c); err != nil {
			return fmt.Errorf("%w; the tree is partly migrated, restore the backup", err)
		}
		fmt.Printf("%s: %d ACME accounts became tokens, %d pending tokens got a JWT ID, "+
			"%d certificates got the JWT ID of their token, %d serials were dropped\n",
			c.path, c.accounts, c.pending, c.named, c.dropped)
	}
	if !migrated {
		fmt.Printf("nothing to migrate in %s\n", root)
	}
	return nil
}

func main() {
	caDir := flag.String("ca-dir", "", "the root CA `directory` of the tree (required)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s --ca-dir DIR\n\n"+
			"Migrate the CA tree of a root CA directory from simple-ca 1.41 to 1.42.0. The migration is\n"+
			"offline: stop serve and the CRL timer and back up the tree first.\n\n", program)
		flag.PrintDefaults()
	}
	flag.Parse()
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "ca-dir" })
	if !given || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	root, err := filepath.Abs(*caDir)
	if err == nil {
		err = run(root)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", program, err)
		os.Exit(1)
	}
}
