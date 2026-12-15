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
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/client"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/jose"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// ---- token commands ---------------------------------------------------------

// runTokenCreate runs token create.
func runTokenCreate(args []string) error {
	fs := cli.NewFlagSet("token create", "NAME",
		"Creates the token NAME of the CA in --ca-dir and prints it, or with --otc a one-time setup\n"+
			"code. An encrypted CA key needs its password.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	valid := cli.DurationVar(fs, "valid", time.Hour, "validity `period` of the token: minutes, or a number with h, d, m (30 days) or y\n"+
		"(365 days), such as 30, 8h, 180d or 1y")
	localhost := fs.Bool("localhost", false, "allow the name localhost and the IP address 127.0.0.1")
	var fed tokens.TokenFederate
	fs.StringVar(&fed.Type, "federate-type", "", "token `type` of the JWTs of the scope federate: google, azure or a type of\n"+
		"federation-config.json of the CA")
	fs.StringVar(&fed.Audience, "audience", "", "`audience` of the JWTs of the scope federate, in place of that of the token type")
	fs.Func("claim", "`name=value` claim of the JWTs of the scope federate, a string; may be specified\n"+
		"multiple times", claimFlag(&fed.Claims))
	var scopes, certTypes, domains, ips, clients []string
	fs.Func("scope", "`scope` of the token: sign, sign-ca, tokens, certs, crl, audit, secrets, federate, or * for\n"+
		"all but sign-ca; sign-ca only for an issuing CA of path length 1; may be specified multiple\n"+
		"times (default: sign)", func(s string) error {
		scopes = append(scopes, s)
		return nil
	})
	fs.Func("cert-type", "certificate `type` the token allows, or * for any; may be specified multiple times\n"+
		"(default: server)", func(s string) error {
		certTypes = append(certTypes, s)
		return nil
	})
	fs.Func("domain", "`domain` the token allows, with its subdomains, or * for any name; may be specified\n"+
		"multiple times", func(s string) error {
		domains = append(domains, s)
		return nil
	})
	fs.Func("ip", "IP `address` or prefix allowed in the certificate IP SANs, such as 192.0.2.10 or\n"+
		"10.0.0.0/8, or * for any address; may be specified multiple times", func(s string) error {
		ips = append(ips, s)
		return nil
	})
	fs.Func("host", "client IP `address` the token is accepted from; may be specified multiple times\n"+
		"(default: any)", func(s string) error {
		clients = append(clients, s)
		return nil
	})
	fs.Func("network", "comma-separated client `prefixes` the token is accepted from, such as\n"+
		"192.168.1.0/24,10.0.0.0/8; may be specified multiple times (default: any)", prefixList(&clients))
	setup := setupFlags(fs)
	rest, given, err := cli.ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	dir := cli.ResolveCADir(*caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	if err := simpleca.ReadKeyPassword(filepath.Join(dir, "ca_key.pem")); err != nil {
		return err
	}
	cfg, err := simpleca.LoadRootConfig(dir)
	if err != nil {
		return err
	}

	// The options not given take the defaults of tokens in simple-ca.json.
	defaults := cfg.Tokens
	if !given["valid"] && defaults.Valid != "" {
		if *valid, err = simpleca.ParseDuration(defaults.Valid); err != nil {
			return fmt.Errorf("tokens.valid of %q: %w", cfg.Path, err)
		}
	}
	if !given["scope"] {
		scopes = slices.Clone(defaults.Scopes)
	}
	if len(scopes) == 0 {
		scopes = []string{"sign"}
	}
	if tokens.Allows(scopes, "sign") {
		if !given["cert-type"] {
			certTypes = slices.Clone(defaults.Types)
		}
		if !given["domain"] {
			domains = slices.Clone(defaults.Domains)
		}
		if !given["ip"] {
			ips = slices.Clone(defaults.IPs)
		}
		if len(certTypes) == 0 {
			certTypes = []string{"server"}
		}
	}
	if !given["host"] && !given["network"] {
		clients = append(slices.Clone(defaults.Hosts), defaults.Networks...)
	}
	if *localhost {
		domains = append(domains, "localhost")
		ips = append(ips, "127.0.0.1")
	}
	setupValid, setupClients, err := setup(given)
	if err != nil {
		return err
	}
	// The settings of the scope federate are given together with --federate-type.
	var federate *tokens.TokenFederate
	switch {
	case given["federate-type"]:
		federate = &fed
	case given["audience"] || given["claim"]:
		return errors.New("--audience and --claim need --federate-type")
	}
	token, err := tokens.AddToken(dir, rest[0], federate, *valid, scopes, certTypes, domains, ips, clients, setupValid, setupClients)
	if err != nil {
		return err
	}
	record := append([]any{"name", rest[0], "scopes", strings.Join(scopes, ","), "setup_code", setupValid > 0},
		tokens.FederateAudit(federate)...)
	simpleca.Audit(dir, "token.create", append(record, "via", "cli", "actor", simpleca.CLIActor())...)
	fmt.Println(token)
	return nil
}

// claimFlag returns the function of a flag adding a claim name=value to claims.
func claimFlag(claims *map[string]string) func(string) error {
	return func(s string) error {
		name, value, ok := strings.Cut(s, "=")
		if !ok {
			return fmt.Errorf("%q is not a claim such as env=prod", s)
		}
		if *claims == nil {
			*claims = map[string]string{}
		}
		(*claims)[name] = value
		return nil
	}
}

// runTokenIssue runs token issue.
func runTokenIssue(args []string) error {
	fs := cli.NewFlagSet("token issue", "NAME",
		"Prints a JWT of the --token-type token type for NAME, signed with the key of the CA in\n"+
			"--ca-dir, for workload identity federation; it is not stored. An encrypted CA key needs its password.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	var fed tokens.TokenFederate
	fs.StringVar(&fed.Type, "token-type", "", "token `type`: google, azure or a type of federation-config.json of the CA")
	fs.StringVar(&fed.Audience, "audience", "", "`audience` of the JWT, in place of that of the token type")
	fs.Func("claim", "`name=value` claim of the JWT, a string; may be specified multiple times", claimFlag(&fed.Claims))
	valid := cli.DurationVar(fs, "valid", 0, "validity `period` of the JWT, such as 30 (minutes) or 8h, at most the max_valid of\n"+
		"the type (default: the valid of the type)")
	rest, _, err := cli.ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	name := rest[0]
	switch {
	case fed.Type == "":
		return errors.New("--token-type is required; token create makes the tokens of simple-ca")
	case !simpleca.KebabCaseRE.MatchString(name):
		return fmt.Errorf("name %q is not a kebab-case name, such as web-deploy", name)
	}
	dir := cli.ResolveCADir(*caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	caKeyPath := filepath.Join(dir, "ca_key.pem")
	if !simpleca.FileExists(filepath.Join(dir, "ca_cert.pem")) || !simpleca.FileExists(caKeyPath) {
		return fmt.Errorf("CA certificate and key not found in %q. Please point --ca-dir to a CA directory", dir)
	}
	if err := simpleca.ReadKeyPassword(caKeyPath); err != nil {
		return err
	}
	cfg, err := simpleca.LoadRootConfig(dir)
	if err != nil {
		return err
	}
	_, caID, err := simpleca.LocateCA(dir)
	if err != nil {
		return err
	}
	caKey, err := simpleca.LoadKey(caKeyPath)
	if err != nil {
		return err
	}
	if err := tokens.CheckFederationKey(caKey.Public()); err != nil {
		return err
	}
	fc, err := tokens.LoadFederation(dir)
	if err != nil {
		return err
	}
	federation, err := fed.Resolve(fc, cfg, caID, name)
	if err != nil {
		return err
	}
	jwt, id, _, err := tokens.IssueJWT(caKey, federation, *valid, time.Time{})
	if err != nil {
		return err
	}
	simpleca.Audit(dir, "token.issue", "name", name, "token_type", federation.TypeName, "audience", federation.Audience,
		"subject", federation.Subject, "jti", id, "via", "cli", "actor", simpleca.CLIActor())
	fmt.Println(jwt)
	return nil
}

// prefixList returns the function of a flag appending the prefixes of a comma-separated list to
// list.
func prefixList(list *[]string) func(string) error {
	return func(s string) error {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p == "" {
				return fmt.Errorf("empty prefix in %q", s)
			}
			*list = append(*list, p)
		}
		return nil
	}
}

// setupFlags defines --otc, --otc-valid and --otc-network of fs, and returns the function giving,
// once fs is parsed with the flags given, the validity of the setup code, zero without --otc, and
// the clients it is exchanged from.
func setupFlags(fs *flag.FlagSet) func(given map[string]bool) (time.Duration, []string, error) {
	otc := fs.Bool("otc", false, "print a one-time setup code, exchanged for the token, instead of the token")
	valid := cli.DurationVar(fs, "otc-valid", tokenSetupValid, "validity `period` of the setup code, such as 15 (minutes) or 1h")
	var clients []string
	fs.Func("otc-network", "comma-separated client `prefixes` the setup code is exchanged from; may be\n"+
		"specified multiple times (default: any)", prefixList(&clients))
	return func(given map[string]bool) (time.Duration, []string, error) {
		switch {
		case *otc:
			return *valid, clients, nil
		case given["otc-valid"] || given["otc-network"]:
			return 0, nil, errors.New("--otc-valid and --otc-network need --otc")
		}
		return 0, nil, nil
	}
}

// runTokenList runs token list.
func runTokenList(args []string) error {
	fs := cli.NewFlagSet("token list", "", "Lists the tokens of the CA in --ca-dir.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	if _, _, err := cli.ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	return listTokens(os.Stdout, cli.ResolveCADir(*caDir))
}

// runTokenDescribe runs token describe.
func runTokenDescribe(args []string) error {
	fs := cli.NewFlagSet("token describe", "[NAME | FILE]",
		"Prints the attributes of the token NAME of the CA in --ca-dir, or of the JWT in FILE, a name\n"+
			"with a . or a path separator, or on the standard input with --stdin, whose signature is checked with the\n"+
			"CA of --ca-dir or with the CAs of --ca-bundle, or which the serve of --ca-url describes, or,\n"+
			"with --local, whose signature is checked with the JWKS of the CA of --ca-url.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	caBundle := fs.String("ca-bundle", "", "`file` of CA certificates, such as ca_bundle.pem, checking the signature of the token of FILE or --stdin")
	caURL := fs.String("ca-url", "", "`URL` of serve, such as https://pki.example.com, describing the token of FILE or --stdin")
	local := fs.Bool("local", false, "check the signature with the JWKS of the CA of --ca-url, without serve describing the token")
	stdin := fs.Bool("stdin", false, "read the token from the standard input")
	asJSON := fs.Bool("json", false, "print the description as JSON")
	rest, given, err := cli.ParseArgs(fs, args, 0, 1)
	if err != nil {
		return err
	}
	// An argument with a . or a path separator is the file of a JWT, any other the name of a token.
	var tokenFile string
	if len(rest) == 1 && strings.ContainsAny(rest[0], "./"+string(filepath.Separator)) {
		tokenFile, rest = rest[0], nil
	}
	switch {
	case (*caBundle != "" && given["ca-dir"]) || (*caURL != "" && (given["ca-dir"] || *caBundle != "")):
		return errors.New("give one of --ca-dir, --ca-bundle and --ca-url")
	case *caBundle != "" && len(rest) == 1:
		return errors.New("--ca-bundle checks the token of FILE or --stdin; NAME is read with --ca-dir")
	case *caURL != "" && len(rest) == 1:
		return errors.New("--ca-url describes the token of FILE or --stdin; NAME is read with --ca-dir")
	case *local && *caURL == "":
		return errors.New("--local checks the token with the JWKS of the CA of --ca-url")
	case tokenFile != "" && *stdin:
		return errors.New("give FILE or --stdin, not both")
	case len(rest) == 1 && *stdin:
		return errors.New("give NAME or --stdin, not both")
	case len(rest) == 0 && tokenFile == "" && !*stdin:
		return errors.New("give NAME, FILE or --stdin")
	}

	var jwt string
	if len(rest) == 0 {
		var b []byte
		if *stdin {
			b, err = io.ReadAll(cli.Input)
		} else {
			b, err = os.ReadFile(tokenFile)
		}
		if err != nil {
			return err
		}
		jwt = strings.TrimSpace(string(b))
	}
	// The token is described as a tokenDescription, with its limits when they are read from the
	// tokens of its CA, and any other JWT as a jwtDescription; jwksURL is the JWKS of --local.
	var described *tokenDescription
	var other *jwtDescription
	var limits bool
	var jwksURL string
	now := time.Now()
	switch {
	case len(rest) == 1:
		dir := cli.ResolveCADir(*caDir)
		caCert, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem"))
		if err != nil {
			return fmt.Errorf("CA certificate not found in %q. Please point --ca-dir to a CA directory", dir)
		}
		_, id, err := simpleca.LocateCA(dir)
		if err != nil {
			return err
		}
		db, err := tokens.LoadTokens(dir)
		if err != nil {
			return err
		}
		tok := db.Tokens[rest[0]]
		if tok == nil {
			return fmt.Errorf("token %q not found in %s", rest[0], tokens.Store(dir))
		}
		d := newTokenDescription(&id, caCert, newWebuiToken(rest[0], tok, now))
		described, limits = &d, true
	case *caURL != "" && !*local:
		srv, _, err := weburl.CA(*caURL)
		if err != nil {
			return err
		}
		body, err := json.Marshal(map[string]string{"token": jwt})
		if err != nil {
			return err
		}
		described = &tokenDescription{}
		if err := client.Post(srv+"/api/token-describe", "application/json", "", body, described); err != nil {
			return err
		}
		limits = described.Status != "refused"
	default:
		dir := cli.ResolveCADir(*caDir)
		if given["ca-dir"] {
			if err := simpleca.CheckOperable(dir); err != nil {
				return err
			}
		}
		header, payload, sig, signed, err := jose.SplitJWT(jwt)
		var h struct{ Alg string }
		var j jwtDescription
		if err != nil || json.Unmarshal(header, &h) != nil || json.Unmarshal(header, &j.Header) != nil ||
			json.Unmarshal(payload, &j.Claims) != nil {
			return errors.New("the input is not a JWT")
		}
		// The signature is checked with the CA of --ca-dir, whose entry of a token is read, with the
		// CAs of --ca-bundle, or with the keys of the JWKS of the CA of --ca-url, which hold no entries.
		var caCert *x509.Certificate
		var caID *string
		switch {
		case *local:
			srv, id, err := weburl.CA(*caURL)
			if err != nil {
				return err
			}
			jwksURL = srv + "/jwks.json"
			if id != "" {
				jwksURL = srv + "/" + id + "/jwks.json"
			}
			var set struct {
				Keys []json.RawMessage `json:"keys"`
			}
			if err := client.Get(jwksURL, &set); err != nil {
				if e, ok := errors.AsType[*client.StatusError](err); ok && e.Code == http.StatusNotFound {
					return fmt.Errorf("%q is not found: serve publishes the JWKS of a CA with an https issuer, "+
						"from federation-config.json of the CA or ca_publish_base_url, and an RSA or EC key", jwksURL)
				}
				return err
			}
			verified := false
			for _, raw := range set.Keys {
				if pub, _, err := jose.ParseJWK(raw); err == nil && jose.VerifyJWS(h.Alg, pub, signed, sig) == nil {
					verified = true
					break
				}
			}
			if !verified {
				return fmt.Errorf("the token is not one signed by a key of %q", jwksURL)
			}
			caID = &id
		case *caBundle != "":
			cas, err := cert.ReadCerts(*caBundle)
			if err != nil {
				return err
			}
			for _, ca := range cas {
				if jose.VerifyJWS(h.Alg, ca.PublicKey, signed, sig) == nil {
					caCert = ca
					break
				}
			}
			if caCert == nil {
				return fmt.Errorf("the token is not one signed by a CA of %q", *caBundle)
			}
		case given["ca-dir"]:
			if caCert, err = simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem")); err != nil {
				return err
			}
			if jose.VerifyJWS(h.Alg, caCert.PublicKey, signed, sig) != nil {
				return fmt.Errorf("the token is not one signed by the CA in %q", dir)
			}
		}
		// A JWT of token create is described as a token, with its entry with --ca-dir, and any other
		// JWT by its header and claims.
		c, err := verifyJWT(caCert, jwt)
		switch {
		case err != nil:
			if caCert != nil {
				subject := caCert.Subject.String()
				j.Subject = &subject
			}
			other = &j
		case given["ca-dir"]:
			_, id, err := simpleca.LocateCA(dir)
			if err != nil {
				return err
			}
			db, err := tokens.LoadTokens(dir)
			if err != nil {
				return err
			}
			if entry := db.Tokens[c.Subject]; entry != nil && entry.ID != "" && entry.ID == c.ID {
				d := newTokenDescription(&id, caCert, newWebuiToken(c.Subject, entry, now))
				described, limits = &d, true
			} else {
				d := newTokenDescription(&id, caCert, newWebuiToken(c.Subject, c.Token(), now))
				d.Status = "refused"
				described = &d
			}
		default:
			d := newTokenDescription(caID, caCert, newWebuiToken(c.Subject, c.Token(), now))
			described = &d
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if other != nil {
			return enc.Encode(other)
		}
		return enc.Encode(described)
	}
	var attributes []tokenAttribute
	var subject *string
	if other != nil {
		attributes, subject = other.attributes(now), other.Subject
	} else {
		attributes = describeToken(described.Token, limits)
		if described.Status == "refused" {
			attributes[1] = tokenAttribute{Label: "Status", Value: "refused: the token was renewed, revoked or removed"}
		}
		subject = described.Subject
	}
	if len(rest) == 0 {
		signature := "not checked; --ca-dir or --ca-url of its CA, or --ca-bundle, checks it"
		switch {
		case subject != nil:
			signature = "valid, of the CA " + *subject
		case jwksURL != "":
			signature = "valid, of a key of " + jwksURL
		}
		attributes = append(attributes, tokenAttribute{Label: "Signature", Value: signature})
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, a := range attributes {
		fmt.Fprintf(tw, "%s:\t%s\n", simpleca.Printable(a.Label), simpleca.Printable(a.String()))
	}
	return tw.Flush()
}

// jwtDescription is the description of a JWT that is not a token of token create: the subject of
// the certificate of the CA whose key signed it, null when its signature is not checked, and its
// header and its claims as they are.
type jwtDescription struct {
	Subject *string                    `json:"subject"`
	Header  map[string]json.RawMessage `json:"header"`
	Claims  map[string]json.RawMessage `json:"claims"`
}

// attributes returns the attributes of the JWT j as token describe shows them at the time now: its
// issuer, subject, audience and ID, its status from exp, its issue and not-before times, its other
// claims, and the algorithm and the key ID of its header.
func (j *jwtDescription) attributes(now time.Time) []tokenAttribute {
	text := func(raw json.RawMessage) string {
		var s string
		var list []string
		var compact bytes.Buffer
		switch {
		case json.Unmarshal(raw, &s) == nil:
			return s
		case json.Unmarshal(raw, &list) == nil:
			return strings.Join(list, ", ")
		case json.Compact(&compact, raw) == nil:
			return compact.String()
		}
		return string(raw)
	}
	// A claim of a time is a number of seconds; any other value is shown as text.
	at := func(label, prefix string, raw json.RawMessage) tokenAttribute {
		var seconds float64
		if json.Unmarshal(raw, &seconds) != nil {
			return tokenAttribute{Label: label, Value: prefix + text(raw)}
		}
		return tokenAttribute{Label: label, Value: prefix, At: time.Unix(int64(seconds), 0)}
	}
	var attributes []tokenAttribute
	for _, a := range [][2]string{{"iss", "Issuer"}, {"sub", "Subject"}, {"aud", "Audience"}, {"jti", "ID"}} {
		if raw, ok := j.Claims[a[0]]; ok {
			attributes = append(attributes, tokenAttribute{Label: a[1], Value: text(raw)})
		}
	}
	status := tokenAttribute{Label: "Status", Value: "no expiry"}
	if exp, ok := j.Claims["exp"]; ok {
		var seconds float64
		if json.Unmarshal(exp, &seconds) == nil && now.Unix() >= int64(seconds) {
			status = at("Status", "expired at ", exp)
		} else {
			status = at("Status", "valid until ", exp)
		}
	}
	attributes = append(attributes, status)
	for _, a := range [][2]string{{"iat", "Issued"}, {"nbf", "Not before"}} {
		if raw, ok := j.Claims[a[0]]; ok {
			attributes = append(attributes, at(a[1], "", raw))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(j.Claims)) {
		if !slices.Contains([]string{"iss", "sub", "aud", "jti", "exp", "iat", "nbf"}, name) {
			attributes = append(attributes, tokenAttribute{Label: "Claim " + name, Value: text(j.Claims[name])})
		}
	}
	for _, a := range [][2]string{{"alg", "Algorithm"}, {"kid", "Key ID"}} {
		if raw, ok := j.Header[a[0]]; ok {
			attributes = append(attributes, tokenAttribute{Label: a[1], Value: text(raw)})
		}
	}
	return attributes
}

// runTokenRevoke runs token revoke.
func runTokenRevoke(args []string) error {
	fs := cli.NewFlagSet("token revoke", "NAME",
		"Revokes the token NAME of the CA in --ca-dir; its JWT stops working at once.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	rest, _, err := cli.ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	dir := cli.ResolveCADir(*caDir)
	if err := revokeToken(dir, rest[0]); err != nil {
		return err
	}
	simpleca.Audit(dir, "token.revoke", "name", rest[0], "via", "cli", "actor", simpleca.CLIActor())
	fmt.Printf("Token %q revoked\n", rest[0])
	return nil
}

// runTokenPurge runs token purge.
func runTokenPurge(args []string) error {
	fs := cli.NewFlagSet("token purge", "[NAME]",
		"Removes the expired and revoked tokens of the CA in --ca-dir, or only the token NAME, which\n"+
			"must be expired or revoked; removed tokens cannot be renewed.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	rest, _, err := cli.ParseArgs(fs, args, 0, 1)
	if err != nil {
		return err
	}
	dir := cli.ResolveCADir(*caDir)
	if len(rest) == 1 {
		if err := purgeToken(dir, rest[0]); err != nil {
			return err
		}
		simpleca.Audit(dir, "token.purge", "name", rest[0], "via", "cli", "actor", simpleca.CLIActor())
		fmt.Printf("Token %q removed\n", rest[0])
		return nil
	}
	n, err := purgeTokens(dir, 0)
	if err != nil {
		return err
	}
	if n > 0 {
		simpleca.Audit(dir, "token.purge", "count", n, "via", "cli", "actor", simpleca.CLIActor())
	}
	fmt.Printf("%d expired or revoked tokens removed\n", n)
	return nil
}

// runTokenRenew runs token renew.
func runTokenRenew(args []string) error {
	fs := cli.NewFlagSet("token renew", "NAME",
		"Renews the token NAME of the CA in --ca-dir with a new JWT and prints it, or with --otc a\n"+
			"one-time setup code; the old JWT stops working. An encrypted CA key needs its password.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	valid := cli.DurationVar(fs, "valid", 0, "validity `period` of the token, such as 30 (minutes), 8h, 180d, 6m or 1y (default:\n"+
		"the period it had)")
	setup := setupFlags(fs)
	rest, given, err := cli.ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	setupValid, setupClients, err := setup(given)
	if err != nil {
		return err
	}
	dir := cli.ResolveCADir(*caDir)
	if err := simpleca.ReadKeyPassword(filepath.Join(dir, "ca_key.pem")); err != nil {
		return err
	}
	token, err := reissueToken(dir, rest[0], *valid, setupValid, setupClients)
	if err != nil {
		return err
	}
	simpleca.Audit(dir, "token.renew", "name", rest[0], "setup_code", setupValid > 0, "via", "cli", "actor", simpleca.CLIActor())
	fmt.Println(token)
	return nil
}

// runTokenJWKS runs token jwks.
func runTokenJWKS(args []string) error {
	fs := cli.NewFlagSet("token jwks", "",
		"Prints the JSON Web Key Set of the CA in --ca-dir, the public key verifying its tokens.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	if _, _, err := cli.ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	dir := cli.ResolveCADir(*caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	if !simpleca.FileExists(filepath.Join(dir, "ca_cert.pem")) {
		return fmt.Errorf("CA certificate not found in %q. Please point --ca-dir to a CA directory", dir)
	}
	b, err := tokens.CAJWKS(dir)
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
