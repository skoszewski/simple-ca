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
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/client"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// iamURL is the base URL of the IAM API v1, and resourceManagerURL that of the Resource Manager
// API v3.
var (
	iamURL             = "https://iam.googleapis.com/v1/"
	resourceManagerURL = "https://cloudresourcemanager.googleapis.com/v3/"
)

// pollInterval is the time between two polls of an operation, and pollTimeout the longest an
// operation is waited for.
var (
	pollInterval = 2 * time.Second
	pollTimeout  = 5 * time.Minute
)

// accountWait is the first wait for a service account created in this run that Google does not
// show yet, doubled up to accountWaitMax, and accountWaitTotal the longest it is waited for.
var (
	accountWait      = 2 * time.Second
	accountWaitMax   = 16 * time.Second
	accountWaitTotal = 90 * time.Second
)

// stdout is where the commands print their lines.
var stdout io.Writer = os.Stdout

// poolIDRE matches the ID of a workload identity pool or provider.
var poolIDRE = regexp.MustCompile(`^[a-z0-9-]{4,32}$`)

// accountIDRE matches the account ID of a service account, of 6 to 30 characters.
var accountIDRE = regexp.MustCompile(`^[a-z]([-a-z0-9]{4,28}[a-z0-9])$`)

// googleError is an answer of a Google API that is not a success: its request, HTTP status, and
// the message and status of its error.
type googleError struct {
	target          string
	code            int
	message, status string
}

func (e *googleError) Error() string {
	return fmt.Sprintf("%q: %d %q", e.target, e.code, e.message)
}

// isNotFound reports whether err is an answer 404 of a Google API.
func isNotFound(err error) bool {
	var e *googleError
	return errors.As(err, &e) && e.code == http.StatusNotFound
}

// googleCall sends the request method to target with the JSON of body, none for nil, and the
// access token, and decodes the JSON answer into result unless it is nil; an answer that is not
// a success is a *googleError.
func googleCall(method, target string, body, result any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if quotaProject != "" {
		req.Header.Set("x-goog-user-project", quotaProject)
	}
	resp, err := client.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, client.MaxAnswer))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &googleError{target: method + " " + target, code: resp.StatusCode, message: strings.TrimSpace(string(answer))}
		var g struct {
			Error struct {
				Message string `json:"message"`
				Status  string `json:"status"`
			} `json:"error"`
		}
		if json.Unmarshal(answer, &g) == nil && g.Error.Message != "" {
			e.message, e.status = g.Error.Message, g.Error.Status
		}
		return e
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(answer, result); err != nil {
		return fmt.Errorf("%s %q: %w", method, target, err)
	}
	return nil
}

// operation is a long-running operation of the IAM API.
type operation struct {
	Name  string `json:"name"`
	Done  bool   `json:"done"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// wait polls the operation until it is done, at most pollTimeout, and returns its error.
func (op operation) wait() error {
	deadline := time.Now().Add(pollTimeout)
	for !op.Done {
		if time.Now().After(deadline) {
			return fmt.Errorf("the operation %q is not done after %s", op.Name, pollTimeout)
		}
		time.Sleep(pollInterval)
		if err := googleCall(http.MethodGet, iamURL+op.Name, nil, &op); err != nil {
			return err
		}
	}
	if op.Error != nil {
		return fmt.Errorf("the operation %q failed: %d %q", op.Name, op.Error.Code, op.Error.Message)
	}
	return nil
}

// policy is an IAM policy; what it holds beyond its bindings is kept as it is read.
type policy struct {
	Version      int             `json:"version,omitempty"`
	Bindings     []binding       `json:"bindings,omitempty"`
	AuditConfigs json.RawMessage `json:"auditConfigs,omitempty"`
	Etag         string          `json:"etag,omitempty"`
}

// binding is a role binding of an IAM policy, with its condition kept as it is read.
type binding struct {
	Role      string          `json:"role"`
	Members   []string        `json:"members"`
	Condition json.RawMessage `json:"condition,omitempty"`
}

// grant adds each member of grants, role and member pairs, to the binding of its role without
// a condition in the IAM policy of resource, read at getURL with getBody, and writes the policy
// with its etag to setURL when a member is new; it prints a line for each pair. resource is
// printed as it is given, with its name quoted by the caller. With newAccount,
// the calls are retried while Google does not show the service account created in this run. A
// policy changed meanwhile is refused by Google, and the error says to run the command again.
func grant(resource, getURL string, getBody any, setURL string, grants [][2]string, newAccount bool) error {
	var p policy
	if err := retryNewAccount(newAccount, func() error {
		return googleCall(http.MethodPost, getURL, getBody, &p)
	}); err != nil {
		return err
	}
	var lines []string
	changed := false
	for _, g := range grants {
		role, member := g[0], g[1]
		status := "unchanged"
		i := slices.IndexFunc(p.Bindings, func(b binding) bool { return b.Role == role && len(b.Condition) == 0 })
		switch {
		case i < 0:
			p.Bindings = append(p.Bindings, binding{Role: role, Members: []string{member}})
			status = "created"
		case !slices.Contains(p.Bindings[i].Members, member):
			p.Bindings[i].Members = append(p.Bindings[i].Members, member)
			status = "created"
		}
		changed = changed || status == "created"
		lines = append(lines, fmt.Sprintf("role %q of %q on %s: %s", role, member, resource, status))
	}
	if changed {
		err := retryNewAccount(newAccount, func() error {
			return googleCall(http.MethodPost, setURL, map[string]any{"policy": p}, nil)
		})
		var e *googleError
		if errors.As(err, &e) && (e.code == http.StatusConflict || e.status == "ABORTED") {
			return fmt.Errorf("the IAM policy of %s changed while it was updated: run the command again", resource)
		}
		if err != nil {
			return err
		}
	}
	for _, line := range lines {
		fmt.Fprintln(stdout, line)
	}
	return nil
}

// runGoogleSetup creates the workload identity pool and the OIDC provider of the CA, with its
// issuer and keys, and the token type of the provider in federation-config.json of the CA; an
// existing provider gets the issuer, the keys and the attribute mapping that differ.
func runGoogleSetup(args []string) error {
	fs := newFlagSet("google setup", "",
		"Creates the workload identity pool and the OIDC provider of the CA in --ca-dir in the Google Cloud\n"+
			"project, or updates the issuer, the keys and the attribute mapping of the provider, and adds the\n"+
			"token type of the provider to federation-config.json of the CA. The issuer is that of the CA:\n"+
			"issuer of federation-config.json, else ca_publish_base_url of simple-ca.json. The account of the\n"+
			"Google credentials needs roles/iam.workloadIdentityPoolAdmin.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA (default: SIMPLE_CA_DIR, else the working directory)")
	accessFlag := fs.String("access-token", "", "Google access `token` (default: GOOGLE_OAUTH_ACCESS_TOKEN, else Application\n"+
		"Default Credentials)")
	project := fs.String("project", "", "`ID` of the Google Cloud project")
	pool := fs.String("pool", "", "`ID` of the workload identity pool")
	provider := fs.String("provider", "simple-ca", "`ID` of the workload identity pool provider")
	typeName := fs.String("type", "gcp-wif", "`name` of the token type in federation-config.json of the CA")
	mapping := fs.String("attribute-mapping", "google.subject=assertion.sub", "attribute mapping of the provider:\n"+
		"comma-separated `pairs` attribute=expression")
	fs.Parse(args)
	switch {
	case fs.NArg() > 0:
		return usageError(fs, "no arguments are taken, only options")
	case *project == "" || *pool == "":
		return usageError(fs, "--project and --pool are required")
	case !poolIDRE.MatchString(*pool) || strings.HasPrefix(*pool, "gcp-"):
		return fmt.Errorf("pool ID %q must be 4 to 32 lower-case letters, digits and hyphens, not starting with gcp-", *pool)
	case !poolIDRE.MatchString(*provider) || strings.HasPrefix(*provider, "gcp-"):
		return fmt.Errorf("provider ID %q must be 4 to 32 lower-case letters, digits and hyphens, not starting with gcp-",
			*provider)
	}
	attributes := map[string]string{}
	for pair := range strings.SplitSeq(*mapping, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok || key == "" || value == "" {
			return fmt.Errorf("%q of --attribute-mapping is not a pair such as google.subject=assertion.sub", pair)
		}
		attributes[key] = value
	}

	// The issuer and the keys of the CA.
	dir := resolveCADir(*caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	_, caID, err := simpleca.LocateCA(dir)
	if err != nil {
		return err
	}
	caCert, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem"))
	if err != nil {
		return err
	}
	if err := tokens.CheckFederationKey(caCert.PublicKey); err != nil {
		return err
	}
	cfg, err := simpleca.LoadRootConfig(dir)
	if err != nil {
		return err
	}
	fc, err := tokens.LoadFederation(dir)
	if err != nil {
		return err
	}
	iss, err := tokens.Issuer(fc, cfg, caID)
	if err != nil {
		return err
	}
	if iss == "" {
		return fmt.Errorf("the CA has no issuer: set issuer of %q or ca_publish_base_url of %q", fc.Path, cfg.Path)
	}
	jwks, err := tokens.CAJWKS(dir)
	if err != nil {
		return err
	}
	if err := googleCredentials(*accessFlag); err != nil {
		return err
	}

	// The project number names the pool and the provider.
	var proj struct {
		Name string `json:"name"`
	}
	if err := googleCall(http.MethodGet, resourceManagerURL+"projects/"+url.PathEscape(*project), nil, &proj); err != nil {
		return err
	}
	number, ok := strings.CutPrefix(proj.Name, "projects/")
	if !ok || number == "" {
		return fmt.Errorf("the project %q has the name %q, not projects/NUMBER", *project, proj.Name)
	}
	fmt.Fprintf(stdout, "project %q: number %q\n", *project, number)
	poolName := "projects/" + number + "/locations/global/workloadIdentityPools/" + *pool
	providerName := poolName + "/providers/" + *provider

	// The token type is checked before any change in Google.
	old, typeExists := fc.Types[*typeName]
	def := old
	def.Base, def.Audience = "google", "https://iam.googleapis.com/"+providerName
	if fc.Types == nil {
		fc.Types = map[string]tokens.TokenTypeConfig{}
	}
	fc.Types[*typeName] = def
	if _, err := tokens.Types(fc); err != nil {
		return err
	}

	// The pool.
	var p struct {
		State string `json:"state"`
	}
	status := "unchanged"
	err = googleCall(http.MethodGet, iamURL+poolName, nil, &p)
	if isNotFound(err) {
		var op operation
		err = googleCall(http.MethodPost, iamURL+"projects/"+number+"/locations/global/workloadIdentityPools?workloadIdentityPoolId="+
			*pool, map[string]any{}, &op)
		if err == nil {
			err = op.wait()
		}
		status = "created"
	}
	if err != nil {
		return err
	}
	if p.State == "DELETED" {
		return fmt.Errorf("the pool %q is deleted: undelete it first", poolName)
	}
	fmt.Fprintf(stdout, "pool %q: %s\n", poolName, status)

	// The provider.
	var prov struct {
		State            string            `json:"state"`
		AttributeMapping map[string]string `json:"attributeMapping"`
		OIDC             *struct {
			IssuerURI string `json:"issuerUri"`
			JWKSJSON  string `json:"jwksJson"`
		} `json:"oidc"`
	}
	oidc := map[string]string{"issuerUri": iss, "jwksJson": string(jwks)}
	status = "unchanged"
	err = googleCall(http.MethodGet, iamURL+providerName, nil, &prov)
	if isNotFound(err) {
		var op operation
		err = googleCall(http.MethodPost, iamURL+poolName+"/providers?workloadIdentityPoolProviderId="+*provider,
			map[string]any{"attributeMapping": attributes, "oidc": oidc}, &op)
		if err == nil {
			err = op.wait()
		}
		status = "created"
	} else if err == nil {
		switch {
		case prov.State == "DELETED":
			return fmt.Errorf("the provider %q is deleted: undelete it first", providerName)
		case prov.OIDC == nil:
			return fmt.Errorf("the provider %q is not an OIDC provider", providerName)
		}
		// The fields that differ from the CA are updated; the keys are compared as JSON, whatever their layout.
		var mask []string
		if prov.OIDC.IssuerURI != iss {
			mask = append(mask, "oidc.issuerUri")
		}
		var have, want any
		json.Unmarshal([]byte(prov.OIDC.JWKSJSON), &have)
		json.Unmarshal(jwks, &want)
		if !reflect.DeepEqual(have, want) {
			mask = append(mask, "oidc.jwksJson")
		}
		if !maps.Equal(prov.AttributeMapping, attributes) {
			mask = append(mask, "attributeMapping")
		}
		if len(mask) > 0 {
			var op operation
			err = googleCall(http.MethodPatch, iamURL+providerName+"?updateMask="+strings.Join(mask, ","),
				map[string]any{"attributeMapping": attributes, "oidc": oidc}, &op)
			if err == nil {
				err = op.wait()
			}
			status = "updated"
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "provider %q: %s\n", providerName, status)

	// federation-config.json.
	typeStatus := "unchanged"
	switch {
	case !typeExists:
		typeStatus = "created"
	case old.Base != def.Base || old.Audience != def.Audience:
		typeStatus = "updated"
	}
	if typeStatus != "unchanged" {
		// The type is written again into federation-config.json as it is now, under its lock.
		err := tokens.UpdateFederation(dir, func(now *tokens.FederationConfig) error {
			if now.Types == nil {
				now.Types = map[string]tokens.TokenTypeConfig{}
			}
			now.Types[*typeName] = def
			return nil
		})
		if err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "token type %q in %q: %s, audience %q\n", *typeName, fc.Path, typeStatus, def.Audience)
	return nil
}

// runGoogleMachine gives the machine NAME its access to Google Cloud as the principal of its
// subject, or as a service account, and writes its request-token.env; its token is made on the
// CA host.
func runGoogleMachine(args []string) error {
	fs := newFlagSet("google machine", " NAME",
		"Gives the machine NAME the access of --role, or of --service-account, as the principal of the\n"+
			"subject NAME of the provider, writes its request-token.env, and prints the command making its\n"+
			"token on the CA host. It reads no CA directory. The account of the Google credentials needs\n"+
			"roles/iam.serviceAccountAdmin for --service-account and roles/resourcemanager.projectIamAdmin\n"+
			"for --role.")
	accessFlag := fs.String("access-token", "", "Google access `token` (default: GOOGLE_OAUTH_ACCESS_TOKEN, else Application\n"+
		"Default Credentials)")
	project := fs.String("project", "", "`ID` of the Google Cloud project of the pool, the service account and the roles")
	pool := fs.String("pool", "", "`ID` of the workload identity pool")
	provider := fs.String("provider", "simple-ca", "`ID` of the workload identity pool provider")
	serviceAccount := fs.String("service-account", "", "account `ID` of the service account the machine acts as, in --project")
	displayName := fs.String("display-name", "", "display `name` of a new service account (default: simple-ca NAME)")
	var roles []string
	fs.Func("role", "`role` granted on the project, such as roles/browser; may be specified multiple times", func(s string) error {
		roles = append(roles, s)
		return nil
	})
	caURL := fs.String("ca-url", "", "`URL` of the CA at serve, as the machine reaches it: the URL of serve for the root\n"+
		"CA, followed by /NAME for the issuing CA NAME")
	outputDir := fs.String("output-dir", ".", "`directory` of request-token.env")
	force := fs.Bool("force", false, "overwrite request-token.env when it exists")
	var rest []string
	for fs.Parse(args); fs.NArg() > 0; fs.Parse(args) {
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case len(rest) != 1:
		return usageError(fs, "the name of the machine is the one argument")
	case *project == "" || *pool == "" || *caURL == "":
		return usageError(fs, "--project, --pool and --ca-url are required")
	case given["display-name"] && *serviceAccount == "":
		return usageError(fs, "--display-name needs --service-account")
	case !poolIDRE.MatchString(*pool) || strings.HasPrefix(*pool, "gcp-"):
		return fmt.Errorf("pool ID %q must be 4 to 32 lower-case letters, digits and hyphens, not starting with gcp-", *pool)
	case !poolIDRE.MatchString(*provider) || strings.HasPrefix(*provider, "gcp-"):
		return fmt.Errorf("provider ID %q must be 4 to 32 lower-case letters, digits and hyphens, not starting with gcp-",
			*provider)
	case *serviceAccount != "" && !accountIDRE.MatchString(*serviceAccount):
		return fmt.Errorf("service account ID %q must be 6 to 30 lower-case letters, digits and hyphens, starting "+
			"with a letter and not ending with a hyphen", *serviceAccount)
	}
	name := rest[0]
	switch {
	case !simpleca.KebabCaseRE.MatchString(name):
		return fmt.Errorf("name %q is not a kebab-case name, such as build-01", name)
	case len(name) > 127:
		return fmt.Errorf("name %q is longer than the 127 bytes of a subject Google takes", name)
	}
	if _, _, err := weburl.CA(*caURL); err != nil {
		return fmt.Errorf("--ca-url: %w", err)
	}

	// request-token.env is checked first, and written once its content is known.
	configPath := filepath.Join(*outputDir, client.DefaultConfig)
	if err := client.CheckFile(configPath, *force); err != nil {
		return err
	}
	if err := googleCredentials(*accessFlag); err != nil {
		return err
	}

	// The project number names the provider and the principal of the subject NAME.
	var proj struct {
		Name string `json:"name"`
	}
	if err := googleCall(http.MethodGet, resourceManagerURL+"projects/"+url.PathEscape(*project), nil, &proj); err != nil {
		return err
	}
	number, ok := strings.CutPrefix(proj.Name, "projects/")
	if !ok || number == "" {
		return fmt.Errorf("the project %q has the name %q, not projects/NUMBER", *project, proj.Name)
	}
	poolName := "projects/" + number + "/locations/global/workloadIdentityPools/" + *pool
	principal := "principal://iam.googleapis.com/" + poolName + "/subject/" + name
	settings := client.Settings{CAURL: *caURL, TokenFile: name + ".token",
		Provider: "//iam.googleapis.com/" + poolName + "/providers/" + *provider}

	// The access of the machine.
	member, newAccount := principal, false
	if *serviceAccount != "" {
		projectURL := iamURL + "projects/" + url.PathEscape(*project) + "/serviceAccounts"
		email := *serviceAccount + "@" + *project + ".iam.gserviceaccount.com"
		var account struct {
			Email string `json:"email"`
		}
		status := "unchanged"
		err := googleCall(http.MethodGet, projectURL+"/"+email, nil, &account)
		if isNotFound(err) {
			err = googleCall(http.MethodPost, projectURL, map[string]any{"accountId": *serviceAccount,
				"serviceAccount": map[string]string{"displayName": cmp.Or(*displayName, "simple-ca "+name)}}, &account)
			status = "created"
		}
		if err != nil {
			return err
		}
		email = cmp.Or(account.Email, email)
		fmt.Fprintf(stdout, "service account %q: %s\n", email, status)
		accountURL := projectURL + "/" + email
		newAccount = status == "created"
		if err := grant(strconv.Quote(email), accountURL+":getIamPolicy?options.requestedPolicyVersion=3", nil, accountURL+":setIamPolicy",
			[][2]string{{"roles/iam.workloadIdentityUser", principal}}, newAccount); err != nil {
			return err
		}
		member, settings.ServiceAccount = "serviceAccount:"+email, email
	}
	if len(roles) > 0 {
		var grants [][2]string
		for _, role := range roles {
			grants = append(grants, [2]string{role, member})
		}
		projectURL := resourceManagerURL + "projects/" + url.PathEscape(*project)
		if err := grant("project "+strconv.Quote(*project), projectURL+":getIamPolicy",
			map[string]any{"options": map[string]int{"requestedPolicyVersion": 3}}, projectURL+":setIamPolicy",
			grants, newAccount); err != nil {
			return err
		}
	}

	// request-token.env.
	b, err := settings.EnvFile()
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, b, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%q: created\n", configPath)
	fmt.Fprintf(stdout, "token %q: make it on the CA host, with the token type of google setup, and put it in %q:\n"+
		"  simple-ca token create --scope federate --federate-type gcp-wif --valid 2160h %s > %s.token\n",
		name, filepath.Join(*outputDir, name+".token"), name, name)
	return nil
}

// retryNewAccount runs call once, or, with retry, again while it fails because Google does not
// show a service account created in this run yet, waiting accountWait at first, doubling up to
// accountWaitMax, for at most accountWaitTotal.
func retryNewAccount(retry bool, call func() error) error {
	wait, deadline := accountWait, time.Now().Add(accountWaitTotal)
	for {
		err := call()
		var e *googleError
		missing := errors.As(err, &e) && (e.code == http.StatusNotFound ||
			e.code == http.StatusBadRequest && strings.Contains(strings.ToLower(e.message), "does not exist"))
		if !retry || !missing || time.Now().Add(wait).After(deadline) {
			return err
		}
		time.Sleep(wait)
		wait = min(2*wait, accountWaitMax)
	}
}
