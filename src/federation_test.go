package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/jose"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// tokServer serves the root CA in root with newServeMux, without the docs and the web pages, until
// the test ends.
func tokServer(t *testing.T, root string) *httptest.Server {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	srv := httptest.NewServer(newServeMux(root, false))
	t.Cleanup(srv.Close)
	return srv
}

// tokDo sends a request of method to url with the bearer token, empty for none, the content type
// and the body, and returns the status and the body of the answer.
func tokDo(t *testing.T, method, url, bearer, contentType, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// tokCreate runs token create with args and returns the JWT it printed.
func tokCreate(t *testing.T, args ...string) string {
	t.Helper()
	out, err := tokCapture(t, append([]string{"token", "create"}, args...)...)
	if err != nil {
		t.Fatalf("token create %q: %v", args, err)
	}
	return strings.TrimSpace(out)
}

func TestAPIFederationToken(t *testing.T) {
	root := tokFederationCA(t)
	servers := filepath.Join(root, "servers")
	srv := tokServer(t, root)
	endpoint := srv.URL + "/servers/api/federation-token"
	fed := tokCreate(t, "--ca-dir", servers, "--scope", "federate", "--federate-type", "azure", "--claim", "env=prod", "build-01")

	for _, body := range []string{"", "{}"} {
		status, answer := tokDo(t, "POST", endpoint, fed, "application/json", body)
		var got map[string]any
		json.Unmarshal([]byte(answer), &got)
		if status != http.StatusOK || got["token_type"] != "azure" || got["audience"] != "api://AzureADTokenExchange" ||
			got["subject"] != "build-01" || got["expires"] == nil {
			t.Fatalf("POST %s with the body %q: %d %s", endpoint, body, status, answer)
		}
		caCert, err := simpleca.LoadCert(filepath.Join(servers, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		claims := tokClaims(t, caCert, fmt.Sprint(got["token"]))
		if claims["iss"] != "https://pki.example.com/servers" || claims["sub"] != "build-01" || claims["env"] != "prod" {
			t.Errorf("claims of the JWT of /api/federation-token: %v", claims)
		}
	}

	signOnly := tokCreate(t, "--ca-dir", servers, "--domain", "example.com", "web-deploy")
	noType := tokCreate(t, "--ca-dir", servers, "--scope", "federate", "no-type")
	elsewhere := tokCreate(t, "--ca-dir", servers, "--scope", "federate", "--federate-type", "azure", "--host", "192.0.2.1", "elsewhere")
	for _, c := range []struct {
		what, url, bearer, body string
		status                  int
		want                    string
	}{
		{"no bearer token", endpoint, "", "", http.StatusUnauthorized, "a bearer token is required"},
		{"a body with fields", endpoint, fed, `{"audience":"x"}`, http.StatusBadRequest, "the body is empty or {}"},
		{"a body that is not JSON", endpoint, fed, "x", http.StatusBadRequest, "the body is empty or {}"},
		{"a body too large", endpoint, fed, strings.Repeat(" ", federationMaxBody+1), http.StatusRequestEntityTooLarge,
			tooLargeText(federationMaxBody)},
		{"a token without the scope federate", endpoint, signOnly, "", http.StatusForbidden, "the token does not have the scope federate"},
		{"a token without a token type", endpoint, noType, "", http.StatusForbidden, "the token has no token type of its JWTs"},
		{"a token of another client", endpoint, elsewhere, "", http.StatusForbidden, "the token is not allowed from 127.0.0.1"},
		{"a token that is not one", endpoint, "garbage", "", http.StatusUnauthorized, ""},
		{"the root CA without tokens", srv.URL + "/api/federation-token", fed, "", http.StatusNotFound, ""},
		{"an unknown issuing CA", srv.URL + "/nosuch/api/federation-token", fed, "", http.StatusNotFound, ""},
	} {
		status, answer := tokDo(t, "POST", c.url, c.bearer, "application/json", c.body)
		if status != c.status || !strings.Contains(answer, c.want) {
			t.Errorf("%s: %d %s, want %d %s", c.what, status, answer, c.status, c.want)
		}
	}

	// A token type the settings no longer resolve is refused, and a tokens-db.json that cannot be
	// read is an internal error.
	if err := os.WriteFile(filepath.Join(servers, tokens.FederationFile), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, answer := tokDo(t, "POST", endpoint, fed, "", ""); status != http.StatusBadRequest || !strings.Contains(answer, "needs an issuer") {
		t.Errorf("a token type without an issuer: %d %s, want 400", status, answer)
	}
	if err := os.WriteFile(filepath.Join(servers, tokens.TokensFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, answer := tokDo(t, "POST", endpoint, fed, "", ""); status != http.StatusInternalServerError {
		t.Errorf("a malformed %s: %d %s, want 500", tokens.TokensFile, status, answer)
	}
	if err := apiErr(http.StatusTeapot, "a %s", "message"); err.Error() != "a message" || err.status != http.StatusTeapot {
		t.Errorf("apiErr: %q, %d", err.Error(), err.status)
	}
}

func TestTokenIssuerRoutes(t *testing.T) {
	root := tokFederationCA(t)
	srv := tokServer(t, root)
	for _, id := range []string{"", "servers"} {
		prefix, issuer := "", "https://pki.example.com"
		if id != "" {
			prefix, issuer = "/"+id, issuer+"/"+id
		}
		caCert, err := simpleca.LoadCert(filepath.Join(root, id, "ca_cert.pem"))
		if err != nil {
			t.Fatal(err)
		}
		status, body := tokDo(t, "GET", srv.URL+prefix+"/.well-known/openid-configuration", "", "", "")
		var doc map[string]any
		json.Unmarshal([]byte(body), &doc)
		if status != http.StatusOK || doc["issuer"] != issuer || doc["jwks_uri"] != issuer+"/jwks.json" ||
			fmt.Sprint(doc["id_token_signing_alg_values_supported"]) != "["+jose.JWTAlg(caCert.PublicKey)+"]" {
			t.Errorf("GET %s/.well-known/openid-configuration: %d %s", prefix, status, body)
		}
		want, err := tokens.CAJWKS(filepath.Join(root, id))
		if err != nil {
			t.Fatal(err)
		}
		if status, body := tokDo(t, "GET", srv.URL+prefix+"/jwks.json", "", "", ""); status != http.StatusOK || body != string(want)+"\n" {
			t.Errorf("GET %s/jwks.json: %d %s, want\n%s", prefix, status, body, want)
		}
	}
	if status, _ := tokDo(t, "GET", srv.URL+"/nosuch/jwks.json", "", "", ""); status != http.StatusNotFound {
		t.Errorf("GET /nosuch/jwks.json: %d, want 404", status)
	}

	plain := tokServer(t, newHierarchy(t))
	for _, path := range []string{"/.well-known/openid-configuration", "/servers/jwks.json"} {
		if status, _ := tokDo(t, "GET", plain.URL+path, "", "", ""); status != http.StatusNotFound {
			t.Errorf("GET %s of a CA without an issuer: %d, want 404", path, status)
		}
	}

	broken := newHierarchy(t)
	if err := os.WriteFile(filepath.Join(broken, simpleca.ConfigFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _ := tokDo(t, "GET", tokServer(t, broken).URL+"/jwks.json", "", "", ""); status != http.StatusInternalServerError {
		t.Errorf("GET /jwks.json with a malformed %s: %d, want 500", simpleca.ConfigFile, status)
	}
	brokenFed := newHierarchy(t)
	if err := os.WriteFile(filepath.Join(brokenFed, tokens.FederationFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if status, _ := tokDo(t, "GET", tokServer(t, brokenFed).URL+"/jwks.json", "", "", ""); status != http.StatusInternalServerError {
		t.Errorf("GET /jwks.json with a malformed %s: %d, want 500", tokens.FederationFile, status)
	}

	// A made-up https issuer of the root CA alone has both documents; the issuing CA has none.
	named := newHierarchy(t)
	if err := os.WriteFile(filepath.Join(named, tokens.FederationFile), []byte(`{"issuer": "https://lab-cluster.example.com/k8s"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	namedSrv := tokServer(t, named)
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks.json"} {
		if status, _ := tokDo(t, "GET", namedSrv.URL+path, "", "", ""); status != http.StatusOK {
			t.Errorf("GET %s of a made-up issuer: %d, want 200", path, status)
		}
	}
	if status, _ := tokDo(t, "GET", namedSrv.URL+"/servers/jwks.json", "", "", ""); status != http.StatusNotFound {
		t.Errorf("GET /servers/jwks.json, the issuer of the root CA alone set: %d, want 404", status)
	}

	// An issuer from an http ca_publish_base_url has neither document.
	httpBase := newHierarchy(t)
	if err := os.WriteFile(filepath.Join(httpBase, simpleca.ConfigFile), []byte(`{"ca_publish_base_url": "http://pki.example.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	httpSrv := tokServer(t, httpBase)
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks.json"} {
		if status, _ := tokDo(t, "GET", httpSrv.URL+path, "", "", ""); status != http.StatusNotFound {
			t.Errorf("GET %s of an http issuer: %d, want 404", path, status)
		}
	}
}

func TestMLDSATokens(t *testing.T) {
	root := tokFederationCA(t)
	if err := cert.MakeCA(root, "PQ CA", 0, "pq", "", "mldsa65"); err != nil {
		t.Fatal(err)
	}
	pq := filepath.Join(root, "pq")
	srv := tokServer(t, root)

	// The tokens of an ML-DSA CA are ML-DSA-65 JWTs, which open the signing API.
	token := tokCreate(t, "--ca-dir", pq, "--domain", "example.com", "deploy")
	header, _, _, _, err := jose.SplitJWT(token)
	if err != nil || !strings.Contains(string(header), `"alg":"ML-DSA-65"`) {
		t.Fatalf("header of the token of an ML-DSA CA: %s %v, want ML-DSA-65", header, err)
	}
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"web.example.com"}}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		"type": "server", "name": "web", "days": 30})
	if status, answer := tokDo(t, "POST", srv.URL+"/pq/api/sign", token, "application/json", string(body)); status != http.StatusOK {
		t.Errorf("POST /pq/api/sign with the ML-DSA-65 token: %d %s", status, answer)
	}

	// The discovery document and the JWKS of an ML-DSA CA are not found, so --local has no key.
	for _, p := range []string{"/pq/.well-known/openid-configuration", "/pq/jwks.json"} {
		if status, body := tokDo(t, "GET", srv.URL+p, "", "", ""); status != http.StatusNotFound {
			t.Errorf("GET %s: %d %s, want 404", p, status, body)
		}
	}
	path := filepath.Join(t.TempDir(), "deploy.token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tokCapture(t, "token", "describe", "--ca-url", srv.URL+"/pq", "--local", path); err == nil ||
		!strings.Contains(err.Error(), "and an RSA or EC key") {
		t.Errorf("token describe --local of an ML-DSA CA: %v, want the JWKS not found", err)
	}
	if out, err := tokCapture(t, "token", "describe", "--ca-dir", pq, path); err != nil || !strings.Contains(out, "valid") {
		t.Errorf("token describe --ca-dir of an ML-DSA CA: %v\n%s, want the token valid", err, out)
	}
	if out, err := tokCapture(t, "token", "jwks", "--ca-dir", pq); err == nil || !strings.Contains(err.Error(), "issues no JWTs of token types") {
		t.Errorf("token jwks of an ML-DSA CA: %v\n%s, want it refused", err, out)
	}

	// JWTs of token types are refused.
	for _, args := range [][]string{
		{"token", "create", "--ca-dir", pq, "--scope", "federate", "--federate-type", "azure", "build-01"},
		{"token", "issue", "--ca-dir", pq, "--token-type", "azure", "build-01"},
	} {
		if _, err := tokCapture(t, args...); err == nil || !strings.Contains(err.Error(), "issues no JWTs of token types") {
			t.Errorf("%q: %v, want the federation refused", args, err)
		}
	}
	if db, err := tokens.LoadTokens(pq); err != nil || db.Tokens["build-01"] != nil {
		t.Errorf("the refused token is stored: %v", err)
	}
}

func TestTokenDescribeLocal(t *testing.T) {
	root := tokFederationCA(t)
	servers := filepath.Join(root, "servers")
	srv := tokServer(t, root)
	write := func(name, jwt string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(jwt+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	token := write("deploy.token", tokCreate(t, "--ca-dir", servers, "--domain", "example.com", "deploy"))
	issued, err := tokCapture(t, "token", "issue", "--ca-dir", servers, "--token-type", "azure", "build-01")
	if err != nil {
		t.Fatal(err)
	}
	issuedFile := write("issued.jwt", strings.TrimSpace(issued))

	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"--ca-url", srv.URL + "/servers", "--local", token},
			[]string{"Name:", "deploy", "valid until", "Signature:", "valid, of a key of " + srv.URL + "/servers/jwks.json"}},
		{[]string{"--ca-url", srv.URL + "/servers", "--local", "--json", token}, []string{`"ca": "servers"`, `"subject": null`, `"status": "valid"`}},
		{[]string{"--ca-url", srv.URL + "/servers", "--local", issuedFile}, []string{"Subject:", "build-01", "valid, of a key of"}},
	} {
		out, err := tokCapture(t, append([]string{"token", "describe"}, c.args...)...)
		for _, w := range c.want {
			if err != nil || !strings.Contains(out, w) {
				t.Errorf("token describe %q: %v\n%s\nwant %q", c.args, err, out, w)
			}
		}
		if strings.Contains(out, "Domains:") {
			t.Errorf("token describe %q shows the limits, which only the tokens of the CA hold:\n%s", c.args, out)
		}
	}
	plain := tokServer(t, newHierarchy(t))
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--ca-url", srv.URL, "--local", token}, "the token is not one signed by a key of"},
		{[]string{"--ca-url", plain.URL + "/servers", "--local", token}, "serve publishes the JWKS of a CA with an https issuer"},
		{[]string{"--local", token}, "--local checks the token with the JWKS of the CA of --ca-url"},
	} {
		if _, err := tokCapture(t, append([]string{"token", "describe"}, c.args...)...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("token describe %q: %v, want %s", c.args, err, c.want)
		}
	}
}

func TestTokenDescribePage(t *testing.T) {
	root := newHierarchy(t)
	servers := filepath.Join(root, "servers")
	srv := tokServer(t, root)
	page := srv.URL + "/token-describe"
	endpoint := srv.URL + "/api/token-describe"
	jwt := tokCreate(t, "--ca-dir", servers, "--domain", "example.com", "web-deploy")

	if status, body := tokDo(t, "GET", page, "", "", ""); status != http.StatusOK || !strings.Contains(body, `<form id="describe"`) ||
		!strings.Contains(body, "/assets/webui/token-describe.js") {
		t.Errorf("GET /token-describe: %d\n%s", status, body)
	}
	if status, _ := tokDo(t, "POST", page, "", "application/x-www-form-urlencoded", "token="+jwt); status != http.StatusMethodNotAllowed {
		t.Errorf("POST /token-describe: %d, want 405", status)
	}
	describe := func(token string) (int, string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"token": token})
		if err != nil {
			t.Fatal(err)
		}
		return tokDo(t, "POST", endpoint, "", "application/json", string(body))
	}
	if status, body := describe(jwt); status != http.StatusOK || !strings.Contains(body, `"ca":"servers"`) ||
		!strings.Contains(body, `"subject":"CN=Servers CA`) || !strings.Contains(body, `"status":"valid"`) ||
		!strings.Contains(body, `"name":"web-deploy"`) || !strings.Contains(body, `"domains":["example.com"]`) {
		t.Errorf("POST /api/token-describe of a token of servers: %d\n%s", status, body)
	}
	jwtFile := filepath.Join(t.TempDir(), "web-deploy.token")
	if err := os.WriteFile(jwtFile, []byte(jwt+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := tokCapture(t, "token", "describe", "--ca-url", srv.URL, jwtFile); err != nil ||
		!strings.Contains(out, "web-deploy") || !strings.Contains(out, "Domains:") ||
		!strings.Contains(out, "valid, of the CA CN=Servers CA") {
		t.Errorf("token describe --ca-url: %v\n%s", err, out)
	}
	if out, err := tokCapture(t, "token", "describe", "--ca-url", srv.URL, "--json", jwtFile); err != nil ||
		!strings.Contains(out, `"ca": "servers"`) || !strings.Contains(out, `"status": "valid"`) {
		t.Errorf("token describe --ca-url --json: %v\n%s", err, out)
	}
	rootToken := tokCreate(t, "--ca-dir", root, "--domain", "example.com", "root-deploy")
	if status, body := describe(rootToken); status != http.StatusOK || !strings.Contains(body, `"ca":""`) ||
		!strings.Contains(body, "root-deploy") {
		t.Errorf("POST /token-describe of a token of the root CA: %d\n%s", status, body)
	}
	if out, err := tokCapture(t, "token", "renew", "--ca-dir", servers, "web-deploy"); err != nil {
		t.Fatalf("token renew: %q, %v", out, err)
	}
	if status, body := describe(jwt); status != http.StatusOK || !strings.Contains(body, `"status":"refused"`) {
		t.Errorf("POST /api/token-describe of a renewed token: %d\n%s", status, body)
	}
	if out, err := tokCapture(t, "token", "describe", "--ca-url", srv.URL, jwtFile); err != nil ||
		!strings.Contains(out, "refused: the token was renewed, revoked or removed") {
		t.Errorf("token describe --ca-url of a renewed token: %v\n%s", err, out)
	}
	if out, err := tokCapture(t, "token", "revoke", "--ca-dir", root, "root-deploy"); err != nil {
		t.Fatalf("token revoke: %q, %v", out, err)
	}
	if status, body := describe(rootToken); status != http.StatusOK || !strings.Contains(body, `"status":"refused"`) {
		t.Errorf("POST /token-describe of a revoked token: %d\n%s", status, body)
	}
	short, err := tokens.MakeToken(root, "short", time.Second, []string{"sign"}, []string{"server"}, []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if status, body := describe(short); status != http.StatusOK || !strings.Contains(body, `"status":"expired"`) {
		t.Errorf("POST /token-describe of an expired token: %d\n%s", status, body)
	}
	for _, c := range []struct {
		what, contentType, body string
		status                  int
		want                    string
	}{
		{"no token", "application/json", `{"token":""}`, http.StatusUnauthorized, "a token is required"},
		{"a token of no CA", "application/json", `{"token":"garbage"}`, http.StatusUnauthorized, "the token is not one of a CA of this server"},
		{"a body not of the token", "application/json", `{"code":"x"}`, http.StatusBadRequest, "the body is not a JSON object with the token"},
		{"a form", "application/x-www-form-urlencoded", "token=x", http.StatusUnsupportedMediaType, "the body must be application/json"},
		{"a body too large", "application/json", `{"token":"` + strings.Repeat("a", formMaxBody) + `"}`,
			http.StatusRequestEntityTooLarge, tooLargeText(formMaxBody)},
	} {
		if status, body := tokDo(t, "POST", endpoint, "", c.contentType, c.body); status != c.status || !strings.Contains(body, c.want) {
			t.Errorf("POST /api/token-describe with %s: %d\n%s\nwant %d %s", c.what, status, body, c.status, c.want)
		}
	}
	garbage := filepath.Join(t.TempDir(), "garbage.token")
	if err := os.WriteFile(garbage, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tokCapture(t, "token", "describe", "--ca-url", srv.URL, garbage); err == nil ||
		!strings.Contains(err.Error(), "the token is not one of a CA of this server") {
		t.Errorf("token describe --ca-url of a token the server refuses: %v", err)
	}

	fresh := tokCreate(t, "--ca-dir", servers, "--domain", "example.com", "fresh")
	if err := os.WriteFile(filepath.Join(servers, tokens.TokensFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, body := describe(fresh); status != http.StatusInternalServerError || !strings.Contains(body, "could not read the tokens") {
		t.Errorf("POST /token-describe with a malformed %s: %d\n%s", tokens.TokensFile, status, body)
	}

	if err := os.Rename(filepath.Join(root, "ca_cert.pem"), filepath.Join(root, "ca_cert.pem.moved")); err != nil {
		t.Fatal(err)
	}
	if status, _ := tokDo(t, "GET", page, "", "", ""); status != http.StatusInternalServerError {
		t.Errorf("GET /token-describe without the CA certificate: %d, want 500", status)
	}
}

func TestOIDCCallbackPage(t *testing.T) {
	root := newHierarchy(t)
	srv := tokServer(t, root)
	if status, _ := tokDo(t, "GET", srv.URL+"/oidc-callback", "", "", ""); status != http.StatusNotFound {
		t.Errorf("GET /oidc-callback with the sign-in off: %d, want 404", status)
	}
	settings := `{"oidc": {"issuer": "https://sso.example.com/realms/lab", "client_id": "simple-ca"}}`
	if err := os.WriteFile(filepath.Join(root, simpleca.ConfigFile), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("GET", srv.URL+"/oidc-callback", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		resp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(string(body), "Test CA") {
		t.Errorf("GET /oidc-callback: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	if err := os.Remove(filepath.Join(root, "ca_cert.pem")); err != nil {
		t.Fatal(err)
	}
	if status, _ := tokDo(t, "GET", srv.URL+"/oidc-callback", "", "", ""); status != http.StatusInternalServerError {
		t.Errorf("GET /oidc-callback without the CA certificate: %d, want 500", status)
	}
}
