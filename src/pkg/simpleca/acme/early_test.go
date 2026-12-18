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

package acme

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// earlyCA makes a CA with ACME for example.com and the settings acme, and returns its directory
// and a server of it.
func earlyCA(t *testing.T, acme string) (string, *httptest.Server) {
	t.Helper()
	caDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(caDir, simpleca.ConfigFile), []byte(`{"acme": {"domains": ["example.com"]`+acme+`}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(testMux(NewServer(), caDir))
	t.Cleanup(srv.Close)
	return caDir, srv
}

// editState changes the state of acme.json in caDir with edit.
func editState(t *testing.T, caDir string, edit func(st *State)) {
	t.Helper()
	path := filepath.Join(caDir, stateFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := parseState(b, path)
	if err != nil {
		t.Fatal(err)
	}
	edit(st)
	if b, err = json.Marshal(st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newOrder makes an order of c for name and returns its path.
func newOrder(t *testing.T, c *acmeClient, srv *httptest.Server, name string) (order string, status int) {
	t.Helper()
	status, _, location := c.post("/acme/new-order", map[string]any{"identifiers": []map[string]string{{"type": "dns", "value": name}}})
	return strings.TrimPrefix(location, srv.URL), status
}

// timed runs f and fails the test when it is still running after the limit.
func timed(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s waited for the issuance lock", what)
	}
}

func TestReadState(t *testing.T) {
	caDir := t.TempDir()
	s := NewServer()
	st, err := ReadState(caDir)
	if err != nil || st.Orders == nil || st.Authzs == nil || len(st.Orders) != 0 {
		t.Fatalf("ReadState of a CA without acme.json: %+v, %v, want an empty state", st, err)
	}
	if _, err := os.Stat(filepath.Join(caDir, stateFile+".lock")); err == nil {
		t.Error("ReadState made a lock file")
	}
	now := time.Now().UTC()
	st.Orders["old"] = &Order{Account: "a", Expires: now.Add(-time.Hour)}
	st.Orders["new"] = &Order{Account: "a", Expires: now.Add(time.Hour)}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, stateFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err = ReadState(caDir); err != nil || st.Orders["old"] != nil || st.Orders["new"] == nil {
		t.Errorf("ReadState of a state with an expired order: %+v, %v, want the order that did not expire", st, err)
	}
	if err := s.save(st); err == nil {
		t.Error("save of a state of ReadState succeeded, want an error")
	}
	if err := os.WriteFile(filepath.Join(caDir, stateFile), []byte(`{"accounts": {}, "orders": {}, "authzs": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadState(caDir); err == nil || !strings.Contains(err.Error(), "migrations/1.42.0/apply_migration.py") {
		t.Errorf("ReadState of an acme.json of 1.41: %v, want a refusal naming the migration", err)
	}
}

func TestVerifyTakesNoLock(t *testing.T) {
	caDir, srv := earlyCA(t, "")
	gone := newACMEClient(t, srv)
	acct := gone.register("gone@example.com")
	if status, _, _ := gone.post(acct, map[string]any{"status": "deactivated"}); status != http.StatusOK {
		t.Fatalf("deactivation: %d", status)
	}
	stranger := newACMEClient(t, srv)
	stranger.kid = srv.URL + "/acme/acct/nosuch"
	if _, err := os.Stat(filepath.Join(caDir, tokens.TokensFile)); err != nil {
		t.Fatal(err)
	}

	cert.IssueMu.Lock()
	defer cert.IssueMu.Unlock()
	timed(t, "the request of an account that does not exist", func() {
		if status, answer, _ := stranger.post("/acme/acct/nosuch", nil); status != http.StatusBadRequest ||
			answer["type"] != "urn:ietf:params:acme:error:accountDoesNotExist" {
			t.Errorf("an account that does not exist: %d %v, want accountDoesNotExist", status, answer)
		}
	})
	timed(t, "the request of a deactivated account", func() {
		if status, _, _ := gone.post(acct, nil); status != http.StatusUnauthorized {
			t.Errorf("a deactivated account: %d, want 401", status)
		}
	})
}

func TestOrdersOfAnAccountAreLimited(t *testing.T) {
	_, srv := earlyCA(t, `, "max_orders": 2`)
	c := newACMEClient(t, srv)
	c.register("a@example.com")
	other := newACMEClient(t, srv)
	other.register("b@example.com")

	first, status := newOrder(t, c, srv, "a.example.com")
	if status != http.StatusCreated {
		t.Fatalf("first order: %d", status)
	}
	_, answer, _ := c.post(first, nil)
	authz := answer["authorizations"].([]any)[0].(string)
	if status, answer, _ := c.post(authz[len(srv.URL):], map[string]any{"status": "deactivated"}); status != http.StatusOK {
		t.Fatalf("deactivation of the authorization: %d %v", status, answer)
	}
	if _, status := newOrder(t, c, srv, "b.example.com"); status != http.StatusCreated {
		t.Fatalf("second order: %d", status)
	}
	if _, status := newOrder(t, c, srv, "c.example.com"); status != http.StatusTooManyRequests {
		t.Errorf("third order after one was invalidated by a deactivation: %d, want 429", status)
	}
	if _, status := newOrder(t, other, srv, "d.example.com"); status != http.StatusCreated {
		t.Errorf("an order of another account: %d, want 201", status)
	}
}

func TestFinalizeChecksTheOrderFirst(t *testing.T) {
	caDir, srv := earlyCA(t, "")
	a := newACMEClient(t, srv)
	a.register("a@example.com")
	b := newACMEClient(t, srv)
	b.register("b@example.com")
	order, _ := newOrder(t, a, srv, "www.example.com")
	junk := map[string]string{"csr": "!"}

	for name, c := range map[string]struct {
		client *acmeClient
		path   string
		status int
		typ    string
	}{
		"an unknown order":     {a, "/acme/order/nosuch/finalize", http.StatusNotFound, "malformed"},
		"the order of another": {b, order + "/finalize", http.StatusUnauthorized, "unauthorized"},
		"an order not ready":   {a, order + "/finalize", http.StatusForbidden, "orderNotReady"},
	} {
		if status, answer, _ := c.client.post(c.path, junk); status != c.status || answer["type"] != "urn:ietf:params:acme:error:"+c.typ {
			t.Errorf("finalize of %s with a bad csr: %d %v, want %d %s", name, status, answer, c.status, c.typ)
		}
	}

	editState(t, caDir, func(st *State) {
		for _, authz := range st.Authzs {
			authz.Status = "valid"
		}
	})
	if status, answer, _ := a.post(order+"/finalize", junk); status != http.StatusBadRequest ||
		answer["type"] != "urn:ietf:params:acme:error:badCSR" {
		t.Errorf("finalize of a ready order with a bad csr: %d %v, want 400 badCSR", status, answer)
	}
}

func TestRevokeByKeyTakesNoLock(t *testing.T) {
	caDir, srv := earlyCA(t, "")
	root, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	stranger := newACMEClient(t, srv)
	payload := map[string]any{"certificate": base64.RawURLEncoding.EncodeToString(root.Raw)}

	cert.IssueMu.Lock()
	defer cert.IssueMu.Unlock()
	timed(t, "revoke-cert signed with a key that is not the key of the certificate", func() {
		if status, answer, _ := stranger.post("/acme/revoke-cert", payload); status != http.StatusForbidden ||
			answer["type"] != "urn:ietf:params:acme:error:unauthorized" {
			t.Errorf("revoke-cert with another key: %d %v, want 403 unauthorized", status, answer)
		}
	})
}

func TestValidateKeepsFinalStatus(t *testing.T) {
	caDir, srv := earlyCA(t, "")
	c := newACMEClient(t, srv)
	c.register("a@example.com")
	ca := &acmeCA{Server: NewServer(), dir: caDir, limits: Limits(simpleca.ACMEConfig{})}
	newOrder(t, c, srv, "www.example.com")

	statuses := func() (authz, challenge, id string) {
		st, err := ReadState(caDir)
		if err != nil {
			t.Fatal(err)
		}
		for id, a := range st.Authzs {
			return a.Status, a.Challenges[0].Status, id
		}
		t.Fatal("no authorization")
		return
	}
	_, _, aid := statuses()
	typ := ""
	editState(t, caDir, func(st *State) { typ = st.Authzs[aid].Challenges[0].Type })
	set := func(authz, challenge string) {
		editState(t, caDir, func(st *State) {
			st.Authzs[aid].Status, st.Authzs[aid].Challenges[0].Status = authz, challenge
		})
	}

	for _, c := range []struct {
		authz, challenge string
		failure          *acmeProblem
		wantAuthz        string
		wantChallenge    string
	}{
		{"pending", "processing", nil, "valid", "valid"},
		{"pending", "processing", problem(http.StatusForbidden, "incorrectResponse", "no"), "invalid", "invalid"},
		{"deactivated", "processing", nil, "deactivated", "processing"},
		{"invalid", "processing", nil, "invalid", "processing"},
		{"valid", "valid", problem(http.StatusForbidden, "incorrectResponse", "no"), "valid", "valid"},
		{"pending", "pending", nil, "pending", "pending"},
	} {
		set(c.authz, c.challenge)
		if err := ca.record(aid, typ, "www.example.com", c.failure); err != nil {
			t.Fatal(err)
		}
		if authz, challenge, _ := statuses(); authz != c.wantAuthz || challenge != c.wantChallenge {
			t.Errorf("record on authorization %s, challenge %s, failure %v: authorization %s, challenge %s, want %s and %s",
				c.authz, c.challenge, c.failure != nil, authz, challenge, c.wantAuthz, c.wantChallenge)
		}
	}
}

// TestRevokeByOwner checks that an account revokes the certificates recorded with its token
// alone, and that the key of a certificate revokes it whatever token it was recorded with.
func TestRevokeByOwner(t *testing.T) {
	caDir, srv := earlyCA(t, "")
	owner := newACMEClient(t, srv)
	acct := owner.register("owner@example.com")
	other := newACMEClient(t, srv)
	other.register("other@example.com")
	holder := newACMEClient(t, srv)
	all, err := tokens.LoadAll(caDir)
	if err != nil {
		t.Fatal(err)
	}
	tok := all.Tokens[tokens.ACMEName(strings.TrimPrefix(acct, "/acme/acct/"))]
	if tok == nil || tok.ID == "" {
		t.Fatalf("the token of the account %s: %+v, want one with an ID", acct, tok)
	}
	issue := func(name string) map[string]any {
		crt, err := cert.IssueLeaf(caDir, "server", 30, nil, nil, &x509.Certificate{DNSNames: []string{name}}, &holder.key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := cert.StoreCert(caDir, filepath.Join(caDir, name+"_cert.pem"), crt, tok.ID); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"certificate": base64.RawURLEncoding.EncodeToString(crt.Raw)}
	}

	first := issue("a.example.com")
	if status, answer, _ := other.post("/acme/revoke-cert", first); status != http.StatusForbidden ||
		answer["type"] != "urn:ietf:params:acme:error:unauthorized" {
		t.Errorf("revoke-cert by another account: %d %v, want 403 unauthorized", status, answer)
	}
	if status, answer, _ := owner.post("/acme/revoke-cert", first); status != http.StatusOK {
		t.Errorf("revoke-cert by the account of the certificate: %d %v, want 200", status, answer)
	}
	if status, answer, _ := holder.post("/acme/revoke-cert", issue("b.example.com")); status != http.StatusOK {
		t.Errorf("revoke-cert signed with the key of the certificate: %d %v, want 200", status, answer)
	}
	db, err := cert.LoadDatabase(caDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range db.Certificates {
		if rec.Status != "revoked" || rec.Token != tok.ID {
			t.Errorf("the record %+v, want it revoked and naming the token of the account", rec)
		}
	}
}
