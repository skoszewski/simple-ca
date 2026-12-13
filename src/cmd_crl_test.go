package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

func TestCRLCreateCAURL(t *testing.T) {
	caDir := t.TempDir()
	shared := guard
	guard = newAuthGuard()
	t.Cleanup(func() { guard = shared })
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "ec"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := cert.MakeCA(caDir, "Servers CA", 0, "servers", "", "ec"); err != nil {
		t.Fatalf("makeCA servers: %v", err)
	}
	serversDir := filepath.Join(caDir, "servers")
	rootCRL, err := tokens.MakeToken(caDir, "crl-job", time.Hour, []string{"crl"}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	serversCRL, err := tokens.MakeToken(serversDir, "servers-crl", time.Hour, []string{"crl"}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := tokens.MakeToken(caDir, "pages", time.Hour, []string{"certs"}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(serversCRL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(newServeMux(caDir, false, false))
	defer server.Close()
	t.Setenv("SIMPLE_CA_TOKEN_FILE", "")
	number := func(dir string) int64 {
		t.Helper()
		crl, err := cert.ReadCRL(dir)
		if err != nil {
			t.Fatal(err)
		}
		return crl.Number.Int64()
	}

	// The token of SIMPLE_CA_TOKEN makes every CRL of the root CA URL.
	root, servers := number(caDir), number(serversDir)
	t.Setenv("SIMPLE_CA_TOKEN", rootCRL)
	if err := run([]string{"crl", "create", "--ca-url", server.URL, "--all"}); err != nil {
		t.Fatalf("crl create --ca-url --all: %v", err)
	}
	if number(caDir) != root+1 || number(serversDir) != servers+1 {
		t.Errorf("crl create --ca-url --all made the CRLs %d and %d, want %d and %d", number(caDir), number(serversDir), root+1, servers+1)
	}

	// The token of --token-file makes the CRL of the issuing CA of the URL.
	t.Setenv("SIMPLE_CA_TOKEN", "")
	if err := run([]string{"crl", "create", "--ca-url", server.URL + "/servers", "--token-file", tokenFile, "--days", "7"}); err != nil {
		t.Fatalf("crl create --ca-url /servers --token-file: %v", err)
	}
	if number(serversDir) != servers+2 || number(caDir) != root+1 {
		t.Errorf("crl create of servers: CRLs %d and %d", number(caDir), number(serversDir))
	}

	// The refusals, which make no CRL.
	for _, c := range []struct {
		token string
		args  []string
		want  string
	}{
		{rootCRL, []string{"--ca-url", server.URL, "--ca-dir", caDir}, "not both"},
		{rootCRL, []string{"--ca-url", server.URL + "/servers", "--all"}, "--all"},
		{rootCRL, []string{"--ca-url", server.URL, "--token-file", tokenFile}, "not both"},
		{"", []string{"--ca-url", server.URL}, "no token"},
		{"", []string{"--ca-dir", caDir, "--token-file", tokenFile}, "needs --ca-url"},
		{pages, []string{"--ca-url", server.URL}, "403"},
		{rootCRL, []string{"--ca-url", server.URL + "/missing"}, "has no issuing CA missing"},
		{rootCRL, []string{"--ca-url", server.URL + "/servers/x"}, "--ca-url"},
	} {
		t.Setenv("SIMPLE_CA_TOKEN", c.token)
		err := run(append([]string{"crl", "create"}, c.args...))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("crl create %v: %v, want an error with %q", c.args, err, c.want)
		}
	}
	if number(caDir) != root+1 || number(serversDir) != servers+2 {
		t.Errorf("a refused crl create made a CRL")
	}
}
