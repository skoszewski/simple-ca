package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
	"github.com/skoszewski/simple-storage"
)

// TestCADirLinks checks that a CA directory given as a symbolic link is resolved first, and that a
// link beneath it stops a command, which changes nothing.
func TestCADirLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	t.Setenv("SIMPLE_CA_KEY_PASSWORD", "")
	t.Setenv("SIMPLE_CA_KEY_PASSWORD_FILE", "")
	real, links := t.TempDir(), t.TempDir()
	caLink := filepath.Join(links, "ca")
	if err := os.Symlink(real, caLink); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"ca", "create", "--ca-dir", caLink, "--key-type", "ec", "Test CA"},
		{"ca", "create", "--ca-dir", caLink, "--issuing-ca", "servers", "--key-type", "ec", "Servers CA"},
		{"cert", "create", "--ca-dir", caLink, "web.example.com"},
		{"crl", "create", "--ca-dir", caLink, "--all"},
		{"token", "create", "--ca-dir", caLink, "--domain", "example.com", "deploy"},
	} {
		if err := run(args); err != nil {
			t.Fatalf("%s through the linked CA directory: %v", strings.Join(args, " "), err)
		}
	}
	for _, name := range []string{"ca_key.pem", "web_cert.pem", "crl.crl", tokens.TokensFile, "servers/ca_cert.pem"} {
		if info, err := os.Lstat(filepath.Join(real, name)); err != nil || !info.Mode().IsRegular() {
			t.Errorf("%s in the CA directory: %v, %v, want a file", name, info, err)
		}
	}

	// A link to tokens-db.json, a file elsewhere, stops token create and token revoke.
	tokensPath := filepath.Join(real, tokens.TokensFile)
	elsewhere := filepath.Join(links, tokens.TokensFile)
	if err := os.Rename(tokensPath, elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, tokensPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"token", "create", "--ca-dir", real, "--domain", "example.com", "build"},
		{"token", "revoke", "--ca-dir", real, "deploy"},
	} {
		if err := run(args); !errors.Is(err, storage.ErrSymlink) || !strings.Contains(err.Error(), tokensPath) {
			t.Errorf("%s with %s a link: %v, want ErrSymlink naming it", strings.Join(args, " "), tokens.TokensFile, err)
		}
	}
	if after, _ := os.ReadFile(elsewhere); !bytes.Equal(after, before) {
		t.Error("the target of the link was changed")
	}
	if info, err := os.Lstat(tokensPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link: %v, %v, want it kept", info, err)
	}
	if _, err := os.Lstat(tokensPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s.lock: %v, want none", tokensPath, err)
	}

	// A link named as the CA directory is that directory once resolved, an issuing CA as well.
	if err := os.Symlink(filepath.Join(real, "servers"), filepath.Join(links, "servers")); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"cert", "create", "--ca-dir", filepath.Join(links, "servers"), "app.example.com"}); err != nil {
		t.Fatalf("cert create in the linked issuing CA: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(real, "servers", "app_cert.pem")); err != nil {
		t.Errorf("the certificate in the issuing CA: %v", err)
	}
}
