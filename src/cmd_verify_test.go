package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/colorize"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/verify"
)

// TestVerify checks that verify prints a line of OK for every store of every CA of a sound tree, a
// line of WARNING without failing when a certificate lacks its copy, a line of ERROR with exit
// status 1 when the copy holds no certificate, and colours its lines when told to.
func TestVerify(t *testing.T) {
	for _, name := range []string{colorsEnv, "NO_COLOR", "FORCE_COLOR"} {
		t.Setenv(name, "")
	}
	caDir := newHierarchy(t)
	out, err := tokCapture(t, "verify", "--ca-dir", filepath.Join(caDir, "servers"))
	if err != nil {
		t.Fatalf("verify of a sound tree: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	want := 0
	for _, s := range verify.Stores {
		want++
		if !s.RootOnly {
			want++
		}
	}
	if len(lines) != want || !strings.Contains(out, "OK       root CA / tokens\n") || !strings.Contains(out, "OK       servers / acme\n") ||
		strings.Contains(out, "servers / config") || strings.Contains(out, "\x1b[") {
		t.Errorf("verify of a sound tree printed:\n%s\nwant %d lines of OK without colour, the root-only stores for the root CA alone", out, want)
	}

	db, err := cert.LoadDatabase(caDir)
	if err != nil || len(db.Certificates) == 0 {
		t.Fatalf("certificates of the root CA: %+v, %v, want the issuing CA", db, err)
	}
	serial := db.Certificates[0].Serial
	copyPath := filepath.Join(caDir, cert.NewCertsDir, serial+".pem")
	if err := os.Remove(copyPath); err != nil {
		t.Fatal(err)
	}
	out, err = tokCapture(t, "verify", "--ca-dir", caDir)
	if err != nil || !strings.Contains(out, "WARNING  root CA / certificates: certificate "+serial+": ") ||
		!strings.Contains(out, "OK       servers / certificates\n") || strings.Contains(out, "ERROR") {
		t.Errorf("verify without the copy of %s: %v, printed:\n%s\nwant its line of WARNING and no error", serial, err, out)
	}

	// A copy that holds no certificate is an error.
	if err := os.WriteFile(copyPath, []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = tokCapture(t, "verify", "--ca-dir", caDir)
	if !errors.Is(err, errReported) || !strings.Contains(out, "ERROR    root CA / certificates: certificate "+serial+": ") ||
		strings.Contains(out, "WARNING") {
		t.Errorf("verify with a copy of %s that holds no certificate: %v, printed:\n%s\nwant its line of ERROR and errReported",
			serial, err, out)
	}

	// The warning and the error side by side, coloured as SIMPLE_CA_COLORS=1 has the output that is
	// not a terminal, and --no-color wins over it.
	if err := os.Remove(copyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "servers", cert.CRLDatabaseFile), []byte(`{"crls": [], "x": 1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(colorsEnv, "1")
	out, _ = tokCapture(t, "verify", "--ca-dir", caDir)
	bold := func(s string) string { return colorize.Bold + s + colorize.Reset }
	if !strings.Contains(out, colorize.Green+"OK"+colorize.Reset+"       "+bold("servers / acme")+"\n") ||
		!strings.Contains(out, colorize.Yellow+"WARNING"+colorize.Reset+"  "+bold("root CA / certificates")+": ") ||
		!strings.Contains(out, colorize.BoldRed+"ERROR"+colorize.Reset+"    "+bold("servers / crls")+": ") {
		t.Errorf("verify with %s=1 printed:\n%q\nwant the categories and the stores coloured", colorsEnv, out)
	}
	out, _ = tokCapture(t, "verify", "--no-color", "--ca-dir", caDir)
	if strings.Contains(out, "\x1b[") {
		t.Errorf("verify --no-color printed:\n%q\nwant no colour", out)
	}
}
