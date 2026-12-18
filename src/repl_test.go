package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
	"golang.org/x/term"
)

// newHierarchy makes a root CA with the issuing CA servers in a new directory, and returns it with
// the session reset when the test ends.
func newHierarchy(t *testing.T) string {
	t.Helper()
	caDir := t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatal(err)
	}
	if err := cert.MakeCA(caDir, "Servers CA", 0, "servers", "", "rsa"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sessionRoot, sessionCA, sessionStart = "", "", "" })
	return caDir
}

// startSession makes the commands take the args of a session until the test ends, and restores
// the working directory then.
func startSession(t *testing.T) {
	t.Helper()
	cli.Session = true
	t.Cleanup(func() { cli.Session = false })
	// The temporary directory is made first, so it is removed after the working directory is restored.
	t.TempDir()
	t.Chdir(".")
}

// runText runs a line of the session.
func runText(line string) error {
	args, err := lineArgs(line)
	if err != nil {
		return err
	}
	return runLine(args)
}

// sameDir fails the test unless the working directory is dir.
func sameDir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	a, errA := os.Stat(wd)
	b, errB := os.Stat(dir)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		t.Fatalf("working directory = %s, want %s", wd, dir)
	}
}

func TestLineArgs(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{"", nil},
		{"  ca   show ", []string{"ca", "show"}},
		{"simple-ca ca show", []string{"ca", "show"}},
		{"help", []string{"help"}},
		{"exit", []string{"exit"}},
		{"cert", []string{"cert"}},
		{"cert help", []string{"cert", "help"}},
		{"cert pfx help", []string{"cert", "pfx", "-h"}},
		{`ca create "My Root CA"`, []string{"ca", "create", "--", "My Root CA"}},
		{`cert create web.example.com days=30 san=a san='b c'`,
			[]string{"cert", "create", "--days=30", "--san=a", "--san=b c", "--", "web.example.com"}},
		{`context set otc-valid=1h`, []string{"context", "set", "--otc-valid=1h", "--"}},
		{`context delete domain`, []string{"context", "delete", "--", "domain"}},
		{"help cert", []string{"cert", "-h"}},
		{"help cert create", []string{"cert", "create", "-h"}},
		{"help context set", []string{"context", "set", "-h"}},
		{"help nosuch", []string{"nosuch", "-h"}},
		{"simple-ca help ca show", []string{"ca", "show", "-h"}},
		{"help use", []string{"context", "use", "-h"}},
		{"use", []string{"context", "use"}},
		{"use servers", []string{"context", "use", "--", "servers"}},
	} {
		got, err := lineArgs(c.line)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("lineArgs(%q) = %q, %v; want %q", c.line, got, err, c.want)
		}
	}
	for _, line := range []string{`a "b`, `cert create days = 30`, `cert create --days 30 web`,
		`cert days=30 create`, `days=30`, `help cert create x`, `help cert days=1`} {
		if got, err := lineArgs(line); err == nil {
			t.Errorf("lineArgs(%q) = %q, want an error", line, got)
		}
	}
}

func TestSessionStart(t *testing.T) {
	startSession(t)
	caDir := newHierarchy(t)
	root, err := filepath.Abs(caDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := placeCA(caDir); err != nil || sessionRoot != root || sessionCA != "" || prompt() != "simple-ca:root> " {
		t.Fatalf("root CA: %v, %q %q %q", err, sessionRoot, sessionCA, prompt())
	}
	sameDir(t, caDir)
	if err := placeCA(filepath.Join(caDir, "servers")); err != nil || sessionRoot != root || sessionCA != "servers" ||
		prompt() != "simple-ca:servers> " {
		t.Fatalf("issuing CA: %v, %q %q %q", err, sessionRoot, sessionCA, prompt())
	}
	sameDir(t, filepath.Join(caDir, "servers"))
	if got := cli.ResolveCADir(""); got != filepath.Join(root, "servers") {
		t.Fatalf("resolveCADir of the session = %s", got)
	}
	other, _ := filepath.Abs(filepath.FromSlash("/other"))
	if got := cli.ResolveCADir(other); got != other {
		t.Fatalf("resolveCADir with --ca-dir = %s, want %s", got, other)
	}

	// A copy of a CA certificate alone is not a CA.
	sessionRoot, sessionCA = "", ""
	copied := t.TempDir()
	b, err := os.ReadFile(filepath.Join(caDir, "ca_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copied, "ca_cert.pem"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := placeCA(copied); err == nil || sessionRoot != "" || prompt() != "simple-ca> " {
		t.Fatalf("a copied ca_cert.pem: %v, %q", err, prompt())
	}

	// Outside a CA, the session has no hierarchy until ca create makes the root CA in the working
	// directory.
	empty := t.TempDir()
	if err := placeCA(empty); err == nil || prompt() != "simple-ca> " {
		t.Fatalf("outside a CA: %v, %q", err, prompt())
	}
	t.Chdir(empty)
	if err := runText(`ca create ca-dir=x "Lab Root"`); err == nil {
		t.Fatal("ca create took ca-dir")
	}
	if err := runText(`ca create "Lab Root"`); err != nil {
		t.Fatal(err)
	}
	if err := runText("ca show"); err != nil || sessionCA != "" || prompt() != "simple-ca:root> " {
		t.Fatalf("after ca create: %v, %q", err, prompt())
	}
	sameDir(t, empty)
}

func TestRunScript(t *testing.T) {
	startSession(t)
	caDir := newHierarchy(t)
	if err := placeCA(caDir); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		script string
		want   error
	}{
		{"# a comment\n\n  ca show\nsimple-ca cert list\n", nil},
		{"ca show\nnosuch\nca show\n", cli.ErrUsage},
		{"ca show\nserve\n", errReported},
		{"simple-ca serve --port 8080\n", errReported},
		{"console\n", errReported},
		{"simple-ca console --ca-dir .\n", errReported},
		{"exit\nnosuch\n", nil},
		{"ca create \"unclosed\n", errReported},
		{"context use servers\ncert create web.example.com days=30\n", nil},
		{"cert pfx web_cert.pem password=secret\n", nil},
		{"cert pfx web_cert.pem nosuch=1\n", cli.ErrUsage},
		{"cert show web\ncert show web_cert.pem\ncert pfx web password=secret force=true\n", nil},
		{"cert show nosuch\n", errReported},
		{"cert create other.example.com ca-dir=.\n", errReported},
		{"cert create other.example.com days = 30\n", errReported},
		{"cert create other.example.com -days 30\n", errReported},
		{"cert pfx help\n", nil},
		{"help\nhelp cert\nhelp cert create\nhelp context\nhelp context set\nhelp use\n", nil},
		{"help nosuch\n", cli.ErrUsage},
		{"help cert nosuch\n", cli.ErrUsage},
	} {
		if err := runScript(strings.NewReader(c.script)); !errors.Is(err, c.want) {
			t.Errorf("runScript(%q) = %v, want %v", c.script, err, c.want)
		}
	}
	if !simpleca.FileExists(filepath.Join(caDir, "servers", "web_cert.pem")) {
		t.Fatal("cert create of the script did not issue from the issuing CA servers")
	}
	if !simpleca.FileExists(filepath.Join(caDir, "servers", "web.pfx")) {
		t.Fatal("cert pfx of a relative CERT_PATH did not find it in the issuing CA servers")
	}
	if simpleca.FileExists(filepath.Join(caDir, "servers", "other_cert.pem")) {
		t.Fatal("a refused cert create issued a certificate")
	}
	web, err := simpleca.LoadCert(filepath.Join(caDir, "servers", "web_cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	serial := strings.ToLower(cert.SerialHex(web.SerialNumber))
	if err := runScript(strings.NewReader("cert show " + serial + "\ncert revoke " + serial + "\n")); err != nil {
		t.Fatalf("cert show and cert revoke of the serial %s: %v", serial, err)
	}
	db, err := cert.LoadDatabase(filepath.Join(caDir, "servers"))
	if err != nil {
		t.Fatal(err)
	}
	if r := db.Find(serial); r == nil || r.Status != "revoked" {
		t.Fatalf("cert revoke of the serial %s did not revoke the certificate", serial)
	}
	if err := run([]string{"context", "list"}); !errors.Is(err, cli.ErrUsage) {
		t.Fatalf("context on the command line = %v, want errUsage", err)
	}
}

func TestContextCommands(t *testing.T) {
	startSession(t)
	caDir := newHierarchy(t)
	if err := placeCA(caDir); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		line string
		ok   bool
	}{
		{"context list", true},
		{"context set otc-valid=1h", true},
		{"context set ca-dir=x", false},
		{"context set Bad_Name=x", false},
		{"context set otc-valid 1h", false},
		{"context set", false},
		{"context use nosuch", false},
		{"context use servers", true},
		{"context add domain=a.example domain=b.example", true},
		{"context add domain=c.example", true},
		{"context delete domain=b.example", true},
		{"context delete domain=nosuch.example", false},
		{"context set days=30 san=a san='b c'", true},
		{"context set san=d", true},
		{"context delete days san", true},
		{"context delete days", false},
		{"context show", true},
	} {
		if err := runText(c.line); (err == nil) != c.ok {
			t.Fatalf("%q: %v", c.line, err)
		}
	}
	if sessionCA != "servers" {
		t.Fatalf("an unknown issuing CA changed the context to %q", sessionCA)
	}
	sameDir(t, filepath.Join(caDir, "servers"))
	cfg, err := simpleca.LoadConfig(caDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ContextValues(""); !slices.Equal(got["otc_valid"], []string{"1h"}) || len(got) != 1 {
		t.Fatalf("values of the root CA = %v", got)
	}
	if got := cfg.ContextValues("servers"); !slices.Equal(got["domain"], []string{"a.example", "c.example"}) || len(got) != 1 {
		t.Fatalf("values of servers = %v", got)
	}
	b, err := os.ReadFile(filepath.Join(caDir, simpleca.ConfigFile))
	if err != nil || !strings.Contains(string(b), `"otc_valid"`) || !strings.Contains(string(b), `"cas"`) {
		t.Fatalf("simple-ca.json: %v\n%s", err, b)
	}

	// context use DIR moves to the CA in DIR, here the root CA of the same hierarchy, and context
	// use without an argument to the root CA.
	if err := runText("context use " + caDir); err != nil || sessionCA != "" {
		t.Fatalf("context use DIR: %v, %q", err, sessionCA)
	}
	sameDir(t, caDir)
	if err := runText("context use servers"); err != nil || sessionCA != "servers" {
		t.Fatalf("context use servers: %v, %q", err, sessionCA)
	}
	if err := runText("context use"); err != nil || sessionCA != "" {
		t.Fatalf("context use: %v, %q", err, sessionCA)
	}
	sameDir(t, caDir)
	if err := runText("context use ca-dir=" + caDir); err == nil {
		t.Fatal("context use took ca-dir")
	}

	// use is context use.
	if err := runText("use servers"); err != nil || sessionCA != "servers" {
		t.Fatalf("use servers: %v, %q", err, sessionCA)
	}
	sameDir(t, filepath.Join(caDir, "servers"))
	if err := runText("use"); err != nil || sessionCA != "" {
		t.Fatalf("use: %v, %q", err, sessionCA)
	}
}

func TestOptionNames(t *testing.T) {
	startSession(t)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("SIMPLE_CA_DIR", "")
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, out
	t.Cleanup(func() {
		os.Stdout, os.Stderr = stdout, stderr
		out.Close()
	})
	all := map[string][]string{}
	for _, g := range commands {
		for _, c := range append(slices.Clone(g.Sub), g) {
			if c.Run == nil {
				continue
			}
			names, err := cli.OptionNames(c)
			if err != nil || slices.Contains(names, "ca-dir") {
				t.Errorf("OptionNames of %s %s: %q, %v, want the options without ca-dir", g.Name, c.Name, names, err)
			}
			all[g.Name+" "+c.Name] = names
		}
	}
	if names := all["token create"]; !slices.Contains(names, "cert-type") {
		t.Errorf("options of token create: %q, want cert-type", names)
	}
	if names := all["ca create"]; !slices.Contains(names, "ca-url") {
		t.Errorf("options of ca create: %q, want ca-url", names)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("describing the commands left %v, %v in the working directory, want nothing", entries, err)
	}
	if info, err := out.Stat(); err != nil || info.Size() != 0 {
		t.Errorf("describing the commands printed %v bytes, %v, want nothing", info.Size(), err)
	}
}

func TestContextValues(t *testing.T) {
	caDir := newHierarchy(t)
	err := simpleca.UpdateConfig(caDir, func(cfg *simpleca.Config) error {
		cfg.SetContextValues("", map[string][]string{"valid": {"45d"}, "domain": {"a.example", "b.example"},
			"days": {"x"}})
		cfg.SetContextValues("servers", map[string][]string{"valid": {"8h"}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// newSet returns a flag set with --ca-dir, --valid and a repeated --domain.
	newSet := func() (*flag.FlagSet, *time.Duration, *[]string) {
		fs := cli.NewFlagSet("test", "", "test")
		fs.String("ca-dir", "", "")
		valid := cli.DurationVar(fs, "valid", time.Hour, "")
		var domains []string
		fs.Func("domain", "", func(s string) error { domains = append(domains, s); return nil })
		return fs, valid, &domains
	}

	fs, valid, domains := newSet()
	_, given, err := cli.ParseArgs(fs, []string{"--ca-dir", caDir}, 0, 0)
	if err != nil || *valid != 45*24*time.Hour || !slices.Equal(*domains, []string{"a.example", "b.example"}) ||
		!given["valid"] || !given["domain"] {
		t.Fatalf("root CA: %v, %v %v %v", err, *valid, *domains, given)
	}

	fs, valid, _ = newSet()
	if _, _, err := cli.ParseArgs(fs, []string{"--ca-dir", caDir, "--valid", "2h"}, 0, 0); err != nil || *valid != 2*time.Hour {
		t.Fatalf("an option on the line: %v, %v", err, *valid)
	}

	fs, valid, domains = newSet()
	if _, _, err := cli.ParseArgs(fs, []string{"--ca-dir", filepath.Join(caDir, "servers")}, 0, 0); err != nil ||
		*valid != 8*time.Hour || len(*domains) != 0 {
		t.Fatalf("issuing CA: %v, %v %v", err, *valid, *domains)
	}

	// A value the option refuses fails the command.
	fs = cli.NewFlagSet("test", "", "test")
	fs.String("ca-dir", "", "")
	fs.Int("days", 1, "")
	if _, _, err := cli.ParseArgs(fs, []string{"--ca-dir", caDir}, 0, 0); err == nil || !strings.Contains(err.Error(), `"days"`) {
		t.Fatalf("a refused value: %v", err)
	}
}

func TestFileHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history")
	t.Setenv("SIMPLE_CA_HISTORY", path)
	h := loadHistory()
	for _, line := range []string{"ca show ", "", "ca show", "cert list"} {
		h.Add(line)
	}
	if h.Len() != 2 || h.At(0) != "cert list" || h.At(1) != "ca show" {
		t.Fatalf("history = %q", h.entries)
	}
	if h = loadHistory(); h.Len() != 2 || h.At(0) != "cert list" {
		t.Fatalf("history read again = %q", h.entries)
	}
	for i := range historyLimit + 10 {
		h.Add(strings.Repeat("x", i+1))
	}
	if h = loadHistory(); h.Len() != historyLimit {
		t.Fatalf("history of %d lines kept %d", historyLimit+12, h.Len())
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("history file: %v %v", err, info)
	}
}

func TestComplete(t *testing.T) {
	startSession(t)
	var out bytes.Buffer
	tm := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{strings.NewReader(""), &out}, "")
	completes := func(line string, pos int, want string) {
		t.Helper()
		out.Reset()
		got, gotPos, ok := complete(tm, line, pos)
		if want == "" {
			if ok {
				t.Errorf("complete %q: %q, want nothing", line, got)
			}
			return
		}
		if !ok || got != want || gotPos != len(want)-len(line)+pos {
			t.Errorf("complete %q at %d: %q at %d, %v, want %q", line, pos, got, gotPos, ok, want)
		}
	}
	lists := func(line string, want ...string) {
		t.Helper()
		out.Reset()
		if _, _, ok := complete(tm, line, len(line)); ok {
			t.Errorf("complete %q completed, want the candidates listed", line)
		}
		for _, w := range want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("complete %q listed %q, want %q in it", line, out.String(), w)
			}
		}
	}

	lists("", "audit", "cert", "context", "token", "help", "use", "exit", "quit")
	lists("c", "ca  cert  console  context  crl")
	completes("ce", 2, "cert ")
	completes("cert cr", 7, "cert create ")
	completes("cert cr x.pem", 7, "cert create  x.pem")
	completes("token r", 7, "token re")
	lists("token re", "renew  revoke")
	completes("nosuch x", 8, "")
	completes("context use ", 12, "")
	completes("use ", 4, "")

	// help completes the groups and their commands, and no options.
	completes("help ce", 7, "help cert ")
	completes("help cert cr", 12, "help cert create ")
	completes("help cert create d", 18, "")
	completes("help e", 6, "")
	completes("help us", 7, "")

	// The options of a command, at any place after it, but not the value of one.
	completes("cert create d", 13, "cert create days=")
	completes("cert create web.example.com d", 29, "cert create web.example.com days=")
	completes("cert create days=3", 18, "")
	lists("ca create c", "ca-url=  csr=")
	completes("ca create ca-", 13, "ca create ca-url=")
	lists("token create ", "cert-type=")
	if strings.Contains(" "+out.String(), " type=") {
		t.Errorf("token create offers its former option type: %q", out.String())
	}

	// context set and add offer the options of every command, with or without a CA.
	completes("context set otc-v", 17, "context set otc-valid=")
	completes("context set days=1 otc-v", 24, "context set days=1 otc-valid=")
	lists("context set ", "days=", "otc-valid=", "valid=", "cert-type=")
	if strings.Contains(out.String(), "ca-dir=") {
		t.Errorf("context set offers ca-dir: %q", out.String())
	}

	caDir := newHierarchy(t)
	if err := placeCA(caDir); err != nil {
		t.Fatal(err)
	}
	completes("context use ", 12, "context use servers ")
	completes("use ", 4, "use servers ")
	if err := runText("context set otc-valid=1h"); err != nil {
		t.Fatal(err)
	}
	completes("context add otc-v", 17, "context add otc-valid=")
	completes("context delete ", 15, "context delete otc-valid ")
	completes("context delete otc-valid ", 25, "context delete otc-valid otc-valid ")
}

func TestRunConsole(t *testing.T) {
	t.TempDir()
	t.Chdir(".")
	caDir := newHierarchy(t)
	root := simpleca.RealDir(caDir)
	other := t.TempDir()
	stdin, input := os.Stdin, cli.Input
	t.Cleanup(func() { os.Stdin, cli.Input, cli.Session = stdin, input, false })
	for _, c := range []struct {
		args    []string
		env     string
		wd      string
		script  string
		want    error
		ca      string
		created bool
	}{
		{nil, "", caDir, "context use servers\ncontext list\nexit\nnosuch\n", nil, "servers", false},
		{nil, "", caDir, "context use nosuch\n", errReported, "", false},
		{nil, filepath.Join(caDir, "servers"), other, "context list\n", nil, "servers", false},
		{[]string{"--ca-dir", filepath.Join(caDir, "servers")}, "", other, "context list\n", nil, "servers", false},
		{[]string{"--ca-dir", caDir}, filepath.Join(caDir, "servers"), other, "context list\n", nil, "", false},
		{[]string{"--ca-dir", other}, caDir, caDir, "ca create \"Other CA\"\n", nil, "", true},
		{[]string{"servers"}, "", caDir, "", cli.ErrUsage, "", false},
	} {
		sessionRoot, sessionCA, sessionStart, cli.Session = "", "", "", false
		t.Setenv("SIMPLE_CA_DIR", c.env)
		script := filepath.Join(t.TempDir(), "script")
		if err := os.WriteFile(script, []byte(c.script), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(script)
		if err != nil {
			t.Fatal(err)
		}
		os.Chdir(c.wd)
		os.Stdin = f
		err = runConsole(c.args)
		f.Close()
		if !errors.Is(err, c.want) {
			t.Errorf("console %q of %q: %v, want %v", c.args, c.script, err, c.want)
			continue
		}
		if c.want != nil {
			continue
		}
		wantRoot := root
		if c.created {
			wantRoot = simpleca.RealDir(other)
		}
		if !cli.Session || sessionRoot != wantRoot || sessionCA != c.ca {
			t.Errorf("console %q with SIMPLE_CA_DIR %q: session %v, CA %q %q, want %q %q", c.args, c.env,
				cli.Session, sessionRoot, sessionCA, wantRoot, c.ca)
		}
	}

	// A session does not start on a tree whose stores this version does not read.
	if err := os.WriteFile(filepath.Join(caDir, "servers", tokens.TokensFile), []byte(`{"tokens": {}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sessionRoot, sessionCA, sessionStart, cli.Session = "", "", "", false
	if err := runConsole([]string{"--ca-dir", caDir}); err == nil || !strings.Contains(err.Error(), "has no version") {
		t.Errorf("console on a tree with a tokens-db.json without version: %v, want a refusal", err)
	}
}

func TestHistoryPath(t *testing.T) {
	t.Setenv("SIMPLE_CA_HISTORY", "/srv/history")
	if got := historyPath(); got != "/srv/history" {
		t.Errorf("historyPath of SIMPLE_CA_HISTORY: %q", got)
	}
	t.Setenv("SIMPLE_CA_HISTORY", "")
	if runtime.GOOS == "windows" {
		return
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got := historyPath(); got != filepath.Join(home, ".simple-ca_history") {
		t.Errorf("historyPath of HOME: %q", got)
	}
	t.Setenv("HOME", "")
	if got := historyPath(); got != "" {
		t.Errorf("historyPath without a home directory: %q, want none", got)
	}
	if h := loadHistory(); h.path != "" || h.Len() != 0 {
		t.Errorf("history without a home directory: %q %q, want none kept", h.path, h.entries)
	}
}

func TestHistoryWarning(t *testing.T) {
	t.Setenv("SIMPLE_CA_HISTORY", t.TempDir())
	stderr := srvCaptureStderr(t)
	h := loadHistory()
	if h.path != "" {
		t.Errorf("history path %q of a directory, want none", h.path)
	}
	h.Add("ca show")
	if h.Len() != 1 {
		t.Errorf("history %q, want the line kept in memory", h.entries)
	}
	srvWaitFor(t, stderr, "warning: history: ", "; the history of this session is not kept\n")
}
