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

package cli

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

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// setProgram sets Program and UsageLines for the test and restores them after it.
func setProgram(t *testing.T, program string, lines []string) {
	t.Helper()
	oldProgram, oldLines := Program, UsageLines
	t.Cleanup(func() { Program, UsageLines = oldProgram, oldLines })
	Program, UsageLines = program, lines
}

func TestRun(t *testing.T) {
	var ran string
	var got []string
	command := func(name string) func([]string) error {
		return func(args []string) error {
			ran, got = name, args
			return nil
		}
	}
	commands := []Command{
		{Name: "grp", Summary: "A group.", Sub: []Command{{Name: "cmd", Summary: "A command.", Run: command("grp cmd")}}},
		{Name: "solo", Summary: "A command outside a group.", Run: command("solo")},
		{Name: "outer", Summary: "A group of groups.", Sub: []Command{
			{Name: "inner", Summary: "A group in a group.", Sub: []Command{{Name: "leaf", Summary: "A command.", Run: command("outer inner leaf")}}},
		}},
	}
	for _, c := range []struct {
		args []string
		want error
		ran  string
		got  []string
	}{
		{nil, ErrUsage, "", nil},
		{[]string{"nosuch"}, ErrUsage, "", nil},
		{[]string{"grp"}, ErrUsage, "", nil},
		{[]string{"grp", "nosuch"}, ErrUsage, "", nil},
		{[]string{"-h"}, nil, "", nil},
		{[]string{"grp", "--help"}, nil, "", nil},
		{[]string{"grp", "cmd", "a", "b"}, nil, "grp cmd", []string{"a", "b"}},
		{[]string{"solo", "--x"}, nil, "solo", []string{"--x"}},
		{[]string{"outer"}, ErrUsage, "", nil},
		{[]string{"outer", "inner"}, ErrUsage, "", nil},
		{[]string{"outer", "inner", "nosuch"}, ErrUsage, "", nil},
		{[]string{"outer", "inner", "--help"}, nil, "", nil},
		{[]string{"outer", "inner", "leaf", "a"}, nil, "outer inner leaf", []string{"a"}},
	} {
		ran, got = "", nil
		if err := Run(commands, c.args); !errors.Is(err, c.want) || ran != c.ran || !slices.Equal(got, c.got) {
			t.Errorf("Run %q: %v, ran %q with %q, want %v, %q with %q", c.args, err, ran, got, c.want, c.ran, c.got)
		}
	}

	// The groups of CertGroups alone have no token or serve.
	for _, args := range [][]string{{"token", "list"}, {"serve"}, {"audit", "list"}} {
		if err := Run(CertGroups(), args); !errors.Is(err, ErrUsage) {
			t.Errorf("Run %q with CertGroups: %v, want ErrUsage", args, err)
		}
	}
}

func TestPrintUsage(t *testing.T) {
	setProgram(t, "other-ca", nil)
	var b bytes.Buffer
	PrintUsage(&b, CertGroups(), nil)
	usage := b.String()
	if !strings.HasPrefix(usage, "Usage: other-ca GROUP COMMAND [options] [ARGS]\n       other-ca password [options]\n\n") ||
		strings.Contains(usage, "simple-ca") {
		t.Errorf("usage:\n%s\nwant the name other-ca alone", usage)
	}
	var listed []string
	_, list, _ := strings.Cut(usage, "Commands:\n")
	list, _, _ = strings.Cut(list, "\n\n")
	for _, line := range strings.Split(list, "\n") {
		listed = append(listed, strings.Fields(line)[0])
	}
	if !slices.Equal(listed, []string{"ca", "cert", "crl", "key", "password"}) {
		t.Errorf("the usage lists %v, want the groups of CertGroups, ca, cert, crl and key, and password", listed)
	}

	// The usage lines of the program follow the synopsis, and a group lists its commands.
	setProgram(t, "other-ca", []string{"other-ca --extra"})
	b.Reset()
	PrintUsage(&b, CertGroups(), nil)
	if !strings.HasPrefix(b.String(), "Usage: other-ca GROUP COMMAND [options] [ARGS]\n       other-ca password [options]\n       other-ca --extra\n\n") {
		t.Errorf("usage with UsageLines:\n%s", b.String())
	}
	// A group inside a group is listed under its path.
	nested := Command{Name: "outer inner", Summary: "A group in a group.", Sub: []Command{{Name: "leaf", Summary: "A command."}}}
	b.Reset()
	PrintUsage(&b, nil, &nested)
	if !strings.HasPrefix(b.String(), "Usage: other-ca outer inner COMMAND [options] [ARGS]\n") || !strings.Contains(b.String(), "  leaf ") {
		t.Errorf("usage of a group in a group:\n%s", b.String())
	}
	groups := CertGroups()
	b.Reset()
	PrintUsage(&b, groups, &groups[0])
	if !strings.HasPrefix(b.String(), "Usage: other-ca ca COMMAND [options] [ARGS]\n") ||
		!strings.Contains(b.String(), "  create ") || !strings.Contains(b.String(), "  show ") ||
		strings.Contains(b.String(), "--extra") {
		t.Errorf("usage of the group ca:\n%s", b.String())
	}
}

func TestResolveCADir(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	oldSession := SessionCADir
	t.Cleanup(func() { SessionCADir = oldSession })
	session := ""
	SessionCADir = func() string { return session }

	t.Setenv("SIMPLE_CA_DIR", "")
	if got, want := ResolveCADir(""), cwd; got != want {
		resolved, _ := filepath.EvalSymlinks(got)
		if wantResolved, _ := filepath.EvalSymlinks(want); resolved != wantResolved {
			t.Errorf("ResolveCADir without a value: %q, want the working directory %q", got, want)
		}
	}
	abs := func(p string) string {
		a, _ := filepath.Abs(filepath.FromSlash(p))
		return a
	}
	envDir, sessionDir, flagDir := abs("/env/ca"), abs("/session/ca"), abs("/flag/ca")
	t.Setenv("SIMPLE_CA_DIR", envDir)
	if got := ResolveCADir(""); got != envDir {
		t.Errorf("ResolveCADir with SIMPLE_CA_DIR: %q, want %s", got, envDir)
	}
	session = sessionDir
	if got := ResolveCADir(""); got != sessionDir {
		t.Errorf("ResolveCADir in a session: %q, want %s", got, sessionDir)
	}
	if got := ResolveCADir(flagDir); got != flagDir {
		t.Errorf("ResolveCADir with --ca-dir: %q, want %s", got, flagDir)
	}
	SessionCADir = nil
	if got := ResolveCADir(""); got != envDir {
		t.Errorf("ResolveCADir without sessions: %q, want %s", got, envDir)
	}

	// A CA directory that is a symbolic link, or is reached through one, is resolved first.
	if runtime.GOOS == "windows" {
		return
	}
	links := t.TempDir()
	if err := os.Mkdir(filepath.Join(cwd, "servers"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cwd, filepath.Join(links, "ca")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(links, "ca"), filepath.Join(links, "ca", "servers"), "servers"} {
		want := filepath.Join(cwd, strings.TrimPrefix(strings.TrimPrefix(dir, filepath.Join(links, "ca")), string(filepath.Separator)))
		if dir == "servers" {
			want = filepath.Join(cwd, "servers")
		}
		if got := ResolveCADir(dir); got != want {
			t.Errorf("ResolveCADir(%s): %q, want %q", dir, got, want)
		}
		t.Setenv("SIMPLE_CA_DIR", dir)
		if got := ResolveCADir(""); got != want {
			t.Errorf("ResolveCADir with SIMPLE_CA_DIR=%s: %q, want %q", dir, got, want)
		}
	}
}

func TestDescribe(t *testing.T) {
	fs := NewFlagSet("test", "", "test")
	fs.String("ca-dir", "", "")
	fs.Int("days", 1, "")
	var described *flag.FlagSet
	describe = func(set *flag.FlagSet) { described = set }
	_, _, err := ParseArgs(fs, []string{"--bogus"}, 5, 5)
	describe = nil
	if !errors.Is(err, ErrDescribed) || described != fs {
		t.Errorf("ParseArgs while describing: %v, %v, want ErrDescribed and the flag set", err, described)
	}
	c := Command{Name: "test", Run: func(args []string) error { _, _, err := ParseArgs(fs, args, 0, 0); return err }}
	if names, err := OptionNames(c); err != nil || !slices.Equal(names, []string{"days"}) || describe != nil {
		t.Errorf("OptionNames: %q, %v, want days alone", names, err)
	}
	if _, err := OptionNames(Command{Name: "other", Run: func([]string) error { return nil }}); err == nil {
		t.Error("OptionNames of a command without ParseArgs succeeded, want an error")
	}
}

func TestParseArgs(t *testing.T) {
	caDir := t.TempDir()
	if err := cert.MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("MakeCA: %v", err)
	}
	if err := cert.MakeCA(caDir, "Servers CA", 0, "servers", "", "rsa"); err != nil {
		t.Fatalf("MakeCA servers: %v", err)
	}
	err := simpleca.UpdateConfig(caDir, func(cfg *simpleca.Config) error {
		cfg.SetContextValues("", map[string][]string{"days": {"30"}, "name": {"root"}})
		cfg.SetContextValues("servers", map[string][]string{"days": {"7"}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// newSet returns a flag set with --ca-dir, --days and --name.
	newSet := func() (*flag.FlagSet, *int, *string) {
		fs := NewFlagSet("test", "[ARG]", "A test command.")
		fs.SetOutput(io.Discard)
		fs.String("ca-dir", "", "")
		return fs, fs.Int("days", 1, ""), fs.String("name", "", "")
	}

	fs, days, name := newSet()
	args, given, err := ParseArgs(fs, []string{"--ca-dir", caDir, "arg"}, 0, 1)
	if err != nil || *days != 30 || *name != "root" || !slices.Equal(args, []string{"arg"}) || !given["days"] || !given["name"] {
		t.Errorf("ParseArgs of the root CA: %v, days %d, name %q, args %q, given %v, want the context values", err, *days, *name, args, given)
	}
	fs, days, _ = newSet()
	if _, _, err := ParseArgs(fs, []string{"--ca-dir", caDir, "--days", "90"}, 0, 1); err != nil || *days != 90 {
		t.Errorf("ParseArgs with --days: %v, days %d, want the value given", err, *days)
	}
	fs, days, name = newSet()
	if _, _, err := ParseArgs(fs, []string{"--ca-dir", filepath.Join(caDir, "servers")}, 0, 1); err != nil || *days != 7 || *name != "" {
		t.Errorf("ParseArgs of the issuing CA: %v, days %d, name %q, want its context alone", err, *days, *name)
	}
	fs, days, _ = newSet()
	if _, _, err := ParseArgs(fs, []string{"--ca-dir", t.TempDir()}, 0, 1); err != nil || *days != 1 {
		t.Errorf("ParseArgs outside a CA: %v, days %d, want the default", err, *days)
	}

	// The number of arguments, an unknown option and -h are checked.
	for _, c := range []struct {
		args []string
		want error
	}{
		{[]string{"--ca-dir", caDir, "a", "b"}, ErrUsage},
		{[]string{"--nosuch"}, ErrUsage},
		{[]string{"-h"}, flag.ErrHelp},
	} {
		fs, _, _ := newSet()
		if _, _, err := ParseArgs(fs, c.args, 0, 1); !errors.Is(err, c.want) {
			t.Errorf("ParseArgs %q: %v, want %v", c.args, err, c.want)
		}
	}

	// In a session, the options are --NAME=VALUE before --, the CA is the session's, and ca-dir
	// is refused.
	oldSession := SessionCADir
	t.Cleanup(func() { SessionCADir, Session = oldSession, false })
	SessionCADir, Session = func() string { return caDir }, true
	fs, days, name = newSet()
	args, given, err = ParseArgs(fs, []string{"--days=90", "--", "--days=1"}, 0, 1)
	if err != nil || *days != 90 || *name != "root" || !slices.Equal(args, []string{"--days=1"}) || !given["days"] {
		t.Errorf("ParseArgs in a session: %v, days %d, name %q, args %q, given %v", err, *days, *name, args, given)
	}
	// A want of nil is an error other than ErrUsage.
	for _, c := range []struct {
		args []string
		want error
	}{
		{[]string{"--", "a", "b"}, ErrUsage},
		{[]string{"--nosuch=1", "--"}, ErrUsage},
		{[]string{"-h"}, flag.ErrHelp},
		{[]string{"--ca-dir=" + caDir, "--"}, nil},
		{[]string{"--days=x", "--"}, nil},
	} {
		fs, _, _ := newSet()
		_, _, err := ParseArgs(fs, c.args, 0, 1)
		if c.want == nil && (err == nil || errors.Is(err, ErrUsage)) || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("ParseArgs in a session %q: %v, want %v", c.args, err, c.want)
		}
	}
	var b bytes.Buffer
	fs, _, _ = newSet()
	fs.SetOutput(&b)
	fs.Usage()
	if usage := b.String(); !strings.HasPrefix(usage, "Usage: test [NAME=VALUE...] [ARG]\n") ||
		!strings.Contains(usage, "  days=int\n") || strings.Contains(usage, "ca-dir") {
		t.Errorf("usage in a session:\n%s", usage)
	}
}
