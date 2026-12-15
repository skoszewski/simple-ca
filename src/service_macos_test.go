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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

// macOSHost makes the commands of service macos run on any system for the test.
func macOSHost(t *testing.T) {
	t.Helper()
	old := onMacOS
	t.Cleanup(func() { onMacOS = old })
	onMacOS = true
	t.Setenv("SIMPLE_CA_DIR", "")
}

// fakeLaunchctl replaces launchctl with a recorder of its calls, which finds the targets of loaded
// loaded, and fails the commands whose first argument is in status with that exit status.
func fakeLaunchctl(t *testing.T, loaded []string, status map[string]int) *[]string {
	t.Helper()
	old := launchctl
	t.Cleanup(func() { launchctl = old })
	var calls []string
	launchctl = func(_ bool, args ...string) (int, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "print" && !slices.Contains(loaded, args[1]) {
			return 113, nil
		}
		return status[args[0]], nil
	}
	return &calls
}

// launchdFixture is a CA directory, an executable, a password file and the directories of the
// agents and of the logs, in a temporary directory.
type launchdFixture struct {
	root, caDir, executable, passwordFile, dest, logDir string
}

func newLaunchdFixture(t *testing.T) launchdFixture {
	t.Helper()
	root := simpleca.RealDir(t.TempDir())
	f := launchdFixture{root: root, caDir: filepath.Join(root, "ca"), executable: filepath.Join(root, "bin", "simple-ca"),
		passwordFile: filepath.Join(root, "key-password"), dest: filepath.Join(root, "agents"), logDir: filepath.Join(root, "logs")}
	if runtime.GOOS == "windows" {
		f.executable += ".exe"
	}
	for path, mode := range map[string]os.FileMode{f.executable: 0o755, f.passwordFile: 0o600, filepath.Join(f.caDir, "ca_cert.pem"): 0o644} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// args returns the options of service macos install of the fixture, with extra.
func (f launchdFixture) args(extra ...string) []string {
	return append([]string{"--executable", f.executable, "--ca-dir", f.caDir, "--dest", f.dest, "--log-dir", f.logDir}, extra...)
}

func TestServiceMacOSInstall(t *testing.T) {
	macOSHost(t)
	for _, c := range []struct {
		name  string
		extra []string
		files [2]string
	}{
		{"default", nil, [2]string{"serve-default.plist", "crl-default.plist"}},
		{"custom", []string{"--key-password-file", "KEY", "--", "--address", "127.0.0.1", "--port", "8443", "--webui", "--request-log"},
			[2]string{"serve-custom.plist", "crl-custom.plist"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newLaunchdFixture(t)
			extra := slices.Clone(c.extra)
			for i := range extra {
				if extra[i] == "KEY" {
					extra[i] = f.passwordFile
				}
			}
			if err := runServiceMacOSInstall(f.args(extra...)); err != nil {
				t.Fatal(err)
			}
			for i, label := range []string{"pl.waw.koszewscy.simple-ca", "pl.waw.koszewscy.simple-ca-crl"} {
				got, err := os.ReadFile(filepath.Join(f.dest, label+".plist"))
				if err != nil {
					t.Fatal(err)
				}
				want, err := os.ReadFile(filepath.Join("testdata", "launchd", c.files[i]))
				if err != nil {
					t.Fatal(err)
				}
				text := string(got)
				for _, r := range [][2]string{{f.passwordFile, "/Users/test/simple-ca-key-password"},
					{f.logDir, "/Users/test/Library/Logs/simple-ca"}, {f.caDir, "/Users/test/Library/Application Support/simple-ca"},
					{f.executable, "/usr/local/bin/simple-ca"}} {
					text = strings.ReplaceAll(text, r[0], r[1])
				}
				if text != string(want) {
					t.Errorf("%s:\n%s\nwant testdata/launchd/%s:\n%s", label, text, c.files[i], want)
				}
				if info, err := os.Stat(filepath.Join(f.dest, label+".plist")); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
					t.Errorf("%s: %v, mode %v, want 0644", label, err, info)
				}
			}
			if info, err := os.Stat(f.logDir); err != nil || !info.IsDir() {
				t.Errorf("the log directory: %v, want it made", err)
			}
		})
	}
}

func TestServiceMacOSInstallEscapes(t *testing.T) {
	macOSHost(t)
	f := newLaunchdFixture(t)
	if err := runServiceMacOSInstall(f.args("--", "--site", "a&b<c>")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(f.dest, "pl.waw.koszewscy.simple-ca.plist"))
	if err != nil || !strings.Contains(string(got), "<string>a&amp;b&lt;c&gt;</string>") {
		t.Errorf("the serve plist: %v\n%s\nwant the argument escaped", err, got)
	}
}

func TestServiceMacOSInstallRefusals(t *testing.T) {
	macOSHost(t)
	f := newLaunchdFixture(t)
	for _, c := range []struct {
		name  string
		args  []string
		macOS bool
		want  string
	}{
		{"other system", f.args(), false, "macOS only"},
		{"no CA", append(f.args(), "--ca-dir", filepath.Join(f.root, "none")), true, "no CA"},
		{"no executable", append(f.args(), "--executable", filepath.Join(f.root, "none")), true, "no such executable"},
		{"no password file", f.args("--key-password-file", filepath.Join(f.root, "none")), true, "no such file"},
		{"unknown option", f.args("--nosuch"), true, "invalid command line"},
	} {
		onMacOS = c.macOS
		err := runServiceMacOSInstall(c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) && !errors.Is(err, cli.ErrUsage) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
		if _, err := os.Stat(f.dest); err == nil {
			t.Errorf("%s: wrote %s, want nothing written", c.name, f.dest)
		}
	}
}

func TestServiceMacOSLoad(t *testing.T) {
	macOSHost(t)
	f := newLaunchdFixture(t)
	if err := runServiceMacOSLoad("load", true, []string{"--dest", f.dest}); err == nil || !strings.Contains(err.Error(), "run simple-ca service macos install first") {
		t.Errorf("load before install: %v, want the error to install first", err)
	}
	if err := runServiceMacOSInstall(f.args()); err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serve, crl := domain+"/pl.waw.koszewscy.simple-ca", domain+"/pl.waw.koszewscy.simple-ca-crl"
	servePlist := filepath.Join(f.dest, "pl.waw.koszewscy.simple-ca.plist")
	crlPlist := filepath.Join(f.dest, "pl.waw.koszewscy.simple-ca-crl.plist")

	// An agent loaded already is unloaded first; the agents named are the agents loaded.
	calls := fakeLaunchctl(t, []string{serve}, nil)
	if err := runServiceMacOSLoad("load", true, []string{"--dest", f.dest}); err != nil {
		t.Fatal(err)
	}
	want := []string{"print " + serve, "bootout " + serve, "bootstrap " + domain + " " + servePlist,
		"print " + crl, "bootstrap " + domain + " " + crlPlist}
	if !slices.Equal(*calls, want) {
		t.Errorf("load: %q, want %q", *calls, want)
	}
	calls = fakeLaunchctl(t, []string{serve, crl}, nil)
	if err := runServiceMacOSLoad("unload", false, []string{"--dest", f.dest, "crl", "crl"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"print " + crl, "bootout " + crl}; !slices.Equal(*calls, want) {
		t.Errorf("unload crl: %q, want %q", *calls, want)
	}
	if err := runServiceMacOSLoad("load", true, []string{"--dest", f.dest, "other"}); err == nil || !strings.Contains(err.Error(), `"other" is not serve or crl`) {
		t.Errorf("load other: %v, want the error of an unknown agent", err)
	}

	// A launchctl that fails ends the command.
	fakeLaunchctl(t, []string{serve}, map[string]int{"bootout": 5})
	if err := runServiceMacOSLoad("load", true, []string{"--dest", f.dest, "serve"}); err == nil || !strings.Contains(err.Error(), "exit status 5") {
		t.Errorf("load with a failing bootout: %v, want its exit status", err)
	}
	fakeLaunchctl(t, nil, map[string]int{"bootstrap": 7})
	if err := runServiceMacOSLoad("load", true, []string{"--dest", f.dest, "serve"}); err == nil || !strings.Contains(err.Error(), "exit status 7") {
		t.Errorf("load with a failing bootstrap: %v, want its exit status", err)
	}
}

func TestServiceMacOSUninstall(t *testing.T) {
	macOSHost(t)
	f := newLaunchdFixture(t)
	if err := runServiceMacOSInstall(f.args()); err != nil {
		t.Fatal(err)
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	calls := fakeLaunchctl(t, []string{domain + "/pl.waw.koszewscy.simple-ca"}, nil)
	for range 2 {
		if err := runServiceMacOSUninstall([]string{"--dest", f.dest}); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(f.dest); err != nil || len(entries) != 0 {
		t.Errorf("the agent directory after uninstall: %v, %v, want it empty", entries, err)
	}
	if !slices.Contains(*calls, "bootout "+domain+"/pl.waw.koszewscy.simple-ca") {
		t.Errorf("uninstall: %q, want the serve agent unloaded", *calls)
	}
	if _, err := os.Stat(f.logDir); err != nil {
		t.Errorf("the log directory after uninstall: %v, want it kept", err)
	}
}
