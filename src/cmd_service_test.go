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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

// windowsHost makes the commands of service windows run on any system for the test, with the
// ProgramData directory of the fixture.
func windowsHost(t *testing.T, programData string) {
	t.Helper()
	old := onWindows
	t.Cleanup(func() { onWindows = old })
	onWindows = true
	t.Setenv("SIMPLE_CA_DIR", "")
	t.Setenv("ProgramData", programData)
}

func TestParseWindowsInstall(t *testing.T) {
	f := newLaunchdFixture(t)
	windowsHost(t, f.root)
	passwordFile := filepath.Join(f.root, "account-password")
	if err := os.WriteFile(passwordFile, []byte("account pass\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(f.root, "logs-of-serve")

	for _, c := range []struct {
		name string
		args []string
		want windowsService
	}{
		{"default", []string{"--executable", f.executable, "--ca-dir", f.caDir}, windowsService{
			Executable:     f.executable,
			ServeArguments: append([]string{"--ca-dir", f.caDir}, defaultServeArguments...),
			CRLArguments:   []string{"--all", "--ca-dir", f.caDir},
			Account:        localServiceAccount,
			EventLog:       true,
		}},
		{"everything", []string{"--executable", f.executable, "--ca-dir", f.caDir, "--account", `.\ca`, "--account-password-file", passwordFile,
			"--log", "file", "--log-dir", logs, "--key-password-file", f.passwordFile, "--", "--port", "9"}, windowsService{
			Executable: f.executable,
			ServeArguments: []string{"--ca-dir", f.caDir, "--key-password-file", f.passwordFile,
				"--log-file", filepath.Join(logs, "serve.log"), "--port", "9"},
			CRLArguments:    []string{"--all", "--ca-dir", f.caDir, "--key-password-file", f.passwordFile},
			Account:         `.\ca`,
			AccountPassword: "account pass",
		}},
	} {
		got, err := parseWindowsInstall(c.args)
		if err != nil || got.Executable != c.want.Executable || !slices.Equal(got.ServeArguments, c.want.ServeArguments) ||
			!slices.Equal(got.CRLArguments, c.want.CRLArguments) || got.Account != c.want.Account ||
			got.AccountPassword != c.want.AccountPassword || got.EventLog != c.want.EventLog {
			t.Errorf("%s: %+v, %v, want %+v", c.name, got, err, c.want)
		}
	}
	if info, err := os.Stat(logs); err != nil || !info.IsDir() {
		t.Errorf("the log directory: %v, want it made", err)
	}

	// The CA directory is $SIMPLE_CA_DIR, else ProgramData\simple-ca, and the log directory
	// ProgramData\simple-ca\logs.
	t.Setenv("SIMPLE_CA_DIR", f.caDir)
	if got, err := parseWindowsInstall([]string{"--executable", f.executable}); err != nil || got.ServeArguments[1] != f.caDir {
		t.Errorf("the CA directory of SIMPLE_CA_DIR: %v, %v", got.ServeArguments, err)
	}
	t.Setenv("SIMPLE_CA_DIR", "")
	if _, err := parseWindowsInstall([]string{"--executable", f.executable}); err == nil || !strings.Contains(err.Error(), "no CA") {
		t.Errorf("the default CA directory: %v, want no CA in %s", err, filepath.Join(f.root, "simple-ca"))
	}
	if err := os.Rename(f.caDir, filepath.Join(f.root, "simple-ca")); err != nil {
		t.Fatal(err)
	}
	if _, err := parseWindowsInstall([]string{"--executable", f.executable, "--log", "file"}); err != nil {
		t.Errorf("the default CA directory and log directory: %v", err)
	}
	if info, err := os.Stat(filepath.Join(f.root, "simple-ca", "logs")); err != nil || !info.IsDir() {
		t.Errorf("the default log directory: %v, want it made", err)
	}

	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown log", []string{"--log", "syslog"}, "--log must be eventlog or file"},
		{"log directory without a file", []string{"--log-dir", logs}, "--log-dir is for --log file"},
		{"no executable", []string{"--executable", filepath.Join(f.root, "none")}, "no such executable"},
		{"no password file", []string{"--key-password-file", filepath.Join(f.root, "none")}, "no such file"},
		{"no account password file", []string{"--account-password-file", filepath.Join(f.root, "none")}, "none"},
		{"unknown option", []string{"--nosuch"}, cli.ErrUsage.Error()},
	} {
		_, err := parseWindowsInstall(append([]string{"--executable", f.executable}, c.args...))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
	empty := filepath.Join(f.root, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseWindowsInstall([]string{"--executable", f.executable, "--account-password-file", empty}); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("an empty account password file: %v, want an error", err)
	}

	onWindows = false
	if _, err := parseWindowsInstall([]string{"--executable", f.executable}); err == nil || !strings.Contains(err.Error(), "Windows only") {
		t.Errorf("on another system: %v, want the Windows only error", err)
	}
	if err := runServiceWindowsUninstall(nil); err == nil || !strings.Contains(err.Error(), "Windows only") {
		t.Errorf("uninstall on another system: %v, want the Windows only error", err)
	}
	if err := runServiceWindowsUninstall([]string{"x"}); !errors.Is(err, cli.ErrUsage) {
		t.Errorf("uninstall with an argument: %v, want a usage error", err)
	}
}
