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

package client

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// writeFile writes data to name in dir and returns its path.
func writeFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadEnvFile(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "app.env", "# settings\n\nA=1\n  # indented comment\nB_2=x=y\r\nEMPTY=\nSPACED= v \n")
	values, err := ReadEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "1", "B_2": "x=y", "EMPTY": "", "SPACED": " v "}
	if !maps.Equal(values, want) {
		t.Errorf("ReadEnvFile = %q, want %q", values, want)
	}
	for _, tc := range []struct{ name, data, message string }{
		{"no =", "A=1\nB\n", ":2: the line is not KEY=VALUE"},
		{"empty key", "=1\n", `:1: "" is not the name of an environment variable`},
		{"key with a space", "A B=1\n", `:1: "A B" is not the name of an environment variable`},
		{"key starting with a digit", "1A=1\n", `"1A" is not the name`},
		{"key given twice", "A=1\nA=2\n", ":2: A is given twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, dir, "bad.env", tc.data)
			if _, err := ReadEnvFile(path); err == nil || !strings.Contains(err.Error(), tc.message) ||
				!strings.HasPrefix(err.Error(), path) {
				t.Errorf("error %v, want one with the path and %q", err, tc.message)
			}
		})
	}
	if _, err := ReadEnvFile(filepath.Join(dir, "missing.env")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ReadEnvFile of a missing file: %v, want os.ErrNotExist", err)
	}
}

func TestReadConfigKeys(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "app.env", `SIMPLE_CA_URL=https://pki.example.com
SIMPLE_CA_TOKEN=api-token
SIMPLE_CA_PROVIDER=provider
SIMPLE_CA_SERVICE_ACCOUNT=ca@project.iam.gserviceaccount.com
SIMPLE_CA_GOOGLE_SCOPE=google-scope
SIMPLE_CA_TENANT_ID=tenant
SIMPLE_CA_CLIENT_ID=app-id
SIMPLE_CA_SCOPE=entra-scope
`)
	s, got, err := ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Errorf("path %q, want %q", got, path)
	}
	want := Settings{CAURL: "https://pki.example.com", Token: "api-token", Provider: "provider",
		ServiceAccount: "ca@project.iam.gserviceaccount.com", GoogleScope: "google-scope",
		TenantID: "tenant", ClientID: "app-id", Scope: "entra-scope"}
	if s != want {
		t.Errorf("settings %+v, want %+v", s, want)
	}
}

func TestReadConfigTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "app.env", "SIMPLE_CA_TOKEN_FILE=secrets/token\n")
	s, _, err := ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "secrets", "token"); s.TokenFile != want {
		t.Errorf("relative SIMPLE_CA_TOKEN_FILE %q, want %q", s.TokenFile, want)
	}
	abs := filepath.Join(t.TempDir(), "token")
	path = writeFile(t, dir, "abs.env", "SIMPLE_CA_TOKEN_FILE="+abs+"\n")
	if s, _, err = ReadConfig(path); err != nil {
		t.Fatal(err)
	}
	if s.TokenFile != abs {
		t.Errorf("absolute SIMPLE_CA_TOKEN_FILE %q, want %q", s.TokenFile, abs)
	}
}

func TestReadConfigRefused(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ name, data, message string }{
		{"unknown key", "SIMPLE_CA_URL=https://pki.example.com\nSIMPLE_CA_DIR=x\n", "unknown setting SIMPLE_CA_DIR"},
		{"JSON", `{"ca_url": "x"}`, "the line is not KEY=VALUE"},
		{"both token settings", "SIMPLE_CA_TOKEN=a\nSIMPLE_CA_TOKEN_FILE=b\n", "give SIMPLE_CA_TOKEN or SIMPLE_CA_TOKEN_FILE, not both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, dir, "app.env", tc.data)
			_, got, err := ReadConfig(path)
			if err == nil || !strings.Contains(err.Error(), tc.message) || !strings.Contains(err.Error(), path) && !strings.Contains(err.Error(), strconv.Quote(path)) {
				t.Errorf("error %v, want one with %q and the path", err, tc.message)
			}
			if got != "" {
				t.Errorf("path %q returned with an error", got)
			}
		})
	}
}

func TestReadConfigMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.env")
	s, got, err := ReadConfig(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error %v, want os.ErrNotExist", err)
	}
	if got != "" || s != (Settings{}) {
		t.Errorf("ReadConfig = %+v, %q with an error", s, got)
	}
}

func TestReadConfigDefault(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	s, got, err := ReadConfig("")
	if err != nil || got != "" || s != (Settings{}) {
		t.Errorf("without request-token.env: ReadConfig = %+v, %q, %v, want nothing", s, got, err)
	}
	writeFile(t, dir, DefaultConfig, "SIMPLE_CA_URL=https://pki.example.com\nSIMPLE_CA_TOKEN_FILE=token\n")
	s, got, err = ReadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if got != DefaultConfig {
		t.Errorf("path %q, want %q", got, DefaultConfig)
	}
	if s.CAURL != "https://pki.example.com" || s.TokenFile != "token" {
		t.Errorf("settings %+v", s)
	}
	writeFile(t, dir, DefaultConfig, "UNKNOWN=1\n")
	if _, _, err = ReadConfig(""); err == nil {
		t.Error("an unknown key of request-token.env is not refused")
	}
}

func TestEnvFile(t *testing.T) {
	if b, err := (Settings{}).EnvFile(); err != nil || len(b) != 0 {
		t.Errorf("EnvFile of no settings: %q, %v, want nothing", b, err)
	}
	s := Settings{
		CAURL:          "https://pki.example.com",
		TokenFile:      filepath.Join(t.TempDir(), "token"),
		Provider:       "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/q",
		ServiceAccount: "ca@project.iam.gserviceaccount.com",
		GoogleScope:    DefaultGoogleScope,
		TenantID:       "tenant",
		ClientID:       "app-id",
		Scope:          DefaultEntraScope,
	}
	b, err := s.EnvFile()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for line := range strings.Lines(string(b)) {
		name, _, _ := strings.Cut(line, "=")
		names = append(names, name)
	}
	want := []string{"SIMPLE_CA_URL", "SIMPLE_CA_TOKEN_FILE", "SIMPLE_CA_PROVIDER", "SIMPLE_CA_SERVICE_ACCOUNT",
		"SIMPLE_CA_GOOGLE_SCOPE", "SIMPLE_CA_TENANT_ID", "SIMPLE_CA_CLIENT_ID", "SIMPLE_CA_SCOPE"}
	if !slices.Equal(names, want) {
		t.Errorf("names %v, want %v", names, want)
	}
	path := writeFile(t, t.TempDir(), "app.env", string(b))
	read, _, err := ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(read, s) {
		t.Errorf("settings read back %+v, want %+v", read, s)
	}
	if _, err := (Settings{Scope: "a\nSIMPLE_CA_URL=x"}).EnvFile(); err == nil || !strings.Contains(err.Error(), "SIMPLE_CA_SCOPE holds a line break") {
		t.Errorf("EnvFile of a line break: %v, want an error", err)
	}
	if f := (&Settings{}).Field("SIMPLE_CA_DIR"); f != nil {
		t.Error("Field of an unknown name is not nil")
	}
}

func TestCheckFile(t *testing.T) {
	dir := t.TempDir()
	if err := CheckFile(filepath.Join(dir, "missing.pem"), false); err != nil {
		t.Errorf("CheckFile of a missing file: %v, want nil", err)
	}
	path := writeFile(t, dir, "cert.pem", "old")
	if err := CheckFile(path, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("CheckFile of an existing file: %v, want it refused", err)
	}
	if err := CheckFile(path, true); err != nil {
		t.Errorf("CheckFile of an existing file with force: %v, want nil", err)
	}
	if err := CheckFile(dir, true); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("CheckFile of a directory: %v, want it refused", err)
	}
	missing := filepath.Join(dir, "missing", "cert.pem")
	if err := CheckFile(missing, true); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("CheckFile in a missing directory: %v, want ErrNotExist", err)
	}
}
