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
	"cmp"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// runCRLCreate runs crl create.
func runCRLCreate(args []string) error {
	fs := NewFlagSet("crl create", "",
		"Generates the CRL of the CA in --ca-dir, or with --all of its root CA and all its issuing CAs.\n"+
			"An encrypted CA key needs its password.")
	caDir, days, all := CRLFlags(fs)
	if _, _, err := ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	return MakeCRLs(*caDir, *days, *all)
}

// CRLFlags defines the flags --ca-dir, --days, --all and --key-password-file of crl create on fs.
func CRLFlags(fs *flag.FlagSet) (caDir *string, days *int, all *bool) {
	caDir, days, all = fs.String("ca-dir", "", "CA `directory`, root or issuing CA"),
		fs.Int("days", 0, "CRL validity in `days` (default: days.crl of simple-ca.json, else 30)"),
		fs.Bool("all", false, "generate the CRLs of the root CA of --ca-dir and of all its issuing CAs")
	KeyPasswordFileFlag(fs)
	return caDir, days, all
}

// MakeCRLs writes the CRL of the CA in caDir, resolved by ResolveCADir, or with all those of its
// root CA and of all its issuing CAs, going on past a CA that fails, valid for days, with 0
// days.crl of simple-ca.json, else 30; an encrypted CA key needs its password.
func MakeCRLs(caDir string, days int, all bool) error {
	dir := ResolveCADir(caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	rootDir, _, err := simpleca.LocateCA(dir)
	if err != nil {
		return err
	}
	cfg, err := simpleca.LoadConfig(rootDir)
	if err != nil {
		return err
	}
	days = cmp.Or(days, max(cfg.Days.CRL, 0), 30)
	if !all {
		if err := simpleca.ReadKeyPassword(filepath.Join(dir, "ca_key.pem")); err != nil {
			return err
		}
		if err := cert.MakeCRL(dir, days); err != nil {
			return err
		}
		cert.AuditCRL(dir, "via", "cli", "actor", simpleca.CLIActor())
		fmt.Printf("CRL written to %q\n", filepath.Join(dir, "crl.pem"))
		return nil
	}

	// Every CA is tried, also after one fails.
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return err
	}
	dirs := []string{rootDir}
	for _, e := range entries {
		sub := filepath.Join(rootDir, e.Name())
		if e.IsDir() && simpleca.FileExists(filepath.Join(sub, "ca_cert.pem")) && simpleca.FileExists(filepath.Join(sub, "ca_key.pem")) {
			dirs = append(dirs, sub)
		}
	}
	keys := make([]string, len(dirs))
	for i, d := range dirs {
		keys[i] = filepath.Join(d, "ca_key.pem")
	}
	if err := simpleca.ReadKeyPassword(keys...); err != nil {
		return err
	}
	var errs []error
	for _, d := range dirs {
		if err := cert.MakeCRL(d, days); err != nil {
			errs = append(errs, fmt.Errorf("%q: %w", d, err))
			continue
		}
		cert.AuditCRL(d, "via", "cli", "actor", simpleca.CLIActor())
		fmt.Printf("CRL written to %q\n", filepath.Join(d, "crl.pem"))
	}
	return errors.Join(errs...)
}
