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
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/keytype"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// caOptions are the options of ca create, as parsed, with the names of those given.
type caOptions struct {
	dir, name, issuingCA, baseURL, keyType, csr string
	days, pathLen                               int
	force, yes                                  bool
	given                                       map[string]bool
}

// runCACreate runs ca create.
func runCACreate(args []string) error {
	fs := NewFlagSet("ca create", "CA_NAME",
		"Creates the root CA CA_NAME in --ca-dir, or with --issuing-ca an issuing CA in its subdirectory,\n"+
			"signed by the root CA. It stops when a file it would create exists.\n\n"+
			"With --recreate, signs a new certificate for the CA of --ca-dir or --issuing-ca with its key.\n"+
			"With --csr, signs the certificate of an external CA, which keeps its key, with the CA of --ca-dir, in\n"+
			"the directory --issuing-ca of the root CA. CA_NAME is optional with both. An encrypted CA key\n"+
			"needs its passphrase.")
	var o caOptions
	fs.IntVar(&o.days, "days", 3650, "validity period in `days`; an issuing CA is valid as long as its signer by default")
	fs.StringVar(&o.issuingCA, "issuing-ca", "", "directory `name` of the issuing CA")
	fs.StringVar(&o.baseURL, "ca-url", "", "`URL` of serve for the AIA and CRL distribution point extensions, scheme and host\n"+
		"only, such as http://pki.example.com")
	caDir := fs.String("ca-dir", "", "`directory` of the root CA; with --csr of the signing CA, with --recreate of the CA")
	fs.StringVar(&o.keyType, "key-type", "", "`type` of the CA key: rsa (RSA 4096, RS256 tokens), ec (ECDSA P-256, ES256 tokens)\n"+
		"or mldsa65 (ML-DSA-65) (default: rsa for a root CA, the type of the root CA key for an issuing CA)")
	fs.IntVar(&o.pathLen, "path-length", 0, "path `length` of the CA certificate: 1 or 2 for the root CA, 1 by default; 0 or 1 for\n"+
		"an issuing CA, 0 by default, 1 only under a CA of path length 2; --recreate keeps it by default")
	recreate := fs.Bool("recreate", false, "sign a new certificate for the existing CA with the key it has")
	fs.StringVar(&o.csr, "csr", "", "sign the CA certificate of the certificate signing request in this `file`")
	fs.BoolVar(&o.force, "force", false, "replace an existing CA with one of a new key, keeping copies of its files; with\n"+
		"--csr, replace the certificate of an external CA")
	fs.BoolVar(&o.yes, "yes", false, "with --recreate or --csr, sign without asking")
	encryptKey := fs.Bool("encrypt-key", false, "encrypt the root CA key; without a passphrase, generate one and write it to the missing\n"+
		"file of SIMPLE_CA_KEY_PASSWORD_FILE, else print it on stderr")
	rest, given, err := ParseArgs(fs, args, 0, 1)
	if err != nil {
		return err
	}
	o.dir, o.given = ResolveCADir(*caDir), given
	if len(rest) == 1 {
		o.name = rest[0]
	}
	if !given["path-length"] {
		o.pathLen = -1
	}
	switch {
	case *recreate && o.csr != "":
		return errors.New("--recreate and --csr are not given together")
	case *recreate && o.force:
		return errors.New("--recreate keeps the key, which --force replaces; give one of them")
	case o.yes && !*recreate && o.csr == "":
		return errors.New("--yes needs --recreate or --csr")
	case o.csr != "" && o.issuingCA == "":
		return errors.New("--csr needs --issuing-ca, the directory of the new CA")
	case o.csr != "" && o.baseURL != "":
		return errors.New("--csr takes no --ca-url; the URLs are those of the signing CA")
	case *encryptKey && (o.issuingCA != "" || *recreate || o.csr != ""):
		return errors.New("--encrypt-key is for a new root CA; it takes no --issuing-ca, --recreate or --csr")
	case *recreate:
		return recreateCA(o)
	case o.csr != "":
		return signCA(o)
	case len(rest) == 0:
		fmt.Fprintf(fs.Output(), "%s: wrong number of arguments\n", fs.Name())
		fs.Usage()
		return ErrUsage
	}

	target := filepath.Join(o.dir, o.issuingCA)
	if o.issuingCA != "" {
		if err := simpleca.ReadKeyPassphrase(filepath.Join(o.dir, "ca_key.pem")); err != nil {
			return err
		}
	}
	// Without SIMPLE_CA_KEY_PASSWORD or an existing passphrase file, --encrypt-key makes the passphrase.
	file := os.Getenv("SIMPLE_CA_KEY_PASSWORD_FILE")
	_, statErr := os.Stat(file)
	if *encryptKey && os.Getenv("SIMPLE_CA_KEY_PASSWORD") == "" && (file == "" || statErr != nil) {
		pass, err := simpleca.NewPassword(24)
		if err != nil {
			return err
		}
		if file != "" {
			if err := simpleca.WritePassword(file, pass); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "Passphrase for private keys written to %q\n", file)
		} else {
			fmt.Fprintf(os.Stderr, "Passphrase for private keys: %s\n", pass)
		}
		simpleca.SetKeyPassphrase(pass)
	}
	cfg, err := simpleca.LoadConfig(o.dir)
	if err != nil {
		return err
	}
	switch {
	case !given["days"] && cfg.Days.CA > 0:
		o.days = cfg.Days.CA
	case !given["days"] && o.issuingCA != "":
		o.days = 0
	}
	if err := cert.CreateCA(o.dir, o.name, o.days, o.issuingCA, o.baseURL, o.keyType, o.pathLen, o.force); err != nil {
		return err
	}
	crt, err := simpleca.LoadCert(filepath.Join(target, "ca_cert.pem"))
	if err != nil {
		return err
	}
	simpleca.Audit(target, "ca.create", "subject", o.name, "days", validDays(crt), "key_type", keytype.Of(crt.PublicKey),
		"path_length", crt.MaxPathLen, "serial", cert.SerialHex(crt.SerialNumber), "via", "cli", "actor", simpleca.CLIActor())
	return nil
}

// recreateCA runs ca create --recreate.
func recreateCA(o caOptions) error {
	target := filepath.Join(o.dir, o.issuingCA)
	rootDir, id, err := simpleca.LocateCA(target)
	if err != nil {
		return err
	}
	if err := simpleca.CheckOperable(target); err != nil {
		return err
	}
	old, err := simpleca.LoadCert(filepath.Join(target, "ca_cert.pem"))
	if err != nil {
		return err
	}
	if o.name != "" && o.name != old.Subject.CommonName {
		return fmt.Errorf("--recreate keeps the subject; the CN of the CA is %q, not %q", old.Subject.CommonName, o.name)
	}
	if err := checkKeyType(o, old); err != nil {
		return err
	}
	if err := simpleca.ReadKeyPassphrase(filepath.Join(target, "ca_key.pem"), filepath.Join(rootDir, "ca_key.pem")); err != nil {
		return err
	}
	cfg, err := simpleca.LoadConfig(rootDir)
	if err != nil {
		return err
	}
	switch {
	case !o.given["days"] && cfg.Days.CA > 0:
		o.days = cfg.Days.CA
	case !o.given["days"] && id != "":
		o.days = 0
	}
	if o.baseURL != "" {
		if o.baseURL, err = weburl.Server(o.baseURL, false); err != nil {
			return fmt.Errorf("--ca-url: %w", err)
		}
	}
	crt, err := cert.RecreateCA(target, o.days, o.pathLen, o.baseURL)
	if err != nil {
		return err
	}
	if err := confirmCert(fmt.Sprintf("The new certificate of the CA in %q:", target), crt, o.yes, Input); err != nil {
		return err
	}
	if o.baseURL != "" {
		err := simpleca.UpdateConfig(rootDir, func(c *simpleca.Config) error {
			c.CAPublishBaseURL = o.baseURL
			return nil
		})
		if err != nil {
			return err
		}
	}
	if err := cert.InstallCACert(target, rootDir, crt); err != nil {
		return err
	}
	simpleca.Audit(target, "ca.recreate", "subject", old.Subject.CommonName, "serial", cert.SerialHex(crt.SerialNumber),
		"previous_serial", cert.SerialHex(old.SerialNumber), "days", validDays(crt), "path_length", crt.MaxPathLen,
		"via", "cli", "actor", simpleca.CLIActor())
	return nil
}

// signCA runs ca create --csr.
func signCA(o caOptions) error {
	rootDir, signerID, err := simpleca.LocateCA(o.dir)
	if err != nil {
		return err
	}
	if err := simpleca.ReadKeyPassphrase(filepath.Join(o.dir, "ca_key.pem")); err != nil {
		return err
	}
	cfg, err := simpleca.LoadConfig(rootDir)
	if err != nil {
		return err
	}
	switch {
	case !o.given["days"] && cfg.Days.CA > 0:
		o.days = cfg.Days.CA
	case !o.given["days"]:
		o.days = 0
	}
	data, err := os.ReadFile(o.csr)
	if err != nil {
		return err
	}
	crt, err := cert.SignCACSR(o.dir, o.issuingCA, o.name, data, o.days, o.pathLen, o.force)
	if err != nil {
		return err
	}
	if err := checkKeyType(o, crt); err != nil {
		return err
	}
	if err := confirmCert(fmt.Sprintf("The CA certificate for %q:", o.csr), crt, o.yes, Input); err != nil {
		return err
	}
	target := filepath.Join(rootDir, o.issuingCA)
	if err := cert.InstallCACert(target, o.dir, crt); err != nil {
		return err
	}
	cert.AuditIssued(o.dir, crt, "ca", "via", "cli", "actor", simpleca.CLIActor())
	simpleca.Audit(target, "ca.create", "subject", crt.Subject.CommonName, "days", validDays(crt),
		"key_type", keytype.Of(crt.PublicKey), "path_length", crt.MaxPathLen,
		"serial", cert.SerialHex(crt.SerialNumber), "signer", signerID, "via", "cli", "actor", simpleca.CLIActor())
	return nil
}

// checkKeyType returns an error when --key-type was given and is not the type of the key of crt.
func checkKeyType(o caOptions, crt *x509.Certificate) error {
	if o.given["key-type"] && o.keyType != keytype.Of(crt.PublicKey) {
		return fmt.Errorf("--key-type %q is not the type of the key, %s", o.keyType, cert.KeyOf(crt))
	}
	return nil
}

// validDays returns the whole days of the validity of crt.
func validDays(crt *x509.Certificate) int {
	return int(crt.NotAfter.Sub(crt.NotBefore).Hours() / 24)
}

// runCAShow runs ca show.
func runCAShow(args []string) error {
	fs := NewFlagSet("ca show", "", "Shows the CA in --ca-dir, its certificate counts and its CRL.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	if _, _, err := ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	return cert.ShowInfo(os.Stdout, ResolveCADir(*caDir))
}
