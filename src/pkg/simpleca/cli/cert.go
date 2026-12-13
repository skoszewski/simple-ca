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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// runCertCreate runs cert create.
func runCertCreate(args []string) error {
	fs := NewFlagSet("cert create", "CN|EMAIL [EMAIL|CN] [SAN ...]",
		"Creates a key and a certificate of the --type type signed by the CA in --ca-dir.\n"+
			"An encrypted CA key needs its passphrase.")
	certDir := fs.String("cert-dir", "", "output `directory` (default: the CA directory)")
	caDir := fs.String("ca-dir", "", "`directory` of the signing CA, root or issuing CA")
	certType := fs.String("type", "server", "certificate `type`: server, user, none or a type of simple-ca.json")
	days := fs.Int("days", 365, "validity period in `days`")
	keyType := fs.String("key-type", "", "`type` of the certificate key: rsa (RSA 4096), ec (ECDSA P-256), without\n"+
		"keyEncipherment, or mldsa65 (ML-DSA-65), with signing key usages only (default: the type of the CA key)")
	ekus, kus := usageFlags(fs)
	rest, given, err := ParseArgs(fs, args, 1, -1)
	if err != nil {
		return err
	}
	dir := ResolveCADir(*caDir)
	if err := simpleca.ReadKeyPassphrase(filepath.Join(dir, "ca_key.pem")); err != nil {
		return err
	}
	cfg, err := simpleca.LoadRootConfig(dir)
	if err != nil {
		return err
	}
	if !given["days"] && cfg.Days.Cert > 0 {
		*days = cfg.Days.Cert
	}
	if *certDir != "" {
		*certDir = simpleca.RealDir(*certDir)
	}
	crt, err := cert.MakeCert(rest[0], rest[1:], dir, *certDir, *certType, *days, *ekus, *kus, *keyType)
	if err != nil {
		return err
	}
	out := cmp.Or(*certDir, dir)
	cert.AuditIssued(dir, crt, *certType, "via", "cli", "actor", simpleca.CLIActor())
	fmt.Printf("The %s certificate and its key, written to %q:\n\n", *certType, out)
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	cert.WriteCertFields(tw, crt, time.Now())
	return tw.Flush()
}

// runCertSign runs cert sign.
func runCertSign(args []string) error {
	fs := NewFlagSet("cert sign", "CSR_FILE",
		"Signs the certificate signing request in CSR_FILE, PEM or DER, with the CA in --ca-dir; it\n"+
			"shows the certificate and signs it after you answer y. An encrypted CA key needs its passphrase.")
	certDir := fs.String("cert-dir", "", "output `directory` (default: the CA directory)")
	caDir := fs.String("ca-dir", "", "`directory` of the signing CA, root or issuing CA")
	certType := fs.String("type", "server", "certificate `type`: server, user, none or a type of simple-ca.json")
	days := fs.Int("days", 365, "validity period in `days`")
	force := fs.Bool("force", false, "sign without asking")
	ekus, kus := usageFlags(fs)
	rest, given, err := ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	dir := ResolveCADir(*caDir)
	if err := simpleca.ReadKeyPassphrase(filepath.Join(dir, "ca_key.pem")); err != nil {
		return err
	}
	cfg, err := simpleca.LoadRootConfig(dir)
	if err != nil {
		return err
	}
	if !given["days"] && cfg.Days.Cert > 0 {
		*days = cfg.Days.Cert
	}
	if *certDir != "" {
		*certDir = simpleca.RealDir(*certDir)
	}
	crt, err := signCSR(rest[0], dir, *certDir, *certType, *days, *ekus, *kus, *force, Input)
	if crt != nil {
		cert.AuditIssued(dir, crt, *certType, "via", "cli", "actor", simpleca.CLIActor())
	}
	return err
}

// runCertPFX runs cert pfx.
func runCertPFX(args []string) error {
	fs := NewFlagSet("cert pfx", "CERT",
		"Creates a PKCS#12 (PFX) bundle of the leaf certificate CERT, its key and the chain of the CA in\n"+
			"--ca-dir. An encrypted certificate key needs its passphrase.\n"+certSelection)
	caDir := fs.String("ca-dir", "", "`directory` of the CA that signed the certificate")
	password := fs.String("password", "", "PFX `password` (default: changeit)")
	force := fs.Bool("force", false, "overwrite the PFX file when it exists")
	rest, _, err := ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	dir := ResolveCADir(*caDir)
	path, err := cert.FindCert(dir, rest[0])
	if err != nil {
		return err
	}
	// The PFX file is written beside the certificate, in its resolved directory.
	path = filepath.Join(simpleca.RealDir(filepath.Dir(path)), filepath.Base(path))
	keyPath := strings.TrimSuffix(path, "_cert.pem") + "_key.pem"
	if !strings.HasSuffix(path, "_cert.pem") || !simpleca.FileExists(keyPath) {
		return fmt.Errorf("the certificate %q has no NAME_key.pem beside its NAME_cert.pem", path)
	}
	if err := simpleca.ReadKeyPassphrase(keyPath); err != nil {
		return err
	}
	if err := cert.MakePFX(path, dir, *password, *force); err != nil {
		return err
	}
	simpleca.Audit(dir, "cert.pfx", "file", path, "via", "cli", "actor", simpleca.CLIActor())
	return nil
}

// certSelection describes the CERT argument of the cert commands that select an issued certificate.
const certSelection = "CERT is a certificate file, a file name in --ca-dir, the NAME of NAME_cert.pem in --ca-dir,\n" +
	"or the serial number of a certificate the CA issued."

// runCertRevoke runs cert revoke.
func runCertRevoke(args []string) error {
	fs := NewFlagSet("cert revoke", "CERT", "Revokes the certificate CERT the CA in --ca-dir issued.\n"+certSelection)
	caDir := fs.String("ca-dir", "", "`directory` of the CA that signed the certificate")
	reason := fs.String("reason", "", "revocation `reason`: unspecified, keyCompromise, CACompromise, affiliationChanged,\n"+
		"superseded or cessationOfOperation (default: none)")
	rest, _, err := ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	dir := ResolveCADir(*caDir)
	path, err := cert.FindCert(dir, rest[0])
	if err != nil {
		return err
	}
	return cert.RevokeCert(path, dir, *reason)
}

// runCertList runs cert list.
func runCertList(args []string) error {
	fs := NewFlagSet("cert list", "", "Lists the certificates the CA in --ca-dir issued; without a status option, all of them.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	valid := fs.Bool("valid", false, "list the valid certificates")
	revoked := fs.Bool("revoked", false, "list the revoked certificates")
	expired := fs.Bool("expired", false, "list the expired certificates")
	_, _, err := ParseArgs(fs, args, 0, 0)
	if err != nil {
		return err
	}
	dir := ResolveCADir(*caDir)
	var statuses []string
	if *valid {
		statuses = append(statuses, "valid")
	}
	if *revoked {
		statuses = append(statuses, "revoked")
	}
	if *expired {
		statuses = append(statuses, "expired")
	}
	return cert.ListCerts(os.Stdout, dir, statuses)
}

// runCertShow runs cert show.
func runCertShow(args []string) error {
	fs := NewFlagSet("cert show", "CERT", "Shows the certificates in CERT, a PEM or DER file.\n"+certSelection)
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	rest, _, err := ParseArgs(fs, args, 1, 1)
	if err != nil {
		return err
	}
	path, err := cert.FindCert(ResolveCADir(*caDir), rest[0])
	if err != nil {
		return err
	}
	return cert.ShowCert(os.Stdout, path)
}
