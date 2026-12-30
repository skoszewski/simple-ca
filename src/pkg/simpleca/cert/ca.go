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

package cert

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/keytype"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// rebuildCABundle writes ca_bundle.pem containing the root CA cert followed by
// all issuing CA certs found in immediate subdirectories.
func rebuildCABundle(caDir string) error {
	var bundle []byte

	rootPath := filepath.Join(caDir, "ca_cert.pem")
	if simpleca.FileExists(rootPath) {
		data, err := simpleca.FS.ReadFile(rootPath)
		if err != nil {
			return err
		}
		bundle = append(bundle, data...)
	}

	entries, _ := simpleca.FS.ReadDir(caDir)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		subCert := filepath.Join(caDir, e.Name(), "ca_cert.pem")
		if !simpleca.FileExists(subCert) {
			continue
		}
		data, err := simpleca.FS.ReadFile(subCert)
		if err != nil {
			return err
		}
		bundle = append(bundle, data...)
	}

	return simpleca.FS.WriteFile(filepath.Join(caDir, "ca_bundle.pem"), bundle, 0o644)
}

// caFiles are the files of a CA directory that CreateCA creates.
var caFiles = []string{"ca_cert.pem", "ca_key.pem", "ca_cert.crt", DatabaseFile, CRLDatabaseFile,
	"crl.pem", "crl.crl"}

// BackupCertRE matches the name of the copy of a replaced CA certificate, SERIAL-ca_cert.pem.
var BackupCertRE = regexp.MustCompile(`^[0-9A-F]{14,}-ca_cert\.pem$`)

// backupCA copies each of the files names that the CA directory dir holds to PREFIX-NAME in dir,
// with the mode of the file and, when the account may give them, the owner and group of dir.
// PREFIX is the serial number of the certificate in ca_cert.pem, or the time in UTC,
// YYYYMMDDHHMMSS, when there is none to read. A copy of other contents is never overwritten.
func backupCA(dir string, names ...string) error {
	prefix := time.Now().UTC().Format("20060102150405")
	if crt, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem")); err == nil {
		prefix = SerialHex(crt.SerialNumber)
		// A serial number of fewer than 14 digits is padded with leading zeros to 14 digits.
		for len(prefix) < 14 {
			prefix = "0" + prefix
		}
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		data, err := simpleca.FS.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		info, err := simpleca.FS.Stat(path)
		if err != nil {
			return err
		}
		backup := filepath.Join(dir, prefix+"-"+name)
		f, err := simpleca.FS.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
		if errors.Is(err, os.ErrExist) {
			if old, rerr := simpleca.FS.ReadFile(backup); rerr == nil && bytes.Equal(old, data) {
				continue
			}
			return fmt.Errorf("the backup %q exists with other contents", backup)
		}
		if err != nil {
			return err
		}
		if err := commit(f, data); err != nil {
			return err
		}
		fmt.Printf("%q copied to %q\n", path, backup)
	}
	return nil
}

// MakeCA creates a CA as CreateCA does, with the default path length and without force.
func MakeCA(caDir, caName string, days int, issuingCA, baseURL, keyType string) error {
	return CreateCA(caDir, caName, days, issuingCA, baseURL, keyType, -1, false)
}

// CheckCAName returns an error when name cannot name the directory of an issuing CA.
func CheckCAName(name string) error {
	switch {
	case !simpleca.KebabCaseRE.MatchString(name):
		return fmt.Errorf("issuing CA name %q is not a kebab-case name, such as servers or lab-servers", name)
	case slices.Contains(ReservedNames, name):
		return fmt.Errorf("issuing CA name %q is taken by the pages that serve shows at /%s/", name, name)
	case name == NewCertsDir:
		return fmt.Errorf("issuing CA name %q is taken by the folder of the issued certificates", name)
	}
	return nil
}

// CreateCA creates the root CA in caDir, or with issuingCA, a kebab-case name, an issuing CA in
// caDir/issuingCA signed by the root CA in caDir, with a key of keyType, one of keytype.Types, its
// database and an empty first CRL valid for days.crl of simple-ca.json, 30 days without it. An issuing CA
// with days of zero is valid as long as its root CA. An empty keyType is rsa for a root CA and the
// key type of the root CA for an issuing CA.
//
// pathLen is the path length of the CA certificate, its default when negative: 1 or 2 for the
// root CA, 1 by default, and 0 or 1 for an issuing CA, 0 by default, 1 only under a root CA of
// path length 2.
//
// CreateCA writes nothing when a file it would create exists, unless force, with which it replaces
// the files and keeps copies of those of the earlier CA, as backupCA does.
func CreateCA(caDir, caName string, days int, issuingCA, baseURL, keyType string, pathLen int, force bool) error {
	if days < 1 && (days != 0 || issuingCA == "") {
		return errors.New("--days must be a positive integer")
	}
	switch {
	case pathLen < 0 && issuingCA == "":
		pathLen = 1
	case pathLen < 0:
		pathLen = 0
	case issuingCA == "" && pathLen != 1 && pathLen != 2:
		return fmt.Errorf("--path-length %d of a root CA must be 1 or 2", pathLen)
	case issuingCA != "" && pathLen > 1:
		return fmt.Errorf("--path-length %d of an issuing CA must be 0 or 1", pathLen)
	}
	if keyType != "" && !slices.Contains(keytype.Types, keyType) {
		return keytype.Error("--key-type", keyType)
	}
	if !DirExists(caDir) {
		return fmt.Errorf("CA directory %q does not exist", caDir)
	}
	if caName == "" {
		return errors.New("CA name is required")
	}
	if issuingCA != "" {
		if err := CheckCAName(issuingCA); err != nil {
			return err
		}
	}
	if baseURL != "" {
		srv, err := weburl.Server(baseURL, false)
		if err != nil {
			return fmt.Errorf("--ca-url: %w", err)
		}
		baseURL = srv
	}
	// An external CA is not replaced, also with force.
	for _, dir := range []string{caDir, filepath.Join(caDir, issuingCA)} {
		if err := simpleca.CheckOperable(dir); err != nil {
			return err
		}
	}
	if simpleca.FileExists(filepath.Join(caDir, "ca_cert.pem")) {
		rootDir, name, err := simpleca.LocateCA(caDir)
		if err != nil {
			return err
		}
		if name != "" {
			return fmt.Errorf("%q holds the issuing CA %q; run ca create with --ca-dir of its root CA, %q",
				caDir, name, rootDir)
		}
	}

	rootCertPath := filepath.Join(caDir, "ca_cert.pem")
	rootKeyPath := filepath.Join(caDir, "ca_key.pem")
	if issuingCA != "" && (!simpleca.FileExists(rootCertPath) || !simpleca.FileExists(rootKeyPath)) {
		return fmt.Errorf("cannot create issuing CA %q without existing root CA. "+
			"Please create the root CA first", caName)
	}

	dir := filepath.Join(caDir, issuingCA)
	if !force {
		files := slices.Clone(caFiles)
		if issuingCA == "" {
			files = append(files, "ca_bundle.pem")
		}
		for _, file := range files {
			path := filepath.Join(dir, file)
			switch _, err := os.Lstat(path); {
			case err == nil:
				return fmt.Errorf("%q already exists; --force replaces the CA with one of a new key", path)
			case !errors.Is(err, os.ErrNotExist):
				return err
			}
		}
	}

	cfg, err := simpleca.LoadConfig(caDir)
	if err != nil {
		return err
	}
	storeURL := baseURL != ""
	if storeURL {
		cfg.CAPublishBaseURL = baseURL
	}
	baseURL = cfg.CAPublishBaseURL
	crlDays := cmp.Or(max(cfg.Days.CRL, 0), 30)

	// The root CA signs an issuing CA, whose path length and validity it limits.
	var rootCert *x509.Certificate
	now := time.Now().UTC()
	notAfter := now.AddDate(0, 0, days)
	if issuingCA != "" {
		if rootCert, err = simpleca.LoadCert(rootCertPath); err != nil {
			return err
		}
		if pathLen >= rootCert.MaxPathLen && rootCert.MaxPathLen >= 0 {
			return fmt.Errorf("--path-length %d of an issuing CA needs a root CA of path length %d; "+
				"that of the root CA in %q is %d", pathLen, pathLen+1, caDir, rootCert.MaxPathLen)
		}
		if days == 0 {
			notAfter = rootCert.NotAfter
		} else if err := CheckValidity(rootCert, now, days); err != nil {
			return err
		}
		keyType = cmp.Or(keyType, keytype.Of(rootCert.PublicKey))
		fmt.Printf("Generating issuing CA certificate %q and key...\n", caName)
	} else {
		keyType = cmp.Or(keyType, "rsa")
		fmt.Printf("Generating root CA certificate %q and key...\n", caName)
	}

	key, err := keytype.New(keyType)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caName},
		NotBefore:             now,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathLen == 0,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	parent, signer := tmpl, key
	if issuingCA != "" {
		parent = rootCert
		if signer, err = simpleca.LoadKey(rootKeyPath); err != nil {
			return err
		}
		if baseURL != "" {
			tmpl.IssuingCertificateURL = []string{baseURL + "/ca_cert.crt"}
			tmpl.CRLDistributionPoints = []string{baseURL + "/crl.crl"}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		return err
	}

	keyData, err := encodeKey(key)
	if err != nil {
		return err
	}
	if storeURL {
		err := simpleca.UpdateConfig(caDir, func(c *simpleca.Config) error {
			c.CAPublishBaseURL = baseURL
			return nil
		})
		if err != nil {
			return err
		}
	}
	if issuingCA != "" {
		if err := simpleca.FS.MkdirAll(dir, simpleca.DirMode()); err != nil {
			return err
		}
	}
	// The handle of ca_key.pem holds its lock while the CA files are replaced.
	keyFile, err := openKey(filepath.Join(dir, "ca_key.pem"), !force)
	if err != nil {
		return err
	}
	if force {
		if err := backupCA(dir, "ca_cert.pem", "ca_key.pem", DatabaseFile, CRLDatabaseFile, "crl.pem"); err != nil {
			return errors.Join(err, keyFile.Discard())
		}
	}
	if err := writeCert(der, filepath.Join(dir, "ca_cert.pem")); err != nil {
		return errors.Join(err, keyFile.Discard())
	}
	if err := commit(keyFile, keyData); err != nil {
		return err
	}
	if err := initCADatabase(dir); err != nil {
		return err
	}
	if issuingCA != "" {
		issued, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if err := recordIssued(caDir, issued, ""); err != nil {
			return err
		}
	}
	if err := MakeCRL(dir, crlDays); err != nil {
		return err
	}
	fmt.Printf("CRL written to %q\n", filepath.Join(dir, "crl.pem"))
	return rebuildCABundle(caDir)
}

// ReservedNames are the issuing CA names that the pages of serve take as their paths, and docs.
var ReservedNames = []string{"help", "docs", "tokens", "certificates", "audit", "secrets", "downloads", "apt", "dnf"}
