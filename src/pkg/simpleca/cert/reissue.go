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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

var (
	oidBasicConstraints      = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidAuthorityKeyID        = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLDistributionPoints = asn1.ObjectIdentifier{2, 5, 29, 31}
	oidAuthorityInfoAccess   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
)

// RecreateCA signs a new certificate for the CA in caDir, the root CA or an issuing CA, with the
// key it has, and returns it without writing anything. The subject, the subject key identifier,
// the key usages and the other extensions of the current certificate are kept; the serial number
// is new, the validity starts now, and the authority key identifier is that of the signer.
//
// The certificate is valid for days, or with days of zero, for an issuing CA only, as long as the
// root CA. pathLen is its path length, that of the current certificate when negative. baseURL,
// unless empty, gives the AIA and CRL Distribution Point URLs of an issuing CA; without it they
// are kept. A certificate that a CA signed by caDir would no longer fit, by its path length, or
// that would end before a certificate caDir has issued is an error.
func RecreateCA(caDir string, days, pathLen int, baseURL string) (*x509.Certificate, error) {
	rootDir, issuingCA, err := simpleca.LocateCA(caDir)
	if err != nil {
		return nil, err
	}
	if err := simpleca.CheckOperable(caDir); err != nil {
		return nil, err
	}
	if days < 0 || (days == 0 && issuingCA == "") {
		return nil, errors.New("--days must be a positive integer")
	}
	if baseURL != "" {
		if baseURL, err = weburl.Server(baseURL, false); err != nil {
			return nil, fmt.Errorf("--ca-url: %w", err)
		}
	}
	old, err := simpleca.LoadCert(filepath.Join(caDir, "ca_cert.pem"))
	if err != nil {
		return nil, err
	}
	keyPath := filepath.Join(caDir, "ca_key.pem")
	if !simpleca.FileExists(keyPath) {
		return nil, fmt.Errorf("%q has no ca_key.pem, which --recreate signs with", caDir)
	}
	key, err := simpleca.LoadKey(keyPath)
	if err != nil {
		return nil, err
	}
	pub, ok := old.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		return nil, fmt.Errorf("the key in %q is not that of the CA certificate", keyPath)
	}
	if !old.IsCA {
		return nil, fmt.Errorf("the certificate in %q is not a CA certificate", caDir)
	}

	var rootCert *x509.Certificate
	signer := key
	if issuingCA != "" {
		if rootCert, err = simpleca.LoadCert(filepath.Join(rootDir, "ca_cert.pem")); err != nil {
			return nil, err
		}
		if err := old.CheckSignatureFrom(rootCert); err != nil {
			return nil, fmt.Errorf("the CA in %q is not signed by the root CA in %q: %w", caDir, rootDir, err)
		}
		if signer, err = simpleca.LoadKey(filepath.Join(rootDir, "ca_key.pem")); err != nil {
			return nil, err
		}
	}

	switch {
	case pathLen < 0:
		pathLen = old.MaxPathLen
		if pathLen == 0 && !old.MaxPathLenZero {
			pathLen = -1
		}
	case issuingCA == "" && pathLen != 1 && pathLen != 2:
		return nil, fmt.Errorf("--path-length %d of a root CA must be 1 or 2", pathLen)
	case issuingCA != "" && pathLen > 1:
		return nil, fmt.Errorf("--path-length %d of an issuing CA must be 0 or 1", pathLen)
	}
	if rootCert != nil && rootCert.MaxPathLen >= 0 && pathLen >= rootCert.MaxPathLen {
		return nil, fmt.Errorf("--path-length %d of an issuing CA needs a root CA of path length %d; "+
			"that of the root CA in %q is %d", pathLen, pathLen+1, rootDir, rootCert.MaxPathLen)
	}

	now := time.Now().UTC().Truncate(time.Second)
	notAfter := now.AddDate(0, 0, days)
	if rootCert != nil {
		if days == 0 {
			if notAfter = rootCert.NotAfter; !now.Before(notAfter) {
				return nil, fmt.Errorf("the root CA certificate in %q has expired", rootDir)
			}
		} else if err := CheckValidity(rootCert, now, days); err != nil {
			return nil, err
		}
	}

	// The certificates the CA has issued, and the CA certificates it has signed.
	db, err := LoadDatabase(caDir)
	if err != nil {
		return nil, err
	}
	var signed []*x509.Certificate
	revoked := map[string]bool{}
	for _, r := range db.Certificates {
		status := r.StatusAt(now)
		if status != "valid" {
			revoked[r.Serial] = status == "revoked"
			continue
		}
		if r.Expires.After(notAfter) {
			return nil, fmt.Errorf("the validity ends %s, before the certificate %s the CA has issued, which ends %s",
				notAfter.Local().Format(DisplayTimeFormat), r.Serial, r.Expires.Local().Format(DisplayTimeFormat))
		}
		crt, err := simpleca.LoadCert(filepath.Join(caDir, NewCertsDir, r.Serial+".pem"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		signed = append(signed, crt)
	}
	dirs, err := simpleca.FS.ReadDir(rootDir)
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		path := filepath.Join(rootDir, d.Name(), "ca_cert.pem")
		if !d.IsDir() || !simpleca.FileExists(path) {
			continue
		}
		crt, err := simpleca.LoadCert(path)
		if err != nil {
			return nil, err
		}
		if !revoked[SerialHex(crt.SerialNumber)] && now.Before(crt.NotAfter) {
			signed = append(signed, crt)
		}
	}
	for _, crt := range signed {
		if !crt.IsCA || bytes.Equal(crt.Raw, old.Raw) || crt.CheckSignatureFrom(old) != nil {
			continue
		}
		name := NameString(crt.Subject)
		if pathLen >= 0 && (crt.MaxPathLen < 0 || crt.MaxPathLen >= pathLen) {
			return nil, fmt.Errorf("path length %d is too short for the CA certificate %s of %s, of path length %d",
				pathLen, SerialHex(crt.SerialNumber), name, crt.MaxPathLen)
		}
		if crt.NotAfter.After(notAfter) {
			return nil, fmt.Errorf("the validity ends %s, before the CA certificate of %s, which ends %s",
				notAfter.Local().Format(DisplayTimeFormat), name, crt.NotAfter.Local().Format(DisplayTimeFormat))
		}
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	newURLs := baseURL != "" && issuingCA != ""
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            old.RawSubject,
		SubjectKeyId:          old.SubjectKeyId,
		NotBefore:             now,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathLen == 0,
		KeyUsage:              old.KeyUsage,
		ExtraExtensions: slices.DeleteFunc(slices.Clone(old.Extensions), func(e pkix.Extension) bool {
			return e.Id.Equal(oidBasicConstraints) || e.Id.Equal(oidAuthorityKeyID) ||
				(newURLs && (e.Id.Equal(oidAuthorityInfoAccess) || e.Id.Equal(oidCRLDistributionPoints)))
		}),
	}
	if newURLs {
		tmpl.IssuingCertificateURL = []string{baseURL + "/ca_cert.crt"}
		tmpl.CRLDistributionPoints = []string{baseURL + "/crl.crl"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, cmp.Or(rootCert, tmpl), key.Public(), signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// SignCACSR signs a certificate of the external CA name, a directory of the root CA of signerDir,
// for the key of the certificate signing request csrData with the CA in signerDir, and returns it
// without writing anything. The subject is the CN alone: cn, or the CN of the request when cn is
// empty. pathLen is 0 when negative, and days of zero is the validity of the signer.
//
// A directory of name holding a key or a DatabaseFile is an error, and so is one holding a
// certificate, unless force.
func SignCACSR(signerDir, name, cn string, csrData []byte, days, pathLen int, force bool) (*x509.Certificate, error) {
	if err := CheckCAName(name); err != nil {
		return nil, err
	}
	rootDir, _, err := simpleca.LocateCA(signerDir)
	if err != nil {
		return nil, err
	}
	csr, err := ParseCSR(csrData)
	if err != nil {
		return nil, err
	}
	cn = strings.TrimSpace(cmp.Or(cn, csr.Subject.CommonName))
	switch {
	case cn == "":
		return nil, errors.New("the request has no CN; give CA_NAME, the name of the CA")
	case strings.ContainsFunc(cn, unicode.IsControl):
		return nil, errors.New("the CA name holds a control character")
	}
	dir := filepath.Join(rootDir, name)
	for _, file := range caFiles {
		path := filepath.Join(dir, file)
		_, err := simpleca.FS.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return nil, err
		case file == "ca_key.pem" || file == DatabaseFile:
			return nil, fmt.Errorf("%q holds a CA with a key or a database, which --csr never writes over", dir)
		case !force:
			return nil, fmt.Errorf("%q already exists; --force replaces the certificate of the external CA", path)
		}
	}
	return IssueCA(signerDir, cn, days, max(pathLen, 0), csr.PublicKey)
}

// InstallCACert makes crt, a certificate the CA in signerDir signed, the certificate of the CA in
// caDir, the same directory for a root CA. It records a certificate of another CA in DatabaseFile of
// the signer, keeps a copy of the certificate it replaces, as backupCA does, writes the CRL of a
// CA with a key or else ca_cert.crt, and rebuilds ca_bundle.pem.
func InstallCACert(caDir, signerDir string, crt *x509.Certificate) error {
	rootDir, _, err := simpleca.LocateCA(signerDir)
	if err != nil {
		return err
	}
	cfg, err := simpleca.LoadConfig(rootDir)
	if err != nil {
		return err
	}
	target, err := filepath.Abs(caDir)
	if err != nil {
		return err
	}
	signer, err := filepath.Abs(signerDir)
	if err != nil {
		return err
	}
	if err := simpleca.FS.MkdirAll(target, simpleca.DirMode()); err != nil {
		return err
	}
	certPath := filepath.Join(target, "ca_cert.pem")
	// A new certificate file gets the mode of that of the signer, and a new ca_cert.crt that of
	// the certificate file.
	perm := os.FileMode(0o644)
	if info, err := simpleca.FS.Stat(filepath.Join(signer, "ca_cert.pem")); err == nil {
		perm = info.Mode().Perm()
	}
	// The handle of ca_cert.pem holds its lock while the certificate is recorded and replaced.
	certFile, err := simpleca.FS.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if target != signer {
		if err := recordIssued(signer, crt, ""); err != nil {
			return errors.Join(err, certFile.Discard())
		}
	}
	if err := backupCA(target, "ca_cert.pem"); err != nil {
		return errors.Join(err, certFile.Discard())
	}
	if err := commit(certFile, certPEM(crt.Raw)); err != nil {
		return err
	}
	if simpleca.FileExists(filepath.Join(target, "ca_key.pem")) {
		if err := MakeCRL(target, cmp.Or(max(cfg.Days.CRL, 0), 30)); err != nil {
			return err
		}
		fmt.Printf("CRL written to %q\n", filepath.Join(target, "crl.pem"))
	} else {
		if info, err := simpleca.FS.Stat(certPath); err == nil {
			perm = info.Mode().Perm()
		}
		if err := simpleca.FS.WriteFile(filepath.Join(target, "ca_cert.crt"), crt.Raw, perm); err != nil {
			return err
		}
	}
	fmt.Printf("CA certificate written to %q\n", certPath)
	return rebuildCABundle(rootDir)
}
