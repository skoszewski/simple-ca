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
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-storage"
	"github.com/skoszewski/simple-storage/records"
)

// CRLDatabaseFile is the record of the CRLs a CA made.
const CRLDatabaseFile = "crl-db.json"

// CRLReasons are the revocation reasons of DatabaseFile with their reason codes of RFC 5280; cert
// revoke takes the first six.
var CRLReasons = []struct {
	Name string
	Code int
}{
	{"unspecified", 0},
	{"keyCompromise", 1},
	{"CACompromise", 2},
	{"affiliationChanged", 3},
	{"superseded", 4},
	{"cessationOfOperation", 5},
	{"certificateHold", 6},
	{"removeFromCRL", 8},
}

// ReasonCode returns the reason code of the reason name of CRLReasons, and 0 for no reason.
func ReasonCode(name string) (int, error) {
	if name == "" {
		return 0, nil
	}
	for _, r := range CRLReasons {
		if r.Name == name {
			return r.Code, nil
		}
	}
	return 0, fmt.Errorf("unknown revocation reason %q", name)
}

// CRLRecord is a CRL of CRLDatabaseFile: its number, its thisUpdate and nextUpdate, UTC in whole
// seconds, and the number of its entries.
type CRLRecord struct {
	Number     *big.Int  `json:"number"`
	Issued     time.Time `json:"issued"`
	NextUpdate time.Time `json:"next_update"`
	Revoked    int       `json:"revoked"`
}

// CRLDatabase is the content of CRLDatabaseFile: the CRLs of a CA in the order they were made.
type CRLDatabase struct {
	CRLs []*CRLRecord `json:"crls"`
}

// Next returns the number of the next CRL: the highest number of db plus one, or 1.
func (db *CRLDatabase) Next() *big.Int {
	next := big.NewInt(1)
	for _, c := range db.CRLs {
		if c.Number.Cmp(next) >= 0 {
			next = new(big.Int).Add(c.Number, big.NewInt(1))
		}
	}
	return next
}

// NewCRLRecord returns the record of crl.
func NewCRLRecord(crl *x509.RevocationList) *CRLRecord {
	return &CRLRecord{
		Number:     new(big.Int).Set(crl.Number),
		Issued:     crl.ThisUpdate.UTC().Truncate(time.Second),
		NextUpdate: crl.NextUpdate.UTC().Truncate(time.Second),
		Revoked:    len(crl.RevokedCertificateEntries),
	}
}

// LoadCRLDatabase reads CRLDatabaseFile of the CA directory dir, or returns an empty database
// when it does not exist.
func LoadCRLDatabase(dir string) (*CRLDatabase, error) {
	if !DirExists(dir) {
		return &CRLDatabase{CRLs: []*CRLRecord{}}, nil
	}
	r, err := openRecords(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	path := filepath.Join(dir, CRLDatabaseFile)
	list, err := r.crls.List()
	if err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	db := &CRLDatabase{CRLs: list}
	if err := db.check(); err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	return db, nil
}

// CheckCRLDatabase reads CRLDatabaseFile of the CA directory dir, refusing members it does not
// know, and validates it as LoadCRLDatabase does; no file is no error.
func CheckCRLDatabase(dir string) error {
	var db CRLDatabase
	if err := decodeStrict(filepath.Join(dir, CRLDatabaseFile), &db); err != nil {
		return err
	}
	if err := db.check(); err != nil {
		return fmt.Errorf("%q: %w", filepath.Join(dir, CRLDatabaseFile), err)
	}
	return nil
}

// check validates the numbers of db.
func (db *CRLDatabase) check() error {
	if db.CRLs == nil {
		db.CRLs = []*CRLRecord{}
	}
	for i, c := range db.CRLs {
		if c == nil || c.Number == nil || c.Number.Sign() < 0 {
			return fmt.Errorf("CRL %d has no valid number", i+1)
		}
	}
	return nil
}

// WriteCRLDatabase replaces the CRLs of CRLDatabaseFile of the CA directory dir with those of db,
// under the lock of the file.
func WriteCRLDatabase(dir string, db *CRLDatabase) error {
	r, err := openRecords(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.crls.Update(func([]*CRLRecord) ([]*CRLRecord, error) {
		return append([]*CRLRecord{}, db.CRLs...), nil
	})
}

// MakeCRL writes crl.pem of the CA in caDir, listing the certificates its DatabaseFile marks as
// revoked, with the next number of its CRLDatabaseFile, to which it adds the CRL first, and the
// DER files crl.crl and ca_cert.crt of the CRL and the CA certificate. One CRL of a CA is made at
// a time, under the lock of crl.pem, which is replaced last; a DER file that is a link to a PEM
// file takes the place of the link.
func MakeCRL(caDir string, days int) error {
	if days < 1 {
		return errors.New("the validity in days must be a positive integer")
	}

	if err := simpleca.CheckOperable(caDir); err != nil {
		return err
	}

	signingDir := caDir
	caCertPath := filepath.Join(signingDir, "ca_cert.pem")
	caKeyPath := filepath.Join(signingDir, "ca_key.pem")
	if !simpleca.FileExists(caCertPath) || !simpleca.FileExists(caKeyPath) {
		return fmt.Errorf("CA certificate or key not found in %q", signingDir)
	}
	caCert, err := simpleca.LoadCert(caCertPath)
	if err != nil {
		return err
	}
	if len(caCert.SubjectKeyId) == 0 {
		return fmt.Errorf("CA certificate %q has no subject key identifier", caCertPath)
	}
	caKey, err := simpleca.LoadKey(caKeyPath)
	if err != nil {
		return err
	}
	// A symbolic link at a DER file stops the CRL before the databases change.
	for _, name := range []string{"crl.crl", "ca_cert.crt"} {
		if _, err := simpleca.FS.Stat(filepath.Join(signingDir, name)); errors.Is(err, storage.ErrSymlink) {
			return err
		}
	}
	crlPath := filepath.Join(signingDir, "crl.pem")
	crlFile, err := simpleca.FS.OpenFile(crlPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	db, err := LoadDatabase(signingDir)
	if err != nil {
		return errors.Join(err, crlFile.Discard())
	}
	var revoked []x509.RevocationListEntry
	for _, r := range db.Certificates {
		if r.Status != "revoked" {
			continue
		}
		serial, _ := new(big.Int).SetString(r.Serial, 16)
		code, _ := ReasonCode(r.Reason)
		revoked = append(revoked, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: r.Revoked, ReasonCode: code})
	}

	r, err := openRecords(signingDir)
	if err != nil {
		return errors.Join(err, crlFile.Discard())
	}
	defer r.Close()
	// The CRL is recorded before it is written.
	now := time.Now().UTC().Truncate(time.Second)
	var der []byte
	err = r.crls.Update(func(list []*CRLRecord) ([]*CRLRecord, error) {
		crls := &CRLDatabase{CRLs: list}
		if err := crls.check(); err != nil {
			return nil, fmt.Errorf("%q: %w", filepath.Join(signingDir, CRLDatabaseFile), err)
		}
		template := &x509.RevocationList{
			Number:                    crls.Next(),
			ThisUpdate:                now,
			NextUpdate:                now.AddDate(0, 0, days),
			RevokedCertificateEntries: revoked,
		}
		var err error
		if der, err = x509.CreateRevocationList(rand.Reader, template, caCert, caKey); err != nil {
			return nil, err
		}
		return append(crls.CRLs, NewCRLRecord(template)), nil
	})
	if err != nil {
		return errors.Join(err, crlFile.Discard())
	}
	// The DER files the certificates name; a new one gets the mode of its PEM file.
	for _, file := range []struct {
		name, model string
		data        []byte
	}{{"crl.crl", crlPath, der}, {"ca_cert.crt", caCertPath, caCert.Raw}} {
		path := filepath.Join(signingDir, file.name)
		perm := os.FileMode(0o644)
		if info, err := simpleca.FS.Stat(file.model); err == nil {
			perm = info.Mode().Perm()
		}
		if err := simpleca.FS.WriteFile(path, file.data, perm); err != nil {
			return errors.Join(err, crlFile.Discard())
		}
	}
	return commit(crlFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
}

// AuditCRL audits the CRL of the CA in caDir that MakeCRL wrote, by its number, with the actor
// pairs of args.
func AuditCRL(caDir string, args ...any) {
	number := ""
	if crl, err := ReadCRL(caDir); err == nil {
		number = crl.Number.String()
	}
	simpleca.Audit(caDir, "crl.write", append([]any{"number", number}, args...)...)
}

// ReadCRL returns the CRL in crl.pem of the CA in caDir.
func ReadCRL(caDir string) (*x509.RevocationList, error) {
	path := filepath.Join(caDir, "crl.pem")
	b, err := simpleca.FS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "X509 CRL" {
		return nil, fmt.Errorf("%q holds no PEM block X509 CRL", path)
	}
	return x509.ParseRevocationList(block.Bytes)
}

// ErrNotOwner is the error of MarkRevoked for a certificate that was not issued with the token
// given as its owner.
var ErrNotOwner = errors.New("the certificate was not issued with this token")

// MarkRevoked marks the certificate with the serial number serial, in hex of any letter case, as
// revoked in DatabaseFile of the CA in caDir, for reason, a name of CRLReasons, or for no reason
// when empty; it returns false when the certificate was revoked already. With an owner, the JWT ID
// of a token, it returns ErrNotOwner and changes nothing unless the record names that token.
func MarkRevoked(caDir, serial, reason string, owner *string) (bool, error) {
	if err := simpleca.CheckOperable(caDir); err != nil {
		return false, err
	}
	if _, err := ReasonCode(reason); err != nil {
		return false, err
	}
	r, err := openRecords(caDir)
	if err != nil {
		return false, err
	}
	defer r.Close()
	path := filepath.Join(caDir, DatabaseFile)
	changed := false
	err = r.certs.Update(func(list []*Record) ([]*Record, error) {
		db := &Database{Certificates: list}
		if err := db.check(); err != nil {
			return nil, fmt.Errorf("%q: %w", path, err)
		}
		rec := db.Find(serial)
		if rec == nil {
			return nil, fmt.Errorf("certificate with serial %q not found in %q", serial, path)
		}
		if owner != nil && rec.Token != *owner {
			return nil, ErrNotOwner
		}
		if rec.Status == "revoked" {
			return nil, records.SkipUpdate
		}
		rec.Status = "revoked"
		rec.Revoked = time.Now().UTC().Truncate(time.Second)
		rec.Reason = reason
		changed = true
		return db.Certificates, nil
	})
	return changed, err
}

// RevokeCert marks the certificate at certPath as revoked in DatabaseFile of the CA in caDir, for
// reason, one of the first six of CRLReasons in any letter case, or for no reason when empty, and
// audits it as cert revoke.
func RevokeCert(certPath, caDir, reason string) error {
	if reason != "" {
		var names []string
		for _, r := range CRLReasons[:6] {
			names = append(names, r.Name)
		}
		i := slices.IndexFunc(names, func(name string) bool { return strings.EqualFold(name, reason) })
		if i < 0 {
			return fmt.Errorf("unknown revocation reason %q: must be one of %s", reason, strings.Join(names, ", "))
		}
		reason = names[i]
	}
	if !simpleca.FileExists(certPath) {
		return fmt.Errorf("certificate not found: %q", certPath)
	}
	signingDir := caDir
	if !DirExists(signingDir) {
		return fmt.Errorf("CA directory not found: %q", signingDir)
	}

	cert, err := simpleca.LoadCert(certPath)
	if err != nil {
		return err
	}
	serial := SerialHex(cert.SerialNumber)
	revoked, err := MarkRevoked(signingDir, serial, reason, nil)
	if err != nil {
		return err
	}
	if !revoked {
		return fmt.Errorf("certificate %s is revoked already", serial)
	}
	simpleca.Audit(signingDir, "cert.revoke", "serial", serial, "reason", reason, "via", "cli", "actor", simpleca.CLIActor())
	if reason != "" {
		fmt.Printf("Certificate %q (serial %s) marked as revoked, reason %s.\n", certPath, serial, reason)
	} else {
		fmt.Printf("Certificate %q (serial %s) marked as revoked.\n", certPath, serial)
	}
	return nil
}
