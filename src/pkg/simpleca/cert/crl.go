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
	"encoding/json"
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
	path := filepath.Join(dir, CRLDatabaseFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &CRLDatabase{CRLs: []*CRLRecord{}}, nil
	}
	if err != nil {
		return nil, err
	}
	db := &CRLDatabase{}
	if err := json.Unmarshal(b, db); err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	if db.CRLs == nil {
		db.CRLs = []*CRLRecord{}
	}
	for i, c := range db.CRLs {
		if c == nil || c.Number == nil || c.Number.Sign() < 0 {
			return nil, fmt.Errorf("%q: CRL %d has no valid number", path, i+1)
		}
	}
	return db, nil
}

// WriteCRLDatabase writes db to CRLDatabaseFile of the CA directory dir, replacing it at once as
// simpleca.ReplaceFile does with model.
func WriteCRLDatabase(dir string, db *CRLDatabase, model string) error {
	if db.CRLs == nil {
		db.CRLs = []*CRLRecord{}
	}
	return writeJSON(filepath.Join(dir, CRLDatabaseFile), db, model)
}

// MakeCRL writes crl.pem of the CA in caDir, listing the certificates its DatabaseFile marks as
// revoked, with the next number of its CRLDatabaseFile, to which it adds the CRL first, and the
// DER files crl.crl and ca_cert.crt of the CRL and the CA certificate. One CRL of a CA is made at
// a time, under the lock of CRLDatabaseFile, and the files are replaced as simpleca.ReplaceFile
// does, except that a DER file that is a link to a PEM file takes the place of the link.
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
	unlock, err := simpleca.LockFile(filepath.Join(signingDir, CRLDatabaseFile))
	if err != nil {
		return err
	}
	defer unlock()
	crls, err := LoadCRLDatabase(signingDir)
	if err != nil {
		return err
	}
	// DatabaseFile is read under its own lock, which its writers hold.
	unlockDB, err := simpleca.LockFile(filepath.Join(signingDir, DatabaseFile))
	if err != nil {
		return err
	}
	db, err := LoadDatabase(signingDir)
	unlockDB()
	if err != nil {
		return err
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

	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.RevocationList{
		Number:                    crls.Next(),
		ThisUpdate:                now,
		NextUpdate:                now.AddDate(0, 0, days),
		RevokedCertificateEntries: revoked,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, caCert, caKey)
	if err != nil {
		return err
	}
	// The CRL is recorded before it is written, so an interrupted run skips its number, not reuses it.
	crls.CRLs = append(crls.CRLs, NewCRLRecord(template))
	if err := WriteCRLDatabase(signingDir, crls, ""); err != nil {
		return err
	}
	crlPath := filepath.Join(signingDir, "crl.pem")
	if err := simpleca.ReplaceFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o644, ""); err != nil {
		return err
	}
	// The DER files the certificates name, for a web server that publishes the CA in place of serve.
	for _, file := range []struct {
		name, model string
		data        []byte
	}{{"crl.crl", crlPath, der}, {"ca_cert.crt", caCertPath, caCert.Raw}} {
		path := filepath.Join(signingDir, file.name)
		// A link to a PEM file is removed, so the DER does not overwrite its target.
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			b, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if block, _ := pem.Decode(b); block != nil {
				if err := os.Remove(path); err != nil {
					return err
				}
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := simpleca.ReplaceFile(path, file.data, 0o644, file.model); err != nil {
			return err
		}
	}
	return nil
}

// AuditCRL audits the CRL of the CA in caDir that MakeCRL wrote, by its number, with the actor
// pairs of args.
func AuditCRL(caDir string, args ...any) {
	number := ""
	if b, err := os.ReadFile(filepath.Join(caDir, "crl.pem")); err == nil {
		if block, _ := pem.Decode(b); block != nil {
			if crl, err := x509.ParseRevocationList(block.Bytes); err == nil {
				number = crl.Number.String()
			}
		}
	}
	simpleca.Audit(caDir, "crl.write", append([]any{"number", number}, args...)...)
}

// MarkRevoked marks the certificate with the serial number serial, in hex of any letter case, as
// revoked in DatabaseFile of the CA in caDir, for reason, a name of CRLReasons, or for no reason
// when empty; it returns false when the certificate was revoked already.
func MarkRevoked(caDir, serial, reason string) (bool, error) {
	if err := simpleca.CheckOperable(caDir); err != nil {
		return false, err
	}
	if _, err := ReasonCode(reason); err != nil {
		return false, err
	}
	changed := false
	err := updateDatabase(caDir, func(db *Database) error {
		r := db.Find(serial)
		if r == nil {
			return fmt.Errorf("certificate with serial %q not found in %q", serial, filepath.Join(caDir, DatabaseFile))
		}
		if r.Status == "revoked" {
			return nil
		}
		r.Status = "revoked"
		r.Revoked = time.Now().UTC().Truncate(time.Second)
		r.Reason = reason
		changed = true
		return nil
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
	revoked, err := MarkRevoked(signingDir, serial, reason)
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
