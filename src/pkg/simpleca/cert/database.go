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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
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

const (
	// DatabaseFile is the certificate database of a CA directory.
	DatabaseFile = simpleca.CertificatesDBFile
	// NewCertsDir is the folder of a CA directory that holds every certificate the CA issued, as
	// SERIAL.pem.
	NewCertsDir = "newcerts"
)

// Record is a certificate of DatabaseFile. Times are UTC in whole seconds; Revoked and Reason are
// set only for a revoked certificate.
type Record struct {
	Serial    string    `json:"serial"`
	Status    string    `json:"status"` // valid or revoked
	Expires   time.Time `json:"expires"`
	Revoked   time.Time `json:"revoked,omitzero"`
	Reason    string    `json:"reason,omitempty"` // a name of CRLReasons
	Subject   string    `json:"subject"`          // one-line form, /CN=...
	KeyID     string    `json:"keyid,omitempty"`  // subject key identifier, upper-case hex
	KeySHA256 string    `json:"key_sha256,omitempty"`
}

// Database is the content of DatabaseFile: the certificates of a CA in the order of issue.
type Database struct {
	Certificates []*Record `json:"certificates"`
}

// NewRecord returns the valid record of cert, with the SHA-256 of its public key, in lower-case
// hex, and its subject key identifier when it has one.
func NewRecord(cert *x509.Certificate) *Record {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &Record{
		Serial:    SerialHex(cert.SerialNumber),
		Status:    "valid",
		Expires:   cert.NotAfter.UTC().Truncate(time.Second),
		Subject:   NameString(cert.Subject),
		KeyID:     strings.ToUpper(hex.EncodeToString(cert.SubjectKeyId)),
		KeySHA256: hex.EncodeToString(sum[:]),
	}
}

// StatusAt returns "revoked", "expired" or "valid" for the record at the time now.
func (r *Record) StatusAt(now time.Time) string {
	if r.Status == "revoked" {
		return "revoked"
	}
	if !now.Before(r.Expires) {
		return "expired"
	}
	return "valid"
}

// Find returns the record of the serial number serial, in hex of any letter case, or nil.
func (db *Database) Find(serial string) *Record {
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok {
		return nil
	}
	serial = SerialHex(n)
	i := slices.IndexFunc(db.Certificates, func(r *Record) bool { return r.Serial == serial })
	if i < 0 {
		return nil
	}
	return db.Certificates[i]
}

// makeNewCertsDir makes NewCertsDir of the CA directory dir when it is missing, of the directory
// mode and, when the account may give it, of the owner and group of dir, and returns its path.
func makeNewCertsDir(dir string) (string, error) {
	path := filepath.Join(dir, NewCertsDir)
	if DirExists(path) {
		return path, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if err := simpleca.MkdirAll(path); err != nil {
		return "", err
	}
	if err := simpleca.KeepOwner(path, info); err != nil && !errors.Is(err, os.ErrPermission) {
		return "", err
	}
	return path, nil
}

// initCADatabase writes an empty DatabaseFile and CRLDatabaseFile and an empty NewCertsDir to the
// CA directory dir.
func initCADatabase(dir string) error {
	if _, err := makeNewCertsDir(dir); err != nil {
		return err
	}
	if err := WriteDatabase(dir, &Database{}, ""); err != nil {
		return err
	}
	return WriteCRLDatabase(dir, &CRLDatabase{}, "")
}

// LoadDatabase reads DatabaseFile of the CA directory dir, or returns an empty database when it
// does not exist; an unconverted tree is the error of simpleca.CheckConverted.
func LoadDatabase(dir string) (*Database, error) {
	if err := simpleca.CheckConverted(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, DatabaseFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Database{Certificates: []*Record{}}, nil
	}
	if err != nil {
		return nil, err
	}
	db := &Database{}
	if err := json.Unmarshal(b, db); err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	if err := db.check(); err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	return db, nil
}

// check validates the serial numbers, their uniqueness, the states and the reasons of db.
func (db *Database) check() error {
	if db.Certificates == nil {
		db.Certificates = []*Record{}
	}
	seen := map[string]bool{}
	for i, r := range db.Certificates {
		if r == nil {
			return fmt.Errorf("certificate %d is null", i+1)
		}
		n, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok || SerialHex(n) != r.Serial {
			return fmt.Errorf("invalid serial %q", r.Serial)
		}
		if seen[r.Serial] {
			return fmt.Errorf("serial %s is recorded twice", r.Serial)
		}
		seen[r.Serial] = true
		switch r.Status {
		case "valid":
			if !r.Revoked.IsZero() || r.Reason != "" {
				return fmt.Errorf("the valid certificate %s has a revocation", r.Serial)
			}
		case "revoked":
			if r.Revoked.IsZero() {
				return fmt.Errorf("the revoked certificate %s has no revocation date", r.Serial)
			}
			if _, err := ReasonCode(r.Reason); err != nil {
				return fmt.Errorf("certificate %s: %w", r.Serial, err)
			}
		default:
			return fmt.Errorf("invalid status %q of serial %s", r.Status, r.Serial)
		}
	}
	return nil
}

// WriteDatabase writes db to DatabaseFile of the CA directory dir, replacing it at once as
// simpleca.ReplaceFile does with model.
func WriteDatabase(dir string, db *Database, model string) error {
	if db.Certificates == nil {
		db.Certificates = []*Record{}
	}
	return writeJSON(filepath.Join(dir, DatabaseFile), db, model)
}

// updateDatabase runs fn on DatabaseFile of the CA directory dir under its lock and writes the
// result.
func updateDatabase(dir string, fn func(*Database) error) error {
	unlock, err := simpleca.LockFile(filepath.Join(dir, DatabaseFile))
	if err != nil {
		return err
	}
	defer unlock()
	db, err := LoadDatabase(dir)
	if err != nil {
		return err
	}
	if err := fn(db); err != nil {
		return err
	}
	return WriteDatabase(dir, db, "")
}

// recordIssued writes cert to SERIAL.pem of NewCertsDir of the CA directory dir and adds it as a
// valid certificate to DatabaseFile.
func recordIssued(dir string, cert *x509.Certificate) error {
	newCerts, err := makeNewCertsDir(dir)
	if err != nil {
		return err
	}
	if err := writeCert(cert.Raw, filepath.Join(newCerts, SerialHex(cert.SerialNumber)+".pem")); err != nil {
		return err
	}
	return updateDatabase(dir, func(db *Database) error {
		r := NewRecord(cert)
		if db.Find(r.Serial) != nil {
			return fmt.Errorf("serial %s is recorded already in %q", r.Serial, filepath.Join(dir, DatabaseFile))
		}
		db.Certificates = append(db.Certificates, r)
		return nil
	})
}

// writeJSON writes v as indented JSON with a final line end to path, replacing it at once as
// simpleca.ReplaceFile does with model.
func writeJSON(path string, v any, model string) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return simpleca.ReplaceFile(path, append(b, '\n'), 0o644, model)
}
