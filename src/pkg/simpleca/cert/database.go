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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-storage/files"
	"github.com/skoszewski/simple-storage/files/localfs"
	"github.com/skoszewski/simple-storage/records"
	"github.com/skoszewski/simple-storage/records/recordfs"
)

const (
	// DatabaseFile is the certificate database of a CA directory.
	DatabaseFile = simpleca.CertificatesDBFile
	// NewCertsDir is the folder of a CA directory that holds every certificate the CA issued, as
	// SERIAL.pem.
	NewCertsDir = "newcerts"
)

// Record is a certificate of DatabaseFile. Times are UTC in whole seconds; Revoked and Reason are
// set only for a revoked certificate, Token only for a certificate issued with a token, as the JWT
// ID of that token.
type Record struct {
	Serial    string    `json:"serial"`
	Status    string    `json:"status"` // valid or revoked
	Expires   time.Time `json:"expires"`
	Revoked   time.Time `json:"revoked,omitzero"`
	Reason    string    `json:"reason,omitempty"` // a name of CRLReasons
	Subject   string    `json:"subject"`          // one-line form, /CN=...
	KeyID     string    `json:"keyid,omitempty"`  // subject key identifier, upper-case hex
	KeySHA256 string    `json:"key_sha256,omitempty"`
	Token     string    `json:"token,omitempty"`
}

// Database is the content of DatabaseFile: the certificates of a CA in the order of issue.
type Database struct {
	Certificates []*Record `json:"certificates"`
}

// NewRecord returns the valid record of cert, with the SHA-256 of its public key, in lower-case
// hex, its subject key identifier when it has one, and the JWT ID token of the token it was issued
// with, none when empty.
func NewRecord(cert *x509.Certificate, token string) *Record {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &Record{
		Serial:    SerialHex(cert.SerialNumber),
		Status:    "valid",
		Expires:   cert.NotAfter.UTC().Truncate(time.Second),
		Subject:   NameString(cert.Subject),
		KeyID:     strings.ToUpper(hex.EncodeToString(cert.SubjectKeyId)),
		KeySHA256: hex.EncodeToString(sum[:]),
		Token:     token,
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

// caRecords are the databases of a CA directory: DatabaseFile and CRLDatabaseFile as collections
// of simple-storage, the JSON indented by two spaces with HTML characters escaped, a new file of
// mode 0644.
type caRecords struct {
	fsys  files.Files
	certs *records.Collection[*Record]
	crls  *records.Collection[*CRLRecord]
}

// openRecords opens the databases of the CA directory dir; the caller closes them.
func openRecords(dir string) (*caRecords, error) {
	fsys, err := localfs.Open(dir, simpleca.FileOptions)
	if err != nil {
		return nil, err
	}
	certsName := strings.TrimSuffix(DatabaseFile, ".json")
	crlsName := strings.TrimSuffix(CRLDatabaseFile, ".json")
	d, err := recordfs.Open(fsys, recordfs.Options{
		Layouts: map[string]recordfs.Layout{
			certsName: {Member: "certificates"},
			crlsName:  {Member: "crls"},
		},
		EscapeHTML: true,
		Perm:       0o644,
	})
	if err != nil {
		return nil, errors.Join(err, fsys.Close())
	}
	certs, err := records.Open[*Record](d, certsName, records.Options{Key: "serial"})
	if err != nil {
		return nil, errors.Join(err, fsys.Close())
	}
	crls, err := records.Open[*CRLRecord](d, crlsName, records.Options{Key: "number"})
	if err != nil {
		return nil, errors.Join(err, fsys.Close())
	}
	return &caRecords{fsys: fsys, certs: certs, crls: crls}, nil
}

// Close releases the databases.
func (r *caRecords) Close() error {
	return r.fsys.Close()
}

// makeNewCertsDir makes NewCertsDir of the CA directory dir of simpleca.DirMode when it is
// missing, and returns its path.
func makeNewCertsDir(dir string) (string, error) {
	path := filepath.Join(dir, NewCertsDir)
	return path, simpleca.FS.MkdirAll(path, simpleca.DirMode())
}

// initCADatabase writes an empty DatabaseFile and CRLDatabaseFile and an empty NewCertsDir to the
// CA directory dir.
func initCADatabase(dir string) error {
	if _, err := makeNewCertsDir(dir); err != nil {
		return err
	}
	r, err := openRecords(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := r.certs.Update(func([]*Record) ([]*Record, error) { return []*Record{}, nil }); err != nil {
		return err
	}
	return r.crls.Update(func([]*CRLRecord) ([]*CRLRecord, error) { return []*CRLRecord{}, nil })
}

// LoadDatabase reads DatabaseFile of the CA directory dir, or returns an empty database when it
// does not exist.
func LoadDatabase(dir string) (*Database, error) {
	if !DirExists(dir) {
		return &Database{Certificates: []*Record{}}, nil
	}
	r, err := openRecords(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	path := filepath.Join(dir, DatabaseFile)
	list, err := r.certs.List()
	if err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	db := &Database{Certificates: list}
	if err := db.check(); err != nil {
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	return db, nil
}

// CheckDatabase reads DatabaseFile of the CA directory dir, refusing members it does not know, and
// validates it as LoadDatabase does; no file is no error.
func CheckDatabase(dir string) error {
	var db Database
	if err := decodeStrict(filepath.Join(dir, DatabaseFile), &db); err != nil {
		return err
	}
	if err := db.check(); err != nil {
		return fmt.Errorf("%q: %w", filepath.Join(dir, DatabaseFile), err)
	}
	return nil
}

// decodeStrict decodes the JSON file at path into v, refusing members v does not have; no file
// and empty content leave v as it is.
func decodeStrict(path string, v any) error {
	b, err := simpleca.FS.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(bytes.TrimSpace(b)) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("could not read %q: %w", path, err)
	}
	return nil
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

// WriteDatabase replaces the certificates of DatabaseFile of the CA directory dir with those of db,
// under the lock of the file.
func WriteDatabase(dir string, db *Database) error {
	r, err := openRecords(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.certs.Update(func([]*Record) ([]*Record, error) {
		return append([]*Record{}, db.Certificates...), nil
	})
}

// recordIssued writes cert to SERIAL.pem of NewCertsDir of the CA directory dir and adds it as a
// valid certificate, issued with the token of the JWT ID token or none when empty, to
// DatabaseFile, which is read and written under its lock.
func recordIssued(dir string, cert *x509.Certificate, token string) error {
	newCerts, err := makeNewCertsDir(dir)
	if err != nil {
		return err
	}
	if err := writeCert(cert.Raw, filepath.Join(newCerts, SerialHex(cert.SerialNumber)+".pem")); err != nil {
		return err
	}
	r, err := openRecords(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	path := filepath.Join(dir, DatabaseFile)
	rec := NewRecord(cert, token)
	return r.certs.Update(func(list []*Record) ([]*Record, error) {
		db := &Database{Certificates: list}
		if err := db.check(); err != nil {
			return nil, fmt.Errorf("%q: %w", path, err)
		}
		if db.Find(rec.Serial) != nil {
			return nil, fmt.Errorf("serial %s is recorded already in %q", rec.Serial, path)
		}
		return append(db.Certificates, rec), nil
	})
}
