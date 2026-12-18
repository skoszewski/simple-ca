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
	"encoding/hex"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-storage/files"
)

func TestDatabase(t *testing.T) {
	caDir := t.TempDir()

	if err := MakeCA(caDir, "Test CA", 3650, "", "", "rsa"); err != nil {
		t.Fatalf("makeCA: %v", err)
	}
	if err := MakeCA(caDir, "Issuing CA", 0, "issuing-ca", "", "rsa"); err != nil {
		t.Fatalf("makeCA issuing: %v", err)
	}
	if _, err := MakeCert("test", nil, filepath.Join(caDir, "issuing-ca"), "", "server", 365, nil, nil, "", ""); err != nil {
		t.Fatalf("makeCert: %v", err)
	}
	if simpleca.FileExists(filepath.Join(caDir, simpleca.ConfigFile)) {
		t.Fatalf("%s written without settings", simpleca.ConfigFile)
	}

	// A CA certificate has a subject key identifier; a leaf certificate of simple-ca has none.
	for _, c := range []struct {
		dir, cert, subject string
		keyID              bool
	}{
		{caDir, filepath.Join(caDir, "issuing-ca", "ca_cert.pem"), "/CN=Issuing CA", true},
		{filepath.Join(caDir, "issuing-ca"), filepath.Join(caDir, "issuing-ca", "test_cert.pem"), "/CN=test", false},
	} {
		out, err := exec.Command("openssl", "x509", "-in", c.cert, "-noout", "-serial").Output()
		if err != nil {
			t.Fatalf("openssl x509 -serial: %v", err)
		}
		opensslSerial := strings.TrimPrefix(strings.TrimSpace(string(out)), "serial=")
		crt, err := simpleca.LoadCert(c.cert)
		if err != nil {
			t.Fatalf("loadCert: %v", err)
		}
		db, err := LoadDatabase(c.dir)
		if err != nil {
			t.Fatalf("LoadDatabase: %v", err)
		}
		sum := sha256.Sum256(crt.RawSubjectPublicKeyInfo)
		want := Record{Serial: opensslSerial, Status: "valid", Expires: crt.NotAfter.UTC().Truncate(time.Second), Subject: c.subject,
			KeyID: strings.ToUpper(hex.EncodeToString(crt.SubjectKeyId)), KeySHA256: hex.EncodeToString(sum[:])}
		if len(db.Certificates) != 1 || *db.Certificates[0] != want || (want.KeyID != "") != c.keyID {
			t.Fatalf("database of %s is %+v, want %+v", c.dir, db.Certificates, want)
		}
	}
}

func TestDatabaseFile(t *testing.T) {
	dir := t.TempDir()

	db, err := LoadDatabase(dir)
	if err != nil || db.Certificates == nil || len(db.Certificates) != 0 {
		t.Fatalf("LoadDatabase of a missing file: %+v, %v, want an empty database", db, err)
	}

	// The records keep their order and leave out the revocation of a valid certificate.
	db.Certificates = append(db.Certificates,
		&Record{Serial: "0A", Status: "valid", Expires: time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC), Subject: "/CN=b", KeyID: "AB", KeySHA256: "cd"},
		&Record{Serial: "01", Status: "revoked", Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			Revoked: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), Reason: "superseded", Subject: "/CN=a"})
	if err := WriteDatabase(dir, db); err != nil {
		t.Fatalf("WriteDatabase: %v", err)
	}
	want := `{
  "certificates": [
    {
      "serial": "0A",
      "status": "valid",
      "expires": "2051-01-01T00:00:00Z",
      "subject": "/CN=b",
      "keyid": "AB",
      "key_sha256": "cd"
    },
    {
      "serial": "01",
      "status": "revoked",
      "expires": "2027-01-01T00:00:00Z",
      "revoked": "2026-06-01T12:00:00Z",
      "reason": "superseded",
      "subject": "/CN=a"
    }
  ]
}
`
	if b, err := os.ReadFile(filepath.Join(dir, DatabaseFile)); err != nil || string(b) != want {
		t.Fatalf("%s:\n%s, %v, want\n%s", DatabaseFile, b, err, want)
	}
	if got, err := LoadDatabase(dir); err != nil || len(got.Certificates) != 2 || *got.Certificates[1] != *db.Certificates[1] {
		t.Fatalf("LoadDatabase: %+v, %v", got, err)
	}
	if r := db.Find("a"); r == nil || r.Serial != "0A" {
		t.Fatalf("Find(a) = %+v, want 0A", r)
	}

	for _, bad := range []string{
		`{"certificates": [{"serial": "a", "status": "valid"}]}`,
		`{"certificates": [{"serial": "0A", "status": "valid"}, {"serial": "0A", "status": "valid"}]}`,
		`{"certificates": [{"serial": "0A", "status": "expired"}]}`,
		`{"certificates": [{"serial": "0A", "status": "revoked"}]}`,
		`{"certificates": [{"serial": "0A", "status": "revoked", "revoked": "2026-06-01T12:00:00Z", "reason": "keyTime"}]}`,
		`{"certificates": [{"serial": "0A", "status": "valid", "reason": "superseded"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, DatabaseFile), []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDatabase(dir); err == nil {
			t.Errorf("LoadDatabase of %s succeeded, want an error", bad)
		}
	}
}

// TestDatabaseBytes checks that both databases are written as files.EncodeJSON writes their
// structs, empty and with characters that JSON escapes.
func TestDatabaseBytes(t *testing.T) {
	dir := t.TempDir()
	check := func(file string, v any) {
		t.Helper()
		want, err := files.EncodeJSON(v)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(dir, file)); err != nil || string(b) != string(want) {
			t.Errorf("%s:\n%s, %v, want\n%s", file, b, err, want)
		}
	}
	if err := initCADatabase(dir); err != nil {
		t.Fatal(err)
	}
	check(DatabaseFile, &Database{Certificates: []*Record{}})
	check(CRLDatabaseFile, &CRLDatabase{CRLs: []*CRLRecord{}})

	db := &Database{Certificates: []*Record{{Serial: "0A", Status: "valid", Expires: time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC),
		Subject: "/CN=<a & b>/O=\"quoted\"/OU=caf\u00e9"}}}
	if err := WriteDatabase(dir, db); err != nil {
		t.Fatal(err)
	}
	check(DatabaseFile, db)
	crls := &CRLDatabase{CRLs: []*CRLRecord{{Number: big.NewInt(1), Issued: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NextUpdate: time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC), Revoked: 2}}}
	if err := WriteCRLDatabase(dir, crls); err != nil {
		t.Fatal(err)
	}
	check(CRLDatabaseFile, crls)
}

// TestCheckDatabases checks that CheckDatabase and CheckCRLDatabase pass a missing file and a
// valid one, and refuse a member they do not know and a record the loaders refuse.
func TestCheckDatabases(t *testing.T) {
	dir := t.TempDir()
	if err := CheckDatabase(dir); err != nil {
		t.Errorf("CheckDatabase without %s: %v, want none", DatabaseFile, err)
	}
	if err := CheckCRLDatabase(dir); err != nil {
		t.Errorf("CheckCRLDatabase without %s: %v, want none", CRLDatabaseFile, err)
	}
	for _, c := range []struct {
		file, content, want string
		check               func(string) error
	}{
		{DatabaseFile, `{"certificates": [{"serial": "01", "status": "valid", "expires": "2030-01-01T00:00:00Z", "subject": "/CN=a"}]}`, "", CheckDatabase},
		{DatabaseFile, `{"certificates": [], "bogus": 1}`, `unknown field "bogus"`, CheckDatabase},
		{DatabaseFile, `{"certificates": [{"serial": "01", "status": "valid", "certs": []}]}`, `unknown field "certs"`, CheckDatabase},
		{DatabaseFile, `{"certificates": [{"serial": "01", "status": "lost"}]}`, "invalid status", CheckDatabase},
		{CRLDatabaseFile, `{"crls": [{"number": 1, "issued": "2026-01-01T00:00:00Z", "next_update": "2026-02-01T00:00:00Z", "revoked": 0}]}`, "", CheckCRLDatabase},
		{CRLDatabaseFile, `{"crls": [{"number": 1, "bogus": 1}]}`, `unknown field "bogus"`, CheckCRLDatabase},
		{CRLDatabaseFile, `{"crls": [{"issued": "2026-01-01T00:00:00Z"}]}`, "no valid number", CheckCRLDatabase},
	} {
		if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		err := c.check(dir)
		if (c.want == "" && err != nil) || (c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want))) {
			t.Errorf("check of %s: %v, want %q", c.content, err, c.want)
		}
		if err := os.Remove(filepath.Join(dir, c.file)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStatusAt(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		record Record
		want   string
	}{
		{Record{Status: "valid", Expires: now.Add(time.Second)}, "valid"},
		{Record{Status: "valid", Expires: now}, "expired"},
		{Record{Status: "revoked", Expires: now.AddDate(1, 0, 0), Revoked: now.AddDate(0, 0, -1)}, "revoked"},
	} {
		if got := c.record.StatusAt(now); got != c.want {
			t.Fatalf("StatusAt %+v = %q, want %q", c.record, got, c.want)
		}
	}
}
