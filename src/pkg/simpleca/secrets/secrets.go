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

// Package secrets holds the one-time secrets of a CA: values encrypted with a key derived from
// the one-time code that reveals them once.
package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
	"github.com/skoszewski/simple-storage/files"
)

// SecretsFile is the file of a CA directory holding its secrets.
const SecretsFile = "secrets-db.json"

// MaxValue is the largest value of a secret, in bytes.
const MaxValue = 16 << 10

// MaxValid is the longest validity of a secret.
const MaxValid = 30 * 24 * time.Hour

// The refusals of Take: an unknown or used code, an expired code, and a client the code is not
// usable from.
var (
	ErrUnknown = errors.New("unknown or used code")
	ErrExpired = errors.New("the code has expired")
	ErrClient  = errors.New("the code is not usable")
)

// Secret is a secret of a CA: the SHA-256 of its one-time code, as tokens.SetupCodeHash gives it,
// the salt of the key derived from the code, the nonce and the AES-256-GCM ciphertext of its
// value, the prefixes of the client addresses it is taken from, any without them, when it was
// created and expires, and the actor that created it.
type Secret struct {
	Code    string    `json:"code"`
	Salt    []byte    `json:"salt"`
	Nonce   []byte    `json:"nonce"`
	Value   []byte    `json:"value"`
	Clients []string  `json:"clients,omitempty"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Creator string    `json:"creator,omitempty"`
}

// SecretsDB is secrets-db.json of a CA directory, its secrets by name.
type SecretsDB struct {
	Secrets map[string]*Secret `json:"secrets"`
}

// checkSecretsCA returns an error when caDir holds no CA, or one whose secrets cannot be kept.
func checkSecretsCA(caDir string) error {
	if _, _, err := simpleca.LocateCA(caDir); err != nil {
		return err
	}
	return simpleca.CheckOperable(caDir)
}

// Store names secrets-db.json of caDir, where its secrets are kept.
func Store(caDir string) string {
	return fmt.Sprintf("%q", filepath.Join(caDir, SecretsFile))
}

// Load reads secrets-db.json of caDir, an empty database when it does not exist.
func Load(caDir string) (*SecretsDB, error) {
	if err := checkSecretsCA(caDir); err != nil {
		return nil, err
	}
	path := filepath.Join(caDir, SecretsFile)
	b, err := simpleca.FS.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &SecretsDB{Secrets: map[string]*Secret{}}, nil
	}
	if err != nil {
		return nil, err
	}
	return parseSecrets(path, b)
}

// parseSecrets reads the content b of the secrets-db.json at path, without members it does not
// know; empty content is an empty database.
func parseSecrets(path string, b []byte) (*SecretsDB, error) {
	db := &SecretsDB{Secrets: map[string]*Secret{}}
	if len(bytes.TrimSpace(b)) == 0 {
		return db, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(db); err != nil {
		return nil, fmt.Errorf("could not read %q: %w", path, err)
	}
	if db.Secrets == nil {
		db.Secrets = map[string]*Secret{}
	}
	return db, nil
}

/*
Update reads secrets-db.json of caDir under its lock, an empty database when it does not exist,
lets fn change the secrets, drops the expired ones and writes the others, indented by two spaces,
a new file of the private mode. An error of fn writes nothing and is returned, except
files.SkipWrite, which writes nothing.
*/
func Update(caDir string, fn func(db *SecretsDB) error) error {
	if err := checkSecretsCA(caDir); err != nil {
		return err
	}
	path := filepath.Join(caDir, SecretsFile)
	return files.UpdateJSON(simpleca.FS, path, simpleca.PrivateMode(), func(b []byte) (*SecretsDB, error) {
		return parseSecrets(path, b)
	}, func(db *SecretsDB) error {
		if err := fn(db); err != nil {
			return err
		}
		now := time.Now()
		for name, s := range db.Secrets {
			if !now.Before(s.Expires) {
				delete(db.Secrets, name)
			}
		}
		return nil
	})
}

// aead returns the AES-256-GCM of the key derived from the one-time code and salt.
func aead(code string, salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, []byte(tokens.NormalSetupCode(code)), salt, "simple-ca secret", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// additionalData binds the ciphertext of a secret to its CA, empty for the root CA, and its name.
func additionalData(ca, name string) []byte {
	return []byte(ca + "\x00" + name)
}

// Add adds the secret name of value to the CA in caDir, valid for valid and taken from the client
// addresses clients, any without them, created by creator, and returns its one-time code.
func Add(caDir, name string, value []byte, valid time.Duration, clients []string, creator string) (string, error) {
	switch {
	case !simpleca.KebabCaseRE.MatchString(name):
		return "", fmt.Errorf("secret name %q is not a kebab-case name, such as db-password", name)
	case len(value) == 0:
		return "", errors.New("the value of a secret is empty")
	case len(value) > MaxValue:
		return "", fmt.Errorf("the value of a secret is larger than %d bytes", MaxValue)
	case valid < time.Second || valid > MaxValid:
		return "", fmt.Errorf("the validity of a secret must be from 1s to %s", simpleca.DurationText(MaxValid))
	}
	prefixes, err := tokens.ToPrefixes("client", clients, false)
	if err != nil {
		return "", err
	}
	_, ca, err := simpleca.LocateCA(caDir)
	if err != nil {
		return "", err
	}
	code := tokens.NewSetupCode()
	salt := make([]byte, 16)
	rand.Read(salt)
	gcm, err := aead(code, salt)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	now := time.Now().UTC().Truncate(time.Second)
	s := &Secret{Code: tokens.SetupCodeHash(code), Salt: salt, Nonce: nonce,
		Value: gcm.Seal(nil, nonce, value, additionalData(ca, name)), Clients: prefixes, Created: now,
		Expires: now.Add(valid), Creator: creator}
	err = Update(caDir, func(db *SecretsDB) error {
		if old, ok := db.Secrets[name]; ok && time.Now().Before(old.Expires) {
			return fmt.Errorf("secret %q exists", name)
		}
		db.Secrets[name] = s
		return nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// holds reports whether db has a secret of the one-time code of the SHA-256 hash.
func (db *SecretsDB) holds(hash string) bool {
	for _, s := range db.Secrets {
		if s.Code == hash {
			return true
		}
	}
	return false
}

// Take finds the secret of the one-time code among those of the root CA in rootDir and its issuing
// CAs, taken from the address client, removes it, and returns the ID of its CA, its name and its
// value. It refuses an unknown or used code with ErrUnknown, an expired one with ErrExpired, and a
// client outside the prefixes of the secret with ErrClient.
func Take(rootDir, code string, client netip.Addr) (caID, name string, value []byte, err error) {
	hash := tokens.SetupCodeHash(code)
	for _, id := range simpleca.CAIDs(rootDir) {
		dir := filepath.Join(rootDir, id)
		// A CA without secrets-db.json holds no secret, so Update, which locks the file, need not run.
		if !simpleca.FileExists(filepath.Join(dir, SecretsFile)) {
			continue
		}
		// The secrets are read before their file is locked, which the code of one of them alone
		// needs.
		db, err := Load(dir)
		if err != nil {
			return id, "", nil, err
		}
		if !db.holds(hash) {
			continue
		}
		expired := false
		err = Update(dir, func(db *SecretsDB) error {
			for n, s := range db.Secrets {
				if s.Code != hash {
					continue
				}
				if !time.Now().Before(s.Expires) {
					// The expired secret is dropped as Update writes the others.
					expired = true
					return nil
				}
				if !(&tokens.APIToken{Clients: s.Clients}).ClientAllowed(client) {
					return fmt.Errorf("%w from %s", ErrClient, client)
				}
				gcm, err := aead(code, s.Salt)
				if err != nil {
					return err
				}
				if value, err = gcm.Open(nil, s.Nonce, s.Value, additionalData(id, n)); err != nil {
					return fmt.Errorf("secret %q: %w", n, err)
				}
				name = n
				delete(db.Secrets, n)
				return nil
			}
			return files.SkipWrite
		})
		switch {
		case err != nil:
			return id, "", nil, err
		case expired:
			return id, "", nil, ErrExpired
		case name != "":
			return id, name, value, nil
		}
	}
	return "", "", nil, ErrUnknown
}

// Remove removes the secret name of the CA in caDir.
func Remove(caDir, name string) error {
	return Update(caDir, func(db *SecretsDB) error {
		if s, ok := db.Secrets[name]; !ok || !time.Now().Before(s.Expires) {
			return fmt.Errorf("secret %q not found in %s", name, Store(caDir))
		}
		delete(db.Secrets, name)
		return nil
	})
}
