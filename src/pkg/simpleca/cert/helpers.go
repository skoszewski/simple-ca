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
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

// DirExists reports whether path is a directory.
func DirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// randomSerial returns a random positive certificate serial number of at most 159 bits.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 159)
	return rand.Int(rand.Reader, limit)
}

// KeyTypes are the key types of --key-type: rsa, RSA 4096, ec, ECDSA P-256, and mldsa65, ML-DSA-65.
var KeyTypes = []string{"rsa", "ec", "mldsa65"}

// KeyTypeError returns the error of a key type keyType that is not one of KeyTypes, of the option
// or field named what.
func KeyTypeError(what, keyType string) error {
	return fmt.Errorf("%s %q must be one of %s", what, keyType, strings.Join(KeyTypes, ", "))
}

// NewKey returns a new private key of keyType, one of KeyTypes.
func NewKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ec":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}
	return nil, KeyTypeError("key type", keyType)
}

// writeKey writes key to path as a PKCS#8 PEM file readable by the owner alone, encrypted with
// the passphrase of the private keys when it is known.
func writeKey(key crypto.Signer, path string) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	blockType := "ENCRYPTED PRIVATE KEY"
	pass, err := simpleca.KeyPassphrase(false)
	switch {
	case errors.Is(err, simpleca.ErrNoPassphrase):
		blockType = "PRIVATE KEY"
	case err != nil:
		return err
	default:
		if der, err = simpleca.EncryptKeyDER(der, pass); err != nil {
			return err
		}
	}
	// The key replaces the file at once, so an earlier file's mode is not kept.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = cmp.Or(tmp.Chmod(simpleca.PrivateMode()), pem.Encode(tmp, &pem.Block{Type: blockType, Bytes: der}), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// KeyStatus returns ENC for the encrypted private key file at path, PLAIN for an unencrypted one,
// and - when there is no file.
func KeyStatus(path string) string {
	switch {
	case !simpleca.FileExists(path):
		return "-"
	case simpleca.KeyEncrypted(path):
		return "ENC"
	}
	return "PLAIN"
}

// writeCert writes a DER certificate to path as a PEM file.
func writeCert(der []byte, path string) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// SerialHex formats a serial number the way `openssl x509 -serial` prints it.
func SerialHex(n *big.Int) string {
	s := fmt.Sprintf("%X", n)
	if len(s)%2 == 1 {
		s = "0" + s
	}
	return s
}

// ConvertKey rewrites the private key in path as encrypted PKCS#8, with encrypt, or unencrypted
// PKCS#8, and reports whether it did; a key already in that form is left as it is.
func ConvertKey(path string, encrypt bool) (bool, error) {
	if simpleca.KeyEncrypted(path) == encrypt {
		return false, nil
	}
	key, err := simpleca.LoadKey(path)
	if err != nil {
		return false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	blockType := "PRIVATE KEY"
	if encrypt {
		pass, err := simpleca.KeyPassphrase(false)
		if err != nil {
			return false, err
		}
		if der, err = simpleca.EncryptKeyDER(der, pass); err != nil {
			return false, err
		}
		blockType = "ENCRYPTED PRIVATE KEY"
	}

	// The key is written to a new file of the private mode, which then replaces it.
	f, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(f.Name(), simpleca.PrivateMode()); err != nil {
		return false, err
	}
	return true, os.Rename(f.Name(), path)
}
