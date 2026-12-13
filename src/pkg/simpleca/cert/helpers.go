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
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-storage/files"
)

// DirExists reports whether path is a directory.
func DirExists(path string) bool {
	info, err := simpleca.FS.Stat(path)
	return err == nil && info.IsDir()
}

// randomSerial returns a random positive certificate serial number of at most 159 bits.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 159)
	return rand.Int(rand.Reader, limit)
}

// encodeKey returns key as a PKCS#8 PEM file, encrypted with the passphrase of the private keys
// when it is known.
func encodeKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	blockType := "ENCRYPTED PRIVATE KEY"
	pass, err := simpleca.KeyPassphrase(false)
	switch {
	case errors.Is(err, simpleca.ErrNoPassphrase):
		blockType = "PRIVATE KEY"
	case err != nil:
		return nil, err
	default:
		if der, err = simpleca.EncryptKeyDER(der, pass); err != nil {
			return nil, err
		}
	}
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), nil
}

// openKey opens the key file at path for writing, of the private mode whatever the mode of the
// file it replaces, holding its lock until it is closed or discarded; with excl, an existing file
// is an error.
func openKey(path string, excl bool) (files.File, error) {
	flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC | files.O_SETPERM
	if excl {
		flag |= os.O_EXCL
	}
	return simpleca.FS.OpenFile(path, flag, simpleca.PrivateMode())
}

// commit writes data to the file f opened for writing and closes it, which replaces the file; on
// an error of the write, f is discarded.
func commit(f files.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		return errors.Join(err, f.Discard())
	}
	return f.Close()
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

// certPEM returns a DER certificate as a PEM file.
func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// writeCert writes a DER certificate to path as a PEM file, replacing it under its lock.
func writeCert(der []byte, path string) error {
	return simpleca.FS.WriteFile(path, certPEM(der), 0o644)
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
// PKCS#8, of the private mode, and reports whether it did; a key already in that form is left as
// it is, and a key that changes while it is converted is an error.
func ConvertKey(path string, encrypt bool) (bool, error) {
	old, err := simpleca.FS.ReadFile(path)
	if err != nil {
		return false, err
	}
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
	f, err := openKey(path, false)
	if err != nil {
		return false, err
	}
	if now, err := simpleca.FS.ReadFile(path); err != nil || !bytes.Equal(now, old) {
		return false, errors.Join(cmp.Or(err, fmt.Errorf("%q changed while it was converted", path)), f.Discard())
	}
	return true, commit(f, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
}
