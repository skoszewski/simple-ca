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

package simpleca

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/skoszewski/simple-storage/files"
	"github.com/skoszewski/simple-storage/files/localfs"
)

// ErrNoPassword is the error of KeyPassword when no source gives the password.
var ErrNoPassword = errors.New("no password for private keys; set SIMPLE_CA_KEY_PASSWORD or SIMPLE_CA_KEY_PASSWORD_FILE")

// PromptPassword reads the password of the private keys after prompt from a terminal,
// unechoed, failing with ErrNoPassword without one; KeyPassword prompts only when it is set.
var PromptPassword func(prompt string) ([]byte, error)

// keyPassword is the password of the private keys once KeyPassword has read it, and
// keyPasswordFile the file SetKeyPasswordFile named.
var (
	keyPassword     string
	keyPasswordFile string
	keyPasswordMu   sync.Mutex
)

// KeyPassword returns the password of the private keys: $SIMPLE_CA_KEY_PASSWORD, else the
// file of SetKeyPasswordFile, else the file named by $SIMPLE_CA_KEY_PASSWORD_FILE, without its
// line end, else, with tty, one that PromptPassword reads; it fails with ErrNoPassword when none
// gives it.
func KeyPassword(tty bool) (string, error) {
	keyPasswordMu.Lock()
	defer keyPasswordMu.Unlock()
	if keyPassword != "" {
		return keyPassword, nil
	}
	file := keyPasswordFile
	if file == "" {
		file = os.Getenv("SIMPLE_CA_KEY_PASSWORD_FILE")
	}
	pass, err := readPassword("SIMPLE_CA_KEY_PASSWORD", "SIMPLE_CA_KEY_PASSWORD_FILE",
		file, "Password for private keys: ", tty, ErrNoPassword)
	if err != nil {
		return "", err
	}
	keyPassword = pass
	return pass, nil
}

// ErrNoTLSPassword is the error of ReadTLSKeyPassword when no source gives the password.
var ErrNoTLSPassword = errors.New("no password for the TLS key; set SIMPLE_CA_TLS_KEY_PASSWORD or SIMPLE_CA_TLS_KEY_PASSWORD_FILE")

// ReadTLSKeyPassword returns the password of the TLS private key path, which is its own and
// never that of the CA keys: $SIMPLE_CA_TLS_KEY_PASSWORD, else the file, else
// $SIMPLE_CA_TLS_KEY_PASSWORD_FILE, without its line end, else one PromptPassword reads; it is
// empty for a key that is not encrypted, and fails with ErrNoTLSPassword when none gives it.
func ReadTLSKeyPassword(path, file string) (string, error) {
	if !KeyEncrypted(path) {
		return "", nil
	}
	if file == "" {
		file = os.Getenv("SIMPLE_CA_TLS_KEY_PASSWORD_FILE")
	}
	pass, err := readPassword("SIMPLE_CA_TLS_KEY_PASSWORD", "SIMPLE_CA_TLS_KEY_PASSWORD_FILE", file,
		"Password for the TLS key: ", true, ErrNoTLSPassword)
	if errors.Is(err, ErrNoPassword) {
		return "", ErrNoTLSPassword
	}
	return pass, err
}

// readPassword returns the password in the environment variable envName, else in the file,
// without its line end, else, with tty, one that PromptPassword reads after prompt; it fails with
// none when no source gives it, and when both the variable and the file are set, fileVar naming
// the file in the message.
func readPassword(envName, fileVar, file, prompt string, tty bool, none error) (string, error) {
	env := os.Getenv(envName)
	switch {
	case env != "" && file != "":
		return "", fmt.Errorf("%s and %s must not be set together", envName, fileVar)
	case env != "":
		return env, nil
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		pass := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if pass == "" {
			return "", fmt.Errorf("the password in %q is empty", file)
		}
		return pass, nil
	case tty && PromptPassword != nil:
		b, err := PromptPassword(prompt)
		if err != nil {
			return "", err
		}
		if len(b) == 0 {
			return "", errors.New("the password must not be empty")
		}
		return string(b), nil
	}
	return "", none
}

// SetKeyPasswordFile makes file, when it is not empty, the file KeyPassword reads the password
// of the private keys from, in place of $SIMPLE_CA_KEY_PASSWORD_FILE.
func SetKeyPasswordFile(file string) {
	keyPasswordMu.Lock()
	defer keyPasswordMu.Unlock()
	keyPasswordFile = file
}

// SetKeyPassword makes pass the password of the private keys that KeyPassword returns.
func SetKeyPassword(pass string) {
	keyPasswordMu.Lock()
	defer keyPasswordMu.Unlock()
	keyPassword = pass
}

// NewPassword returns n random bytes in base64; n is a positive multiple of 3, so the base64 has
// no padding.
func NewPassword(n int) (string, error) {
	if n <= 0 || n%3 != 0 {
		return "", fmt.Errorf("the length must be a positive multiple of 3, not %d", n)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// WritePassword writes pass to the new file path of mode 0600 through the local file system,
// whatever FS is; an existing file is an error.
func WritePassword(path, pass string) error {
	path = filepath.Join(RealDir(filepath.Dir(path)), filepath.Base(path))
	f, err := localfs.NewOS(files.Options{ExactPerm: true}).OpenFile(path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL|files.O_SETPERM, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(pass)); err != nil {
		return errors.Join(err, f.Discard())
	}
	return f.Close()
}

// ReadKeyPassword reads the password of the private keys, from a terminal too, when one of the
// key files paths is encrypted; a command calls it at its start.
func ReadKeyPassword(paths ...string) error {
	if !slices.ContainsFunc(paths, KeyEncrypted) {
		return nil
	}
	_, err := KeyPassword(true)
	return err
}

// KeyEncrypted reports whether the first PEM block of the file path is an encrypted private key.
func KeyEncrypted(path string) bool {
	b, err := FS.ReadFile(path)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(b)
	return block != nil && block.Type == "ENCRYPTED PRIVATE KEY"
}

// The object identifiers of PBES2 (RFC 8018) and of the algorithms it is read with.
var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES128CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// keyIterations is the PBKDF2 iteration count of the keys simple-ca encrypts, and keyMaxIterations
// the most it reads a key with.
const (
	keyIterations    = 600000
	keyMaxIterations = 10000000
)

// encryptedPrivateKeyInfo is the EncryptedPrivateKeyInfo of RFC 5958.
type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

// pbes2Params is the PBES2-params of RFC 8018.
type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

// pbkdf2Params is the PBKDF2-params of RFC 8018, with a specified salt.
type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// EncryptKeyDER returns the PKCS#8 private key der as an EncryptedPrivateKeyInfo, encrypted with
// PBES2: PBKDF2 with HMAC-SHA256 and AES-256-CBC.
func EncryptKeyDER(der []byte, pass string) ([]byte, error) {
	salt, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, keyIterations, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	n := aes.BlockSize - len(der)%aes.BlockSize
	data := append(bytes.Clone(der), bytes.Repeat([]byte{byte(n)}, n)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	kdf, err := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: keyIterations,
		PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue}})
	if err != nil {
		return nil, err
	}
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(pbes2Params{
		KDF:    pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdf}},
		Cipher: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}}})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}},
		Data:      data})
}

// decryptKeyDER returns the PKCS#8 private key of the EncryptedPrivateKeyInfo der, encrypted with
// PBES2: PBKDF2 with HMAC-SHA1 or HMAC-SHA256, and AES-128, AES-192 or AES-256 in CBC mode.
func decryptKeyDER(der []byte, pass string) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) > 0 {
		return nil, errors.New("not a PKCS#8 encrypted private key")
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("the key is encrypted with %s, not PBES2", info.Algorithm.Algorithm)
	}
	var params pbes2Params
	if _, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("bad PBES2 parameters: %w", err)
	}
	if !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("the key derivation function %s is not PBKDF2", params.KDF.Algorithm)
	}
	var kdf pbkdf2Params
	if _, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil {
		return nil, fmt.Errorf("bad PBKDF2 parameters: %w", err)
	}
	var prf func() hash.Hash
	switch {
	case kdf.PRF.Algorithm == nil || kdf.PRF.Algorithm.Equal(oidHMACWithSHA1):
		prf = sha1.New
	case kdf.PRF.Algorithm.Equal(oidHMACWithSHA256):
		prf = sha256.New
	default:
		return nil, fmt.Errorf("the PBKDF2 function %s is not HMAC-SHA1 or HMAC-SHA256", kdf.PRF.Algorithm)
	}
	var size int
	switch {
	case params.Cipher.Algorithm.Equal(oidAES128CBC):
		size = 16
	case params.Cipher.Algorithm.Equal(oidAES192CBC):
		size = 24
	case params.Cipher.Algorithm.Equal(oidAES256CBC):
		size = 32
	default:
		return nil, fmt.Errorf("the cipher %s is not AES-CBC", params.Cipher.Algorithm)
	}
	var iv []byte
	if _, err := asn1.Unmarshal(params.Cipher.Parameters.FullBytes, &iv); err != nil || len(iv) != aes.BlockSize {
		return nil, errors.New("bad AES-CBC initialization vector")
	}
	if kdf.KeyLength != 0 && kdf.KeyLength != size || kdf.Iterations < 1 || kdf.Iterations > keyMaxIterations {
		return nil, errors.New("bad PBKDF2 parameters")
	}
	if len(info.Data) == 0 || len(info.Data)%aes.BlockSize != 0 {
		return nil, errors.New("bad encrypted key length")
	}
	key, err := pbkdf2.Key(prf, pass, kdf.Salt, kdf.Iterations, size)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	data := bytes.Clone(info.Data)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, data)
	n := int(data[len(data)-1])
	if n < 1 || n > aes.BlockSize || !bytes.Equal(data[len(data)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errors.New("wrong password")
	}
	return data[:len(data)-n], nil
}

// loadedKeys are the keys LoadKey has read, by path, with the contents of their files.
var (
	loadedKeys   = map[string]loadedKey{}
	loadedKeysMu sync.Mutex
)

// loadedKey is a key LoadKey has read, with the contents of its file.
type loadedKey struct {
	file []byte
	key  crypto.Signer
}

// LoadKey reads the first PEM block of path as a private key: PKCS#8 RSA, ECDSA P-256 or ML-DSA-65,
// encrypted or not, PKCS#1 RSA, or SEC1 ECDSA P-256; a key is read again only when its file
// changes; the password of an encrypted key is that of the CA keys, KeyPassword.
func LoadKey(path string) (crypto.Signer, error) {
	return LoadKeyWith(path, func() (string, error) { return KeyPassword(false) })
}

// LoadKeyWith is LoadKey with the password of an encrypted key from password.
func LoadKeyWith(path string, password func() (string, error)) (crypto.Signer, error) {
	b, err := FS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	loadedKeysMu.Lock()
	loaded, ok := loadedKeys[path]
	loadedKeysMu.Unlock()
	if ok && bytes.Equal(loaded.file, b) {
		return loaded.key, nil
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %q", path)
	}
	der := block.Bytes
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		pass, err := password()
		if err != nil {
			return nil, fmt.Errorf("%q is encrypted: %w", path, err)
		}
		if der, err = decryptKeyDER(der, pass); err != nil {
			return nil, fmt.Errorf("%q: %w", path, err)
		}
	}
	var key any
	if key, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(der); err != nil {
			if key, err = x509.ParseECPrivateKey(der); err != nil {
				return nil, fmt.Errorf("no RSA, ECDSA or ML-DSA private key in %q", path)
			}
		}
	}
	var signer crypto.Signer
	switch k := key.(type) {
	case *rsa.PrivateKey:
		signer = k
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("the ECDSA key in %q is not on the curve P-256", path)
		}
		signer = k
	case *mldsa.PrivateKey:
		if params := k.PublicKey().Parameters(); params != mldsa.MLDSA65() {
			return nil, fmt.Errorf("the ML-DSA key in %q is %s, not ML-DSA-65", path, params)
		}
		signer = k
	default:
		return nil, fmt.Errorf("the key in %q is not an RSA, ECDSA P-256 or ML-DSA-65 key", path)
	}
	loadedKeysMu.Lock()
	loadedKeys[path] = loadedKey{file: b, key: signer}
	loadedKeysMu.Unlock()
	return signer, nil
}
