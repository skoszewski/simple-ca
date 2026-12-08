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

// Package keytype names the key types of the keys the programs make: rsa, ec and mldsa65.
package keytype

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"strings"
)

// Types are the key types of --key-type: rsa, RSA 4096, ec, ECDSA P-256, and mldsa65, ML-DSA-65.
var Types = []string{"rsa", "ec", "mldsa65"}

// Error returns the error of a key type keyType that is not one of Types, of the option or field
// named what.
func Error(what, keyType string) error {
	return fmt.Errorf("%s %q must be one of %s", what, keyType, strings.Join(Types, ", "))
}

// New returns a new private key of keyType, one of Types.
func New(keyType string) (crypto.Signer, error) {
	switch keyType {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ec":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}
	return nil, Error("key type", keyType)
}

// Of returns the key type of the public key pub: rsa, ec, mldsa65 for an ML-DSA-65 key, or an empty
// string for any other key.
func Of(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "rsa"
	case *ecdsa.PublicKey:
		return "ec"
	case *mldsa.PublicKey:
		if k.Parameters() == mldsa.MLDSA65() {
			return "mldsa65"
		}
	}
	return ""
}
