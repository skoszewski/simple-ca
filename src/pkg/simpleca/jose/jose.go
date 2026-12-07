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

// Package jose signs JWTs with the CA keys, and reads JSON Web Keys and verifies JSON Web
// Signatures.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ErrUnsupportedAlg is the error of VerifyJWS for a JWS algorithm it does not verify.
var ErrUnsupportedAlg = errors.New("unsupported algorithm")

// JWK is the public key of a CA as a JSON Web Key of RFC 7517, without x5c and x5t: the modulus
// and the exponent of an RSA key, the curve and the coordinates of an EC key, or the public key of
// an ML-DSA key of the type AKP (RFC 9964).
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	Pub string `json:"pub,omitempty"`
}

// mldsaParameters are the ML-DSA parameter sets by their JWS algorithm (RFC 9964).
var mldsaParameters = map[string]mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}

// PublicJWK returns the JWK of the RSA, ECDSA P-256 or ML-DSA public key pub, its key ID the JWK
// thumbprint of RFC 7638, the SHA-256 of its required members in lexicographic order.
func PublicJWK(pub crypto.PublicKey) JWK {
	b64 := base64.RawURLEncoding.EncodeToString
	var k JWK
	var members string
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		bytes, _ := p.Bytes()
		k = JWK{Kty: "EC", Crv: "P-256", X: b64(bytes[1:33]), Y: b64(bytes[33:65])}
		members = `{"crv":"` + k.Crv + `","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`
	case *rsa.PublicKey:
		k = JWK{Kty: "RSA", N: b64(p.N.Bytes()), E: b64(big.NewInt(int64(p.E)).Bytes())}
		members = `{"e":"` + k.E + `","kty":"RSA","n":"` + k.N + `"}`
	case *mldsa.PublicKey:
		k = JWK{Kty: "AKP", Pub: b64(p.Bytes())}
		members = `{"alg":"` + JWTAlg(pub) + `","kty":"AKP","pub":"` + k.Pub + `"}`
	}
	thumbprint := sha256.Sum256([]byte(members))
	k.Use, k.Alg, k.Kid = "sig", JWTAlg(pub), b64(thumbprint[:])
	return k
}

// SignJWT returns the JWT of the JSON claims signed with caKey, RS256 for an RSA key, ES256 for
// an ECDSA P-256 key and pure ML-DSA with an empty context for an ML-DSA key (RFC 9964), its
// header naming the key by its JWK thumbprint.
func SignJWT(caKey crypto.Signer, claims []byte) (string, error) {
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{JWTAlg(caKey.Public()), PublicJWK(caKey.Public()).Kid, "JWT"})
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	var sig []byte
	switch k := caKey.(type) {
	case *mldsa.PrivateKey:
		sig, err = k.Sign(nil, []byte(signed), nil)
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	case *ecdsa.PrivateKey:
		// An ES256 signature is r and s of 32 bytes each, not ASN.1 (RFC 7518 3.4).
		var r, s *big.Int
		if r, s, err = ecdsa.Sign(rand.Reader, k, digest[:]); err == nil {
			sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}
	default:
		err = errors.New("the CA key is not an RSA, ECDSA P-256 or ML-DSA key")
	}
	if err != nil {
		return "", err
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// JWTAlg returns the JWS algorithm of the JWTs the key of pub signs: ES256 for an ECDSA key,
// the name of its parameter set, such as ML-DSA-65, for an ML-DSA key, and RS256 for an RSA key.
func JWTAlg(pub crypto.PublicKey) string {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return "ES256"
	case *mldsa.PublicKey:
		return p.Parameters().String()
	}
	return "RS256"
}

// ParseJWK returns the public key of a JSON Web Key, RSA of at most 8192 bits, EC P-256, P-384 or
// P-521, Ed25519, or AKP ML-DSA-44, ML-DSA-65 or ML-DSA-87, and its thumbprint of RFC 7638.
func ParseJWK(raw json.RawMessage) (crypto.PublicKey, string, error) {
	var k struct{ Kty, Crv, X, Y, N, E, Alg, Pub string }
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, "", err
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil
		}
		return b
	}
	var pub crypto.PublicKey
	var members string
	switch k.Kty {
	case "RSA":
		n, e := decode(k.N), decode(k.E)
		if len(n) == 0 || len(n) > 1024 || len(e) == 0 || len(e) > 4 {
			return nil, "", errors.New("invalid RSA key")
		}
		pub = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		members = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, k.E, k.N)
	case "EC":
		curves := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}
		curve, ok := curves[k.Crv]
		if !ok {
			return nil, "", fmt.Errorf("unsupported curve %q", k.Crv)
		}
		size := (curve.Params().BitSize + 7) / 8
		x, y := decode(k.X), decode(k.Y)
		if len(x) != size || len(y) != size {
			return nil, "", errors.New("invalid EC key")
		}
		ecKey, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, "", err
		}
		pub = ecKey
		members = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Crv, k.X, k.Y)
	case "OKP":
		x := decode(k.X)
		if k.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return nil, "", errors.New("invalid or unsupported OKP key")
		}
		pub = ed25519.PublicKey(x)
		members = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, k.X)
	case "AKP":
		params, ok := mldsaParameters[k.Alg]
		if !ok {
			return nil, "", fmt.Errorf("unsupported AKP algorithm %q", k.Alg)
		}
		key := decode(k.Pub)
		if len(key) != params.PublicKeySize() {
			return nil, "", errors.New("invalid ML-DSA key")
		}
		mldsaKey, err := mldsa.NewPublicKey(params, key)
		if err != nil {
			return nil, "", err
		}
		pub = mldsaKey
		members = fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, k.Alg, k.Pub)
	default:
		return nil, "", fmt.Errorf("unsupported key type %q", k.Kty)
	}
	sum := sha256.Sum256([]byte(members))
	return pub, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// SplitJWT returns the decoded header, claims and signature of the compact JWT token, and its
// signed part, the encoded header and claims; an error when it has not three base64url parts.
func SplitJWT(token string) (header, claims, sig, signed []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, nil, nil, errors.New("not a JWT")
	}
	header, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	claims, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, nil, nil, nil, errors.New("not a JWT")
	}
	return header, claims, sig, []byte(parts[0] + "." + parts[1]), nil
}

// VerifyJWS checks the signature sig of signed by pub with the JWS algorithm alg.
func VerifyJWS(alg string, pub crypto.PublicKey, signed, sig []byte) error {
	verifyEC := func(curve elliptic.Curve, h crypto.Hash) error {
		k, ok := pub.(*ecdsa.PublicKey)
		size := (curve.Params().BitSize + 7) / 8
		if !ok || k.Curve != curve || len(sig) != 2*size {
			return errors.New("the key or the signature does not fit the algorithm")
		}
		d := h.New()
		d.Write(signed)
		if !ecdsa.Verify(k, d.Sum(nil), new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])) {
			return errors.New("invalid signature")
		}
		return nil
	}
	switch alg {
	case "RS256":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("the key does not fit the algorithm")
		}
		h := sha256.Sum256(signed)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig)
	case "ES256":
		return verifyEC(elliptic.P256(), crypto.SHA256)
	case "ES384":
		return verifyEC(elliptic.P384(), crypto.SHA384)
	case "ES512":
		return verifyEC(elliptic.P521(), crypto.SHA512)
	case "EdDSA":
		k, ok := pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(k, signed, sig) {
			return errors.New("invalid signature")
		}
		return nil
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		k, ok := pub.(*mldsa.PublicKey)
		if !ok || k.Parameters() != mldsaParameters[alg] {
			return errors.New("the key does not fit the algorithm")
		}
		if mldsa.Verify(k, signed, sig, nil) != nil {
			return errors.New("invalid signature")
		}
		return nil
	}
	return fmt.Errorf("%w %q", ErrUnsupportedAlg, alg)
}
