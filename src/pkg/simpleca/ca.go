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

// Package simpleca is the base of simple-ca: the settings of simple-ca.json, the files and keys of
// a CA, the helpers, the file lock and the audit log.
package simpleca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path/filepath"
)

/*
RealDir returns the directory dir a user names, as a CA directory or an output directory, made
absolute with its symbolic links followed, so that the files beneath it are named without links,
which FS refuses. A directory that cannot be resolved, such as one not made yet, is returned
absolute, and the calls on it give the error.
*/
func RealDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

// LocateCA returns the root CA directory of the CA in caDir and the name of that CA as an
// issuing CA: caDir and "" for a self-signed root CA, else the directory above caDir, where the
// root CA keeps its issuing CAs, and the name of caDir.
func LocateCA(caDir string) (rootDir, issuingCA string, err error) {
	abs, err := filepath.Abs(caDir)
	if err != nil {
		return "", "", err
	}
	certPath := filepath.Join(abs, "ca_cert.pem")
	if !FileExists(certPath) {
		return "", "", fmt.Errorf("CA certificate not found in %q", caDir)
	}
	cert, err := LoadCert(certPath)
	if err != nil {
		return "", "", err
	}
	if bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return abs, "", nil
	}
	return filepath.Dir(abs), filepath.Base(abs), nil
}

// LoadCert reads the first PEM block of path as a certificate.
func LoadCert(path string) (*x509.Certificate, error) {
	b, err := FS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE PEM block in %q", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// FileExists reports whether path exists and is not a directory.
func FileExists(path string) bool {
	info, err := FS.Stat(path)
	return err == nil && !info.IsDir()
}

// CertificatesDBFile is the certificate database of a CA directory.
const CertificatesDBFile = "certificates-db.json"

// CheckOperable returns an error when caDir holds an external CA: a CA under the root CA with
// neither ca_key.pem nor certificates-db.json, of which simple-ca only shows and publishes the certificate. It returns
// nil for the root CA, for any other CA and for a directory that holds no CA.
func CheckOperable(caDir string) error {
	_, id, err := LocateCA(caDir)
	if err != nil || id == "" || FileExists(filepath.Join(caDir, "ca_key.pem")) || FileExists(filepath.Join(caDir, CertificatesDBFile)) {
		return nil
	}
	return fmt.Errorf("%q holds the external CA %q, of which simple-ca only shows and publishes the certificate",
		caDir, id)
}

// CAIDs returns the IDs of the root CA in rootDir, empty, and of its issuing CAs, without the
// external CAs of CheckOperable.
func CAIDs(rootDir string) []string {
	ids := []string{""}
	entries, _ := FS.ReadDir(rootDir)
	for _, e := range entries {
		if e.IsDir() && KebabCaseRE.MatchString(e.Name()) && FileExists(filepath.Join(rootDir, e.Name(), "ca_cert.pem")) &&
			CheckOperable(filepath.Join(rootDir, e.Name())) == nil {
			ids = append(ids, e.Name())
		}
	}
	return ids
}
