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

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// trustProfile writes the certificates of ca_bundle.pem of the root CA in rootDir as an unsigned
// Apple configuration profile: the first certificate as a com.apple.security.root payload and each
// other one as a com.apple.security.pkcs1 payload. Its identifiers and UUIDs are derived from the
// SHA-256 of the public keys of the certificates, so a certificate reissued with the same key keeps
// them.
func trustProfile(w http.ResponseWriter, r *http.Request, rootDir string) {
	b, err := os.ReadFile(filepath.Join(rootDir, "ca_bundle.pem"))
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
		http.Error(w, "could not read the file", http.StatusInternalServerError)
		return
	}
	var certs []*x509.Certificate
	for rest := b; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
			http.Error(w, "could not build the file", http.StatusInternalServerError)
			return
		}
		certs = append(certs, crt)
	}
	if len(certs) == 0 {
		slog.Error("serve.error", "path", r.URL.Path, "error", "no certificate in "+filepath.Join(rootDir, "ca_bundle.pem"))
		http.Error(w, "could not build the file", http.StatusInternalServerError)
		return
	}

	// The directory names of the issuing and external CAs, by the DER of their certificates.
	names := map[string]string{}
	entries, _ := os.ReadDir(rootDir)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if crt, err := simpleca.LoadCert(filepath.Join(rootDir, e.Name(), "ca_cert.pem")); err == nil {
			names[string(crt.Raw)] = e.Name()
		}
	}

	// uuid returns h as an RFC 9562 version 8 UUID.
	uuid := func(h [sha256.Size]byte) string {
		u := h[:16]
		u[6] = u[6]&0x0f | 0x80
		u[8] = u[8]&0x3f | 0x80
		return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]))
	}
	esc := func(s string) string {
		var sb strings.Builder
		xml.EscapeText(&sb, []byte(s))
		return sb.String()
	}
	displayName := func(crt *x509.Certificate) string {
		if crt.Subject.CommonName != "" {
			return crt.Subject.CommonName
		}
		return cert.NameString(crt.Subject)
	}

	root := certs[0]
	rootHash := sha256.Sum256(root.RawSubjectPublicKeyInfo)
	id := "simple-ca." + hex.EncodeToString(rootHash[:8])

	var p bytes.Buffer
	p.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
`)
	for i, crt := range certs {
		h := sha256.Sum256(crt.RawSubjectPublicKeyInfo)
		name, payloadType := "root", "com.apple.security.root"
		if i > 0 {
			payloadType = "com.apple.security.pkcs1"
			if name = names[string(crt.Raw)]; name == "" {
				name = hex.EncodeToString(h[:8])
			}
		}
		fmt.Fprintf(&p, `		<dict>
			<key>PayloadCertificateFileName</key>
			<string>%s.cer</string>
			<key>PayloadContent</key>
			<data>%s</data>
			<key>PayloadDescription</key>
			<string>Adds the CA certificate %s.</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>%s.%s</string>
			<key>PayloadType</key>
			<string>%s</string>
			<key>PayloadUUID</key>
			<string>%s</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
`, esc(name), base64.StdEncoding.EncodeToString(crt.Raw), esc(displayName(crt)), esc(displayName(crt)),
			id, esc(name), payloadType, uuid(h))
	}
	fmt.Fprintf(&p, `	</array>
	<key>PayloadDescription</key>
	<string>Adds the trust of the CA %s and its issuing CAs.</string>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>%s</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, esc(displayName(root)), esc(displayName(root)), id,
		uuid(sha256.Sum256(append([]byte("simple-ca trust profile\n"), root.RawSubjectPublicKeyInfo...))))
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Write(p.Bytes())
}
