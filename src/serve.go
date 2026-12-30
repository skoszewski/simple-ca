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
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/acme"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/oidc"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// ---- serve ------------------------------------------------------------------

// servedFiles are the files served for each CA, by URL name: the file of the CA directory they
// are read from, their content type, and whether they are served as the DER of its PEM block.
var servedFiles = map[string]struct {
	source, contentType string
	der                 bool
}{
	"ca_cert.crt": {"ca_cert.pem", "application/pkix-cert", true},
	"ca_cert.pem": {"ca_cert.pem", "application/x-pem-file", false},
	"crl.crl":     {"crl.pem", "application/pkix-crl", true},
	"crl.pem":     {"crl.pem", "application/x-pem-file", false},
}

var (
	oidPKCS7Data       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

// tailwindPath is the URL of the browser build of Tailwind CSS, tailwindJS, which every page loads
// after the style of its theme; it is dist/index.global.js of the npm package @tailwindcss/browser, under the MIT licence
// of assets/tailwindcss-browser-LICENSE.
const tailwindPath = "/assets/tailwindcss-browser-4.3.3.js"

//go:embed assets/tailwindcss-browser-4.3.3.js
var tailwindJS []byte

// tailwindHandler serves tailwindJS at tailwindPath, where the pages of serve and of the webuis
// load it from.
var tailwindHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(tailwindJS)
})

// statusWriter is a ResponseWriter keeping the status of the answer, for the request log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// shutdownWait is how long serve waits for the requests in progress when it stops, the
// WriteTimeout of its server.
const shutdownWait = 60 * time.Second

/*
runHTTPServer serves handler on the TCP port of address, over HTTPS with the certificate chain in
the PEM file tlsCert and its key in tlsKey, encrypted with the password tlsPass, when they are
given, logging each request with requestLog; listening is called with the origin of the server,
such as http://127.0.0.1:8080, once it listens. It returns the error of the server when it fails, and nil when ctx is done and the
requests in progress have finished; those still running after shutdownWait are cut off, and that
is an error.
*/
func runHTTPServer(ctx context.Context, handler http.Handler, address string, port int, tlsCert, tlsKey, tlsPass string,
	listening func(origin string)) error {
	if address == "" {
		return errors.New("--address must not be empty; 0.0.0.0 is all interfaces")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("--port must be from 1 to 65535, got %d", port)
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "same-origin")
			if !requestLog {
				handler.ServeHTTP(w, r)
				return
			}
			sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			handler.ServeHTTP(sw, r)
			slog.Info("http.request", "method", r.Method, "path", clipValue(r.URL.Path), "status", sw.status,
				"client", clientAddr(r).String())
		})}
	if tlsCert != "" {
		chain, err := os.ReadFile(tlsCert)
		if err != nil {
			return err
		}
		var certificate tls.Certificate
		for block, rest := pem.Decode(chain); block != nil; block, rest = pem.Decode(rest) {
			if block.Type == "CERTIFICATE" {
				certificate.Certificate = append(certificate.Certificate, block.Bytes)
			}
		}
		if len(certificate.Certificate) == 0 {
			return fmt.Errorf("no CERTIFICATE PEM block in %q", tlsCert)
		}
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return fmt.Errorf("%q: %w", tlsCert, err)
		}
		key, err := simpleca.LoadKeyWith(tlsKey, func() (string, error) { return tlsPass, nil })
		if err != nil {
			return err
		}
		if !key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(leaf.PublicKey) {
			return fmt.Errorf("the key in %q does not match the certificate in %q", tlsKey, tlsCert)
		}
		certificate.PrivateKey = key
		server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}}
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	served := make(chan error, 1)
	if server.TLSConfig != nil {
		listening("https://" + listener.Addr().String())
		go func() { served <- server.ServeTLS(listener, "", "") }()
	} else {
		listening("http://" + listener.Addr().String())
		go func() { served <- server.Serve(listener) }()
	}
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}

	// The listener is closed at once, and the requests in progress get shutdownWait to finish.
	wait, cancel := context.WithTimeout(context.Background(), shutdownWait)
	defer cancel()
	if err := server.Shutdown(wait); err != nil {
		return errors.Join(fmt.Errorf("the requests still running after %v were cut off: %w", shutdownWait, err),
			server.Close())
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// templateFiles are the pages of serve, in the style of Tailwind CSS from its browser build:
// index.html, the list of the CAs; sign.html, the signing form; tokens.html, certs.html,
// audit.html and secrets.html, the tokens, the certificates, the audit log and the secrets of the
// CAs, with the parts they share in webui-common.html; token-setup.html, the setup code page;
// get-secret.html, the page showing a secret once; token-describe.html, the page describing a token;
// help.html, the help page; oidc-callback.html, the page the OIDC provider sends the
// browser back to; self-cert.html, the page of the user certificate of the OIDC user signed in; and theme.html, the colours all of them share and the version line below each
// of them.
//
//go:embed templates/*.html
var templateFiles embed.FS

// pageFuncs are the functions of the templates of the pages: json, which writes a value as JSON,
// version, the version of simple-ca, tailwind, tailwindPath, asset, the address of a file below
// /assets/, helpLink, the route of the help page, and docsLink, downloadsLink, aptLink and
// dnfLink, the addresses of the guides, the downloads and the apt and dnf repositories of siteURL, each
// empty when it has none.
var pageFuncs = template.FuncMap{"json": func(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}, "version": version, "tailwind": func() string { return tailwindPath }, "asset": func(name string) string { return "/assets/" + name },
	"helpLink": func() string { return helpPath }, "docsLink": func() string { return siteLink(docsPath) },
	"downloadsLink": func() string { return sitePartLink(downloadsPath) }, "aptLink": func() string { return sitePartLink(aptPath) },
	"dnfLink": func() string { return sitePartLink(dnfPath) }}

// pageTemplates are templateFiles parsed with pageFuncs, each named after its file.
var pageTemplates = template.Must(template.New("").Funcs(pageFuncs).ParseFS(templateFiles, "templates/*.html"))

// pageTheme returns the CSS of the colours of theme.json of the CA in caDir for its pages, empty
// without the file, or when it does not read, which is logged.
func pageTheme(caDir string) template.CSS {
	theme, err := simpleca.LoadTheme(caDir)
	if err != nil {
		slog.Error("serve.error", "dir", caDir, "error", err.Error())
	}
	css, _ := theme.CSS(filepath.Join(caDir, simpleca.ThemeFile))
	return css
}

// indexCA is a CA of the index page: its subject, the fields of its certificate, its role, Root
// CA, Subordinate CA or External CA, its expiry as "expired" or the days left, whether fewer than
// 30 days are left, its SHA-256 fingerprint in four groups of eight bytes, its CRL, with the time
// of its next update and whether that time has passed, the URL path of its files, the URLs of its
// ACME directory and signing API, and the ID of its row, the name of an issuing CA.
type indexCA struct {
	cert.SubjectView
	Role, Issuer, Serial, Expiry, Key, CRL, Path, ACME, API, SignForm, ID string
	NotBefore, NotAfter, CRLNext                                          time.Time
	ExpiresSoon, CRLOverdue                                               bool
	Fingerprint                                                           []string
}

// issuingCADir returns the directory of the issuing CA the path value ca of r names, and false
// when it names none, or an external CA.
func issuingCADir(rootDir string, r *http.Request) (string, bool) {
	ca := r.PathValue("ca")
	dir := filepath.Join(rootDir, ca)
	if !simpleca.IssuingCAExists(rootDir, ca) || simpleca.CheckOperable(dir) != nil {
		return "", false
	}
	return dir, true
}

// newServeMux returns the handler serving an index page at /, the files of servedFiles of the
// root CA in rootDir at /NAME, those of each of its issuing CAs at /CA/NAME, and ca_bundle.pem of
// the root CA, also as the PKCS#7 file ca_bundle.p7b and the Apple configuration profile
// trust.mobileconfig. The files are read on each request. With
// acme.domains in simple-ca.json, it also serves the ACME server of each CA whose key is there.
// The signing API and form take the client of a request from the X-Forwarded-For header of
// trustedProxies. It shows the help of the signing API at helpPath and, with siteDir, the guides,
// the downloads and the apt and dnf repositories of the site at docsPath and siteParts, the
// colours of the root CA for its pages at siteThemePath, and the introduction of simple-ca on the
// root page. With webui, it serves the token
// page at tokensPath and the certificate page at certsPath. The setup codes of the tokens are
// exchanged for them at /api/token-setup and on the page /token-setup, and with oidc in
// simple-ca.json, the ID tokens of the OIDC sign-in at /api/oidc-token, and their tokens of the scope self-cert at /api/self-cert.
func newServeMux(rootDir string, webui bool) *serveMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		var cas []indexCA
		var title string
		cfg, err := simpleca.LoadConfig(rootDir)
		if err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
			http.Error(w, "could not read the configuration", http.StatusInternalServerError)
			return
		}
		origin := requestOrigin(r)
		dirs := []string{""}
		entries, _ := simpleca.FS.ReadDir(rootDir)
		for _, e := range entries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && simpleca.FileExists(filepath.Join(rootDir, e.Name(), "ca_cert.pem")) {
				dirs = append(dirs, e.Name())
			}
		}
		for _, name := range dirs {
			dir := filepath.Join(rootDir, name)
			crt, err := simpleca.LoadCert(filepath.Join(dir, "ca_cert.pem"))
			if err != nil {
				slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
				http.Error(w, "could not read the CA certificates", http.StatusInternalServerError)
				return
			}
			fingerprint := sha256.Sum256(crt.Raw)
			ca := indexCA{
				SubjectView: cert.NewSubjectView(cert.NameString(crt.Subject)),
				Role:        "Root CA",
				Issuer:      cert.NameString(crt.Issuer),
				Serial:      cert.SerialHex(crt.SerialNumber),
				NotBefore:   crt.NotBefore,
				NotAfter:    crt.NotAfter,
				Expiry:      "expired",
				Key:         cert.KeyOf(crt).String(),
				Fingerprint: []string{cert.ColonHex(fingerprint[:8]), cert.ColonHex(fingerprint[8:16]),
					cert.ColonHex(fingerprint[16:24]), cert.ColonHex(fingerprint[24:])},
				Path: "/",
			}
			if left := time.Until(crt.NotAfter); left > 0 {
				days := int(math.Ceil(left.Hours() / 24))
				ca.Expiry = fmt.Sprintf("%d days left", days)
				if days == 1 {
					ca.Expiry = "1 day left"
				}
				ca.ExpiresSoon = days < 30
			}
			if name == "" {
				title = crt.Subject.CommonName
			} else {
				ca.Role, ca.Path, ca.ID = "Subordinate CA", "/"+name+"/", name
			}
			if len(cfg.ACME.Domains) > 0 && simpleca.FileExists(filepath.Join(dir, "ca_key.pem")) {
				ca.ACME = origin + ca.Path + "acme/directory"
			}
			if tokens.Exists(dir) && simpleca.FileExists(filepath.Join(dir, "ca_key.pem")) {
				ca.API = origin + ca.Path + "api/sign"
			}
			if simpleca.FileExists(filepath.Join(dir, "ca_key.pem")) {
				ca.SignForm = origin + ca.Path + "sign"
			}
			if simpleca.CheckOperable(dir) != nil {
				ca.Role = "External CA"
			}
			if b, err := simpleca.FS.ReadFile(filepath.Join(dir, "crl.pem")); err == nil && ca.Role != "External CA" {
				ca.CRL = "unreadable"
				if block, _ := pem.Decode(b); block != nil {
					if crl, err := x509.ParseRevocationList(block.Bytes); err == nil {
						ca.CRL = fmt.Sprintf("number %s, %d revoked", crl.Number, len(crl.RevokedCertificateEntries))
						ca.CRLNext, ca.CRLOverdue = crl.NextUpdate, time.Now().After(crl.NextUpdate)
					}
				}
			}
			cas = append(cas, ca)
		}
		// The introduction of simple-ca leads to the downloads and the repositories of a site directory.
		var intro *landing
		if parts := (landing{"/", siteHas(downloadsPath), siteHas(aptPath), siteHas(dnfPath)}); parts.Downloads || parts.Apt || parts.Dnf {
			intro = &parts
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := pageTemplates.ExecuteTemplate(w, "index.html", struct {
			Title   string
			WebUI   bool
			Landing *landing
			Theme   template.CSS
			CAs     []indexCA
		}{title, webui, intro, pageTheme(rootDir), cas}); err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
		}
	})
	mux.Handle("GET "+tailwindPath, tailwindHandler)
	mux.Handle("GET /assets/webui/{file}", scriptHandler(webui, siteDir != ""))
	serve := func(w http.ResponseWriter, r *http.Request, dir, name string) {
		f, ok := servedFiles[name]
		if !ok {
			f.source, f.contentType = name, "application/x-pem-file"
		}
		// An external CA publishes its certificate alone.
		if f.source != "ca_cert.pem" && simpleca.CheckOperable(dir) != nil {
			http.NotFound(w, r)
			return
		}
		b, err := simpleca.FS.ReadFile(filepath.Join(dir, f.source))
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
			http.Error(w, "could not read the file", http.StatusInternalServerError)
			return
		}
		if f.der {
			block, _ := pem.Decode(b)
			if block == nil {
				slog.Error("serve.error", "path", r.URL.Path, "error", "no PEM block in "+filepath.Join(dir, f.source))
				http.Error(w, "could not read the file", http.StatusInternalServerError)
				return
			}
			b = block.Bytes
		}
		w.Header().Set("Content-Type", f.contentType)
		w.Write(b)
	}

	mux.HandleFunc("GET /ca_bundle.pem", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, rootDir, "ca_bundle.pem")
	})
	mux.HandleFunc("GET /ca_bundle.p7b", func(w http.ResponseWriter, r *http.Request) {
		b, err := simpleca.FS.ReadFile(filepath.Join(rootDir, "ca_bundle.pem"))
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
			http.Error(w, "could not read the file", http.StatusInternalServerError)
			return
		}
		var certs []byte
		for rest := b; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				certs = append(certs, block.Bytes...)
			}
		}

		// The certificates of ca_bundle.pem as a degenerate PKCS#7 SignedData of RFC 2315, with no
		// content and no signers.
		emptySet := asn1.RawValue{Tag: asn1.TagSet, IsCompound: true}
		signedData, err := asn1.Marshal(struct {
			Version          int
			DigestAlgorithms asn1.RawValue
			ContentInfo      struct{ ContentType asn1.ObjectIdentifier }
			Certificates     asn1.RawValue
			SignerInfos      asn1.RawValue
		}{
			Version:          1,
			DigestAlgorithms: emptySet,
			ContentInfo:      struct{ ContentType asn1.ObjectIdentifier }{oidPKCS7Data},
			Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs},
			SignerInfos:      emptySet,
		})
		if err == nil {
			b, err = asn1.Marshal(struct {
				ContentType asn1.ObjectIdentifier
				Content     asn1.RawValue
			}{oidPKCS7SignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedData}})
		}
		if err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
			http.Error(w, "could not build the file", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-pkcs7-certificates")
		w.Write(b)
	})
	mux.HandleFunc("GET /trust.mobileconfig", func(w http.ResponseWriter, r *http.Request) {
		trustProfile(w, r, rootDir)
	})
	for name := range servedFiles {
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			serve(w, r, rootDir, name)
		})
		mux.HandleFunc("GET /{ca}/"+name, func(w http.ResponseWriter, r *http.Request) {
			ca := r.PathValue("ca")
			if !simpleca.IssuingCAExists(rootDir, ca) {
				http.NotFound(w, r)
				return
			}
			serve(w, r, filepath.Join(rootDir, ca), name)
		})
	}

	// The ACME server of the root CA at /acme/ and of each issuing CA at /CA/acme/.
	acmeServer := acme.NewServer()
	for _, p := range []string{"directory", "new-nonce", "new-account", "new-order", "revoke-cert", "acct/{id}",
		"acct/{id}/orders", "order/{id}", "order/{id}/finalize", "authz/{id}", "chall/{id}/{type}", "cert/{id}"} {
		mux.HandleFunc("/acme/"+p, func(w http.ResponseWriter, r *http.Request) {
			acmeServer.Handle(w, r, rootDir, rootDir, "/acme", strings.TrimPrefix(r.URL.Path, "/acme/"))
		})
		mux.HandleFunc("/{ca}/acme/"+p, func(w http.ResponseWriter, r *http.Request) {
			dir, ok := issuingCADir(rootDir, r)
			if !ok {
				http.NotFound(w, r)
				return
			}
			prefix := "/" + r.PathValue("ca") + "/acme"
			acmeServer.Handle(w, r, rootDir, dir, prefix, strings.TrimPrefix(r.URL.Path, prefix+"/"))
		})
	}

	// The exchange of the setup codes of the tokens of all the CAs at /api/token-setup, and on the
	// page /token-setup.
	mux.HandleFunc("POST /api/token-setup", func(w http.ResponseWriter, r *http.Request) {
		apiTokenSetup(w, r, rootDir)
	})
	mux.HandleFunc("GET /token-setup", func(w http.ResponseWriter, r *http.Request) {
		tokenSetupPage(w, r, rootDir)
	})
	mux.HandleFunc("POST /token-setup", func(w http.ResponseWriter, r *http.Request) {
		tokenSetupPage(w, r, rootDir)
	})

	// The secrets of all the CAs, taken with their one-time codes at /api/get-secret, and on the
	// page /get-secret.
	mux.HandleFunc("POST /api/get-secret", func(w http.ResponseWriter, r *http.Request) {
		apiGetSecret(w, r, rootDir)
	})
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /get-secret", func(w http.ResponseWriter, r *http.Request) {
			getSecretPage(w, r, rootDir)
		})
	}

	// The links of the index page, by the token of the request.
	mux.HandleFunc("GET /api/links", func(w http.ResponseWriter, r *http.Request) {
		apiLinks(w, r, rootDir, webui)
	})

	// The OpenID Connect discovery document and the keys of the tokens of the root CA, and of each
	// issuing CA below /CA.
	for path, discovery := range map[string]bool{".well-known/openid-configuration": true, "jwks.json": false} {
		mux.HandleFunc("GET /"+path, func(w http.ResponseWriter, r *http.Request) {
			serveTokenIssuer(w, r, rootDir, "", discovery)
		})
		mux.HandleFunc("GET /{ca}/"+path, func(w http.ResponseWriter, r *http.Request) {
			serveTokenIssuer(w, r, rootDir, r.PathValue("ca"), discovery)
		})
	}

	// The description of a token of any of the CAs at /api/token-describe, as token describe does,
	// and the page /token-describe calling it.
	mux.HandleFunc("POST /api/token-describe", func(w http.ResponseWriter, r *http.Request) {
		apiTokenDescribe(w, r, rootDir)
	})
	mux.HandleFunc("GET /token-describe", func(w http.ResponseWriter, r *http.Request) {
		tokenDescribePage(w, r, rootDir)
	})

	// The OIDC sign-in.
	oidcClient := oidc.NewClient(rootDir)
	mux.HandleFunc("GET /api/oidc", oidcClient.APISettings)
	mux.HandleFunc("GET /api/sso", oidcClient.APISSO)
	mux.HandleFunc("POST /api/oidc-token", oidcClient.APIToken)
	mux.HandleFunc("POST /api/self-cert", oidcClient.APISelfCert)
	mux.HandleFunc("GET "+oidc.CallbackPath, oidcClient.CallbackPage)
	// The page of the user certificate of the OIDC user signed in, not found while the sign-in is
	// off.
	mux.HandleFunc("GET /self-cert", func(w http.ResponseWriter, r *http.Request) {
		if !oidcClient.Configured(w) {
			return
		}
		caCert, err := simpleca.LoadCert(filepath.Join(rootDir, "ca_cert.pem"))
		if err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
			http.Error(w, "could not read the CA", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := pageTemplates.ExecuteTemplate(w, "self-cert.html", struct {
			Title string
			Theme template.CSS
		}{caCert.Subject.CommonName, pageTheme(rootDir)}); err != nil {
			slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
		}
	})

	// The JWTs of the token types for the tokens of the root CA at /api/federation-token and of each
	// issuing CA at /CA/api/federation-token.
	mux.HandleFunc("POST /api/federation-token", func(w http.ResponseWriter, r *http.Request) {
		apiFederationToken(w, r, rootDir)
	})
	mux.HandleFunc("POST /{ca}/api/federation-token", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := issuingCADir(rootDir, r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		apiFederationToken(w, r, dir)
	})

	// The signing API of the root CA at /api/sign and of each issuing CA at /CA/api/sign.
	mux.HandleFunc("POST /api/sign", func(w http.ResponseWriter, r *http.Request) {
		apiSign(w, r, rootDir, false)
	})
	mux.HandleFunc("GET /api/sign", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("POST /{ca}/api/sign", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := issuingCADir(rootDir, r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		apiSign(w, r, dir, false)
	})
	mux.HandleFunc("GET /{ca}/api/sign", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := issuingCADir(rootDir, r); !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})

	// The CRLs of the root CA at /api/crl and of each issuing CA at /CA/api/crl.
	mux.HandleFunc("POST /api/crl", func(w http.ResponseWriter, r *http.Request) {
		apiCRL(w, r, rootDir, rootDir)
	})
	mux.HandleFunc("GET /api/crl", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("POST /{ca}/api/crl", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := issuingCADir(rootDir, r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		apiCRL(w, r, rootDir, dir)
	})
	mux.HandleFunc("GET /{ca}/api/crl", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := issuingCADir(rootDir, r); !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})

	// The CA certificates an issuing CA of path length 1 signs at /CA/api/sign-ca.
	mux.HandleFunc("POST /{ca}/api/sign-ca", func(w http.ResponseWriter, r *http.Request) {
		dir, ok := issuingCADir(rootDir, r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		apiSign(w, r, dir, true)
	})
	mux.HandleFunc("GET /{ca}/api/sign-ca", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := issuingCADir(rootDir, r); !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})

	// /CA and /CA/ of an issuing CA redirect to its section of the index page.
	for _, pattern := range []string{"GET /{ca}", "GET /{ca}/{$}"} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !simpleca.IssuingCAExists(rootDir, r.PathValue("ca")) {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, (&url.URL{Path: "/", Fragment: r.PathValue("ca")}).String(), http.StatusFound)
		})
	}

	// The signing form of the root CA at /sign and of each issuing CA at /CA/sign.
	for _, method := range []string{"GET", "POST"} {
		mux.HandleFunc(method+" /sign", func(w http.ResponseWriter, r *http.Request) {
			signPage(w, r, rootDir, "/sign")
		})
		mux.HandleFunc(method+" /{ca}/sign", func(w http.ResponseWriter, r *http.Request) {
			dir, ok := issuingCADir(rootDir, r)
			if !ok {
				http.NotFound(w, r)
				return
			}
			signPage(w, r, dir, "/"+r.PathValue("ca")+"/sign")
		})
	}

	// The help at helpPath and the token, certificate, audit and secret pages are served by a mux in
	// front of the routes of the CAs.
	top := http.NewServeMux()
	top.HandleFunc("GET "+helpPath+"{$}", func(w http.ResponseWriter, r *http.Request) {
		helpPage(w, r, rootDir)
	})
	top.Handle("GET "+strings.TrimSuffix(helpPath, "/"), http.RedirectHandler(helpPath, http.StatusTemporaryRedirect))
	if siteDir != "" {
		for _, path := range append([]string{docsPath}, siteParts...) {
			top.Handle("GET "+path, siteHandler)
			top.HandleFunc("GET "+strings.TrimSuffix(path, "/"), func(w http.ResponseWriter, r *http.Request) {
				if !siteHas(path) {
					http.NotFound(w, r)
					return
				}
				http.Redirect(w, r, path, http.StatusTemporaryRedirect)
			})
		}
		top.HandleFunc("GET "+siteThemePath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Write([]byte(pageTheme(rootDir)))
		})
	}
	if webui {
		for path, scope := range map[string]string{tokensPath: "tokens", certsPath: "certs", auditPagePath: "audit",
			secretsPath: "secrets"} {
			top.Handle(path, http.StripPrefix(strings.TrimSuffix(path, "/"), (&webuiServer{rootDir: rootDir, scope: scope}).mux()))
		}
	}
	top.Handle("/", mux)
	return &serveMux{ServeMux: top, acme: acmeServer}
}

// serveMux is the handler of serve with the ACME server it holds, whose validations serve waits
// for when it stops.
type serveMux struct {
	*http.ServeMux
	acme *acme.Server
}

// crossOrigin refuses the requests a browser sends from another origin, other than the safe
// methods.
var crossOrigin http.CrossOriginProtection

// ServeHTTP serves r unless crossOrigin refuses it, before any route or the guard sees it.
func (s *serveMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := crossOrigin.Check(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	s.ServeMux.ServeHTTP(w, r)
}

// init sets the hooks of the ACME server and the OIDC sign-in.
func init() {
	acme.ClientAddr = clientAddr
	acme.Origin = requestOrigin
	oidc.ClientAddr = clientAddr
	oidc.StatusError = func(status int, format string, args ...any) error { return apiErr(status, format, args...) }
	oidc.ErrorStatus = func(err error) (int, string, bool) {
		var e *apiError
		if errors.As(err, &e) {
			return e.status, e.msg, true
		}
		return 0, "", false
	}
	oidc.Reply = webuiReply
	oidc.Fail = webuiFail
	oidc.Attempt = func(w http.ResponseWriter, r *http.Request, dir string, try func() error) error {
		return guard.attempt(w, r, dir, try)
	}
	oidc.Bearer = func(w http.ResponseWriter, r *http.Request, dir, scope string) (string, string, *tokens.APIToken, bool) {
		s := &webuiServer{rootDir: dir, scope: scope}
		if !s.authenticate(w, r) {
			return "", "", nil, false
		}
		return s.user, s.userCA, s.userToken, true
	}
	oidc.Page = func(w io.Writer, rootDir, title string) error {
		return pageTemplates.ExecuteTemplate(w, "oidc-callback.html", struct {
			Title string
			Theme template.CSS
		}{title, pageTheme(rootDir)})
	}
}
