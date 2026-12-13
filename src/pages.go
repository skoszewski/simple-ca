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
	"html/template"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

// ---- help ------------------------------------------------------------------

// helpPath is the route of the help page for the clients of the signing API.
const helpPath = "/help/"

// helpPage writes the page telling a client how to request a certificate from this server, with
// the origin of the request in its commands.
func helpPage(w http.ResponseWriter, r *http.Request, rootDir string) {
	title := ""
	if caCert, err := simpleca.LoadCert(filepath.Join(rootDir, "ca_cert.pem")); err == nil {
		title = caCert.Subject.CommonName
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplates.ExecuteTemplate(w, "help.html", struct {
		Title, Origin string
		Theme         template.CSS
	}{title, requestOrigin(r), pageTheme(rootDir)}); err != nil {
		slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
	}
}
