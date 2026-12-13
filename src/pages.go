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
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

// ---- help and docs ----------------------------------------------------------

// helpPath is the route of the help page for the clients of the signing API, and docsPath that of
// the guides of serve --docs.
const (
	helpPath = "/help/"
	docsPath = "/docs/"
)

// docsFiles holds the pages of the guides, which tools/docs-html writes to docs/ through
// ./build.py docs, and only docs/.gitkeep in an executable built without them.
//
//go:embed all:docs
var docsFiles embed.FS

// docsSite is the directory of the pages of the guides.
var docsSite, _ = fs.Sub(docsFiles, "docs")

// errNoGuides is the error of docsPages for a site without the index of the guides.
var errNoGuides = errors.New("this executable has no guides; build it with ./build.py")

// docsPages returns the pages of the guides of site, each an html/template page parsed with the
// templates of the pages of serve and named after its path; it fails with errNoGuides when site has
// no index.html, and when a page does not parse.
func docsPages(site fs.FS) (map[string]*template.Template, error) {
	pages := map[string]*template.Template{}
	err := fs.WalkDir(site, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(p) != ".html" {
			return err
		}
		content, err := fs.ReadFile(site, p)
		if err != nil {
			return err
		}
		t, err := template.New("").Funcs(pageFuncs).ParseFS(templateFiles, "templates/*.html")
		if err != nil {
			return err
		}
		if pages[p], err = t.New(p).Parse(string(content)); err != nil {
			return fmt.Errorf("the guide %s: %w", p, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if pages["index.html"] == nil {
		return nil, errNoGuides
	}
	return pages, nil
}

// docsPage writes the page of the guides at path value page of r, index.html for none, or 404 Not
// Found for a path that is not one of pages.
func docsPage(w http.ResponseWriter, r *http.Request, rootDir string, pages map[string]*template.Template) {
	name := r.PathValue("page")
	if name == "" {
		name = "index.html"
	}
	page := pages[name]
	if page == nil {
		http.NotFound(w, r)
		return
	}
	title := ""
	if caCert, err := simpleca.LoadCert(filepath.Join(rootDir, "ca_cert.pem")); err == nil {
		title = caCert.Subject.CommonName
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.ExecuteTemplate(w, name, struct {
		Title string
		Theme template.CSS
	}{title, pageTheme(rootDir)}); err != nil {
		slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
	}
}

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
