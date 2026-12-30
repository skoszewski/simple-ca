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
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// docsPath, downloadsPath, aptPath and dnfPath are the routes of the guides, the downloads and the apt
// and dnf repositories of serve --site with a directory.
const (
	docsPath      = "/docs/"
	downloadsPath = "/downloads/"
	aptPath       = "/apt/"
	dnfPath       = "/dnf/"
)

// siteParts are the routes of the parts a site may lack, all but the guides.
var siteParts = []string{downloadsPath, aptPath, dnfPath}

// siteThemePath is the stylesheet of the colours of theme.json of the root CA, which the pages of a
// site directory load, so that they follow the theme of the pages of serve.
const siteThemePath = "/assets/theme.css"

// siteDir is the directory of the site serve serves at docsPath and siteParts, written
// by tools/site --serve, and siteURL the address of the site on another web server, ending in
// /, that the footer of the pages links; at most one of them is set.
var siteDir, siteURL string

// siteURLParts are the siteParts that the site of siteURL has, which serve asks it once at start.
var siteURLParts map[string]bool

// landing is the data of the landing template of theme.html: the address of the top of the site,
// and whether the site has the downloads, the apt and the dnf repository, whose buttons it shows.
type landing struct {
	Root                string
	Downloads, Apt, Dnf bool
}

// siteHas reports whether siteDir holds the directory of the route dir, read on each call.
func siteHas(dir string) bool {
	if siteDir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(siteDir, filepath.FromSlash(dir)))
	return err == nil && info.IsDir()
}

// checkSiteURL asks the site of siteURL for the pages of siteParts and returns those that answer
// 200 OK, with an error when the site cannot be asked or a page answers other than 200 OK or 404 Not
// Found.
func checkSiteURL() (map[string]bool, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	parts := map[string]bool{}
	var failed error
	for _, dir := range siteParts {
		address := siteLink(dir)
		resp, err := client.Get(address)
		if err != nil {
			return parts, errors.Join(failed, err)
		}
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK:
			parts[dir] = true
		case http.StatusNotFound:
		default:
			failed = errors.Join(failed, fmt.Errorf("%s: %s", address, resp.Status))
		}
	}
	return parts, failed
}

// siteHandler serves the files and directories of siteDir, opened on each request, at their paths
// below it, so that a request leaving siteDir, by .. or a symbolic link, is refused.
var siteHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	root, err := os.OpenRoot(siteDir)
	if err != nil {
		slog.Error("serve.error", "path", r.URL.Path, "error", err.Error())
		http.Error(w, "could not read the site", http.StatusInternalServerError)
		return
	}
	defer root.Close()
	http.FileServerFS(root.FS()).ServeHTTP(w, r)
})

// sitePartLink returns the address of the directory dir, one of siteParts, of siteURL when that site
// has it, else nothing.
func sitePartLink(dir string) string {
	if !siteURLParts[dir] {
		return ""
	}
	return siteLink(dir)
}

// siteLink returns the address of the directory dir of siteURL, or nothing without siteURL.
func siteLink(dir string) string {
	if siteURL == "" {
		return ""
	}
	return siteURL + strings.TrimPrefix(dir, "/")
}
