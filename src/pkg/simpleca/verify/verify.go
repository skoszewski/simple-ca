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

// Package verify checks the data stores of a CA tree, each with two checks: compatibility, that
// this version reads the store, and consistency, that its data agrees with itself and with the
// other stores.
package verify

import (
	"errors"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
)

// Store is a data store of a CA, by its name, with its checks, each of the CA caID of the tree of
// rootDir, "" for the root CA; a RootOnly store is of the root CA alone, and a nil check passes.
// The errors of a check name the place of the problem themselves. serve and a session start with an
// Optional store that is not compatible, which the reader of the store then reads as missing.
type Store struct {
	Name          string
	RootOnly      bool
	Optional      bool
	Compatibility func(rootDir, caID string) error
	Consistency   func(rootDir, caID string) error
}

// Stores are the stores in the order verify reports them.
var Stores = []Store{configStore, themeStore, oidcStore, federationStore, certificatesStore,
	crlsStore, tokensStore, secretsStore, acmeStore}

// Compatibility runs the compatibility check of every store that is not Optional of every CA of the
// tree of rootDir, of simpleca.CAIDs, and returns their errors joined.
func Compatibility(rootDir string) error {
	var errs []error
	for _, id := range simpleca.CAIDs(rootDir) {
		for _, s := range Stores {
			if s.Compatibility != nil && !s.Optional && (id == "" || !s.RootOnly) {
				errs = append(errs, s.Compatibility(rootDir, id))
			}
		}
	}
	return errors.Join(errs...)
}

// Warning is a problem of a store that leaves the CA working, such as a record whose copy of the
// certificate is missing; every other problem a check returns is an error.
type Warning struct {
	Err error
}

func (w Warning) Error() string { return w.Err.Error() }

func (w Warning) Unwrap() error { return w.Err }

// Problems returns the problems of err, an error a check returned: the errors it joins, each
// apart, and err itself when it joins none.
func Problems(err error) []error {
	if err == nil {
		return nil
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return []error{err}
	}
	var problems []error
	for _, e := range joined.Unwrap() {
		problems = append(problems, Problems(e)...)
	}
	return problems
}

// caDir returns the directory of the CA caID of the tree of rootDir.
func caDir(rootDir, caID string) string {
	return filepath.Join(rootDir, caID)
}
