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

package verify

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/secrets"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// secretsStore is the one-time secrets of a CA: compatible when they read without unknown
// members; consistent when the code of each is the code of no other secret and of no pending
// token of the tree, since a code is looked up in every CA of the tree.
var secretsStore = Store{
	Name: "secrets",
	Compatibility: func(rootDir, caID string) error {
		_, err := secrets.Load(caDir(rootDir, caID))
		return err
	},
	Consistency: func(rootDir, caID string) error {
		dir := caDir(rootDir, caID)
		db, err := secrets.Load(dir)
		if err != nil {
			return err
		}
		// The holders of each code of the tree but the secrets of this CA, by the code hash.
		holders := map[string][]string{}
		for _, id := range simpleca.CAIDs(rootDir) {
			other := caDir(rootDir, id)
			if id != caID {
				sdb, err := secrets.Load(other)
				if err != nil {
					return err
				}
				for name, s := range sdb.Secrets {
					holders[s.Code] = append(holders[s.Code], fmt.Sprintf("the secret %q of %s", name, secrets.Store(other)))
				}
			}
			tdb, err := tokens.LoadAll(other)
			if err != nil {
				return err
			}
			for name, t := range tdb.Tokens {
				if t.Setup != nil {
					holders[t.Setup.Code] = append(holders[t.Setup.Code], fmt.Sprintf("the token %q of %s", name, tokens.Store(other)))
				}
			}
		}
		var errs []error
		for _, name := range slices.Sorted(maps.Keys(db.Secrets)) {
			s := db.Secrets[name]
			for _, h := range holders[s.Code] {
				errs = append(errs, fmt.Errorf("the secret %q of %s has the code of %s", name, secrets.Store(dir), h))
			}
			holders[s.Code] = append(holders[s.Code], fmt.Sprintf("the secret %q of %s", name, secrets.Store(dir)))
		}
		return errors.Join(errs...)
	},
}
