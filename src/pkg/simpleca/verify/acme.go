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

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/acme"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/tokens"
)

// acmeStore is the ACME orders and authorizations of a CA: compatible when they read in the
// current format; consistent when each names an ACME account of the tokens of the CA, and the
// authorizations of each order exist.
var acmeStore = Store{
	Name: "acme",
	Compatibility: func(rootDir, caID string) error {
		_, err := acme.ReadState(caDir(rootDir, caID))
		return err
	},
	Consistency: func(rootDir, caID string) error {
		dir := caDir(rootDir, caID)
		st, err := acme.ReadState(dir)
		if err != nil {
			return err
		}
		db, err := tokens.LoadAll(dir)
		if err != nil {
			return err
		}
		path := acme.Store(dir)
		account := func(what, id, accountID string) error {
			if t := db.Tokens[tokens.ACMEName(accountID)]; t == nil || t.ACME == nil {
				return fmt.Errorf("%s %s of %s names the account %q, which %s does not hold", what, id, path, accountID,
					tokens.Store(dir))
			}
			return nil
		}
		var errs []error
		for _, id := range slices.Sorted(maps.Keys(st.Orders)) {
			o := st.Orders[id]
			errs = append(errs, account("order", id, o.Account))
			for _, aid := range o.Authzs {
				if st.Authzs[aid] == nil {
					errs = append(errs, fmt.Errorf("order %s of %s lists the authorization %s, which it does not hold", id, path, aid))
				}
			}
		}
		for _, id := range slices.Sorted(maps.Keys(st.Authzs)) {
			errs = append(errs, account("authorization", id, st.Authzs[id].Account))
		}
		return errors.Join(errs...)
	},
}
