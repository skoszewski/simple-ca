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
	"io/fs"
	"path/filepath"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// crlsStore is the CRLs a CA made: compatible when their records read without unknown members,
// with valid numbers; consistent when the numbers ascend and the newest is that of the CRL the CA
// publishes.
var crlsStore = Store{
	Name: "crls",
	Compatibility: func(rootDir, caID string) error {
		return cert.CheckCRLDatabase(caDir(rootDir, caID))
	},
	Consistency: func(rootDir, caID string) error {
		dir := caDir(rootDir, caID)
		db, err := cert.LoadCRLDatabase(dir)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, cert.CRLDatabaseFile)
		var errs []error
		for i := 1; i < len(db.CRLs); i++ {
			if db.CRLs[i].Number.Cmp(db.CRLs[i-1].Number) <= 0 {
				errs = append(errs, fmt.Errorf("%q: CRL %s follows CRL %s", path, db.CRLs[i].Number, db.CRLs[i-1].Number))
			}
		}
		crl, err := cert.ReadCRL(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if len(db.CRLs) > 0 {
				errs = append(errs, fmt.Errorf("%q records CRL %s, and the CA has no crl.pem", path, db.CRLs[len(db.CRLs)-1].Number))
			}
		case err != nil:
			errs = append(errs, err)
		case len(db.CRLs) == 0:
			errs = append(errs, fmt.Errorf("%q records no CRL, and crl.pem is CRL %s", path, crl.Number))
		case crl.Number.Cmp(db.CRLs[len(db.CRLs)-1].Number) != 0:
			errs = append(errs, fmt.Errorf("%q records CRL %s last, and crl.pem is CRL %s", path,
				db.CRLs[len(db.CRLs)-1].Number, crl.Number))
		}
		return errors.Join(errs...)
	},
}
