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

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

// certificatesStore is the certificates a CA issued: compatible when their records read without
// unknown members, with valid serials, states and reasons; consistent when the copy of the
// certificate of a record gives the serial, subject and expiry of the record. A missing copy is a
// Warning, as every reader of the copies goes on without it.
var certificatesStore = Store{
	Name: "certificates",
	Compatibility: func(rootDir, caID string) error {
		return cert.CheckDatabase(caDir(rootDir, caID))
	},
	Consistency: func(rootDir, caID string) error {
		dir := caDir(rootDir, caID)
		db, err := cert.LoadDatabase(dir)
		if err != nil {
			return err
		}
		var errs []error
		for _, r := range db.Certificates {
			path := filepath.Join(dir, cert.NewCertsDir, r.Serial+".pem")
			c, err := simpleca.LoadCert(path)
			if errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, Warning{fmt.Errorf("certificate %s: %w", r.Serial, err)})
				continue
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("certificate %s: %w", r.Serial, err))
				continue
			}
			got := cert.NewRecord(c, r.Token)
			switch {
			case got.Serial != r.Serial:
				errs = append(errs, fmt.Errorf("certificate %s: %q holds the serial %s", r.Serial, path, got.Serial))
			case got.Subject != r.Subject:
				errs = append(errs, fmt.Errorf("certificate %s: %q holds the subject %s, the record %s", r.Serial, path,
					got.Subject, r.Subject))
			case !got.Expires.Equal(r.Expires):
				errs = append(errs, fmt.Errorf("certificate %s: %q expires %s, the record %s", r.Serial, path,
					got.Expires.Format("2006-01-02T15:04:05Z"), r.Expires.Format("2006-01-02T15:04:05Z")))
			}
		}
		return errors.Join(errs...)
	},
}
