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
	"fmt"
	"os"
	"strings"

	"github.com/skoszewski/simple-ca/src/pkg/colorize"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/verify"
)

// ---- verify -----------------------------------------------------------------

// colorsEnv is the variable that turns the colour of the output on, 1, or off, 0, before
// NO_COLOR, FORCE_COLOR and TERM, as PYTHON_COLORS does for Python.
const colorsEnv = "SIMPLE_CA_COLORS"

// runVerify runs verify.
func runVerify(args []string) error {
	fs := cli.NewFlagSet("verify", "",
		"Checks every store of the root CA of the CA in --ca-dir and of its issuing CAs: that this\n"+
			"version reads it, and that its data agrees with itself and with the other stores. Run it\n"+
			"with serve and the CRL timer stopped.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	noColor := fs.Bool("no-color", false, "print without colour; by default a terminal gets colour, which\n"+
		"SIMPLE_CA_COLORS=0 or 1, then NO_COLOR, FORCE_COLOR and TERM=dumb change")
	if _, _, err := cli.ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	color := !*noColor && colorize.CanColorize(os.Stdout, colorsEnv)
	// report prints a line of the category OK, WARNING or ERROR, in its colour, about the store of
	// the CA, with the text of the problem.
	report := func(category, code, ca, store, text string) {
		line := colorize.Paint(color, code, category) + strings.Repeat(" ", len("WARNING")-len(category)) +
			"  " + colorize.Paint(color, colorize.Bold, ca+" / "+store)
		if text != "" {
			line += ": " + text
		}
		fmt.Println(line)
	}
	dir := cli.ResolveCADir(*caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	rootDir, _, err := simpleca.LocateCA(dir)
	if err != nil {
		return err
	}
	failed := false
	for _, id := range simpleca.CAIDs(rootDir) {
		ca := id
		if ca == "" {
			ca = "root CA"
		}
		for _, s := range verify.Stores {
			if s.RootOnly && id != "" {
				continue
			}
			// The consistency of a store is checked only when this version reads it.
			var err error
			if s.Compatibility != nil {
				err = s.Compatibility(rootDir, id)
			}
			if err == nil && s.Consistency != nil {
				err = s.Consistency(rootDir, id)
			}
			if err == nil {
				report("OK", colorize.Green, ca, s.Name, "")
				continue
			}
			for _, p := range verify.Problems(err) {
				category, code := "ERROR", colorize.BoldRed
				if _, warning := p.(verify.Warning); warning {
					category, code = "WARNING", colorize.Yellow
				} else {
					failed = true
				}
				for line := range strings.SplitSeq(p.Error(), "\n") {
					report(category, code, ca, s.Name, simpleca.Printable(line))
				}
			}
		}
	}
	if failed {
		return errReported
	}
	return nil
}
