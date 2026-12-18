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

// Package colorize colours the output of the programs with ANSI escape codes, deciding as
// Python's _colorize does whether a stream gets colour.
package colorize

import (
	"os"

	"golang.org/x/term"
)

// The ANSI escape codes of the colours, those of Python's _colorize.ANSIColors, and of the end of
// a colour.
const (
	Reset   = "\x1b[0m"
	Bold    = "\x1b[1m"
	Green   = "\x1b[32m"
	Yellow  = "\x1b[33m"
	BoldRed = "\x1b[1;31m"
)

/*
CanColorize reports whether output to f gets colour, checked in this order, as Python's
_colorize.can_colorize does with PYTHON_COLORS:

  - the variable env of the program, when env is not empty: 0 gives no colour, 1 colour;
  - NO_COLOR, when it is not empty, gives no colour;
  - FORCE_COLOR, when it is not empty, gives colour;
  - TERM=dumb gives no colour;
  - otherwise f gets colour when it is a terminal, on Windows a console that takes the escape
    codes once virtual terminal processing is turned on.
*/
func CanColorize(f *os.File, env string) bool {
	if env != "" {
		switch os.Getenv(env) {
		case "0":
			return false
		case "1":
			return forced(f)
		}
	}
	switch {
	case os.Getenv("NO_COLOR") != "":
		return false
	case os.Getenv("FORCE_COLOR") != "":
		return forced(f)
	case os.Getenv("TERM") == "dumb", f == nil, !term.IsTerminal(int(f.Fd())):
		return false
	}
	return enableVT(f)
}

// forced turns on the escape codes of f where it is a console that can take them, and reports
// colour whether or not it is.
func forced(f *os.File) bool {
	if f != nil {
		enableVT(f)
	}
	return true
}

// Paint returns text in the colour code, ended with Reset, when on, else text as it is.
func Paint(on bool, code, text string) string {
	if !on || text == "" {
		return text
	}
	return code + text + Reset
}
