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

package cli

import (
	"flag"
	"fmt"
	"os"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"golang.org/x/term"
)

// KeyPasswordFileFlag defines the flag --key-password-file of fs, which names the file of the
// password of the CA keys in place of $SIMPLE_CA_KEY_PASSWORD_FILE.
func KeyPasswordFileFlag(fs *flag.FlagSet) {
	fs.Func("key-password-file", "`file` with the password of encrypted CA keys\n"+
		"(default: $SIMPLE_CA_KEY_PASSWORD_FILE, else $SIMPLE_CA_KEY_PASSWORD)", func(s string) error {
		simpleca.SetKeyPasswordFile(s)
		return nil
	})
}

// init lets simpleca.KeyPassword read the password of the private keys from a terminal.
func init() {
	simpleca.PromptPassword = func(prompt string) ([]byte, error) {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil, simpleca.ErrNoPassword
		}
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return b, err
	}
}
