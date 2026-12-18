package colorize

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCanColorize(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, c := range []struct {
		name                         string
		program, noColor, force, trm string
		f                            *os.File
		want                         bool
	}{
		{"a file", "", "", "", "xterm", file, false},
		{"no file", "", "", "", "xterm", nil, false},
		{"FORCE_COLOR", "", "", "1", "dumb", file, true},
		{"NO_COLOR over FORCE_COLOR", "", "1", "1", "xterm", file, false},
		{"the program's 1 over NO_COLOR", "1", "1", "", "xterm", file, true},
		{"the program's 0 over FORCE_COLOR", "0", "", "1", "xterm", file, false},
		{"another value of the program's", "yes", "", "1", "xterm", file, true},
		{"TERM=dumb", "", "", "", "dumb", file, false},
	} {
		t.Setenv("TEST_COLORS", c.program)
		t.Setenv("NO_COLOR", c.noColor)
		t.Setenv("FORCE_COLOR", c.force)
		t.Setenv("TERM", c.trm)
		if got := CanColorize(c.f, "TEST_COLORS"); got != c.want {
			t.Errorf("%s: CanColorize %v, want %v", c.name, got, c.want)
		}
	}
	t.Setenv("FORCE_COLOR", "1")
	t.Setenv("TEST_COLORS", "0")
	if !CanColorize(file, "") {
		t.Error("CanColorize without a variable of the program read TEST_COLORS")
	}
}

func TestPaint(t *testing.T) {
	if got := Paint(true, Green, "OK"); got != "\x1b[32mOK\x1b[0m" {
		t.Errorf("Paint on: %q", got)
	}
	if got := Paint(false, Green, "OK"); got != "OK" {
		t.Errorf("Paint off: %q", got)
	}
	if got := Paint(true, Green, ""); got != "" {
		t.Errorf("Paint of no text: %q", got)
	}
}
