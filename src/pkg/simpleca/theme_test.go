package simpleca

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTheme(t *testing.T) {
	css, err := Theme{Light: map[string]string{"head": "#7c2d12", "action": "oklch(0.55 0.2 40)"},
		Dark: map[string]string{"head": " darkred "}}.CSS("simple-ca.json")
	if err != nil || string(css) != `:root:not([data-theme="dark"]) { --action: oklch(0.55 0.2 40); --head: #7c2d12; }`+"\n"+
		`:root:root[data-theme="dark"] { --head: darkred; }`+"\n" {
		t.Errorf("CSS: %q, %v, want the variables of both themes", css, err)
	}
	if css, err := (Theme{}).CSS("simple-ca.json"); err != nil || css != "" {
		t.Errorf("CSS without colours: %q, %v, want none", css, err)
	}
	for _, theme := range []Theme{
		{Light: map[string]string{"header": "#123456"}},
		{Dark: map[string]string{"head": "red; } body { display: none"}},
		{Dark: map[string]string{"head": "url(x)"}},
	} {
		if _, err := theme.CSS("simple-ca.json"); err == nil {
			t.Errorf("CSS of %+v succeeded, want an error", theme)
		}
	}

	// theme.json of a CA directory holds the colours of that CA alone, none without it.
	dir := t.TempDir()
	if theme, err := LoadTheme(dir); err != nil || theme.Light != nil || theme.Dark != nil {
		t.Errorf("LoadTheme without theme.json: %+v, %v, want none", theme, err)
	}
	for _, c := range []struct {
		file string
		ok   bool
	}{
		{`{"light": {"head": "#7f1d1d"}}`, true},
		{`{"theme": {"light": {"head": "#7f1d1d"}}}`, false},
		{`{"light": {"head": "not a colour"}}`, false},
	} {
		if err := os.WriteFile(filepath.Join(dir, ThemeFile), []byte(c.file), 0o644); err != nil {
			t.Fatal(err)
		}
		if theme, err := LoadTheme(dir); (err == nil) != c.ok || (err == nil && theme.Light["head"] != "#7f1d1d") {
			t.Errorf("LoadTheme of %s: %+v, %v, want the colours or an error", c.file, theme, err)
		}
	}
}
