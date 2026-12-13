package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes the files, by path relative to dir, to dir.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRun(t *testing.T) {
	root := t.TempDir()
	docs, out := filepath.Join(root, "docs"), filepath.Join(root, "out")
	writeTree(t, root, map[string]string{
		"README.md": "# Project\n\n## Documentation\n\n- [Usage](docs/usage.md) - the commands.\n" +
			"- [Migrations](MIGRATIONS.md) - outside the guides.\n- [The server](docs/serve.md) - serve.\n" +
			"- [Workload identity federation](docs/workload-identity.md) - JWTs.\n\n## Licence\n\n- [Other](docs/serve.md)\n",
		"MIGRATIONS.md": "# Migrations\n",
		"docs/usage.md": "---\ntitle: Usage\n---\n\nSee [serve](serve.md#tls), [the top](#ca-create) and " +
			"[upgrading](../MIGRATIONS.md#upgrade).\n\n## ca create\n\n### A `step` of it\n\n" +
			"1. Create the CA:\n\n   ```sh\n   simple-ca ca create \"Root\" {{name}}\n   ```\n\n" +
			"- `code` and **strong**\n  - nested\n\n| A | B |\n|---|---|\n| `x` | y |\n",
		"docs/serve.md":                    "---\ntitle: serve\n---\n\n## TLS\n\nText.\n",
		"docs/workload-identity.md":        "---\ntitle: Workload identity\n---\n\nSee [Google](workload-identity/google.md).\n",
		"docs/workload-identity/google.md": "---\ntitle: Google Cloud\n---\n\nBack to [the overview](../workload-identity.md).\n",
		"docs/workload-identity/entra.md":  "---\ntitle: Entra ID\n---\n\nText.\n",
	})
	writeTree(t, out, map[string]string{"stale.html": "old", ".gitkeep": ""})
	if err := run(docs, out); err != nil {
		t.Fatalf("run: %v", err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	usage := read("usage.html")
	for _, want := range []string{
		"<title>Usage - {{.Title}} - simple-ca</title>", `{{template "theme" .Theme}}`, `{{template "version"}}`,
		`<h1 class="text-xl font-semibold">Usage</h1>`, `href="/">All CAs</a>`, "/assets/webui/copy.js", "/assets/webui/outline.js",
		`<div class="overflow-clip rounded-2xl border border-line bg-card shadow-lg">`,
		`<nav aria-label="Guides" class="sticky top-4 max-h-[calc(100vh-2rem)] overflow-y-auto">`,
		`<nav aria-label="On this page" class="sticky top-4 max-h-[calc(100vh-2rem)] overflow-y-auto">`,
		`href="serve.html#tls"`, `href="#ca-create"`, `href="https://github.com/skoszewski/simple-ca/blob/main/MIGRATIONS.md#upgrade"`,
		`<h2 id="ca-create" class="pt-2 text-base font-semibold">`, `<ol class="list-decimal space-y-1 pl-5">`,
		`<ul class="list-disc space-y-1 pl-5">`, `<code class="font-mono">code</code>`, `<strong class="font-semibold">`,
		`<div class="overflow-x-auto">`, `<tr class="border-b border-line">`,
		`data-copy="simple-ca ca create &#34;Root&#34; {{"{{"}}name}}"`,
	} {
		if !strings.Contains(usage, want) {
			t.Errorf("usage.html lacks %q:\n%s", want, usage)
		}
	}
	// The menu lists the guides in the order of the README, with their labels there, and the guides of
	// workload-identity/ by title under its overview; it marks the guide shown.
	menu := `<li><a aria-current="page" class="font-semibold text-ink" href="/docs/usage.html">Usage</a></li>
<li><a class="text-link hover:underline" href="/docs/serve.html">The server</a></li>
<li><span class="text-muted">Workload identity federation</span>
<ul class="mt-1 space-y-1 border-l border-line pl-3">
<li><a class="text-link hover:underline" href="/docs/workload-identity.html">Overview</a></li>
<li><a class="text-link hover:underline" href="/docs/workload-identity/entra.html">Entra ID</a></li>
<li><a class="text-link hover:underline" href="/docs/workload-identity/google.html">Google Cloud</a></li>
</ul></li>`
	outline := `<li class=""><a class="text-link hover:underline" href="#ca-create">ca create</a></li>
<li class="pl-3"><a class="text-link hover:underline" href="#a-step-of-it">A step of it</a></li>`
	if strings.Count(usage, menu) != 2 || strings.Count(usage, outline) != 2 || !strings.Contains(usage, `<nav aria-label="Guides"`) ||
		!strings.Contains(usage, `<nav aria-label="On this page"`) || strings.Contains(usage, "Migrations") || strings.Contains(usage, "Other") {
		t.Errorf("usage.html lacks the menu and the outline, on a wide and a narrow screen:\n%s", usage)
	}
	google := read("workload-identity/google.html")
	if !strings.Contains(google, `href="../workload-identity.html"`) ||
		!strings.Contains(google, `<a aria-current="page" class="font-semibold text-ink" href="/docs/workload-identity/google.html">Google Cloud</a>`) {
		t.Errorf("google.html does not link to the overview, or its menu does not mark it:\n%s", google)
	}
	if strings.Contains(google, `aria-label="On this page"`) {
		t.Errorf("google.html has an outline without headings:\n%s", google)
	}
	if index := read("index.html"); index != usage {
		t.Errorf("index.html is not the page of the first guide of the menu:\n%s", index)
	}
	if _, err := os.Stat(filepath.Join(out, "stale.html")); !os.IsNotExist(err) {
		t.Errorf("stale.html: %v, want it removed", err)
	}
	if _, err := os.Stat(filepath.Join(out, ".gitkeep")); err != nil {
		t.Errorf(".gitkeep: %v, want it kept", err)
	}

	// A broken link, a missing guide, a guide without a title, a guide the README does not list and a
	// README listing a guide that does not exist fail the run.
	readme := "## Documentation\n\n- [serve](docs/serve.md)\n- [Guide](docs/guide.md)\n"
	for name, c := range map[string]struct{ content, want string }{
		"anchor.md":   {"---\ntitle: A\n---\n\n[x](serve.md#missing)\n", "anchor.md:5: serve.md#missing: no such heading"},
		"guide.md":    {"---\ntitle: G\n---\n\n[x](missing.md)\n", "guide.md:5: missing.md: no such guide"},
		"untitled.md": {"No front matter.\n", "untitled.md: the guide has no title"},
		"unlisted.md": {"---\ntitle: U\n---\n", `the list under "## Documentation" lacks docs/unlisted.md`},
		"serve.md":    {"", "README.md:4: docs/guide.md: no such guide"},
	} {
		broken := t.TempDir()
		writeTree(t, broken, map[string]string{"README.md": readme, "docs/serve.md": "---\ntitle: serve\n---\n",
			"docs/guide.md": "---\ntitle: Guide\n---\n"})
		if name != "serve.md" {
			writeTree(t, broken, map[string]string{"docs/" + name: c.content})
		} else if err := os.Remove(filepath.Join(broken, "docs/guide.md")); err != nil {
			t.Fatal(err)
		}
		if err := run(filepath.Join(broken, "docs"), filepath.Join(broken, "out")); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("run with %s: %v, want %q", name, err, c.want)
		} else if _, statErr := os.Stat(filepath.Join(broken, "out")); !os.IsNotExist(statErr) {
			t.Errorf("run with %s wrote pages: %v", name, err)
		}
	}
}
