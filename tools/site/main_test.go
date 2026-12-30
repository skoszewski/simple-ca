package main

import (
	"html/template"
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

// newSite returns a site of the mode serve with the templates of theme.html of serve.
func newSite(t *testing.T, serve bool) *site {
	t.Helper()
	theme, err := os.ReadFile(filepath.Join("..", "..", "src", "templates", "theme.html"))
	if err != nil {
		t.Fatal(err)
	}
	return &site{serve, "1.2.3", string(theme), map[string]*template.Template{}}
}

func TestRun(t *testing.T) {
	root := t.TempDir()
	docs := filepath.Join(root, "docs")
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
	digest := strings.Repeat("ab", 32)
	siteFiles := map[string]string{
		"docs/stale.html":                                "old",
		"downloads/a-1.tar.gz":                           "12345",
		"downloads/a-1.tar.gz.sha256":                    digest + "  a-1.tar.gz\n",
		"downloads/unsummed.zip":                         "x",
		"apt/Packages":                                   "Package: simple-ca\nVersion: 1\n\nPackage: simple-ca-lite\n\nPackage: simple-ca\n",
		"dnf/repodata/repomd.xml":                        "<repomd/>",
		"dnf/simple-ca-1.2.3-1.fc45.aarch64.rpm":         "x",
		"dnf/simple-ca-1.2.3-1.fc45.x86_64.rpm":          "x",
		"dnf/simple-ca-lite-1.2.3~rc-1.fc45.aarch64.rpm": "x",
	}

	for _, serve := range []bool{false, true} {
		out := t.TempDir()
		writeTree(t, out, siteFiles)
		if err := run(newSite(t, serve), docs, out); err != nil {
			t.Fatalf("run, serve %v: %v", serve, err)
		}
		read := func(name string) string {
			b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		usage := read("docs/usage.html")
		for _, want := range []string{
			"<title>Usage - Simple CA</title>", `<style type="text/tailwindcss">`, "simple-ca 1.2.3",
			`<h1 class="text-xl font-semibold">Usage</h1>`,
			`<div class="overflow-clip rounded-2xl border border-line bg-card shadow-lg">`,
			`<nav aria-label="Guides" class="sticky top-4 max-h-[calc(100vh-2rem)] overflow-y-auto">`,
			`<nav aria-label="On this page" class="sticky top-4 max-h-[calc(100vh-2rem)] overflow-y-auto">`,
			`href="serve.html#tls"`, `href="#ca-create"`, `href="https://github.com/skoszewski/simple-ca/blob/main/MIGRATIONS.md#upgrade"`,
			`<h2 id="ca-create" class="pt-2 text-base font-semibold">`, `<ol class="list-decimal space-y-1 pl-5">`,
			`<ul class="list-disc space-y-1 pl-5">`, `<code class="font-mono">code</code>`, `<strong class="font-semibold">`,
			`<div class="overflow-x-auto">`, `<tr class="border-b border-line">`,
			`data-copy="simple-ca ca create &#34;Root&#34; {{name}}"`,
		} {
			if !strings.Contains(usage, want) {
				t.Errorf("serve %v: usage.html lacks %q:\n%s", serve, want, usage)
			}
		}
		// The links leaving the guides are absolute with --serve, else relative to the page.
		home, assets := `href="../">Simple CA</a>`, `src="../assets/`
		if serve {
			home, assets = `href="/">All CAs</a>`, `src="/assets/`
		}
		for _, want := range []string{home, assets + `tailwindcss-browser-4.3.3.js"`, assets + `webui/theme.js"`,
			assets + `webui/time.js"`, assets + `webui/copy.js"`, assets + `webui/outline.js"`} {
			if !strings.Contains(usage, want) {
				t.Errorf("serve %v: usage.html lacks %q:\n%s", serve, want, usage)
			}
		}
		// The menu lists the guides in the order of the README, with their labels there, and the guides of
		// workload-identity/ by title under its overview; it marks the guide shown.
		menu := `<li><a aria-current="page" class="font-semibold text-ink" href="usage.html">Usage</a></li>
<li><a class="text-link hover:underline" href="serve.html">The server</a></li>
<li><span class="text-muted">Workload identity federation</span>
<ul class="mt-1 space-y-1 border-l border-line pl-3">
<li><a class="text-link hover:underline" href="workload-identity.html">Overview</a></li>
<li><a class="text-link hover:underline" href="workload-identity/entra.html">Entra ID</a></li>
<li><a class="text-link hover:underline" href="workload-identity/google.html">Google Cloud</a></li>
</ul></li>`
		outline := `<li class=""><a class="text-link hover:underline" href="#ca-create">ca create</a></li>
<li class="pl-3"><a class="text-link hover:underline" href="#a-step-of-it">A step of it</a></li>`
		if strings.Count(usage, menu) != 2 || strings.Count(usage, outline) != 2 || strings.Contains(usage, "Migrations") ||
			strings.Contains(usage, "Other") {
			t.Errorf("serve %v: usage.html lacks the menu and the outline, on a wide and a narrow screen:\n%s", serve, usage)
		}
		google := read("docs/workload-identity/google.html")
		googleHome := `href="../../">Simple CA</a>`
		if serve {
			googleHome = `href="/">All CAs</a>`
		}
		if !strings.Contains(google, `href="../workload-identity.html"`) || !strings.Contains(google, googleHome) ||
			!strings.Contains(google, `<a aria-current="page" class="font-semibold text-ink" href="../workload-identity/google.html">Google Cloud</a>`) {
			t.Errorf("serve %v: google.html does not link to the overview and the top, or its menu does not mark it:\n%s", serve, google)
		}
		if strings.Contains(google, `aria-label="On this page"`) {
			t.Errorf("serve %v: google.html has an outline without headings:\n%s", serve, google)
		}
		if index := read("docs/index.html"); index != usage {
			t.Errorf("serve %v: docs/index.html is not the page of the first guide of the menu:\n%s", serve, index)
		}
		if _, err := os.Stat(filepath.Join(out, "docs", "stale.html")); !os.IsNotExist(err) {
			t.Errorf("serve %v: docs/stale.html: %v, want it removed", serve, err)
		}

		downloads := read("downloads/index.html")
		if !strings.Contains(downloads, `href="a-1.tar.gz">a-1.tar.gz</a>`) || !strings.Contains(downloads, "5 B") ||
			!strings.Contains(downloads, `href="a-1.tar.gz.sha256">`+digest+`</a>`) || !strings.Contains(downloads, `data-copy="`+digest+`"`) ||
			strings.Contains(downloads, "unsummed.zip") || !strings.Contains(downloads, strings.TrimSuffix(home, "</a>")) {
			t.Errorf("serve %v: downloads/index.html:\n%s", serve, downloads)
		}
		apt := read("apt/index.html")
		aptRoot := `new URL("../", location.href)`
		if serve {
			aptRoot = `new URL("/", location.href)`
		}
		if !strings.Contains(apt, "<li>simple-ca</li>\n              <li>simple-ca-lite</li>") || strings.Count(apt, "<li>simple-ca</li>") != 1 ||
			!strings.Contains(apt, "sudo apt-get install simple-ca simple-ca-lite") || !strings.Contains(apt, aptRoot) ||
			!strings.Contains(apt, `href="key.asc"`) {
			t.Errorf("serve %v: apt/index.html:\n%s", serve, apt)
		}
		dnf := read("dnf/index.html")
		if !strings.Contains(dnf, "<li>simple-ca</li>\n              <li>simple-ca-lite</li>") || strings.Count(dnf, "<li>simple-ca</li>") != 1 ||
			!strings.Contains(dnf, "baseurl=$BASE_URL/dnf\ngpgkey=$BASE_URL/dnf/key.asc\ngpgcheck=1\nrepo_gpgcheck=1\n") ||
			!strings.Contains(dnf, "sudo dnf install simple-ca simple-ca-lite\n") || !strings.Contains(dnf, aptRoot) ||
			!strings.Contains(dnf, `href="key.asc"`) || strings.Contains(strings.ToLower(dnf), "apt") {
			t.Errorf("serve %v: dnf/index.html:\n%s", serve, dnf)
		}

		// With --serve, the pages load the colours of the root CA that serve writes.
		for name, page := range map[string]string{"docs/usage.html": usage, "downloads/index.html": downloads, "apt/index.html": apt, "dnf/index.html": dnf} {
			if linked := strings.Contains(page, `<link rel="stylesheet" href="/assets/theme.css">`); linked != serve {
				t.Errorf("serve %v: %s links the theme of serve: %v", serve, name, linked)
			}
		}

		_, err := os.Stat(filepath.Join(out, "index.html"))
		if serve != os.IsNotExist(err) {
			t.Errorf("serve %v: index.html: %v", serve, err)
		}
		if !serve {
			landing := read("index.html")
			for _, want := range []string{`href="docs/">Documentation</a>`, `href="downloads/"`, `href="apt/"`, `href="dnf/"`,
				`src="assets/webui/theme.js"`} {
				if !strings.Contains(landing, want) {
					t.Errorf("index.html lacks %q:\n%s", want, landing)
				}
			}
		}
	}

	// A site with one part alone gets its page, and its button on the landing page.
	single := t.TempDir()
	writeTree(t, single, map[string]string{"dnf/repodata/repomd.xml": "<repomd/>", "dnf/simple-ca-1.2.3-1.fc45.x86_64.rpm": "x"})
	if err := run(newSite(t, false), docs, single); err != nil {
		t.Fatalf("run with dnf/ alone: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(single, "index.html")); err != nil || !strings.Contains(string(b), `href="dnf/"`) ||
		strings.Contains(string(b), `href="downloads/"`) || strings.Contains(string(b), `href="apt/"`) {
		t.Errorf("index.html with dnf/ alone: %v, want its button alone:\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(single, "dnf", "index.html")); err != nil {
		t.Error(err)
	}
	writeTree(t, single, map[string]string{"dnf/odd.rpm": "x"})
	if err := run(newSite(t, false), docs, single); err == nil || !strings.Contains(err.Error(), "odd.rpm: not a file NAME-VERSION-RELEASE.ARCH.rpm") {
		t.Errorf("run with a package file of another name: %v", err)
	}

	// A site without downloads/, apt/ and dnf/ gets the guides alone; a sum file of another file fails the run.
	out := t.TempDir()
	if err := run(newSite(t, true), docs, out); err != nil {
		t.Fatalf("run without downloads/, apt/ and dnf/: %v", err)
	}
	for _, name := range []string{"downloads", "apt", "dnf", "index.html"} {
		if _, err := os.Stat(filepath.Join(out, name)); !os.IsNotExist(err) {
			t.Errorf("run without downloads/, apt/ and dnf/ wrote %s: %v", name, err)
		}
	}
	// Its landing page, on a web server of its own, has the introduction without the buttons.
	alone := t.TempDir()
	if err := run(newSite(t, false), docs, alone); err != nil {
		t.Fatalf("run without downloads/, apt/ and dnf/, without --serve: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(alone, "index.html")); err != nil || !strings.Contains(string(b), "creates and manages") ||
		strings.Contains(string(b), `href="downloads/"`) || strings.Contains(string(b), `href="apt/"`) {
		t.Errorf("index.html without downloads/, apt/ and dnf/: %v, want the introduction without the buttons:\n%s", err, b)
	}
	writeTree(t, out, map[string]string{"downloads/b.zip": "x", "downloads/b.zip.sha256": digest + "  c.zip\n"})
	if err := run(newSite(t, true), docs, out); err == nil || !strings.Contains(err.Error(), "b.zip.sha256: not the SHA-256 line of b.zip") {
		t.Errorf("run with a wrong sum file: %v", err)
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
		if err := run(newSite(t, false), filepath.Join(broken, "docs"), filepath.Join(broken, "out")); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("run with %s: %v, want %q", name, err, c.want)
		} else if _, statErr := os.Stat(filepath.Join(broken, "out")); !os.IsNotExist(statErr) {
			t.Errorf("run with %s wrote pages: %v", name, err)
		}
	}
}
