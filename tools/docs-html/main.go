// Command docs-html compiles the guides of simple-ca, the Markdown files of a docs directory, to the
// html/template pages that serve --docs serves at /docs/. Each page has the menu of the guides, in the
// order of the list under "## Documentation" of README.md beside the docs directory, and the outline of
// its own headings.
//
// Usage: docs-html DOCS_DIR OUT_DIR
package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	extast "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// repoURL is the GitHub address of the files of the repository that links leaving the docs directory
// point to.
const repoURL = "https://github.com/skoszewski/simple-ca/blob/main/"

// headingClasses are the classes of the headings by level, as on the help page of serve.
var headingClasses = [...]string{"", "pt-2 text-lg font-semibold", "pt-2 text-base font-semibold",
	"pt-1 font-semibold", "pt-1 font-semibold", "pt-1 font-semibold", "pt-1 font-semibold"}

// scheme matches an address with a scheme, such as https: or mailto:.
var scheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)

// guide is a guide: its path below the docs directory without .md, its title, its body as HTML, the ids
// of its headings, its h2 and h3 headings for its outline and its relative links.
type guide struct {
	name, title, body string
	ids               map[string]bool
	outline           []heading
	links             []link
}

// heading is a heading of the outline of a guide: its level, id and text.
type heading struct {
	level    int
	id, text string
}

// menuEntry is an entry of the menu of the guides: the guide name with its label, and the guides of
// the subdirectory of its name.
type menuEntry struct {
	name, label string
	children    []menuEntry
}

// link is a relative link of a guide: the line of the guide it is on and its address.
type link struct {
	line    int
	address string
}

// pageRenderer renders the code blocks of the guides with a button copying the code, and their tables
// in a box scrolled sideways.
type pageRenderer struct{}

// RegisterFuncs registers the renderers of the code blocks and the tables.
func (pageRenderer) RegisterFuncs(reg renderer.NodeRendererFuncRegisterer) {
	reg.Register(ast.KindFencedCodeBlock, renderCode)
	reg.Register(ast.KindCodeBlock, renderCode)
	reg.Register(extast.KindTable, renderTable)
}

// renderCode writes a code block as the help page of serve does: the code and a button copying it.
func renderCode(w util.BufWriter, source []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	var code bytes.Buffer
	lines := n.Lines()
	for i := range lines.Len() {
		segment := lines.At(i)
		code.Write(segment.Value(source))
	}
	escaped := html.EscapeString(strings.TrimRight(code.String(), "\n"))
	fmt.Fprintf(w, "<div class=\"relative\">\n<pre class=\"overflow-x-auto rounded-lg border border-line bg-subtle px-4 "+
		"py-3 pr-10 font-mono text-xs\">%s</pre>\n<button type=\"button\" data-copy=\"%s\" title=\"Copy\" "+
		"aria-label=\"Copy\" class=\"absolute top-2 right-2 rounded p-1 text-muted hover:bg-card hover:text-ink\">"+
		"</button>\n</div>\n", escaped, escaped)
	return ast.WalkSkipChildren, nil
}

// renderTable writes a table inside a box scrolled sideways when it is wider than the page.
func renderTable(w util.BufWriter, source []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
	if entering {
		_, _ = w.WriteString("<div class=\"overflow-x-auto\">\n<table class=\"w-full border-collapse text-left\">\n")
	} else {
		_, _ = w.WriteString("</table>\n</div>\n")
	}
	return ast.WalkContinue, nil
}

// markdown is the converter of the guides: CommonMark with tables and heading ids, without raw HTML.
var markdown = goldmark.New(
	goldmark.WithExtensions(extension.Table),
	goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	goldmark.WithRendererOptions(renderer.WithNodeRenderers(util.Prioritized(pageRenderer{}, 100))),
)

// frontMatter returns the title of the front matter of source, the --- block at its top, and source with
// the lines of that block blank, so that the lines of the rest keep their numbers.
func frontMatter(source []byte) (string, []byte) {
	lines := strings.Split(string(source), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return "", source
	}
	end := slices.IndexFunc(lines[1:], func(l string) bool { return strings.TrimSpace(l) == "---" })
	if end < 0 {
		return "", source
	}
	title := ""
	for i := 0; i <= end+1; i++ {
		if key, value, ok := strings.Cut(lines[i], ":"); ok && strings.TrimSpace(key) == "title" && i > 0 {
			title = strings.Trim(strings.TrimSpace(value), `"'`)
		}
		lines[i] = ""
	}
	return title, []byte(strings.Join(lines, "\n"))
}

// plainText returns the text of the node n, that of the text nodes below it.
func plainText(source []byte, n ast.Node) string {
	var b strings.Builder
	_ = ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if t, ok := c.(*ast.Text); entering && ok {
			b.Write(t.Segment.Value(source))
			if t.SoftLineBreak() {
				b.WriteByte(' ')
			}
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

// lineOf returns the line of source of the node n, that of its nearest ancestor with a position.
func lineOf(source []byte, n ast.Node) int {
	for ; n != nil; n = n.Parent() {
		if n.Pos() >= 0 {
			return bytes.Count(source[:n.Pos()], []byte("\n")) + 1
		}
	}
	return 0
}

// resolve returns the path, from the top of the repository, of the relative target of a link of the
// guide name; an empty target is the guide itself.
func resolve(name, target string) string {
	if target == "" {
		return "docs/" + name + ".md"
	}
	return path.Clean(path.Join(path.Dir("docs/"+name), target))
}

// compile reads the guide name, its Markdown source, and returns it with the classes of the pages, the
// links of the pages and its body as HTML.
func compile(name string, source []byte) (*guide, error) {
	title, source := frontMatter(source)
	if title == "" {
		return nil, errors.New("the guide has no title in its front matter")
	}
	g := &guide{name: name, title: title, ids: map[string]bool{}}
	doc := markdown.Parser().Parse(text.NewReader(source))
	err := ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			n.SetAttributeString("class", []byte(headingClasses[n.Level]))
			if id, ok := n.AttributeString("id"); ok {
				g.ids[string(id.([]byte))] = true
				if n.Level == 2 || n.Level == 3 {
					g.outline = append(g.outline, heading{n.Level, string(id.([]byte)), plainText(source, n)})
				}
			}
		case *ast.List:
			marker := "list-disc"
			if n.IsOrdered() {
				marker = "list-decimal"
			}
			n.SetAttributeString("class", []byte(marker+" space-y-1 pl-5"))
		case *ast.CodeSpan:
			n.SetAttributeString("class", []byte("font-mono"))
		case *ast.Emphasis:
			if n.Level == 2 {
				n.SetAttributeString("class", []byte("font-semibold"))
			}
		case *ast.Blockquote:
			n.SetAttributeString("class", []byte("space-y-2 border-l-4 border-line pl-4 text-muted"))
		case *extast.TableRow:
			n.SetAttributeString("class", []byte("border-b border-line"))
		case *extast.TableCell:
			if _, header := n.Parent().(*extast.TableHeader); header {
				n.SetAttributeString("class", []byte("border-b border-line py-2 pr-4 font-semibold"))
			} else {
				n.SetAttributeString("class", []byte("py-2 pr-4 align-top"))
			}
		case *ast.Link:
			n.SetAttributeString("class", []byte("text-link hover:underline"))
			address := string(n.Destination)
			if scheme.MatchString(address) || strings.HasPrefix(address, "/") {
				break
			}
			g.links = append(g.links, link{lineOf(source, n), address})
			target, anchor, _ := strings.Cut(address, "#")
			if anchor != "" {
				anchor = "#" + anchor
			}
			switch {
			case target != "" && !strings.HasPrefix(resolve(name, target), "docs/"):
				n.Destination = []byte(repoURL + resolve(name, target) + anchor)
			case strings.HasSuffix(target, ".md"):
				n.Destination = []byte(strings.TrimSuffix(target, ".md") + ".html" + anchor)
			}
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	if err := markdown.Renderer().Render(&body, source, doc); err != nil {
		return nil, err
	}
	g.body = body.String()
	return g, nil
}

// readMenu returns the menu of the guides: the links to guides of the list under "## Documentation" of
// the README at readme, in its order and labelled with their text, each with the guides of the
// subdirectory of its name by title, case ignored. It fails when the list links a guide that does
// not exist, or when a guide is neither in the list nor in the subdirectory of one in it.
func readMenu(readme string, guides map[string]*guide) ([]menuEntry, error) {
	source, err := os.ReadFile(readme)
	if err != nil {
		return nil, err
	}
	doc := markdown.Parser().Parse(text.NewReader(source))
	var list ast.Node
	for n := doc.FirstChild(); n != nil; n = n.NextSibling() {
		if h, ok := n.(*ast.Heading); ok && h.Level == 2 && plainText(source, h) == "Documentation" {
			for list = h.NextSibling(); list != nil && list.Kind() != ast.KindList; list = list.NextSibling() {
			}
			break
		}
	}
	if list == nil {
		return nil, fmt.Errorf("%s: no list under \"## Documentation\"", readme)
	}
	var menu []menuEntry
	listed := map[string]bool{}
	for item := list.FirstChild(); item != nil; item = item.NextSibling() {
		var found *ast.Link
		_ = ast.Walk(item, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
			if l, ok := n.(*ast.Link); entering && ok && found == nil {
				found = l
			}
			return ast.WalkContinue, nil
		})
		if found == nil {
			continue
		}
		target := string(found.Destination)
		if !strings.HasPrefix(target, "docs/") || !strings.HasSuffix(target, ".md") {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(target, "docs/"), ".md")
		if guides[name] == nil {
			return nil, fmt.Errorf("%s:%d: %s: no such guide", readme, lineOf(source, found), target)
		}
		entry := menuEntry{name: name, label: plainText(source, found)}
		listed[name] = true
		for n := range guides {
			if path.Dir(n) == name {
				entry.children = append(entry.children, menuEntry{name: n, label: guides[n].title})
				listed[n] = true
			}
		}
		slices.SortFunc(entry.children, func(a, b menuEntry) int {
			return cmp.Compare(strings.ToLower(a.label), strings.ToLower(b.label))
		})
		menu = append(menu, entry)
	}
	var missing []string
	for _, n := range slices.Sorted(maps.Keys(guides)) {
		if !listed[n] {
			missing = append(missing, "docs/"+n+".md")
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s: the list under \"## Documentation\" lacks %s", readme, strings.Join(missing, ", "))
	}
	return menu, nil
}

// menuLink returns the link of the menu to the guide name, marked as the page shown for current.
func menuLink(name, label, current string) string {
	if name == current {
		return fmt.Sprintf(`<a aria-current="page" class="font-semibold text-ink" href="/docs/%s.html">%s</a>`, name,
			html.EscapeString(label))
	}
	return fmt.Sprintf(`<a class="text-link hover:underline" href="/docs/%s.html">%s</a>`, name, html.EscapeString(label))
}

// menuList returns the menu of the guides as a list, the guide current marked; a guide with guides
// of its own is a group of its overview and those guides.
func menuList(menu []menuEntry, current string) string {
	var b strings.Builder
	b.WriteString("<ul class=\"space-y-1\">\n")
	for _, e := range menu {
		if len(e.children) == 0 {
			b.WriteString("<li>" + menuLink(e.name, e.label, current) + "</li>\n")
			continue
		}
		b.WriteString("<li><span class=\"text-muted\">" + html.EscapeString(e.label) + "</span>\n" +
			"<ul class=\"mt-1 space-y-1 border-l border-line pl-3\">\n<li>" + menuLink(e.name, "Overview", current) + "</li>\n")
		for _, c := range e.children {
			b.WriteString("<li>" + menuLink(c.name, c.label, current) + "</li>\n")
		}
		b.WriteString("</ul></li>\n")
	}
	b.WriteString("</ul>\n")
	return b.String()
}

// outlineList returns the outline of the guide g, its h2 and h3 headings linking to them, empty for
// a guide without them.
func outlineList(g *guide) string {
	if len(g.outline) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<ul class=\"space-y-1\">\n")
	for _, h := range g.outline {
		indent := ""
		if h.level == 3 {
			indent = " pl-3"
		}
		fmt.Fprintf(&b, `<li class="%s"><a class="text-link hover:underline" href="#%s">%s</a></li>`+"\n",
			strings.TrimSpace(indent), h.id, html.EscapeString(h.text))
	}
	b.WriteString("</ul>\n")
	return b.String()
}

// page returns the html/template page of the guide g with the menu of the guides beside it on the left
// and its outline on the right, both staying in view while the guide scrolls, and both above it on a
// narrow screen; outline.js marks the section in view in the outline; every {{ of the page is written
// so that it is shown and not run.
func page(g *guide, menu []menuEntry) string {
	nav := menuList(menu, g.name)
	outline := outlineList(g)
	title := html.EscapeString(g.title)
	narrow := `<details class="rounded-lg border border-line px-4 py-2 lg:hidden">
<summary class="cursor-pointer font-semibold">Guides</summary>
<nav aria-label="Guides" class="mt-2">
` + nav + `</nav>
</details>
`
	wide := ""
	if outline != "" {
		narrow += `<details class="rounded-lg border border-line px-4 py-2 xl:hidden">
<summary class="cursor-pointer font-semibold">On this page</summary>
<nav aria-label="On this page" class="mt-2">
` + outline + `</nav>
</details>
`
		wide = `        <aside class="hidden w-64 shrink-0 border-l border-line px-4 py-5 text-sm xl:block">
          <nav aria-label="On this page" class="sticky top-4 max-h-[calc(100vh-2rem)] overflow-y-auto">
<p class="mb-2 font-semibold">On this page</p>
` + outline + `          </nav>
        </aside>
`
	}
	content := strings.ReplaceAll(narrow+g.body, "{{", `{{"{{"}}`)
	nav = strings.ReplaceAll(nav, "{{", `{{"{{"}}`)
	wide = strings.ReplaceAll(wide, "{{", `{{"{{"}}`)
	return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>` + title + ` - {{.Title}} - simple-ca</title>
    {{template "theme" .Theme}}
  </head>
  <body class="min-h-screen bg-page text-ink">
    <div class="mx-auto max-w-5xl px-4 py-10 sm:py-16 xl:w-11/12 xl:max-w-[160rem] 2xl:w-5/6">
      <div class="overflow-clip rounded-2xl border border-line bg-card shadow-lg">
        <div class="bg-head px-6 py-4 text-head-ink">
          <h1 class="text-xl font-semibold">` + title + `</h1>
          <p class="mt-1 text-sm text-head-muted">{{.Title}}, served by simple-ca</p>
          <div class="mt-2 flex flex-wrap gap-4">
            <a class="text-sm text-head-link hover:underline" href="/">All CAs</a>
          </div>
        </div>
        <div class="lg:flex">
        <aside class="hidden w-64 shrink-0 border-r border-line px-4 py-5 text-sm lg:block">
          <nav aria-label="Guides" class="sticky top-4 max-h-[calc(100vh-2rem)] overflow-y-auto">
<p class="mb-2 font-semibold">Guides</p>
` + nav + `          </nav>
        </aside>
        <main class="min-w-0 flex-1 space-y-4 px-6 py-5 text-sm">
` + content + `        </main>
` + wide + `        </div>
      </div>
      {{template "version"}}
    </div>
    <script src="/assets/webui/copy.js"></script>
    <script src="/assets/webui/outline.js"></script>
  </body>
</html>
`
}

// run compiles the guides of docsDir and writes their pages to outDir, and the page of the first guide of
// the menu again as index.html, after checking that every relative link points to a file, guide or
// heading that exists and that the menu of README.md beside docsDir lists every guide; it writes
// nothing when one check fails.
func run(docsDir, outDir string) error {
	root := filepath.Dir(filepath.Clean(docsDir))
	guides := map[string]*guide{}
	err := filepath.WalkDir(docsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".md" {
			return err
		}
		rel, err := filepath.Rel(docsDir, p)
		if err != nil {
			return err
		}
		source, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(filepath.ToSlash(rel), ".md")
		g, err := compile(name, source)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		guides[name] = g
		return nil
	})
	if err != nil {
		return err
	}

	var broken []string
	for _, name := range slices.Sorted(maps.Keys(guides)) {
		g := guides[name]
		for _, l := range g.links {
			target, anchor, _ := strings.Cut(l.address, "#")
			resolved := resolve(name, target)
			where := fmt.Sprintf("%s:%d: %s", filepath.Join(docsDir, filepath.FromSlash(name)+".md"), l.line, l.address)
			switch linked := guides[strings.TrimSuffix(strings.TrimPrefix(resolved, "docs/"), ".md")]; {
			case !strings.HasPrefix(resolved, "docs/"):
				if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(resolved))); err != nil {
					broken = append(broken, where+": no such file")
				}
			case !strings.HasSuffix(resolved, ".md") || linked == nil:
				broken = append(broken, where+": no such guide")
			case anchor != "" && !linked.ids[anchor]:
				broken = append(broken, where+": no such heading")
			}
		}
	}
	if len(broken) > 0 {
		return errors.New("broken links in the guides:\n" + strings.Join(broken, "\n"))
	}
	menu, err := readMenu(filepath.Join(root, "README.md"), guides)
	if err != nil {
		return err
	}
	if len(menu) == 0 {
		return errors.New("the list under \"## Documentation\" of README.md links no guide")
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	err = filepath.WalkDir(outDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(p) == ".html" {
			err = os.Remove(p)
		}
		return err
	})
	if err != nil {
		return err
	}
	for name, g := range guides {
		target := filepath.Join(outDir, filepath.FromSlash(name)+".html")
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(page(g, menu)), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(outDir, "index.html"), []byte(page(guides[menu[0].name], menu)), 0o644)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: docs-html DOCS_DIR OUT_DIR")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "docs-html:", err)
		os.Exit(1)
	}
}
