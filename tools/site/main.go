// Command site writes the web pages of simple-ca to a site directory: the guides, the Markdown files
// of a docs directory, to docs/; the page of the archives of downloads/ to downloads/index.html; the
// pages of the apt repository of apt/ and the dnf repository of dnf/ to their index.html; and, for a web
// server of its own, the landing page index.html. Each guide has the menu of the guides, in the order of the list under
// "## Documentation" of README.md beside the docs directory, and the outline of its own headings.
// The pages share the colours and the footer of the pages of serve, the templates of theme.html.
//
// With --serve, the pages are those simple-ca serve --site serves: their links are absolute and
// there is no landing page, which is the root page of serve. Without it, every link is relative, so
// the site works at any path of a web server.
//
// Usage: site [--serve] VERSION DOCS_DIR SITE_DIR THEME_HTML
package main

import (
	"bytes"
	"cmp"
	"embed"
	"errors"
	"flag"
	"fmt"
	"html"
	"html/template"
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

// menuLink returns the link of the menu to the guide name from the page of the guide current, marked
// as the page shown when it is that guide.
func menuLink(name, label, current string) string {
	href := strings.Repeat("../", strings.Count(current, "/")) + name + ".html"
	if name == current {
		return fmt.Sprintf(`<a aria-current="page" class="font-semibold text-ink" href="%s">%s</a>`, href,
			html.EscapeString(label))
	}
	return fmt.Sprintf(`<a class="text-link hover:underline" href="%s">%s</a>`, href, html.EscapeString(label))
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

// pageFiles are the templates of the pages besides the guides' own: guide.html, a guide with the
// menu and its outline; downloads.html, the archives; apt.html and dnf.html, the repositories; and
// index.html, the landing page.
//
//go:embed templates/*.html
var pageFiles embed.FS

// site is a site being written: its mode, the version of simple-ca its pages name, and the
// templates of theme.html beside pageFiles, parsed once for each root of the pages.
type site struct {
	serve     bool
	version   string
	theme     string
	templates map[string]*template.Template
}

// root returns the address of the top of the site from the page at the path name below it: / with
// --serve, else the relative path up to it, empty for a page at the top.
func (s *site) root(name string) string {
	if s.serve {
		return "/"
	}
	return strings.Repeat("../", strings.Count(name, "/"))
}

// home returns the label of the link of the header back to the top of the site: the list of the CAs
// of serve with --serve, else the landing page.
func (s *site) home() string {
	if s.serve {
		return "All CAs"
	}
	return "Simple CA"
}

// themeLink returns the address of the stylesheet of the colours of the root CA that serve writes,
// with --serve, and nothing without it.
func (s *site) themeLink() string {
	if s.serve {
		return "/assets/theme.css"
	}
	return ""
}

// write executes the template tmpl with data to the page at the path name below dir, with the
// templates parsed for its root: asset and tailwind give the addresses of the scripts below
// assets/ from there, version the version of the site, themeLink the stylesheet of the colours of
// the root CA that serve writes, with --serve alone, and helpLink, docsLink, downloadsLink,
// aptLink and dnfLink nothing, so that the footer of theme.html shows the version and the theme switch alone.
func (s *site) write(dir, name, tmpl string, data any) error {
	root := s.root(name)
	t := s.templates[root]
	if t == nil {
		empty := func() string { return "" }
		var err error
		t, err = template.New("").Funcs(template.FuncMap{
			"asset":         func(name string) string { return root + "assets/" + name },
			"tailwind":      func() string { return root + "assets/tailwindcss-browser-4.3.3.js" },
			"version":       func() string { return s.version },
			"themeLink":     s.themeLink,
			"helpLink":      empty,
			"docsLink":      empty,
			"downloadsLink": empty,
			"aptLink":       empty,
			"dnfLink":       empty,
		}).Parse(s.theme)
		if err == nil {
			t, err = t.ParseFS(pageFiles, "templates/*.html")
		}
		if err != nil {
			return err
		}
		s.templates[root] = t
	}
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, tmpl, data); err != nil {
		return err
	}
	target := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, b.Bytes(), 0o644)
}

// guidePage is the data of guide.html: the title of the guide, the version and the link back to the
// top of the site, the address of the top, the menu and the outline of the guide, and its content,
// which on a narrow screen starts with the menu and the outline.
type guidePage struct {
	Title, Version, Home, Root string
	Nav, Outline, Content      template.HTML
}

// newGuidePage returns the data of the page of the guide g, at the path name below the site.
func (s *site) newGuidePage(g *guide, menu []menuEntry, name string) guidePage {
	nav := menuList(menu, g.name)
	outline := outlineList(g)
	narrow := `<details class="rounded-lg border border-line px-4 py-2 lg:hidden">
<summary class="cursor-pointer font-semibold">Guides</summary>
<nav aria-label="Guides" class="mt-2">
` + nav + `</nav>
</details>
`
	if outline != "" {
		narrow += `<details class="rounded-lg border border-line px-4 py-2 xl:hidden">
<summary class="cursor-pointer font-semibold">On this page</summary>
<nav aria-label="On this page" class="mt-2">
` + outline + `</nav>
</details>
`
	}
	return guidePage{g.title, s.version, s.home(), s.root(name), template.HTML(nav), template.HTML(outline),
		template.HTML(narrow + g.body)}
}

// download is a file of the downloads page: its name, its size and its SHA-256.
type download struct {
	Name, Size, SHA256 string
}

// sizeText returns size in bytes as B, KiB, MiB or GiB, with one decimal above B.
func sizeText(size int64) string {
	text := fmt.Sprintf("%d B", size)
	for i, unit := range []string{"KiB", "MiB", "GiB"} {
		if size < 1<<(10*(i+1)) {
			break
		}
		text = fmt.Sprintf("%.1f %s", float64(size)/float64(int64(1)<<(10*(i+1))), unit)
	}
	return text
}

// readDownloads returns the files of dir that have a NAME.sha256 beside them, by name, with the
// SHA-256 of that file; it fails when a sum file is not the line sha256sum writes for its file.
func readDownloads(dir string) ([]download, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []download
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".sha256") {
			continue
		}
		sum, err := os.ReadFile(filepath.Join(dir, name+".sha256"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		fields := strings.Fields(string(sum))
		if len(fields) != 2 || len(fields[0]) != 64 || strings.TrimPrefix(fields[1], "*") != name {
			return nil, fmt.Errorf("%s.sha256: not the SHA-256 line of %s", filepath.Join(dir, name), name)
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		files = append(files, download{name, sizeText(info.Size()), fields[0]})
	}
	return files, nil
}

// readPackages returns the names of the packages of the apt index file, sorted, each once.
func readPackages(index string) ([]string, error) {
	content, err := os.ReadFile(index)
	if err != nil {
		return nil, err
	}
	var packages []string
	for line := range strings.Lines(string(content)) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "Package: "); ok && !slices.Contains(packages, name) {
			packages = append(packages, name)
		}
	}
	slices.Sort(packages)
	return packages, nil
}

// aptCommands returns the commands adding the repository below $BASE_URL/apt and installing
// packages, after the line setting BASE_URL, which the page writes.
func aptCommands(packages []string) string {
	commands := "sudo install -d -m 0755 /etc/apt/keyrings\n" +
		"sudo curl -fsSL -o /etc/apt/keyrings/simple-ca.asc \"$BASE_URL/apt/key.asc\"\n" +
		"echo \"deb [signed-by=/etc/apt/keyrings/simple-ca.asc] $BASE_URL/apt ./\" |\n" +
		"  sudo tee /etc/apt/sources.list.d/simple-ca.list\n" +
		"sudo apt-get update\n"
	if len(packages) > 0 {
		commands += "sudo apt-get install " + strings.Join(packages, " ") + "\n"
	}
	return commands
}

// readRPMs returns the names of the packages of the .rpm files of dir, NAME-VERSION-RELEASE.ARCH.rpm,
// sorted, each once.
func readRPMs(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.rpm"))
	if err != nil {
		return nil, err
	}
	var packages []string
	for _, file := range files {
		parts := strings.Split(filepath.Base(file), "-")
		if len(parts) < 3 {
			return nil, fmt.Errorf("%s: not a file NAME-VERSION-RELEASE.ARCH.rpm", file)
		}
		packages = append(packages, strings.Join(parts[:len(parts)-2], "-"))
	}
	slices.Sort(packages)
	return slices.Compact(packages), nil
}

// dnfCommands returns the commands adding the repository below $BASE_URL/dnf and installing
// packages, after the line setting BASE_URL, which the page writes.
func dnfCommands(packages []string) string {
	commands := "sudo tee /etc/yum.repos.d/simple-ca.repo <<EOF\n" +
		"[simple-ca]\n" +
		"name=simple-ca\n" +
		"baseurl=$BASE_URL/dnf\n" +
		"gpgkey=$BASE_URL/dnf/key.asc\n" +
		"gpgcheck=1\n" +
		"repo_gpgcheck=1\n" +
		"EOF\n"
	if len(packages) > 0 {
		commands += "sudo dnf install " + strings.Join(packages, " ") + "\n"
	}
	return commands
}

// run compiles the guides of docsDir and writes the pages of the site to siteDir: the guides to
// docs/, replacing it, with the page of the first guide of the menu again as docs/index.html; the
// downloads page when siteDir has downloads/, the apt page when it has apt/Packages, the dnf page
// when it has dnf/repodata/repomd.xml, and the landing page without --serve. It checks first that every relative link of the guides points to a file,
// guide or heading that exists, that the menu of README.md beside docsDir lists every guide, and
// that the sum files of downloads/ are sound, and writes nothing when one check fails.
func run(s *site, docsDir, siteDir string) error {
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
	files, err := readDownloads(filepath.Join(siteDir, "downloads"))
	hasDownloads := !errors.Is(err, fs.ErrNotExist)
	if err != nil && hasDownloads {
		return err
	}
	packages, err := readPackages(filepath.Join(siteDir, "apt", "Packages"))
	hasApt := !errors.Is(err, fs.ErrNotExist)
	if err != nil && hasApt {
		return err
	}
	_, err = os.Stat(filepath.Join(siteDir, "dnf", "repodata", "repomd.xml"))
	hasDnf := !errors.Is(err, fs.ErrNotExist)
	if err != nil && hasDnf {
		return err
	}
	rpms, err := readRPMs(filepath.Join(siteDir, "dnf"))
	if err != nil {
		return err
	}

	if err := os.RemoveAll(filepath.Join(siteDir, "docs")); err != nil {
		return err
	}
	for name, g := range guides {
		page := "docs/" + name + ".html"
		if err := s.write(siteDir, page, "guide.html", s.newGuidePage(g, menu, page)); err != nil {
			return err
		}
	}
	if err := s.write(siteDir, "docs/index.html", "guide.html", s.newGuidePage(guides[menu[0].name], menu, "docs/index.html")); err != nil {
		return err
	}
	if hasDownloads {
		err := s.write(siteDir, "downloads/index.html", "downloads.html", struct {
			Version, Home, Root string
			Files               []download
		}{s.version, s.home(), s.root("downloads/index.html"), files})
		if err != nil {
			return err
		}
	}
	type repositoryPage struct {
		Version, Home, Root, Commands string
		Packages                      []string
	}
	if hasApt {
		err := s.write(siteDir, "apt/index.html", "apt.html",
			repositoryPage{s.version, s.home(), s.root("apt/index.html"), aptCommands(packages), packages})
		if err != nil {
			return err
		}
	}
	if hasDnf {
		err := s.write(siteDir, "dnf/index.html", "dnf.html",
			repositoryPage{s.version, s.home(), s.root("dnf/index.html"), dnfCommands(rpms), rpms})
		if err != nil {
			return err
		}
	}
	if s.serve {
		return nil
	}
	return s.write(siteDir, "index.html", "index.html", struct {
		Version, Root       string
		Downloads, Apt, Dnf bool
	}{s.version, "", hasDownloads, hasApt, hasDnf})
}

func main() {
	serve := flag.Bool("serve", false, "write the pages simple-ca serve --site serves, with absolute links and no landing page")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: site [--serve] VERSION DOCS_DIR SITE_DIR THEME_HTML")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 4 {
		flag.Usage()
		os.Exit(2)
	}
	theme, err := os.ReadFile(flag.Arg(3))
	if err == nil {
		err = run(&site{*serve, flag.Arg(0), string(theme), map[string]*template.Template{}}, flag.Arg(1), flag.Arg(2))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "site:", err)
		os.Exit(1)
	}
}
