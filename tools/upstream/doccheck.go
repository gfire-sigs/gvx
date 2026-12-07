package main

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// docCheckRootFiles lists the documentation files in the repository root.
// CHANGELOG.md stays outside the list: it records history and names files that later releases removed.
var docCheckRootFiles = []string{"AGENTS.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "README.md", "SECURITY.md"}

// docCheckTrees lists the directories that hold the remaining documentation. The skills below
// .agents stay outside the list, because they name hypothetical files as examples.
var docCheckTrees = []string{".github", "docs", "ext"}

var (
	// docPathPrefix matches an inline code span that names a repository file or directory.
	docPathPrefix = regexp.MustCompile(`^(pkg|cmd|internal|tools|scripts|e2e|ext|android|docs|runsc|shim|sandboxexec|webhook|\.github|\.agents)/[A-Za-z0-9_./+-]+$`)
	// docLineSuffix strips a "file.go:12" or "file.go:12-20" reference from a path.
	docLineSuffix = regexp.MustCompile(`:\d+(-\d+)?$`)
	// docExternalLink matches an inline link to another site up to the scheme of its
	// destination. Its text can name a file that lies outside the repository.
	docExternalLink = regexp.MustCompile(`\[[^\]]*\]\(\s*[A-Za-z][A-Za-z0-9+.-]*:`)
	// docInlineLink matches the destination of an inline link or image, also inside a nested
	// form such as [![badge](image.svg)](page). A destination can hold one level of parentheses.
	docInlineLink = regexp.MustCompile(`\]\(\s*<?((?:[^()\s<>]|\([^()\s]*\))+)>?(\s+(?:"[^"]*"|'[^']*'))?\s*\)`)
	// docInlineCode matches one single-backtick code span.
	docInlineCode = regexp.MustCompile("`([^`\n]+)`")
	// docScheme matches a destination with a URI scheme, such as https: or mailto:.
	docScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	// docHTMLTag matches an inline HTML tag inside a heading.
	docHTMLTag = regexp.MustCompile(`<[^>]*>`)
	// docLinkText replaces a link inside a heading with its text.
	docLinkText = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	// docTableSeparator matches the separator row of a Markdown table.
	docTableSeparator = regexp.MustCompile(`^\|\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|$`)
	// docFilesHeader matches a table header cell naming the directory for entries in that
	// column, such as "Files in `pkg/gvx/`" or "Registered in `pkg/rungvx/`". A cell of
	// another kind, such as "Self-test in `New`", names no directory.
	docFilesHeader = regexp.MustCompile("^(?:Files?|File\\(s\\)|Registered) in `([^`]+)`$")
	// docBareFile matches a Go or assembly file name without a directory, such as run.go.
	docBareFile = regexp.MustCompile(`^[A-Za-z0-9_.-]+\.(go|s)$`)
	// docBareEntry matches a file name with a lowercase extension or a directory name with a
	// trailing slash, such as meson.build, third_party.lock, or licenses/. A symbol of a
	// package, such as gvx.Config, does not match, because its last part starts with a capital.
	docBareEntry = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\.[a-z][a-z0-9]*|/)$`)
	// docListMarker matches the item line of a list that starts in the first three columns.
	docListMarker = regexp.MustCompile(`^ {0,3}(?:[-*+]|\d+[.)])\s`)
	// docSetextUnderline matches the underline of a setext heading.
	docSetextUnderline = regexp.MustCompile(`^ {0,3}(=+|-+)\s*$`)
)

// The markers toc:begin and toc:end delimit a table of contents. A file that has one must link
// every heading of level 2 and 3, so that the table cannot fall behind the headings.
const (
	docTOCBegin = "<!-- toc:begin -->"
	docTOCEnd   = "<!-- toc:end -->"
	docTOCTitle = "Contents"
)

// DocReferenceViolation describes one link, heading anchor, or repository path that does not resolve.
type DocReferenceViolation struct {
	File    string
	Line    int
	Message string
}

// String names the line of the violation. A finding that belongs to a whole file carries no line.
func (v DocReferenceViolation) String() string {
	if v.Line == 0 {
		return fmt.Sprintf("%s: %s", v.File, v.Message)
	}
	return fmt.Sprintf("%s:%d: %s", v.File, v.Line, v.Message)
}

// CheckDocReferences verifies four properties of the documentation below rootDir:
//
//   - Every relative link and image names an existing file or directory.
//   - Every link fragment matches a heading anchor of its Markdown target.
//   - Every inline code span that names a repository path names an existing file or directory.
//     Below a table header cell of the form "Files in `directory`", "File in", "File(s) in", or
//     "Registered in", bare Go or assembly filenames and path entries in that column resolve
//     against that directory. In other columns and outside such tables, a bare Go or assembly
//     filename must match a file somewhere in the repository.
//   - A file with a block between the markers toc:begin and toc:end links every heading of
//     level 2 and 3 from that block.
//
// Spans with glob, brace, or ellipsis syntax stay unchecked because they name a set of paths,
// and so does a span in the text of a link to another site, because it can name a file outside
// the repository.
// The check reads ATX and setext headings, inline links, single-backtick code spans, tables,
// and fenced and indented code as boundaries. It skips the content of code and of HTML comments.
// It does not read reference-style links, an href attribute of inline HTML, a link destination in
// angle brackets that holds a space, or a front matter block, and it compares a percent-encoded
// link target with the file name as written, because the documentation uses none of these
// forms. It reads the content of a pre element and of front matter as text. A backslash escapes
// a backtick, as in CommonMark. A fence marker indented by four spaces or a tab opens no fence,
// because such a line starts an indented code block.
func CheckDocReferences(rootDir string) ([]DocReferenceViolation, error) {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	files, err := docCheckFiles(rootDir)
	if err != nil {
		return nil, err
	}
	paths := newRepoPathLookup(rootDir)
	anchors := map[string]map[string]struct{}{}
	anchorsOf := func(rel string) (map[string]struct{}, error) {
		if set, ok := anchors[rel]; ok {
			return set, nil
		}
		data, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		set := map[string]struct{}{}
		for _, slug := range headingSlugs(string(data)) {
			set[slug] = struct{}{}
		}
		anchors[rel] = set
		return set, nil
	}
	sourceNames, err := repoSourceNames(rootDir)
	if err != nil {
		return nil, err
	}
	var violations []DocReferenceViolation
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		violations = append(violations, checkDocFile(paths, rel, string(data), anchorsOf, sourceNames)...)
	}
	return violations, nil
}

// repoPathLookup verifies repository-relative paths with exact segment casing across all host
// OSes (including case-insensitive APFS and NTFS), caching directory listings per directory.
type repoPathLookup struct {
	root string
	dirs map[string]map[string]struct{}
}

func newRepoPathLookup(rootDir string) *repoPathLookup {
	return &repoPathLookup{
		root: filepath.Clean(cmp.Or(rootDir, ".")),
		dirs: map[string]map[string]struct{}{},
	}
}

func (l *repoPathLookup) dirEntries(dirRel string) (map[string]struct{}, bool) {
	if entries, ok := l.dirs[dirRel]; ok {
		return entries, entries != nil
	}
	abs := l.root
	if dirRel != "." {
		abs = filepath.Join(l.root, filepath.FromSlash(dirRel))
	}
	raw, err := os.ReadDir(abs)
	if err != nil {
		l.dirs[dirRel] = nil
		return nil, false
	}
	entries := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		entries[entry.Name()] = struct{}{}
	}
	l.dirs[dirRel] = entries
	return entries, true
}

func (l *repoPathLookup) stat(rel string) (isDir bool, exists bool) {
	clean := path.Clean(strings.TrimSuffix(rel, "/"))
	if clean == "." || clean == "" {
		return true, true
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return false, false
	}
	cur := "."
	for _, seg := range strings.Split(clean, "/") {
		entries, ok := l.dirEntries(cur)
		if !ok {
			return false, false
		}
		if _, found := entries[seg]; !found {
			return false, false
		}
		if cur == "." {
			cur = seg
		} else {
			cur += "/" + seg
		}
	}
	info, err := os.Stat(filepath.Join(l.root, filepath.FromSlash(clean)))
	if err != nil {
		return false, false
	}
	return info.IsDir(), true
}

func (l *repoPathLookup) exists(rel string) bool {
	_, ok := l.stat(rel)
	return ok
}

// repoSourceNames returns the base names of every Go and assembly file below rootDir.
func repoSourceNames(rootDir string) (map[string]struct{}, error) {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	names := map[string]struct{}{}
	err := filepath.WalkDir(rootDir, func(abs string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(rootDir, abs)
		if err != nil {
			return fmt.Errorf("rel path %s: %w", abs, err)
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			// The directories that the audit walks leave out stay out here too, so that a local
			// clone of upstream/go or local build output changes no result.
			atRoot := path.Dir(rel) == "."
			if strings.HasPrefix(d.Name(), ".") || skippedByAudit(atRoot, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if name := d.Name(); strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".s") {
			names[name] = struct{}{}
		}
		return nil
	})
	return names, err
}

// docCheckFiles returns the slash paths of the Markdown files that the check reads, sorted.
func docCheckFiles(rootDir string) ([]string, error) {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	var files []string
	for _, rel := range docCheckRootFiles {
		if _, err := os.Stat(filepath.Join(rootDir, filepath.FromSlash(rel))); err == nil {
			files = append(files, rel)
		}
	}
	for _, tree := range docCheckTrees {
		absTree := filepath.Join(rootDir, filepath.FromSlash(tree))
		if _, err := os.Stat(absTree); err != nil {
			continue
		}
		err := filepath.WalkDir(absTree, func(abs string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(rootDir, abs)
			if err != nil {
				return fmt.Errorf("rel path %s: %w", abs, err)
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if abs != absTree && (strings.HasPrefix(d.Name(), ".") || skippedByAudit(path.Dir(rel) == ".", d.Name())) {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), ".md") {
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	return files, nil
}

// mdLine is one line of a Markdown file that holds visible text.
type mdLine struct {
	num  int
	raw  string
	text string
}

// mdHeading is one ATX or setext heading.
type mdHeading struct {
	num   int
	text  string
	level int
}

// columnWidth returns the visual column width of prefix, expanding tabs to 4-column stops.
func columnWidth(prefix string) int {
	col := 0
	for i := 0; i < len(prefix); i++ {
		if prefix[i] == '\t' {
			col += 4 - (col % 4)
		} else {
			col++
		}
	}
	return col
}

// stripBlockQuote removes leading block-quote prefixes (`>`) while preserving indentation after them.
func stripBlockQuote(line string) string {
	s := line
	for {
		trimmed := strings.TrimLeft(s, " ")
		if len(s)-len(trimmed) > 3 || !strings.HasPrefix(trimmed, ">") {
			return s
		}
		s = trimmed[1:]
		if strings.HasPrefix(s, " ") {
			s = s[1:]
		}
	}
}

// scanMarkdown splits text into its visible lines and its headings.
//
// It drops fenced code, also inside a block quote, indented code, and the content of HTML
// comments, and it names a code fence or a comment that stays open to the end of the text.
// Indented code cannot interrupt a paragraph, so an indented line that follows a line of prose
// counts as text. Inside an open list item, the indentation counts from the content of the item.
// A marker line of a table of contents is an HTML comment, so the caller reads markers from the
// raw line.
func scanMarkdown(text string) ([]mdLine, []mdHeading, string) {
	text = strings.TrimPrefix(text, "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var (
		lines        []mdLine
		headings     []mdHeading
		fence        codeFence
		fenceInQuote bool
		comment      htmlComment
		itemIndent   = -1   // content indent of the open list item, or -1
		paragraph    = -1   // index in lines of the first line of the open paragraph, or -1
		inItem       bool   // that paragraph continues inside an open list item
		prose        bool   // the previous visible line held prose
		open         string // "code fence" or "HTML comment" when either stays open to the end
	)
	for i, raw := range strings.Split(text, "\n") {
		indent := columnWidth(raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))])
		relative := indent
		if itemIndent >= 0 && indent >= itemIndent {
			relative = indent - itemIndent
		}
		if fence.char != 0 {
			// A fence closes only with its own character indented fewer than 4 columns relative
			// to its container; never strip list markers inside a fence (such as "- ```" in diff),
			// and only strip blockquote markers when the fence itself opened inside a blockquote.
			if relative < 4 {
				candidate := raw
				if fenceInQuote {
					candidate = stripBlockQuote(raw)
				}
				fence.line(strings.TrimSpace(candidate))
				if fence.char == 0 {
					fenceInQuote = false
				}
			}
			paragraph, prose = -1, false
			continue
		}
		// A fence opens only in the visible part of the line, so a marker inside a comment
		// opens none.
		visible := comment.line(raw)
		shown := strings.TrimSpace(visible)
		// A line left of the content of the open item ends the list, unless it continues the
		// prose of the item.
		if itemIndent >= 0 && shown != "" && indent < itemIndent && !prose {
			itemIndent = -1
			relative = indent
		}
		if relative < 4 {
			if bare := bareText(strings.TrimSpace(visible)); bare != "" && fence.line(bare) {
				fenceInQuote = strings.HasPrefix(strings.TrimLeft(visible, " "), ">")
				if marker := docListMarker.FindStringIndex(raw); marker != nil {
					itemIndent = columnWidth(raw[:marker[1]])
				}
				paragraph, prose = -1, false
				continue
			}
		}
		if relative >= 4 && !prose {
			paragraph = -1
			continue
		}
		line := mdLine{num: i + 1, raw: raw, text: visible}
		switch {
		case shown == "":
			paragraph, prose = -1, false
		case docSetextUnderline.MatchString(shown) && paragraph >= 0 && !inItem:
			level := 1
			if strings.HasPrefix(shown, "-") {
				level = 2
			}
			headings = append(headings, mdHeading{num: lines[paragraph].num, text: paragraphText(lines[paragraph:]), level: level})
			paragraph, prose = -1, false
		default:
			if heading, level, ok := headingText(stripBlockQuote(visible)); ok {
				headings = append(headings, mdHeading{num: line.num, text: heading, level: level})
				paragraph, prose = -1, false
			} else if docListMarker.MatchString(shown) {
				paragraph, prose = -1, true
			} else if strings.HasPrefix(shown, "|") || strings.HasPrefix(shown, ">") {
				paragraph, prose = -1, false
			} else {
				if paragraph < 0 {
					// A paragraph that continues inside a list item cannot carry a setext
					// underline on a line that lies left of the content of the item.
					paragraph, inItem = len(lines), itemIndent >= 0
				}
				prose = true
			}
			if marker := docListMarker.FindStringIndex(raw); marker != nil && relative < 4 {
				itemIndent = columnWidth(raw[:marker[1]])
			}
		}
		lines = append(lines, line)
	}
	switch {
	case fence.char != 0:
		open = "code fence"
	case comment.open:
		open = "HTML comment"
	}
	return lines, headings, open
}

// paragraphText joins the visible text of a paragraph that spans several lines.
func paragraphText(paragraph []mdLine) string {
	parts := make([]string, len(paragraph))
	for i, l := range paragraph {
		parts[i] = strings.TrimSpace(l.text)
	}
	return strings.Join(parts, " ")
}

// bareText returns a trimmed line without its quotation markers and without the item marker of
// a list, so that a fenced code block can open on the line of a list item.
func bareText(trimmed string) string {
	bare := strings.TrimSpace(strings.TrimLeft(trimmed, ">"))
	if marker := docListMarker.FindStringIndex(bare); marker != nil {
		bare = strings.TrimSpace(bare[marker[1]:])
	}
	return bare
}

// htmlComment tracks an HTML comment that spans lines.
type htmlComment struct {
	open bool
}

// line returns the part of l that lies outside HTML comments. A marker inside a code span does
// not open a comment, and a backtick inside a comment does not open a code span.
func (c *htmlComment) line(l string) string {
	var visible strings.Builder
	for l != "" {
		if c.open {
			end := strings.Index(l, "-->")
			if end < 0 {
				return visible.String()
			}
			c.open = false
			l = l[end+len("-->"):]
			continue
		}
		comment := strings.Index(l, "<!--")
		// A span that starts before the marker holds the marker as literal text.
		if spans := codeSpans(l); len(spans) > 0 && (comment < 0 || spans[0][0] < comment) {
			visible.WriteString(l[:spans[0][1]])
			l = l[spans[0][1]:]
			continue
		}
		if comment < 0 {
			visible.WriteString(l)
			return visible.String()
		}
		visible.WriteString(l[:comment])
		l = l[comment+len("<!--"):]
		if end := strings.Index(l, "-->"); end >= 0 {
			l = l[end+len("-->"):]
			continue
		}
		c.open = true
		return visible.String()
	}
	return visible.String()
}

// checkDocFile checks the links, anchors, and repository paths of one Markdown file.
func checkDocFile(paths *repoPathLookup, rel, text string, anchorsOf func(string) (map[string]struct{}, error), sourceNames map[string]struct{}) []DocReferenceViolation {
	var out []DocReferenceViolation
	add := func(line int, format string, args ...any) {
		out = append(out, DocReferenceViolation{File: rel, Line: line, Message: fmt.Sprintf(format, args...)})
	}
	lines, headings, open := scanMarkdown(text)
	if open != "" {
		last := strings.Count(strings.TrimSuffix(text, "\n"), "\n") + 1
		add(last, "an unclosed %s hides the rest of the file from the check", open)
	}
	dir := path.Dir(rel)
	inTOC, hasTOC, tocBeginLine := false, false, 0
	tocLinks := map[string]struct{}{}
	tableDir, tableCol, previous := "", -1, ""
	for _, l := range lines {
		switch strings.TrimSpace(l.raw) {
		case docTOCBegin:
			inTOC, hasTOC, tocBeginLine = true, true, l.num
			tableDir, tableCol = "", -1
			continue
		case docTOCEnd:
			inTOC = false
			continue
		}
		trimmed := strings.TrimSpace(l.text)
		switch {
		case trimmed == "":
			tableDir, tableCol = "", -1
		case !strings.HasPrefix(trimmed, "|"):
			tableDir, tableCol = "", -1
		case docTableSeparator.MatchString(trimmed):
			tableDir, tableCol = tableFilesDir(previous)
		}
		previous = trimmed

		external := docExternalLink.FindAllStringIndex(l.text, -1)
		spans := codeSpans(l.text)
		for _, m := range spans {
			if slices.ContainsFunc(external, func(bound []int) bool { return bound[0] <= m[0] && m[0] < bound[1] }) {
				continue
			}
			token := strings.TrimSpace(l.text[m[2]:m[3]])
			if strings.ContainsAny(token, " \t") {
				continue
			}
			col := tableColumnIndex(l.text, m[0])
			if docBareFile.MatchString(token) {
				// A Go or assembly name in the directory column belongs to tableDir; elsewhere
				// it must match a Go or assembly file somewhere in the repository.
				if tableDir == "" || col != tableCol {
					if _, ok := sourceNames[token]; !ok {
						add(l.num, "no Go or assembly file named %s exists in the repository", token)
					}
					continue
				}
				token = tableDir + token
			} else if bareEntry(token) && tableDir != "" && col == tableCol {
				// Entries in the column below a directory header belong to that directory.
				token = tableDir + token
			}
			if problem := docRepoPathProblem(paths, token); problem != "" {
				add(l.num, "%s", problem)
			}
		}

		masked := maskCodeSpans(l.text, spans)
		for _, idx := range docInlineLink.FindAllStringSubmatchIndex(masked, -1) {
			if precededByOddBackslashes(masked, idx[0]) {
				continue
			}
			target := masked[idx[2]:idx[3]]
			if docScheme.MatchString(target) {
				continue
			}
			filePart, fragment, _ := strings.Cut(target, "#")
			if inTOC && filePart == "" {
				tocLinks[fragment] = struct{}{}
			}
			targetRel := rel
			if filePart != "" {
				// A rooted destination is relative to the repository root, as on GitHub.
				resolved := path.Clean(path.Join(dir, filePart))
				if strings.HasPrefix(filePart, "/") {
					resolved = strings.TrimPrefix(path.Clean(filePart), "/")
				}
				if resolved == ".." || strings.HasPrefix(resolved, "../") || !paths.exists(resolved) {
					add(l.num, "link target %s does not exist", filePart)
					continue
				}
				targetRel = resolved
			}
			if fragment != "" && strings.HasSuffix(targetRel, ".md") {
				set, err := anchorsOf(targetRel)
				if err != nil {
					add(l.num, "cannot read headings of %s: %v", targetRel, err)
					continue
				}
				if _, ok := set[fragment]; !ok {
					add(l.num, "anchor #%s does not exist in %s", fragment, targetRel)
				}
			}
		}
	}
	if inTOC {
		add(tocBeginLine, "an unclosed %s marker lacks a matching %s", docTOCBegin, docTOCEnd)
	}
	if hasTOC {
		texts := make([]string, len(headings))
		for i, h := range headings {
			texts[i] = h.text
		}
		for i, slug := range headingSlugList(texts) {
			if h := headings[i]; h.level >= 2 && h.level <= 3 && h.text != docTOCTitle {
				if _, ok := tocLinks[slug]; !ok {
					add(h.num, "heading %q lacks an entry between %s and %s", h.text, docTOCBegin, docTOCEnd)
				}
			}
		}
	}
	return out
}

// bareEntry reports whether token names an entry below a directory without a repository prefix:
// a file name with a lowercase extension, a directory with a trailing slash, or a relative path.
// A platform identifier such as linux/amd64 is not an entry.
func bareEntry(token string) bool {
	if strings.ContainsAny(token, "*{") || strings.Contains(token, "...") || docPathPrefix.MatchString(token) {
		return false
	}
	if _, second, ok := strings.Cut(token, "/"); ok && slices.Contains(docGoarchNames, second) {
		return false
	}
	return docBareEntry.MatchString(token) || strings.Contains(token, "/")
}

// tableFilesDir returns the slash-terminated directory and 0-based column index of the "Files in"
// cell in a table header, or ("", -1) when none matches.
func tableFilesDir(header string) (string, int) {
	trimmed := strings.TrimSpace(header)
	trimmed = strings.TrimPrefix(trimmed, "|")
	trimmed = strings.TrimSuffix(trimmed, "|")
	col := 0
	var cur strings.Builder
	checkCell := func(raw string) (string, bool) {
		if m := docFilesHeader.FindStringSubmatch(strings.TrimSpace(raw)); m != nil {
			dir := strings.TrimSuffix(m[1], "/") + "/"
			return dir, true
		}
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '\\' && i+1 < len(trimmed) && trimmed[i+1] == '|' {
			cur.WriteString(`\|`)
			i++
			continue
		}
		if trimmed[i] == '|' {
			if dir, ok := checkCell(cur.String()); ok {
				return dir, col
			}
			cur.Reset()
			col++
			continue
		}
		cur.WriteByte(trimmed[i])
	}
	if dir, ok := checkCell(cur.String()); ok {
		return dir, col
	}
	return "", -1
}

// tableColumnIndex returns the 0-based Markdown table column containing offset in line, counting
// only unescaped pipe delimiters before offset.
func tableColumnIndex(line string, offset int) int {
	pipes := 0
	for i := 0; i < offset && i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) && line[i+1] == '|' {
			i++
			continue
		}
		if line[i] == '|' {
			pipes++
		}
	}
	return pipes - 1
}

// codeSpans returns the bounds of the code spans of one line in the form of
// FindAllStringSubmatchIndex: the whole span, then its text. A run of backticks opens a span
// that the next run of the same length closes. A run without such a partner is literal text,
// and a backslash escapes a backtick, as in CommonMark.
func codeSpans(line string) [][]int {
	var spans [][]int
	for i := 0; i < len(line); {
		if line[i] == '\\' {
			i += 2
			continue
		}
		if line[i] != '`' {
			i++
			continue
		}
		n := len(line[i:]) - len(strings.TrimLeft(line[i:], "`"))
		if close := indexBacktickRun(line[i+n:], n); close >= 0 {
			end := i + n + close + n
			spans = append(spans, []int{i, end, i + n, end - n})
			i = end
			continue
		}
		i += n
	}
	return spans
}

// indexBacktickRun returns the index of the first run of exactly n backticks in s, or -1.
// Per CommonMark section 6.1, backslashes inside a code span are literal and do not escape backticks.
func indexBacktickRun(s string, n int) int {
	for i := 0; i < len(s); {
		if s[i] == '`' {
			length := len(s[i:]) - len(strings.TrimLeft(s[i:], "`"))
			if length == n {
				return i
			}
			i += length
			continue
		}
		i++
	}
	return -1
}

// maskCodeSpans replaces the code spans of line with spaces so that link detection skips them.
func maskCodeSpans(line string, spans [][]int) string {
	masked := []byte(line)
	for _, m := range spans {
		for i := m[0]; i < m[1]; i++ {
			masked[i] = ' '
		}
	}
	return string(masked)
}

// docGoarchNames lists the Go architecture names that appear behind a GOOS in platform identifiers.
var docGoarchNames = []string{"386", "amd64", "arm", "arm64", "loong64", "mips", "mips64", "mips64le", "mipsle", "ppc64", "ppc64le", "riscv64", "s390x", "wasm"}

// docRepoPathProblem returns a violation when token names a repository path that does not exist.
// It returns the empty string for text that is not a path claim:
//
//   - a glob, brace expansion, or ellipsis, which names a set of paths;
//   - a platform identifier such as android/arm64;
//   - a package directory with an appended Go symbol, such as pkg/fd.HostHandle or pkg/gvx/New.
func docRepoPathProblem(paths *repoPathLookup, token string) string {
	token = docLineSuffix.ReplaceAllString(token, "")
	if !docPathPrefix.MatchString(token) || strings.Contains(token, "...") {
		return ""
	}
	if _, second, ok := strings.Cut(token, "/"); ok && slices.Contains(docGoarchNames, second) {
		return ""
	}
	if isDir, ok := paths.stat(token); ok {
		if strings.HasSuffix(token, "/") && !isDir {
			return fmt.Sprintf("repository path %s is not a directory", token)
		}
		return ""
	}
	// A last segment that starts with a capital and holds no dot names a symbol, such as
	// pkg/gvx/New, provided its parent directory exists. A file name with a capital, such as
	// THIRD_PARTY_LICENSES.txt, or a trailing-slash directory stays a path.
	if base := path.Base(token); !strings.HasSuffix(token, "/") && !strings.Contains(base, ".") && base[0] >= 'A' && base[0] <= 'Z' && paths.exists(path.Dir(token)) {
		return ""
	}
	if dir, symbol, ok := strings.Cut(token, "."); ok && isGoSymbolReference(symbol) && paths.exists(dir) {
		return ""
	}
	return fmt.Sprintf("repository path %s does not exist", token)
}

// isGoSymbolReference reports whether the text after the first dot of a token names an exported
// Go symbol, such as HostHandle in pkg/fd.HostHandle, rather than a file extension.
func isGoSymbolReference(symbol string) bool {
	return symbol != "" && symbol[0] >= 'A' && symbol[0] <= 'Z' && !strings.Contains(symbol, "/")
}

// codeFence tracks the open fenced code block of one Markdown file.
type codeFence struct {
	char byte
	min  int
}

// line reports whether trimmed, a trimmed line, belongs to a fenced code block. A fence opens
// with three or more backticks or tildes and closes with the same character at the same or a
// greater length. A line that holds a code span does not open a backtick fence.
func (f *codeFence) line(trimmed string) bool {
	if f.char != 0 {
		if strings.Trim(trimmed, string(f.char)) == "" && strings.Count(trimmed, string(f.char)) >= f.min {
			f.char = 0
		}
		return true
	}
	if trimmed == "" || (trimmed[0] != '`' && trimmed[0] != '~') {
		return false
	}
	n := len(trimmed) - len(strings.TrimLeft(trimmed, trimmed[:1]))
	if n < 3 {
		return false
	}
	// The information string of a backtick fence holds no backtick, so a backtick run that
	// another backtick follows on the line opens a code span instead of a fence.
	if trimmed[0] == '`' && strings.Contains(trimmed[n:], "`") {
		return false
	}
	f.char, f.min = trimmed[0], n
	return true
}

// headingSlugs returns the anchor of every heading in text, in document order.
func headingSlugs(text string) []string {
	_, headings, _ := scanMarkdown(text)
	texts := make([]string, len(headings))
	for i, h := range headings {
		texts[i] = h.text
	}
	return headingSlugList(texts)
}

// headingSlugList returns the anchor of each heading text in order. A repeated heading receives
// the suffix -1, -2, and so on, avoiding collisions with earlier suffixed slugs as on GitHub.
func headingSlugList(headings []string) []string {
	slugs := make([]string, len(headings))
	used := map[string]bool{}
	seen := map[string]int{}
	for i, heading := range headings {
		base := headingSlug(heading)
		cand := base
		if used[cand] {
			n := seen[base]
			if n == 0 {
				n = 1
			}
			for {
				cand = fmt.Sprintf("%s-%d", base, n)
				n++
				if !used[cand] {
					seen[base] = n
					break
				}
			}
		} else {
			seen[base] = 1
		}
		used[cand] = true
		slugs[i] = cand
	}
	return slugs
}

// headingText returns the text and level of an ATX heading line that starts in the first three columns.
func headingText(line string) (text string, level int, ok bool) {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 || len(trimmed) < 2 || trimmed[0] != '#' {
		return "", 0, false
	}
	for level < len(trimmed) && trimmed[level] == '#' {
		level++
	}
	if level > 6 || (level < len(trimmed) && trimmed[level] != ' ') {
		return "", 0, false
	}
	text = strings.TrimSpace(trimmed[level:])
	text = strings.TrimSpace(strings.TrimSuffix(text, strings.Repeat("#", countTrailingHashes(text))))
	if text == "" {
		return "", 0, false
	}
	return text, level, true
}

// countTrailingHashes counts the closing hashes of an ATX heading, which must follow a space or stand alone.
func countTrailingHashes(text string) int {
	n := 0
	for i := len(text) - 1; i >= 0 && text[i] == '#'; i-- {
		n++
	}
	if n == len(text) {
		return n
	}
	if text[len(text)-n-1] != ' ' {
		return 0
	}
	return n
}

// stripHTMLOutsideCodeSpans replaces HTML tags only outside inline code spans so headings such
// as "Using `<name>`" retain the text inside the code span as on GitHub.
func stripHTMLOutsideCodeSpans(text string) string {
	spans := codeSpans(text)
	if len(spans) == 0 {
		return docHTMLTag.ReplaceAllString(text, "")
	}
	var b strings.Builder
	pos := 0
	for _, sp := range spans {
		b.WriteString(docHTMLTag.ReplaceAllString(text[pos:sp[0]], ""))
		b.WriteString(text[sp[2]:sp[3]])
		pos = sp[1]
	}
	b.WriteString(docHTMLTag.ReplaceAllString(text[pos:], ""))
	return b.String()
}

// headingSlug computes the GitHub anchor of a heading: lowercase text, punctuation removed,
// and each whitespace character replaced by a hyphen.
func headingSlug(text string) string {
	text = stripHTMLOutsideCodeSpans(text)
	text = docLinkText.ReplaceAllString(text, "$1")
	var b strings.Builder
	for _, r := range text {
		switch {
		case unicode.IsSpace(r):
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r):
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// docEnvPage is the reference page of the GVX_ environment variables.
const docEnvPage = "docs/environment.md"

// docEnvRow matches a table row of the environment reference and returns its variable name and
// its last cell, which holds the files that read the variable.
var docEnvRow = regexp.MustCompile("(?m)^\\| `(GVX_[A-Z0-9][A-Z0-9_]*)` \\|.*\\|([^|]*)\\|\\s*$")

// envSourceSuffixes lists the file suffixes whose content can read an environment variable.
var envSourceSuffixes = []string{".go", ".js", ".mjs", ".ts", ".sh", ".bash", ".ps1", ".py", ".bats"}

var (
	// envScriptRead matches a read in a script: process.env or Deno.env.get of JavaScript, a
	// $ reference (including ${#VAR}), printenv, or $env of a shell, or environ and getenv of Python.
	envScriptRead = regexp.MustCompile(`process\.env(?:\.|\[["'])(GVX_[A-Z0-9][A-Z0-9_]*)|\$\{#?(GVX_[A-Z0-9][A-Z0-9_]*)|\$\{?(GVX_[A-Z0-9][A-Z0-9_]*)|\$env:(GVX_[A-Z0-9][A-Z0-9_]*)|environ(?:\.get)?\(\s*["'](GVX_[A-Z0-9][A-Z0-9_]*)|environ\[\s*["'](GVX_[A-Z0-9][A-Z0-9_]*)|getenv\(\s*["'](GVX_[A-Z0-9][A-Z0-9_]*)|printenv\s+(GVX_[A-Z0-9][A-Z0-9_]*)|Deno\.env\.get\(\s*["'](GVX_[A-Z0-9][A-Z0-9_]*)`)
	// envVarName matches a complete GVX_ environment variable name (rejecting bare "GVX_").
	envVarName = regexp.MustCompile(`^GVX_[A-Z0-9][A-Z0-9_]*$`)
	// envBlockComment, envHashComment, and envSlashComment match comments of scripts. A comment
	// marker must follow whitespace, the start of the text, or an opening delimiter, so that a URL
	// keeps its slashes and shell `${#VAR}` length expansions are preserved.
	envBlockComment = regexp.MustCompile(`(?s)(^|[\s;{}(,])/\*.*?\*/`)
	envHashComment  = regexp.MustCompile(`(^|[\s;()])#[^\n]*`)
	envSlashComment = regexp.MustCompile(`(^|[\s;{}(,])//[^\n]*`)
)

// envReads holds what one source file reads.
type envReads struct {
	dir         string
	direct      map[string]struct{}
	identifiers []string
	imports     map[string]string // local alias -> import path
}

// scanGoEnvFile parses one Go source file with go/parser and extracts direct Getenv/LookupEnv
// string literals, identifier/selector arguments, package-level GVX_ constants/vars, import
// aliases, and the non-_test package name.
func scanGoEnvFile(abs, rel string, data []byte, dir string, reads *envReads, constants map[string]map[string]struct{}, constFiles map[string]map[string][]string, packages map[string]string) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, abs, data, 0)
	if err != nil {
		return err
	}
	if pkgName := f.Name.Name; pkgName != "" && !strings.HasSuffix(pkgName, "_test") {
		packages[dir] = pkgName
	}
	for _, imp := range f.Imports {
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var alias string
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			alias = path.Base(impPath)
		}
		if alias == "" || alias == "_" || alias == "." {
			continue
		}
		if reads.imports == nil {
			reads.imports = map[string]string{}
		}
		reads.imports[alias] = impPath
	}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					break
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil || !envVarName.MatchString(val) {
					continue
				}
				if constants[val] == nil {
					constants[val] = map[string]struct{}{}
				}
				constants[val][dir+":"+name.Name] = struct{}{}
				if constFiles[val] == nil {
					constFiles[val] = map[string][]string{}
				}
				constFiles[val][rel] = append(constFiles[val][rel], name.Name)
			}
		}
	}
	ast.Inspect(f, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		var fnName string
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			fnName = fn.Sel.Name
		case *ast.Ident:
			fnName = fn.Name
		}
		if fnName != "Getenv" && fnName != "LookupEnv" {
			return true
		}
		switch arg := call.Args[0].(type) {
		case *ast.BasicLit:
			if arg.Kind == token.STRING {
				if val, err := strconv.Unquote(arg.Value); err == nil && envVarName.MatchString(val) {
					reads.direct[val] = struct{}{}
				}
			}
		case *ast.Ident:
			reads.identifiers = append(reads.identifiers, arg.Name)
		case *ast.SelectorExpr:
			if x, ok := arg.X.(*ast.Ident); ok {
				reads.identifiers = append(reads.identifiers, x.Name+"."+arg.Sel.Name)
			}
		}
		return true
	})
	return nil
}

// envReadersOf returns, for every source file below rootDir, the variables that it reads by a
// literal name and the identifiers that it passes to os.Getenv or os.LookupEnv. It returns as
// well, for every variable, the constants that hold its name as "directory:identifier", and for
// every directory that holds Go files, the name of its package.
func envReadersOf(rootDir string) (map[string]envReads, map[string]map[string]struct{}, map[string]map[string][]string, map[string]string, error) {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	readers := map[string]envReads{}
	constants := map[string]map[string]struct{}{}
	constFiles := map[string]map[string][]string{}
	packages := map[string]string{}
	err := filepath.WalkDir(rootDir, func(abs string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(rootDir, abs)
		if err != nil {
			return fmt.Errorf("rel path %s: %w", abs, err)
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			// The directories that the audit walks leave out stay out here too. The workflows
			// hold no reader, but a script below .github can, so that directory stays in.
			hidden := strings.HasPrefix(d.Name(), ".") && d.Name() != ".github"
			atRoot := path.Dir(rel) == "."
			if hidden || skippedByAudit(atRoot, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		goSource := strings.HasSuffix(d.Name(), ".go")
		script := false
		for _, suffix := range envSourceSuffixes[1:] {
			if strings.HasSuffix(d.Name(), suffix) {
				script = true
			}
		}
		if !goSource && !script {
			return nil
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return err
		}
		dir := path.Dir(rel)
		text := string(data)
		// A file without a name of a variable and without a call that could read one holds no
		// read. The three searches keep parsing away from almost every file.
		if !strings.Contains(text, "GVX_") && !(goSource && (strings.Contains(text, "Getenv") || strings.Contains(text, "LookupEnv"))) {
			return nil
		}
		reads := envReads{dir: dir, direct: map[string]struct{}{}}
		if goSource {
			if err := scanGoEnvFile(abs, rel, data, dir, &reads, constants, constFiles, packages); err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
		} else {
			code := text
			if strings.HasSuffix(d.Name(), ".js") || strings.HasSuffix(d.Name(), ".mjs") || strings.HasSuffix(d.Name(), ".ts") {
				code = envBlockComment.ReplaceAllString(code, "$1")
				code = envSlashComment.ReplaceAllString(code, "$1")
			} else {
				code = envHashComment.ReplaceAllString(code, "$1")
			}
			for _, m := range envScriptRead.FindAllStringSubmatch(code, -1) {
				for _, name := range m[1:] {
					if name != "" {
						reads.direct[name] = struct{}{}
					}
				}
			}
		}
		if len(reads.direct)+len(reads.identifiers) > 0 {
			readers[rel] = reads
		}
		return nil
	})
	return readers, constants, constFiles, packages, err
}

// envReadersOfVariables maps every GVX_ variable to the source files that read it. A file reads
// a variable through an identifier when a constant of its own directory holds that name, or when
// the identifier carries a package qualifier matching an imported package (or package name).
func envReadersOfVariables(readers map[string]envReads, constants map[string]map[string]struct{}, packages map[string]string) map[string]map[string]struct{} {
	result := map[string]map[string]struct{}{}
	add := func(name, file string) {
		if result[name] == nil {
			result[name] = map[string]struct{}{}
		}
		result[name][file] = struct{}{}
	}
	for file, reads := range readers {
		for name := range reads.direct {
			add(name, file)
		}
		for _, identifier := range reads.identifiers {
			qualifier, name := "", identifier
			if i := strings.LastIndex(identifier, "."); i >= 0 {
				qualifier, name = identifier[:i], identifier[i+1:]
			}
			impPath, hasImport := reads.imports[qualifier]
			for variable, definitions := range constants {
				for definition := range definitions {
					dir, ident, _ := strings.Cut(definition, ":")
					if ident != name {
						continue
					}
					samePackage := qualifier == "" && dir == reads.dir
					qualified := false
					if qualifier != "" {
						if hasImport {
							qualified = dir == impPath || strings.HasSuffix(impPath, "/"+dir)
						} else if packages[dir] == qualifier {
							for _, p := range reads.imports {
								if dir == p || strings.HasSuffix(p, "/"+dir) {
									qualified = true
									break
								}
							}
						}
					}
					if samePackage || qualified {
						add(variable, file)
					}
				}
			}
		}
	}
	return result
}

// envUnlistedByDesign names the variables that production code reads only for a test or a probe,
// so that the environment reference leaves them out on purpose.
var envUnlistedByDesign = map[string]string{
	"GVX_LOCKDOWNPROBE_CHILD": "the child process of the lockdown probe",
	"GVX_GPU_RENDERER_TEST":   "the test mode of the GPU renderer",
}

// CheckEnvVarDocs verifies the environment reference against the repository in three directions.
// Every file of a Source cell must name the variable of its row, directly or through a constant
// that another file of the row defines with that name. Every Go or script file of the repository
// that reads a listed variable must appear in the Source cell of the variable, directly or
// through a constant that a Go file defines with that name. In the other direction, a variable
// without a row must have no reader outside test code, unless envUnlistedByDesign names it. The
// check reads no workflow, Makefile, or C source, and it finds no read through a variable that
// holds a name at run time or through os.ExpandEnv.
func CheckEnvVarDocs(rootDir string) ([]DocReferenceViolation, error) {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	data, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(docEnvPage)))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s is missing, so the GVX_ variables have no reference", docEnvPage)
		}
		return nil, err
	}
	type row struct {
		line  int
		name  string
		files []string
	}
	var rows []row
	mdLines, _, _ := scanMarkdown(string(data))
	for _, l := range mdLines {
		m := docEnvRow.FindStringSubmatch(l.text)
		if m == nil {
			continue
		}
		files := docInlineCode.FindAllStringSubmatch(m[2], -1)
		names := make([]string, len(files))
		for j, span := range files {
			names[j] = span[1]
		}
		rows = append(rows, row{line: l.num, name: m[1], files: names})
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s holds no table row that starts with a GVX_ variable in backticks", docEnvPage)
	}
	readers, constants, constFiles, packages, err := envReadersOf(rootDir)
	if err != nil {
		return nil, err
	}
	readsOf := envReadersOfVariables(readers, constants, packages)
	listed := map[string]bool{}
	var violations []DocReferenceViolation
	for _, r := range rows {
		var sources [][]byte
		var extraWords []string
		for _, file := range r.files {
			source, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(file)))
			if err != nil {
				source = nil
			}
			sources = append(sources, source)
			extraWords = append(extraWords, constFiles[r.name][file]...)
		}
		if len(sources) == 0 || !everySourceNames(sources, r.name, extraWords) {
			violations = append(violations, DocReferenceViolation{
				File:    docEnvPage,
				Line:    r.line,
				Message: fmt.Sprintf("variable %s is not named by every file of its Source cell", r.name),
			})
		}
		readers := slices.Sorted(maps.Keys(readsOf[r.name]))
		for _, reader := range readers {
			if !slices.Contains(r.files, reader) {
				violations = append(violations, DocReferenceViolation{
					File:    docEnvPage,
					Line:    r.line,
					Message: fmt.Sprintf("variable %s is read by %s, which the row lacks", r.name, reader),
				})
			}
		}
		listed[r.name] = true
	}
	// The other direction: a variable without a row must have no reader outside test code.
	for _, name := range slices.Sorted(maps.Keys(readsOf)) {
		if listed[name] || !strings.HasPrefix(name, "GVX_") {
			continue // the page covers the GVX_ variables, and a listed one passed above
		}
		for _, reader := range slices.Sorted(maps.Keys(readsOf[name])) {
			if _, byDesign := envUnlistedByDesign[name]; byDesign || strings.HasSuffix(reader, "_test.go") {
				continue
			}
			violations = append(violations, DocReferenceViolation{
				File:    docEnvPage,
				Message: fmt.Sprintf("variable %s is read by %s, but the page has no row for it", name, reader),
			})
		}
	}
	return violations, nil
}

// precededByOddBackslashes reports whether s[pos] is escaped by an odd run of backslashes.
func precededByOddBackslashes(s string, pos int) bool {
	n := 0
	for pos > 0 && s[pos-1] == '\\' {
		n++
		pos--
	}
	return n%2 == 1
}

// everySourceNames reports whether each file holds the name of the variable or the name of a
// constant (extracted via AST by scanGoEnvFile) that one of the row's files defines with that value.
func everySourceNames(files [][]byte, name string, extraWords []string) bool {
	words := make([]string, 0, 1+len(extraWords))
	words = append(words, name)
	words = append(words, extraWords...)
	quoted := make([]string, len(words))
	for i, word := range words {
		quoted[i] = regexp.QuoteMeta(word)
	}
	// A word ends at a character that cannot belong to an identifier, so GVX_FOO does not
	// satisfy a search for GVX_FOO_BAR. Shell forms such as ${GVX_FOO:-x} match as well.
	word := regexp.MustCompile(`(^|[^A-Za-z0-9_])(?:` + strings.Join(quoted, "|") + `)([^A-Za-z0-9_]|$)`)
	for _, file := range files {
		if !word.Match(file) {
			return false
		}
	}
	return true
}

// docHubInventory describes one documentation index that claims to list a whole set of files.
type docHubInventory struct {
	hub    string                                             // the index file, relative to the repository root with slash separators
	role   string                                             // the name of the listed set, as a violation message names it
	member func(rootDir string, hub string) ([]string, error) // the set the index claims to list
	exempt map[string]string                                  // member -> why the index may stay silent about it
}

// docHubMembersDocs lists every file that the README documentation table claims to list: the
// root documentation files and everything below docs. The .github forms and the ext submodule
// keep their own links, and CHANGELOG.md records history, so none of them belongs to the table.
func docHubMembersDocs(rootDir string, hub string) ([]string, error) {
	files, err := docCheckFiles(rootDir)
	if err != nil {
		return nil, err
	}
	var members []string
	for _, f := range files {
		if f == hub || strings.HasPrefix(f, ".github/") || strings.HasPrefix(f, "ext/") {
			continue
		}
		members = append(members, f)
	}
	return members, nil
}

// docHubMembersSkills lists one entry per skill below .agents/skills, so that the skill table of
// AGENTS.md cannot fall behind the synced skill set.
func docHubMembersSkills(rootDir string, _ string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(rootDir, ".agents", "skills", "*", "SKILL.md"))
	if err != nil {
		return nil, err
	}
	members := make([]string, 0, len(matches))
	for _, m := range matches {
		rel, err := filepath.Rel(rootDir, m)
		if err != nil {
			return nil, err
		}
		members = append(members, filepath.ToSlash(rel))
	}
	return members, nil
}

// docHubInventories declares each index that claims completeness. An exemption must name a
// member that exists, so that removing a file also removes its exemption.
var docHubInventories = []docHubInventory{
	{
		hub:    "README.md",
		role:   "documentation table",
		member: docHubMembersDocs,
	},
	{
		hub:    "AGENTS.md",
		role:   "skill table",
		member: docHubMembersSkills,
		exempt: map[string]string{
			".agents/skills/cpp-practices/SKILL.md":   "gvx owns no C++ build; the ext trees belong to their upstream projects",
			".agents/skills/java-practices/SKILL.md":  "the repository holds no Java sources",
			".agents/skills/shell-practices/SKILL.md": "no task category of the routing table maps to shell work",
		},
	},
}

// CheckHubInventories verifies that every index that claims to list a whole set of files lists
// every member of that set. A member counts as listed when the hub resolves a relative link to
// it or names it in a repository path span. The check reports an omission and reports an
// exemption whose member no longer exists.
func CheckHubInventories(rootDir string) ([]DocReferenceViolation, error) {
	return checkHubInventories(rootDir, docHubInventories)
}

func checkHubInventories(rootDir string, inventories []docHubInventory) ([]DocReferenceViolation, error) {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	var violations []DocReferenceViolation
	for _, inv := range inventories {
		data, err := os.ReadFile(filepath.Join(rootDir, filepath.FromSlash(inv.hub)))
		if err != nil {
			if os.IsNotExist(err) {
				continue // a tree without the hub file claims no inventory
			}
			return nil, err
		}
		mdLines, _, _ := scanMarkdown(string(data))
		base := filepath.Dir(filepath.Join(rootDir, filepath.FromSlash(inv.hub)))
		listed := map[string]bool{}
		for _, l := range mdLines {
			for _, m := range docInlineLink.FindAllStringSubmatch(l.text, -1) {
				dest := m[1]
				if docScheme.MatchString(dest) {
					continue // an external link names no member of the repository
				}
				if i := strings.IndexByte(dest, '#'); i >= 0 {
					dest = dest[:i]
				}
				if dest == "" {
					continue // a same-page anchor names no member
				}
				target, err := filepath.Rel(rootDir, filepath.Join(base, filepath.FromSlash(dest)))
				if err != nil {
					continue
				}
				listed[filepath.ToSlash(target)] = true
			}
			for _, m := range docInlineCode.FindAllStringSubmatch(l.text, -1) {
				if docPathPrefix.MatchString(m[1]) {
					listed[m[1]] = true
				}
			}
		}
		members, err := inv.member(rootDir, inv.hub)
		if err != nil {
			return nil, err
		}
		for _, member := range members {
			if listed[member] {
				continue
			}
			if _, ok := inv.exempt[member]; ok {
				continue
			}
			violations = append(violations, DocReferenceViolation{
				File:    inv.hub,
				Message: fmt.Sprintf("the %s omits %s; link it, remove the file, or exempt it with a reason", inv.role, member),
			})
		}
		for _, member := range slices.Sorted(maps.Keys(inv.exempt)) {
			if !slices.Contains(members, member) {
				violations = append(violations, DocReferenceViolation{
					File:    inv.hub,
					Message: fmt.Sprintf("the %s exempts %s, but no such file exists", inv.role, member),
				})
			}
		}
	}
	return violations, nil
}

// docCheckMode prints every violation and fails when the documentation has one.
func docCheckMode(rootDir string, stderr io.Writer) error {
	rootDir = filepath.Clean(cmp.Or(rootDir, "."))
	files, err := docCheckFiles(rootDir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no documentation below %s: pass -root <repository root>", rootDir)
	}
	violations, err := CheckDocReferences(rootDir)
	if err != nil {
		return err
	}
	envViolations, err := CheckEnvVarDocs(rootDir)
	if err != nil {
		return err
	}
	violations = append(violations, envViolations...)
	hubViolations, err := CheckHubInventories(rootDir)
	if err != nil {
		return err
	}
	violations = append(violations, hubViolations...)
	for _, v := range violations {
		fmt.Fprintf(stderr, "  violation: %v\n", v)
	}
	if len(violations) > 0 {
		return fmt.Errorf("documentation references failed with %d finding(s)", len(violations))
	}
	return nil
}
