package rungvx

import (
	"flag"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
)

// The tests of this file are documentation checks. Their subject is the text of the
// page docs/components/rungvx.md and the names that this package declares. The first two
// tests read the page and parse the source files, and they pin no runtime behavior. The
// third executes the argument parser and compares the fields of gvx.Config with the page.

// cliSpecPath is the specification page that maps the CLI to its files.
const cliSpecPath = "../../docs/components/rungvx.md"

var (
	specCodeSpan = regexp.MustCompile("`([^`]+)`")
	// specAliasNote matches the alias note of a subcommand cell, such as " (`resume`)".
	specAliasNote = regexp.MustCompile(`\s*\([^()]*\)`)
	// specRegistryCount matches the sentence of the page that states the size of the registry.
	specRegistryCount = regexp.MustCompile(`registry holds (\d+) primary names and (\d+) aliases`)
	// specFieldPath matches a field of gvx.Config, such as Platform or Resources.MemoryBytes.
	specFieldPath = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*(\.[A-Z][A-Za-z0-9]*)*$`)
	// specHeadingEnd matches the next heading of level 2 or 3.
	specHeadingEnd = regexp.MustCompile(`\n#{2,3} `)
)

// specPage returns the text of the specification page with Unix line endings.
func specPage(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.FromSlash(cliSpecPath))
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout can turn the line feeds of the file into CR LF.
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// specSection returns the text of the page from heading up to the next heading of level 2 or 3.
func specSection(t *testing.T, page, heading string) string {
	t.Helper()
	start := -1
	if strings.HasPrefix(page, heading+"\n") || page == heading {
		start = 0
	} else if idx := strings.Index(page, "\n"+heading+"\n"); idx >= 0 {
		start = idx + 1
	} else if strings.HasSuffix(page, "\n"+heading) {
		start = len(page) - len(heading)
	}
	if start < 0 {
		t.Fatalf("%s lacks the heading %q", cliSpecPath, heading)
	}
	rest := page[start:]
	if end := specHeadingEnd.FindStringIndex(rest[1:]); end != nil {
		rest = rest[:end[0]+1]
	}
	return rest
}

// splitTableCells splits a Markdown table row on unescaped pipe delimiters.
func splitTableCells(line string) []string {
	trimmed := strings.TrimSpace(line)
	trimmed = strings.TrimPrefix(trimmed, "|")
	trimmed = strings.TrimSuffix(trimmed, "|")
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '\\' && i+1 < len(trimmed) && trimmed[i+1] == '|' {
			cur.WriteString(`\|`)
			i++
			continue
		}
		if trimmed[i] == '|' {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(trimmed[i])
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

// specTable returns the rows of the table in section. Each row holds its cells without the pipes.
func specTable(t *testing.T, section string) [][]string {
	t.Helper()
	var rows [][]string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cells := splitTableCells(line)
		if len(cells) < 3 {
			t.Errorf("%s has a table row with %d cells, want at least three: %q", cliSpecPath, len(cells), line)
			continue
		}
		rows = append(rows, cells)
	}
	if len(rows) == 0 {
		t.Fatalf("%s lacks a table in %q", cliSpecPath, section)
	}
	return rows
}

// specNames returns the names in the code spans of a cell without their leading dashes. A span
// can carry a placeholder after the name, such as `--platform linux/ARCH`.
func specNames(cell string) []string {
	var names []string
	for _, span := range specCodeSpan.FindAllStringSubmatch(cell, -1) {
		if fields := strings.Fields(span[1]); len(fields) > 0 {
			names = append(names, strings.TrimLeft(fields[0], "-"))
		}
	}
	return names
}

// specPrimaryNames returns the names of a subcommand cell without the aliases in parentheses.
func specPrimaryNames(cell string) []string {
	return specNames(specAliasNote.ReplaceAllString(cell, ""))
}

// specSpans returns the text of the code spans of a cell.
func specSpans(cell string) []string {
	var spans []string
	for _, span := range specCodeSpan.FindAllStringSubmatch(cell, -1) {
		spans = append(spans, span[1])
	}
	return spans
}

func reportNameDiff(t *testing.T, got, want []string, what string) {
	t.Helper()
	slices.Sort(got)
	slices.Sort(want)
	for _, name := range got {
		if !slices.Contains(want, name) {
			t.Errorf("%s names %q, which nothing registers", cliSpecPath, name)
		}
	}
	for _, name := range want {
		if !slices.Contains(got, name) {
			t.Errorf("%s lacks the registered %s %q", cliSpecPath, what, name)
		}
	}
}

// configFieldExists reports whether path names a field of gvx.Config or of one of its sub-structures.
func configFieldExists(path string) bool {
	_, _, ok := configFieldIndex(path)
	return ok
}

// packageFiles returns the parsed non-test sources of this package matching the current build
// target, keyed by file name.
func packageFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	fset := token.NewFileSet()
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		match, err := build.Default.MatchFile(".", source)
		if err != nil {
			t.Fatalf("match build constraints %s: %v", source, err)
		}
		if !match {
			continue
		}
		file, err := parser.ParseFile(fset, source, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", source, err)
		}
		files[source] = file
	}
	return files
}

// rowFile returns the parsed source that a table row names, or nil after it reports a name
// that is not a source file of this package.
func rowFile(t *testing.T, files map[string]*ast.File, row, name string) *ast.File {
	t.Helper()
	if !strings.HasSuffix(name, ".go") {
		name += ".go"
	}
	file, ok := files[name]
	if !ok {
		t.Errorf("the row of %q names %s, which is not a source file of this package", row, name)
		return nil
	}
	return file
}

// registeredRunFunctions returns, for every registered command name, the functions that the run
// field of its register call names or calls.
func registeredRunFunctions(files map[string]*ast.File) map[string][]string {
	result := map[string][]string{}
	for _, fileName := range slices.Sorted(maps.Keys(files)) {
		file := files[fileName]
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || identName(call.Fun) != "register" || len(call.Args) != 1 {
				return true
			}
			literal, ok := call.Args[0].(*ast.CompositeLit)
			if !ok {
				return true
			}
			var name string
			var functions []string
			for _, element := range literal.Elts {
				field, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch identName(field.Key) {
				case "name":
					if quoted, ok := field.Value.(*ast.BasicLit); ok {
						name, _ = strconv.Unquote(quoted.Value)
					}
				case "run":
					functions = calledFunctions(field.Value)
				}
			}
			if name != "" {
				result[name] = functions
			}
			return true
		})
	}
	return result
}

// calledFunctions returns the functions that the run field of a register call names or calls.
// The field holds either a function name or a function literal with one call.
func calledFunctions(expr ast.Expr) []string {
	switch expr := expr.(type) {
	case *ast.Ident:
		return []string{expr.Name}
	case *ast.FuncLit:
		var functions []string
		ast.Inspect(expr.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if name := identName(call.Fun); name != "" {
					functions = append(functions, name)
				}
			}
			return true
		})
		return functions
	}
	return nil
}

func identName(expr ast.Expr) string {
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

// declaredFunctions returns the names of the functions and methods that a file declares.
func declaredFunctions(file *ast.File) []string {
	var names []string
	for _, declaration := range file.Decls {
		if function, ok := declaration.(*ast.FuncDecl); ok {
			names = append(names, function.Name.Name)
		}
	}
	return names
}

// flagNameArgument maps each defining method of flag.FlagSet to the index of the flag name.
var flagNameArgument = map[string]int{
	"Bool": 0, "BoolFunc": 0, "Duration": 0, "Float64": 0, "Func": 0, "Int": 0, "Int64": 0,
	"String": 0, "Uint": 0, "Uint64": 0, "Var": 1,
	"BoolVar": 1, "DurationVar": 1, "Float64Var": 1, "IntVar": 1, "Int64Var": 1,
	"StringVar": 1, "TextVar": 1, "UintVar": 1, "Uint64Var": 1,
}

// registeredFlagNames returns the names that a file passes to the defining methods of a flag
// set, together with the names of every alias group that the file registers.
func registeredFlagNames(file *ast.File) []string {
	var names []string
	add := func(expr ast.Expr) {
		if quoted, ok := expr.(*ast.BasicLit); ok && quoted.Kind == token.STRING {
			if name, err := strconv.Unquote(quoted.Value); err == nil {
				names = append(names, name)
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.SelectorExpr:
			if index, ok := flagNameArgument[fun.Sel.Name]; ok && len(call.Args) > index {
				add(call.Args[index])
			}
		case *ast.Ident:
			// registerAlias([]string{"p", "publish"}, ...) defines each name of its group.
			if fun.Name == "registerAlias" && len(call.Args) > 0 {
				if group, ok := call.Args[0].(*ast.CompositeLit); ok {
					for _, element := range group.Elts {
						add(element)
					}
				}
			}
		}
		return true
	})
	return names
}

// TestDocsNameEveryRegisteredCommand verifies the subcommand table of the specification against
// the command registry. Every registered name and alias has a row, no row names an unknown
// command, the stated counts equal the registry, and each command of a row stands beside the
// function that the registered command calls and is declared in one of the files of the row.
func TestDocsNameEveryRegisteredCommand(t *testing.T) {
	page := specPage(t)
	section := specSection(t, page, "### 4.2 Subcommands")
	var documented, primary, aliases []string
	for name, command := range commands {
		if command.name == name {
			primary = append(primary, name)
		} else {
			aliases = append(aliases, name)
		}
	}
	files := packageFiles(t)
	runFunctions := registeredRunFunctions(files)
	for _, row := range specTable(t, section) {
		names, rowCommands := specNames(row[0]), specPrimaryNames(row[0])
		documented = append(documented, names...)
		functions, sources := specSpans(row[1]), specSpans(row[2])
		var declaredIn [][]string
		for _, source := range sources {
			if file := rowFile(t, files, row[0], source); file != nil {
				declaredIn = append(declaredIn, declaredFunctions(file))
			}
		}
		if len(rowCommands) != len(functions) {
			t.Errorf("the row of %q names %d commands and %d functions", row[0], len(rowCommands), len(functions))
			continue
		}
		for i, command := range rowCommands {
			called := runFunctions[commands[command].name]
			if len(called) == 0 {
				t.Errorf("the register call of %q names no run function", command)
				continue
			}
			if !slices.Contains(called, functions[i]) {
				t.Errorf("the row of %q names %q, but the registered command calls %v", command, functions[i], called)
			}
			declares := func(declared []string) bool { return slices.Contains(declared, functions[i]) }
			if !slices.ContainsFunc(declaredIn, declares) {
				t.Errorf("no file in %v declares the function %q that the row of %q names", sources, functions[i], row[0])
			}
		}
		for _, alias := range names {
			if !slices.Contains(rowCommands, alias) && !slices.Contains(rowCommands, commands[alias].name) {
				t.Errorf("%s lists %q in the row of %q, but it is an alias of %q", cliSpecPath, alias, row[0], commands[alias].name)
			}
		}
	}
	reportNameDiff(t, documented, append(primary, aliases...), "subcommand")

	count := specRegistryCount.FindStringSubmatch(page)
	if count == nil {
		t.Fatalf("%s does not state the size of the registry", cliSpecPath)
	}
	for _, want := range []struct {
		stated, kind string
		actual       int
	}{
		{count[1], "primary names", len(primary)},
		{count[2], "aliases", len(aliases)},
	} {
		if want.stated != strconv.Itoa(want.actual) {
			t.Errorf("%s states %s %s; the registry holds %d", cliSpecPath, want.stated, want.kind, want.actual)
		}
	}
}

// TestDocsNameEveryRunFlag verifies the flag table of the specification against the shared flag
// set of run and restore. Every flag has a row, no row names an unknown flag, each row names a
// destination field of gvx.Config, and each file of a row registers one flag of the row. Four
// flags work without such a destination. The restore command registers two flags of its own,
// which the table does not cover. The GPU plugin registers its flags only in a tagged build, so
// its row stays outside every check.
func TestDocsNameEveryRunFlag(t *testing.T) {
	withoutDestination := map[string]bool{"i": true, "rm": true, "d": true, "control-token-file": true}
	files := packageFiles(t)
	var documented, registered []string
	for _, row := range specTable(t, specSection(t, specPage(t), "### 4.3 `rungvx run` Flags")) {
		if strings.Contains(row[len(row)-1], "ext/") {
			continue
		}
		names := specNames(row[0])
		documented = append(documented, names...)
		fields := 0
		for _, span := range specSpans(row[1]) {
			if !specFieldPath.MatchString(span) {
				continue
			}
			fields++
			if !configFieldExists(span) {
				t.Errorf("the row of %q names %q as a destination, which gvx.Config lacks", row[0], span)
			}
		}
		needsDestination := slices.ContainsFunc(names, func(name string) bool { return !withoutDestination[name] })
		if needsDestination && fields == 0 {
			t.Errorf("the row of %q names no destination field of gvx.Config", row[0])
		}
		var inRow []string
		for _, source := range specSpans(row[2]) {
			file := rowFile(t, files, row[0], source)
			if file == nil {
				continue
			}
			inFile := registeredFlagNames(file)
			if !slices.ContainsFunc(names, func(name string) bool { return slices.Contains(inFile, name) }) {
				t.Errorf("the row of %q names %s, which registers none of its flags", row[0], source)
			}
			inRow = append(inRow, inFile...)
		}
		for _, name := range names {
			if !slices.Contains(inRow, name) {
				t.Errorf("the row of %q names the flag %q, which no file of the row registers", row[0], name)
			}
		}
	}
	// The defaults are those of parseRunArgsWithPlugins, so the set holds every flag of run.
	fs := flag.NewFlagSet("rungvx", flag.ContinueOnError)
	registerSandboxFlags(fs, flagDefaults{includeEntrypoint: true, includeCPUProfile: true})
	fs.VisitAll(func(f *flag.Flag) {
		registered = append(registered, f.Name)
	})
	reportNameDiff(t, documented, registered, "flag")
}

// specFlagForms returns the flags of a cell with their dashes, such as --hostname or -h.
func specFlagForms(cell string) []string {
	var forms []string
	for _, span := range specCodeSpan.FindAllStringSubmatch(cell, -1) {
		if fields := strings.Fields(span[1]); len(fields) > 0 {
			forms = append(forms, fields[0])
		}
	}
	return forms
}

// configFieldIndex returns the index path of a field of gvx.Config below path and its type.
func configFieldIndex(path string) ([]int, reflect.Type, bool) {
	typ := reflect.TypeOf(gvx.Config{})
	var index []int
	for _, part := range strings.Split(path, ".") {
		if typ.Kind() != reflect.Struct {
			return nil, nil, false
		}
		field, ok := typ.FieldByName(part)
		if !ok {
			return nil, nil, false
		}
		index = append(index, field.Index...)
		typ = field.Type
	}
	return index, typ, true
}

// comparableKind reports whether a flag value can lie in a field of the type without a change.
func comparableKind(typ reflect.Type) bool {
	switch {
	case typ.Kind() == reflect.Bool, typ.Kind() == reflect.String:
		return true
	case typ == reflect.TypeOf(time.Duration(0)):
		return true
	case typ.Kind() >= reflect.Int && typ.Kind() <= reflect.Int64:
		return true
	case typ.Kind() >= reflect.Uint && typ.Kind() <= reflect.Uintptr:
		return true
	}
	return false
}

// markersForFlag returns the markers that the named flag of the shared flag set of run accepts. A
// boolean flag accepts both of its values, so that the test can pick the one that differs from
// the default of the destination. A flag of another kind accepts its first fitting candidate,
// so the marker follows the type of the flag and not the destination that the page claims.
func markersForFlag(name string) []string {
	accepts := func(candidate string) bool {
		fresh := flag.NewFlagSet("rungvx", flag.ContinueOnError)
		registerSandboxFlags(fresh, flagDefaults{includeEntrypoint: true, includeCPUProfile: true})
		f := fresh.Lookup(name)
		return f != nil && f.Value.Set(candidate) == nil
	}
	switch {
	case accepts("true") && accepts("false") && !accepts("x"):
		return []string{"false", "true"}
	case accepts("true"):
		return []string{"true"}
	case accepts("7s"):
		return []string{"7s"}
	case accepts("7"):
		return []string{"7"}
	}
	return nil
}

// valueOfMarker returns the value that a field of the type holds when the code copies the marker
// into it without a change. It reports false when the marker is no literal of the type.
func valueOfMarker(marker string, typ reflect.Type) (value any, ok bool) {
	var err error
	switch {
	case typ.Kind() == reflect.Bool:
		value, err = strconv.ParseBool(marker)
	case typ.Kind() == reflect.String:
		value, err = marker, nil
	case typ == reflect.TypeOf(time.Duration(0)):
		value, err = time.ParseDuration(marker)
	case typ.Kind() >= reflect.Int && typ.Kind() <= reflect.Int64:
		value, err = strconv.ParseInt(marker, 10, 64)
	case typ.Kind() >= reflect.Uint && typ.Kind() <= reflect.Uintptr:
		value, err = strconv.ParseUint(marker, 10, 64)
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	return reflect.ValueOf(value).Convert(typ).Interface(), true
}

// TestDocsFlagDestinationsOfSingleFieldRows sets each flag of a row with one destination field
// to its markers and compares that field with the marker. The code either copies a marker into
// the destination or writes its opposite, and a marker whose expected value equals the default
// of the field proves nothing. Exactly one of the two must hold for every remaining marker, and
// the page must mark the second case with "(inverted)". Three cases stay outside the comparison:
// a flag that rejects every marker at parse time, such as a platform name; a destination of
// another kind than boolean, string, integer, or duration; and a row with several destination
// fields.
func TestDocsFlagDestinationsOfSingleFieldRows(t *testing.T) {
	compared := 0
	for _, row := range specTable(t, specSection(t, specPage(t), "### 4.3 `rungvx run` Flags")) {
		if strings.Contains(row[len(row)-1], "ext/") {
			continue
		}
		var paths []string
		for _, span := range specSpans(row[1]) {
			if specFieldPath.MatchString(span) {
				paths = append(paths, span)
			}
		}
		if len(paths) != 1 {
			continue
		}
		index, typ, ok := configFieldIndex(paths[0])
		if !ok || !comparableKind(typ) {
			continue // the other test reports a destination that gvx.Config lacks
		}
		withoutFlag, _, _, _ := parse(t, "-image=x")
		baseline := reflect.ValueOf(withoutFlag.cfg).FieldByIndex(index).Interface()
		for _, form := range specFlagForms(row[0]) {
			// Each outcome holds the value of the destination for one marker that the flag
			// accepted at parse time.
			type outcome struct {
				marker      string
				value, want any
			}
			var outcomes []outcome
			for _, marker := range markersForFlag(strings.TrimLeft(form, "-")) {
				want, ok := valueOfMarker(marker, typ)
				if !ok {
					continue // the flag is of another kind than the destination
				}
				rc, _, done, _ := parse(t, form+"="+marker, "-image=x")
				if done {
					continue // the flag rejects the marker at parse time
				}
				outcomes = append(outcomes, outcome{marker, reflect.ValueOf(rc.cfg).FieldByIndex(index).Interface(), want})
			}
			if len(outcomes) == 0 {
				continue
			}
			// A hypothesis says whether the code copies the marker or writes its opposite. It
			// holds when the destination holds the expected value for every marker whose
			// expected value differs from the default, because the other markers prove nothing.
			hypothesis := func(invert bool) (holds bool, informative int, mismatch outcome) {
				for _, o := range outcomes {
					expected := o.want
					if invert {
						if typ.Kind() != reflect.Bool {
							return false, 0, outcome{}
						}
						expected = reflect.ValueOf(!reflect.ValueOf(o.want).Bool()).Convert(typ).Interface()
					}
					if reflect.DeepEqual(expected, baseline) {
						continue
					}
					informative++
					if !reflect.DeepEqual(o.value, expected) {
						return false, informative, o
					}
				}
				return true, informative, outcome{}
			}
			copied, copiedInfo, copiedMismatch := hypothesis(false)
			copied = copied && copiedInfo > 0
			inverted, invertedInfo, invertedMismatch := hypothesis(true)
			inverted = inverted && invertedInfo > 0
			if copiedInfo == 0 && invertedInfo == 0 {
				continue // every accepted marker matched the default; nothing informative to assert
			}
			switch {
			case copied && inverted:
				t.Errorf("the destination %q of the flag %q holds the markers and their opposites", paths[0], form)
			case !copied && !inverted:
				o := copiedMismatch
				if o.marker == "" {
					o = invertedMismatch
				}
				if o.marker == "" {
					o = outcomes[0]
				}
				t.Errorf("the row of %q names %q as the destination of %q, which holds %v for the value %q", row[0], paths[0], form, o.value, o.marker)
			}
			if mark := strings.Contains(row[1], "(inverted)"); mark != inverted {
				t.Errorf("the row of %q marks %q as inverted %t, but the code inverts the value of %q %t", row[0], paths[0], mark, form, inverted)
			}
			compared++
		}
	}
	if compared < 15 {
		t.Errorf("only %d flags were compared with their destination field; want at least 15", compared)
	}
}
