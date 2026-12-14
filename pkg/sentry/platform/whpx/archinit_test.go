// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package whpx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestPackageInitDoesNotDisableLA57 verifies that package init functions and
// package-level var initializers never reach archInit or DisableLA57. Importing
// whpx on Linux must leave 5-level paging intact for KVM on LA57 hosts.
func TestPackageInitDoesNotDisableLA57(t *testing.T) {
	_, selfFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	pkgDir := filepath.Dir(selfFile)
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatalf("read package dir %s: %v", pkgDir, err)
	}

	type initRoot struct {
		pos  token.Pos
		desc string
		refs []string
	}

	fset := token.NewFileSet()
	symbolRefs := map[string][]string{}
	var roots []initRoot
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(pkgDir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		imports := importedPackageNames(file)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				refs := collectSymbolRefs(d.Body, imports)
				if d.Recv == nil && d.Name.Name == "init" {
					roots = append(roots, initRoot{pos: d.Pos(), desc: "func init()", refs: refs})
					continue
				}
				key := "fn:" + d.Name.Name
				if d.Recv != nil {
					key = "meth:" + d.Name.Name
				}
				symbolRefs[key] = append(symbolRefs[key], refs...)
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || len(vs.Values) == 0 {
						continue
					}
					var refs []string
					for _, expr := range vs.Values {
						refs = append(refs, collectSymbolRefs(expr, imports)...)
					}
					roots = append(roots, initRoot{pos: vs.Pos(), desc: "package var initializer", refs: refs})
				}
			}
		}
	}

	for _, root := range roots {
		visited := map[string]bool{}
		queue := append([]string(nil), root.refs...)
		for len(queue) > 0 {
			ref := queue[0]
			queue = queue[1:]
			if ref == "fn:archInit" || ref == "meth:archInit" || ref == "fn:DisableLA57" || ref == "ext:DisableLA57" {
				pos := fset.Position(root.pos)
				t.Fatalf("%s: %s reaches %s; LA57 disable must stay lazy until platform creation", pos, root.desc, ref)
			}
			if visited[ref] {
				continue
			}
			visited[ref] = true
			queue = append(queue, symbolRefs[ref]...)
		}
	}
}

func importedPackageNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, imp := range file.Imports {
		if imp.Name != nil {
			if imp.Name.Name != "_" && imp.Name.Name != "." {
				names[imp.Name.Name] = true
			}
			continue
		}
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if idx := strings.LastIndex(path, "/"); idx >= 0 {
			path = path[idx+1:]
		}
		names[path] = true
	}
	return names
}

func collectSymbolRefs(root ast.Node, imports map[string]bool) []string {
	var refs []string
	var walk func(ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && imports[id.Name] {
					if x.Sel.Name == "DisableLA57" {
						refs = append(refs, "ext:DisableLA57")
					}
					return false
				}
				refs = append(refs, "meth:"+x.Sel.Name)
				walk(x.X)
				return false
			case *ast.KeyValueExpr:
				walk(x.Value)
				return false
			case *ast.Ident:
				refs = append(refs, "fn:"+x.Name)
			}
			return true
		})
	}
	walk(root)
	return refs
}
