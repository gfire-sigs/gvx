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

// Package checkquiesce keeps the io_uring quiesce postcondition mechanical.
//
// Checkpoint quiesce in pkg/sentry/iouring requires that no engine goroutine
// and no foreign callback can touch engine state during Kernel.SaveTo. The
// engine starts every goroutine through one tracked helper (spawn.go) and
// registers every foreign callback through one wrapper file (callbacks.go).
// This analyzer rejects any other site in non-test files of a package whose
// import path ends in pkg/sentry/iouring:
//
//   - a go statement;
//   - a call of a method named EventRegister, EventRegisterChildren, or
//     RegisterWork;
//   - a call of ktime.NewSampledTimer or time.AfterFunc.
//
// A function whose doc comment holds the line "+checkquiesce:wrapper" is a
// sanctioned site. Its comment must name the quiesce mechanism that excludes
// the goroutine or callback it starts.
package checkquiesce

import (
	"go/ast"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Analyzer implements the checkquiesce analyzer.
var Analyzer = &analysis.Analyzer{
	Name: "checkquiesce",
	Doc:  "rejects untracked goroutines and callback registrations in pkg/sentry/iouring",
	Run:  run,
}

// targetSuffix selects the packages that the analyzer checks.
const targetSuffix = "pkg/sentry/iouring"

// wrapperDirective marks a function as a sanctioned spawn or registration site.
const wrapperDirective = "+checkquiesce:wrapper"

// registrationMethods lists method names that register a foreign callback.
var registrationMethods = map[string]bool{
	"EventRegister":         true,
	"EventRegisterChildren": true,
	"RegisterWork":          true,
}

// callbackFuncs lists package functions, keyed by import path suffix, that
// register a callback which runs on a goroutine the engine does not own.
var callbackFuncs = map[string]map[string]bool{
	"pkg/sentry/ktime": {"NewSampledTimer": true},
	"time":             {"AfterFunc": true},
}

func isTarget(path string) bool {
	return path == targetSuffix || strings.HasSuffix(path, "/"+targetSuffix)
}

func run(pass *analysis.Pass) (any, error) {
	if !isTarget(pass.Pkg.Path()) {
		return nil, nil
	}
	for _, f := range pass.Files {
		if strings.HasSuffix(pass.Fset.File(f.Pos()).Name(), "_test.go") {
			continue
		}
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && isWrapper(fd) {
				continue
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.GoStmt:
					pass.Reportf(n.Pos(), "go statement outside a +checkquiesce:wrapper function: start engine goroutines through Registry.spawn or goroutineTracker.spawn so quiesce tracks them")
				case *ast.CallExpr:
					if name, ok := callbackRegistration(pass.TypesInfo, n); ok {
						pass.Reportf(n.Pos(), "direct call of %s outside a +checkquiesce:wrapper function: register foreign callbacks through a wrapper in callbacks.go so quiesce excludes them", name)
					}
				}
				return true
			})
		}
	}
	return nil, nil
}

// isWrapper reports whether fd carries the wrapper directive in its doc comment.
func isWrapper(fd *ast.FuncDecl) bool {
	if fd.Doc == nil {
		return false
	}
	for _, c := range fd.Doc.List {
		if strings.TrimSpace(strings.TrimPrefix(c.Text, "//")) == wrapperDirective {
			return true
		}
	}
	return false
}

// callbackRegistration reports whether call invokes a registration API and
// returns its display name.
func callbackRegistration(info *types.Info, call *ast.CallExpr) (string, bool) {
	var ident *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		ident = fun.Sel
	case *ast.Ident:
		ident = fun
	default:
		return "", false
	}
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok {
		return "", false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return "", false
	}
	if sig.Recv() != nil {
		if registrationMethods[fn.Name()] {
			return fn.Name(), true
		}
		return "", false
	}
	if fn.Pkg() == nil {
		return "", false
	}
	path := fn.Pkg().Path()
	for suffix, names := range callbackFuncs {
		if (path == suffix || strings.HasSuffix(path, "/"+suffix)) && names[fn.Name()] {
			return fn.Pkg().Name() + "." + fn.Name(), true
		}
	}
	return "", false
}
