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
// registers every foreign callback through wrappers in callbacks.go and
// wait.go. The analyzer checks non-test files of pkg/sentry/iouring and the
// io_uring files of pkg/sentry/syscalls/linux (iouring_*.go and
// sys_iouring*.go), which hold the opcode implementations. It rejects any
// other site of:
//
//   - a go statement;
//   - a reference to a method named EventRegister, EventRegisterChildren, or
//     RegisterWork, as a call, a method value, or a method expression;
//   - a reference to ktime.NewSampledTimer, ktime.NewSyntheticTimer, or
//     time.AfterFunc;
//   - a reference to a NewTimer method that returns a ktime.Timer, such as
//     Clock.NewTimer on k.RealtimeClock(), k.MonotonicClock(), or a
//     SyntheticClock.
//
// In the engine package it also enforces two ownership rules:
//
//   - goroutineTracker.spawn, goroutineTracker.spawnWorker, and
//     Registry.spawn are referenced only from the files in
//     spawnOwnerFiles, which own the engine goroutine kinds;
//   - the blocker type is named only in parameter lists and in the
//     functions of blockerMinters. A result list could mint one. A blocker is the capability to wait
//     without a deadline for engine goroutines or pool jobs.
//
// Only the functions in wrapperAllowlist, declared in their listed file of
// pkg/sentry/iouring, are sanctioned sites, and each must carry the doc
// comment line "+checkquiesce:wrapper". The directive on any other function
// is itself an error, so a new wrapper needs a change to this analyzer.
package checkquiesce

import (
	"go/ast"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Analyzer implements the checkquiesce analyzer.
var Analyzer = &analysis.Analyzer{
	Name: "checkquiesce",
	Doc:  "rejects untracked goroutines and callback registrations in the io_uring engine",
	Run:  run,
}

const (
	// enginePath selects the engine package; every non-test file is checked.
	enginePath = "pkg/sentry/iouring"
	// opcodePath selects the syscall package; only io_uring files are checked.
	opcodePath = "pkg/sentry/syscalls/linux"
)

// wrapperDirective marks a function as a sanctioned spawn or registration site.
const wrapperDirective = "+checkquiesce:wrapper"

type wrapperCap struct {
	file          string
	allowGo       bool
	allowCallback bool
}

// wrapperAllowlist maps each sanctioned wrapper of the engine package,
// written as Recv.Name or Name, to the file that must declare it and the
// specific capability it is permitted to exercise.
var wrapperAllowlist = map[string]wrapperCap{
	"goroutineTracker.spawn":           {file: "spawn.go", allowGo: true},
	"goroutineTracker.spawnWorker":     {file: "spawn.go", allowGo: true},
	"Request.registerGatedWaiter":      {file: "callbacks.go", allowCallback: true},
	"Request.registerGatedChildWaiter": {file: "callbacks.go", allowCallback: true},
	"registerTransientWaiter":          {file: "callbacks.go", allowCallback: true},
	"registerTransientQueueWaiter":     {file: "callbacks.go", allowCallback: true},
	"newGatedTimer":                    {file: "callbacks.go", allowCallback: true},
	"registerTaskWork":                 {file: "callbacks.go", allowCallback: true},
	"Ring.EventRegister":               {file: "wait.go", allowCallback: true},
}

// spawnOwnerFiles lists the engine files that may reference a spawn method.
var spawnOwnerFiles = map[string]bool{
	"spawn.go":   true,
	"pool.go":    true,
	"worker.go":  true,
	"sqpoll.go":  true,
	"msgring.go": true,
	"ring.go":    true,
}

// spawnReceivers lists the engine types whose spawn method starts a
// goroutine.
var spawnReceivers = map[string]bool{
	"goroutineTracker": true,
	"Registry":         true,
}

// blockerMinters maps each engine function, written as in wrapperAllowlist,
// that may name the blocker type in its body to the file that declares it.
var blockerMinters = map[string]string{
	"Shutdown": "save.go",
}

// registrationMethods lists method names that register a foreign callback.
var registrationMethods = map[string]bool{
	"EventRegister":         true,
	"EventRegisterChildren": true,
	"RegisterWork":          true,
}

// callbackFuncs lists package functions, keyed by import path suffix, that
// register a callback which runs on a goroutine the engine does not own.
var callbackFuncs = map[string]map[string]bool{
	"pkg/sentry/ktime": {"NewSampledTimer": true, "NewSyntheticTimer": true},
	"time":             {"AfterFunc": true},
	"context":          {"AfterFunc": true},
	"runtime":          {"SetFinalizer": true, "AddCleanup": true},
}

func fileImportsEngine(f *ast.File) bool {
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if hasPathSuffix(p, enginePath) {
			return true
		}
	}
	return false
}

// checkedFile reports whether the analyzer checks file f of package path,
// and whether the package is the engine package.
func checkedFile(path, name string, f *ast.File) (checked, engine bool) {
	if strings.HasSuffix(name, "_test.go") {
		return false, false
	}
	switch {
	case hasPathSuffix(path, enginePath):
		return true, true
	case hasPathSuffix(path, opcodePath):
		base := filepath.Base(name)
		return strings.HasPrefix(base, "iouring_") || strings.HasPrefix(base, "sys_iouring") || fileImportsEngine(f), false
	}
	return false, false
}

func run(pass *analysis.Pass) (any, error) {
	for _, f := range pass.Files {
		name := pass.Fset.File(f.Pos()).Name()
		checked, engine := checkedFile(pass.Pkg.Path(), name, f)
		if !checked {
			continue
		}
		base := filepath.Base(name)
		for _, decl := range f.Decls {
			var cap wrapperCap
			if fd, ok := decl.(*ast.FuncDecl); ok && hasDirective(fd) {
				key := funcKey(fd)
				if entry, ok := wrapperAllowlist[key]; engine && ok && entry.file == base {
					cap = entry
				} else {
					pass.Reportf(fd.Pos(), "%s on %s is not allowlisted: only the wrappers in checkquiesce.wrapperAllowlist, in their listed files, may carry it", wrapperDirective, key)
				}
			}
			minter := false
			hasBlockerParam := false
			if fd, ok := decl.(*ast.FuncDecl); ok && engine {
				minter = blockerMinters[funcKey(fd)] == base
				hasBlockerParam = declHasBlockerParam(pass.TypesInfo, fd)
			}
			ast.PreorderStack(decl, nil, func(n ast.Node, stack []ast.Node) bool {
				switch n := n.(type) {
				case *ast.GoStmt:
					if !cap.allowGo {
						pass.Reportf(n.Pos(), "go statement outside a +checkquiesce:wrapper function: start engine goroutines through Registry.spawn or goroutineTracker.spawn so quiesce tracks them")
					}
				case *ast.Ident:
					if !cap.allowCallback {
						if name, ok := callbackRegistration(pass.TypesInfo, n); ok {
							pass.Reportf(n.Pos(), "reference to %s outside a +checkquiesce:wrapper function: register foreign callbacks through a wrapper in callbacks.go so quiesce excludes them", name)
						}
					}
					if !engine {
						break
					}
					if name, ok := spawnReference(pass.TypesInfo, n); ok && !spawnOwnerFiles[base] {
						pass.Reportf(n.Pos(), "reference to %s outside its owner files: submit lifecycle work to Registry.pool instead of starting a goroutine", name)
					}
					if isBlockerUse(pass.TypesInfo, n) && !minter && !inAllowedBlockerParamList(stack, hasBlockerParam) {
						pass.Reportf(n.Pos(), "blocker named outside Shutdown: only Shutdown may wait without a deadline for engine goroutines or pool jobs")
					}
					if !minter && !hasBlockerParam && !isDirectCallFun(stack, n) && isBlockerFuncRef(pass.TypesInfo, n) {
						pass.Reportf(n.Pos(), "blocker-taking function %s escaped as a value outside Shutdown", n.Name)
					}
				}
				return true
			})
		}
	}
	return nil, nil
}

// hasDirective reports whether fd carries the wrapper directive in its doc
// comment.
func hasDirective(fd *ast.FuncDecl) bool {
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

// funcKey returns Recv.Name for a method, without pointer or type
// parameters, or Name for a function.
func funcKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	for {
		switch x := t.(type) {
		case *ast.StarExpr:
			t = x.X
			continue
		case *ast.IndexExpr:
			t = x.X
			continue
		case *ast.IndexListExpr:
			t = x.X
			continue
		case *ast.ParenExpr:
			t = x.X
			continue
		}
		break
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// spawnMethods lists the methods of spawnReceivers that start a goroutine.
var spawnMethods = map[string]bool{"spawn": true, "spawnWorker": true}

// spawnReference reports whether ident refers to a spawnMethods method of an
// engine spawnReceivers type, and returns its display name.
func spawnReference(info *types.Info, ident *ast.Ident) (string, bool) {
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok || !spawnMethods[fn.Name()] {
		return "", false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return "", false
	}
	t := sig.Recv().Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := t.(*types.Named)
	if !ok || !spawnReceivers[named.Obj().Name()] {
		return "", false
	}
	return named.Obj().Name() + "." + fn.Name(), true
}

func hasPathSuffix(path, suffix string) bool {
	return path == suffix || strings.HasSuffix(path, "/"+suffix)
}

func isBlockerType(t types.Type) bool {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	named, ok := t.(*types.Named)
	return ok && named.Obj().Name() == "blocker" && named.Obj().Pkg() != nil && hasPathSuffix(named.Obj().Pkg().Path(), enginePath)
}

// isBlockerUse reports whether ident names the engine blocker type.
func isBlockerUse(info *types.Info, ident *ast.Ident) bool {
	tn, ok := info.Uses[ident].(*types.TypeName)
	return ok && tn.Name() == "blocker" && tn.Pkg() != nil && hasPathSuffix(tn.Pkg().Path(), enginePath)
}

// declHasBlockerParam reports whether fd's top-level parameter list accepts a
// blocker capability.
func declHasBlockerParam(info *types.Info, fd *ast.FuncDecl) bool {
	obj, ok := info.Defs[fd.Name].(*types.Func)
	if !ok {
		return false
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok {
		return false
	}
	for v := range sig.Params().Variables() {
		if isBlockerType(v.Type()) {
			return true
		}
	}
	return false
}

// isBlockerFuncRef reports whether ident refers to a function or method whose
// parameter list takes a blocker capability. Rejecting such references outside
// Shutdown and blocker-taking functions prevents generic zero-value minting.
func isBlockerFuncRef(info *types.Info, ident *ast.Ident) bool {
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return false
	}
	for v := range sig.Params().Variables() {
		if isBlockerType(v.Type()) {
			return true
		}
	}
	return false
}

// isDirectCallFun reports whether ident is the callee expression (ident or
// recv.ident) of an enclosing *ast.CallExpr. stack holds the strict ancestors
// of ident (excluding ident itself).
func isDirectCallFun(stack []ast.Node, ident *ast.Ident) bool {
	if len(stack) == 0 {
		return false
	}
	parent := stack[len(stack)-1]
	if call, ok := parent.(*ast.CallExpr); ok && call.Fun == ast.Expr(ident) {
		return true
	}
	if sel, ok := parent.(*ast.SelectorExpr); ok && sel.Sel == ident && len(stack) >= 2 {
		if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok && call.Fun == ast.Expr(sel) {
			return true
		}
	}
	return false
}

// inAllowedBlockerParamList reports whether the innermost function type in
// stack encloses the identifier through its parameter list, and rejects
// FuncLit/nested FuncType parameters unless the enclosing FuncDecl already
// holds a blocker capability.
func inAllowedBlockerParamList(stack []ast.Node, declHasBlocker bool) bool {
	for i, node := range slices.Backward(stack) {
		ft, ok := node.(*ast.FuncType)
		if !ok {
			continue
		}
		if i+1 >= len(stack) || ft.Params == nil || stack[i+1] != ast.Node(ft.Params) {
			return false
		}
		if i > 0 {
			if _, isDecl := stack[i-1].(*ast.FuncDecl); isDecl {
				return true
			}
		}
		return declHasBlocker
	}
	return false
}

// callbackRegistration reports whether ident refers to a registration API
// (in a call, a function or method value, or a method expression) and
// returns its display name. Declarations are definitions, not uses, so they
// never match.
func callbackRegistration(info *types.Info, ident *ast.Ident) (string, bool) {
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
		if fn.Name() == "NewTimer" && returnsKtimeTimer(sig) {
			return "ktime.Clock.NewTimer", true
		}
		return "", false
	}
	if fn.Pkg() == nil {
		return "", false
	}
	path := fn.Pkg().Path()
	for suffix, names := range callbackFuncs {
		if hasPathSuffix(path, suffix) && names[fn.Name()] {
			return fn.Pkg().Name() + "." + fn.Name(), true
		}
	}
	return "", false
}

// returnsKtimeTimer reports whether any result of sig is a ktime.Timer or
// *ktime.SampledTimer.
func returnsKtimeTimer(sig *types.Signature) bool {
	for res := range sig.Results().Variables() {
		t := types.Unalias(res.Type())
		if p, ok := t.(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		named, ok := t.(*types.Named)
		if !ok || named.Obj().Pkg() == nil || !hasPathSuffix(named.Obj().Pkg().Path(), "pkg/sentry/ktime") {
			continue
		}
		if named.Obj().Name() == "Timer" || named.Obj().Name() == "SampledTimer" {
			return true
		}
	}
	return false
}
