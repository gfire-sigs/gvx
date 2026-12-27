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

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestExtBuildTags(t *testing.T) {
	if got := extBuildTags("linux"); !slices.Equal(got, []string{"ext_all", "ext_all,nvproxy"}) {
		t.Fatalf("extBuildTags(linux) = %v, want [ext_all ext_all,nvproxy]", got)
	}
	for _, goos := range []string{"darwin", "windows", "android"} {
		if got := extBuildTags(goos); !slices.Equal(got, []string{"ext_all"}) {
			t.Fatalf("extBuildTags(%s) = %v, want [ext_all]", goos, got)
		}
	}
}

func TestInventoryAddRejectsModuleVersionMismatch(t *testing.T) {
	inv := inventory{
		modules:     map[string]*listedModule{},
		moduleDirs:  map[string]map[string]bool{},
		stdDirs:     map[string]bool{},
		stdPackages: map[string]bool{},
		embeds:      map[string]embedEntry{},
	}
	first := listedPackage{
		ImportPath: "golang.org/x/sys/unix",
		Dir:        "/mod/x/sys@v0.51.0/unix",
		Module: &listedModule{
			Path:    "golang.org/x/sys",
			Version: "v0.51.0",
			Dir:     "/mod/x/sys@v0.51.0",
		},
	}
	if err := inv.add(first); err != nil {
		t.Fatalf("add(first): %v", err)
	}
	same := listedPackage{
		ImportPath: "golang.org/x/sys/windows",
		Dir:        "/mod/x/sys@v0.51.0/windows",
		Module: &listedModule{
			Path:    "golang.org/x/sys",
			Version: "v0.51.0",
			Dir:     "/mod/x/sys@v0.51.0",
		},
	}
	if err := inv.add(same); err != nil {
		t.Fatalf("add(same version): %v", err)
	}
	mismatch := listedPackage{
		ImportPath: "golang.org/x/sys/unix",
		Dir:        "/mod/x/sys@v0.48.0/unix",
		Module: &listedModule{
			Path:    "golang.org/x/sys",
			Version: "v0.48.0",
			Dir:     "/mod/x/sys@v0.48.0",
		},
	}
	err := inv.add(mismatch)
	if err == nil {
		t.Fatal("add(mismatched version) = nil, want error")
	}
	if !strings.Contains(err.Error(), "mismatched versions") {
		t.Fatalf("add(mismatched version) err = %v, want mismatched versions", err)
	}
}
