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

package android

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const testImportName = "gvx-import-0123456789abcdef"

func TestImportCommands(t *testing.T) {
	hex := strings.Repeat("[0-9a-f]", 16)
	clean := CleanImportsCommands()
	for _, tt := range []struct {
		name string
		got  []string
		want []string
	}{
		{"install", InstallCommand(25328), []string{"sh", "-c", `cat | cmd package install -r -S "$1"`, "sh", "25328"}},
		{"old imports", slices.Concat(clean...), []string{
			"find", "/data/local/tmp", "-maxdepth", "1", "-type", "f", "-name", "gvx-import-" + hex, "-mmin", "+1440", "-delete",
			"find", "/sdcard/Download", "-maxdepth", "1", "-type", "f", "-name", ".gvx-import-" + hex, "-mmin", "+1440", "-delete",
		}},
	} {
		if !slices.Equal(tt.got, tt.want) {
			t.Errorf("%s: the command is %q, want %q", tt.name, tt.got, tt.want)
		}
	}
	if len(clean) != 2 {
		t.Errorf("%d commands for the old imports, want 2", len(clean))
	}
}

func TestPlaceRejectsInvalidName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"", ".", "..", "/", "sub/note", "../note", `sub\note`, "note\x00", "note\n",
		"\xff", "." + testImportName, strings.Repeat("a", 241),
	} {
		if argv := PlaceCommand(testImportName, name); argv != nil {
			t.Errorf("PlaceCommand accepted invalid name %q", name)
		}
	}
}

func TestCommandsRejectInvalidImportName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"", ".", "..", "/", "../note", "sub/" + testImportName, `sub\` + testImportName,
		"unrelated.txt", testImportName + "0", "gvx-import-0", "gvx-import-0123456789abcdeg",
	} {
		if argv := PlaceCommand(name, "note.txt"); argv != nil {
			t.Errorf("PlaceCommand accepted invalid import name %q", name)
		}
		if argv := RemoveImportCommand(name); argv != nil {
			t.Errorf("RemoveImportCommand accepted invalid import name %q", name)
		}
	}
}

func TestNewImport(t *testing.T) {
	name := NewImport()
	if ImportFolder != "/data/local/tmp" || !regexp.MustCompile(`^gvx-import-[0-9a-f]{16}$`).MatchString(name) {
		t.Errorf("a dropped file goes to %q in %q", name, ImportFolder)
	}
	if NewImport() == name {
		t.Errorf("two dropped files have the name %q", name)
	}
	clean := CleanImportsCommands()
	if len(clean) != 2 {
		t.Fatalf("%d commands for the old imports, want 2", len(clean))
	}
	for i, prefix := range []string{"", "."} {
		pattern := clean[i][slices.Index(clean[i], "-name")+1]
		for file, want := range map[string]bool{
			prefix + name:                  true,
			prefix + name + "0":            false,
			prefix + strings.ToUpper(name): false,
			prefix + "gvx-import-a.txt":    false,
			"my-gvx-import-a.txt":          false,
			"my-" + name:                   false,
		} {
			if got, err := path.Match(pattern, file); got != want || err != nil {
				t.Errorf("the pattern %q finds %q: %v, %v; want %v", pattern, file, got, err, want)
			}
		}
	}
}
