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

// The script that moves an import into the shared storage, as it was measured in the guest.
const placeText = `s=$1; n=$2; e=$3; d=/sdcard/Download; t=$d/.${s##*/}
[ -d "$d" ] || { echo "the storage of Android is not ready" >&2; exit 4; }
mv -T "$s" "$t" || exit 5
i=1; f=$n$e
while [ $i -le 99 ]; do
  if [ ! -e "$d/$f" ]; then
    mv -n -T "$t" "$d/$f" || exit 6
    [ -e "$t" ] || { echo "$f"; exit 0; }
  fi
  i=$((i+1)); f=$n-$i$e
done
echo "99 files have this name" >&2; exit 3
`

func TestImportCommands(t *testing.T) {
	const temp = "gvx-import-0123456789abcdef"
	hex := strings.Repeat("[0-9a-f]", 16)
	clean := CleanImportsCommands()
	for _, tt := range []struct {
		name string
		got  []string
		want []string
	}{
		{"install", InstallCommand(25328), []string{"sh", "-c", `cat | cmd package install -r -S "$1"`, "sh", "25328"}},
		{"place", PlaceCommand(temp, "note.txt"), []string{"sh", "-c", placeText, "sh", "/data/local/tmp/" + temp, "note", ".txt"}},
		{"remove", RemoveImportCommand(temp), []string{"rm", "-f", "/data/local/tmp/" + temp, "/sdcard/Download/." + temp}},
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

// The name of the host is two arguments of the script and never a part of its text.
func TestPlaceName(t *testing.T) {
	for _, tt := range []struct{ name, base, ext string }{
		{"note.txt", "note", ".txt"},
		{"a.tar.gz", "a.tar", ".gz"},
		{"README", "README", ""},
		{".profile", ".profile", ""},
		{".a.b", ".a", ".b"},
		{"end.", "end", "."},
		{"a $(id) `id` \"q.txt", "a $(id) `id` \"q", ".txt"},
		{"-n", "-n", ""},
		{"\u00fcber.png", "\u00fcber", ".png"},
	} {
		argv := PlaceCommand("gvx-import-0", tt.name)
		if len(argv) != 7 || argv[5] != tt.base || argv[6] != tt.ext || argv[2] != placeText {
			t.Errorf("%q: the arguments after the script are %q, want %q and %q", tt.name, argv[min(len(argv), 4):], tt.base, tt.ext)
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
