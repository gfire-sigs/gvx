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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The script runs in the shell of the host, with two folders of the test.
func TestPlaceScript(t *testing.T) {
	t.Parallel()
	var many []string
	for i := 1; i <= 99; i++ {
		many = append(many, strings.TrimSuffix(fmt.Sprintf("note-%d", i), "-1")+".txt")
	}
	for _, tt := range []placeCase{
		{name: "free", file: "note.txt", want: "note.txt"},
		{name: "used", old: []string{"note.txt"}, file: "note.txt", want: "note-2.txt"},
		{name: "used two times", old: []string{"note.txt", "note-2.txt"}, file: "note.txt", want: "note-3.txt"},
		{name: "no suffix", old: []string{"README"}, file: "README", want: "README-2"},
		{name: "compound suffix", old: []string{"a.tar.gz"}, file: "a.tar.gz", want: "a.tar-2.gz"},
		{name: "dotfile", old: []string{".profile"}, file: ".profile", want: ".profile-2"},
		{name: "leading dash", file: "-n", want: "-n"},
		{name: "dangling symlink", danglingLink: true, file: "note.txt", want: "note-2.txt"},
		{name: "shell text", old: []string{"a $(id) `id` \"q' *$n.txt"}, file: "a $(id) `id` \"q' *$n.txt", want: "a $(id) `id` \"q' *$n-2.txt"},
		{name: "last number", old: many[:98], file: "note.txt", want: "note-99.txt"},
		{name: "no number left", old: many, file: "note.txt", code: 3},
		{name: "no folder", absent: true, file: "note.txt", code: 4},
		{name: "missing import", missingImport: true, file: "note.txt", code: 5},
		{name: "final move fails", old: []string{"other.txt"}, failFinalMove: true, file: "note.txt", code: 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			folder := filepath.Join(root, "Download")
			temp := filepath.Join(root, testImportName)
			staged := filepath.Join(folder, "."+testImportName)
			tt.prepare(t, folder, temp)
			out := tt.run(t, folder, temp)
			if tt.code != 0 {
				tt.checkFailure(t, root, folder, staged, out)
			} else {
				if got := string(out); got != tt.want+"\n" {
					t.Errorf("the script prints %q, want %q", got, tt.want+"\n")
				}
				if got := readFile(t, filepath.Join(folder, tt.want)); got != "new" {
					t.Errorf("the new file holds %q, want new", got)
				}
			}
			for _, name := range tt.old {
				if got := readFile(t, filepath.Join(folder, name)); got != "old "+name {
					t.Errorf("the old file %q holds %q", name, got)
				}
			}
			if tt.danglingLink {
				if got, err := os.Readlink(filepath.Join(folder, tt.file)); err != nil || got != "missing" {
					t.Errorf("the original symlink points to %q, want missing: %v", got, err)
				}
			}
			for _, name := range []string{temp, staged} {
				if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the temporary file %s stays: %v", name, err)
				}
			}
		})
	}
}

type placeCase struct {
	name          string
	old           []string
	absent        bool
	missingImport bool
	danglingLink  bool
	failFinalMove bool
	file          string
	want          string
	code          int
}

func (tt placeCase) prepare(t *testing.T, folder, temp string) {
	t.Helper()
	if !tt.absent {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range tt.old {
		writeFile(t, filepath.Join(folder, name), "old "+name)
	}
	if tt.danglingLink {
		if err := os.Symlink("missing", filepath.Join(folder, tt.file)); err != nil {
			t.Fatal(err)
		}
	}
	if !tt.missingImport {
		writeFile(t, temp, "new")
	}
}

func (tt placeCase) run(t *testing.T, folder, temp string) []byte {
	t.Helper()
	argv := PlaceCommand(testImportName, tt.file)
	argv[2] = strings.Replace(argv[2], "d="+downloads, `d=$4`, 1)
	argv[4] = temp
	argv = append(argv, folder)
	if tt.failFinalMove {
		argv[2] = `mv() {
  for target do :; done
  case "$target" in */note.txt) return 1;; esac
  command mv "$@"
}
` + argv[2]
	}
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	code := 0
	if e, ok := errors.AsType[*exec.ExitError](err); ok {
		code = e.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}

	if code != tt.code {
		t.Fatalf("the script exits with %d, want %d: %v", code, tt.code, err)
	}
	return out
}

func (tt placeCase) checkFailure(t *testing.T, root, folder, staged string, out []byte) {
	t.Helper()
	if len(out) > 0 {
		t.Errorf("a failure prints %q", out)
	}
	if tt.failFinalMove {
		if got := readFile(t, staged); got != "new" {
			t.Errorf("the staged file holds %q, want new", got)
		}
		if _, err := os.Lstat(filepath.Join(folder, tt.file)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the failed move published %q: %v", tt.file, err)
		}
	}
	remove := RemoveImportCommand(testImportName)
	for i, arg := range remove {
		switch {
		case strings.HasPrefix(arg, ImportFolder+"/"):
			remove[i] = filepath.Join(root, strings.TrimPrefix(arg, ImportFolder+"/"))
		case strings.HasPrefix(arg, downloads+"/"):
			remove[i] = filepath.Join(folder, strings.TrimPrefix(arg, downloads+"/"))
		}
	}
	if out, err := exec.Command(remove[0], remove[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("cleanup failed: %v: %s", err, out)
	}
}

func writeFile(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
