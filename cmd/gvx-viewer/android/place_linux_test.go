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
	for _, tt := range []struct {
		name   string
		old    []string // the files that the folder has already
		absent bool     // the folder does not exist
		file   string
		want   string // the new name
		code   int
	}{
		{name: "free", file: "note.txt", want: "note.txt"},
		{name: "used", old: []string{"note.txt"}, file: "note.txt", want: "note-2.txt"},
		{name: "used two times", old: []string{"note.txt", "note-2.txt"}, file: "note.txt", want: "note-3.txt"},
		{name: "no suffix", old: []string{"README"}, file: "README", want: "README-2"},
		{name: "option", old: []string{"-n.txt"}, file: "-n.txt", want: "-n-2.txt"},
		{name: "shell text", old: []string{"a $(id) `id` \"q' *$n.txt"}, file: "a $(id) `id` \"q' *$n.txt", want: "a $(id) `id` \"q' *$n-2.txt"},
		{name: "last number", old: many[:98], file: "note.txt", want: "note-99.txt"},
		{name: "no number left", old: many, file: "note.txt", code: 3},
		{name: "no folder", absent: true, file: "note.txt", code: 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			folder := filepath.Join(root, "Download")
			if !tt.absent {
				if err := os.Mkdir(folder, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range tt.old {
				writeFile(t, filepath.Join(folder, name), "old "+name)
			}
			temp := filepath.Join(root, "gvx-import-0")
			writeFile(t, temp, "new")

			argv := PlaceCommand("gvx-import-0", tt.file)
			argv[2] = strings.Replace(argv[2], "d="+downloads, "d='"+folder+"'", 1)
			argv[4] = temp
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
			for _, name := range tt.old {
				if got := readFile(t, filepath.Join(folder, name)); got != "old "+name {
					t.Errorf("the old file %q holds %q", name, got)
				}
			}
			if tt.code != 0 {
				if len(out) > 0 {
					t.Errorf("a failure prints %q", out)
				}
				return
			}
			if got := string(out); got != tt.want+"\n" {
				t.Errorf("the script prints %q, want %q", got, tt.want+"\n")
			}
			if got := readFile(t, filepath.Join(folder, tt.want)); got != "new" {
				t.Errorf("the new file holds %q, want %q", got, "new")
			}
			for _, name := range []string{temp, filepath.Join(folder, ".gvx-import-0")} {
				if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the temporary file %s stays: %v", name, err)
				}
			}
		})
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
