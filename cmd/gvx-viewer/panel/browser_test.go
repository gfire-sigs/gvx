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

package panel

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// The start file opens the address of the page, and only this user can read it. Its name is
// the same each time, also after a panel that crashed.
func TestStartFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gvx-viewer")
	write := func(want string) string {
		t.Helper()
		name, err := writeStart(dir, "http://127.0.0.1:4000/#key")
		if err != nil {
			t.Fatal(err)
		}
		if name != filepath.Join(dir, want) {
			t.Errorf("the start file is %q, want %q", name, want)
		}
		return name
	}
	first := write("panel-1.html")
	data, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), `location.replace("http://127.0.0.1:4000/#key")`); n != 1 {
		t.Errorf("the start file opens the page %d times:\n%s", n, data)
	}
	if runtime.GOOS != "windows" { // Windows gives the rights of the folder of the user
		for name, want := range map[string]fs.FileMode{first: 0o600, dir: 0o700} {
			if info, err := os.Stat(name); err != nil || info.Mode().Perm() != want {
				t.Errorf("the mode of %s is %v, want %v (%v)", name, info.Mode(), want, err)
			}
		}
	}
	second := write("panel-2.html") // two panels start at the same time
	old := time.Now().Add(-startLimit - time.Second)
	if err := os.Chtimes(first, old, old); err != nil {
		t.Fatal(err)
	}
	write("panel-1.html")
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	write("panel-2.html")
}

// A folder that cannot exist gives an error.
func TestNoStartFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if name, err := writeStart(filepath.Join(file, "gvx-viewer"), "http://127.0.0.1:4000/#key"); err == nil {
		t.Errorf("the start file is %q, want an error", name)
	}
}

// A browser that runs comes first, and the default browser comes last. The command line has
// only the path of the start file.
func TestCommands(t *testing.T) {
	name := filepath.Join(t.TempDir(), "a b#c%.html")
	address := "--app=file:///" + strings.NewReplacer(" ", "%20", "#", "%23", "%", "%25").Replace(strings.TrimPrefix(filepath.ToSlash(name), "/"))
	list := []browser{{start: []string{"one"}}, {start: []string{"two", "-x"}}, {start: []string{"three"}, running: true}, {start: []string{"four"}, running: true}}
	want := [][]string{{"three", address}, {"four", address}, {"one", address}, {"two", "-x", address}, {"open", name}}
	got := commands(list, []string{"open"}, name)
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the commands are\n%q, want\n%q", got, want)
	}
	if list[0].start[0] != "one" || !list[2].running {
		t.Errorf("the list of the browsers changed: %v", list)
	}
}

// The next browser starts when one does not start.
func TestStartFirst(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if err := startFirst([][]string{{missing}, {exe, "-test.run=^$"}}); err != nil {
		t.Error(err)
	}
	err = startFirst([][]string{{missing}, {missing}})
	if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("without a browser, the error is %v", err)
	}
}

// Each installed browser has a program that exists.
func TestInstalled(t *testing.T) {
	for _, b := range installed() {
		t.Log(b)
		if _, err := exec.LookPath(b.start[0]); err != nil {
			t.Error(err)
		}
	}
	if _, err := exec.LookPath(defaultBrowser()[0]); err != nil && runtime.GOOS != "linux" { // a server has no xdg-open
		t.Error(err)
	}
}
