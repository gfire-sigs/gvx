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

// Each panel gets its own file, which only this user can read.
func TestStartFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gvx-viewer")
	write := func() string {
		t.Helper()
		name, err := writeStart(dir, "http://127.0.0.1:4000/#key")
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(name) != dir || filepath.Ext(name) != ".html" {
			t.Errorf("the start file %q is not an HTML file in %q", name, dir)
		}
		return name
	}
	first := write()
	data, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), `location.replace("http://127.0.0.1:4000/#key")`); n != 1 {
		t.Errorf("the start file opens the page %d times:\n%s", n, data)
	}
	if runtime.GOOS != "windows" { // Windows gives the rights of the folder of the user
		for name, want := range map[string]fs.FileMode{first: 0o600, dir: 0o700} {
			info, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("the mode of %s is %v, want %v", name, got, want)
			}
		}
	}
	if second := write(); first == second {
		t.Errorf("two panels use the same start file %q", first)
	}
}

func TestStartFilePreservesOldFile(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "panel-1.html")
	const content = "<title>Unrelated file</title>"
	if err := os.WriteFile(other, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(other, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := writeStart(dir, "http://127.0.0.1:4000/#key"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Errorf("opening the panel changed an unrelated file to %q", data)
	}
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

// The next browser starts when one fails to start or exits with an error.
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
	fails := []string{exe, "-test.panel-invalid-flag"}
	if err := startFirst([][]string{fails, {exe, "-test.run=^$"}}); err != nil {
		t.Errorf("an unsuccessful launch prevented fallback: %v", err)
	}
	var exit *exec.ExitError
	if err := startFirst([][]string{fails}); !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Errorf("a launcher that exits with code 2 gives %v", err)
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
	fallback := defaultBrowser()
	if len(fallback) == 0 {
		t.Fatal("no command for the default browser")
	}
	if _, err := exec.LookPath(fallback[0]); err != nil && runtime.GOOS != "linux" { // a server has no xdg-open
		t.Error(err)
	}
}
