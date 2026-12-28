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

//go:build windows

package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows must read the paths of the message. The test opens no window.
func TestDropFiles(t *testing.T) {
	want := []string{`C:\a\note.txt`, `D:\Grüße\q 1.txt`}
	memory, err := dropFiles(want)
	if err != nil {
		t.Fatal(err)
	}
	shell32 := windows.NewLazySystemDLL("shell32.dll")
	query := shell32.NewProc("DragQueryFileW")
	defer shell32.NewProc("DragFinish").Call(memory)
	n, _, _ := query.Call(memory, 0xffffffff, 0, 0)
	var got []string
	for i := range min(n, 10) {
		buf := make([]uint16, windows.MAX_PATH)
		query.Call(memory, i, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		got = append(got, windows.UTF16ToString(buf))
	}
	if !slices.Equal(got, want) {
		t.Errorf("Windows reads %q, want %q", got, want)
	}
}

func TestTrials(t *testing.T) {
	dir := t.TempDir()
	for _, second := range []string{strings.ToLower(dir), strings.ToUpper(dir)} {
		if _, err := trials(dir, filepath.Join(second, "x")); err == nil || !strings.Contains(err.Error(), "one volume") {
			t.Errorf("the second file %s on the volume of %s gives the error %v", second, dir, err)
		}
	}
}

func TestUsage(t *testing.T) {
	var out strings.Builder
	if code := run(nil, &out, &out); code != 2 || !strings.HasPrefix(out.String(), "usage: ") {
		t.Errorf("no argument gives the exit code %d and %q, want 2 and the usage", code, out.String())
	}
}
