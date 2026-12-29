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

// Command drop proves that the walk of the package drop reads the file system that ggwd
// makes for real paths of Windows. It opens a small window and sends it the message
// WM_DROPFILES with the paths.
//
// It does not prove that the window receives a drop of the Explorer. Such a drop comes
// through OLE, and ggwd then makes the same file system from its paths.
//
// Usage: drop -second FILE
//
// FILE is a file on another volume than the folder for temporary files. The command drops
// two files with one name from two folders, then two files of two volumes, and then a file
// and a folder. It compares the result of each walk with the one of the tests of the
// package drop. It reads only the names of the files.
//
// The last line is DROP-GATE-OK, and the exit code is 0. The exit code is 1 for another
// result, or when the three drops do not end in 30 seconds after the start. It is 2 for
// wrong arguments.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/ironpark/ggwd"
	"github.com/ironpark/ggwd/native"
	"github.com/ironpark/ggwd/renderer"
	"golang.org/x/sys/windows"

	"z.gfire.dev/gvx/cmd/gvx-viewer/drop"
)

// limit is the longest time of the command.
const limit = 30 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run drops the files on a window and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("drop", flag.ContinueOnError)
	flags.SetOutput(stderr)
	second := flags.String("second", "", "a `file` on another volume than the folder for temporary files")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *second == "" {
		fmt.Fprintln(stderr, "usage: drop -second FILE")
		return 2
	}
	dir, err := os.MkdirTemp("", "gvx-drop-")
	if err != nil {
		fmt.Fprintf(stderr, "drop: %v\n", err)
		return 1
	}
	defer os.RemoveAll(dir)
	time.AfterFunc(limit, func() { // the loop of ggwd can wait without an end
		fmt.Fprintf(stderr, "drop: the drops did not end in %v\n", limit)
		os.RemoveAll(dir)
		os.Exit(1)
	})
	g := &gate{stdout: stdout}
	g.trials, err = trials(dir, *second)
	if err == nil {
		err = ggwd.Run(g, &ggwd.RunOptions{Renderer: renderer.None})
	}
	if err == nil && len(g.trials) != 0 {
		err = errors.New("the window closed before the last drop")
	}
	if err != nil {
		fmt.Fprintf(stderr, "drop: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "DROP-GATE-OK")
	return 0
}

// trial is one drop.
type trial struct {
	name  string
	paths []string
	want  []string // the entries of the walk, see entries
}

// trials makes the files in dir and returns the drops.
func trials(dir, second string) ([]trial, error) {
	second, err := filepath.Abs(second)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.VolumeName(second), filepath.VolumeName(dir)) {
		return nil, fmt.Errorf("%s and %s are on one volume, so set TMP to a folder on another one", second, dir)
	}
	if _, err := os.Stat(second); err != nil {
		return nil, err
	}
	file := func(name string) string { return filepath.Join(dir, filepath.FromSlash(name)) }
	for _, name := range []string{"a/note.txt", "b/note.txt", "c/note.txt", "c/sub/inside.txt"} {
		if err := os.MkdirAll(filepath.Dir(file(name)), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(file(name), nil, 0o644); err != nil {
			return nil, err
		}
	}
	volumes := []string{file("a/note.txt"), second}
	slices.SortFunc(volumes, func(a, b string) int { return strings.Compare(filepath.VolumeName(a), filepath.VolumeName(b)) })
	return []trial{
		{"two folders", []string{file("a/note.txt"), file("b/note.txt")}, []string{"note.txt", "note.txt"}},
		{"two volumes", volumes, []string{filepath.Base(volumes[0]), filepath.Base(volumes[1])}},
		{"a folder and a file", []string{file("c/note.txt"), file("c/sub")}, []string{"note.txt", "sub: a drop sends only files"}},
	}, nil
}

// entries returns the name of each entry, and the reason why it cannot go to the guest.
func entries(files []drop.File) []string {
	var texts []string
	for _, f := range files {
		text := f.Name
		if f.Err != nil {
			text += ": " + f.Err.Error()
		}
		texts = append(texts, text)
	}
	return texts
}

// gate is the ggwd handler. It drops the files of each trial on its window.
type gate struct {
	stdout io.Writer
	win    *ggwd.Window
	trials []trial // the first one runs
}

// HandleEvent starts the first trial, and it compares the result of each one.
func (g *gate) HandleEvent(ev ggwd.Event) error {
	switch ev := ev.(type) {
	case ggwd.StartEvent:
		win, err := ggwd.NewWindow(&ggwd.WindowOptions{Title: "gvx drop gate", Width: 320, Height: 240, Unfocused: true})
		if err != nil {
			return err
		}
		g.win = win
		return post(native.Handle(win), g.trials[0].paths)
	case ggwd.DropEvent:
		t := g.trials[0]
		got := entries(drop.Walk(ev.Files))
		fmt.Fprintf(g.stdout, "drop: %s: %q\n", t.name, got)
		if !slices.Equal(got, t.want) {
			return fmt.Errorf("%s: want %q", t.name, t.want)
		}
		if g.trials = g.trials[1:]; len(g.trials) > 0 {
			return post(native.Handle(g.win), g.trials[0].paths)
		}
		g.win.Close()
	}
	return nil
}

var (
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalAlloc  = kernel32.NewProc("GlobalAlloc")
	procGlobalFree   = kernel32.NewProc("GlobalFree")
	procGlobalLock   = kernel32.NewProc("GlobalLock")
	procGlobalUnlock = kernel32.NewProc("GlobalUnlock")
	procMoveMemory   = kernel32.NewProc("RtlMoveMemory")
	procPostMessage  = windows.NewLazySystemDLL("user32.dll").NewProc("PostMessageW")
)

const (
	globalHandle = 0x42 // GHND: a movable block of zeros
	wmDropFiles  = 0x0233
)

// post sends WM_DROPFILES with the paths to the window hwnd. The window frees the memory.
func post(hwnd uintptr, paths []string) error {
	memory, err := dropFiles(paths)
	if err != nil {
		return err
	}
	if ok, _, err := procPostMessage.Call(hwnd, wmDropFiles, memory, 0); ok == 0 {
		procGlobalFree.Call(memory)
		return fmt.Errorf("PostMessageW: %w", err)
	}
	return nil
}

// dropFiles returns the handle of a memory block with the structure DROPFILES and the paths.
func dropFiles(paths []string) (memory uintptr, err error) {
	const header = 20 // the size of DROPFILES: the offset of the paths, a point, and two flags
	b := binary.LittleEndian.AppendUint32(nil, header)
	b = append(b, make([]byte, header-8)...)
	b = binary.LittleEndian.AppendUint32(b, 1) // fWide: the paths are UTF-16
	for _, p := range append(slices.Clone(paths), "") {
		for _, u := range utf16.Encode([]rune(p + "\x00")) {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
	}
	memory, _, err = procGlobalAlloc.Call(globalHandle, uintptr(len(b)))
	if memory == 0 {
		return 0, fmt.Errorf("GlobalAlloc: %w", err)
	}
	to, _, err := procGlobalLock.Call(memory)
	if to == 0 {
		procGlobalFree.Call(memory)
		return 0, fmt.Errorf("GlobalLock: %w", err)
	}
	procMoveMemory.Call(to, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	_, _, _ = procGlobalUnlock.Call(memory) // its error is not an error at the last unlock
	return memory, nil
}
