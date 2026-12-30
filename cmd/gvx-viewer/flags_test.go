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
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testLocal = "127.0.0.1:5901"

func TestFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want config
	}{
		{"defaults", []string{"-connect", testLocal}, config{addr: testLocal, snapshotAfter: 5 * time.Second}},
		{"allow-remote", []string{"-connect", "192.168.0.2:5901", "-allow-remote"}, config{addr: "192.168.0.2:5901", allowRemote: true, snapshotAfter: 5 * time.Second}},
		{"clipboard", []string{"-connect", testLocal, "-clipboard"}, config{addr: testLocal, clipboard: true, snapshotAfter: 5 * time.Second}},
		{"bluetooth", []string{"-connect", testLocal, "-control", "c.sock", "-android", "-bluetooth", "other.sock"}, config{addr: testLocal, control: "c.sock", android: true, bluetooth: "other.sock", snapshotAfter: 5 * time.Second}},
		{"mute", []string{"-connect", testLocal, "-mute"}, config{addr: testLocal, mute: true, snapshotAfter: 5 * time.Second}},
		{"title", []string{"-connect", testLocal, "-title", "Desk"}, config{addr: testLocal, title: "Desk", snapshotAfter: 5 * time.Second}},
		{"equals form", []string{"-connect=" + testLocal}, config{addr: testLocal, snapshotAfter: 5 * time.Second}},
		{"control", []string{"-connect", testLocal, "-control", `C:\run\sandbox.sock`}, config{addr: testLocal, control: `C:\run\sandbox.sock`, snapshotAfter: 5 * time.Second}},
		{"android", []string{"-connect", testLocal, "-control", "s.sock", "-android"}, config{addr: testLocal, control: "s.sock", android: true, snapshotAfter: 5 * time.Second}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseFlags(tt.args, io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%q) error: %v", tt.args, err)
			}
			if got != tt.want {
				t.Errorf("parseFlags(%q) = %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}

	whole, err := filepath.Abs("c.sock")
	if err != nil {
		t.Fatal(err)
	}
	refused := []struct {
		name string
		args []string
	}{
		{"missing -connect", []string{}},
		{"empty -connect", []string{"-connect", ""}},
		{"unknown flag", []string{"-connect", testLocal, "-bogus"}},
		{"extra argument", []string{"-connect", testLocal, "extra"}},
		{"remote address without the flag", []string{"-connect", "192.168.0.2:5901"}},
		{"empty -control", []string{"-connect", testLocal, "-control", ""}},
		{"empty -bluetooth", []string{"-connect", testLocal, "-control", "c.sock", "-android", "-bluetooth", ""}},
		{"-bluetooth without -android", []string{"-connect", testLocal, "-control", "c.sock", "-bluetooth", "other.sock"}},
		{"-bluetooth with the same sandbox", []string{"-connect", testLocal, "-control", "c.sock", "-android", "-bluetooth", "./c.sock"}},
		{"-bluetooth with a prefix", []string{"-connect", testLocal, "-control", "c.sock", "-android", "-bluetooth", "unix://c.sock"}},
		{"-bluetooth with a short prefix", []string{"-connect", testLocal, "-control", "unix:c.sock", "-android", "-bluetooth", "c.sock"}},
		{"-bluetooth with the whole path", []string{"-connect", testLocal, "-control", "c.sock", "-android", "-bluetooth", whole}},
		{"-android without -control", []string{"-connect", testLocal, "-android"}},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseFlags(tt.args, io.Discard); err == nil {
				t.Errorf("parseFlags(%q) succeeded, want an error", tt.args)
			}
		})
	}

	t.Run("help", func(t *testing.T) {
		var stderr bytes.Buffer
		_, err := parseFlags([]string{"-h"}, &stderr)
		if !errors.Is(err, flag.ErrHelp) {
			t.Errorf("parseFlags(-h) error = %v, want flag.ErrHelp", err)
		}
	})
}

// The flag -bluetooth refuses each name of the own socket.
func TestFlagsSameSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "v") // t.TempDir is too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	own, other := filepath.Join(dir, "c.sock"), filepath.Join(dir, "C.SOCK")
	l, err := net.Listen("unix", own)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := os.Stat(other); err != nil { // the file system distinguishes the two names
		if err := os.Symlink(own, other); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := parseFlags([]string{"-connect", testLocal, "-control", own, "-android", "-bluetooth", other}, io.Discard); err == nil {
		t.Errorf("the socket %s passes for the one of another sandbox, but it is %s", other, own)
	}
}

func TestFlagsSnapshot(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want config
	}{
		{"snapshot with the default delay", []string{"-connect", testLocal, "-snapshot", "out.png"}, config{addr: testLocal, snapshot: "out.png", snapshotAfter: 5 * time.Second}},
		{"snapshot delay", []string{"-connect", testLocal, "-snapshot", "out.png", "-snapshot-after", "2s"}, config{addr: testLocal, snapshot: "out.png", snapshotAfter: 2 * time.Second}},
		{"zero delay", []string{"-connect", testLocal, "-snapshot", "out.png", "-snapshot-after", "0s"}, config{addr: testLocal, snapshot: "out.png", snapshotAfter: 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseFlags(tt.args, io.Discard)
			if err != nil {
				t.Fatalf("parseFlags(%q) error: %v", tt.args, err)
			}
			if got != tt.want {
				t.Errorf("parseFlags(%q) = %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}

	refused := []struct {
		name string
		args []string
	}{
		{"negative delay", []string{"-connect", testLocal, "-snapshot", "out.png", "-snapshot-after", "-1s"}},
		{"rotation deadline overflow", []string{"-connect", testLocal, "-android", "-control", "c.sock", "-snapshot", "out.png", "-snapshot-after", "9223372036854775807ns"}},
		{"delay without snapshot", []string{"-connect", testLocal, "-snapshot-after", "2s"}},
		{"empty snapshot file", []string{"-connect", testLocal, "-snapshot", ""}},
		{"delay that is not a duration", []string{"-connect", testLocal, "-snapshot", "out.png", "-snapshot-after", "soon"}},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseFlags(tt.args, io.Discard); err == nil {
				t.Errorf("parseFlags(%q) succeeded, want an error", tt.args)
			}
		})
	}
}

func TestFlagsSnapshotDirectory(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		ok   bool
	}{
		{"existing directory", filepath.Join(dir, "out.png"), true},
		{"missing directory", filepath.Join(dir, "no-such-dir", "out.png"), false},
		{"directory is a file", filepath.Join(file, "out.png"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseFlags([]string{"-connect", testLocal, "-snapshot", tt.path}, io.Discard)
			if (err == nil) != tt.ok {
				t.Errorf("parseFlags with -snapshot %q: err = %v, want an error: %v", tt.path, err, !tt.ok)
			}
		})
	}
}

func TestCheckAddress(t *testing.T) {
	accepted := []string{"127.0.0.1:5901", "[::1]:5901", "localhost:1", "127.0.0.1:65535"}
	remote := []string{"192.168.0.2:5901", "example.com:5901", "0.0.0.0:5901", "127.0.0.2:5901", "LOCALHOST:5901"}
	invalid := []string{"", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:x", "127.0.0.1:+80", ":5901", "[::1]", "a:b:c"}

	for _, addr := range accepted {
		if err := checkAddress(addr, false); err != nil {
			t.Errorf("checkAddress(%q, false) error: %v", addr, err)
		}
		if err := checkAddress(addr, true); err != nil {
			t.Errorf("checkAddress(%q, true) error: %v", addr, err)
		}
	}
	for _, addr := range remote {
		if err := checkAddress(addr, false); err == nil {
			t.Errorf("checkAddress(%q, false) accepted a host that is not local", addr)
		}
		if err := checkAddress(addr, true); err != nil {
			t.Errorf("checkAddress(%q, true) error: %v", addr, err)
		}
	}
	for _, addr := range invalid {
		if err := checkAddress(addr, false); err == nil {
			t.Errorf("checkAddress(%q, false) accepted an invalid address", addr)
		}
		if err := checkAddress(addr, true); err == nil {
			t.Errorf("checkAddress(%q, true) accepted an invalid address", addr)
		}
	}
}

func TestRun(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	tests := []struct {
		name string
		args []string
		code int
	}{
		{"wrong flag", []string{"-bogus"}, 2},
		{"missing flag", []string{}, 2},
		{"remote address without the flag", []string{"-connect", "192.168.0.2:5901"}, 2},
		{"negative snapshot delay", []string{"-connect", testLocal, "-snapshot", "out.png", "-snapshot-after", "-1s"}, 2},
		{"snapshot delay without snapshot", []string{"-connect", testLocal, "-snapshot-after", "2s"}, 2},
		{"snapshot into a missing directory", []string{"-connect", testLocal, "-snapshot", "no-such-dir/out.png"}, 2},
		{"closed local port", []string{"-connect", fmt.Sprintf("127.0.0.1:%d", closedPort)}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			if got := run(tt.args, &stderr); got != tt.code {
				t.Errorf("run(%q) = %d, want %d; stderr: %q", tt.args, got, tt.code, stderr.String())
			}
			// An error is exactly one line that starts with "gvx-viewer: ".
			lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
			if len(lines) != 1 || !strings.HasPrefix(lines[0], "gvx-viewer: ") {
				t.Errorf("run(%q) stderr = %q, want exactly one line that starts with gvx-viewer: ", tt.args, stderr.String())
			}
		})
	}

	t.Run("help", func(t *testing.T) {
		var stderr bytes.Buffer
		if got := run([]string{"-h"}, &stderr); got != 0 {
			t.Errorf("run(-h) = %d, want 0", got)
		}
		if !strings.Contains(stderr.String(), "-connect") {
			t.Errorf("run(-h) stderr = %q, want the usage", stderr.String())
		}
	})

	t.Run("a control socket that does not answer", func(t *testing.T) {
		// A fake RFB server lets run reach the dial of the control socket. The
		// dial fails before the window opens.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		served := make(chan struct{})
		go func() {
			defer close(served)
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			defer nc.Close()
			fakeHandshake(t, nc, 64, 48)
			io.Copy(io.Discard, nc)
		}()
		var stderr bytes.Buffer
		args := []string{"-connect", ln.Addr().String(), "-control", filepath.Join(t.TempDir(), "none.sock")}
		if got := run(args, &stderr); got != 1 {
			t.Errorf("run(%q) = %d, want 1; stderr: %q", args, got, stderr.String())
		}
		<-served
		lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
		if len(lines) != 1 || !strings.HasPrefix(lines[0], "gvx-viewer: ctrl: ") {
			t.Errorf("run(%q) stderr = %q, want one line that starts with gvx-viewer: ctrl: ", args, stderr.String())
		}
	})
}

// overlapWriter counts the Writes that run while another Write runs.
type overlapWriter struct {
	busy     atomic.Bool
	overlaps atomic.Int32
}

// Write holds the writer for a short time, so that an overlap is likely.
func (w *overlapWriter) Write(p []byte) (int, error) {
	if !w.busy.CompareAndSwap(false, true) {
		w.overlaps.Add(1)
		return len(p), nil
	}
	time.Sleep(100 * time.Microsecond)
	w.busy.Store(false)
	return len(p), nil
}

func TestLockedWriter(t *testing.T) {
	// This test uses real time: a goroutine that waits for a mutex does not
	// block durably in a synctest bubble.
	// Half of the goroutines write as run does, and half log as the touch sender
	// does.
	ow := &overlapWriter{}
	w, log := outputs(ow)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 20 {
				if i%2 == 0 {
					fmt.Fprintf(w, "gvx-viewer: %s\n", "line")
				} else {
					log("line")
				}
			}
		})
	}
	wg.Wait()
	if n := ow.overlaps.Load(); n != 0 {
		t.Errorf("%d Writes ran during another Write, want none", n)
	}
}

func TestWindowSize(t *testing.T) {
	tests := []struct {
		name   string
		fw, fh int
		w, h   float64
	}{
		{"frame at scale 1", 1024, 768, 1024, 768},
		{"large frame is fitted", 2048, 1024, 1280, 640},
		{"square large frame", 4096, 4096, 800, 800},
		{"small frame is not grown", 640, 400, 640, 400},
		{"tiny frame gets the minimum", 1, 1, 160, 120},
		{"wide frame gets the minimum height", 2560, 100, 1280, 120},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, h := windowSize(tt.fw, tt.fh)
			if w != tt.w || h != tt.h {
				t.Errorf("windowSize(%d, %d) = %g x %g, want %g x %g", tt.fw, tt.fh, w, h, tt.w, tt.h)
			}
		})
	}
}

func TestWindowTitle(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config
		desktop string
		want    string
	}{
		{"flag title", config{title: "Desk"}, "guest", "Desk"},
		{"flag title is cleaned", config{title: "Desk\x00"}, "guest", "Desk"},
		{"desktop name", config{}, "guest", "gvx-viewer: guest"},
		{"desktop name is cleaned", config{}, "guest\x1b", "gvx-viewer: guest"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := windowTitle(tt.cfg, tt.desktop); got != tt.want {
				t.Errorf("windowTitle(%+v, %q) = %q, want %q", tt.cfg, tt.desktop, got, tt.want)
			}
		})
	}
}
