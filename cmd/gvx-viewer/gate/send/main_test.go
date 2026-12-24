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
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// guest is a sandbox with Android.
type guest struct {
	broken bool // the sandbox does not continue
	fails  bool // the storage is not ready

	mu     sync.Mutex
	calls  []string
	sizes  []int64 // the bytes of each import that the guest got
	paused bool
	start  time.Time
	times  []time.Duration // of the pause and of its end
}

// conn is one connection to a guest.
type conn struct {
	*guest
	closed chan struct{}
	once   sync.Once
}

func (c *conn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *conn) Pause(context.Context) error { return c.set(true) }

func (c *conn) Unpause(ctx context.Context) error {
	if c.broken {
		<-ctx.Done()
		return ctx.Err()
	}
	return c.set(false)
}

// set pauses or continues the sandbox.
func (c *conn) set(paused bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paused = paused
	c.times = append(c.times, time.Since(c.start))
	return nil
}

// Exec runs a program of the guest.
func (c *conn) Exec(_ context.Context, req ctrl.ExecRequest) (ctrl.ExecResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused {
		return ctrl.ExecResult{}, &ctrl.Error{Code: "ALREADY_PAUSED", Message: "the sandbox is paused"}
	}
	c.calls = append(c.calls, req.Argv[0])
	if c.fails && req.Argv[0] == "sh" {
		return ctrl.ExecResult{ExitCode: 4, Stderr: []byte("the storage is not ready\n")}, nil
	}
	return ctrl.ExecResult{}, nil
}

// Import reads a file until its end or until the end of the connection.
func (c *conn) Import(_ context.Context, _, _ string, _ int64, src io.Reader) error {
	var size int64
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls, c.sizes = append(c.calls, "import"), append(c.sizes, size)
	}()
	for {
		n, err := io.CopyN(io.Discard, src, 64<<10)
		select {
		case <-c.closed:
			return errors.New("ctrl: fs.import: use of closed connection")
		default:
		}
		size += n
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	file := func(folder, name string, size int) string {
		p := filepath.Join(dir, folder, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	small, same, big := file("a", "note.txt", 5), file("b", "note.txt", 7), file("a", "big.bin", 3<<20)
	const arrived = "1 of 1 files arrived\n"
	for _, tc := range []struct {
		name  string
		args  []string
		guest *guest // nil for an empty one
		code  int
		out   string // the output, or a part of it for a failure
		calls string
		sizes []int64
		times []time.Duration
	}{
		{
			name: "files with one name", args: []string{small, same}, out: "2 of 2 files arrived\n",
			calls: "find find import sh import sh", sizes: []int64{5, 7},
		},
		{
			name: "a pause", args: []string{"-pause", big}, out: "Waits for Continue\n" + arrived,
			calls: "find find import sh", sizes: []int64{3 << 20}, times: []time.Duration{0, 5 * time.Second},
		},
		{
			name: "a break", args: []string{"-break", big}, code: 1,
			out:   "The connection ends after 1048576 bytes of the import\n0 of 1 files arrived: big.bin: ctrl: fs.import: use of closed connection\n",
			calls: "find find import rm", sizes: []int64{firstPart},
		},
		{
			name: "a break of a small file", args: []string{"-break", small}, code: 1, out: "1 of 1 files arrived\nsend: no import had 1 MiB\n",
			calls: "find find import sh", sizes: []int64{5},
		},
		{
			name: "a failure", args: []string{small}, guest: &guest{fails: true}, code: 1, out: "note.txt: the storage is not ready",
			calls: "find find import sh rm", sizes: []int64{5},
		},
		{
			name: "no end of the pause", args: []string{"-pause", big, small}, guest: &guest{broken: true}, code: 1,
			out: "continue the sandbox: context deadline exceeded", calls: "find find import", sizes: []int64{3 << 20}, times: []time.Duration{0},
		},
		{
			name: "a pause of a small file", args: []string{"-pause", small}, code: 1, out: "no import had 1 MiB",
			calls: "find find import sh", sizes: []int64{5},
		},
		{name: "no file", args: []string{filepath.Join(dir, "none")}, code: 1, out: "0 of 1 files arrived: none: "},
		{name: "no argument", code: 2, out: "usage"},
		{name: "two faults", args: []string{"-pause", "-break", big}, code: 2, out: "usage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := tc.guest
				if g == nil {
					g = &guest{}
				}
				g.start = time.Now()
				dial := func(string, ...string) (client, error) {
					return &conn{guest: g, closed: make(chan struct{})}, nil
				}
				var stdout, stderr bytes.Buffer
				code := run(append([]string{"-control", "s"}, tc.args...), dial, &stdout, &stderr)
				out := stdout.String()
				if code != 0 {
					out += stderr.String()
				}
				if code != tc.code || !strings.Contains(out, tc.out) || code == 0 && out != tc.out {
					t.Errorf("the exit code is %d with the output %q, want %d with %q", code, out, tc.code, tc.out)
				}
				g.mu.Lock()
				defer g.mu.Unlock()
				if got := strings.Join(g.calls, " "); got != tc.calls {
					t.Errorf("the guest got %q, want %q", got, tc.calls)
				}
				if !slices.Equal(g.sizes, tc.sizes) || !slices.Equal(g.times, tc.times) {
					t.Errorf("the imports have %v bytes and the pause has the times %v, want %v and %v", g.sizes, g.times, tc.sizes, tc.times)
				}
			})
		})
	}
}
