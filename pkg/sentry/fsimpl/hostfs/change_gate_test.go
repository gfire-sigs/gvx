// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hostfs

import (
	"bytes"
	goContext "context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// gateHold is the time that a test waits to see that a change does not reach
// the host directory while the gate holds it.
const gateHold = 50 * time.Millisecond

// testGate is a ChangeGate that the test opens and closes.
type testGate struct {
	mu      sync.Mutex
	held    bool
	lost    error
	release chan struct{}
	// waits counts the calls of Wait that found the gate held.
	waits int
}

func (g *testGate) Idle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.held && g.lost == nil
}

func (g *testGate) Wait(ctx goContext.Context) error {
	g.mu.Lock()
	if g.lost != nil || !g.held {
		err := g.lost
		g.mu.Unlock()
		return err
	}
	g.waits++
	release := g.release
	g.mu.Unlock()
	select {
	case <-release:
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.lost
	case <-ctx.Done():
		return ctx.Err()
	}
}

// hold makes each change wait from now on.
func (g *testGate) hold() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = true
	g.release = make(chan struct{})
}

// open lets the held changes pass.
func (g *testGate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = false
	close(g.release)
}

// lose ends each wait with an error, as a lost volume change does.
func (g *testGate) lose() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lost = errors.New("a volume lost a change")
	if g.held {
		g.held = false
		close(g.release)
	}
}

func (g *testGate) waiting() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.waits
}

func newGateEnv(t *testing.T) (*env, *testGate) {
	t.Helper()
	g := &testGate{}
	return newEnvOpts(t, workspaceOptions{coalesce: defaultCoalesceWindow, gate: g}), g
}

// hostState describes each file of the host directory as a host process sees
// it: the type, the size, the times, the content, and the target of a link.
// It leaves out the metadata table, which hostfs writes on its own schedule
// and only for calls that passed the gate.
func hostState(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".gvx_meta") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %v %d", p, info.Mode(), info.ModTime().UnixNano())
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %d %x", info.Size(), data)
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatalf("read the host directory: %v", err)
	}
	return strings.Join(lines, "\n")
}

// heldChange runs change while the gate holds it. It makes sure that the
// call waits at the gate, that it does not return, and that the host
// directory does not change. It returns the channel with the result of
// change.
//
// When heldChange returns, the call is in the wait. A test can then change
// the memory that the call read before the wait, as a second thread of the
// guest does. The read of the wait count orders that change after the read
// of the call for the race detector.
func heldChange(t *testing.T, e *env, g *testGate, change func() error) <-chan error {
	t.Helper()
	before := hostState(t, e.dir)
	waits := g.waiting()
	done := make(chan error, 1)
	go func() { done <- change() }()
	select {
	case err := <-done:
		t.Fatalf("the change returned %v while the gate holds it", err)
	case <-time.After(gateHold):
	}
	for deadline := time.Now().Add(30 * time.Second); g.waiting() == waits; {
		if time.Now().After(deadline) {
			t.Fatalf("the change does not wait at the gate")
		}
		time.Sleep(time.Millisecond)
	}
	if after := hostState(t, e.dir); after != before {
		t.Fatalf("the host directory changed while the gate holds the change:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	return done
}

func changeResult(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatalf("the change did not return")
		return nil
	}
}

// gatedChange is one call of the guest that changes the host directory.
type gatedChange struct {
	name string
	// prepare runs before the gate holds. It can return a description that
	// change needs.
	prepare func(e *env) *vfs.FileDescription
	change  func(e *env, fd *vfs.FileDescription) error
	// inTable is true for a change that hostfs keeps only in its metadata
	// table, so the host directory shows nothing of it.
	inTable bool
}

func gatedChanges() []gatedChange {
	file := func(e *env) *vfs.FileDescription {
		e.writeFile("f", []byte("content of f"))
		return nil
	}
	open := func(e *env) *vfs.FileDescription {
		e.writeFile("f", []byte("content of f"))
		return e.mustOpen("f", linux.O_RDWR)
	}
	write := func(data string) usermem.IOSequence { return usermem.BytesIOSequence([]byte(data)) }
	return []gatedChange{
		{name: "create a file", change: func(e *env, _ *vfs.FileDescription) error {
			fd, err := e.open("new", linux.O_CREAT|linux.O_WRONLY, 0o644)
			if err == nil {
				fd.DecRef(e.ctx)
			}
			return err
		}},
		{name: "open with O_TRUNC", prepare: file, change: func(e *env, _ *vfs.FileDescription) error {
			fd, err := e.open("f", linux.O_WRONLY|linux.O_TRUNC, 0)
			if err == nil {
				fd.DecRef(e.ctx)
			}
			return err
		}},
		{name: "open with O_TMPFILE and give it a name", change: func(e *env, _ *vfs.FileDescription) error {
			fd, err := e.openTmp(".", linux.O_RDWR)
			if err != nil {
				return err
			}
			defer fd.DecRef(e.ctx)
			return e.linkFD(fd, "named")
		}},
		{name: "mkdir", change: func(e *env, _ *vfs.FileDescription) error { return e.mkdir("d") }},
		{name: "mknod of a file", change: func(e *env, _ *vfs.FileDescription) error {
			return e.mknod("node", linux.S_IFREG|0o644, 0, 0, nil)
		}},
		{name: "symlink", inTable: true, change: func(e *env, _ *vfs.FileDescription) error { return e.symlink("l", "target") }},
		{name: "link", prepare: file, change: func(e *env, _ *vfs.FileDescription) error { return e.link("f", "g") }},
		{name: "rename", prepare: file, change: func(e *env, _ *vfs.FileDescription) error { return e.rename("f", "g") }},
		{name: "rename that must not replace", prepare: file, change: func(e *env, _ *vfs.FileDescription) error {
			return e.renameFlags("f", "g", linux.RENAME_NOREPLACE)
		}},
		{name: "rename that exchanges two files", prepare: func(e *env) *vfs.FileDescription {
			e.writeFile("f", []byte("content of f"))
			e.writeFile("g", []byte("other"))
			return nil
		}, change: func(e *env, _ *vfs.FileDescription) error {
			return e.renameFlags("f", "g", linux.RENAME_EXCHANGE)
		}},
		{name: "mknod of a FIFO", change: func(e *env, _ *vfs.FileDescription) error {
			return e.mknod("fifo", linux.S_IFIFO|0o644, 0, 0, nil)
		}},
		{name: "unlink", prepare: file, change: func(e *env, _ *vfs.FileDescription) error { return e.unlink("f") }},
		{name: "rmdir", prepare: func(e *env) *vfs.FileDescription {
			e.mustMkdir("d")
			return nil
		}, change: func(e *env, _ *vfs.FileDescription) error {
			return e.vfsObj.RmdirAt(e.ctx, e.creds, e.pop("d"))
		}},
		{name: "truncate by path", prepare: file, change: func(e *env, _ *vfs.FileDescription) error {
			return e.setStat("f", linux.Statx{Mask: linux.STATX_SIZE, Size: 3})
		}},
		{name: "set the times by path", prepare: file, change: func(e *env, _ *vfs.FileDescription) error {
			return e.setStat("f", linux.Statx{Mask: linux.STATX_MTIME, Mtime: linux.StatxTimestamp{Sec: 1000}})
		}},
		{name: "chmod by path", prepare: file, inTable: true, change: func(e *env, _ *vfs.FileDescription) error {
			return e.setStat("f", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600})
		}},
		{name: "set an attribute by path", prepare: file, inTable: true, change: func(e *env, _ *vfs.FileDescription) error {
			return e.setXattr("f", "user.k", "v", 0)
		}},
		{name: "remove an attribute by path", prepare: func(e *env) *vfs.FileDescription {
			e.writeFile("f", []byte("content of f"))
			e.mustSetXattr("f", "user.k", "v")
			return nil
		}, inTable: true, change: func(e *env, _ *vfs.FileDescription) error {
			return e.removeXattr("f", "user.k")
		}},
		{name: "write", prepare: open, change: func(e *env, fd *vfs.FileDescription) error {
			_, err := fd.Write(e.ctx, write("WRITE"), vfs.WriteOptions{})
			return err
		}},
		{name: "pwrite", prepare: open, change: func(e *env, fd *vfs.FileDescription) error {
			_, err := fd.PWrite(e.ctx, write("PWRITE"), 2, vfs.WriteOptions{})
			return err
		}},
		{name: "fallocate", prepare: open, change: func(e *env, fd *vfs.FileDescription) error {
			return fd.Allocate(e.ctx, 0, 0, 4096)
		}},
		{name: "fallocate that punches a hole", prepare: open, change: func(e *env, fd *vfs.FileDescription) error {
			return fd.Allocate(e.ctx, linux.FALLOC_FL_PUNCH_HOLE|linux.FALLOC_FL_KEEP_SIZE, 0, 4)
		}},
		{name: "write with O_APPEND", prepare: func(e *env) *vfs.FileDescription {
			e.writeFile("f", []byte("content of f"))
			return e.mustOpen("f", linux.O_WRONLY|linux.O_APPEND)
		}, change: func(e *env, fd *vfs.FileDescription) error {
			_, err := fd.Write(e.ctx, write("APPEND"), vfs.WriteOptions{})
			return err
		}},
		{name: "chown by path", prepare: file, inTable: true, change: func(e *env, _ *vfs.FileDescription) error {
			return e.setStat("f", linux.Statx{Mask: linux.STATX_UID, UID: 12})
		}},
		{name: "truncate by description", prepare: open, change: func(e *env, fd *vfs.FileDescription) error {
			return fd.SetStat(e.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 3}})
		}},
		{name: "set an attribute by description", prepare: open, inTable: true, change: func(e *env, fd *vfs.FileDescription) error {
			return fd.SetXattr(e.ctx, &vfs.SetXattrOptions{Name: "user.k", Value: "v"})
		}},
		{name: "remove an attribute by description", prepare: func(e *env) *vfs.FileDescription {
			e.writeFile("f", []byte("content of f"))
			e.mustSetXattr("f", "user.k", "v")
			return e.mustOpen("f", linux.O_RDWR)
		}, inTable: true, change: func(e *env, fd *vfs.FileDescription) error {
			return fd.RemoveXattr(e.ctx, "user.k")
		}},
	}
}

// TestChangeGateHoldsEachChangeOfTheGuest runs each call that changes the
// host directory while the gate holds. The call must not return, and a host
// process must see no change. After the gate opens, the call succeeds and
// the change is there.
func TestChangeGateHoldsEachChangeOfTheGuest(t *testing.T) {
	for _, c := range gatedChanges() {
		t.Run(c.name, func(t *testing.T) {
			e, g := newGateEnv(t)
			var fd *vfs.FileDescription
			if c.prepare != nil {
				if fd = c.prepare(e); fd != nil {
					defer fd.DecRef(e.ctx)
				}
			}
			before := hostState(t, e.dir)
			g.hold()
			done := heldChange(t, e, g, func() error { return c.change(e, fd) })
			g.open()
			if err := changeResult(t, done); err != nil {
				t.Fatalf("the change after the gate opened: %v", err)
			}
			if after := hostState(t, e.dir); after == before && !c.inTable {
				t.Fatalf("the host directory shows no change after the gate opened:\n%s", after)
			}
		})
	}
}

// TestChangeGateAfterALostChangeAppliesNothing makes sure that a call fails
// with EIO, and changes nothing, after a volume lost a change.
func TestChangeGateAfterALostChangeAppliesNothing(t *testing.T) {
	for _, c := range gatedChanges() {
		t.Run(c.name, func(t *testing.T) {
			e, g := newGateEnv(t)
			var fd *vfs.FileDescription
			if c.prepare != nil {
				if fd = c.prepare(e); fd != nil {
					defer fd.DecRef(e.ctx)
				}
			}
			before := hostState(t, e.dir)
			g.hold()
			done := heldChange(t, e, g, func() error { return c.change(e, fd) })
			g.lose()
			if err := changeResult(t, done); !linuxerr.Equals(linuxerr.EIO, err) {
				t.Fatalf("the change after a lost volume change returned %v, want EIO", err)
			}
			if after := hostState(t, e.dir); after != before {
				t.Fatalf("the host directory changed after a lost volume change:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// TestChangeGateDoesNotHoldReads makes sure that the calls that change
// nothing on the host return while the gate holds.
func TestChangeGateDoesNotHoldReads(t *testing.T) {
	e, g := newGateEnv(t)
	e.writeFile("f", []byte("content of f"))
	e.mustMkdir("d")
	if err := e.symlink("l", "f"); err != nil {
		t.Fatal(err)
	}
	e.mustSetXattr("f", "user.k", "v")
	g.hold()
	defer g.open()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if got := string(e.readFile("f")); got != "content of f" {
			t.Errorf("read = %q", got)
		}
		if st := e.mustStat("f"); st.Size != 12 {
			t.Errorf("stat size = %d", st.Size)
		}
		if names := e.readdir("/"); len(names) != 3 {
			t.Errorf("readdir = %q", names)
		}
		if target, err := e.readlink("l"); err != nil || target != "f" {
			t.Errorf("readlink = (%q, %v)", target, err)
		}
		if v := e.mustGetXattr("f", "user.k"); v != "v" {
			t.Errorf("getxattr = %q", v)
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("a call that changes nothing waits at the gate")
	}
	if n := g.waiting(); n != 0 {
		t.Fatalf("%d calls that change nothing waited at the gate", n)
	}
}

// TestChangeGateWriteKeepsTheBytesOfTheCall makes sure that a write gives
// the host the bytes that its buffer held when the guest made the call. A
// second thread of the guest can change the buffer while the write waits,
// and that change depends on promises that the wait does not cover.
func TestChangeGateWriteKeepsTheBytesOfTheCall(t *testing.T) {
	e, g := newGateEnv(t)
	e.writeFile("f", nil)
	fd := e.mustOpen("f", linux.O_WRONLY)
	defer fd.DecRef(e.ctx)
	buf := []byte("the first bytes")
	g.hold()
	done := heldChange(t, e, g, func() error {
		_, err := fd.Write(e.ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{})
		return err
	})
	copy(buf, "LATER LATER LAT")
	g.open()
	if err := changeResult(t, done); err != nil {
		t.Fatal(err)
	}
	if got := e.hostRead("f"); got != "the first bytes" {
		t.Fatalf("the host file holds %q, want the bytes of the call", got)
	}
}

// TestChangeGateWriteInPiecesKeepsItsOrderAndCount writes more than one
// piece through the gate. The file must hold every byte in order, and the
// description must end at the right offset.
func TestChangeGateWriteInPiecesKeepsItsOrderAndCount(t *testing.T) {
	e, g := newGateEnv(t)
	e.writeFile("f", nil)
	fd := e.mustOpen("f", linux.O_WRONLY)
	defer fd.DecRef(e.ctx)
	data := make([]byte, 2*gatedWritePiece+12345)
	for i := range data {
		data[i] = byte(i * 7)
	}
	g.hold()
	done := make(chan error, 1)
	var n int64
	go func() {
		var err error
		n, err = fd.Write(e.ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{})
		done <- err
	}()
	// Each piece waits on its own, so the gate opens three times.
	for range 3 {
		deadline := time.Now().Add(30 * time.Second)
		waits := g.waiting()
		g.open()
		g.hold()
		for g.waiting() == waits && time.Now().Before(deadline) {
			select {
			case err := <-done:
				done <- err
				waits = -1
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}
	g.open()
	if err := changeResult(t, done); err != nil || n != int64(len(data)) {
		t.Fatalf("write = (%d, %v), want %d bytes", n, err, len(data))
	}
	raw, err := os.ReadFile(e.host("f"))
	if err != nil || !bytes.Equal(raw, data) {
		t.Fatalf("the host file differs from the bytes of the write (%d bytes, %v)", len(raw), err)
	}
	if _, err := fd.Write(e.ctx, usermem.BytesIOSequence([]byte("end")), vfs.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(e.host("f")); len(raw) != len(data)+3 || string(raw[len(data):]) != "end" {
		t.Fatalf("the next write did not start at the end of the first (%d bytes)", len(raw))
	}
}

// signalCtx is a context whose Block ends when the test sends a signal.
type signalCtx struct {
	gvcontext.Context
	signal chan struct{}
}

// Block implements context.Context.Block.
func (c *signalCtx) Block(ch <-chan struct{}) error {
	select {
	case <-ch:
		return nil
	case <-c.signal:
		return linuxerr.ErrInterrupted
	}
}

// TestChangeGateSignalEndsTheWait makes sure that a signal ends a call that
// waits at the gate, and that the call then changed nothing.
func TestChangeGateSignalEndsTheWait(t *testing.T) {
	e, g := newGateEnv(t)
	e.writeFile("f", []byte("content of f"))
	fd := e.mustOpen("f", linux.O_WRONLY)
	defer fd.DecRef(e.ctx)
	ctx := &signalCtx{Context: e.ctx, signal: make(chan struct{})}
	for _, c := range []struct {
		name   string
		change func() error
	}{
		{"mkdir", func() error {
			return e.vfsObj.MkdirAt(ctx, e.creds, e.pop("d"), &vfs.MkdirOptions{Mode: 0o755})
		}},
		{"write", func() error {
			_, err := fd.Write(ctx, usermem.BytesIOSequence([]byte("WRITE")), vfs.WriteOptions{})
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := hostState(t, e.dir)
			g.hold()
			done := heldChange(t, e, g, c.change)
			ctx.signal <- struct{}{}
			if err := changeResult(t, done); !linuxerr.Equals(linuxerr.ERESTARTSYS, err) {
				t.Fatalf("the call after a signal returned %v, want ERESTARTSYS", err)
			}
			g.open()
			if after := hostState(t, e.dir); after != before {
				t.Fatalf("the host directory changed after a signal ended the call")
			}
		})
	}
}

// TestChangeGateHoldsThePagesOfAMapping makes sure that a store of the guest
// into a mapped page reaches the host file only after the gate opened, and
// that the host file then holds the bytes that the page held at the flush.
func TestChangeGateHoldsThePagesOfAMapping(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, plain *env) {
		g := &testGate{}
		plain.ws.gate = g
		e := plain
		page := int(hostarch.PageSize)
		e.writeFile("m", bytes.Repeat([]byte("a"), 2*page))
		fd := e.mustOpen("m", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		m, ms, ar := e.mapFile(fd, uint64(2*page), true)
		view := mappedView(t, e, m, hostarch.ReadWrite, 0, 16)
		copy(view, "stored by guest!")

		g.hold()
		done := heldChange(t, e, g, func() error { return fd.Sync(e.ctx) })
		// The guest stores again while the flush waits. The flush wrote a
		// copy, so this store stays in the page for the next flush.
		copy(view, "stored too late!")
		g.open()
		if err := changeResult(t, done); err != nil {
			t.Fatalf("fsync after the gate opened: %v", err)
		}
		if got := e.hostRead("m")[:16]; got != "stored by guest!" {
			t.Fatalf("the host file holds %q, want the bytes of the page at the flush", got)
		}

		// The unmap flushes the later store, and it waits too.
		g.hold()
		done = heldChange(t, e, g, func() error {
			m.RemoveMapping(e.ctx, ms, ar, 0, true)
			return nil
		})
		g.open()
		_ = changeResult(t, done)
		if got := e.hostRead("m")[:16]; got != "stored too late!" {
			t.Fatalf("after the unmap the host file holds %q, want the later store", got)
		}
	})
}

// TestChangeGateIdleAddsNoWait makes sure that a workspace with a gate that
// holds nothing behaves as one without a gate.
func TestChangeGateIdleAddsNoWait(t *testing.T) {
	e, g := newGateEnv(t)
	e.writeFile("f", []byte("content"))
	e.mustMkdir("d")
	if err := e.rename("f", "d/g"); err != nil {
		t.Fatal(err)
	}
	if got := e.hostRead("d/g"); got != "content" {
		t.Fatalf("host content = %q", got)
	}
	if n := g.waiting(); n != 0 {
		t.Fatalf("%d calls waited at a gate that holds nothing", n)
	}
}

// TestChangeGateHoldsTheRemovalOfAHiddenFile makes sure that the hidden host
// file of a file without a name stays until the gate opens. A host process
// can see the file disappear when the guest closes the last description.
func TestChangeGateHoldsTheRemovalOfAHiddenFile(t *testing.T) {
	e, g := newGateEnv(t)
	fd := e.mustOpenTmp(".", linux.O_RDWR)
	hidden := func() int {
		entries, err := os.ReadDir(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ent := range entries {
			if !strings.HasPrefix(ent.Name(), ".gvx_meta") {
				n++
			}
		}
		return n
	}
	if hidden() == 0 {
		t.Skip("this host keeps no hidden file for a file without a name")
	}
	g.hold()
	done := heldChange(t, e, g, func() error {
		fd.DecRef(e.ctx)
		return nil
	})
	g.open()
	_ = changeResult(t, done)
	if n := hidden(); n != 0 {
		t.Fatalf("%d hidden files stay after the gate opened", n)
	}
}
