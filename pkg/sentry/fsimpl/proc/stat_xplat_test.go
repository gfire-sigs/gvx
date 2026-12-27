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

package proc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// pxStatField returns field n of one /proc/[pid]/stat line. Fields count from
// 1, as in proc(5).
func pxStatField(t *testing.T, line string, n int) string {
	t.Helper()
	end := strings.LastIndexByte(line, ')')
	if end < 0 {
		t.Fatalf("stat line has no command name: %q", line)
	}
	// The state is field 3, the first field after the command name.
	fields := strings.Fields(line[end+1:])
	if n < 3 || n-3 >= len(fields) {
		t.Fatalf("stat line has %d fields after the command name, want field %d: %q", len(fields), n, line)
	}
	return fields[n-3]
}

// pxStartStack returns field 28 of one /proc/[pid]/stat line as a number.
func pxStartStack(t *testing.T, stat string) uint64 {
	t.Helper()
	field := pxStatField(t, stat, 28)
	v, err := strconv.ParseUint(field, 10, 64)
	if err != nil {
		t.Fatalf("field 28 is %q: %v", field, err)
	}
	return v
}

// pxReadStat generates the stat file of target for reader. The generator runs
// on the task goroutine of reader, as a read by reader runs. It returns the text.
func pxReadStat(t *testing.T, f *pxFixture, reader *pxWorker, target *kernel.Task) string {
	t.Helper()
	var buf bytes.Buffer
	var err error
	reader.run(func(task *kernel.Task) {
		err = (&startStackStatData{task: target, pidns: f.k.RootPIDNamespace()}).Generate(task, &buf)
	})
	if err != nil {
		t.Fatalf("stat Generate: %v", err)
	}
	return buf.String()
}

// pxMapping is one line of /proc/[pid]/maps.
type pxMapping struct {
	start, end uint64
	path       string
}

// pxParseMaps parses the text that /proc/[pid]/maps generates.
func pxParseMaps(t *testing.T, text string) []pxMapping {
	t.Helper()
	var maps []pxMapping
	for line := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			t.Fatalf("maps line has %d fields, want at least 5: %q", len(fields), line)
		}
		bounds := strings.Split(fields[0], "-")
		if len(bounds) != 2 {
			t.Fatalf("maps line has no address range: %q", line)
		}
		start, err := strconv.ParseUint(bounds[0], 16, 64)
		if err != nil {
			t.Fatalf("maps line has a bad start address: %q: %v", line, err)
		}
		end, err := strconv.ParseUint(bounds[1], 16, 64)
		if err != nil {
			t.Fatalf("maps line has a bad end address: %q: %v", line, err)
		}
		m := pxMapping{start: start, end: end}
		if len(fields) > 5 {
			m.path = fields[5]
		}
		maps = append(maps, m)
	}
	return maps
}

// pxCheckArgv checks that the memory of w at addr holds the first argument
// string and its zero byte. The read runs on the task goroutine of w.
func pxCheckArgv(t *testing.T, w *pxWorker, addr hostarch.Addr) {
	t.Helper()
	want := []byte("/init\x00")
	got := make([]byte, len(want))
	var err error
	w.run(func(task *kernel.Task) {
		_, err = task.CopyInBytes(addr, got)
	})
	if err != nil {
		t.Fatalf("read the argument strings at %#x: %v", uint64(addr), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("argument strings at %#x are %q, want %q", uint64(addr), got, want)
	}
}

// TestStatStartStack checks field 28 of /proc/[pid]/stat as the task reads it
// for itself. The value must equal the start of the argument strings, and the
// strings must read "/init" and its zero byte. The value must lie inside the
// [stack] mapping, with start <= value <= end, as bionic checks it.
func TestStatStartStack(t *testing.T) {
	f := newPxFixture(t)
	w := f.a

	got := pxStartStack(t, pxReadStat(t, f, w, w.task))

	var (
		maps    string
		mapsErr error
		argv    hostarch.Addr
	)
	w.run(func(task *kernel.Task) {
		m := task.MemoryManager()
		if m == nil {
			mapsErr = errors.New("the task has no memory manager")
			return
		}
		argv = m.ArgvStart()
		var buf bytes.Buffer
		mapsErr = (&mapsData{mm: m}).Generate(task, &buf)
		maps = buf.String()
	})
	if mapsErr != nil {
		t.Fatalf("maps Generate: %v", mapsErr)
	}
	if got == 0 {
		t.Fatalf("field 28 is 0, want the start of the argument strings %#x", uint64(argv))
	}
	if got != uint64(argv) {
		t.Fatalf("field 28 is %#x, want the start of the argument strings %#x", got, uint64(argv))
	}
	pxCheckArgv(t, w, argv)

	var stacks []pxMapping
	for _, m := range pxParseMaps(t, maps) {
		if m.path == "[stack]" {
			stacks = append(stacks, m)
		}
	}
	if len(stacks) != 1 {
		t.Fatalf("got %d [stack] mappings, want 1: %q", len(stacks), maps)
	}
	s := stacks[0]
	if got < s.start || got > s.end {
		t.Fatalf("field 28 %#x is outside [stack] %#x-%#x", got, s.start, s.end)
	}
}

// TestStatStartStackNoAccess reads field 28 through the stat file of a root
// task. A root reader gets the value, which shows that the target works. A
// UID 1000 reader gets 0, because CanTrace refuses a reader whose real UID
// differs from the real UID of the target. The kernel context, which has no
// task, gets 0.
func TestStatStartStackNoAccess(t *testing.T) {
	f := newPxFixture(t)
	user := f.newUserWorker(t, 1000)

	if got := pxStartStack(t, pxReadStat(t, f, f.b, f.a.task)); got == 0 {
		t.Fatalf("root reader got 0, want the start of the argument strings")
	}
	if got := pxStartStack(t, pxReadStat(t, f, user, f.a.task)); got != 0 {
		t.Fatalf("UID 1000 reader got %#x, want 0", got)
	}

	var buf bytes.Buffer
	stat := startStackStatData{task: f.a.task, pidns: f.k.RootPIDNamespace()}
	if err := stat.Generate(context.Background(), &buf); err != nil {
		t.Fatalf("stat Generate for the kernel context: %v", err)
	}
	if got := pxStartStack(t, buf.String()); got != 0 {
		t.Fatalf("kernel context got %#x, want 0", got)
	}
}

// TestStatStartStackSameUID checks that a UID 1000 reader gets the value of a
// UID 1000 target in another thread group. The real UIDs and GIDs match, so
// CanTrace allows the read.
func TestStatStartStackSameUID(t *testing.T) {
	f := newPxFixture(t)
	target := f.newUserWorker(t, 1000)
	reader := f.newUserWorker(t, 1000)

	got := pxStartStack(t, pxReadStat(t, f, reader, target.task))

	var argv hostarch.Addr
	var mmErr error
	target.run(func(task *kernel.Task) {
		m := task.MemoryManager()
		if m == nil {
			mmErr = errors.New("the target has no memory manager")
			return
		}
		argv = m.ArgvStart()
	})
	if mmErr != nil {
		t.Fatalf("target memory manager: %v", mmErr)
	}
	if got == 0 {
		t.Fatalf("UID 1000 reader got 0, want the start of the argument strings")
	}
	if got != uint64(argv) {
		t.Fatalf("UID 1000 reader got %#x, want %#x", got, uint64(argv))
	}
	pxCheckArgv(t, target, argv)
}

// TestStatStartStackNoMM reads field 28 of a zombie through the stat file. The
// zombie is a fork of root worker a. Worker a never waits for it, so the zombie
// keeps its TID and stays readable. The exit path has cleared its memory
// manager, so field 28 must be 0.
func TestStatStartStackNoMM(t *testing.T) {
	f := newPxFixture(t)

	var childTID kernel.ThreadID
	var cloneErr error
	f.a.run(func(task *kernel.Task) {
		childTID, _, cloneErr = task.Clone(&linux.CloneArgs{ExitSignal: uint64(linux.SIGCHLD)})
	})
	if cloneErr != nil {
		t.Fatalf("fork: %v", cloneErr)
	}
	child := f.k.RootPIDNamespace().TaskWithID(childTID)
	if child == nil {
		t.Fatalf("no task has TID %d", childTID)
	}
	if err := f.k.SendExternalSignalThreadGroup(child.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	child.ThreadGroup().WaitExited()
	if getMM(child) != nil {
		t.Fatalf("zombie still has a memory manager")
	}

	stat := pxReadStat(t, f, f.b, child)
	if state := pxStatField(t, stat, 3); state != "Z" {
		t.Fatalf("state is %q, want Z: %q", state, stat)
	}
	if got := pxStartStack(t, stat); got != 0 {
		t.Fatalf("zombie without a memory manager got %#x, want 0", got)
	}
}

// pxMountProc mounts procfs on the kernel of f with the real procfs
// constructor. It returns the root of the mount.
func pxMountProc(t *testing.T, f *pxFixture) vfs.VirtualDentry {
	t.Helper()
	ctx := context.WithValue(f.sctx, kernel.CtxPIDNamespace, f.k.RootPIDNamespace())
	vfsObj := f.k.VFS()
	fsys, dentry, err := FilesystemType{}.GetFilesystem(ctx, vfsObj, f.creds, "proc", vfs.GetFilesystemOptions{})
	if err != nil {
		t.Fatalf("GetFilesystem(proc): %v", err)
	}
	mnt := vfsObj.NewDisconnectedMount(fsys, dentry, &vfs.MountOptions{})
	root := vfs.MakeVirtualDentry(mnt, dentry)
	root.IncRef()
	t.Cleanup(func() {
		root.DecRef(ctx)
		mnt.DecRef(ctx)
		fsys.DecRef(ctx)
	})
	return root
}

// pxReadProcFile reads the file at path under the procfs root, as task reads
// it.
func pxReadProcFile(task *kernel.Task, root vfs.VirtualDentry, path string) (string, error) {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return "", err
	}
	defer fd.DecRef(task)
	buf := make([]byte, 4096)
	n, err := fd.Read(task, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil && err != io.EOF {
		return "", err
	}
	return string(buf[:n]), nil
}

// TestStatStartStackProcfs reads /proc/[pid]/stat through a procfs mount, so
// the lookup of /proc/[pid] builds the stat file. Field 28 must equal the
// start of the argument strings. The command name of the task holds ") 0 0",
// so the field count must start after the last ')'.
func TestStatStartStackProcfs(t *testing.T) {
	f := newPxFixture(t)
	w := f.a
	const name = "x) 0 0 (y"
	w.run(func(task *kernel.Task) { task.SetName(name) })
	root := pxMountProc(t, f)
	pid := f.k.RootPIDNamespace().IDOfThreadGroup(w.tg)

	var (
		stat string
		argv hostarch.Addr
		err  error
	)
	w.run(func(task *kernel.Task) {
		if m := task.MemoryManager(); m != nil {
			argv = m.ArgvStart()
		}
		stat, err = pxReadProcFile(task, root, fmt.Sprintf("%d/stat", pid))
	})
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}
	if !strings.Contains(stat, "("+name+")") {
		t.Fatalf("stat line does not hold the command name %q: %q", name, stat)
	}
	if argv == 0 {
		t.Fatalf("the task has no argument strings")
	}
	if got := pxStartStack(t, stat); got != uint64(argv) {
		t.Fatalf("field 28 is %#x, want the start of the argument strings %#x: %q", got, uint64(argv), stat)
	}
}

// TestSetStatField sets field 28 of stat lines. A command name can hold spaces
// and parentheses. A line without field 28 stays unchanged.
func TestSetStatField(t *testing.T) {
	tail := strings.Repeat(" 0", 49) + "\n"
	for _, tc := range []struct {
		name   string
		line   string
		change bool
	}{
		{name: "plain", line: "1 (init) S" + tail, change: true},
		{name: "parentheses in the name", line: "1 (a) 0 0 (b) S" + tail, change: true},
		{name: "short line", line: "1 (init) S 0 0\n"},
		{name: "no name", line: "1 init S" + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := setStatField([]byte(tc.line), statStartStackField, 0x1234)
			if !tc.change {
				if ok {
					t.Fatalf("setStatField(%q) = %q, want no change", tc.line, got)
				}
				return
			}
			if !ok {
				t.Fatalf("setStatField(%q) made no change", tc.line)
			}
			line := string(got)
			if v := pxStartStack(t, line); v != 0x1234 {
				t.Fatalf("field 28 is %#x, want 0x1234: %q", v, line)
			}
			if f27, f29 := pxStatField(t, line, 27), pxStatField(t, line, 29); f27 != "0" || f29 != "0" {
				t.Fatalf("fields 27 and 29 are %q and %q, want 0: %q", f27, f29, line)
			}
			if len(strings.Fields(line)) != len(strings.Fields(tc.line)) || !strings.HasSuffix(line, "\n") {
				t.Fatalf("setStatField changed the field count or the line end: %q", line)
			}
		})
	}
}
