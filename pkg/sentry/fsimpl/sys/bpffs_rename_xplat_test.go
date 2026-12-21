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

package sys_test

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// renameTo renames oldPath to newPath in the bpffs of e without flags. It returns the
// error of RenameAt.
func (e *sysfsEnv) renameTo(oldPath, newPath string) error {
	return e.vfs.RenameAt(e.ctx, e.creds, e.pop(oldPath), e.pop(newPath), &vfs.RenameOptions{})
}

// mkdirBPF creates the directory path in the bpffs of e. It fails the test on error.
func (e *sysfsEnv) mkdirBPF(path string) {
	e.t.Helper()
	if err := e.mkdir(path); err != nil {
		e.t.Fatalf("mkdir %s: %v", path, err)
	}
}

// TestBPFPinRenameFileOntoDirectoryIsEISDIR verifies that a rename cannot replace a
// directory with a file. The failed rename keeps both names.
func TestBPFPinRenameFileOntoDirectoryIsEISDIR(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("file", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	e.mkdirBPF("/fs/bpf/dir")
	requireErrno(t, "rename of a file onto a directory", e.renameTo("/fs/bpf/file", "/fs/bpf/dir"), linuxerr.EISDIR)
	if _, err := e.stat("/fs/bpf/file"); err != nil {
		t.Errorf("stat of the file after the failed rename: %v", err)
	}
	if ref.dropped != 0 {
		t.Errorf("after the failed rename: dropped = %d, want 0", ref.dropped)
	}
}

// TestBPFPinRenameDirectoryOntoFileIsENOTDIR verifies that a rename cannot replace a
// file with a directory. The failed rename keeps both names.
func TestBPFPinRenameDirectoryOntoFileIsENOTDIR(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("target", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	e.mkdirBPF("/fs/bpf/sub")
	requireErrno(t, "rename of a directory onto a file", e.renameTo("/fs/bpf/sub", "/fs/bpf/target"), linuxerr.ENOTDIR)
	if st, err := e.stat("/fs/bpf/sub"); err != nil || st.Nlink != 2 {
		t.Errorf("stat of the directory after the failed rename: nlink = %d, err = %v, want 2", st.Nlink, err)
	}
	if ref.dropped != 0 {
		t.Errorf("after the failed rename: dropped = %d, want 0", ref.dropped)
	}
}

// TestBPFPinRenameDirectoryOntoDirectoryIsEEXIST pins the present result for two
// directories. Linux replaces an empty directory here, and Android renames only files
// in bpffs, so the rename gives EEXIST and keeps both directories.
func TestBPFPinRenameDirectoryOntoDirectoryIsEEXIST(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	e.mkdirBPF("/fs/bpf/da")
	e.mkdirBPF("/fs/bpf/db")
	requireErrno(t, "rename of a directory onto an empty directory", e.renameTo("/fs/bpf/da", "/fs/bpf/db"), linuxerr.EEXIST)
	for _, path := range []string{"/fs/bpf/da", "/fs/bpf/db"} {
		if _, err := e.stat(path); err != nil {
			t.Errorf("stat %s after the failed rename: %v", path, err)
		}
	}
}

// TestBPFPinRenameOntoSameNodeIsEEXIST pins the present result for a rename onto another
// name of the same node. Linux succeeds without a change here, so the rename gives EEXIST
// and keeps both names.
func TestBPFPinRenameOntoSameNodeIsEEXIST(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("sa", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if err := e.vfs.LinkAt(e.ctx, e.creds, e.pop("/fs/bpf/sa"), e.pop("/fs/bpf/sb")); err != nil {
		t.Fatalf("link: %v", err)
	}
	requireErrno(t, "rename onto another name of the same node", e.renameTo("/fs/bpf/sa", "/fs/bpf/sb"), linuxerr.EEXIST)
	for _, path := range []string{"/fs/bpf/sa", "/fs/bpf/sb"} {
		if st, err := e.stat(path); err != nil || st.Nlink != 2 {
			t.Errorf("stat %s after the failed rename: nlink = %d, err = %v, want 2", path, st.Nlink, err)
		}
	}
	if ref.dropped != 0 {
		t.Errorf("after the failed rename: dropped = %d, want 0", ref.dropped)
	}
}

// TestBPFPinRenameReplaceDropsOneLink verifies the link count of a file whose name a
// rename replaces. The replaced file keeps its object while another name remains.
func TestBPFPinRenameReplaceDropsOneLink(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	a := &fakeBPFRef{kind: "map", refs: 1}
	c := &fakeBPFRef{kind: "prog", refs: 1}
	if err := e.pinRef("ra", a); err != nil {
		t.Fatalf("pin ra: %v", err)
	}
	if err := e.vfs.LinkAt(e.ctx, e.creds, e.pop("/fs/bpf/ra"), e.pop("/fs/bpf/ra2")); err != nil {
		t.Fatalf("link: %v", err)
	}
	if st, err := e.stat("/fs/bpf/ra2"); err != nil || st.Nlink != 2 {
		t.Fatalf("stat ra2 after link: nlink = %d, err = %v, want 2", st.Nlink, err)
	}
	if err := e.pinRef("rc", c); err != nil {
		t.Fatalf("pin rc: %v", err)
	}

	if err := e.renameTo("/fs/bpf/rc", "/fs/bpf/ra"); err != nil {
		t.Fatalf("rename rc over ra: %v", err)
	}
	if st, err := e.stat("/fs/bpf/ra2"); err != nil || st.Nlink != 1 {
		t.Errorf("stat ra2 after the replace: nlink = %d, err = %v, want 1", st.Nlink, err)
	}
	if a.dropped != 0 {
		t.Fatalf("after the replace: a dropped %d times, want 0 while ra2 names it", a.dropped)
	}
	e.unlinkAt("/fs/bpf/ra2")
	if a.dropped != 1 {
		t.Errorf("after unlink of the last name: a dropped %d times, want 1", a.dropped)
	}
}
