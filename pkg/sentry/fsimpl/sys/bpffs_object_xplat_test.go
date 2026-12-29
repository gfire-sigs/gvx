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

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// fakeBPFRef is a sys.BPFObjectRef that counts the references of one object. Each
// drop that takes the count to zero adds one to dropped.
type fakeBPFRef struct {
	kind    string
	refs    int
	dropped int
}

var _ sys.BPFObjectRef = (*fakeBPFRef)(nil)

// IncRef implements sys.BPFObjectRef.IncRef.
func (r *fakeBPFRef) IncRef() {
	r.refs++
}

// DecRef implements sys.BPFObjectRef.DecRef.
func (r *fakeBPFRef) DecRef(gvcontext.Context) {
	r.refs--
	if r.refs == 0 {
		r.dropped++
	}
}

// Kind implements sys.BPFObjectRef.Kind.
func (r *fakeBPFRef) Kind() string {
	return r.kind
}

// pinRef pins ref under name in /fs/bpf. It returns the error of PinBPFObject.
func (e *sysfsEnv) pinRef(name string, ref sys.BPFObjectRef) error {
	return sys.PinBPFObject(e.ctx, e.vfs, e.creds, sys.BPFPinFile{Dir: e.pop("/fs/bpf"), Name: name, Mode: 0o600}, ref)
}

// lookupRef returns the object at path. It requires the access types ats for creds.
func (e *sysfsEnv) lookupRef(creds *auth.Credentials, path string, ats vfs.AccessTypes) (sys.BPFObjectRef, error) {
	return sys.LookupBPFObject(e.ctx, e.vfs, creds, e.pop(path), ats)
}

// TestBPFPinNodeOwnsReference verifies that a pin takes the reference of the caller, that
// the node is a regular file, and that unlink drops the reference.
func TestBPFPinNodeOwnsReference(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("m", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if ref.refs != 1 || ref.dropped != 0 {
		t.Fatalf("after pin: refs = %d, dropped = %d, want 1 and 0", ref.refs, ref.dropped)
	}
	st, err := e.stat("/fs/bpf/m")
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Mode&linux.S_IFMT != linux.S_IFREG || st.Mode&0o7777 != 0o600 || st.Size != 0 {
		t.Errorf("stat: mode %#o, size %d, want a regular file with mode 0600 and size 0", st.Mode, st.Size)
	}
	fd, err := e.vfs.OpenAt(e.ctx, e.creds, e.pop("/fs/bpf/m"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	requireErrno(t, "open of a node", err, linuxerr.EIO)
	if err == nil {
		fd.DecRef(e.ctx)
	}
	requireErrno(t, "unlink without namespace", e.vfs.UnlinkAt(e.base, e.creds, e.pop("/fs/bpf/m")), linuxerr.EINVAL)
	if ref.refs != 1 || ref.dropped != 0 {
		t.Fatalf("refused unlink changed pin: refs = %d, dropped = %d", ref.refs, ref.dropped)
	}
	if err := e.vfs.UnlinkAt(e.ctx, e.creds, e.pop("/fs/bpf/m")); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if ref.refs != 0 || ref.dropped != 1 {
		t.Errorf("after unlink: refs = %d, dropped = %d, want 0 and 1", ref.refs, ref.dropped)
	}
}

// TestBPFPinRefusedKeepsReference verifies the refusals of a pin. The caller keeps its
// reference after each refusal.
func TestBPFPinRefusedKeepsReference(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "prog", refs: 1}
	requireErrno(t, "pin with a dot in the name", e.pinRef("a.b", ref), linuxerr.EPERM)
	requireErrno(t, "pin outside bpffs", sys.PinBPFObject(e.ctx, e.vfs, e.creds, sys.BPFPinFile{Dir: e.pop("/fs"), Name: "x", Mode: 0o600}, ref), linuxerr.EPERM)
	if err := e.pinRef("m", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	requireErrno(t, "pin over an existing name", e.pinRef("m", ref), linuxerr.EEXIST)
	if ref.refs != 1 || ref.dropped != 0 {
		t.Errorf("after refusals: refs = %d, dropped = %d, want 1 and 0", ref.refs, ref.dropped)
	}
}

// TestBPFPinLookupRules verifies the reference that a lookup returns, and its refusals.
func TestBPFPinLookupRules(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("m", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	got, err := e.lookupRef(e.creds, "/fs/bpf/m", vfs.MayRead|vfs.MayWrite)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if got != sys.BPFObjectRef(ref) || ref.refs != 2 || got.Kind() != "map" {
		t.Fatalf("lookup: refs = %d, kind = %q, want the pinned object with 2 references", ref.refs, got.Kind())
	}
	got.DecRef(e.ctx)
	if ref.refs != 1 {
		t.Errorf("after drop of the lookup reference: refs = %d, want 1", ref.refs)
	}

	user := auth.NewUserCredentials(auth.KUID(1000), auth.KGID(1000), nil, nil, e.creds.UserNamespace)
	_, err = e.lookupRef(user, "/fs/bpf/m", vfs.MayRead)
	requireErrno(t, "lookup without the file permission", err, linuxerr.EACCES)
	_, err = e.lookupRef(e.creds, "/fs/bpf/none", vfs.MayRead)
	requireErrno(t, "lookup of a missing name", err, linuxerr.ENOENT)
	_, err = e.lookupRef(e.creds, "/fs/bpf", vfs.MayRead)
	requireErrno(t, "lookup of a directory", err, linuxerr.EINVAL)
}

// TestBPFPinRenameAndLinkCounts verifies that a rename replaces a node and drops its
// object. It also verifies that a hard link keeps the object until its last name goes.
func TestBPFPinRenameAndLinkCounts(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	a := &fakeBPFRef{kind: "map", refs: 1}
	b := &fakeBPFRef{kind: "prog", refs: 1}
	if err := e.pinRef("a", a); err != nil {
		t.Fatalf("pin a: %v", err)
	}
	if err := e.pinRef("b", b); err != nil {
		t.Fatalf("pin b: %v", err)
	}
	rename := func(oldPath, newPath string, flags uint32) error {
		return e.vfs.RenameAt(e.ctx, e.creds, e.pop(oldPath), e.pop(newPath), &vfs.RenameOptions{Flags: flags})
	}
	requireErrno(t, "rename without replace onto b", rename("/fs/bpf/a", "/fs/bpf/b", linux.RENAME_NOREPLACE), linuxerr.EEXIST)
	if err := rename("/fs/bpf/a", "/fs/bpf/c", 0); err != nil {
		t.Fatalf("rename a to c: %v", err)
	}
	if err := rename("/fs/bpf/c", "/fs/bpf/b", 0); err != nil {
		t.Fatalf("rename c over b: %v", err)
	}
	if b.dropped != 1 || a.dropped != 0 {
		t.Errorf("after replace: b dropped %d times, a dropped %d times, want 1 and 0", b.dropped, a.dropped)
	}

	if err := e.vfs.LinkAt(e.ctx, e.creds, e.pop("/fs/bpf/b"), e.pop("/fs/bpf/l")); err != nil {
		t.Fatalf("link: %v", err)
	}
	if st, err := e.stat("/fs/bpf/l"); err != nil || st.Nlink != 2 {
		t.Errorf("stat of the link: nlink = %d, err = %v, want 2", st.Nlink, err)
	}
	if err := e.vfs.UnlinkAt(e.ctx, e.creds, e.pop("/fs/bpf/b")); err != nil {
		t.Fatalf("unlink b: %v", err)
	}
	if a.dropped != 0 {
		t.Fatalf("after unlink of one name: a dropped %d times, want 0", a.dropped)
	}
	if err := e.vfs.UnlinkAt(e.ctx, e.creds, e.pop("/fs/bpf/l")); err != nil {
		t.Fatalf("unlink l: %v", err)
	}
	if a.dropped != 1 {
		t.Errorf("after unlink of the last name: a dropped %d times, want 1", a.dropped)
	}
}
