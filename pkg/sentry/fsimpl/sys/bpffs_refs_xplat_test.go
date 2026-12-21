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
	"time"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// tryIncRefTimeout bounds one call of TryIncRef. A loop that never returns would
// otherwise hang the test binary.
const tryIncRefTimeout = 5 * time.Second

// dentryAt returns a dentry reference to the bpffs file at path, and the inode of
// the file. The caller drops the dentry reference with vd.DecRef.
func (e *sysfsEnv) dentryAt(path string) (vfs.VirtualDentry, kernfs.Inode) {
	e.t.Helper()
	vd, err := e.vfs.GetDentryAt(e.ctx, e.creds, e.pop(path), &vfs.GetDentryOptions{})
	if err != nil {
		e.t.Fatalf("lookup %s: %v", path, err)
	}
	kd, ok := vd.Dentry().Impl().(*kernfs.Dentry)
	if !ok {
		vd.DecRef(e.ctx)
		e.t.Fatalf("lookup %s: the dentry is not a kernfs dentry", path)
	}
	return vd, kd.Inode()
}

// unlinkAt removes the name at path. It fails the test on error.
func (e *sysfsEnv) unlinkAt(path string) {
	e.t.Helper()
	if err := e.vfs.UnlinkAt(e.ctx, e.creds, e.pop(path)); err != nil {
		e.t.Fatalf("unlink %s: %v", path, err)
	}
}

// recovered calls f and returns the value that f panics with. It returns nil when f
// returns normally.
func recovered(f func()) (p any) {
	defer func() {
		p = recover()
	}()
	f()
	return nil
}

// tryIncRef calls TryIncRef on inode. It fails the test when the call does not return
// within tryIncRefTimeout.
func tryIncRef(t *testing.T, inode kernfs.Inode) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		done <- inode.TryIncRef()
	}()
	select {
	case ok := <-done:
		return ok
	case <-time.After(tryIncRefTimeout):
		t.Fatalf("TryIncRef did not return within %v", tryIncRefTimeout)
		return false
	}
}

// TestBPFPinIncRefPanicsWithoutReferences verifies that IncRef panics on a node whose
// count is zero. The count reaches zero when the last dentry of the node goes. IncRef
// on a live node adds a reference without a panic.
func TestBPFPinIncRefPanicsWithoutReferences(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("dead", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	vd, inode := e.dentryAt("/fs/bpf/dead")
	if p := recovered(inode.IncRef); p != nil {
		t.Fatalf("IncRef of a live node panicked: %v", p)
	}
	inode.DecRef(e.ctx)

	e.unlinkAt("/fs/bpf/dead")
	vd.DecRef(e.ctx)
	if ref.dropped != 1 {
		t.Fatalf("after the last dentry went: dropped = %d, want 1", ref.dropped)
	}
	if p := recovered(inode.IncRef); p == nil {
		t.Errorf("IncRef of a node with no references did not panic")
	}
}

// TestBPFPinTryIncRefOfLiveNode verifies that TryIncRef succeeds on a live node and adds
// one reference. The added reference keeps the object until the last drop.
func TestBPFPinTryIncRefOfLiveNode(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("live", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	vd, inode := e.dentryAt("/fs/bpf/live")
	if !tryIncRef(t, inode) {
		t.Fatalf("TryIncRef of a live node = false, want true")
	}

	e.unlinkAt("/fs/bpf/live")
	vd.DecRef(e.ctx)
	if ref.dropped != 0 {
		t.Fatalf("after the dentry went: dropped = %d, want 0 while TryIncRef holds a reference", ref.dropped)
	}
	inode.DecRef(e.ctx)
	if ref.dropped != 1 {
		t.Errorf("after the last reference went: dropped = %d, want 1", ref.dropped)
	}
}

// TestBPFPinTryIncRefOfDeadNodeFails verifies that TryIncRef fails on a node whose count
// reached zero.
func TestBPFPinTryIncRefOfDeadNodeFails(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("gone", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	vd, inode := e.dentryAt("/fs/bpf/gone")
	e.unlinkAt("/fs/bpf/gone")
	vd.DecRef(e.ctx)
	if ref.dropped != 1 {
		t.Fatalf("after the last dentry went: dropped = %d, want 1", ref.dropped)
	}
	if tryIncRef(t, inode) {
		t.Errorf("TryIncRef of a node with no references = true, want false")
	}
}

// TestBPFPinUnlinkDropsOneLink verifies that unlink of one name of a file with two names
// leaves the file with one link. The object stays until the last name goes.
func TestBPFPinUnlinkDropsOneLink(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("x", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if err := e.vfs.LinkAt(e.ctx, e.creds, e.pop("/fs/bpf/x"), e.pop("/fs/bpf/y")); err != nil {
		t.Fatalf("link: %v", err)
	}
	for _, path := range []string{"/fs/bpf/x", "/fs/bpf/y"} {
		if st, err := e.stat(path); err != nil || st.Nlink != 2 {
			t.Fatalf("stat %s after link: nlink = %d, err = %v, want 2", path, st.Nlink, err)
		}
	}

	e.unlinkAt("/fs/bpf/x")
	st, err := e.stat("/fs/bpf/y")
	if err != nil {
		t.Fatalf("stat /fs/bpf/y after unlink of x: %v", err)
	}
	if st.Nlink != 1 {
		t.Errorf("link count of y after unlink of x = %d, want 1", st.Nlink)
	}
	if ref.dropped != 0 {
		t.Fatalf("after unlink of one name: dropped = %d, want 0", ref.dropped)
	}
	e.unlinkAt("/fs/bpf/y")
	if ref.dropped != 1 {
		t.Errorf("after unlink of the last name: dropped = %d, want 1", ref.dropped)
	}
}
