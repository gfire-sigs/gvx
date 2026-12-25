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

// TestBPFPinUnmountDropsReferenceOnce verifies that unmount of a bpffs drops the
// reference of each pinned object exactly once. The unmounted names are gone.
func TestBPFPinUnmountDropsReferenceOnce(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("kept", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if err := e.vfs.UmountAt(e.ctx, e.creds, e.pop("/fs/bpf"), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("unmount: %v", err)
	}
	if ref.refs != 0 || ref.dropped != 1 {
		t.Errorf("after unmount: refs = %d, dropped = %d, want 0 and 1", ref.refs, ref.dropped)
	}
	_, err := e.stat("/fs/bpf/kept")
	requireErrno(t, "stat of the pin after unmount", err, linuxerr.ENOENT)
}

// TestBPFPinNodeKeepsDentry verifies that the dentry of a pinned node stays cached when
// no path holds it. The cache must not evict the node, so Keep reports true.
func TestBPFPinNodeKeepsDentry(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("kp", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	vd, inode := e.dentryAt("/fs/bpf/kp")
	if !inode.Keep() {
		t.Errorf("Keep() of a pinned node = false, want true")
	}
	vd.DecRef(e.ctx)
}

// TestBPFPinNodeDecRefBelowZeroPanics verifies that DecRef panics when the count of a
// node goes below zero, as kernfs does. The panic comes before the drop of the object,
// so the object is dropped once.
func TestBPFPinNodeDecRefBelowZeroPanics(t *testing.T) {
	e := newSysfsEnv(t)
	if err := e.mountBPF("/fs/bpf"); err != nil {
		t.Fatalf("mount bpffs: %v", err)
	}
	ref := &fakeBPFRef{kind: "map", refs: 1}
	if err := e.pinRef("neg", ref); err != nil {
		t.Fatalf("pin: %v", err)
	}
	vd, inode := e.dentryAt("/fs/bpf/neg")
	e.unlinkAt("/fs/bpf/neg")
	vd.DecRef(e.ctx)
	if ref.dropped != 1 {
		t.Fatalf("after the last dentry went: dropped = %d, want 1", ref.dropped)
	}
	if p := recovered(func() { inode.DecRef(e.ctx) }); p == nil {
		t.Errorf("DecRef of a node with no references did not panic")
	}
	if ref.refs != 0 || ref.dropped != 1 {
		t.Errorf("after the panicking DecRef: refs = %d, dropped = %d, want 0 and 1", ref.refs, ref.dropped)
	}
}
