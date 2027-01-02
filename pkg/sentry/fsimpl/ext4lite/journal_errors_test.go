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

package ext4lite

import (
	"errors"
	"testing"
)

func reserve(t *testing.T, n *node, off, length uint64) {
	t.Helper()
	if err := n.preallocatePolicy(off, length, true, allocGrowHeld); err != nil {
		t.Fatalf("reserve: %v", err)
	}
}

func createLarge(t *testing.T, v *volume, root *node, name string, groups uint64) {
	t.Helper()
	n := createChild(t, v, root, name, modeRegular|0o644)
	reserve(t, n, 0, groups*groupBytes)
	v.putNode(n)
}

func deleteFile(t *testing.T, v *volume, dir *node, name string) {
	t.Helper()
	n := lookupNode(t, v, dir, name)
	unlinkKeepRef(t, dir, name, n)
	v.putNode(n)
}

func mustSync(t *testing.T, v *volume) {
	t.Helper()
	if err := v.sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
}

func TestResumedReleaseCannotOverwriteNewerBitmap(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	blk := blockBitmapBlock(0)
	image := make([]byte, blockSize)
	f.cur.readAt(image, int64(blk)*blockSize)
	v.release = &pendingRelease{plan: &flushPlan{}, images: []blockWrite{{blk, image}}}
	f.failWrite = func(int64, int) error { return errAuInjected }
	if err := v.sync(); !errors.Is(err, errAuInjected) {
		t.Fatalf("interrupted release: %v", err)
	}
	f.failWrite = nil
	n := createChild(t, v, root, "later", modeRegular|0o644)
	want := pattern(17, 9000)
	writeAll(t, n, 0, want)
	v.putNode(n)
	failed := false
	f.failWrite = func(off int64, _ int) error {
		if !failed && off == int64(blk)*blockSize {
			failed = true
			return errAuInjected
		}
		return nil
	}
	mustSync(t, v)
	f.failWrite = nil
	if !failed {
		t.Fatal("release did not attempt the bitmap home write")
	}
	if err := v.resetLog(); err != nil {
		t.Fatal(err)
	}
	res, err := auRecover(t, f.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK() || res.Tree["/later"] == nil {
		t.Fatalf("new allocation lost after log reset: %s", res)
	}
	wantBytes(t, "later", res.Tree["/later"].data, want)
}

func TestJournalRequiresUsableCapacity(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, capacity := range []uint32{1, 2, 3, 15, 16, 17, journalBlocks - 2, journalBlocks - 1} {
		s := v.j.super
		s.first = s.maxlen - capacity
		s.start = s.first
		_, err := decodeJournalSuper(s.encode(), s.maxlen)
		if (err == nil) != (capacity == journalBlocks-1) {
			t.Errorf("journal with %d usable blocks: unexpected error %v", capacity, err)
		}
	}
}

// TestResetLogKeepsFailedHomeWrites fails the home writes of a commit and then
// empties the log. The log was the only durable copy.
func TestResetLogKeepsFailedHomeWrites(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	writeAll(t, createChild(t, v, mustRoot(t, v), "file", modeRegular|0o644), 0, pattern(1, 9000))
	f.failWrite = func(off int64, _ int) error {
		if !v.j.holds(uint64(off / blockSize)) {
			return errAuInjected
		}
		return nil
	}
	mustSync(t, v)
	if err := v.resetLog(); err == nil {
		t.Error("resetLog dropped the log while home writes fail")
	}
	f.failWrite = nil
	if err := v.resetLog(); err != nil {
		t.Fatal(err)
	}
	after, err := mountHostFile(newAuFile(f.snapshot()), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "file", readAll(t, lookupNode(t, after, mustRoot(t, after), "file")), pattern(1, 9000))
}

// TestCommitAfterFailedLogReset fails the flush of a log reset whose write
// reached the disk. A commit after it must survive a crash.
func TestCommitAfterFailedLogReset(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	createChild(t, v, root, "first", modeRegular|0o644)
	mustSync(t, v)
	wrote := false
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync && wrote {
			return errAuInjected
		}
		wrote = wrote || kind == auWrite
		return nil
	}
	if err := v.resetLog(); err == nil {
		t.Fatal("resetLog did not report the failed flush")
	}
	f.fail = nil
	_, end := f.beginWindow()
	writeAll(t, createChild(t, v, root, "second", modeRegular|0o644), 0, pattern(2, 9000))
	mustSync(t, v)
	w := end()
	last := w.epochs()
	img := w.prefix(last[len(last)-1][0]) // The home writes after the last flush are lost.
	after, err := mountHostFile(newAuFile(img), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "second", readAll(t, lookupNode(t, after, mustRoot(t, after), "second")), pattern(2, 9000))
}

// TestHostFailureDuringUnmount fails one host call of an unmount that moves
// blocks. The volume must keep its content and mount again.
func TestHostFailureDuringUnmount(t *testing.T) {
	run := func(at int) (calls int) {
		f := newAuFile(nil)
		v, err := mountHostFile(f, VolumeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		root := mustRoot(t, v)
		createLarge(t, v, root, "gap", 4)
		writeAll(t, createChild(t, v, root, "moves", modeRegular|0o644), 0, pattern(1, 90_000))
		mustSync(t, v)
		deleteFile(t, v, root, "gap")
		mustSync(t, v)
		f.fail = func(_ auOpKind, idx int) error {
			if idx == at {
				return errAuInjected
			}
			return nil
		}
		_ = v.close()
		f.fail = nil
		res, err := auRecover(t, f.cur)
		if err != nil {
			t.Fatalf("failure at call %d: %v", at, err)
		}
		if e := res.Tree["/moves"]; !res.OK() || e == nil || string(e.data) != string(pattern(1, 90_000)) {
			t.Errorf("failure at call %d: file present %v, %.600s", at, e != nil, res.String())
		}
		return f.nCalls
	}
	for at := range run(-1) {
		run(at)
	}
}
