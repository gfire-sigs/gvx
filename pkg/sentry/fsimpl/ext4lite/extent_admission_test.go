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
	"bytes"
	"errors"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// makeAdmissionTree allocates long physical runs but maps them at alternate
// logical blocks, producing a large tree without writing any file data.
func makeAdmissionTree(t *testing.T, n *node, leaves int) {
	t.Helper()
	v := n.v
	func() {
		v.gate.enterOp()
		defer v.gate.exitOp()
		if err := n.truncate(2 * blockSize); err != nil {
			t.Fatal(err)
		}
		list := make([]extent, 0, leaves*leafExtents)
		for len(list) < cap(list) {
			blk, count, err := v.allocBlocksPolicy(0, uint32(cap(list)-len(list)), allocGrowHeld)
			if err != nil {
				t.Fatal(err)
			}
			for j := range count {
				list = append(list, extent{lblk: uint32(2 * len(list)), pblk: blk + uint64(j), n: 1, uninit: true})
			}
		}
		setRuns(t, n, list)
	}()
	mustSync(t, v)
}

type pauseExtentDataWrite struct {
	hostFile
	block  uint64
	start  chan struct{}
	resume chan struct{}
}

func (f *pauseExtentDataWrite) WriteAt(p []byte, off int64) (int, error) {
	if off == int64(f.block)*blockSize {
		close(f.start)
		<-f.resume
	}
	return f.hostFile.WriteAt(p, off)
}

func TestExtentAdmissionConcurrentGrowWriters(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	a := createChild(t, v, root, "a", modeRegular|0o600)
	makeAdmissionTree(t, a, 10)
	b := createChild(t, v, root, "b", modeRegular|0o600)
	makeAdmissionTree(t, b, 10)

	// Shorten only the admission budget while no log writes are in progress.
	// Each tree fits separately, but both do not fit in a single transaction.
	first := v.j.super.first
	v.j.super.first = v.j.super.maxlen - 28
	host := v.hf
	paused := &pauseExtentDataWrite{hostFile: host, block: a.exts[0].pblk, start: make(chan struct{}), resume: make(chan struct{})}
	v.hf = paused
	data := pattern(7, blockSize)
	write := func(n *node) (int, error) {
		v.gate.enterOp()
		defer v.gate.exitOp()
		return n.writeAtPolicy(data, 0, allocGrowHeld)
	}
	aDone := make(chan error, 1)
	go func() {
		_, err := write(a)
		aDone <- err
	}()
	select {
	case <-paused.start:
	case err := <-aDone:
		t.Fatalf("first writer did not reach file data: %v", err)
	}
	// A has not yet installed its tree or marked the inode dirty. B must
	// still see A's reservation even though it uses the grow policy.
	n, err := write(b)
	close(paused.resume)
	if aErr := <-aDone; aErr != nil {
		t.Errorf("first writer: %v", aErr)
	}
	v.hf, v.j.super.first = host, first
	if n != 0 || err != errTreeBudget {
		t.Fatalf("concurrent second write = (%d, %v), want (0, errTreeBudget)", n, err)
	}
	var got [blockSize]byte
	if _, err := b.readAt(got[:], 0); err != nil || !isZero(got[:]) {
		t.Fatalf("rejected write changed the second file: read error %v", err)
	}
	mustSync(t, v)
	if n, err := write(b); n != len(data) || err != nil {
		t.Fatalf("second write after sync = (%d, %v)", n, err)
	}
	mustSync(t, v)
}

func TestExtentAdmissionWaitsForMappedOverwrite(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	large := createChild(t, v, root, "large", modeRegular|0o600)
	makeAdmissionTree(t, large, maxDirtyTree)
	mapped := createChild(t, v, root, "mapped", modeRegular|0o600)
	data := pattern(6, blockSize)
	writeAll(t, mapped, 0, data)
	mustSync(t, v)
	paused := &pauseExtentDataWrite{
		hostFile: v.hf, block: mapped.exts[0].pblk,
		start: make(chan struct{}), resume: make(chan struct{}),
	}
	v.hf = paused
	done := make(chan error, 1)
	go func() {
		_, err := mapped.writeBackAt(pattern(1, blockSize), 0)
		done <- err
	}()
	select {
	case <-paused.start:
	case err := <-done:
		t.Fatalf("mapped overwrite did not reach host: %v", err)
	}
	w, err := large.writeAtPolicy(data, blockSize, allocGrowHeld)
	close(paused.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	v.hf = paused.hostFile
	if w != 0 || err != errTreeBudget {
		t.Fatalf("large write during mapped overwrite = (%d, %v), want retry", w, err)
	}
	mustSync(t, v)
	writeAll(t, large, blockSize, data)
	mustSync(t, v)
}

func TestExtentAdmissionIncludesExternalXattrs(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	file := createChild(t, v, root, "large", modeRegular|0o600)
	makeAdmissionTree(t, file, 960)
	var others []*node
	for i := range 40 {
		others = append(others, createChild(t, v, root, fmt.Sprintf("x%d", i), modeRegular|0o600))
	}
	mustSync(t, v)
	for i, n := range others {
		if err := n.setXattr("user.large", pattern(byte(i), 1000), false, false); err != nil {
			t.Fatal(err)
		}
	}
	data := pattern(4, blockSize)
	if _, err := file.writeAtPolicy(data, blockSize, allocGrowHeld); err != errTreeBudget {
		t.Fatalf("tree admitted alongside dirty xattrs: %v", err)
	}
	mustSync(t, v)
	writeAll(t, file, blockSize, data)
	mustSync(t, v)
}

func TestExtentAdmissionDuringFailedAtimeFlush(t *testing.T) {
	f := newHeldSyncFile()
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	file := createChild(t, v, root, "large", modeRegular|0o600)
	makeAdmissionTree(t, file, 1000)
	nodes := spacedMetadataNodes(t, v, root)
	mustSync(t, v)
	for _, n := range nodes {
		n.touchAtime(tstamp{sec: 200})
	}
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync {
			return errAuInjected
		}
		return nil
	}
	f.armed.Store(true)
	done := make(chan error, 1)
	go func() { done <- v.sync() }()
	select {
	case <-f.entered:
	case err := <-done:
		t.Fatalf("flush ended before host sync: %v", err)
	}
	data := pattern(5, blockSize)
	_, writeErr := file.writeAtPolicy(data, blockSize, allocGrowHeld)
	close(f.release)
	if err := <-done; !errors.Is(err, errAuInjected) {
		t.Fatalf("sync = %v, want injected failure", err)
	}
	f.fail = nil
	if writeErr != errTreeBudget {
		t.Fatalf("tree admitted despite in-flight atimes: %v", writeErr)
	}
	mustSync(t, v)
	writeAll(t, file, blockSize, data)
	mustSync(t, v)
}

func TestLastCloseDiscardsUnlinkedRetainedPages(t *testing.T) {
	e := newAuDrv(t).e
	fd := e.mustOpen("/removed", linux.O_CREAT|linux.O_RDWR)
	ino := fd.Impl().(*regularFD).dentry.inode
	e.write(fd, pattern(7, blockSize))
	mp := e.mapFile(fd, blockSize, true)
	mp.store(0, pattern(8, blockSize))
	if err := e.fs.Sync(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.unlink("/removed"); err != nil {
		t.Fatal(err)
	}
	mp.store(0, pattern(9, blockSize))
	v := e.fs.v
	mustSync(t, v)
	v.nodeMu.Lock()
	v.reservedTree = maxDirtyTree
	v.nodeMu.Unlock()
	mp.remove()
	v.nodeMu.Lock()
	v.reservedTree = 0
	v.nodeMu.Unlock()
	if !ino.n.retained.Load() {
		t.Fatal("unmap did not retain the blocked write")
	}
	fd.DecRef(e.ctx)
	e.fs.mu.Lock()
	e.fs.pruneLocked(e.ctx, e.fs.root)
	_, cached := e.fs.inodes[ino.ino]
	e.fs.unlock(e.ctx)
	if cached || ino.n.retained.Load() {
		t.Fatal("unlinked file still pins dirty pages after final close")
	}
}

func TestExtentAdmissionNestedMappedPunch(t *testing.T) {
	e := newAuDrv(t).e
	fd := e.mustOpen("/mapped", linux.O_CREAT|linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	n := fd.Impl().(*regularFD).dentry.inode.n
	makeAdmissionTree(t, n, maxDirtyTree)
	mp := e.mapFile(fd, 2*blockSize, true)
	defer mp.remove()
	mp.store(blockSize, pattern(9, blockSize))
	if err := fd.Allocate(e.ctx, linux.FALLOC_FL_PUNCH_HOLE|linux.FALLOC_FL_KEEP_SIZE, blockSize, blockSize); err != nil {
		t.Fatal(err)
	}
	if !isZero(mp.read(blockSize, 2*blockSize)) {
		t.Fatal("punched mapping still contains data")
	}
}

func TestMappedInodeOnlyWritebackIsBounded(t *testing.T) {
	e := newAuDrv(t).e
	files := make([]*node, 0, maxDirtyNodes+1)
	for i := range cap(files) {
		name := fmt.Sprintf("mapped%d", i)
		e.writeFile(name, pattern(1, blockSize))
		files = append(files, e.nodeOf(name))
	}
	mustSync(t, e.fs.v)
	data := pattern(3, blockSize)
	for i, n := range files {
		w, err := n.writeBackAt(data, 0)
		if i == maxDirtyNodes {
			if w != 0 || err != errTreeBudget {
				t.Fatalf("over-budget write = (%d, %v)", w, err)
			}
			mustSync(t, e.fs.v)
			w, err = n.writeBackAt(data, 0)
		}
		if w != blockSize || err != nil {
			t.Fatalf("inode %d: write = (%d, %v)", i, w, err)
		}
	}
	mustSync(t, e.fs.v)
}

func TestMappedBudgetAndReadErrorKeepDirtyPages(t *testing.T) {
	e := newAuDrv(t).e
	fd := e.mustOpen("/mixed", linux.O_CREAT|linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	ino := fd.Impl().(*regularFD).dentry.inode
	v := e.fs.v
	e.write(fd, pattern(2, 2*chunkSize))
	mustSync(t, v)
	mp := e.mapFile(fd, 2*chunkSize, true)
	want := pattern(7, 2*chunkSize)
	mp.store(0, want)
	// The comparison read fails on the first chunk. Another writer's
	// reservation prevents the second chunk reaching the data write.
	host := v.hf
	v.hf = failExtentRead{host, ino.n.exts[0].pblk}
	v.nodeMu.Lock()
	v.reservedTree = maxDirtyTree
	v.nodeMu.Unlock()
	mp.remove()
	v.nodeMu.Lock()
	v.reservedTree = 0
	v.nodeMu.Unlock()
	v.hf = host
	if err := fd.OnClose(e.ctx); !linuxerr.Equals(linuxerr.EIO, err) {
		t.Fatalf("deferred writeback error = %v, want EIO", err)
	}
	if err := fd.Sync(e.ctx); err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "retried dirty pages", readAll(t, ino.n), want)
}

func TestCheckpointDefersMappedJournalPressure(t *testing.T) {
	e := newAuDrv(t).e
	var mappings []*mapping
	for i := range maxDirtyNodes + 1 {
		fd := e.mustOpen(fmt.Sprintf("/map%d", i), linux.O_CREAT|linux.O_RDWR)
		e.write(fd, pattern(1, blockSize))
		mp := e.mapFile(fd, blockSize, true)
		fd.DecRef(e.ctx)
		mappings = append(mappings, mp)
		t.Cleanup(mp.remove)
	}
	mustSync(t, e.fs.v)
	want := pattern(2, blockSize)
	for _, mp := range mappings {
		mp.store(0, want)
		if err := mp.m.InvalidateUnsavable(e.ctx); err != nil {
			t.Fatalf("invalidate mapped data before save: %v", err)
		}
	}
	if err := e.fs.flushMappedForSave(); err != nil {
		t.Fatal(err)
	}
	mustSync(t, e.fs.v)
	for i := range mappings {
		n := e.nodeOf(fmt.Sprintf("/map%d", i))
		wantBytes(t, "checkpoint data", readAll(t, n), want)
		e.fs.v.putNode(n)
	}
}

func TestFailedMkdirDoesNotPublishAnOrphan(t *testing.T) {
	e := newAuDrvCapped(t, tierNative, MinVolumeBytes).e
	v := e.fs.v
	fill := e.mustOpen("/fill", linux.O_CREAT|linux.O_RDWR)
	defer fill.DecRef(e.ctx)
	if err := fill.Allocate(e.ctx, 0, 0, e.freeBlocks()*blockSize); err != nil {
		t.Fatal(err)
	}
	mustSync(t, v)
	// One slot is the root directory. The failed mkdir reaches the
	// deferred orphan threshold while building its first directory block.
	for i := range v.orphanBatchLimit() - 2 {
		fd := e.mustOpen(fmt.Sprintf("/f%d", i), linux.O_CREAT|linux.O_RDWR)
		fd.DecRef(e.ctx)
	}
	free := v.statfs().ffree
	if err := e.mkdir("/failed"); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Fatalf("mkdir = %v, want ENOSPC", err)
	}
	if got := v.statfs().ffree; got != free {
		t.Fatalf("failed mkdir left %d free inodes, want %d", got, free)
	}
	mustSync(t, v)
	if v.orphanHead != 0 {
		t.Fatal("failed mkdir left an unparseable orphan")
	}
}

func TestExtentAdmissionRetainsLastUnmap(t *testing.T) {
	e := newAuDrv(t).e
	largeFD := e.mustOpen("/large", linux.O_CREAT|linux.O_RDWR)
	defer largeFD.DecRef(e.ctx)
	large := largeFD.Impl().(*regularFD).dentry.inode.n
	makeAdmissionTree(t, large, 1000)
	smallFD := e.mustOpen("/small", linux.O_CREAT|linux.O_RDWR)
	small := smallFD.Impl().(*regularFD).dentry.inode.n
	makeAdmissionTree(t, small, 30)

	mp := e.mapFile(smallFD, 2*blockSize, true)
	want := pattern(9, blockSize)
	mp.store(blockSize, want)
	// Inserting a hole's mapping before the second extent shifts every
	// later leaf of the large tree. The last unmap cannot add another tree.
	e.pwrite(largeFD, pattern(3, blockSize), blockSize)
	mp.remove()
	var got [blockSize]byte
	if _, err := small.readAt(got[:], blockSize); err != nil || !isZero(got[:]) {
		t.Errorf("last unmap wrote despite a full tree budget: read error %v", err)
	}
	if err := smallFD.OnClose(e.ctx); err != nil {
		t.Errorf("close reported transient journal pressure: %v", err)
	}
	smallFD.DecRef(e.ctx)
	// Even when the inode loses its last dentry, a volume sync must find
	// and write the pages retained by unmap once it commits the large tree.
	e.fs.lock(e.ctx)
	e.fs.pruneLocked(e.ctx, e.fs.root)
	e.fs.unlock(e.ctx)
	if err := e.fs.Sync(e.ctx); err != nil {
		t.Fatal(err)
	}
	smallFD = e.mustOpen("/small", linux.O_RDONLY)
	defer smallFD.DecRef(e.ctx)
	if p := e.readAll(smallFD); len(p) != 2*blockSize || !bytes.Equal(p[blockSize:], want) {
		t.Fatalf("mapped bytes lost after last unmap, eviction and sync (file size %d)", len(p))
	}
}

func TestExtentAdmissionRejectsOversizedRewriteBeforeData(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n := createChild(t, v, mustRoot(t, v), "file", modeRegular|0o600)
	makeAdmissionTree(t, n, 10)
	old := pattern(1, blockSize)
	writeAll(t, n, 0, old)
	mustSync(t, v)

	first := v.j.super.first
	v.j.super.first = v.j.super.maxlen - 16
	defer func() { v.j.super.first = first }()
	if wrote, err := n.writeAtPolicy(pattern(2, 2*blockSize), 0, allocGrowHeld); wrote != 0 || err != linuxerr.ENOSPC {
		t.Fatalf("oversized rewrite = (%d, %v), want (0, ENOSPC)", wrote, err)
	}
	var got [2 * blockSize]byte
	if _, err := n.readAt(got[:], 0); err != nil || !bytes.Equal(got[:blockSize], old) || !isZero(got[blockSize:]) {
		t.Fatalf("rejected rewrite changed existing data or mapped the hole: read error %v", err)
	}
	// Data-only writes and a truncate that removes the large tree do not
	// need to journal a new tree of the old size.
	writeAll(t, n, 0, pattern(3, blockSize))
	if err := n.truncate(0); err != nil {
		t.Fatalf("truncate of oversized tree: %v", err)
	}
	v.j.super.first = first
	mustSync(t, v)
}
