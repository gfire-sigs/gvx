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
	"fmt"
	"iter"
	"math/rand/v2"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// setRuns gives the node the extents and counts their blocks.
func setRuns(t *testing.T, n *node, list []extent) {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.inline, n.flags = nil, n.flags&^flagInlineData|flagExtents
	for _, e := range list {
		n.nblocks += uint64(e.n)
	}
	if err := n.setExtentsLocked(list); err != nil {
		t.Fatal(err)
	}
}

// crashImages returns images that a crash can leave in the window: one at each
// host flush, and for each epoch images that lack some of its writes. One of them has
// only the last write of the epoch, which shows a missing flush before it.
func crashImages(w auWindow, rng *rand.Rand, samples int) iter.Seq2[int, *auPages] {
	return func(yield func(int, *auPages) bool) {
		// Retain one durable prefix, not an image per fault point. Each
		// consumer may remount and mutate the image it receives.
		base := w.base
		i := 0
		for _, ep := range w.epochs() {
			epoch := auWindow{base: base, ops: w.ops[ep[0]:ep[1]]}
			n := len(epoch.ops)
			base = epoch.prefix(n)
			if !yield(i, base.clone()) {
				return
			}
			i++
			if n < 2 {
				continue
			}
			if !yield(i, epoch.prefix(1+rng.IntN(n-1))) {
				return
			}
			last := epoch.base.clone()
			epoch.ops[n-1].apply(last)
			if !yield(i+1, last) {
				return
			}
			i += 2
			for s := range samples {
				if !yield(i, epoch.powerLoss(0, n, rng, [2]float64{0.5, 0.95}[s%2], s%2 == 0)) {
					return
				}
				i++
			}
		}
	}
}

// TestThrottleCountsExtentBlocks changes fragmented files one after another, as
// guest operations do. The throttle must flush before the extent blocks fill
// the journal.
func TestThrottleCountsExtentBlocks(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	const files, extents = 40, 340 * 30
	nodes := make([]*node, files)
	for i := range nodes {
		nodes[i] = createChild(t, v, root, fmt.Sprintf("f%d", i), modeRegular|0o644)
		list := make([]extent, 0, extents)
		for e := range uint32(extents) {
			blk, _, err := v.allocBlocksPolicy(0, 1, allocGrowHeld)
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, extent{lblk: 2 * e, n: 1, pblk: blk, uninit: true})
		}
		setRuns(t, nodes[i], list)
		mustSync(t, v)
	}
	for i, n := range nodes {
		if err := v.throttle(); err != nil {
			t.Fatalf("throttle before file %d: %v", i, err)
		}
		// The new extent moves every later one, so each extent block changes.
		writeAll(t, n, blockSize, pattern(byte(i), blockSize))
	}
	mustSync(t, v)
	res, err := auRecover(t, f.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK() {
		t.Errorf("%.600s", res.String())
	}
}

// TestCrashDuringOrphanCleanup leaves many unlinked open files behind and
// crashes again at each flush of the mount that removes them.
func TestCrashDuringOrphanCleanup(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	writeAll(t, createChild(t, v, root, "keep", modeRegular|0o644), 0, pattern(1, 9000))
	// Each orphan lies in another block of the inode table, so that one flush
	// cannot hold all of them.
	dir := createChild(t, v, root, "dir", modeDir|0o755)
	for i := range 1100 * inodesPerBlock {
		name := fmt.Sprintf("f%d", i)
		n := createChild(t, v, dir, name, modeRegular|0o644)
		if i%inodesPerBlock == 0 {
			writeAll(t, n, 0, pattern(byte(i), blockSize))
			unlinkKeepRef(t, dir, name, n)
		}
		if v.flushDue() {
			mustSync(t, v)
		}
	}
	mustSync(t, v)
	f2 := newAuFile(f.snapshot())
	_, end := f2.beginWindow()
	if _, err := mountHostFile(f2, VolumeOptions{}); err != nil {
		t.Fatal(err)
	}
	images := crashImages(end(), auSeed(t.Name()), 3)
	files := 1100*(inodesPerBlock-1) + 3
	for i, img := range images {
		if i%4 != 0 {
			continue
		}
		res, err := auRecover(t, img)
		if err != nil {
			t.Fatalf("crash %d: %v", i, err)
		}
		if !res.OK() || len(res.Tree) != files {
			t.Errorf("crash %d: %d objects, want %d: %.600s", i, len(res.Tree), files, res.String())
		}
	}
}

// TestFailedCompactionIsNotClean fails every commit of an unmount. The volume
// must keep the mark that makes the next mount recover it.
func TestFailedCompactionIsNotClean(t *testing.T) {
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
	super, _ := v.j.physBlock(0)
	f.failWrite = func(off int64, _ int) error {
		if blk := uint64(off / blockSize); blk != super && v.j.holds(blk) {
			return errAuInjected
		}
		return nil
	}
	if err := v.close(); err == nil {
		t.Fatal("the unmount did not report the failed commit")
	}
	var sb [superSize]byte
	f.cur.readAt(sb[:], superOffset)
	if le.Uint32(sb[sbFeatureIncompat:])&incompatRecover == 0 {
		t.Error("the volume is marked as clean")
	}
}

// fragmentedFile makes a file whose extents fill the given number of blocks.
func fragmentedFile(t *testing.T, v *volume, root *node, name string, leaves uint32) *node {
	t.Helper()
	n := createChild(t, v, root, name, modeRegular|0o644)
	list := make([]extent, 0, leaves*leafExtents)
	for e := range leaves * leafExtents {
		blk, _, err := v.allocBlocksPolicy(0, 1, allocGrowHeld)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, extent{lblk: 2 * e, n: 1, pblk: blk, uninit: true})
	}
	setRuns(t, n, list)
	mustSync(t, v)
	return n
}

func TestSingleLargeTreeFlushesBeforeSmallWrite(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	a := fragmentedFile(t, v, root, "large", 1000)
	b := fragmentedFile(t, v, root, "small", 30)
	writeAll(t, a, blockSize, pattern(1, blockSize))
	if err := v.throttle(); err != nil {
		t.Fatal(err)
	}
	writeAll(t, b, blockSize, pattern(2, blockSize))
	mustSync(t, v)
}

type failExtentRead struct {
	hostFile
	block uint64
}

func (f failExtentRead) ReadAt(p []byte, off int64) (int, error) {
	if off == int64(f.block)*blockSize {
		return 0, errAuInjected
	}
	return f.hostFile.ReadAt(p, off)
}

func TestLeakRecoveryRetriesExtentRead(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n := fragmentedFile(t, v, mustRoot(t, v), "file", 1)
	leaf := n.leaves[0].blk
	v.putNode(n)
	if err := v.close(); err != nil {
		t.Fatal(err)
	}
	// Simulate an extra allocation bit left by a staged flush.
	img := f.snapshot()
	var buf [blockSize]byte
	off := int64(blockBitmapBlock(0)) * blockSize
	img.readAt(buf[:], off)
	var bits bitmap
	bits.decode(buf[:])
	free := bits.firstFree(0, nil)
	if free >= blocksPerGroup {
		t.Fatal("missing spare block")
	}
	bits.set(free)
	bits.encode(buf[:])
	img.writeAt(buf[:], off)
	if _, err := mountHostFile(failExtentRead{newAuFile(img), leaf}, VolumeOptions{}); !errors.Is(err, errAuInjected) {
		t.Fatalf("mount with unreadable leaf: got %v, want injected failure", err)
	}
	fallback := newAuFile(img.clone())
	fallback.tier = tierFallback
	recovered, err := mountHostFile(fallback, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fallback.avail = 0
	if _, _, err := recovered.allocBlocksPolicy(uint64(free), 1, allocGrowHeld); !errors.Is(err, linuxerr.ENOSPC) {
		t.Fatalf("reallocation without host space = %v, want ENOSPC", err)
	}
	res, err := auRecover(t, img)
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK() || res.Tree["/file"] == nil {
		t.Fatalf("recovery after read failure: %s", res)
	}
}

// TestTwoLargeTreesNeedTwoFlushes changes every extent block of two files that
// fit into the journal only one at a time.
func TestTwoLargeTreesNeedTwoFlushes(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	a := fragmentedFile(t, v, root, "a", 500)
	b := fragmentedFile(t, v, root, "b", 600)
	writeAll(t, a, blockSize, pattern(1, blockSize))
	if err := v.throttle(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.writeAtPolicy(pattern(2, blockSize), blockSize, allocReuseHeld); !errors.Is(err, errTreeBudget) {
		t.Fatalf("the write to the second file returned %v, want errTreeBudget", err)
	}
	mustSync(t, v)
	writeAll(t, b, blockSize, pattern(2, blockSize))
	mustSync(t, v)
}
