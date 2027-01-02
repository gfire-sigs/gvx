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
	"math/rand/v2"
	"testing"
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

// crashImages returns functions that make the images a crash can leave in the
// window: one at each host flush, and for each epoch images that lack some of its
// writes. One of them has only the last write of the epoch, which shows a missing
// flush before it. An image of a large volume needs much memory, so the caller
// makes one at a time.
func crashImages(w auWindow, rng *rand.Rand, samples int) []func() *auPages {
	var out []func() *auPages
	for _, ep := range w.epochs() {
		lo, hi := ep[0], ep[1]
		out = append(out, func() *auPages { return w.prefix(hi) })
		if hi-lo < 2 {
			continue
		}
		mid := lo + 1 + rng.IntN(hi-lo-1)
		out = append(out, func() *auPages { return w.prefix(mid) }, func() *auPages {
			last := w.prefix(lo)
			w.ops[hi-1].apply(last)
			return last
		})
		for s := range samples {
			seed := rng.Uint64()
			out = append(out, func() *auPages {
				return w.powerLoss(lo, hi, rand.New(rand.NewPCG(seed, 0)), []float64{0.5, 0.95}[s%2], s%2 == 0)
			})
		}
	}
	return out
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
	for i, image := range images {
		if i%4 != 0 {
			continue
		}
		res, err := auRecover(t, image())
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
	if _, err := b.writeAtPolicy(pattern(2, blockSize), blockSize, allocReuseHeld); !errors.Is(err, errSpaceHeld) {
		t.Fatalf("the write to the second file returned %v, want errSpaceHeld", err)
	}
	mustSync(t, v)
	writeAll(t, b, blockSize, pattern(2, blockSize))
	mustSync(t, v)
}

// lastEntry is a long name. Sixteen names like it do not fit into one block.
var lastEntry = fmt.Sprintf("%0250d", 15)

// twoBlockDir makes a directory with two blocks. The entries "first" and
// lastEntry lie in different blocks.
func twoBlockDir(t *testing.T, v *volume, root *node, name string) *node {
	t.Helper()
	n := createChild(t, v, root, name, modeDir|0o755)
	add := func(name string) {
		if err := n.addEntry(name, root.ino, ftDir); err != nil {
			t.Fatal(err)
		}
	}
	add("first")
	for e := range 16 {
		add(fmt.Sprintf("%0250d", e))
	}
	d := n.dir
	if len(d.blocks) != 2 || d.index["first"].blk == d.index[lastEntry].blk {
		t.Fatalf("the directory has %d blocks, or both entries lie in one", len(d.blocks))
	}
	return n
}

// TestThrottleCountsDirectoryBlocks changes two blocks in each of many
// directories. Every flush must fit into the journal, although the directories
// stay below the limit of nodes.
func TestThrottleCountsDirectoryBlocks(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	dirs := make([]*node, maxDirtyNodes-1)
	for i := range dirs {
		dirs[i] = twoBlockDir(t, v, root, fmt.Sprintf("d%d", i))
		mustSync(t, v)
	}
	// Each directory writes its inode and two blocks.
	const each = 3
	for i, n := range dirs {
		if err := v.throttle(); err != nil {
			t.Fatal(err)
		}
		for _, e := range []string{"first", lastEntry} {
			if err := n.replaceEntry(e, n.ino, ftDir); err != nil {
				t.Fatal(err)
			}
		}
		if want := len(v.dirtyNodes) * each; v.dirtyBlocks != want || want >= maxDirtyBlocks+each {
			t.Fatalf("directory %d: %d dirty blocks, want %d and less than %d", i, v.dirtyBlocks, want, maxDirtyBlocks+each)
		}
	}
	mustSync(t, v)
}

// planBlocks returns how many blocks the plan writes for its nodes.
func planBlocks(t *testing.T, v *volume, p *flushPlan) int {
	t.Helper()
	inodes, err := patchInodeBlocks(v.hf, p.inodes)
	if err != nil {
		t.Fatal(err)
	}
	return len(uniqueWrites(p.leaves, inodes, p.dirs))
}

// TestThrottleCountsOrphanNeighbors unlinks open files whose neighbors in the
// orphan list lie in other blocks of the inode table. The flush writes the
// neighbors too, so the throttle must count them.
func TestThrottleCountsOrphanNeighbors(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	const files, perBlock = 120, blockSize / inodeSize
	var first []*node // One file from each block.
	for i := 0; len(first) < files; i++ {
		n := createChild(t, v, root, fmt.Sprintf("f%d", i), modeRegular|0o644)
		if (n.ino-1)%perBlock == 0 {
			first = append(first, n)
		}
	}
	mustSync(t, v)
	check := func(what string, change func(n *node), from int) {
		for i := from; i < files; i += 2 {
			change(first[i])
		}
		counted := v.dirtyBlocks
		p, err := v.snapshotPlan()
		if err != nil {
			t.Fatal(err)
		}
		if wrote := planBlocks(t, v, p); wrote <= files/2 || wrote > counted {
			t.Errorf("%s: the plan writes %d blocks, the throttle counted %d", what, wrote, counted)
		}
		v.restorePlan(p)
		mustSync(t, v)
	}
	unlink := func(n *node) { setLinks(n, 0) }
	for i := 0; i < files; i += 2 {
		unlink(first[i])
	}
	mustSync(t, v)
	check("join the list", unlink, 1)
	check("leave the list", v.putNode, 1)
}
