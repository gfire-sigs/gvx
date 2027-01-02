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

// The tests in this file make flushes that change so many groups that the plan
// does not fit into the journal. A file without a size but with reserved blocks
// stands for a large file, because the oracle reads the content of each file.

// largeGroups is a number of groups whose block bitmaps alone exceed the
// journal.
const largeGroups = 1100

// largeCase is one flush that is larger than the journal.
type largeCase struct {
	name  string
	setup func(t *testing.T, v *volume, root *node)
	body  func(t *testing.T, v *volume, root *node)
	// before and after list the names of the large files in the root.
	before, after []string
	// noData makes a flush without file data. Data adds a barrier to the flush,
	// which would hide a missing order between other writes.
	noData bool
}

// newData is the content of the new file. A short file lies in the inode.
func (c *largeCase) newData() []byte {
	if c.noData {
		return pattern(3, 50)
	}
	return pattern(3, 9000)
}

// makeGroups gives the volume largeGroups groups that are almost empty.
func makeGroups(t *testing.T, v *volume, root *node) {
	t.Helper()
	createLarge(t, v, root, "tmp", largeGroups)
	mustSync(t, v)
	deleteFile(t, v, root, "tmp")
	mustSync(t, v)
}

// createSpread makes a file with a few blocks in each of largeGroups groups.
// Files with a different slot use other blocks of the same groups.
func createSpread(t *testing.T, v *volume, root *node, name string, slot uint64) {
	t.Helper()
	n := createChild(t, v, root, name, modeRegular|0o644)
	var list []extent
	for gi := uint32(1); gi <= largeGroups; gi++ { // Group 0 holds the journal.
		blk, got, err := v.allocBlocksPolicy(groupStart(gi)+1000*slot, 4, allocGrowHeld)
		if err != nil || blk != groupStart(gi)+1000*slot || got != 4 {
			t.Fatalf("allocation in group %d: block %d+%d, %v", gi, blk, got, err)
		}
		list = append(list, extent{lblk: 8 * gi, n: got, pblk: blk, uninit: true})
	}
	setRuns(t, n, list)
	v.putNode(n)
}

// createInNewGroups adds groups to the volume and makes a file with one block
// in each of them.
func createInNewGroups(t *testing.T, v *volume, root *node, name string, groups int) {
	t.Helper()
	n := createChild(t, v, root, name, modeRegular|0o644)
	var list []extent
	for i := range uint32(groups) {
		v.mu.Lock()
		err := v.appendGroupLocked()
		start := groupStart(uint32(len(v.groups) - 1))
		v.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		blk, _, err := v.allocBlocksPolicy(start+1000, 1, allocGrowHeld)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, extent{lblk: 2 * i, n: 1, pblk: blk, uninit: true})
	}
	setRuns(t, n, list)
	v.putNode(n)
}

var largeCases = []largeCase{
	{
		name:   "allocate-in-new-groups",
		noData: true,
		body: func(t *testing.T, v *volume, root *node) {
			createLarge(t, v, root, "a", 520)
		},
		after: []string{"a"},
	},
	{
		name: "allocate-in-old-groups",
		setup: func(t *testing.T, v *volume, root *node) {
			makeGroups(t, v, root)
		},
		body: func(t *testing.T, v *volume, root *node) {
			createSpread(t, v, root, "a", 1)
		},
		after: []string{"a"},
	},
	{
		name: "delete",
		setup: func(t *testing.T, v *volume, root *node) {
			makeGroups(t, v, root)
			createSpread(t, v, root, "a", 1)
		},
		body: func(t *testing.T, v *volume, root *node) {
			deleteFile(t, v, root, "a")
		},
		before: []string{"a"},
	},
	{
		name: "delete-and-allocate-in-each-group",
		setup: func(t *testing.T, v *volume, root *node) {
			makeGroups(t, v, root)
			createSpread(t, v, root, "a", 1)
		},
		body: func(t *testing.T, v *volume, root *node) {
			deleteFile(t, v, root, "a")
			createSpread(t, v, root, "b", 2)
			createInNewGroups(t, v, root, "c", 70)
		},
		before: []string{"a"},
		after:  []string{"b", "c"},
	},
}

// start returns a mounted volume with the durable state of the case. It also
// makes the small changes that must become visible together with the large one.
func (c *largeCase) start(t *testing.T) (*auFile, *volume, *node) {
	t.Helper()
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	root := mustRoot(t, v)
	writeAll(t, createChild(t, v, root, "keep", modeRegular|0o644), 0, pattern(1, 9000))
	writeAll(t, createChild(t, v, root, "old", modeRegular|0o644), 0, pattern(2, 9000))
	if c.setup != nil {
		c.setup(t, v, root)
	}
	mustSync(t, v)
	return f, v, root
}

func (c *largeCase) change(t *testing.T, v *volume, root *node) {
	t.Helper()
	c.body(t, v, root)
	deleteFile(t, v, root, "old")
	writeAll(t, createChild(t, v, root, "new", modeRegular|0o644), 0, c.newData())
	createChild(t, v, root, "newdir", modeDir|0o755)
}

// checkCounts mounts the image, flushes once, and compares the free count of
// each descriptor with the bitmap.
func checkCounts(t *testing.T, what string, img *auPages) {
	t.Helper()
	f := newAuFile(img.clone())
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	mustSync(t, v)
	for gi, g := range v.groups {
		var b [descSize]byte
		f.cur.readAt(b[:], int64(primaryDescBlock(uint32(gi)/descsPerBlock))*blockSize+int64(gi%descsPerBlock)*descSize)
		var d groupDesc
		d.decode(b[:])
		if d.freeBlocks != blocksPerGroup-g.blocks.count() {
			t.Errorf("%s: the descriptor of group %d counts %d free blocks, the bitmap %d", what, gi, d.freeBlocks, blocksPerGroup-g.blocks.count())
			return
		}
	}
}

// checkLargeState checks a recovered image. It must hold the whole state before
// the flush or the whole state after it. The oracle has compared each bitmap
// with the blocks that the inodes own.
func (c *largeCase) checkLargeState(t *testing.T, what string, img *auPages, needNew bool) bool {
	t.Helper()
	res, err := auRecover(t, img)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !res.OK() {
		t.Errorf("%s: %.600s", what, res.String())
	}
	isNew := res.Tree["/new"] != nil
	if needNew && !isNew {
		t.Errorf("%s: the synced state is gone", what)
	}
	want := map[string][]byte{"/keep": pattern(1, 9000)}
	large := c.before
	if isNew {
		want["/new"], want["/newdir"] = c.newData(), nil
		large = c.after
	} else {
		want["/old"] = pattern(2, 9000)
	}
	for _, name := range large {
		want["/"+name] = nil
	}
	for p, e := range res.Tree {
		data, ok := want[p]
		if p == "/" {
			continue
		}
		if !ok || string(e.data) != string(data) {
			t.Errorf("%s: %s is not part of the state (new %v) or has a wrong content", what, p, isNew)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		t.Errorf("%s: %d files of the state (new %v) are missing", what, len(want), isNew)
	}
	return isNew
}

// crashRecovery mounts the image and crashes again during the recovery.
func (c *largeCase) crashRecovery(t *testing.T, what string, img *auPages, rng *rand.Rand, wantNew bool) {
	t.Helper()
	f := newAuFile(img.clone())
	_, end := f.beginWindow()
	if _, err := mountHostFile(f, VolumeOptions{}); err != nil {
		t.Fatalf("%s: mount: %v", what, err)
	}
	w := end()
	count := 0
	for _, ep := range w.epochs() {
		count++
		if ep[1]-ep[0] >= 2 {
			count += 3 // prefix, last write alone, one power-loss sample
		}
	}
	a, b := rng.IntN(count), rng.IntN(count)
	for k, second := range crashImages(w, rng, 1) {
		if k == a || k == b {
			if got := c.checkLargeState(t, fmt.Sprintf("%s, then crash %d of the recovery", what, k), second, false); got != wantNew {
				t.Errorf("%s: crash %d during recovery changed the committed tree", what, k)
			}
		}
	}
}

// TestCrashDuringLargeFlush crashes at each step of a flush that does not fit
// into the journal. Each image must recover to the state before or after the
// flush, and no block may leak. A second crash during the recovery must not
// change that.
func TestCrashDuringLargeFlush(t *testing.T) {
	for _, c := range largeCases {
		t.Run(c.name, func(t *testing.T) {
			f, v, root := c.start(t)
			c.change(t, v, root)
			_, end := f.beginWindow()
			mustSync(t, v)
			w := end()
			rng := auSeed(c.name)
			for i, img := range crashImages(w, rng, 1) {
				what := fmt.Sprintf("crash %d", i)
				isNew := c.checkLargeState(t, what, img, false)
				checkCounts(t, what, img)
				if i%6 != 0 {
					continue
				}
				c.crashRecovery(t, what, img, rng, isNew)
			}
			c.checkLargeState(t, "after the sync", f.snapshot(), true)
		})
	}
}

// failAt runs the case with a failure of one host call of the flush.
func (c *largeCase) failAt(t *testing.T, at int, what string) {
	t.Helper()
	f, v, root := c.start(t)
	c.change(t, v, root)
	f.nCalls = 0
	f.fail = func(_ auOpKind, idx int) error {
		if idx == at {
			return errAuInjected
		}
		return nil
	}
	err := v.sync()
	f.fail = nil
	c.checkLargeState(t, what, f.snapshot(), err == nil)
	mustSync(t, v)
	if v.heldBlocksTotal != 0 {
		t.Errorf("%s: %d blocks are held after the next sync", what, v.heldBlocksTotal)
	}
	c.checkLargeState(t, what+", after the next sync", f.snapshot(), true)
}

// TestHostFailureDuringLargeFlush fails one host call of a large flush. The
// image must recover to a whole state, and after the host works again, the next
// sync must make the new state durable without a leak.
func TestHostFailureDuringLargeFlush(t *testing.T) {
	for _, c := range largeCases {
		t.Run(c.name, func(t *testing.T) {
			f, v, root := c.start(t)
			c.change(t, v, root)
			_, end := f.beginWindow()
			mustSync(t, v)
			ops := end().ops
			var points []int
			rng := auSeed(c.name)
			for i, op := range ops {
				if op.kind == auSync {
					points = append(points, i, rng.IntN(i+1))
				}
			}
			rng.Shuffle(len(points), func(i, j int) { points[i], points[j] = points[j], points[i] })
			points = points[:min(len(points), 8)]
			for _, at := range points {
				c.failAt(t, at, fmt.Sprintf("failure at call %d of %d", at, len(ops)))
			}
		})
	}
}

// TestLargeDeleteOnFullVolume deletes a large file on a volume that cannot grow
// and crashes directly after the commit of the tree. The space of the file must
// be free again after the mount.
func TestLargeDeleteOnFullVolume(t *testing.T) {
	limit := VolumeOptions{MaxBytes: largeGroups * groupBytes}
	f := newAuFile(nil)
	v, err := mountHostFile(f, limit)
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	n := createChild(t, v, root, "big", modeRegular|0o644)
	empty := v.statfs().bfree
	size := uint64(largeGroups * groupBytes)
	for off := uint64(0); size >= blockSize; {
		if err := n.preallocatePolicy(off, size, true, allocGrowHeld); err != nil {
			size /= 2
			continue
		}
		off += size
	}
	v.putNode(n)
	mustSync(t, v)
	if free := v.statfs().bfree; free > empty/100 {
		t.Fatalf("%d of %d blocks are still free, so the volume is not full", free, empty)
	}
	deleteFile(t, v, root, "big")
	_, end := f.beginWindow()
	mustSync(t, v)
	w := end()
	crashed := 0
	for i, img := range crashImages(w, auSeed(t.Name()), 0) {
		f := newAuFile(img)
		v, err := mountHostFile(f, limit)
		if err != nil {
			t.Fatalf("crash %d: %v", i, err)
		}
		root := mustRoot(t, v)
		if _, _, err := root.lookup("big"); err == nil {
			continue
		}
		crashed++
		if free := v.statfs().bfree; free+10 < empty {
			t.Errorf("crash %d: %d blocks are free after the delete, want about %d", i, free, empty)
		}
		n := createChild(t, v, root, "again", modeRegular|0o644)
		if err := n.preallocatePolicy(0, largeGroups/2*groupBytes, true, allocGrowHeld); err != nil {
			t.Errorf("crash %d: the space of the deleted file is not usable: %v", i, err)
		}
	}
	if crashed < 2 {
		t.Errorf("%d crash images have the file deleted, want at least 2", crashed)
	}
}

// TestTooLargeTreeFailsWithoutAWrite makes more changes to the tree than one
// transaction holds. That needs more dirty nodes than the throttle allows. The
// sync must fail and leave the old state on disk.
func TestTooLargeTreeFailsWithoutAWrite(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	const dirs = 1100
	parents := make([]*node, dirs)
	for i := range parents {
		parents[i] = createChild(t, v, root, fmt.Sprintf("d%04d", i), modeDir|0o755)
		if i%64 == 63 {
			mustSync(t, v)
		}
	}
	mustSync(t, v)
	// Allocate before deliberately exceeding the normal admission limit.
	createLarge(t, v, root, "big", 520)
	for _, p := range parents {
		createChild(t, v, p, "new", modeRegular|0o644)
	}
	_, end := f.beginWindow()
	if err := v.sync(); !errors.Is(err, errJournalTooBig) {
		t.Fatalf("sync = %v, want %v", err, errJournalTooBig)
	}
	for _, op := range end().ops {
		if blk := uint64(op.off / blockSize); op.kind == auWrite && !v.j.holds(blk) {
			t.Fatalf("the failed sync wrote block %d", blk)
		}
	}
	res, err := auRecover(t, f.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK() || len(res.Tree) != dirs+1 {
		t.Errorf("%d objects after the failed sync, want %d: %.600s", len(res.Tree), dirs+1, res.String())
	}
}

// TestLargeFlushDropsOldLogImages deletes a logged directory in a flush that
// fits only without its unchanged blocks, and reuses the block of the directory
// for data. A replay must not write the old directory over the data.
func TestLargeFlushDropsOldLogImages(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	dir := createChild(t, v, root, "dir", modeDir|0o755)
	mustSync(t, v)
	blk, _ := dir.physBlock(0)
	deleteFile(t, v, root, "dir")
	v.putNode(dir)
	createLarge(t, v, root, "big", 520)
	mustSync(t, v)
	n := createChild(t, v, root, "data", modeRegular|0o644)
	got, _, err := v.allocBlocks(blk, 1)
	if err != nil || got != blk {
		t.Fatalf("block %d is not free again: got %d, %v", blk, got, err)
	}
	setRuns(t, n, []extent{{n: 1, pblk: blk}})
	writeAll(t, n, 0, pattern(7, blockSize))
	mustSync(t, v)
	after, err := mountHostFile(newAuFile(f.snapshot()), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantBytes(t, "data", readAll(t, lookupNode(t, after, mustRoot(t, after), "data")), pattern(7, blockSize))
}

// TestReleaseFollowsFailedHomeWrite fails the first home write of each block
// bitmap. The retry has an older image than the release, so it must not run
// after it.
func TestReleaseFollowsFailedHomeWrite(t *testing.T) {
	c := largeCases[len(largeCases)-1]
	f, v, root := c.start(t)
	// A group that the flush adds is not part of the log yet, so an error there
	// fails the flush.
	old := uint64(len(v.groups))
	c.change(t, v, root)
	failed := make(map[int64]bool)
	f.failWrite = func(off int64, _ int) error {
		blk := uint64(off / blockSize)
		if blk/blocksPerGroup > 0 && blk/blocksPerGroup < old && blk%blocksPerGroup == blockBitmapBlock(uint32(blk/blocksPerGroup))%blocksPerGroup && !failed[off] {
			failed[off] = true
			return errAuInjected
		}
		return nil
	}
	mustSync(t, v)
	if len(failed) < largeGroups {
		t.Fatalf("%d home writes failed, want at least %d", len(failed), largeGroups)
	}
	if err := v.resetLog(); err != nil {
		t.Fatal(err)
	}
	for gi, g := range v.groups {
		var b [blockSize]byte
		f.cur.readAt(b[:], int64(g.desc.blockBitmap)*blockSize)
		var disk bitmap
		if disk.decode(b[:]); disk != g.blocks {
			t.Fatalf("the bitmap of group %d on disk differs from the volume", gi)
		}
	}
}

// TestMountCorrectsStaleFreeCount gives a descriptor an old free count, as a
// crash in the last step of a large flush does.
func TestMountCorrectsStaleFreeCount(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.close(); err != nil {
		t.Fatal(err)
	}
	img := f.snapshot()
	d := v.groups[0].desc
	d.freeBlocks--
	var b [descSize]byte
	d.encode(b[:])
	img.writeAt(b[:], int64(primaryDescBlock(0))*blockSize)
	checkCounts(t, "stale count", img)
}

// TestStaleBitmapAfterRelease fails the first home write of bitmaps that the
// first and the last step write, with no log reset in between. The old image
// must not reach the disk after the new one.
func TestStaleBitmapAfterRelease(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	makeGroups(t, v, root)
	createSpread(t, v, root, "a", 1)
	mustSync(t, v)

	const mixed = 100
	deleteFile(t, v, root, "a")
	n := createChild(t, v, root, "b", modeRegular|0o644)
	var list []extent
	failing := make(map[int64]bool)
	for gi := uint32(1); gi <= mixed; gi++ {
		blk, got, err := v.allocBlocksPolicy(groupStart(gi)+2000, 4, allocGrowHeld)
		if err != nil || got != 4 {
			t.Fatalf("allocation in group %d: %d+%d, %v", gi, blk, got, err)
		}
		list = append(list, extent{lblk: 8 * gi, n: got, pblk: blk, uninit: true})
		failing[int64(blockBitmapBlock(gi))*blockSize] = true
	}
	setRuns(t, n, list)
	v.putNode(n)
	f.failWrite = func(off int64, _ int) error {
		if failing[off] {
			delete(failing, off)
			return errAuInjected
		}
		return nil
	}
	mustSync(t, v)
	f.failWrite = nil
	if len(failing) != 0 {
		t.Fatalf("%d home writes did not fail", len(failing))
	}
	if err := v.resetLog(); err != nil {
		t.Fatal(err)
	}
	bad := 0
	for _, g := range v.groups {
		var b [blockSize]byte
		f.cur.readAt(b[:], int64(g.desc.blockBitmap)*blockSize)
		var disk bitmap
		if disk.decode(b[:]); disk != g.blocks {
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d bitmaps on disk differ from the volume", bad)
	}
}

// TestCrashAfterUncertainCommit lets the host report an error for a tree step
// that it stored. The guest then frees blocks of the new groups, and the next
// flush crashes at each of its steps.
func TestCrashAfterUncertainCommit(t *testing.T) {
	f := newAuFile(nil)
	v, err := mountHostFile(f, VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	writeAll(t, createChild(t, v, root, "keep", modeRegular|0o644), 0, pattern(1, 9000))
	mustSync(t, v)
	createInNewGroups(t, v, root, "c", 520)

	super, _ := v.j.physBlock(0)
	inLog := false
	f.failWrite = func(off int64, _ int) error {
		blk := uint64(off / blockSize)
		inLog = v.j.holds(blk) && blk != super
		return nil
	}
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync && inLog {
			return errAuInjected
		}
		return nil
	}
	err = v.sync()
	f.fail, f.failWrite = nil, nil
	if err == nil {
		t.Fatal("the sync did not report the failed commit")
	}
	deleteFile(t, v, root, "c")
	_, end := f.beginWindow()
	mustSync(t, v)
	w := end()
	for i := range w.ops {
		if i > 0 && i < len(w.ops)-1 && i%16 != 0 && w.ops[i-1].kind != auSync && w.ops[i+1].kind != auSync {
			continue
		}
		res, err := auRecover(t, w.prefix(i))
		if err != nil {
			t.Fatalf("crash before operation %d of %d: mount: %v", i, len(w.ops), err)
		}
		if !res.OK() {
			t.Fatalf("crash before operation %d of %d: %.600s", i, len(w.ops), res.String())
		}
	}
}

// TestLargeTreeLeavesOutUnchangedBlocks changes one extent block in each of two
// files that do not fit into the journal together.
func TestLargeTreeLeavesOutUnchangedBlocks(t *testing.T) {
	v, err := mountHostFile(newAuFile(nil), VolumeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	root := mustRoot(t, v)
	a := fragmentedFile(t, v, root, "a", 500)
	b := fragmentedFile(t, v, root, "b", 600)
	// Construct a combined snapshot directly. Normal write admission now
	// separates these trees before they reach the large-plan sorter.
	for _, n := range []*node{a, b} {
		n.mu.Lock()
		n.exts[0].uninit = false
		n.size = blockSize
		n.dirtyLeaf = true
		n.markDirtyLocked()
		n.mu.Unlock()
	}
	mustSync(t, v)
	for _, n := range []*node{a, b} {
		reloaded, err := v.loadNode(n.ino)
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.exts[0].uninit || !reloaded.exts[1].uninit {
			t.Fatalf("wrong initialized extents after commit of inode %d", n.ino)
		}
	}
}
