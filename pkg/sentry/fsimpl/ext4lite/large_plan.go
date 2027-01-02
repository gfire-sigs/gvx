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

// A transaction is atomic, but it must fit into the journal. A plan that
// changes many groups can need more blocks: the delete of one large file changes
// a bitmap for each 16 MiB. This file commits such a plan in an order that
// keeps every state in between safe.
//
// The rule is that the block bitmaps on disk always cover every block that the
// tree on disk uses. A bit too many wastes a block until the next mount. A bit
// too few lets the allocator hand out a block that a file owns. So the plan
// goes to disk in three steps:
//
//  1. The block bitmaps with the new blocks added. They keep every block that
//     the plan frees. Only blocks that no inode on disk owns can go here, when
//     a mount found them after a crash.
//  2. The tree: the inodes, the extent blocks, the directories, the inode
//     bitmaps, and the superblock. This step is exactly one transaction, so a
//     crash leaves the old tree or the new one.
//  3. The block bitmaps without the freed blocks, and the free counts.
//
// The allocator holds the freed blocks until the third step is done.
//
// A crash between the steps leaves extra bits. The superblock in the second
// step has the free count of the final state, so an extra bit makes the bitmaps
// count fewer free blocks than the superblock. The mount compares the two
// numbers and looks for the blocks that no inode owns.

import (
	"bytes"
	"errors"
	"slices"
)

// largePlan is a flush plan that is sorted for a commit in steps.
type largePlan struct {
	// staged holds blocks of new groups. They lie outside the volume until the
	// tree step publishes the new size, so they need no transaction.
	staged []blockWrite
	// grow holds the block bitmaps with the new and the freed blocks set.
	grow []blockWrite
	// tree holds the blocks that must change together.
	tree []blockWrite
	// release holds the final block bitmaps and the free counts.
	release []blockWrite
}

// pendingRelease is the last step of a plan whose tree is already committed.
type pendingRelease struct {
	plan   *flushPlan
	images []blockWrite
}

// logCapacity returns the number of blocks that one transaction can use.
func (j *journal) logCapacity() uint32 { return j.super.maxlen - j.super.first }

// uniqueWrites joins the lists. A block appears once, with its last image.
func uniqueWrites(lists ...[]blockWrite) []blockWrite {
	var out []blockWrite
	seen := make(map[uint64]int)
	for _, list := range lists {
		for _, w := range list {
			if i, ok := seen[w.blk]; ok {
				out[i] = w
				continue
			}
			seen[w.blk] = len(out)
			out = append(out, w)
		}
	}
	return out
}

// writeLargePlan commits a plan that does not fit into the journal as a whole.
// After an error before the tree step, the disk shows the old tree and the next
// flush tries the plan again. After the tree step, only the release is left, and
// the next flush finishes it before it does anything else. The caller holds
// flushMu.
func (v *volume) writeLargePlan(plan *flushPlan, barrier bool) error {
	release, err := v.commitLargeTree(plan, barrier)
	if err != nil {
		v.restorePlan(plan)
		return err
	}
	// The tree is durable and will never return to the dirty set, even
	// if a later bitmap release needs another attempt.
	v.nodeMu.Lock()
	v.snapshotTree = 0
	v.nodeMu.Unlock()
	v.release = &pendingRelease{plan: plan, images: release}
	return v.finishRelease()
}

// commitLargeTree runs the first two steps and returns the images of the third.
func (v *volume) commitLargeTree(plan *flushPlan, barrier bool) ([]blockWrite, error) {
	// An empty log holds no older image that a replay could write over a staged
	// block. It also makes the home blocks current for the comparison below.
	if err := v.resetLog(); err != nil {
		return nil, err
	}
	lp, err := v.sortLargePlan(plan)
	if err != nil {
		return nil, err
	}
	// Nothing is written before this check, so a tree that is too big leaves the
	// disk as it is.
	if txnBlocks(len(lp.tree), 0) > v.j.logCapacity() {
		return nil, errJournalTooBig
	}
	for _, w := range lp.staged {
		if err := v.writeMeta(w.data, int64(w.blk)*blockSize); err != nil {
			return nil, err
		}
	}
	if len(lp.staged) > 0 {
		if err := v.hf.Sync(); err != nil {
			return nil, hostError(err)
		}
	}
	if _, err := v.commitInParts(lp.grow); err != nil {
		return nil, err
	}
	// The log was empty, and the first step wrote only bitmaps. No older image of
	// a freed block is left, so the tree needs no revoke record.
	if err := v.commitTxn(lp.tree, nil, barrier); err != nil {
		return nil, err
	}
	v.writeHome(lp.tree)
	return lp.release, nil
}

// commitInParts commits images in as many transactions as they need. The
// caller must allow a crash between any two of them. It returns the images
// that are not committed yet.
func (v *volume) commitInParts(images []blockWrite) ([]blockWrite, error) {
	// Leave space for descriptors and the commit block.
	limit := int(v.j.logCapacity() / 2)
	for len(images) > 0 {
		part := images[:min(len(images), limit)]
		if err := v.commitTxn(part, nil, false); err != nil {
			return images, err
		}
		images = images[len(part):]
		v.writeHome(part)
	}
	return nil, nil
}

// finishRelease runs the last step of a large plan. It does nothing when no
// step is left. The caller holds flushMu.
func (v *volume) finishRelease() error {
	r := v.release
	if r == nil {
		return nil
	}
	// The release writes bitmaps that the first step wrote too. A failed write
	// of the first step must not run again after the newer image.
	if err := v.writePendingHome(); err != nil {
		return err
	}
	var err error
	if r.images, err = v.commitInParts(r.images); err != nil {
		return err
	}
	v.release = nil
	v.finishPlan(r.plan)
	return nil
}

// sortLargePlan assigns every changed block of the plan to a step. The log is
// empty, so the home blocks show the committed state.
func (v *volume) sortLargePlan(plan *flushPlan) (*largePlan, error) {
	var sb [superSize]byte
	if _, err := v.hf.ReadAt(sb[:], superOffset); err != nil {
		return nil, hostError(err)
	}
	// end is the size of the volume on disk. A group behind it is new.
	end := uint64(le.Uint32(sb[sbBlocksCountLo:])) | uint64(le.Uint32(sb[sbBlocksCountHi:]))<<32
	inodeBlocks, err := patchInodeBlocks(v.hf, plan.inodes)
	if err != nil {
		return nil, hostError(err)
	}
	s := planSorter{v: v, end: end}
	s.addTree(uniqueWrites(plan.leaves, inodeBlocks, plan.dirs))
	for i, g := range plan.groups {
		// The snapshot adds the two bitmaps of each group in this order.
		s.addBitmaps(plan.bitmaps[2*i], plan.bitmaps[2*i+1], g.heldBlocks)
	}
	for _, w := range plan.descs {
		s.addDesc(w)
	}
	for _, w := range plan.backups {
		if home, changed := s.home(w); changed && home != nil {
			s.release = append(s.release, w)
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	if plan.hasSuper {
		s.tree = append(s.tree, plan.super)
	}
	// Without the unchanged blocks, the plan can fit into one transaction.
	if all := uniqueWrites(s.grow, s.release, s.tree); txnBlocks(len(all), 0) <= v.j.logCapacity() {
		s.grow, s.release, s.tree = nil, nil, all
	}
	return &s.largePlan, nil
}

// planSorter builds a largePlan. It keeps the first read error.
type planSorter struct {
	largePlan
	v   *volume
	end uint64
	err error
}

// home returns the committed image of the block of w and whether w changes it.
// A block behind the end of the volume has no committed image. It goes to the
// staged blocks.
func (s *planSorter) home(w blockWrite) (image []byte, changed bool) {
	if s.err != nil {
		return nil, false
	}
	if w.blk >= s.end {
		s.staged = append(s.staged, w)
		return nil, true
	}
	b := make([]byte, blockSize)
	if _, err := s.v.hf.ReadAt(b, int64(w.blk)*blockSize); err != nil {
		s.err = hostError(err)
		return nil, false
	}
	return b, !bytes.Equal(b, w.data)
}

// addTree puts the changed blocks into the tree step. A flush writes every
// extent block of a file whose extents changed, and most of them can be the same
// as before.
//
// Leaving out a block is safe only because resetLog always ends with a sync. The
// home block that the comparison reads is then durable before the tree step.
func (s *planSorter) addTree(list []blockWrite) {
	for _, w := range list {
		if w.blk < s.end {
			if _, changed := s.home(w); !changed {
				continue
			}
		}
		s.tree = append(s.tree, w)
	}
}

func (s *planSorter) addBitmaps(blocks, inodes blockWrite, held *bitmap) {
	if home, changed := s.home(inodes); changed && home != nil {
		s.tree = append(s.tree, inodes)
	}
	home, changed := s.home(blocks)
	if home == nil {
		return
	}
	if held != nil && !held.isZero() {
		var b bitmap
		b.decode(blocks.data)
		b.or(held)
		withHeld := slices.Clone(blocks.data)
		b.encode(withHeld)
		if !bytes.Equal(home, withHeld) {
			s.grow = append(s.grow, blockWrite{blocks.blk, withHeld})
		}
		s.release = append(s.release, blocks)
	} else if changed {
		s.grow = append(s.grow, blocks)
	}
}

// addDesc puts a descriptor block with a new group or a changed count of inodes
// or directories into the tree step. The mount counts the free blocks itself, so
// a block in which only these counts differ can wait.
func (s *planSorter) addDesc(w blockWrite) {
	home, changed := s.home(w)
	if home == nil || !changed {
		return
	}
	for off := 0; off < blockSize; off += descSize {
		var was, now groupDesc
		was.decode(home[off:])
		now.decode(w.data[off:])
		was.freeBlocks = now.freeBlocks
		if was != now {
			s.tree = append(s.tree, w)
			return
		}
	}
	s.release = append(s.release, w)
}

// reclaimLeakedBlocks finds the blocks that a crash between the steps of a
// large plan left without an owner, and returns them to the allocator. The
// mount calls it after the replay and before anything writes the superblock.
//
// A volume without leaked blocks costs one comparison. When an inode does not
// parse, every block stays allocated, which is safe.
func (v *volume) reclaimLeakedBlocks() error {
	if v.j == nil || v.readOnly {
		return nil
	}
	v.mu.Lock()
	recorded := uint64(v.sbU32(sbFreeBlocksLo)) | uint64(v.sbU32(sbFreeBlocksHi))<<32
	leaked := v.freeBlocksTotal < recorded
	v.mu.Unlock()
	if !leaked {
		return nil
	}
	owned, ok, err := v.ownedBlocks()
	if err != nil || !ok {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for gi, g := range v.groups {
		for w := range owned[gi] {
			if owned[gi][w]&^g.blocks[w] != 0 {
				// An inode owns a block that the bitmap frees. That is damage of
				// another kind, and the bitmaps are not a base for a repair.
				return nil
			}
		}
	}
	for gi, g := range v.groups {
		n := g.blocks.count() - owned[gi].count()
		if n == 0 {
			continue
		}
		if v.hf.Tier() == tierFallback {
			// As in commitPlan, these freed blocks may no longer have
			// backing storage when a later allocation reuses them.
			punched := lazyBitmap(&g.punched)
			for i, word := range g.blocks {
				punched[i] |= word &^ owned[gi][i]
			}
		}
		g.blocks = owned[gi]
		g.desc.freeBlocks += n
		v.freeBlocksTotal += uint64(n)
		g.dirty = true
	}
	return nil
}

// blockOwners records the blocks that have an owner, one bitmap for each group.
type blockOwners struct {
	v      *volume
	total  uint64
	groups []bitmap
}

// claim records n blocks from blk. It reports false when they do not lie in the
// data area of the volume.
func (o *blockOwners) claim(blk uint64, n uint32) bool {
	if n == 0 || !isValidDataBlock(blk, o.total) || !isValidDataBlock(blk+uint64(n)-1, o.total) {
		return false
	}
	for b := blk; b < blk+uint64(n); b++ {
		o.groups[b/blocksPerGroup].set(uint32(b % blocksPerGroup))
	}
	return true
}

func (o *blockOwners) claimAll(exts []extent, single []uint64) bool {
	for _, e := range exts {
		if !o.claim(e.pblk, e.n) {
			return false
		}
	}
	for _, b := range single {
		if !o.claim(b, 1) {
			return false
		}
	}
	return true
}

// claimInode records the blocks of one inode. The node stays out of the cache.
// parseInode would also register the shared xattr blocks and refuse an unlinked
// inode.
func (o *blockOwners) claimInode(ino uint32, raw []byte) (bool, error) {
	n := &node{
		v: o.v, ino: ino,
		mode:    le.Uint16(raw[inMode:]),
		flags:   le.Uint32(raw[inFlags:]),
		size:    uint64(le.Uint32(raw[inSizeLo:])) | uint64(le.Uint32(raw[inSizeHi:]))<<32,
		fileACL: uint64(le.Uint32(raw[inFileACLLo:])) | uint64(le.Uint16(raw[inFileACLHi:]))<<32,
	}
	if n.mode == 0 {
		return false, nil
	}
	if n.hasContent() {
		if err := n.parseContent(raw); err != nil {
			// A failed read is retryable. Do not publish new free counts
			// until the ownership scan has read every extent block.
			if _, ok := errors.AsType[*linuxerrWrap](err); ok {
				return false, err
			}
			return false, nil
		}
	}
	single := n.treeBlocksLocked()
	if n.fileACL != 0 {
		single = append(single, n.fileACL)
	}
	return o.claimAll(n.exts, single), nil
}

// ownedBlocks returns the blocks of each group that the group itself, the
// journal, or an allocated inode uses. An unlinked inode that a guest held open
// still owns its blocks. ok is false when an inode is damaged.
//
// fsckLite finds the owners too, but it also repairs the tree. A change of what
// an inode can own must reach both. Only the mount calls this function, before
// anything else uses the volume.
func (v *volume) ownedBlocks() (owned []bitmap, ok bool, err error) {
	o := blockOwners{v: v, total: uint64(len(v.groups)) * blocksPerGroup, groups: make([]bitmap, len(v.groups))}
	for gi := range o.groups {
		o.groups[gi].setRange(0, metaBlocksOf(uint32(gi)))
	}
	if !o.claimAll(v.j.extents, v.j.leaves) {
		return nil, false, nil
	}
	var table [blockSize]byte
	tableBlock := ^uint64(0)
	for _, ino := range v.allocatedInodes() {
		blk, off := inodeLocation(ino)
		if blk != tableBlock {
			if _, err := v.hf.ReadAt(table[:], int64(blk)*blockSize); err != nil {
				return nil, false, hostError(err)
			}
			tableBlock = blk
		}
		if ok, err := o.claimInode(ino, table[off:off+inodeSize]); !ok {
			return nil, false, err
		}
	}
	return o.groups, true, nil
}
