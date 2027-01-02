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

// The dirtyTracker of the specification is spread over three places. Every
// node registers itself in volume.dirtyNodes when a change needs a write.
// Every group has a dirty flag for its bitmaps and its descriptor. The volume
// has flags for the superblock, the descriptor area, and the resize inode.
//
// A flush has two steps. The snapshot copies every dirty structure into block
// images. It runs while the operation gate is closed, so the images show a
// state between two guest operations. The write step then makes the images
// durable. With a journal, the write step is one transaction. Without a
// journal, the write step follows an order that leaves a state that fsckLite
// repairs: extent leaves and xattr blocks first, then inode table blocks, then
// directory blocks, and last bitmaps, descriptors, and the superblock.

import (
	"cmp"
	"errors"
	"slices"
)

// blockWrite is one 4 KiB block image for the host file.
type blockWrite struct {
	blk  uint64
	data []byte
}

// inodeImage is the image of one inode for the inode table.
type inodeImage struct {
	ino uint32
	raw [inodeSize]byte
}

// groupSnap records the holds that one flush releases when it succeeds.
type groupSnap struct {
	gi                     uint32
	heldBlocks, heldInodes *bitmap
}

// flushPlan collects the images of one flush.
type flushPlan struct {
	leaves   []blockWrite
	inodes   []inodeImage
	dirs     []blockWrite
	bitmaps  []blockWrite
	descs    []blockWrite
	backups  []blockWrite
	super    blockWrite
	hasSuper bool
	backupOf []uint32

	nodes  []*node
	groups []groupSnap
	// revokes lists the blocks that this transaction frees and that an earlier
	// transaction of the log can hold.
	revokes []uint64
	// allocated is true when the guest allocated a block since the last
	// snapshot. Such a transaction needs the file data on stable storage
	// before the transaction itself.
	allocated bool
	// snapshot of the flags that a failure restores
	sbDirty, descDirty, journalInode bool
	// orphanChanged is true when this plan writes a new orphan chain head.
	orphanChanged bool
}

func (p *flushPlan) empty() bool {
	return len(p.leaves) == 0 && len(p.inodes) == 0 && len(p.dirs) == 0 && len(p.bitmaps) == 0 &&
		len(p.descs) == 0 && len(p.backups) == 0 && !p.hasSuper && len(p.revokes) == 0
}

// blockNumbers returns the numbers of the blocks that the plan writes.
func (p *flushPlan) blockNumbers() []uint64 {
	var out []uint64
	for _, list := range [][]blockWrite{p.leaves, p.dirs, p.bitmaps, p.descs, p.backups} {
		for _, w := range list {
			out = append(out, w.blk)
		}
	}
	for _, im := range p.inodes {
		blk, _ := inodeLocation(im.ino)
		out = append(out, blk)
	}
	if p.hasSuper {
		out = append(out, 0)
	}
	return out
}

// markDirty registers n for the next flush. The caller holds n.mu.
func (v *volume) markDirty(n *node) {
	blocks := n.flushBlocksLocked()
	v.nodeMu.Lock()
	v.dirtyNodes[n.ino] = n
	v.dirtyBlocks += blocks - n.countedBlocks
	n.countedBlocks = blocks
	v.nodeMu.Unlock()
}

// maxDirtyNodes is the number of dirty nodes at which a guest operation waits
// for a flush. Every flush costs the host at least one sync, so a low limit
// makes a program wait that changes many files. maxDirtyBlocks keeps the
// transaction within the journal.
const maxDirtyNodes = 400

// maxDirtyNodesNoJournal is the limit for a volume without a journal. The next
// mount after a crash repairs such a volume, so less of it may change at once.
const maxDirtyNodesNoJournal = 96

// maxDirtyBlocks is the number of blocks of the dirty nodes at which a guest
// operation waits for a flush. It is half of the smallest journal, and a larger
// journal raises the limit: see dirtyBlockLimit. The other
// half has room for the bitmaps and the descriptors, and for what the running
// operations add.
const maxDirtyBlocks = journalBlocks / 2

// smallTree is the size of an extent tree that never waits for a flush of other
// nodes, and the number of blocks of other nodes that no tree waits for.
const smallTree = 32

// dirtyNodeLimit returns the dirty node threshold for the volume journal.
func (v *volume) dirtyNodeLimit() int {
	if v.j == nil {
		return maxDirtyNodesNoJournal
	}
	return max(maxDirtyNodes, int(v.j.super.maxlen)/10)
}

// dirtyBlockLimit returns the threshold of blocks for the volume journal.
func (v *volume) dirtyBlockLimit() int {
	if v.j == nil {
		return maxDirtyBlocks
	}
	return max(maxDirtyBlocks, int(v.j.super.maxlen/2))
}

// throttle flushes before an operation when too many nodes wait for a flush.
// The caller holds no lock and has not entered the gate.
func (v *volume) throttle() error {
	if !v.flushDue() {
		return nil
	}
	return v.sync()
}

// flushDue reports whether the dirty nodes need a flush before more of them
// change. A node can add many blocks: a flush writes every extent block of a file
// whose extents changed. So the nodes can fill the journal below their limit.
func (v *volume) flushDue() bool {
	v.nodeMu.Lock()
	defer v.nodeMu.Unlock()
	n := len(v.dirtyNodes)
	return n >= v.dirtyNodeLimit() || (n > 1 && v.dirtyBlocks >= v.dirtyBlockLimit())
}

// treeNeedsFlush reports whether the other dirty nodes must reach the disk
// before n gets a tree of the given number of blocks. The throttle runs before
// an operation and cannot see how large the tree of that operation becomes.
func (v *volume) treeNeedsFlush(n *node, blocks int) bool {
	if v.j == nil || blocks < smallTree {
		return false
	}
	v.nodeMu.Lock()
	defer v.nodeMu.Unlock()
	others := v.dirtyBlocks - n.countedBlocks
	return others > smallTree && others+blocks > v.dirtyBlockLimit()
}

// sync commits every dirty metadata block and makes the changes before the
// call durable. Callers write their own dirty data before they call sync.
func (v *volume) sync() error {
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	return v.flushLocked()
}

func (v *volume) flushLocked() error {
	if v.readOnly {
		return nil
	}
	if err := v.writePendingHome(); err != nil {
		return err
	}
	if err := v.finishRelease(); err != nil {
		return err
	}
	plan, err := v.snapshotPlan()
	if err != nil {
		return err
	}
	if plan.empty() {
		// The log holds the home writes of each committed transaction until
		// resetLog or endSession flushes them. An empty plan therefore needs
		// a host flush only for file data that no transaction covers.
		if t, ok := v.hf.(*trackedFile); !ok || t.dataDirty.Load() {
			if err := v.syncData(); err != nil {
				return err
			}
		}
		v.reclaimAfterFlushLocked()
		return nil
	}
	if v.j != nil {
		err = v.writePlanJournal(plan)
	} else {
		err = v.writePlanDirect(plan)
	}
	if err == nil {
		v.reclaimAfterFlushLocked()
	}
	return err
}

// flushDirectLocked flushes without the journal. The mount uses it to write a
// new journal, and the format uses it for the first image.
func (v *volume) flushDirectLocked() error {
	plan, err := v.snapshotPlan()
	if err != nil {
		return err
	}
	if plan.empty() {
		return nil
	}
	return v.writePlanDirect(plan)
}

// syncData flushes file data that no metadata change covers.
func (v *volume) syncData() error {
	if t, ok := v.hf.(*trackedFile); ok && !t.dataDirty.Load() && (v.j == nil || !v.j.unsynced) {
		return nil
	}
	if err := v.hf.Sync(); err != nil {
		return hostError(err)
	}
	if v.j != nil {
		v.j.unsynced = false
	}
	return nil
}

// snapshotPlan copies the dirty state into block images. The gate is closed
// while it copies.
func (v *volume) snapshotPlan() (*flushPlan, error) {
	v.gate.closeForCopy()
	defer v.gate.openAfterCopy()
	plan := &flushPlan{}

	v.nodeMu.Lock()
	dirty := make([]*node, 0, len(v.dirtyNodes))
	for _, n := range v.dirtyNodes {
		dirty = append(dirty, n)
		n.countedBlocks = 0
	}
	clear(v.dirtyNodes)
	v.dirtyBlocks = 0
	v.nodeMu.Unlock()
	slices.SortFunc(dirty, func(a, b *node) int { return int(a.ino) - int(b.ino) })
	for _, n := range dirty {
		n.snapshot(plan)
	}
	plan.nodes = dirty
	v.updateOrphans(plan, dirty)

	v.mu.Lock()
	err := v.snapshotAllocLocked(plan)
	v.mu.Unlock()
	if err != nil {
		v.restorePlan(plan)
		return nil, err
	}
	return plan, nil
}

// snapshotAllocLocked captures the bitmaps, the descriptors, and the
// superblock. The caller holds v.mu.
func (v *volume) snapshotAllocLocked(p *flushPlan) error {
	p.sbDirty, p.descDirty = v.sbDirty, v.descDirty
	p.allocated = v.allocSinceSnap
	v.allocSinceSnap = false
	p.revokes = v.revokePending
	v.revokePending = nil

	if p.orphanChanged {
		v.setSbU32(sbLastOrphan, v.orphanHead)
		v.sbDirty = true
		p.sbDirty = true
	}
	if v.pendingJournalInode {
		p.inodes = append(p.inodes, v.journalInode)
		p.journalInode = true
		v.pendingJournalInode = false
	}

	descBlocksDirty := make(map[uint32]bool)
	for gi, g := range v.groups {
		if !g.dirty && !v.descDirty {
			continue
		}
		if g.dirty {
			var bm [blockSize]byte
			g.blocks.encode(bm[:])
			fill(bm[bitmapWords*8:], 0xFF)
			p.bitmaps = append(p.bitmaps, blockWrite{g.desc.blockBitmap, bm[:]})
			var ib [blockSize]byte
			g.inodes.encode(ib[:])
			fill(ib[bitmapWords*8:], 0xFF)
			p.bitmaps = append(p.bitmaps, blockWrite{g.desc.inodeBitmap, ib[:]})
			descBlocksDirty[uint32(gi)/descsPerBlock] = true
			snap := groupSnap{gi: uint32(gi)}
			if g.heldBlocks != nil {
				c := *g.heldBlocks
				snap.heldBlocks = &c
			}
			if g.heldInodes != nil {
				c := *g.heldInodes
				snap.heldInodes = &c
			}
			p.groups = append(p.groups, snap)
			// The flush records every block that it writes now. A block that a
			// later free releases must wait for the next flush.
			g.freshBlocks, g.freshInodes = nil, nil
			g.dirty = false
		}
	}
	if v.descDirty {
		for i := uint32(0); i < descBlocks(uint32(len(v.groups))); i++ {
			descBlocksDirty[i] = true
		}
	}
	for bi := range descBlocksDirty {
		img := v.descBlockLocked(bi)
		p.descs = append(p.descs, blockWrite{primaryDescBlock(bi), img})
		bg := bi * descsPerBlock
		for _, off := range []uint32{1, descsPerBlock - 1} {
			if bg+off < uint32(len(v.groups)) {
				p.backups = append(p.backups, blockWrite{metaDescBlock(bg + off), img})
			}
		}
	}
	slices.SortFunc(p.descs, func(a, b blockWrite) int { return cmp.Compare(a.blk, b.blk) })

	v.fillSuperLocked()
	var b0 [blockSize]byte
	copy(b0[superOffset:], v.sb[:])
	p.super = blockWrite{0, b0[:]}
	p.hasSuper = v.sbDirty || len(p.bitmaps) > 0 || len(p.descs) > 0

	// A new group with a superblock copy gets its copy of the superblock and of
	// the descriptor blocks. Later flushes leave the copies as they are, as the
	// kernel does outside a resize. A copy of a backup group starts at byte 0
	// of the first block of the group.
	for gi, g := range v.groups {
		if !g.needsBackup {
			continue
		}
		g.needsBackup = false
		p.backupOf = append(p.backupOf, uint32(gi))
		if hasSuper(uint32(gi)) {
			start := groupStart(uint32(gi))
			p.backups = append(p.backups, blockWrite{start, v.backupSuperLocked(uint32(gi))})
		}
		if hasMetaDesc(uint32(gi)) && uint32(gi)%descsPerBlock != 0 {
			p.backups = append(p.backups, blockWrite{metaDescBlock(uint32(gi)), v.descBlockLocked(uint32(gi) / descsPerBlock)})
		}
	}
	slices.SortFunc(p.backups, func(a, b blockWrite) int { return cmp.Compare(a.blk, b.blk) })
	p.backups = slices.CompactFunc(p.backups, func(a, b blockWrite) bool { return a.blk == b.blk })
	v.sbDirty, v.descDirty = false, false

	// The transaction holds these blocks, so a free of one of them needs a
	// revoke record from now on.
	for _, b := range p.blockNumbers() {
		v.inflight[b] = struct{}{}
	}
	return nil
}

// descBlockLocked returns the image of descriptor block bi.
func (v *volume) descBlockLocked(bi uint32) []byte {
	blk := make([]byte, blockSize)
	for j := uint32(0); j < descsPerBlock; j++ {
		gi := bi*descsPerBlock + j
		if gi >= uint32(len(v.groups)) {
			break
		}
		v.groups[gi].desc.encode(blk[j*descSize:])
	}
	return blk
}

// backupSuperLocked returns the image of the superblock copy of backup group
// gi. The copy describes a volume that is not mounted.
func (v *volume) backupSuperLocked(gi uint32) []byte {
	cp := make([]byte, blockSize)
	copy(cp, v.sb[:])
	le.PutUint16(cp[sbBlockGroupNr:], uint16(gi))
	le.PutUint16(cp[sbState:], stateValid)
	le.PutUint32(cp[sbFeatureIncompat:], le.Uint32(cp[sbFeatureIncompat:])&^incompatRecover)
	return cp
}

func fill(b []byte, x byte) {
	for i := range b {
		b[i] = x
	}
}

// fillSuperLocked refreshes the counters of the superblock image.
func (v *volume) fillSuperLocked() {
	blocks := v.blocksCountLocked()
	v.setSbU32(sbBlocksCountLo, uint32(blocks))
	v.setSbU32(sbBlocksCountHi, uint32(blocks>>32))
	inodeGroups := min(uint32(len(v.groups)), maxInodeGroups)
	v.setSbU32(sbInodesCount, inodeGroups*inodesPerGroup)
	v.setSbU32(sbFreeBlocksLo, uint32(v.freeBlocksTotal))
	v.setSbU32(sbFreeBlocksHi, uint32(v.freeBlocksTotal>>32))
	v.setSbU32(sbFreeInodes, uint32(v.freeInodesTotal))
	v.setSbU16(sbState, v.state)
	v.setSbU32(sbWtime, uint32(v.now().Unix()))
}

// blockImages returns the images of the plan as whole blocks. The inode
// images patch the blocks of the inode table, which the call reads from the
// host file. A block appears once.
func (p *flushPlan) blockImages(hf hostFile) ([]blockWrite, error) {
	inodeBlocks, err := patchInodeBlocks(hf, p.inodes)
	if err != nil {
		return nil, err
	}
	var super []blockWrite
	if p.hasSuper {
		super = []blockWrite{p.super}
	}
	return uniqueWrites(p.leaves, inodeBlocks, p.dirs, p.bitmaps, p.descs, p.backups, super), nil
}

// patchInodeBlocks returns the inode table blocks that the images change. Each
// block holds 16 inodes.
func patchInodeBlocks(hf hostFile, imgs []inodeImage) ([]blockWrite, error) {
	byBlock := make(map[uint64][]*inodeImage)
	var order []uint64
	for i := range imgs {
		blk, _ := inodeLocation(imgs[i].ino)
		if _, ok := byBlock[blk]; !ok {
			order = append(order, blk)
		}
		byBlock[blk] = append(byBlock[blk], &imgs[i])
	}
	slices.Sort(order)
	out := make([]blockWrite, 0, len(order))
	for _, blk := range order {
		buf := make([]byte, blockSize)
		if _, err := hf.ReadAt(buf, int64(blk)*blockSize); err != nil {
			return nil, err
		}
		for _, im := range byBlock[blk] {
			_, off := inodeLocation(im.ino)
			copy(buf[off:off+inodeSize], im.raw[:])
		}
		out = append(out, blockWrite{blk, buf})
	}
	return out, nil
}

// writePlanDirect writes the plan to the home blocks in the order that
// fsckLite can repair, and flushes the host file. A volume without a journal
// uses it.
func (v *volume) writePlanDirect(plan *flushPlan) error {
	inodeBlocks, err := patchInodeBlocks(v.hf, plan.inodes)
	if err != nil {
		v.restorePlan(plan)
		return hostError(err)
	}
	var nodes, groups []blockWrite
	nodes = append(append(append(nodes, plan.leaves...), inodeBlocks...), plan.dirs...)
	groups = append(append(append(groups, plan.bitmaps...), plan.descs...), plan.backups...)

	write := func(list []blockWrite) error {
		for _, w := range list {
			if err := v.writeMeta(w.data, int64(w.blk)*blockSize); err != nil {
				return err
			}
		}
		return nil
	}
	sync := func() error { return hostError(v.hf.Sync()) }
	super := func() error {
		if !plan.hasSuper {
			return nil
		}
		return write([]blockWrite{plan.super})
	}

	// The mount reads the superblock first and rejects a block that lies beyond
	// the volume, so the order depends on the change of the volume size. A volume
	// that grows writes the blocks of the new group, then the new size, and then
	// the inodes that use the new blocks. A volume that shrinks writes the inodes
	// that left the removed groups, then the new size, and then the descriptors.
	// Otherwise the superblock goes last.
	v.mu.Lock()
	now := len(v.groups)
	v.mu.Unlock()
	var steps []func() error
	switch {
	case now > v.diskGroups:
		steps = []func() error{func() error { return write(groups) }, sync, super, sync, func() error { return write(nodes) }, sync}
	case now < v.diskGroups:
		steps = []func() error{func() error { return write(nodes) }, sync, super, sync, func() error { return write(groups) }, sync}
	default:
		steps = []func() error{func() error { return write(nodes) }, func() error { return write(groups) }, sync, super, sync}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			v.restorePlan(plan)
			return err
		}
	}
	v.diskGroups = now
	v.commitPlan(plan)
	v.evictIdle(plan.nodes)
	v.mu.Lock()
	v.flushedOnce = true
	v.mu.Unlock()
	return nil
}

// writePlanJournal commits the plan as a transaction and then writes the
// images to the home blocks.
func (v *volume) writePlanJournal(plan *flushPlan) error {
	images, err := plan.blockImages(v.hf)
	if err != nil {
		v.restorePlan(plan)
		return hostError(err)
	}
	barrier := false
	if t, ok := v.hf.(*trackedFile); ok {
		barrier = plan.allocated && t.dataDirty.Load()
	}
	err = v.commitTxn(images, plan.revokes, barrier)
	if errors.Is(err, errJournalTooBig) {
		return v.writeLargePlan(plan, barrier)
	}
	if err != nil {
		v.restorePlan(plan)
		return err
	}
	v.writeHome(images)
	v.finishPlan(plan)
	return nil
}

// finishPlan releases what the plan held after all of it is durable.
func (v *volume) finishPlan(plan *flushPlan) {
	v.commitPlan(plan)
	v.evictIdle(plan.nodes)
	v.mu.Lock()
	v.flushedOnce = true
	v.mu.Unlock()
}

// writeHome writes the committed images to their home blocks. A failure keeps
// the image in the overlay of the host file and in the pending list, so reads
// stay correct and the next flush writes it again. The transaction is durable,
// so the failure does not fail the flush.
func (v *volume) writeHome(images []blockWrite) {
	t, _ := v.hf.(*trackedFile)
	for _, w := range images {
		if err := v.writeMeta(w.data, int64(w.blk)*blockSize); err != nil && t != nil {
			t.pmu.Lock()
			if t.pending == nil {
				t.pending = make(map[uint64][]byte)
			}
			t.pending[w.blk] = w.data
			t.pmu.Unlock()
		}
	}
	v.j.unsynced = true
}

// writePendingHome retries the home writes that failed after a commit.
func (v *volume) writePendingHome() error {
	t, ok := v.hf.(*trackedFile)
	if !ok {
		return nil
	}
	t.pmu.Lock()
	list := make([]blockWrite, 0, len(t.pending))
	for blk, data := range t.pending {
		list = append(list, blockWrite{blk, data})
	}
	t.pmu.Unlock()
	for _, w := range list {
		if err := v.writeMeta(w.data, int64(w.blk)*blockSize); err != nil {
			return err
		}
		t.pmu.Lock()
		delete(t.pending, w.blk)
		t.pmu.Unlock()
		if v.j != nil {
			v.j.unsynced = true
		}
	}
	return nil
}

// commitPlan releases the holds that the flush covered. It runs after the
// plan is durable.
func (v *volume) commitPlan(p *flushPlan) {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.inflight)
	for _, s := range p.groups {
		if s.gi >= uint32(len(v.groups)) {
			continue
		}
		g := v.groups[s.gi]
		if s.heldBlocks != nil && g.heldBlocks != nil {
			var released bitmap
			for w := range released {
				released[w] = s.heldBlocks[w] & g.heldBlocks[w] &^ g.blocks[w]
			}
			if !released.isZero() {
				if v.hf.Tier() == tierFallback {
					lazyBitmap(&g.punched).or(&released)
				} else {
					lazyBitmap(&g.reclaimPending).or(&released)
				}
			}
			g.heldBlocks.andNot(s.heldBlocks)
			now := g.heldBlocks.count()
			v.heldBlocksTotal -= uint64(g.heldBlockCount - now)
			g.heldBlockCount = now
			if now == 0 {
				g.heldBlocks = nil
			}
		}
		if s.heldInodes != nil && g.heldInodes != nil {
			g.heldInodes.andNot(s.heldInodes)
			now := g.heldInodes.count()
			v.heldInodesTotal -= uint64(g.heldInodeCount - now)
			g.heldInodeCount = now
			if now == 0 {
				g.heldInodes = nil
			}
		}
	}
}

// restorePlan makes the next flush write again what a failed flush tried.
func (v *volume) restorePlan(p *flushPlan) {
	for _, n := range p.nodes {
		n.markAllDirty()
	}
	if p.orphanChanged {
		for _, n := range v.orphans {
			n.markAllDirty()
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.inflight)
	for _, s := range p.groups {
		if s.gi < uint32(len(v.groups)) {
			v.groups[s.gi].dirty = true
		}
	}
	v.sbDirty = v.sbDirty || p.sbDirty
	v.descDirty = v.descDirty || p.descDirty
	v.allocSinceSnap = v.allocSinceSnap || p.allocated
	v.revokePending = append(p.revokes, v.revokePending...)
	if p.journalInode {
		v.pendingJournalInode = true
	}
	for _, gi := range p.backupOf {
		if gi < uint32(len(v.groups)) {
			v.groups[gi].needsBackup = true
		}
	}
}

// writeSuperblockNow writes block 0 and flushes the host file. A mount of a
// volume without a journal uses it to clear the valid bit before the first
// write of a guest.
func (v *volume) writeSuperblockNow() error {
	v.mu.Lock()
	v.fillSuperLocked()
	var b0 [blockSize]byte
	copy(b0[superOffset:], v.sb[:])
	v.sbDirty = false
	v.mu.Unlock()
	if err := v.writeMeta(b0[:], 0); err != nil {
		return err
	}
	return hostError(v.hf.Sync())
}
