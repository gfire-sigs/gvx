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

// A guest can unlink a file and keep it open. The inode then has no link, but
// its blocks stay in use until the last descriptor closes. A crash in between
// would leak the blocks, because no directory names the inode, and a journaled
// volume has no tree walk to find them.
//
// ext4 solves this with the orphan list. The superblock field s_last_orphan
// names the first inode of a list, and the field i_dtime of each inode in the
// list names the next one. The mount frees every inode of the list. ext4lite
// keeps the same format, so the Linux kernel can clean the list too.
//
// The list contains zero-link nodes still held by the guest or pending
// destruction. A flush changes each removed inode and its predecessor in the
// same transaction, so a crash leaves a valid chain of the remaining inodes.

import (
	"slices"
)

// orphanBatchLimit leaves room for each orphan's inode, predecessor, shared
// xattr block and allocator metadata, as well as a batch of atime updates.
// A large release can stage block bitmaps separately from the inode changes.
func (v *volume) orphanBatchLimit() int {
	if v.j == nil {
		return maxDirtyNodes
	}
	return min(maxDirtyNodes, max(1, int(v.j.logCapacity())/16))
}

// canReapOrphanLocked reports whether an ordinary transaction has room for
// an eager reclaim. The caller holds nodeMu.
func (v *volume) canReapOrphanLocked() bool {
	if len(v.dirtyNodes) >= v.orphanBatchLimit() {
		return false
	}
	if v.j == nil {
		return true
	}
	trees := v.snapshotTree + v.dirtyTree + v.reservedTree
	return trees < maxDirtyTree && txnBlocks(trees+4*len(v.dirtyNodes)+4, 0) <= v.j.logCapacity()
}

// queueOrphanLocked schedules n for destruction. The caller holds nodeMu.
func (v *volume) queueOrphanLocked(n *node) {
	if _, queued := v.drainingOrphans[n]; queued {
		return
	}
	if v.pendingOrphans == nil {
		v.pendingOrphans = make(map[*node]struct{})
	}
	v.pendingOrphans[n] = struct{}{}
}

// hasDeferredMetadata reports whether the current flush still owes a batch.
// Entries added after its initial cut wait for the next flush.
func (v *volume) hasDeferredMetadata() bool {
	v.nodeMu.Lock()
	defer v.nodeMu.Unlock()
	return len(v.drainingOrphans) != 0 || len(v.drainingAtimes) != 0
}

// admitDeferredMetadata puts one maintenance batch in an otherwise empty
// snapshot. The caller holds flushMu and keeps the operation gate closed.
func (v *volume) admitDeferredMetadata() error {
	limit := v.orphanBatchLimit()
	var orphans, atimes [maxDirtyNodes]*node
	var no, na int
	v.nodeMu.Lock()
	if len(v.dirtyNodes) != 0 {
		v.nodeMu.Unlock()
		return nil
	}
	for n := range v.drainingOrphans {
		orphans[no] = n
		no++
		if no == limit {
			break
		}
	}
	for n := range v.drainingAtimes {
		atimes[na] = n
		na++
		if na == limit {
			break
		}
	}
	v.nodeMu.Unlock()
	if no != 0 {
		v.mu.Lock()
		closing := v.closed
		v.mu.Unlock()
		for _, n := range orphans[:no] {
			if err := v.reapDeferredOrphan(n, closing); err != nil {
				return err
			}
		}
	}
	for _, n := range atimes[:na] {
		n.mu.Lock()
		v.nodeMu.Lock()
		_, queued := v.drainingAtimes[n]
		v.nodeMu.Unlock()
		if queued {
			// markDirtyLocked removes the queue entry. If this batch reaped
			// the inode, destroyLocked already removed it.
			n.markDirtyLocked()
		}
		n.mu.Unlock()
	}
	return nil
}

func (v *volume) reapDeferredOrphan(n *node, closing bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	v.nodeMu.Lock()
	delete(v.drainingOrphans, n)
	reap := (n.refs == 0 || closing) && n.links == 0 && !n.deleted
	if !reap && !n.dirtyInode && !n.dirtyLeaf && !n.dirtyXattr && !n.snapshotting {
		v.evictNodeLocked(n)
	}
	v.nodeMu.Unlock()
	if reap {
		return n.destroyLocked()
	}
	return nil
}

// updateOrphans refreshes the set of orphan nodes from the nodes that the
// snapshot copied. When the set changes, it rebuilds the chain and adds the
// changed inodes to the plan. The gate is closed.
func (v *volume) updateOrphans(p *flushPlan, dirty []*node) {
	changed := false
	for _, n := range dirty {
		n.mu.Lock()
		live := n.links == 0 && !n.deleted && n.ino >= firstIno
		n.mu.Unlock()
		_, in := v.orphans[n.ino]
		switch {
		case live && !in:
			v.orphans[n.ino] = n
			changed = true
		case !live && in:
			delete(v.orphans, n.ino)
			n.mu.Lock()
			n.orphan = false
			if !n.deleted {
				// A linkat gave the node a name again. An inode in use has no
				// deletion time, and the snapshot above wrote the old one.
				n.dtime = 0
				p.inodes = append(p.inodes, n.serializeLocked())
			}
			n.mu.Unlock()
			changed = true
		}
	}
	if !changed {
		return
	}
	inos := make([]uint32, 0, len(v.orphans))
	for ino := range v.orphans {
		inos = append(inos, ino)
	}
	slices.Sort(inos)
	v.orphanHead = 0
	if len(inos) > 0 {
		v.orphanHead = inos[0]
	}
	for i, ino := range inos {
		var next uint32
		if i+1 < len(inos) {
			next = inos[i+1]
		}
		n := v.orphans[ino]
		n.mu.Lock()
		if !n.orphan || n.dtime != next {
			n.orphan = true
			n.dtime = next
			p.inodes = append(p.inodes, n.serializeLocked())
			p.orphanLinks = append(p.orphanLinks, n)
		}
		n.mu.Unlock()
	}
	p.orphanChanged = true
}

// cleanOrphans frees the inodes of the orphan list. A writable mount calls it
// after the volume loaded its groups. The frees go to the first transaction.
func (v *volume) cleanOrphans() (bool, error) {
	head := v.sbU32(sbLastOrphan)
	if head == 0 {
		return false, nil
	}
	inodes := v.numGroups() * inodesPerGroup
	seen := make(map[uint32]bool)
	for ino := head; ino != 0; {
		if ino < firstIno || ino > inodes || seen[ino] {
			// The rest of the chain is damaged. Dropping it leaks the inodes
			// that it names, and an offline check finds them.
			break
		}
		seen[ino] = true
		blk, off := inodeLocation(ino)
		var buf [blockSize]byte
		if _, err := v.hf.ReadAt(buf[:], int64(blk)*blockSize); err != nil {
			return false, hostError(err)
		}
		raw := buf[off : off+inodeSize]
		next := le.Uint32(raw[inDtime:])
		if le.Uint16(raw[inLinks:]) == 0 {
			// parseInode refuses an inode with no link. The orphan is about to
			// go, so the parse sees one link and the node then drops it.
			le.PutUint16(raw[inLinks:], 1)
			// A damaged orphan is not worth a failed mount. The inode and its
			// blocks stay allocated until an offline check finds them.
			if n, err := v.parseInode(ino, raw); err == nil {
				n.links = 0
				n.mu.Lock()
				_ = n.destroyLocked()
				n.mu.Unlock()
			}
		}
		ino = next
		if v.flushDue() {
			// Each flush drops a part of the list, so a long list does not need one
			// large transaction. The rest of the list stays valid.
			v.mu.Lock()
			v.setSbU32(sbLastOrphan, ino)
			v.sbDirty = true
			v.mu.Unlock()
			if err := v.flushLocked(); err != nil {
				return false, err
			}
		}
	}
	v.mu.Lock()
	v.setSbU32(sbLastOrphan, 0)
	v.sbDirty = true
	v.mu.Unlock()
	return true, nil
}

// completeDeferredOrphans sweeps unreferenced inodes from the on-disk orphan
// list after CompleteRestore rebinds active VFS inodes. It then rebuilds the
// active orphan chain for surviving zero-link nodes.
func (v *volume) completeDeferredOrphans() error {
	v.flushMu.Lock()
	defer v.flushMu.Unlock()

	v.mu.Lock()
	head := v.sbU32(sbLastOrphan)
	v.mu.Unlock()

	changed := false
	if head != 0 {
		inodes := v.numGroups() * inodesPerGroup
		seen := make(map[uint32]bool)
		for ino := head; ino != 0; {
			if ino < firstIno || ino > inodes || seen[ino] {
				break
			}
			seen[ino] = true
			blk, off := inodeLocation(ino)
			var buf [blockSize]byte
			if _, err := v.hf.ReadAt(buf[:], int64(blk)*blockSize); err != nil {
				return hostError(err)
			}
			raw := buf[off : off+inodeSize]
			next := le.Uint32(raw[inDtime:])

			v.nodeMu.Lock()
			bound := v.nodes[ino]
			v.nodeMu.Unlock()

			if bound == nil && le.Uint16(raw[inLinks:]) == 0 {
				var rawCopy [inodeSize]byte
				copy(rawCopy[:], raw)
				le.PutUint16(rawCopy[inLinks:], 1)
				if n, err := v.parseInode(ino, rawCopy[:]); err == nil {
					n.links = 0
					v.gate.enterInner()
					n.mu.Lock()
					_ = n.destroyLocked()
					n.mu.Unlock()
					v.gate.exit()
					changed = true
				}
			}
			ino = next
		}
	}

	// Rebuild v.orphans for all rebound open nodes that have zero links.
	clear(v.orphans)
	v.nodeMu.Lock()
	nodes := make([]*node, 0, len(v.nodes))
	for ino, n := range v.nodes {
		if ino >= firstIno {
			nodes = append(nodes, n)
		}
	}
	v.nodeMu.Unlock()
	for _, n := range nodes {
		n.mu.RLock()
		live := n.links == 0 && !n.deleted
		n.mu.RUnlock()
		if live {
			v.orphans[n.ino] = n
		}
	}

	inos := make([]uint32, 0, len(v.orphans))
	for ino := range v.orphans {
		inos = append(inos, ino)
	}
	slices.Sort(inos)
	v.orphanHead = 0
	if len(inos) > 0 {
		v.orphanHead = inos[0]
	}
	for i, ino := range inos {
		var next uint32
		if i+1 < len(inos) {
			next = inos[i+1]
		}
		n := v.orphans[ino]
		n.mu.Lock()
		n.orphan = true
		if n.dtime != next {
			n.dtime = next
			n.markDirtyLocked()
			changed = true
		}
		n.mu.Unlock()
	}

	v.mu.Lock()
	if v.sbU32(sbLastOrphan) != v.orphanHead {
		v.setSbU32(sbLastOrphan, v.orphanHead)
		v.sbDirty = true
		changed = true
	}
	v.mu.Unlock()
	v.deferredOrphanCleanup = false

	if changed && !v.readOnly {
		return v.flushLocked()
	}
	return nil
}
