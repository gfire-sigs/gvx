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
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
)

// volumeOptions configures openVolume.
type volumeOptions struct {
	// readOnly opens the volume without any write to the host file. A volume
	// that was not unmounted cleanly fails to open read-only.
	readOnly bool
	// deferOrphanCleanup skips orphan cleanup and writable session startup during
	// openVolume until CompleteRestore validates the superblock identity.
	deferOrphanCleanup bool
	// freshFormatted indicates that formatVolume just preallocated the volume
	// densely before openVolume, so free blocks have not been hole-punched.
	freshFormatted bool
	// maxBytes caps the volume size in bytes. Zero uses maxVolumeBytes.
	maxBytes int64
	// now returns the current time. The default is time.Now.
	now func() time.Time
}

// volume is an open ext4lite image. Every method is safe for concurrent use.
//
// The lock order is: node.mu, then volume.mu. flushMu is only held by flush,
// which takes node.mu and volume.mu one after the other.
type volume struct {
	hf hostFile
	// stats counts the host calls on hf as the requests of a block device.
	stats       *blockdev.Stats
	readOnly    bool
	hasMaxBytes bool
	maxGroups   uint32
	maxBytes    int64
	now         func() time.Time

	// flushMu serializes flushes and the close.
	flushMu sync.Mutex

	// gate makes the snapshot of a flush a cut between guest operations.
	gate opGate

	// j is the journal. It is nil when the volume runs without one, for
	// example when group 0 of an old volume has no room for it.
	j *journal
	// journalInode is the image of inode 8, which the next write of metadata
	// adds to the inode table. createJournal sets it.
	journalInode        inodeImage
	pendingJournalInode bool
	// release is the last step of a large plan that a failure interrupted.
	// flushMu protects it.
	release *pendingRelease
	// revokePending lists the blocks that the guest freed since the last
	// snapshot and that a transaction of the current log can hold as metadata.
	// inflight holds the blocks of the transaction that is being written.
	// volume.mu protects both.
	revokePending []uint64
	inflight      map[uint64]struct{}
	// allocSinceSnap is true when a block was allocated since the last
	// snapshot. volume.mu protects it.
	allocSinceSnap bool

	// orphans holds the nodes that have no link and that a guest still holds.
	// Only the snapshot of a flush and the mount use it, so flushMu protects
	// it. orphanHead is the first inode of the chain that the next snapshot
	// writes into the superblock, and orphanChanged tells the snapshot to write
	// it.
	orphans               map[uint32]*node
	orphanHead            uint32
	orphanChanged         bool
	deferredOrphanCleanup bool
	sessionStarted        bool
	savedForCheckpoint    bool
	openedIdentity        volumeIdentity

	// assertGate makes the allocator panic when a caller changes it outside the
	// operation gate. The VFS tests turn it on to find an operation that
	// forgot to enter the gate.
	assertGate atomic.Bool

	// mu protects the allocator state and the fields up to the next blank
	// line.
	mu              sync.Mutex
	punchCond       *sync.Cond
	groups          []*group
	freeBlocksTotal uint64
	freeInodesTotal uint64
	heldBlocksTotal uint64
	heldInodesTotal uint64
	punchingTotal   uint64
	hostBytes       int64
	sbDirty         bool
	descDirty       bool
	sb              [superSize]byte
	state           uint16
	closed          bool
	flushedOnce     bool
	// xattrShares maps each xattr block that several inodes name to its share.
	xattrShares map[uint64]*xattrShare
	// fixups lists the repairs that fsckLite queued for the first mount.
	fixups []func() error
	// diskGroups is the number of groups that the superblock on disk records.
	// The write of a volume without a journal orders its blocks by the change
	// of this number. flushMu protects it.
	diskGroups int
	// fsckMode is true while fsckLite runs. A directory block then skips the
	// entries that cannot be right instead of failing as a whole.
	fsckMode bool
	// repairNotes describes what fsckLite dropped or rebuilt. The filesystem
	// logs the notes at mount, and the tests read them.
	repairNotes []string
	// migTracking is true while a live migration records the written blocks in
	// group.migDirty. EnableMigrationTracking sets it.
	//
	// +checklocks:mu
	migTracking bool
	// migOn mirrors migTracking for trackedFile.WriteAt, which skips v.mu while
	// no migration runs. Only the holder of v.mu writes it.
	migOn atomic.Bool

	// nodeMu protects the node cache, deferred metadata and tree budgets.
	nodeMu          sync.Mutex
	nodes           map[uint32]*node
	dirtyNodes      map[uint32]*node
	pendingOrphans  map[*node]struct{}
	drainingOrphans map[*node]struct{}
	pendingAtimes   map[*node]struct{}
	drainingAtimes  map[*node]struct{}
	// A failed snapshot must still fit alongside changes made during I/O.
	dirtyTree     int
	reservedTree  int
	snapshotTree  int
	mappedWriters int
}

// blocksCountLocked returns the size of the volume in blocks.
func (v *volume) blocksCountLocked() uint64 { return uint64(len(v.groups)) * blocksPerGroup }

// numGroups returns the number of block groups.
func (v *volume) numGroups() uint32 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return uint32(len(v.groups))
}

// setStats binds stats as the block device counter sink of v and its underlying
// countedFile wrapper.
func (v *volume) setStats(stats *blockdev.Stats) {
	if stats == nil {
		return
	}
	v.stats = stats
	if tf, ok := v.hf.(*trackedFile); ok {
		if cf, ok := tf.hostFile.(*countedFile); ok {
			cf.stats = stats
		}
	}
}

func (v *volume) sbU32(off int) uint32       { return le.Uint32(v.sb[off:]) }
func (v *volume) sbU16(off int) uint16       { return le.Uint16(v.sb[off:]) }
func (v *volume) setSbU32(off int, x uint32) { le.PutUint32(v.sb[off:], x) }
func (v *volume) setSbU16(off int, x uint16) { le.PutUint16(v.sb[off:], x) }

// checkSuperblock validates the superblock against the ext4lite profile. A
// volume of another profile is not safe to mount, because the allocator
// assumes the geometry.
func checkSuperblock(sb []byte, hostSize int64) (groups uint32, err error) {
	if le.Uint16(sb[sbMagic:]) != superMagic {
		return 0, corrupt("bad superblock magic %#x", le.Uint16(sb[sbMagic:]))
	}
	checks := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"revision level", uint64(le.Uint32(sb[sbRevLevel:])), 1},
		{"log block size", uint64(le.Uint32(sb[sbLogBlockSize:])), 2},
		{"blocks per group", uint64(le.Uint32(sb[sbBlocksPerGroup:])), blocksPerGroup},
		{"clusters per group", uint64(le.Uint32(sb[sbClustersPerGrp:])), blocksPerGroup},
		{"inodes per group", uint64(le.Uint32(sb[sbInodesPerGroup:])), inodesPerGroup},
		{"inode size", uint64(le.Uint16(sb[sbInodeSize:])), inodeSize},
		{"descriptor size", uint64(le.Uint16(sb[sbDescSize:])), descSize},
		{"first data block", uint64(le.Uint32(sb[sbFirstDataBlock:])), 0},
		{"first inode", uint64(le.Uint32(sb[sbFirstIno:])), firstIno},
		{"compat features", uint64(le.Uint32(sb[sbFeatureCompat:]) &^ compatHasJournal), featCompat},
		{"incompat features", uint64(le.Uint32(sb[sbFeatureIncompat:]) &^ incompatRecover), featIncompat},
		{"ro_compat features", uint64(le.Uint32(sb[sbFeatureRoCompat:])), featRoCompat},
		{"first meta_bg", uint64(le.Uint32(sb[sbFirstMetaBG:])), 0},
		{"reserved gdt blocks", uint64(le.Uint16(sb[sbReservedGDT:])), 0},
	}
	for _, c := range checks {
		if c.got != c.want {
			return 0, corrupt("superblock %s is %d, want %d", c.name, c.got, c.want)
		}
	}
	blocks := uint64(le.Uint32(sb[sbBlocksCountLo:])) | uint64(le.Uint32(sb[sbBlocksCountHi:]))<<32
	if blocks == 0 || blocks%blocksPerGroup != 0 || blocks/blocksPerGroup > maxGroups {
		return 0, corrupt("superblock block count %d is not 1 to %d groups", blocks, maxGroups)
	}
	groups = uint32(blocks / blocksPerGroup)
	wantInodes := uint64(min(groups, maxInodeGroups)) * inodesPerGroup
	if got := uint64(le.Uint32(sb[sbInodesCount:])); got != wantInodes {
		return 0, corrupt("superblock inode count %d, want %d", got, wantInodes)
	}
	return groups, nil
}

// openVolume mounts the image in hf. It checks the superblock and the group
// descriptors, loads the bitmaps, and runs fsckLite when the last mount did not
// end cleanly. A writable mount clears the valid bit before it returns, so a
// crash after that point triggers fsckLite at the next mount.
func openVolume(hf hostFile, opts volumeOptions) (*volume, error) {
	if err := ValidateMaxBytes(opts.maxBytes); err != nil {
		return nil, err
	}
	limitGroups := uint32(maxGroups)
	limitBytes := int64(maxVolumeBytes)
	if opts.maxBytes > 0 {
		limitGroups = uint32(opts.maxBytes / groupBytes)
		limitBytes = opts.maxBytes
	}
	// Every host call goes through a countedFile. mountHostFile wraps the file
	// before it formats it, so the counters include the writes of mkfs.
	counted, ok := hf.(*countedFile)
	if !ok {
		counted = &countedFile{hostFile: hf, stats: blockdev.NewStats(nil)}
		hf = counted
	}
	v := &volume{
		hf:          hf,
		stats:       counted.stats,
		readOnly:    opts.readOnly,
		hasMaxBytes: opts.maxBytes > 0,
		maxGroups:   limitGroups,
		maxBytes:    limitBytes,
		now:         opts.now,
		nodes:       make(map[uint32]*node),
		dirtyNodes:  make(map[uint32]*node),
	}
	// Every write to the image goes through v.hf, so one wrapper sees them all.
	v.hf = &trackedFile{hostFile: hf, v: v}
	v.gate.init()
	v.punchCond = sync.NewCond(&v.mu)
	v.inflight = make(map[uint64]struct{})
	v.orphans = make(map[uint32]*node)
	if v.now == nil {
		v.now = time.Now
	}
	size, err := hf.Size()
	if err != nil {
		return nil, hostError(err)
	}
	if opts.maxBytes > 0 && size > opts.maxBytes {
		return nil, fmt.Errorf("%w: host file has %d bytes, limit is %d bytes", ErrVolumeExceedsMaxBytes, size, opts.maxBytes)
	}
	v.hostBytes = size
	var block0 [blockSize]byte
	if _, err := hf.ReadAt(block0[:], 0); err != nil {
		return nil, hostError(err)
	}
	copy(v.sb[:], block0[superOffset:superOffset+superSize])
	groups, err := checkSuperblock(v.sb[:], size)
	if err != nil {
		return nil, err
	}
	if groups > v.maxGroups {
		return nil, fmt.Errorf("%w: superblock has %d groups (%d bytes), limit is %d bytes", ErrVolumeExceedsMaxBytes, groups, int64(groups)*groupBytes, v.maxBytes)
	}
	v.state = le.Uint16(v.sb[sbState:])

	// A journal that holds committed transactions is applied before any other
	// metadata is read, because the transactions can change every block.
	if v.j, err = v.loadJournal(); err != nil {
		return nil, err
	}
	onDiskClean := v.state&stateValid != 0 && v.state&stateError == 0 && (v.j == nil || !v.j.needsReplay(v.sb[:]))
	recovered := false
	if v.j != nil {
		v.j.seq = v.j.super.sequence
		if v.j.needsReplay(v.sb[:]) {
			if opts.readOnly {
				return nil, corrupt("the journal holds transactions and a read-only mount cannot replay them")
			}
			if err := v.replayJournal(v.j); err != nil {
				return nil, err
			}
			recovered = true
			if groups, err = checkSuperblock(v.sb[:], size); err != nil {
				return nil, err
			}
			if groups > v.maxGroups {
				return nil, fmt.Errorf("%w: recovered superblock has %d groups (%d bytes), limit is %d bytes", ErrVolumeExceedsMaxBytes, groups, int64(groups)*groupBytes, v.maxBytes)
			}
			v.state = le.Uint16(v.sb[sbState:])
			// The replay can change the size of the volume and the journal
			// inode. The journal state from before the replay can then name
			// blocks beyond the end of the volume. The mount reads the journal
			// again and fails when the new superblock does not accept it.
			if v.j, err = v.loadJournal(); err != nil {
				return nil, err
			}
			if v.j != nil {
				v.j.seq = v.j.super.sequence
			}
		}
	}

	if err := v.loadGroups(groups, opts.freshFormatted); err != nil {
		return nil, err
	}
	v.diskGroups = int(groups)
	if v.hf.Tier() != tierFallback {
		if want := int64(groups) * groupBytes; size < want {
			if opts.readOnly {
				return nil, corrupt("host file has %d bytes, the volume needs %d", size, want)
			}
			if err := hf.EnsureSize(want); err != nil {
				return nil, hostError(err)
			}
			v.hostBytes = want
		}
	}

	// A volume with a journal is consistent after a replay. A volume without a
	// journal, or one that an unknown writer left unclean, needs the repair.
	unclean := v.state&stateValid == 0 && !recovered
	repair := v.state&stateError != 0 || unclean
	if repair {
		if err := v.fsckLite(); err != nil {
			return nil, err
		}
	}
	if err := v.reclaimLeakedBlocks(); err != nil {
		return nil, err
	}
	root, err := v.getNode(rootIno)
	if err != nil {
		return nil, err
	}
	if !root.isDir() {
		return nil, corrupt("root inode is not a directory")
	}
	root.mu.Lock()
	err = root.loadDirLocked()
	root.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := v.runFixups(); err != nil {
		return nil, err
	}
	v.openedIdentity = v.captureIdentity(onDiskClean)
	if v.readOnly {
		return v, nil
	}
	if opts.deferOrphanCleanup {
		v.deferredOrphanCleanup = true
		return v, nil
	}
	repairJournal := repair && v.j != nil
	if repairJournal {
		// An empty log counts as recovery once its session header reaches
		// disk. Make the repair marker durable first, even for an image
		// that originally lacked only the valid bit.
		v.state |= stateError
		if err := v.writeSuperblockNow(); err != nil {
			return nil, err
		}
	}
	if err := v.ensureSessionStartedLocked(); err != nil {
		return nil, err
	}
	if repairJournal {
		// Commit the cleared marker with the repaired tree. In particular,
		// an extent leaf and its directory inode must change together.
		v.state &^= stateError
		v.sbDirty = true
		if err := v.flushLocked(); err != nil {
			return nil, err
		}
	}
	// A crash can leave inodes that a guest unlinked and still held open.
	cleaned, err := v.cleanOrphans()
	if err != nil {
		return nil, err
	}
	if !onDiskClean {
		if err := v.recoverShrinkLocked(); err != nil {
			return nil, err
		}
	} else if cleaned {
		if err := v.flushLocked(); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// recoverShrinkLocked flushes post-recovery metadata, compacts and truncates
// empty trailing groups, and punches remaining free runs when mounting an
// image whose previous session ended without a clean unmount.
func (v *volume) recoverShrinkLocked() error {
	if err := v.flushLocked(); err != nil {
		return err
	}
	if err := v.compactLocked(); err != nil {
		return err
	}
	v.mu.Lock()
	removed := v.trimGroupsLocked()
	v.mu.Unlock()
	if removed > 0 {
		if err := v.flushLocked(); err != nil {
			return err
		}
		if v.j != nil {
			if err := v.resetLog(); err != nil {
				return err
			}
		}
		v.mu.Lock()
		want := int64(len(v.groups)) * groupBytes
		v.mu.Unlock()
		if size, err := v.hf.Size(); err == nil && size > want {
			if err := v.hf.Truncate(want); err != nil {
				return hostError(err)
			}
			v.mu.Lock()
			v.hostBytes = want
			v.mu.Unlock()
		}
	}
	v.punchAllFreeBestEffortLocked(1)
	return nil
}

// ensureSessionStarted starts the writable superblock or journal session if it
// is not yet active.
func (v *volume) ensureSessionStarted() error {
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	return v.ensureSessionStartedLocked()
}

// ensureSessionStartedLocked starts the writable superblock or journal session.
// The caller holds flushMu or owns the volume before publication.
func (v *volume) ensureSessionStartedLocked() error {
	if v.readOnly || v.sessionStarted {
		return nil
	}
	if v.j == nil && !disableJournalUpgrade.Load() && !v.deferredOrphanCleanup {
		// An old volume gets a journal when group 0 has room for it.
		if ok, err := v.createJournal(true); err != nil {
			return err
		} else if ok {
			if err := v.flushDirectLocked(); err != nil {
				return err
			}
		}
	}
	v.mu.Lock()
	v.setSbU16(sbMntCount, v.sbU16(sbMntCount)+1)
	v.mu.Unlock()
	if v.j != nil {
		if err := v.startSession(); err != nil {
			return err
		}
	} else {
		// Clear the valid bit first. The next mount runs fsckLite when this
		// mount ends abnormally.
		v.mu.Lock()
		v.state &^= stateValid
		v.sbDirty = true
		v.mu.Unlock()
		if err := v.writeSuperblockNow(); err != nil {
			return err
		}
	}
	v.sessionStarted = true
	v.savedForCheckpoint = false
	return nil
}

// loadGroups reads the group descriptors and the bitmaps.
func (v *volume) loadGroups(n uint32, freshFormatted bool) error {
	v.groups = make([]*group, n)
	var blk [blockSize]byte
	for gi := uint32(0); gi < n; gi++ {
		if gi%descsPerBlock == 0 {
			descBlk := primaryDescBlock(gi / descsPerBlock)
			if _, err := v.hf.ReadAt(blk[:], int64(descBlk)*blockSize); err != nil {
				return hostError(err)
			}
		}
		g := &group{}
		g.desc.decode(blk[(gi%descsPerBlock)*descSize:])
		if g.desc.blockBitmap != blockBitmapBlock(gi) || g.desc.inodeBitmap != inodeBitmapBlock(gi) || g.desc.inodeTable != inodeTableStart(gi) {
			return corrupt("group %d descriptor places its metadata at %d, %d, %d", gi, g.desc.blockBitmap, g.desc.inodeBitmap, g.desc.inodeTable)
		}
		var bm [blockSize]byte
		if _, err := v.hf.ReadAt(bm[:], int64(g.desc.blockBitmap)*blockSize); err != nil {
			return hostError(err)
		}
		g.blocks.decode(bm[:])
		if _, err := v.hf.ReadAt(bm[:], int64(g.desc.inodeBitmap)*blockSize); err != nil {
			return hostError(err)
		}
		g.inodes.decode(bm[:])
		if gi == 0 {
			// The reserved inodes are never free. A damaged bitmap that frees
			// one would let the allocator hand out an inode that the volume
			// cannot load again, so the mount sets the bits and writes them with
			// the next flush.
			for i := uint32(0); i < firstIno-1; i++ {
				if !g.inodes.test(i) {
					g.inodes.set(i)
					g.dirty = true
				}
			}
		}
		if gi >= maxInodeGroups {
			for i := uint32(0); i < inodesPerGroup; i++ {
				if !g.inodes.test(i) {
					g.inodes.set(i)
					g.dirty = true
				}
			}
		}
		for b := uint32(0); b < metaBlocksOf(gi); b++ {
			if !g.blocks.test(b) {
				return corrupt("group %d block bitmap frees metadata block %d", gi, b)
			}
		}
		if !v.readOnly && !freshFormatted {
			var p bitmap
			for w := range g.blocks {
				p[w] = ^g.blocks[w]
			}
			if !p.isZero() {
				g.punched = &p
			}
		}
		free := blocksPerGroup - g.blocks.count()
		if g.desc.freeBlocks != free && !v.readOnly {
			// A crash in the last step of a large plan leaves an old count.
			g.dirty = true
		}
		g.desc.freeBlocks = free
		g.desc.freeInodes = inodesPerGroup - g.inodes.count()
		v.groups[gi] = g
		v.freeBlocksTotal += uint64(g.desc.freeBlocks)
		v.freeInodesTotal += uint64(g.desc.freeInodes)
	}
	return nil
}

// close performs the unmount. It compacts the trailing groups, flushes the
// metadata, truncates the host file, marks the volume clean, and releases the
// host file. A second call returns nil.
func (v *volume) close() error {
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return nil
	}
	v.closed = true
	if v.punchCond != nil {
		v.punchCond.Broadcast()
	}
	v.mu.Unlock()
	// The unmount frees blocks with no guest operation running.
	v.assertGate.Store(false)

	var errs []error
	if !v.readOnly && v.sessionStarted && !v.savedForCheckpoint {
		if err := v.shutdownLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := v.hf.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// statfsInfo is the result of volume.statfs.
type statfsInfo struct {
	blocks, bfree uint64
	files, ffree  uint64
}

// statfs reports the space of the volume. The free space adds the room that the
// volume can still gain by new groups, limited by the size limit of 64 TiB and
// by the free space of the host volume.
func (v *volume) statfs() statfsInfo {
	v.mu.Lock()
	defer v.mu.Unlock()
	groups := uint64(len(v.groups))
	var meta uint64
	for gi := range v.groups {
		meta += uint64(metaBlocksOf(uint32(gi)))
	}
	total := groups*blocksPerGroup - meta
	limitGroups := uint64(v.maxGroups)
	if limitGroups == 0 {
		limitGroups = maxGroups
	}
	growBlocks := uint64(0)
	if groups < limitGroups {
		growBlocks = (limitGroups - groups) * (blocksPerGroup - 2 - 2 - inodeTableBlocks)
		if avail, err := v.hf.AvailBytes(); err == nil {
			growBlocks = min(growBlocks, avail/blockSize)
		}
	}
	inodeLimitGroups := min(limitGroups, maxInodeGroups)
	growInodes := uint64(0)
	if groups < inodeLimitGroups {
		growInodes = (inodeLimitGroups - groups) * inodesPerGroup
		growInodes = min(growInodes, growBlocks)
	}
	inodeGroups := min(groups, maxInodeGroups)
	return statfsInfo{
		blocks: total + growBlocks,
		bfree:  v.freeBlocksTotal + growBlocks,
		files:  inodeGroups*inodesPerGroup + growInodes,
		ffree:  v.freeInodesTotal + growInodes,
	}
}

// errVolumeClosed reports a use of a volume after close.
var errVolumeClosed = fmt.Errorf("ext4lite: the volume is closed: %w", linuxerr.EIO)
