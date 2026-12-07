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
	"os"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/chunkcache"
)

const (
	// MinVolumeBytes is the smallest valid VolumeOptions.MaxBytes value (one 16 MiB group).
	MinVolumeBytes int64 = groupBytes
	// MaxVolumeBytes is the largest valid VolumeOptions.MaxBytes value (64 TiB).
	MaxVolumeBytes int64 = maxVolumeBytes
)

var (
	// ErrVolumeInUse is the error of OpenVolume when another handle holds a
	// conflicting lock on the host file.
	ErrVolumeInUse = errVolumeInUse

	// ErrInvalidVolumeSize reports an out-of-range or unaligned VolumeOptions.MaxBytes value.
	ErrInvalidVolumeSize = errors.New("ext4lite: volume size limit must be a multiple of 16 MiB between 16 MiB and 64 TiB")

	// ErrVolumeExceedsMaxBytes reports that an existing or recovered volume exceeds VolumeOptions.MaxBytes.
	ErrVolumeExceedsMaxBytes = errors.New("ext4lite: volume image exceeds configured size limit")
)

// ValidateMaxBytes validates a volume size limit against the 16 MiB group
// geometry. Zero is valid and preserves the 64 TiB maximum.
func ValidateMaxBytes(maxBytes int64) error {
	if maxBytes == 0 {
		return nil
	}
	if maxBytes < MinVolumeBytes || maxBytes > MaxVolumeBytes || maxBytes%MinVolumeBytes != 0 {
		return fmt.Errorf("%w: got %d bytes", ErrInvalidVolumeSize, maxBytes)
	}
	return nil
}

// VolumeLockMode describes the advisory OS lock state of a volume image file.
type VolumeLockMode uint8

const (
	// VolumeLockNone reports that no open handle holds a shared or exclusive lock.
	VolumeLockNone VolumeLockMode = iota
	// VolumeLockShared reports that one or more read-only handles hold shared locks.
	VolumeLockShared
	// VolumeLockExclusive reports that a writable handle holds an exclusive lock.
	VolumeLockExclusive
)

// String returns the canonical lock mode name.
func (m VolumeLockMode) String() string {
	switch m {
	case VolumeLockNone:
		return "none"
	case VolumeLockShared:
		return "shared"
	case VolumeLockExclusive:
		return "exclusive"
	default:
		return "unknown"
	}
}

// VolumeOptions configures OpenVolume.
type VolumeOptions struct {
	// ReadOnly opens the image without any write and acquires a shared OS lock
	// so concurrent read-only sandboxes can mount the image together. It fails
	// when the last mount did not end cleanly or when a writer holds LOCK_EX.
	ReadOnly bool

	// DeferOrphanCleanup preserves the on-disk orphan inode list during
	// OpenVolume so CompleteRestore can rebind open unlinked and O_TMPFILE
	// inodes before sweeping unreferenced orphans.
	DeferOrphanCleanup bool

	// MaxBytes caps the image in bytes. Zero preserves the existing limit.
	MaxBytes int64

	// Durability makes the sync calls of a guest return before the host
	// flush of their changes, and it receives the durability events. The
	// caller must hold every output of the guest until the volume reports
	// the promises of that moment as durable. A nil value keeps the host
	// flush inside each sync call. A read-only volume ignores the field.
	Durability DurabilityObserver
}

// Volume is an open image in one host file. The sandbox opens the volume
// before the host lockdown. After the lockdown, the volume needs only reads,
// writes, and the space calls on the file that is already open.
type Volume struct {
	v *volume

	// chunkMem backs the page-cache chunks of mapped files. See SetChunkMemory.
	chunkMem chunkcache.ChunkMemoryHolder
	// mounted is set by the first mount. A volume serves one filesystem.
	mounted atomic.Bool
	// liveFS reports whether a VFS filesystem backed by this volume has not yet
	// finished Release.
	liveFS       atomic.Bool
	liveUniqueID atomic.Pointer[string]
	// dataSync writes the mapped pages of the mounted file system. The mount
	// sets it.
	dataSync atomic.Pointer[dataSyncHook]
}

// MaxBytes returns the configured byte cap of vol, or zero when uncapped.
func (vol *Volume) MaxBytes() int64 {
	if vol == nil || vol.v == nil || !vol.v.hasMaxBytes {
		return 0
	}
	return vol.v.maxBytes
}

// IsLiveFilesystem reports whether a mounted or lazy-detached VFS filesystem
// still holds references to vol.
func (vol *Volume) IsLiveFilesystem() bool {
	return vol != nil && vol.liveFS.Load()
}

// LiveUniqueID returns the VFS filesystem UniqueID bound to vol and true while
// a mounted or lazy-detached filesystem still holds references to vol.
func (vol *Volume) LiveUniqueID() (string, bool) {
	if vol == nil || !vol.liveFS.Load() {
		return "", false
	}
	if p := vol.liveUniqueID.Load(); p != nil {
		return *p, true
	}
	return "", true
}

// OpenVolume takes ownership of f. It formats the file as a new volume when
// the file is empty, and it mounts the existing image otherwise. Read-only
// opens acquire a shared lock and writable opens acquire an exclusive lock,
// returning ErrVolumeInUse on lock conflict. On an error, OpenVolume closes f.
func OpenVolume(f *os.File, opts VolumeOptions) (*Volume, error) {
	if err := ValidateMaxBytes(opts.MaxBytes); err != nil {
		if f != nil {
			_ = f.Close()
		}
		return nil, err
	}
	hf, err := newHostFileMode(f, opts.ReadOnly)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !opts.ReadOnly {
		// A crash recovery test records the calls to the host file.
		traced, err := traceHostFile(hf, f.Name())
		if err != nil {
			_ = hf.Close()
			return nil, err
		}
		hf = traced
	}
	v, err := mountHostFile(hf, opts)
	if err != nil {
		_ = hf.Close()
		return nil, err
	}
	return &Volume{v: v}, nil
}

// ProbeVolumeLock probes the current OS lock state of path without blocking.
func ProbeVolumeLock(path string) (VolumeLockMode, error) {
	return probeVolumeLock(path)
}

// ProbeVolumeInUse reports whether any shared reader or exclusive writer
// currently holds a lock on path.
func ProbeVolumeInUse(path string) (bool, error) {
	mode, err := probeVolumeLock(path)
	if err != nil {
		return false, err
	}
	return mode != VolumeLockNone, nil
}

// RemoveVolumeFile deletes path while preventing concurrent mounts. It returns
// ErrVolumeInUse when any shared reader or exclusive writer holds the lock.
func RemoveVolumeFile(path string) error {
	return removeVolumeFile(path)
}

func mountHostFile(hf hostFile, opts VolumeOptions) (*volume, error) {
	if err := ValidateMaxBytes(opts.MaxBytes); err != nil {
		return nil, err
	}
	hf = &countedFile{hostFile: hf, stats: blockdev.NewStats(nil)}
	size, err := hf.Size()
	if err != nil {
		return nil, hostError(err)
	}
	if opts.MaxBytes > 0 && size > opts.MaxBytes {
		return nil, fmt.Errorf("%w: host file has %d bytes, limit is %d bytes", ErrVolumeExceedsMaxBytes, size, opts.MaxBytes)
	}
	freshFormatted := false
	if !opts.ReadOnly && !opts.DeferOrphanCleanup {
		fresh := size == 0
		if !fresh {
			var err error
			if fresh, err = unfinishedFormat(hf); err != nil {
				return nil, err
			}
		}
		if fresh {
			if err := formatVolume(hf, time.Now()); err != nil {
				return nil, err
			}
			freshFormatted = true
		}
	}
	return openVolume(hf, volumeOptions{
		readOnly:           opts.ReadOnly,
		deferOrphanCleanup: opts.DeferOrphanCleanup,
		freshFormatted:     freshFormatted,
		maxBytes:           opts.MaxBytes,
		durability:         opts.Durability,
	})
}

// Close performs the clean unmount: it compacts and trims the trailing groups,
// flushes the metadata, truncates the host file, punches interior free space,
// marks the image clean, and closes the host file. A second call returns nil.
func (vol *Volume) Close() error {
	return vol.v.close()
}

// Sync commits every dirty metadata block in the required order and makes the
// changes before the call durable.
func (vol *Volume) Sync() error {
	return vol.v.sync()
}

// BlockExtent is a run of contiguous 4 KiB physical blocks of the image. Block
// is the number of the first block, so the run starts at the byte offset
// Block*4096 of the host file.
type BlockExtent struct {
	Block uint64
	Count uint64
}

// ErrMigrationTrackingOff is the error of DrainDirtyBlocks before
// EnableMigrationTracking.
var ErrMigrationTrackingOff = errors.New("ext4lite: migration tracking is off")

// AllocatedBlocks returns every allocated block of the volume as runs in
// ascending order. The runs cover the metadata blocks of every group, the file
// data, the directory blocks, the extent leaves, and the attribute blocks. A
// pre-copy pass sends these blocks and skips every free block.
//
// Call EnableMigrationTracking before AllocatedBlocks. A write after the
// snapshot then shows up in the next DrainDirtyBlocks. Data that a mounted
// file system still holds in mapped pages is not on the host file yet, and the
// first drain writes it.
func (vol *Volume) AllocatedBlocks() []BlockExtent {
	v := vol.v
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.allocatedExtentsLocked()
}

// EnableMigrationTracking starts to record the blocks that a write changes.
// The record starts empty. A second call keeps the record.
func (vol *Volume) EnableMigrationTracking() {
	v := vol.v
	v.mu.Lock()
	defer v.mu.Unlock()
	v.migTracking = true
	v.migOn.Store(true)
}

// DrainDirtyBlocks writes every dirty state of the volume to the host file and
// returns the blocks that changed since the last drain, or since
// EnableMigrationTracking for the first drain. The runs are in ascending order.
// The drain clears the record, so a block returns again only after a new
// write.
//
// A writer that runs during the drain can change a block after the flush. That
// block stays in the record for the next drain. The final drain of a
// migration therefore needs a stopped guest.
func (vol *Volume) DrainDirtyBlocks() ([]BlockExtent, error) {
	v := vol.v
	v.mu.Lock()
	on := v.migTracking
	v.mu.Unlock()
	if !on {
		return nil, ErrMigrationTrackingOff
	}
	// The mapped pages of a mounted file system go to the host file first.
	// Their writes mark the blocks.
	if h := vol.dataSync.Load(); h != nil {
		if err := h.fn(); err != nil {
			return nil, err
		}
	}
	if err := v.sync(); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.takeDirtyExtentsLocked(), nil
}

// dataSyncHook writes the mapped pages of a mounted file system.
type dataSyncHook struct{ fn func() error }

// trackedFile is the host file of a volume. WriteAt marks the blocks that it
// wrote while a migration tracks the volume. The mark follows the write, so a
// drain that runs between the two sees the block in the next drain at the
// latest.
type trackedFile struct {
	hostFile
	v *volume

	// dataDirty is true while a write of file data waits for a host flush.
	// The flag is true whenever a write returned and neither a successful
	// host flush nor a promise of a deferred volume started after that
	// return. Sync and promiseLocked clear the flag before the host call or
	// the promise, so the flag can be clear while that step runs. They and
	// every reader hold flushMu, so no reader sees that state.
	dataDirty atomic.Bool

	// dataUnordered is true while a write of file data has no barrier and no
	// host flush behind it. The ordered mode of the journal reads it. The
	// flag follows the rules of dataDirty: Sync and orderData clear it under
	// flushMu before their host call. A promise does not clear it, because a
	// promise puts no barrier behind the data.
	dataUnordered atomic.Bool

	// pmu protects pending.
	pmu sync.Mutex
	// pending holds the home blocks that a committed transaction could not
	// write yet. A read returns them, so that the engine never sees the stale
	// block on the host file. The next flush writes them again.
	pending map[uint64][]byte
}

var _ hostBarrier = (*trackedFile)(nil)

// PunchGranularity forwards the host hole-punch alignment granularity.
func (t *trackedFile) PunchGranularity() int64 {
	return punchGranularityOf(t.hostFile)
}

// PunchDisabled reports whether hole punching is disabled on the underlying file.
func (t *trackedFile) PunchDisabled() bool {
	return isPunchDisabled(t.hostFile)
}

// WriteAt implements io.WriterAt. It counts as a write of file data. The
// second mark follows the host call. A flush that starts during the call
// clears the first mark and need not cover the write, and the second mark
// makes the next flush cover it.
func (t *trackedFile) WriteAt(p []byte, off int64) (int, error) {
	t.dataDirty.Store(true)
	t.dataUnordered.Store(true)
	n, err := t.writeMeta(p, off)
	t.dataDirty.Store(true)
	t.dataUnordered.Store(true)
	return n, err
}

// writeMeta writes metadata. It marks the blocks for a live migration, but it
// does not count as file data that waits for a flush.
func (t *trackedFile) writeMeta(p []byte, off int64) (int, error) {
	n, err := t.hostFile.WriteAt(p, off)
	if n > 0 && t.v.migOn.Load() {
		t.v.mu.Lock()
		if t.v.migTracking {
			t.v.markWrittenLocked(off, n)
		}
		t.v.mu.Unlock()
	}
	return n, err
}

// Sync implements hostFile. The caller holds flushMu or owns the volume. The
// flags clear before the host call, so a write that ends after the clear
// keeps them. A failed flush covers no write, so it sets the flags again. On
// a deferred volume the flush covers every promise that exists before the
// host call.
func (t *trackedFile) Sync() error {
	dirty, unordered := t.dataDirty.Swap(false), t.dataUnordered.Swap(false)
	err := t.flushHost()
	if err != nil {
		if dirty {
			t.dataDirty.Store(true)
		}
		if unordered {
			t.dataUnordered.Store(true)
		}
	}
	return err
}

// flushHost flushes the host file and records the result for the promises of
// a deferred volume. It leaves the data flags as they are. The flusher of a
// deferred volume calls it without flushMu, and only a holder of flushMu can
// clear a flag.
func (t *trackedFile) flushHost() error {
	d := t.v.dur
	if d == nil {
		return t.hostFile.Sync()
	}
	// A flush after a failed flush proves nothing, so it does not run. A
	// flush that ends after another flush failed reports that failure. A
	// caller therefore never takes the volume for durable after a failure.
	if err := d.err(); err != nil {
		return err
	}
	epoch := d.promised.Load()
	err := t.hostFile.Sync()
	d.afterFlush(epoch, err)
	if err == nil {
		err = d.err()
	}
	return err
}

// Barrier implements hostBarrier. The flags keep their values: a barrier does
// not make the file data durable, and a barrier that flushed the file cannot
// tell which writes ended before the flush. orderData clears dataUnordered
// for the barrier behind the file data.
func (t *trackedFile) Barrier() (flushed bool, err error) {
	d := t.v.dur
	if d == nil {
		return barrierHost(t.hostFile)
	}
	if err := d.err(); err != nil {
		return false, err
	}
	epoch := d.promised.Load()
	flushed, err = barrierHost(t.hostFile)
	if flushed {
		d.afterFlush(epoch, err)
	}
	if err == nil {
		err = d.err()
	}
	return flushed, err
}

// ReadAt implements io.ReaderAt. It returns the blocks of a failed home write
// in place of the stale host blocks.
func (t *trackedFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := t.hostFile.ReadAt(p, off)
	t.pmu.Lock()
	defer t.pmu.Unlock()
	if len(t.pending) == 0 {
		return n, err
	}
	for blk, data := range t.pending {
		start := int64(blk) * blockSize
		lo, hi := max(off, start), min(off+int64(len(p)), start+blockSize)
		if lo < hi {
			copy(p[lo-off:hi-off], data[lo-start:hi-start])
		}
	}
	return n, err
}
