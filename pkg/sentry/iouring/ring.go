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

package iouring

import (
	"context"
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvisorctx "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Ring implements vfs.FileDescriptionImpl for an io_uring instance.
//
// Lock order (strictly increasing):
//  1. submitMu
//  2. tableMu
//  3. mu
//  4. cqQueue (waiter.Queue)
//
// +stateify savable
type Ring struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	registry *Registry
	mem      ringMem

	sqEntries uint32
	sqMask    uint32
	cqEntries uint32
	cqMask    uint32
	flags     uint32
	submitAll bool

	submitMu sync.Mutex `state:"nosave"`
	// +checklocks:submitMu
	sqHead uint32
	// +checklocks:submitMu
	sqDropped uint32
	// +checklocks:submitMu
	disabled bool

	tableMu sync.RWMutex `state:"nosave"`
	// +checklocks:tableMu
	eventFDFile *vfs.FileDescription
	// +checklocks:tableMu
	eventFD *eventfd.EventFileDescription
	// +checklocks:tableMu
	eventFDAsync bool

	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	cqTail uint32
	// +checklocks:mu
	evfdLastCQTail uint32
	// +checklocks:mu
	overflow []linux.IOUringCqe
	// +checklocks:mu
	overflowHead int
	// +checklocks:mu
	closed bool

	cqQueue waiter.Queue
}

var _ vfs.FileDescriptionImpl = (*Ring)(nil)

func (r *Ring) afterLoad(ctx context.Context) {
	mf := pgalloc.MemoryFileFromContext(ctx)
	r.mem.mf = mf
	r.mem.ringsMappable.mf = mf
	r.mem.sqesMappable.mf = mf
	r.mem.bindHostWriteNoter()
}

func roundUpPowerOfTwo(n uint32) (uint32, bool) {
	if n == 0 || n > (1<<31) {
		return 0, false
	}
	res := uint32(1)
	for res < n {
		res <<= 1
	}
	return res, true
}

// New creates a new io_uring file description and populates params.
func New(ctx gvisorctx.Context, entries uint32, params *linux.IOUringParams) (*vfs.FileDescription, error) {
	if params == nil || entries == 0 {
		return nil, linuxerr.EINVAL
	}
	for _, v := range params.Resv {
		if v != 0 {
			return nil, linuxerr.EINVAL
		}
	}
	if params.Flags&^allowedSetupMask != 0 {
		return nil, linuxerr.EINVAL
	}

	clamp := params.Flags&linux.IORING_SETUP_CLAMP != 0
	if entries > linux.IORING_MAX_ENTRIES {
		if !clamp {
			return nil, linuxerr.EINVAL
		}
		entries = linux.IORING_MAX_ENTRIES
	}
	numSqEntries, ok := roundUpPowerOfTwo(entries)
	if !ok {
		return nil, linuxerr.EOVERFLOW
	}

	var numCqEntries uint32
	if params.Flags&linux.IORING_SETUP_CQSIZE != 0 {
		cqReq := params.CqEntries
		if cqReq == 0 {
			return nil, linuxerr.EINVAL
		}
		if cqReq > linux.IORING_MAX_CQ_ENTRIES {
			if !clamp {
				return nil, linuxerr.EINVAL
			}
			cqReq = linux.IORING_MAX_CQ_ENTRIES
		}
		numCqEntries, ok = roundUpPowerOfTwo(cqReq)
		if !ok || numCqEntries < numSqEntries || numCqEntries > linux.IORING_MAX_CQ_ENTRIES {
			return nil, linuxerr.EINVAL
		}
	} else {
		numCqEntries = 2 * numSqEntries
	}

	k := kernel.KernelFromContext(ctx)
	if k == nil {
		return nil, linuxerr.EINVAL
	}
	vfsObj := k.VFS()
	mf := pgalloc.MemoryFileFromContext(ctx)
	if mf == nil {
		mf = k.MemoryFile()
	}
	if mf == nil {
		panic(fmt.Sprintf("context.Context %T lacks non-nil MemoryFile", ctx))
	}

	reg := registryFor(k)
	if err := reg.tryAcquireRing(); err != nil {
		return nil, err
	}

	noSQArray := params.Flags&linux.IORING_SETUP_NO_SQARRAY != 0
	cqesOffset, ok := hostarch.CacheLineRoundUp(uint64((*linux.IORings)(nil).SizeBytes()))
	if !ok {
		reg.releaseRing()
		return nil, linuxerr.EOVERFLOW
	}
	cqesEnd := cqesOffset + uint64(numCqEntries)*cqeByteSize

	var arrayOffset uint64
	ringsEnd := cqesEnd
	if !noSQArray {
		arrayOffset, ok = hostarch.CacheLineRoundUp(cqesEnd)
		if !ok {
			reg.releaseRing()
			return nil, linuxerr.EOVERFLOW
		}
		ringsEnd = arrayOffset + uint64(numSqEntries)*sqIdxByteSize
	}
	ringsSize, ok := hostarch.Addr(ringsEnd).RoundUp()
	if !ok {
		reg.releaseRing()
		return nil, linuxerr.EOVERFLOW
	}
	sqesSize, ok := hostarch.Addr(uint64(numSqEntries) * sqeByteSize).RoundUp()
	if !ok {
		reg.releaseRing()
		return nil, linuxerr.EOVERFLOW
	}

	memCgID := pgalloc.MemoryCgroupIDFromContext(ctx)
	ringsFR, err := mf.Allocate(uint64(ringsSize), pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: memCgID})
	if err != nil {
		reg.releaseRing()
		return nil, linuxerr.ENOMEM
	}
	sqesFR, err := mf.Allocate(uint64(sqesSize), pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: memCgID})
	if err != nil {
		mf.DecRef(ringsFR)
		reg.releaseRing()
		return nil, linuxerr.ENOMEM
	}

	sqOff := linux.PreComputedIOSqRingOffsets()
	sqOff.Array = uint32(arrayOffset)
	cqOff := linux.PreComputedIOCqRingOffsets()
	cqOff.Cqes = uint32(cqesOffset)

	r := &Ring{
		registry: reg,
		mem: ringMem{
			mf: mf,
			ringsMappable: regionMappable{
				mf: mf,
				fr: ringsFR,
			},
			sqesMappable: regionMappable{
				mf: mf,
				fr: sqesFR,
			},
			cqesOffset:    cqesOffset,
			sqArrayOffset: arrayOffset,
			hasSQArray:    !noSQArray,
			sqOff:         sqOff,
			cqOff:         cqOff,
		},
		sqEntries: numSqEntries,
		sqMask:    numSqEntries - 1,
		cqEntries: numCqEntries,
		cqMask:    numCqEntries - 1,
		flags:     params.Flags,
		submitAll: params.Flags&linux.IORING_SETUP_SUBMIT_ALL != 0,
		disabled:  params.Flags&linux.IORING_SETUP_R_DISABLED != 0,
	}
	r.mem.bindHostWriteNoter()

	if err := r.mem.mapInternal(); err != nil {
		r.mem.release()
		reg.releaseRing()
		return nil, err
	}
	r.mem.initHeaderWords(numSqEntries, numCqEntries)

	vd := vfsObj.NewAnonVirtualDentry("[io_uring]")
	defer vd.DecRef(ctx)
	if err := r.vfsfd.Init(r, uint32(linux.O_RDWR), auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
		DenySpliceIn:      true,
	}); err != nil {
		r.mem.release()
		reg.releaseRing()
		return nil, err
	}

	params.SqEntries = numSqEntries
	params.CqEntries = numCqEntries
	params.SqOff = sqOff
	params.CqOff = cqOff
	params.Features = advertisedFeatBit

	return &r.vfsfd, nil
}

// FromFile extracts the Ring owned by f when f is an io_uring file.
func FromFile(f *vfs.FileDescription) (*Ring, bool) {
	if f == nil {
		return nil, false
	}
	r, ok := f.Impl().(*Ring)
	return r, ok
}

// Disabled reports whether the ring is in the R_DISABLED state.
//
// +checklocksexclude:r.submitMu
func (r *Ring) Disabled() bool {
	return r.isDisabled()
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (r *Ring) ConfigureMMap(_ gvisorctx.Context, opts *memmap.MMapOpts) error {
	if opts.Private {
		return linuxerr.EINVAL
	}
	if opts.Perms.Execute {
		return linuxerr.EPERM
	}
	opts.MaxPerms.Execute = false

	var m *regionMappable
	switch opts.Offset & linux.IORING_OFF_MMAP_MASK {
	case linux.IORING_OFF_SQ_RING, linux.IORING_OFF_CQ_RING:
		if opts.Offset != linux.IORING_OFF_SQ_RING && opts.Offset != linux.IORING_OFF_CQ_RING {
			return linuxerr.EINVAL
		}
		m = &r.mem.ringsMappable
	case linux.IORING_OFF_SQES:
		if opts.Offset != linux.IORING_OFF_SQES {
			return linuxerr.EINVAL
		}
		m = &r.mem.sqesMappable
	default:
		return linuxerr.EINVAL
	}
	if opts.Length > m.fr.Length() {
		return linuxerr.EINVAL
	}
	opts.Offset = 0
	return vfs.GenericConfigureMMap(&r.vfsfd, m, opts)
}

// Release implements vfs.FileDescriptionImpl.Release.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) Release(ctx gvisorctx.Context) {
	r.mu.Lock()
	r.closed = true
	remainingOverflow := r.overflowLenLocked()
	r.overflow = nil
	r.overflowHead = 0
	r.mu.Unlock()

	r.registry.releaseInflight(remainingOverflow)
	r.cqQueue.Notify(waiter.EventHUp | waiter.ReadableEvents)
	r.clearEventFD(ctx)
	r.mem.release()
	r.registry.releaseRing()
}

// isDisabled reports whether the ring is in the R_DISABLED state.
//
// +checklocksexclude:r.submitMu
func (r *Ring) isDisabled() bool {
	r.submitMu.Lock()
	disabled := r.disabled
	r.submitMu.Unlock()
	return disabled
}
