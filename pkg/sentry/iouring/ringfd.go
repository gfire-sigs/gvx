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
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// defaultMaxRegisteredRingFDs matches Linux IO_RINGFD_REG_MAX.
	defaultMaxRegisteredRingFDs = 16

	// ringFDAllocOffset requests automatic allocation of the lowest free slot.
	ringFDAllocOffset = ^uint32(0)

	// ringFDUpdateSize matches sizeof(struct io_uring_rsrc_update).
	ringFDUpdateSize = 16
)

type ringFDUpdate struct {
	offset uint32
	resv   uint32
	data   uint64
}

func decodeRingFDUpdate(src []byte) ringFDUpdate {
	_ = src[ringFDUpdateSize-1]
	return ringFDUpdate{
		offset: hostarch.ByteOrder.Uint32(src[0:4]),
		resv:   hostarch.ByteOrder.Uint32(src[4:8]),
		data:   hostarch.ByteOrder.Uint64(src[8:16]),
	}
}

func encodeRingFDUpdate(dst []byte, u ringFDUpdate) {
	_ = dst[ringFDUpdateSize-1]
	hostarch.ByteOrder.PutUint32(dst[0:4], u.offset)
	hostarch.ByteOrder.PutUint32(dst[4:8], u.resv)
	hostarch.ByteOrder.PutUint64(dst[8:16], u.data)
}

func init() {
	AdvertiseFeatures(linux.IORING_FEAT_REG_REG_RING)
	RegisterRegisterOp(linux.IORING_REGISTER_RING_FDS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerRingFDs(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_RING_FDS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterRingFDs(t, arg, nrArgs)
	})
}

// LookupRegisteredRing resolves registered ring index idx in t's per-task
// table. The caller owns one reference on the returned file description.
func LookupRegisteredRing(t *kernel.Task, idx int32) (*vfs.FileDescription, error) {
	if t == nil {
		return nil, linuxerr.EINVAL
	}
	k := t.Kernel()
	if k == nil {
		return nil, linuxerr.EINVAL
	}
	reg := registryFor(k)
	maxSlots := reg.maxRegisteredRingFDsLimit()
	if idx < 0 || uint32(idx) >= uint32(maxSlots) {
		return nil, linuxerr.EINVAL
	}

	tc := reg.lookupTaskCtx(t)
	if tc == nil {
		return nil, linuxerr.EBADF
	}
	tc.clearRingFDsIfExeced(t)

	tc.mu.Lock()
	var file *vfs.FileDescription
	if int(idx) < len(tc.ringFDs) {
		file = tc.ringFDs[idx]
		if file != nil {
			file.IncRef()
		}
	}
	tc.mu.Unlock()

	if file == nil {
		return nil, linuxerr.EBADF
	}
	return file, nil
}

// detachRingFDs removes and returns every registered ring file owned by tc so
// the caller can drop file references outside tc.mu.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) detachRingFDs() []*vfs.FileDescription {
	if tc == nil {
		return nil
	}
	tc.mu.Lock()
	if tc.ringFDCount == 0 {
		tc.ringFDs = nil
		tc.ringFDMM = nil
		tc.mu.Unlock()
		return nil
	}
	out := make([]*vfs.FileDescription, 0, tc.ringFDCount)
	for i, f := range tc.ringFDs {
		if f != nil {
			out = append(out, f)
			tc.ringFDs[i] = nil
		}
	}
	tc.ringFDs = nil
	tc.ringFDCount = 0
	tc.ringFDMM = nil
	tc.mu.Unlock()
	return out
}

// clearRingFDsIfExeced releases registered ring references when t's memory
// manager has been replaced by execve, matching Linux task-context cleanup.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) clearRingFDsIfExeced(t *kernel.Task) {
	if tc == nil || t == nil {
		return
	}
	curMM := t.MemoryManager()

	tc.mu.Lock()
	if tc.ringFDCount == 0 || tc.ringFDMM == curMM {
		tc.mu.Unlock()
		return
	}
	dropped := make([]*vfs.FileDescription, 0, tc.ringFDCount)
	for i, f := range tc.ringFDs {
		if f != nil {
			dropped = append(dropped, f)
			tc.ringFDs[i] = nil
		}
	}
	tc.ringFDs = nil
	tc.ringFDCount = 0
	tc.ringFDMM = nil
	canPrune := tc.isEmptyLocked()
	tc.mu.Unlock()

	dropRingFDRefs(t, dropped)
	if canPrune && tc.reg != nil {
		tc.reg.pruneTaskCtxIfEmpty(tc)
	}
}

func dropRingFDRefs(ctx context.Context, files []*vfs.FileDescription) {
	if len(files) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, f := range files {
		if f != nil {
			f.DecRef(ctx)
		}
	}
}

// registerRingFDs installs up to nrArgs ring file descriptions into t's
// per-task registered ring table.
func (r *Ring) registerRingFDs(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	maxSlots := r.registry.maxRegisteredRingFDsLimit()
	if nrArgs == 0 || nrArgs > uint32(maxSlots) {
		return 0, linuxerr.EINVAL
	}

	tc := r.registry.acquireTaskCtx(t)
	if tc == nil {
		return 0, linuxerr.EINVAL
	}
	defer tc.release(r.registry)

	tc.clearRingFDsIfExeced(t)
	curMM := t.MemoryManager()

	var (
		done    int
		loopErr error
		buf     [ringFDUpdateSize]byte
	)
	for i := range nrArgs {
		entryAddr, ok := elemAddr(arg, i, ringFDUpdateSize)
		if !ok {
			loopErr = linuxerr.EFAULT
			break
		}
		if _, err := t.CopyInBytes(entryAddr, buf[:]); err != nil {
			loopErr = err
			break
		}
		up := decodeRingFDUpdate(buf[:])
		if up.resv != 0 || up.data > math.MaxInt32 {
			loopErr = linuxerr.EINVAL
			break
		}
		autoAlloc := up.offset == ringFDAllocOffset
		if !autoAlloc && up.offset >= uint32(maxSlots) {
			loopErr = linuxerr.EINVAL
			break
		}

		file := t.GetFile(int32(up.data))
		if file == nil {
			loopErr = linuxerr.EBADF
			break
		}
		if _, isRing := FromFile(file); !isRing {
			file.DecRef(t)
			loopErr = linuxerr.EBADF
			break
		}

		slot, allocErr := tc.installRingFD(file, up.offset, autoAlloc, maxSlots, curMM)
		if allocErr != nil {
			file.DecRef(t)
			loopErr = allocErr
			break
		}

		if autoAlloc {
			up.offset = slot
			encodeRingFDUpdate(buf[:], up)
			if _, err := t.CopyOutBytes(entryAddr, buf[:]); err != nil {
				if rolled := tc.rollbackRingFD(slot, file); rolled != nil {
					rolled.DecRef(t)
				}
				loopErr = err
				break
			}
		}
		done++
	}

	if done > 0 {
		return done, nil
	}
	return 0, loopErr
}

// installRingFD places file into tc.ringFDs under tc.mu and transfers file
// ownership to tc on success.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) installRingFD(file *vfs.FileDescription, reqOffset uint32, autoAlloc bool, maxSlots int, curMM *mm.MemoryManager) (uint32, error) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	if tc.exited {
		return 0, linuxerr.ECANCELED
	}
	if len(tc.ringFDs) < maxSlots {
		grown := make([]*vfs.FileDescription, maxSlots)
		copy(grown, tc.ringFDs)
		tc.ringFDs = grown
	}

	var slot int
	if autoAlloc {
		slot = -1
		for j := range maxSlots {
			if tc.ringFDs[j] == nil {
				slot = j
				break
			}
		}
		if slot < 0 {
			return 0, linuxerr.EMFILE
		}
	} else {
		slot = int(reqOffset)
		if tc.ringFDs[slot] != nil {
			return 0, linuxerr.EBUSY
		}
	}

	tc.ringFDs[slot] = file
	tc.ringFDCount++
	if tc.ringFDCount == 1 {
		tc.ringFDMM = curMM
	}
	return uint32(slot), nil
}

// rollbackRingFD removes a slot allocated during a failed copy-out and returns
// the file reference for the caller to release outside tc.mu.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) rollbackRingFD(slot uint32, expected *vfs.FileDescription) *vfs.FileDescription {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	if int(slot) >= len(tc.ringFDs) || tc.ringFDs[slot] != expected {
		return nil
	}
	tc.ringFDs[slot] = nil
	tc.ringFDCount--
	if tc.ringFDCount == 0 {
		tc.ringFDs = nil
		tc.ringFDMM = nil
	}
	return expected
}

// unregisterRingFDs removes up to nrArgs registered ring slots from t's
// per-task table and releases their file references outside all engine locks.
func (r *Ring) unregisterRingFDs(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	maxSlots := r.registry.maxRegisteredRingFDsLimit()
	if nrArgs == 0 || nrArgs > uint32(maxSlots) {
		return 0, linuxerr.EINVAL
	}

	tc := r.registry.lookupTaskCtx(t)
	if tc != nil {
		tc.clearRingFDsIfExeced(t)
	}

	var (
		done    int
		loopErr error
		buf     [ringFDUpdateSize]byte
	)
	for i := range nrArgs {
		entryAddr, ok := elemAddr(arg, i, ringFDUpdateSize)
		if !ok {
			loopErr = linuxerr.EFAULT
			break
		}
		if _, err := t.CopyInBytes(entryAddr, buf[:]); err != nil {
			loopErr = err
			break
		}
		up := decodeRingFDUpdate(buf[:])
		if up.resv != 0 || up.data != 0 || up.offset >= uint32(maxSlots) {
			loopErr = linuxerr.EINVAL
			break
		}
		if tc == nil {
			loopErr = linuxerr.EINVAL
			break
		}

		old := tc.removeRingFD(up.offset)
		if old == nil {
			loopErr = linuxerr.EINVAL
			break
		}
		old.DecRef(t)
		done++
	}

	if tc != nil {
		r.registry.pruneTaskCtxIfEmpty(tc)
	}
	if done > 0 {
		return done, nil
	}
	return 0, loopErr
}

// removeRingFD clears slot in tc.ringFDs under tc.mu and returns the removed
// file description for the caller to release outside tc.mu.
//
// +checklocksexclude:tc.mu
func (tc *taskCtx) removeRingFD(slot uint32) *vfs.FileDescription {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	if int(slot) >= len(tc.ringFDs) || tc.ringFDs[slot] == nil {
		return nil
	}
	old := tc.ringFDs[slot]
	tc.ringFDs[slot] = nil
	tc.ringFDCount--
	if tc.ringFDCount == 0 {
		tc.ringFDs = nil
		tc.ringFDMM = nil
	}
	return old
}
