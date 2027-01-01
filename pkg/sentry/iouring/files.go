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
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	// maxFixedFilesPerRing matches Linux IORING_MAX_FIXED_FILES (1 << 20).
	maxFixedFilesPerRing = 1 << 20

	// fileCopyChunk bounds stack buffers when copying fd and tag arrays.
	fileCopyChunk = 256
)

// fileTable stores per-ring registered fixed files and the active allocation
// range for IORING_FILE_INDEX_ALLOC.
//
// +stateify savable
type fileTable struct {
	registered bool
	slots      []*rsrcNode
	allocStart uint32
	allocEnd   uint32
	allocHint  uint32 `state:"nosave"`
}

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_FILES, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerFiles(t, arg, 0, nrArgs, 0)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_FILES, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterFiles(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_FILES_UPDATE, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerFilesUpdate(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_FILES2, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerFiles2(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_FILES_UPDATE2, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerFilesUpdate2(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_REGISTER_FILE_ALLOC_RANGE, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerFileAllocRange(t, arg, nrArgs)
	})
}

func elemAddr(base hostarch.Addr, index uint32, elemSize uint64) (hostarch.Addr, bool) {
	off := uint64(index) * elemSize
	addr, ok := base.AddLength(off)
	if !ok {
		return 0, false
	}
	if _, ok := addr.AddLength(elemSize); !ok {
		return 0, false
	}
	return addr, true
}

func copyInUser(ctx context.Context, uio usermem.IO, addr hostarch.Addr, dst []byte) error {
	if uio == nil || addr == 0 {
		return linuxerr.EFAULT
	}
	_, err := uio.CopyIn(ctx, addr, dst, usermem.IOOpts{})
	if err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

func copyOutUser(ctx context.Context, uio usermem.IO, addr hostarch.Addr, src []byte) error {
	if uio == nil || addr == 0 {
		return linuxerr.EFAULT
	}
	_, err := uio.CopyOut(ctx, addr, src, usermem.IOOpts{})
	if err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// +checklocksexclude:r.tableMu
func (r *Ring) fileTableLen() (int, bool) {
	r.tableMu.RLock()
	registered := r.files.registered
	n := len(r.files.slots)
	r.tableMu.RUnlock()
	return n, registered
}

// getFixedFile resolves a fixed file slot and acquires one reference on its
// rsrcNode under r.tableMu.RLock.
//
// +checklocksexclude:r.tableMu
func (r *Ring) getFixedFile(fd int32) (*rsrcNode, error) {
	if fd < 0 {
		return nil, linuxerr.EBADF
	}
	idx := uint32(fd)
	r.tableMu.RLock()
	if !r.files.registered || uint64(idx) >= uint64(len(r.files.slots)) {
		r.tableMu.RUnlock()
		return nil, linuxerr.EBADF
	}
	node := r.files.slots[idx]
	if node == nil {
		r.tableMu.RUnlock()
		return nil, linuxerr.EBADF
	}
	node.incRef()
	r.tableMu.RUnlock()
	return node, nil
}

// validateFixedFileCount verifies nr against zero, per-ring limits, and
// RLIMIT_NOFILE.
func validateFixedFileCount(t *kernel.Task, nr uint32) error {
	if nr == 0 {
		return linuxerr.EINVAL
	}
	if nr > maxFixedFilesPerRing {
		return linuxerr.EMFILE
	}
	if t != nil {
		if limSet := t.Limits(); limSet != nil {
			lim := limSet.Get(limits.NumberOfFiles)
			if lim.Cur != limits.Infinity && uint64(nr) > lim.Cur {
				return linuxerr.EMFILE
			}
		}
	}
	return nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerFiles2(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	var reg linux.IOUringRsrcRegister
	if nrArgs != uint32(reg.SizeBytes()) {
		return 0, linuxerr.EINVAL
	}
	var buf [32]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	reg.UnmarshalBytes(buf[:])
	if reg.Resv2 != 0 {
		return 0, linuxerr.EINVAL
	}
	if reg.Flags&^uint32(linux.IORING_RSRC_REGISTER_SPARSE) != 0 {
		return 0, linuxerr.EINVAL
	}
	if reg.Flags&linux.IORING_RSRC_REGISTER_SPARSE != 0 && (reg.Data != 0 || reg.Tags != 0) {
		return 0, linuxerr.EINVAL
	}
	return r.registerFiles(t, hostarch.Addr(reg.Data), hostarch.Addr(reg.Tags), reg.Nr, reg.Flags)
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerFiles(t *kernel.Task, dataAddr, tagsAddr hostarch.Addr, nr, flags uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	if _, exists := r.fileTableLen(); exists {
		return 0, linuxerr.EBUSY
	}
	if err := validateFixedFileCount(t, nr); err != nil {
		return 0, err
	}
	if err := r.registry.tryReserveFixedFiles(int(nr)); err != nil {
		return 0, err
	}

	slots := make([]*rsrcNode, nr)
	dropPrepared := func() {
		for _, node := range slots {
			if node != nil && node.file != nil {
				node.file.DecRef(t)
			}
		}
		r.registry.releaseFixedFiles(int(nr))
	}

	if flags&linux.IORING_RSRC_REGISTER_SPARSE == 0 {
		if dataAddr == 0 {
			dropPrepared()
			return 0, linuxerr.EFAULT
		}
		if err := populateFileSlots(t, dataAddr, tagsAddr, slots); err != nil {
			dropPrepared()
			return 0, err
		}
	}

	r.tableMu.Lock()
	if r.files.registered {
		r.tableMu.Unlock()
		dropPrepared()
		return 0, linuxerr.EBUSY
	}
	r.files = fileTable{
		registered: true,
		slots:      slots,
		allocStart: 0,
		allocEnd:   nr,
	}
	r.tableMu.Unlock()
	return 0, nil
}

func populateFileSlots(t *kernel.Task, dataAddr, tagsAddr hostarch.Addr, slots []*rsrcNode) error {
	var (
		fdBytes  [fileCopyChunk * 4]byte
		tagBytes [fileCopyChunk * 8]byte
	)
	total := uint32(len(slots))
	for off := uint32(0); off < total; off += fileCopyChunk {
		chunk := min(total-off, uint32(fileCopyChunk))
		fdStart, ok := elemAddr(dataAddr, off, 4)
		if !ok {
			return linuxerr.EFAULT
		}
		if _, ok := fdStart.AddLength(uint64(chunk) * 4); !ok {
			return linuxerr.EFAULT
		}
		if _, err := t.CopyInBytes(fdStart, fdBytes[:chunk*4]); err != nil {
			return linuxerr.EFAULT
		}
		if tagsAddr != 0 {
			tagStart, ok := elemAddr(tagsAddr, off, 8)
			if !ok {
				return linuxerr.EFAULT
			}
			if _, ok := tagStart.AddLength(uint64(chunk) * 8); !ok {
				return linuxerr.EFAULT
			}
			if _, err := t.CopyInBytes(tagStart, tagBytes[:chunk*8]); err != nil {
				return linuxerr.EFAULT
			}
		}
		for i := range chunk {
			fd := int32(hostarch.ByteOrder.Uint32(fdBytes[i*4 : (i+1)*4]))
			var tag uint64
			if tagsAddr != 0 {
				tag = hostarch.ByteOrder.Uint64(tagBytes[i*8 : (i+1)*8])
			}
			if fd == -1 {
				if tag != 0 {
					return linuxerr.EINVAL
				}
				continue
			}
			file := t.GetFile(fd)
			if file == nil {
				return linuxerr.EBADF
			}
			if !canRegisterFile(file) {
				file.DecRef(t)
				return linuxerr.EBADF
			}
			slots[off+i] = newFileRsrcNode(file, tag)
		}
	}
	return nil
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) unregisterFiles(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if arg != 0 || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	r.tableMu.Lock()
	if !r.files.registered {
		r.tableMu.Unlock()
		return 0, linuxerr.ENXIO
	}
	oldSlots := r.files.slots
	r.files = fileTable{}
	r.tableMu.Unlock()

	r.registry.releaseFixedFiles(len(oldSlots))
	r.releaseRsrcNodes(t, oldSlots)
	return 0, nil
}

// clearFiles drops every fixed file slot during ring teardown without posting
// tag CQEs because the ring is already closed. Only releaseResources calls
// it, either on laneDrop or inline when releaseInlineSafe saw no fixed file,
// so its inline DecRef never runs a lingering release on a task or poller.
//
// +checklocksexclude:r.tableMu
func (r *Ring) clearFiles(ctx context.Context) {
	r.tableMu.Lock()
	if !r.files.registered {
		r.tableMu.Unlock()
		return
	}
	oldSlots := r.files.slots
	r.files = fileTable{}
	r.tableMu.Unlock()

	r.registry.releaseFixedFiles(len(oldSlots))
	if ctx == nil {
		ctx = context.Background()
	}
	for _, node := range oldSlots {
		if node == nil || !node.decRef() {
			continue
		}
		f := node.file
		node.file = nil
		if f != nil {
			f.DecRef(ctx)
		}
	}
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerFilesUpdate(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || nrArgs == 0 {
		return 0, linuxerr.EINVAL
	}
	var up linux.IOUringFilesUpdate
	var buf [16]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	up.UnmarshalBytes(buf[:])
	if up.Resv != 0 {
		return 0, linuxerr.EINVAL
	}
	return r.updateFilesRange(t, t.FDTable(), t.MemoryManager(), filesUpdateRange{
		offset: up.Offset, nr: nrArgs, dataAddr: hostarch.Addr(up.Fds),
	})
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) registerFilesUpdate2(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	var up linux.IOUringRsrcUpdate2
	if nrArgs != uint32(up.SizeBytes()) {
		return 0, linuxerr.EINVAL
	}
	var buf [32]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	up.UnmarshalBytes(buf[:])
	if up.Nr == 0 || up.Resv != 0 || up.Resv2 != 0 {
		return 0, linuxerr.EINVAL
	}
	return r.updateFilesRange(t, t.FDTable(), t.MemoryManager(), filesUpdateRange{
		offset: up.Offset, nr: up.Nr, dataAddr: hostarch.Addr(up.Data), tagsAddr: hostarch.Addr(up.Tags),
	})
}

// UpdateFilesFromOp executes an IORING_OP_FILES_UPDATE request against r,
// supporting both explicit offsets and IORING_FILE_INDEX_ALLOC.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) UpdateFilesFromOp(ctx context.Context, fdt *kernel.FDTable, uio usermem.IO, offset uint32, alloc bool, addr hostarch.Addr, nrArgs uint32) (int, error) {
	if nrArgs == 0 {
		return 0, linuxerr.EINVAL
	}
	if alloc {
		return r.updateFilesAlloc(ctx, fdt, uio, addr, nrArgs)
	}
	return r.updateFilesRange(ctx, fdt, uio, filesUpdateRange{offset: offset, nr: nrArgs, dataAddr: addr})
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) updateFilesRange(ctx context.Context, fdt *kernel.FDTable, uio usermem.IO, up filesUpdateRange) (int, error) {
	if up.nr == 0 {
		return 0, linuxerr.EINVAL
	}
	if uint64(up.offset)+uint64(up.nr) > math.MaxUint32 {
		return 0, linuxerr.EOVERFLOW
	}
	tableLen, registered := r.fileTableLen()
	if !registered {
		return 0, linuxerr.ENXIO
	}
	if uint64(up.offset)+uint64(up.nr) > uint64(tableLen) {
		return 0, linuxerr.EINVAL
	}

	var (
		done    int
		loopErr error
		dropped []*rsrcNode
	)
	for i := range up.nr {
		var oldNode *rsrcNode
		oldNode, loopErr = r.updateFileSlot(ctx, fdt, uio, up, i)
		if oldNode != nil {
			dropped = append(dropped, oldNode)
		}
		if loopErr != nil {
			break
		}
		done++
	}

	r.releaseRsrcNodes(ctx, dropped)
	if done > 0 {
		return done, nil
	}
	return 0, loopErr
}

// updateFileSlot applies entry i of up and returns the node that it removed
// from the slot. As Linux v6.18 __io_sqe_files_update does, a descriptor that
// cannot be registered still clears the slot.
//
// +checklocksexclude:r.tableMu
func (r *Ring) updateFileSlot(ctx context.Context, fdt *kernel.FDTable, uio usermem.IO, up filesUpdateRange, i uint32) (*rsrcNode, error) {
	fd, tag, err := up.entry(ctx, uio, i)
	if err != nil {
		return nil, err
	}
	if (fd == linux.IORING_REGISTER_FILES_SKIP || fd == -1) && tag != 0 {
		return nil, linuxerr.EINVAL
	}
	if fd == linux.IORING_REGISTER_FILES_SKIP {
		return nil, nil
	}

	var (
		newNode *rsrcNode
		fileErr error
	)
	if fd != -1 {
		var file *vfs.FileDescription
		if file, fileErr = r.fileForSlot(ctx, fdt, fd); fileErr == nil {
			newNode = newFileRsrcNode(file, tag)
		}
	}
	oldNode, err := r.replaceFileSlot(up.offset+i, newNode)
	if err != nil {
		if newNode != nil {
			releaseDroppedOne(ctx, r.registry, poolBase{k: r.k}, droppedRefs{file: newNode.file})
		}
		return nil, err
	}
	return oldNode, fileErr
}

// replaceFileSlot stores node, which may be nil, in slot and returns the
// previous node.
//
// +checklocksexclude:r.tableMu
func (r *Ring) replaceFileSlot(slot uint32, node *rsrcNode) (*rsrcNode, error) {
	r.tableMu.Lock()
	defer r.tableMu.Unlock()
	if !r.files.registered {
		return nil, linuxerr.ENXIO
	}
	if uint64(slot) >= uint64(len(r.files.slots)) {
		return nil, linuxerr.EINVAL
	}
	oldNode := r.files.slots[slot]
	r.files.slots[slot] = node
	if node == nil && slot < r.files.allocHint {
		r.files.allocHint = slot
	}
	return oldNode, nil
}

// fileForSlot returns a reference on the file that fd names in fdt. It refuses
// a ring and an O_PATH file, as Linux fget and io_is_uring_fops do.
func (r *Ring) fileForSlot(ctx context.Context, fdt *kernel.FDTable, fd int32) (*vfs.FileDescription, error) {
	if fdt == nil {
		return nil, linuxerr.EBADF
	}
	file, _ := fdt.Get(fd)
	if file == nil {
		return nil, linuxerr.EBADF
	}
	if !canRegisterFile(file) {
		releaseDroppedOne(ctx, r.registry, poolBase{k: r.k}, droppedRefs{file: file})
		return nil, linuxerr.EBADF
	}
	return file, nil
}

// canRegisterFile reports whether file may enter the table through its
// descriptor. A direct OPENAT with O_PATH can still install an O_PATH file, as
// in Linux.
func canRegisterFile(file *vfs.FileDescription) bool {
	_, isRing := FromFile(file)
	return !isRing && file.StatusFlags()&linux.O_PATH == 0
}

// filesUpdateRange describes an update of nr slots from offset. dataAddr is the
// guest array of descriptors, and tagsAddr is the optional array of tags.
type filesUpdateRange struct {
	offset, nr         uint32
	dataAddr, tagsAddr hostarch.Addr
}

// entry copies in the descriptor and the tag of entry i.
func (up filesUpdateRange) entry(ctx context.Context, uio usermem.IO, i uint32) (int32, uint64, error) {
	var (
		buf [8]byte
		tag uint64
	)
	if up.tagsAddr != 0 {
		addr, ok := elemAddr(up.tagsAddr, i, 8)
		if !ok {
			return 0, 0, linuxerr.EFAULT
		}
		if err := copyInUser(ctx, uio, addr, buf[:]); err != nil {
			return 0, 0, err
		}
		tag = hostarch.ByteOrder.Uint64(buf[:])
	}
	addr, ok := elemAddr(up.dataAddr, i, 4)
	if !ok || up.dataAddr == 0 {
		return 0, 0, linuxerr.EFAULT
	}
	if err := copyInUser(ctx, uio, addr, buf[:4]); err != nil {
		return 0, 0, err
	}
	return int32(hostarch.ByteOrder.Uint32(buf[:4])), tag, nil
}

// allocInterrupted stops updateFilesAlloc on checkpoint quiesce, fatal task
// kill (SIGKILL), or worker cancellation. Ordinary pending signals such as
// Go runtime SIGURG must not abort a non-blocking FILES_UPDATE with EINTR.
func allocInterrupted(ctx context.Context, reg *Registry) bool {
	if reg.isQuiescing() {
		return true
	}
	if ctx == nil {
		return false
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		return t.Killed()
	}
	return ctx.Interrupted()
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) updateFilesAlloc(ctx context.Context, fdt *kernel.FDTable, uio usermem.IO, dataAddr hostarch.Addr, nr uint32) (int, error) {
	tableLen, registered := r.fileTableLen()
	if !registered {
		return 0, linuxerr.ENXIO
	}
	if dataAddr == 0 || uio == nil {
		return 0, linuxerr.EFAULT
	}

	// Linux io_files_update_with_index_alloc holds ctx->uring_lock across the
	// loop so at most tableLen slots can be allocated in one call. Bounding nr
	// to tableLen (which is <= maxFixedFilesPerRing) prevents an unbounded loop
	// if another thread concurrently frees slots.
	limit := min(nr, uint32(tableLen))
	var (
		done    int
		loopErr error
		fdBuf   [4]byte
	)
	for i := range limit {
		if allocInterrupted(ctx, r.registry) {
			loopErr = linuxerr.EINTR
			break
		}
		entryAddr, ok := elemAddr(dataAddr, i, 4)
		if !ok {
			loopErr = linuxerr.EFAULT
			break
		}
		if err := copyInUser(ctx, uio, entryAddr, fdBuf[:]); err != nil {
			loopErr = err
			break
		}
		file, err := r.fileForSlot(ctx, fdt, int32(hostarch.ByteOrder.Uint32(fdBuf[:])))
		if err != nil {
			loopErr = err
			break
		}
		newNode := newFileRsrcNode(file, 0)

		r.tableMu.Lock()
		slot, allocErr := r.allocFreeSlotLocked(newNode)
		r.tableMu.Unlock()
		if allocErr != nil {
			releaseDroppedOne(ctx, r.registry, poolBase{k: r.k}, droppedRefs{file: file})
			loopErr = allocErr
			break
		}

		hostarch.ByteOrder.PutUint32(fdBuf[:], slot)
		if err := copyOutUser(ctx, uio, entryAddr, fdBuf[:]); err != nil {
			r.rollbackAllocSlot(ctx, slot, newNode)
			loopErr = err
			break
		}
		done++
	}

	if done > 0 {
		return done, nil
	}
	if loopErr != nil {
		return 0, loopErr
	}
	return 0, linuxerr.ENFILE
}

// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) rollbackAllocSlot(ctx context.Context, slot uint32, expected *rsrcNode) {
	var removed *rsrcNode
	r.tableMu.Lock()
	if r.files.registered && uint64(slot) < uint64(len(r.files.slots)) && r.files.slots[slot] == expected {
		r.files.slots[slot] = nil
		if slot < r.files.allocHint {
			r.files.allocHint = slot
		}
		removed = expected
	}
	r.tableMu.Unlock()
	if removed != nil {
		r.releaseRsrcNodes(ctx, []*rsrcNode{removed})
	}
}

// allocFreeSlotLocked finds the lowest empty slot inside [allocStart, allocEnd)
// and installs node there. Returns ENFILE when no fixed file table is
// registered or when no free slot exists, matching Linux v6.12
// io_uring/filetable.c:io_file_bitmap_get.
//
// +checklocks:r.tableMu
func (r *Ring) allocFreeSlotLocked(node *rsrcNode) (uint32, error) {
	if !r.files.registered {
		return 0, linuxerr.ENFILE
	}
	start := r.files.allocStart
	end := min(r.files.allocEnd, uint32(len(r.files.slots)))
	if start >= end {
		return 0, linuxerr.ENFILE
	}
	hint := r.files.allocHint
	if hint < start || hint >= end {
		hint = start
	}
	for idx := hint; idx < end; idx++ {
		if r.files.slots[idx] == nil {
			r.files.slots[idx] = node
			r.files.allocHint = idx + 1
			return idx, nil
		}
	}
	for idx := start; idx < hint; idx++ {
		if r.files.slots[idx] == nil {
			r.files.slots[idx] = node
			r.files.allocHint = idx + 1
			return idx, nil
		}
	}
	return 0, linuxerr.ENFILE
}

// +checklocksexclude:r.tableMu
func (r *Ring) registerFileAllocRange(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	if arg == 0 {
		return 0, linuxerr.EINVAL
	}
	var rng linux.IOUringFileIndexRange
	var buf [16]byte
	if _, err := t.CopyInBytes(arg, buf[:]); err != nil {
		return 0, err
	}
	rng.UnmarshalBytes(buf[:])
	if rng.Resv != 0 {
		return 0, linuxerr.EINVAL
	}
	end64 := uint64(rng.Off) + uint64(rng.Len)
	if end64 > math.MaxUint32 {
		return 0, linuxerr.EOVERFLOW
	}
	end := uint32(end64)

	// As in Linux v6.18 io_register_file_alloc_range, a ring without a table has
	// zero slots.
	r.tableMu.Lock()
	if uint64(end) > uint64(len(r.files.slots)) {
		r.tableMu.Unlock()
		return 0, linuxerr.EINVAL
	}
	r.files.allocStart = rng.Off
	r.files.allocEnd = end
	r.files.allocHint = rng.Off
	r.tableMu.Unlock()
	return 0, nil
}

// CloseDirectFile removes the direct descriptor at zero-based slot and releases
// its resource node outside engine locks.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) CloseDirectFile(ctx context.Context, slot uint32) error {
	r.tableMu.Lock()
	if !r.files.registered {
		r.tableMu.Unlock()
		return linuxerr.ENXIO
	}
	if uint64(slot) >= uint64(len(r.files.slots)) {
		r.tableMu.Unlock()
		return linuxerr.EINVAL
	}
	oldNode := r.files.slots[slot]
	if oldNode == nil {
		r.tableMu.Unlock()
		return linuxerr.EBADF
	}
	r.files.slots[slot] = nil
	if slot >= r.files.allocStart && slot < r.files.allocEnd && slot < r.files.allocHint {
		r.files.allocHint = slot
	}
	r.tableMu.Unlock()

	r.releaseRsrcNodes(ctx, []*rsrcNode{oldNode})
	return nil
}

// InstallDirectFile installs file into the ring's fixed file table using the
// Linux file_index encoding. It acquires its own reference on file on success.
//
// When fileIndex equals IORING_FILE_INDEX_ALLOC, it allocates the lowest empty
// slot in the active allocation range and returns that zero-based slot index.
// When fileIndex is nonzero and not IORING_FILE_INDEX_ALLOC, it installs file
// at slot fileIndex-1 (replacing any existing entry) and returns 0.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) InstallDirectFile(ctx context.Context, file *vfs.FileDescription, fileIndex uint32) (int32, error) {
	if fileIndex == 0 {
		return 0, linuxerr.EINVAL
	}
	if file == nil {
		return 0, linuxerr.EBADF
	}
	if _, isRing := FromFile(file); isRing {
		return 0, linuxerr.EBADF
	}

	if fileIndex == linux.IORING_FILE_INDEX_ALLOC {
		file.IncRef()
		node := newFileRsrcNode(file, 0)
		r.tableMu.Lock()
		slot, err := r.allocFreeSlotLocked(node)
		r.tableMu.Unlock()
		if err != nil {
			file.DecRef(ctx)
			return 0, err
		}
		return int32(slot), nil
	}

	slot := fileIndex - 1
	file.IncRef()
	node := newFileRsrcNode(file, 0)

	r.tableMu.Lock()
	if !r.files.registered {
		r.tableMu.Unlock()
		file.DecRef(ctx)
		return 0, linuxerr.ENXIO
	}
	if uint64(slot) >= uint64(len(r.files.slots)) {
		r.tableMu.Unlock()
		file.DecRef(ctx)
		return 0, linuxerr.EINVAL
	}
	oldNode := r.files.slots[slot]
	r.files.slots[slot] = node
	r.tableMu.Unlock()

	if oldNode != nil {
		r.releaseRsrcNodes(ctx, []*rsrcNode{oldNode})
	}
	return 0, nil
}

// InstallDirectPipe installs a connected pipe pair (rFile, wFile) into the
// ring's fixed file table and copies the two zero-based slot indices to user
// memory at addr. It acquires its own references on success.
//
// When fileIndex equals IORING_FILE_INDEX_ALLOC, it allocates two free slots
// inside [allocStart, allocEnd). Otherwise it installs rFile at fileIndex-1
// and wFile at fileIndex, replacing any existing entries as Linux v6.18
// io_install_fixed_file does.
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) InstallDirectPipe(ctx context.Context, uio usermem.IO, addr hostarch.Addr, rFile, wFile *vfs.FileDescription, fileIndex uint32) error {
	if fileIndex == 0 {
		return linuxerr.EINVAL
	}
	if rFile == nil || wFile == nil {
		return linuxerr.EBADF
	}

	rFile.IncRef()
	wFile.IncRef()
	nodes := [2]*rsrcNode{newFileRsrcNode(rFile, 0), newFileRsrcNode(wFile, 0)}
	slots, replaced, err := r.installNodePair(nodes, fileIndex)
	if err != nil {
		rFile.DecRef(ctx)
		wFile.DecRef(ctx)
		return err
	}
	if len(replaced) > 0 {
		r.releaseRsrcNodes(ctx, replaced)
	}

	var outBuf [8]byte
	hostarch.ByteOrder.PutUint32(outBuf[0:4], slots[0])
	hostarch.ByteOrder.PutUint32(outBuf[4:8], slots[1])
	if err := copyOutUser(ctx, uio, addr, outBuf[:]); err != nil {
		r.rollbackAllocSlot(ctx, slots[0], nodes[0])
		r.rollbackAllocSlot(ctx, slots[1], nodes[1])
		return err
	}
	return nil
}

// installNodePair stores nodes in two slots that it allocates, or in the slots
// fileIndex-1 and fileIndex. It returns the slots and the nodes that it
// replaced. On error the table is unchanged.
//
// +checklocksexclude:r.tableMu
func (r *Ring) installNodePair(nodes [2]*rsrcNode, fileIndex uint32) (slots [2]uint32, replaced []*rsrcNode, err error) {
	r.tableMu.Lock()
	defer r.tableMu.Unlock()
	if fileIndex == linux.IORING_FILE_INDEX_ALLOC {
		if slots[0], err = r.allocFreeSlotLocked(nodes[0]); err != nil {
			return slots, nil, err
		}
		if slots[1], err = r.allocFreeSlotLocked(nodes[1]); err != nil {
			r.files.slots[slots[0]] = nil
			r.files.allocHint = min(r.files.allocHint, slots[0])
			return slots, nil, err
		}
		return slots, nil, nil
	}
	if !r.files.registered {
		return slots, nil, linuxerr.ENXIO
	}
	if uint64(fileIndex) >= uint64(len(r.files.slots)) {
		return slots, nil, linuxerr.EINVAL
	}
	slots = [2]uint32{fileIndex - 1, fileIndex}
	for i, slot := range slots {
		if old := r.files.slots[slot]; old != nil {
			replaced = append(replaced, old)
		}
		r.files.slots[slot] = nodes[i]
	}
	return slots, replaced, nil
}

// InstallDirectFileForRequest installs file into the ring's fixed file table
// using the Linux file_index encoding while obeying the off-task file drop
// invariant (B-1 / B2): any replaced file description drops via
// req.DeferFileDrop rather than synchronously on a worker goroutine.
//
// Like InstallFDTable, it fails with ECANCELED once revokedLocked refuses req.
// The table belongs to the ring, so another process can use the slot after the
// owner of req calls execve. The caller has obtained file before this check
// (Invariant LC-10). The check takes req.ring.mu and releases it before
// r.tableMu, because an IORING_OP_MSG_RING request belongs to another ring
// (Invariant I8).
//
// +checklocksexclude:r.submitMu
// +checklocksexclude:r.tableMu
// +checklocksexclude:r.mu
func (r *Ring) InstallDirectFileForRequest(ctx context.Context, req *Request, file *vfs.FileDescription, fileIndex uint32) (int32, error) {
	if fileIndex == 0 {
		return 0, linuxerr.EINVAL
	}
	if file == nil {
		return 0, linuxerr.EBADF
	}
	if _, isRing := FromFile(file); isRing {
		return 0, linuxerr.EBADF
	}
	if err := req.CheckRevoked(); err != nil {
		return 0, err
	}

	if fileIndex == linux.IORING_FILE_INDEX_ALLOC {
		node := newFileRsrcNode(file, 0)
		r.tableMu.Lock()
		slot, err := r.allocFreeSlotLocked(node)
		if err == nil {
			file.IncRef()
		}
		r.tableMu.Unlock()
		if err != nil {
			return 0, err
		}
		return int32(slot), nil
	}

	slot := fileIndex - 1
	node := newFileRsrcNode(file, 0)
	r.tableMu.Lock()
	if !r.files.registered {
		r.tableMu.Unlock()
		return 0, linuxerr.ENXIO
	}
	if uint64(slot) >= uint64(len(r.files.slots)) {
		r.tableMu.Unlock()
		return 0, linuxerr.EINVAL
	}
	file.IncRef()
	oldNode := r.files.slots[slot]
	r.files.slots[slot] = node
	r.tableMu.Unlock()

	if oldNode != nil {
		oldFile, posted := r.detachRsrcNode(oldNode)
		if posted {
			r.wakeCQWaiters()
			r.flushEventFDSignal(ctx, true)
		}
		if oldFile != nil {
			if req != nil {
				req.DeferFileDrop(oldFile)
			} else {
				oldFile.DecRef(ctx)
			}
		}
	}
	return 0, nil
}
