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

package linux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func putCString(task *kernel.Task, addr hostarch.Addr, s string) error {
	buf := append([]byte(s), 0)
	_, err := task.CopyOutBytes(addr, buf)
	return err
}

func putOpenHow(task *kernel.Task, addr hostarch.Addr, how linux.OpenHow) error {
	var buf [linux.OPEN_HOW_SIZE_LATEST]byte
	how.MarshalBytes(buf[:])
	_, err := task.CopyOutBytes(addr, buf[:])
	return err
}

func getUserStatx(task *kernel.Task, addr hostarch.Addr) (linux.Statx, error) {
	var st linux.Statx
	if _, err := st.CopyIn(task, addr); err != nil {
		return linux.Statx{}, err
	}
	return st, nil
}

func submitBatchAndWait(r *taskRingHelper, sqes []rawIOUringSQE, wantCQEs int) ([]linux.IOUringCqe, error) {
	for _, sqe := range sqes {
		slot := r.sqTail & (r.params.SqEntries - 1)
		raw := sqe.marshal()
		if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return nil, err
		}
		r.sqTail++
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return nil, err
	}
	n, err := ioUringEnterBounded(r.task, r.ringFD, uint32(len(sqes)), uint32(wantCQEs), 0, defaultTestEnterTimeout)
	if err != nil {
		return nil, fmt.Errorf("io_uring_enter(%d,%d): %w", len(sqes), wantCQEs, err)
	}
	if int(n) != len(sqes) {
		return nil, fmt.Errorf("submitted = %d, want %d", n, len(sqes))
	}
	cqes := make([]linux.IOUringCqe, wantCQEs)
	for i := range wantCQEs {
		cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
		if err != nil {
			return nil, err
		}
		r.cqHead++
		cqes[i] = cqe
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead); err != nil {
		return nil, err
	}
	return cqes, nil
}

func registerSparseFiles(task *kernel.Task, ringFD int32, scratch hostarch.Addr, nr uint32) error {
	reg := linux.IOUringRsrcRegister{
		Nr:    nr,
		Flags: linux.IORING_RSRC_REGISTER_SPARSE,
	}
	var buf [32]byte
	reg.MarshalBytes(buf[:])
	if _, err := task.CopyOutBytes(scratch, buf[:]); err != nil {
		return err
	}
	_, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_FILES2, scratch, uint32(len(buf)))
	return err
}

func makeTmpfsFIFO(task *kernel.Task, path string) error {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	return task.Kernel().VFS().MknodAt(task, task.Credentials(), pop, &vfs.MknodOptions{
		Mode: linux.ModeNamedPipe | 0o666,
	})
}

func TestIOUringPathOpUnusedFieldAndFlagValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-val")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 64, linux.IORING_SETUP_SUBMIT_ALL)
		if err != nil {
			return err
		}

		pathAddr := h.scratch + 512
		path2Addr := h.scratch + 640
		emptyAddr := h.scratch + 768
		howAddr := h.scratch + 896
		statxAddr := h.scratch + 1024
		if err := putCString(task, pathAddr, "/val-a"); err != nil {
			return err
		}
		if err := putCString(task, path2Addr, "/val-b"); err != nil {
			return err
		}
		if err := putCString(task, emptyAddr, ""); err != nil {
			return err
		}
		if err := putOpenHow(task, howAddr, linux.OpenHow{Flags: linux.O_RDONLY}); err != nil {
			return err
		}

		wantEINVAL := -int32(linuxerr.EINVAL.Errno())
		wantEBADF := -int32(linuxerr.EBADF.Errno())
		wantENOENT := -int32(linuxerr.ENOENT.Errno())
		wantEAGAIN := -int32(linuxerr.EAGAIN.Errno())
		wantE2BIG := -int32(linuxerr.E2BIG.Errno())
		wantEFAULT := -int32(linuxerr.EFAULT.Errno())
		atFDCWD := int32(linux.AT_FDCWD)
		atFDCWDU32 := uint32(atFDCWD)

		cases := []struct {
			name string
			sqe  rawIOUringSQE
			want int32
		}{
			{"openat fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr)}, wantEBADF},
			{"openat direct with O_CLOEXEC", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT, fd: atFDCWD, addr: uint64(pathAddr), opFlags: linux.O_CLOEXEC, spliceFD: 1}, wantEINVAL},
			{"openat null path", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT, fd: atFDCWD, addr: 0}, wantEFAULT},

			{"openat2 fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT2, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(howAddr), length: 24}, wantEBADF},
			{"openat2 short how size", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT2, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(howAddr), length: 16}, wantEINVAL},
			{"openat2 huge how size", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT2, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(howAddr), length: uint32(hostarch.PageSize) + 8}, wantE2BIG},
			{"openat2 null how", rawIOUringSQE{opcode: linux.IORING_OP_OPENAT2, fd: atFDCWD, addr: uint64(pathAddr), off: 0, length: 24}, wantEFAULT},

			{"statx fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_STATX, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(statxAddr)}, wantEBADF},
			{"statx nonzero buf_index", rawIOUringSQE{opcode: linux.IORING_OP_STATX, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(statxAddr), bufIndex: 1}, wantEINVAL},
			{"statx reserved mask", rawIOUringSQE{opcode: linux.IORING_OP_STATX, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(statxAddr), length: linux.STATX__RESERVED}, wantEINVAL},
			{"statx bad flags", rawIOUringSQE{opcode: linux.IORING_OP_STATX, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(statxAddr), opFlags: 0x80000}, wantEINVAL},
			{"statx conflicting sync flags", rawIOUringSQE{opcode: linux.IORING_OP_STATX, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(statxAddr), opFlags: linux.AT_STATX_FORCE_SYNC | linux.AT_STATX_DONT_SYNC}, wantEINVAL},

			{"renameat fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_RENAMEAT, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(path2Addr), length: atFDCWDU32}, wantEBADF},

			{"unlinkat fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_UNLINKAT, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr)}, wantEBADF},
			{"unlinkat bad flags", rawIOUringSQE{opcode: linux.IORING_OP_UNLINKAT, fd: atFDCWD, addr: uint64(pathAddr), opFlags: 1}, wantEINVAL},
			{"unlinkat nonzero len", rawIOUringSQE{opcode: linux.IORING_OP_UNLINKAT, fd: atFDCWD, addr: uint64(pathAddr), length: 1}, wantEINVAL},

			{"mkdirat fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_MKDIRAT, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr), length: 0o755}, wantEBADF},
			{"mkdirat nonzero opFlags", rawIOUringSQE{opcode: linux.IORING_OP_MKDIRAT, fd: atFDCWD, addr: uint64(pathAddr), length: 0o755, opFlags: 1}, wantEINVAL},

			{"symlinkat fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_SYMLINKAT, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(path2Addr)}, wantEBADF},
			{"symlinkat empty target", rawIOUringSQE{opcode: linux.IORING_OP_SYMLINKAT, fd: atFDCWD, addr: uint64(emptyAddr), off: uint64(path2Addr)}, wantENOENT},
			{"symlinkat nonzero len", rawIOUringSQE{opcode: linux.IORING_OP_SYMLINKAT, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(path2Addr), length: 1}, wantEINVAL},

			{"linkat fixed flag", rawIOUringSQE{opcode: linux.IORING_OP_LINKAT, flags: linux.IOSQE_FIXED_FILE, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(path2Addr), length: atFDCWDU32}, wantEBADF},
			{"linkat bad flags", rawIOUringSQE{opcode: linux.IORING_OP_LINKAT, fd: atFDCWD, addr: uint64(pathAddr), off: uint64(path2Addr), length: atFDCWDU32, opFlags: 1}, wantEINVAL},
		}

		for i, tc := range cases {
			tc.sqe.userData = uint64(100 + i)
			cqe, err := ring.submitAndWait(tc.sqe)
			if err != nil {
				return fmt.Errorf("%s: %w", tc.name, err)
			}
			if cqe.Res != tc.want {
				return fmt.Errorf("%s: res = %d, want %d", tc.name, cqe.Res, tc.want)
			}
		}

		// openat2 open_how validation cases.
		howCases := []struct {
			name string
			how  linux.OpenHow
			slot int32
			want int32
		}{
			{"unknown resolve flag", linux.OpenHow{Flags: linux.O_RDONLY, Resolve: 1 << 20}, 0, wantEINVAL},
			{"beneath and in_root", linux.OpenHow{Flags: linux.O_RDONLY, Resolve: linux.RESOLVE_BENEATH | linux.RESOLVE_IN_ROOT}, 0, wantEINVAL},
			{"unknown open flag", linux.OpenHow{Flags: 1 << 40}, 0, wantEINVAL},
			{"directory and creat", linux.OpenHow{Flags: linux.O_DIRECTORY | linux.O_CREAT, Mode: 0o600}, 0, wantEINVAL},
			{"opath with O_RDWR", linux.OpenHow{Flags: linux.O_PATH | linux.O_RDWR}, 0, wantEINVAL},
			{"nonzero mode without creat", linux.OpenHow{Flags: linux.O_RDONLY, Mode: 0o644}, 0, wantEINVAL},
			{"invalid mode bits", linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o100644}, 0, wantEINVAL},
			{"direct with O_CLOEXEC", linux.OpenHow{Flags: linux.O_RDONLY | linux.O_CLOEXEC}, 1, wantEINVAL},
			{"resolve_cached with O_CREAT", linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644, Resolve: linux.RESOLVE_CACHED}, 0, wantEAGAIN},
			{"resolve_cached with O_TRUNC", linux.OpenHow{Flags: linux.O_WRONLY | linux.O_TRUNC, Resolve: linux.RESOLVE_CACHED}, 0, wantEAGAIN},
		}
		for i, tc := range howCases {
			if err := putOpenHow(task, howAddr, tc.how); err != nil {
				return err
			}
			cqe, err := ring.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_OPENAT2,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pathAddr),
				off:      uint64(howAddr),
				length:   linux.OPEN_HOW_SIZE_LATEST,
				spliceFD: tc.slot,
				userData: uint64(300 + i),
			})
			if err != nil {
				return fmt.Errorf("openat2 %s: %w", tc.name, err)
			}
			if cqe.Res != tc.want {
				return fmt.Errorf("openat2 %s: res = %d, want %d", tc.name, cqe.Res, tc.want)
			}
		}

		// Extended open_how with nonzero trailing byte returns E2BIG.
		var extHow [32]byte
		(&linux.OpenHow{Flags: linux.O_RDONLY}).MarshalBytes(extHow[:24])
		extHow[28] = 1
		if _, err := task.CopyOutBytes(howAddr, extHow[:]); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT2,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pathAddr),
			off:      uint64(howAddr),
			length:   32,
			userData: 399,
		})
		if err != nil {
			return err
		}
		if cqe.Res != wantE2BIG {
			return fmt.Errorf("openat2 nonzero trailing ext bytes: res = %d, want %d", cqe.Res, wantE2BIG)
		}
		return nil
	})
}

func TestIOUringPathOpenatOpenat2AndDirectDescriptors(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-open")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}

		// Set umask 0o027 so O_CREAT with 0o666 creates 0o640.
		oldMask := task.FSContext().SwapUmask(0o027)
		defer task.FSContext().SwapUmask(oldMask)

		p1 := h.scratch + 512
		p2 := h.scratch + 640
		howAddr := h.scratch + 768
		if err := putCString(task, p1, "/created.txt"); err != nil {
			return err
		}

		// 1. OPENAT create with O_CLOEXEC and verify mode honors captured umask.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(p1),
			length:   0o666,
			opFlags:  linux.O_CREAT | linux.O_RDWR | linux.O_EXCL | linux.O_CLOEXEC,
			userData: 1,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("OPENAT create = (%+v, %v)", cqe, err)
		}
		fd := cqe.Res
		f, fdFlags := task.FDTable().Get(fd)
		if f == nil {
			return fmt.Errorf("opened fd %d not in FDTable", fd)
		}
		if !fdFlags.CloseOnExec {
			f.DecRef(task)
			return fmt.Errorf("O_CLOEXEC not preserved on opened fd %d", fd)
		}
		st, err := f.Stat(task, vfs.StatOptions{Mask: linux.STATX_MODE})
		if err != nil {
			f.DecRef(task)
			return err
		}
		if gotMode := st.Mode & 0o777; gotMode != 0o640 {
			f.DecRef(task)
			return fmt.Errorf("created mode = %#o, want 0640 (umask 0027)", gotMode)
		}
		if _, err := f.Write(task, usermem.BytesIOSequence([]byte("hello-openat")), vfs.WriteOptions{}); err != nil {
			f.DecRef(task)
			return err
		}
		f.DecRef(task)

		// O_EXCL on existing file returns -EEXIST.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(p1),
			length:   0o666,
			opFlags:  linux.O_CREAT | linux.O_EXCL | linux.O_RDWR,
			userData: 2,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EEXIST.Errno()) {
			return fmt.Errorf("OPENAT O_EXCL existing = (%+v, %v), want -EEXIST", cqe, err)
		}

		// Direct open without fixed file table returns -ENXIO.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(p1),
			opFlags:  linux.O_RDONLY,
			spliceFD: 1,
			userData: 3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENXIO.Errno()) {
			return fmt.Errorf("OPENAT direct without table = (%+v, %v), want -ENXIO", cqe, err)
		}

		// 2. Register sparse 4-slot table and restrict alloc range to [1, 3).
		if err := registerSparseFiles(task, ring.ringFD, h.scratch+1024, 4); err != nil {
			return fmt.Errorf("registerSparseFiles: %w", err)
		}
		rng := linux.IOUringFileIndexRange{Off: 1, Len: 2}
		var rngBuf [16]byte
		rng.MarshalBytes(rngBuf[:])
		if _, err := task.CopyOutBytes(h.scratch+1024, rngBuf[:]); err != nil {
			return err
		}
		if _, err := registerIOUringOp(task, ring.ringFD, linux.IORING_REGISTER_FILE_ALLOC_RANGE, h.scratch+1024, 0); err != nil {
			return fmt.Errorf("REGISTER_FILE_ALLOC_RANGE: %w", err)
		}

		// IORING_FILE_INDEX_ALLOC allocates slots 1 then 2, then fails with -ENFILE.
		for _, wantSlot := range []int32{1, 2} {
			cqe, err = ring.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_OPENAT,
				fd:       linux.AT_FDCWD,
				addr:     uint64(p1),
				opFlags:  linux.O_RDONLY,
				spliceFD: -1, // IORING_FILE_INDEX_ALLOC
				userData: uint64(10 + wantSlot),
			})
			if err != nil || cqe.Res != wantSlot {
				return fmt.Errorf("OPENAT direct alloc = (%+v, %v), want slot %d", cqe, err, wantSlot)
			}
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(p1),
			opFlags:  linux.O_RDONLY,
			spliceFD: -1,
			userData: 13,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENFILE.Errno()) {
			return fmt.Errorf("OPENAT direct alloc full = (%+v, %v), want -ENFILE", cqe, err)
		}

		// Explicit direct slot 0 (file_index = 1) succeeds with res = 0.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(p1),
			opFlags:  linux.O_RDONLY,
			spliceFD: 1,
			userData: 14,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("OPENAT direct explicit slot 0 = (%+v, %v), want 0", cqe, err)
		}

		// Out-of-range direct slot returns -EINVAL.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(p1),
			opFlags:  linux.O_RDONLY,
			spliceFD: 10,
			userData: 15,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("OPENAT direct out-of-range = (%+v, %v), want -EINVAL", cqe, err)
		}

		// 3. OPENAT2 with RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_CACHED, and SUBMIT_STABLE.
		dirPathAddr := h.scratch + 1152
		if err := putCString(task, dirPathAddr, "/sub"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_MKDIRAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(dirPathAddr),
			length:   0o755,
			userData: 20,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("MKDIRAT /sub = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(dirPathAddr),
			opFlags:  linux.O_RDONLY | linux.O_DIRECTORY,
			userData: 21,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("OPENAT /sub dirfd = (%+v, %v)", cqe, err)
		}
		subFD := cqe.Res

		// Create /sub/inner.txt via dirfd.
		if err := putCString(task, p2, "inner.txt"); err != nil {
			return err
		}
		if err := putOpenHow(task, howAddr, linux.OpenHow{
			Flags:   linux.O_CREAT | linux.O_RDWR,
			Mode:    0o644,
			Resolve: linux.RESOLVE_BENEATH,
		}); err != nil {
			return err
		}
		// Test SUBMIT_STABLE: submitOnly, immediately clobber path and open_how, then waitOne.
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT2,
			fd:       subFD,
			addr:     uint64(p2),
			off:      uint64(howAddr),
			length:   linux.OPEN_HOW_SIZE_LATEST,
			userData: 22,
		}); err != nil {
			return err
		}
		if err := putCString(task, p2, "/clobbered/invalid"); err != nil {
			return err
		}
		if err := putOpenHow(task, howAddr, linux.OpenHow{Flags: 1 << 40}); err != nil {
			return err
		}
		cqe, err = ring.waitOne()
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("OPENAT2 RESOLVE_BENEATH SUBMIT_STABLE = (%+v, %v)", cqe, err)
		}

		// RESOLVE_BENEATH rejects "../created.txt" with -EXDEV.
		if err := putCString(task, p2, "../created.txt"); err != nil {
			return err
		}
		if err := putOpenHow(task, howAddr, linux.OpenHow{
			Flags:   linux.O_RDONLY,
			Resolve: linux.RESOLVE_BENEATH,
		}); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT2,
			fd:       subFD,
			addr:     uint64(p2),
			off:      uint64(howAddr),
			length:   linux.OPEN_HOW_SIZE_LATEST,
			userData: 23,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EXDEV.Errno()) {
			return fmt.Errorf("OPENAT2 RESOLVE_BENEATH escape = (%+v, %v), want -EXDEV", cqe, err)
		}

		// RESOLVE_IN_ROOT re-roots "/inner.txt" inside subFD and accepts RESOLVE_CACHED.
		if err := putCString(task, p2, "/inner.txt"); err != nil {
			return err
		}
		if err := putOpenHow(task, howAddr, linux.OpenHow{
			Flags:   linux.O_RDONLY,
			Resolve: linux.RESOLVE_IN_ROOT | linux.RESOLVE_CACHED,
		}); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT2,
			fd:       subFD,
			addr:     uint64(p2),
			off:      uint64(howAddr),
			length:   linux.OPEN_HOW_SIZE_LATEST,
			spliceFD: 4, // direct slot 3
			userData: 24,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("OPENAT2 RESOLVE_IN_ROOT|RESOLVE_CACHED direct = (%+v, %v), want 0", cqe, err)
		}

		// 4. FIFO O_NONBLOCK semantics: O_RDONLY|O_NONBLOCK succeeds, O_WRONLY|O_NONBLOCK fails with -ENXIO.
		fifoPath := h.scratch + 1280
		if err := makeTmpfsFIFO(task, "/test.fifo"); err != nil {
			return err
		}
		if err := putCString(task, fifoPath, "/test.fifo"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(fifoPath),
			opFlags:  linux.O_WRONLY | linux.O_NONBLOCK,
			userData: 30,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENXIO.Errno()) {
			return fmt.Errorf("FIFO O_WRONLY|O_NONBLOCK = (%+v, %v), want -ENXIO", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(fifoPath),
			opFlags:  linux.O_RDONLY | linux.O_NONBLOCK,
			userData: 31,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("FIFO O_RDONLY|O_NONBLOCK = (%+v, %v)", cqe, err)
		}
		return nil
	})
}

func TestIOUringPathStatxRenameUnlinkMkdirSymlinkLink(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-fs")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}

		pA := h.scratch + 512
		pB := h.scratch + 640
		pC := h.scratch + 768
		pEmpty := h.scratch + 896
		stAddr := h.scratch + 1024
		if err := putCString(task, pEmpty, ""); err != nil {
			return err
		}

		// MKDIRAT /d1 and /d2.
		if err := putCString(task, pA, "/d1"); err != nil {
			return err
		}
		if err := putCString(task, pB, "/d2"); err != nil {
			return err
		}
		for i, addr := range []hostarch.Addr{pA, pB} {
			cqe, err := ring.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_MKDIRAT,
				fd:       linux.AT_FDCWD,
				addr:     uint64(addr),
				length:   0o755,
				userData: uint64(1 + i),
			})
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("MKDIRAT[%d] = (%+v, %v)", i, cqe, err)
			}
		}
		// Duplicate MKDIRAT returns -EEXIST.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_MKDIRAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pA),
			length:   0o755,
			userData: 3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EEXIST.Errno()) {
			return fmt.Errorf("duplicate MKDIRAT = (%+v, %v), want -EEXIST", cqe, err)
		}

		d1FD, err := openTmpfsFileFD(task, "/d1", linux.O_RDONLY|linux.O_DIRECTORY)
		if err != nil {
			return err
		}
		d2FD, err := openTmpfsFileFD(task, "/d2", linux.O_RDONLY|linux.O_DIRECTORY)
		if err != nil {
			return err
		}
		f1FD, err := createTaskRegularFD(task, "/d1/orig.txt", []byte("payload-12345"))
		if err != nil {
			return err
		}

		// STATX relative to dirfd.
		if err := putCString(task, pA, "orig.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       d1FD,
			addr:     uint64(pA),
			off:      uint64(stAddr),
			length:   linux.STATX_BASIC_STATS,
			userData: 10,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("STATX orig.txt = (%+v, %v)", cqe, err)
		}
		st1, err := getUserStatx(task, stAddr)
		if err != nil {
			return err
		}
		if st1.Size != 13 || st1.Mode&linux.S_IFMT != linux.S_IFREG {
			return fmt.Errorf("STATX orig.txt size=%d mode=%#o", st1.Size, st1.Mode)
		}

		// STATX AT_EMPTY_PATH on open file descriptor.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       f1FD,
			addr:     uint64(pEmpty),
			off:      uint64(stAddr),
			length:   linux.STATX_BASIC_STATS,
			opFlags:  linux.AT_EMPTY_PATH,
			userData: 11,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("STATX AT_EMPTY_PATH = (%+v, %v)", cqe, err)
		}
		stFD, err := getUserStatx(task, stAddr)
		if err != nil || stFD.Ino != st1.Ino || stFD.Size != 13 {
			return fmt.Errorf("STATX AT_EMPTY_PATH = (%+v, %v), want ino=%d size=13", stFD, err, st1.Ino)
		}

		// STATX empty path without AT_EMPTY_PATH returns -ENOENT.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       f1FD,
			addr:     uint64(pEmpty),
			off:      uint64(stAddr),
			length:   linux.STATX_BASIC_STATS,
			userData: 12,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENOENT.Errno()) {
			return fmt.Errorf("STATX empty without AT_EMPTY_PATH = (%+v, %v), want -ENOENT", cqe, err)
		}

		// STATX null output buffer returns -EFAULT.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       d1FD,
			addr:     uint64(pA),
			off:      0,
			length:   linux.STATX_BASIC_STATS,
			userData: 13,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EFAULT.Errno()) {
			return fmt.Errorf("STATX null buf = (%+v, %v), want -EFAULT", cqe, err)
		}

		// SYMLINKAT /d2/sym targeting /d1/orig.txt.
		if err := putCString(task, pA, "/d1/orig.txt"); err != nil {
			return err
		}
		if err := putCString(task, pB, "sym"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_SYMLINKAT,
			fd:       d2FD,
			addr:     uint64(pA),
			off:      uint64(pB),
			userData: 20,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SYMLINKAT = (%+v, %v)", cqe, err)
		}

		// STATX AT_SYMLINK_NOFOLLOW sees S_IFLNK; without it sees S_IFREG.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       d2FD,
			addr:     uint64(pB),
			off:      uint64(stAddr),
			length:   linux.STATX_TYPE,
			opFlags:  linux.AT_SYMLINK_NOFOLLOW,
			userData: 21,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("STATX sym nofollow = (%+v, %v)", cqe, err)
		}
		stSym, err := getUserStatx(task, stAddr)
		if err != nil || stSym.Mode&linux.S_IFMT != linux.S_IFLNK {
			return fmt.Errorf("STATX sym nofollow mode = %#o, want S_IFLNK", stSym.Mode)
		}

		// LINKAT /d1/orig.txt to /d2/hard.txt (cross-dirfd).
		if err := putCString(task, pA, "orig.txt"); err != nil {
			return err
		}
		if err := putCString(task, pC, "hard.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_LINKAT,
			fd:       d1FD,
			addr:     uint64(pA),
			length:   uint32(d2FD),
			off:      uint64(pC),
			userData: 30,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("LINKAT = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       d2FD,
			addr:     uint64(pC),
			off:      uint64(stAddr),
			length:   linux.STATX_BASIC_STATS,
			userData: 31,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("STATX hard.txt = (%+v, %v)", cqe, err)
		}
		stHard, err := getUserStatx(task, stAddr)
		if err != nil || stHard.Ino != st1.Ino || stHard.Nlink != 2 {
			return fmt.Errorf("hardlink statx ino=%d nlink=%d, want ino=%d nlink=2", stHard.Ino, stHard.Nlink, st1.Ino)
		}

		// LINKAT AT_SYMLINK_FOLLOW on symlink creates hard link to target.
		if err := putCString(task, pA, "sym"); err != nil {
			return err
		}
		if err := putCString(task, pB, "hard-follow.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_LINKAT,
			fd:       d2FD,
			addr:     uint64(pA),
			length:   uint32(d2FD),
			off:      uint64(pB),
			opFlags:  linux.AT_SYMLINK_FOLLOW,
			userData: 32,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("LINKAT AT_SYMLINK_FOLLOW = (%+v, %v)", cqe, err)
		}

		// RENAMEAT with RENAME_NOREPLACE onto existing hard.txt returns -EEXIST.
		if err := putCString(task, pA, "orig.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_RENAMEAT,
			fd:       d1FD,
			addr:     uint64(pA),
			length:   uint32(d2FD),
			off:      uint64(pC),
			opFlags:  linux.RENAME_NOREPLACE,
			userData: 40,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EEXIST.Errno()) {
			return fmt.Errorf("RENAMEAT RENAME_NOREPLACE = (%+v, %v), want -EEXIST", cqe, err)
		}

		// RENAMEAT /d1/orig.txt to /d2/moved.txt.
		if err := putCString(task, pB, "moved.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_RENAMEAT,
			fd:       d1FD,
			addr:     uint64(pA),
			length:   uint32(d2FD),
			off:      uint64(pB),
			userData: 41,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("RENAMEAT = (%+v, %v)", cqe, err)
		}

		// UNLINKAT /d1 without AT_REMOVEDIR fails with -EISDIR.
		if err := putCString(task, pA, "/d1"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_UNLINKAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pA),
			userData: 50,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EISDIR.Errno()) {
			return fmt.Errorf("UNLINKAT dir without AT_REMOVEDIR = (%+v, %v), want -EISDIR", cqe, err)
		}
		// UNLINKAT /d1 with AT_REMOVEDIR succeeds (now empty).
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_UNLINKAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pA),
			opFlags:  linux.AT_REMOVEDIR,
			userData: 51,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("UNLINKAT AT_REMOVEDIR /d1 = (%+v, %v)", cqe, err)
		}
		// UNLINKAT /d2 with AT_REMOVEDIR fails with -ENOTEMPTY.
		if err := putCString(task, pA, "/d2"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_UNLINKAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pA),
			opFlags:  linux.AT_REMOVEDIR,
			userData: 52,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENOTEMPTY.Errno()) {
			return fmt.Errorf("UNLINKAT AT_REMOVEDIR non-empty = (%+v, %v), want -ENOTEMPTY", cqe, err)
		}
		// UNLINKAT file /d2/moved.txt succeeds.
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_UNLINKAT,
			fd:       d2FD,
			addr:     uint64(pB),
			userData: 53,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("UNLINKAT /d2/moved.txt = (%+v, %v)", cqe, err)
		}
		return nil
	})
}

func TestIOUringPathLinkedDirectOpenReadCloseAndCQESkip(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-linked-direct")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		if ring.params.Features&linux.IORING_FEAT_LINKED_FILE == 0 {
			return fmt.Errorf("params.Features = %#x, missing IORING_FEAT_LINKED_FILE", ring.params.Features)
		}
		if err := registerSparseFiles(task, ring.ringFD, h.scratch+512, 4); err != nil {
			return err
		}

		wantPayload := []byte("linked-direct-descriptor-data")
		if _, err := createTaskRegularFD(task, "/linked.txt", wantPayload); err != nil {
			return err
		}

		pathAddr := h.scratch + 640
		readBuf := h.scratch + 768
		if err := putCString(task, pathAddr, "/linked.txt"); err != nil {
			return err
		}

		// Chain 1: OPENAT (direct slot 0), linked READ (FIXED_FILE fd=0), linked CLOSE (direct slot 0).
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_OPENAT,
				flags:    linux.IOSQE_IO_LINK,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pathAddr),
				opFlags:  linux.O_RDONLY,
				spliceFD: 1, // direct slot 0
				userData: 101,
			},
			{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK,
				fd:       0,
				addr:     uint64(readBuf),
				length:   uint32(len(wantPayload)),
				off:      0,
				userData: 102,
			},
			{
				opcode:   linux.IORING_OP_CLOSE,
				spliceFD: 1, // direct slot 0
				userData: 103,
			},
		}, 3)
		if err != nil {
			return err
		}
		if cqes[0].UserData != 101 || cqes[0].Res != 0 {
			return fmt.Errorf("chain1 openat cqe = %+v, want {101 0}", cqes[0])
		}
		if cqes[1].UserData != 102 || cqes[1].Res != int32(len(wantPayload)) {
			return fmt.Errorf("chain1 read cqe = %+v, want {102 %d}", cqes[1], len(wantPayload))
		}
		if cqes[2].UserData != 103 || cqes[2].Res != 0 {
			return fmt.Errorf("chain1 close cqe = %+v, want {103 0}", cqes[2])
		}
		got := make([]byte, len(wantPayload))
		if _, err := task.CopyInBytes(readBuf, got); err != nil {
			return err
		}
		if !bytes.Equal(got, wantPayload) {
			return fmt.Errorf("chain1 read = %q, want %q", got, wantPayload)
		}

		// Slot 0 must now be empty (READ returns -EBADF).
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_READ,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			addr:     uint64(readBuf),
			length:   4,
			userData: 104,
		})
		if err != nil || cqe.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("post-close READ on slot 0 = (%+v, %v), want -EBADF", cqe, err)
		}

		// Chain 2: IOSQE_CQE_SKIP_SUCCESS on OPENAT and READ, only CLOSE posts a CQE.
		zeros := make([]byte, len(wantPayload))
		if _, err := task.CopyOutBytes(readBuf, zeros); err != nil {
			return err
		}
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_OPENAT,
				flags:    linux.IOSQE_IO_LINK | linux.IOSQE_CQE_SKIP_SUCCESS,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pathAddr),
				opFlags:  linux.O_RDONLY,
				spliceFD: 2, // direct slot 1
				userData: 201,
			},
			{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK | linux.IOSQE_CQE_SKIP_SUCCESS,
				fd:       1,
				addr:     uint64(readBuf),
				length:   uint32(len(wantPayload)),
				off:      0,
				userData: 202,
			},
			{
				opcode:   linux.IORING_OP_CLOSE,
				spliceFD: 2, // direct slot 1
				userData: 203,
			},
		}, 1)
		if err != nil {
			return err
		}
		if cqes[0].UserData != 203 || cqes[0].Res != 0 {
			return fmt.Errorf("chain2 cqe = %+v, want {203 0}", cqes[0])
		}
		if _, err := task.CopyInBytes(readBuf, got); err != nil {
			return err
		}
		if !bytes.Equal(got, wantPayload) {
			return fmt.Errorf("chain2 read = %q, want %q", got, wantPayload)
		}

		// Chain 3: Failing OPENAT breaks the link and cancels READ and CLOSE.
		missingAddr := h.scratch + 1024
		if err := putCString(task, missingAddr, "/does-not-exist"); err != nil {
			return err
		}
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_OPENAT,
				flags:    linux.IOSQE_IO_LINK,
				fd:       linux.AT_FDCWD,
				addr:     uint64(missingAddr),
				opFlags:  linux.O_RDONLY,
				spliceFD: 1,
				userData: 301,
			},
			{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK,
				fd:       0,
				addr:     uint64(readBuf),
				length:   8,
				userData: 302,
			},
			{
				opcode:   linux.IORING_OP_CLOSE,
				spliceFD: 1,
				userData: 303,
			},
		}, 3)
		if err != nil {
			return err
		}
		if cqes[0].Res != -int32(linuxerr.ENOENT.Errno()) ||
			cqes[1].Res != -int32(linuxerr.ECANCELED.Errno()) ||
			cqes[2].Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("chain3 cqes = %+v, want [-ENOENT, -ECANCELED, -ECANCELED]", cqes)
		}
		return nil
	})
}

func TestIOUringPathForkedSharerDifferentCwdAndRoot(t *testing.T) {
	hA := bootIOUringTestTask(t, "iouring-path-sharer")
	hB := spawnPeerTaskWithCreds(t, hA, auth.NewRootCredentials(hA.k.RootUserNamespace()), nil)

	var (
		ringFile *vfs.FileDescription
		params   linux.IOUringParams
	)
	hA.run(t, func(task *kernel.Task) error {
		sctx := task.Kernel().SupervisorContext()
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		for _, dir := range []string{"/dirA", "/dirB", "/jail"} {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(dir)}
			if err := task.Kernel().VFS().MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				return err
			}
		}
		if _, err := createTaskRegularFD(task, "/dirA/target.txt", []byte("from-A")); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/dirB/target.txt", []byte("from-B-longer")); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/jail/only-in-jail.txt", []byte("jailed")); err != nil {
			return err
		}

		// Set task A's cwd to /dirA.
		popA := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dirA")}
		vdA, err := task.Kernel().VFS().GetDentryAt(task, task.Credentials(), popA, &vfs.GetDentryOptions{CheckSearchable: true})
		if err != nil {
			return err
		}
		task.FSContext().SetWorkingDirectory(task, vdA)
		vdA.DecRef(task)

		ringFD, p, _, _, err := setupRingForTask(task, hA.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return fmt.Errorf("GetFile(ringFD) returned nil")
		}
		_ = sctx
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(hA.k.SupervisorContext())
		}
	}()

	// Peer task B shares the same ring, chdirs to /dirB, and submits relative STATX("target.txt").
	hB.run(t, func(task *kernel.Task) error {
		ringFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
		if err != nil {
			return err
		}
		ring := &taskRingHelper{
			task:      task,
			ringFD:    ringFD,
			params:    params,
			ringsAddr: ringsAddr,
			sqesAddr:  sqesAddr,
		}

		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		popB := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dirB")}
		vdB, err := task.Kernel().VFS().GetDentryAt(task, task.Credentials(), popB, &vfs.GetDentryOptions{CheckSearchable: true})
		if err != nil {
			return err
		}
		task.FSContext().SetWorkingDirectory(task, vdB)
		vdB.DecRef(task)

		pAddr := hB.scratch + 512
		stAddr := hB.scratch + 768
		if err := putCString(task, pAddr, "target.txt"); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pAddr),
			off:      uint64(stAddr),
			length:   linux.STATX_BASIC_STATS,
			userData: 1,
		})
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("peer STATX relative = (%+v, %v)", cqe, err)
		}
		st, err := getUserStatx(task, stAddr)
		if err != nil {
			return err
		}
		if st.Size != uint64(len("from-B-longer")) {
			return fmt.Errorf("peer cwd STATX size = %d, want %d (used wrong cwd)", st.Size, len("from-B-longer"))
		}

		// Now chroot task B into /jail and verify absolute path "/only-in-jail.txt" resolves under task B's root.
		popJail := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/jail")}
		vdJail, err := task.Kernel().VFS().GetDentryAt(task, task.Credentials(), popJail, &vfs.GetDentryOptions{CheckSearchable: true})
		if err != nil {
			return err
		}
		task.FSContext().SetRootDirectory(task, vdJail)
		task.FSContext().SetWorkingDirectory(task, vdJail)
		vdJail.DecRef(task)

		if err := putCString(task, pAddr, "/only-in-jail.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pAddr),
			opFlags:  linux.O_RDONLY,
			userData: 2,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("peer chroot OPENAT(/only-in-jail.txt) = (%+v, %v)", cqe, err)
		}
		// "/dirA/target.txt" must be unreachable inside /jail chroot.
		if err := putCString(task, pAddr, "/dirA/target.txt"); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_STATX,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pAddr),
			off:      uint64(stAddr),
			length:   linux.STATX_BASIC_STATS,
			userData: 3,
		})
		if err != nil || cqe.Res != -int32(linuxerr.ENOENT.Errno()) {
			return fmt.Errorf("peer chroot STATX(/dirA/target.txt) = (%+v, %v), want -ENOENT", cqe, err)
		}
		return nil
	})
}

func TestIOUringPathPersonalityCredentials(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-path-pers")
	unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUnpriv := spawnPeerTaskWithCreds(t, hRoot, unprivCreds, nil)

	var (
		ringFile *vfs.FileDescription
		ring     *taskRingHelper
		persID   uint16
	)
	hRoot.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/secret")}
		if err := task.Kernel().VFS().MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o700}); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/secret/file.txt", []byte("top-secret")); err != nil {
			return err
		}
		var err error
		ring, err = newTaskRingHelper(task, hRoot.scratch, 16, 0)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ring.ringFD)
		return nil
	})
	defer func() {
		if ringFile != nil {
			ringFile.DecRef(hRoot.k.SupervisorContext())
		}
	}()

	hUnpriv.run(t, func(task *kernel.Task) error {
		fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		id, err := registerIOUringOp(task, fd, linux.IORING_REGISTER_PERSONALITY, 0, 0)
		if err != nil {
			return err
		}
		persID = uint16(id)
		return nil
	})

	hRoot.run(t, func(task *kernel.Task) error {
		pFile := hRoot.scratch + 512
		pNewDir := hRoot.scratch + 640
		stAddr := hRoot.scratch + 768
		if err := putCString(task, pFile, "/secret/file.txt"); err != nil {
			return err
		}
		if err := putCString(task, pNewDir, "/secret/sub"); err != nil {
			return err
		}

		wantEACCES := -int32(linuxerr.EACCES.Errno())
		// Unprivileged personality must be denied on OPENAT, STATX, and MKDIRAT.
		for i, sqe := range []rawIOUringSQE{
			{opcode: linux.IORING_OP_OPENAT, fd: linux.AT_FDCWD, addr: uint64(pFile), opFlags: linux.O_RDONLY, personality: persID, userData: 1},
			{opcode: linux.IORING_OP_STATX, fd: linux.AT_FDCWD, addr: uint64(pFile), off: uint64(stAddr), length: linux.STATX_BASIC_STATS, personality: persID, userData: 2},
			{opcode: linux.IORING_OP_MKDIRAT, fd: linux.AT_FDCWD, addr: uint64(pNewDir), length: 0o755, personality: persID, userData: 3},
		} {
			cqe, err := ring.submitAndWait(sqe)
			if err != nil || cqe.Res != wantEACCES {
				return fmt.Errorf("restricted personality op[%d] = (%+v, %v), want -EACCES", i, cqe, err)
			}
		}

		// Default (root) credentials succeed on the exact same paths.
		cqe, err := ring.submitAndWait(rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pFile),
			opFlags:  linux.O_RDONLY,
			userData: 10,
		})
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("root OPENAT = (%+v, %v)", cqe, err)
		}
		return nil
	})
}

func TestIOUringPathBlockedWorkerCancelRingCloseAndTaskExit(t *testing.T) {
	t.Run("cancel_blocked_fifo_open", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-path-cancel")
		h.run(t, func(task *kernel.Task) error {
			ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
			if err != nil {
				return err
			}
			if err := makeTmpfsFIFO(task, "/block.fifo"); err != nil {
				return err
			}
			pAddr := h.scratch + 512
			if err := putCString(task, pAddr, "/block.fifo"); err != nil {
				return err
			}

			// Submit blocking FIFO open (no writer, no O_NONBLOCK).
			if err := ring.submitOnly(rawIOUringSQE{
				opcode:   linux.IORING_OP_OPENAT,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pAddr),
				opFlags:  linux.O_RDONLY,
				userData: 77,
			}); err != nil {
				return err
			}

			// Cancel by user_data; worker may be queued (0) or running (-EALREADY).
			if err := ring.submitOnly(rawIOUringSQE{
				opcode:   linux.IORING_OP_ASYNC_CANCEL,
				addr:     77,
				userData: 78,
			}); err != nil {
				return err
			}

			var gotOpen, gotCancel bool
			for range 2 {
				cqe, err := ring.waitOne()
				if err != nil {
					return err
				}
				switch cqe.UserData {
				case 77:
					gotOpen = true
					if cqe.Res != -int32(linuxerr.EINTR.Errno()) && cqe.Res != -int32(linuxerr.ECANCELED.Errno()) {
						return fmt.Errorf("cancelled FIFO OPENAT res = %d, want -EINTR or -ECANCELED", cqe.Res)
					}
				case 78:
					gotCancel = true
					if cqe.Res != 0 && cqe.Res != -int32(linuxerr.EALREADY.Errno()) {
						return fmt.Errorf("ASYNC_CANCEL res = %d, want 0 or -EALREADY", cqe.Res)
					}
				default:
					return fmt.Errorf("unexpected CQE %+v", cqe)
				}
			}
			if !gotOpen || !gotCancel {
				return fmt.Errorf("missing CQE: open=%v cancel=%v", gotOpen, gotCancel)
			}
			return nil
		})
	})

	// An OPENAT with O_CREAT on an existing FIFO counts in InterruptibleWorkers
	// only inside the FIFO wait. A cancellation there ends the wait with the
	// canonical EINTR of VFSPipe.Open, as a signal does on the task path.
	t.Run("cancel_in_fifo_wait_posts_eintr", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-path-cancel-wait")
		h.run(t, func(task *kernel.Task) error {
			ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
			if err != nil {
				return err
			}
			if err := makeTmpfsFIFO(task, "/wait.fifo"); err != nil {
				return err
			}
			pAddr := h.scratch + 512
			if err := putCString(task, pAddr, "/wait.fifo"); err != nil {
				return err
			}
			if err := ring.submitOnly(rawIOUringSQE{
				opcode:   linux.IORING_OP_OPENAT,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pAddr),
				opFlags:  linux.O_RDONLY | linux.O_CREAT,
				userData: 87,
			}); err != nil {
				return err
			}
			if err := waitIOUringFIFOOpenWait(task.Kernel()); err != nil {
				return err
			}
			if err := ring.submitOnly(rawIOUringSQE{
				opcode:   linux.IORING_OP_ASYNC_CANCEL,
				addr:     87,
				userData: 88,
			}); err != nil {
				return err
			}
			want := map[uint64]int32{
				87: -int32(linuxerr.EINTR.Errno()),
				88: -int32(linuxerr.EALREADY.Errno()),
			}
			for range 2 {
				cqe, err := ring.waitOne()
				if err != nil {
					return err
				}
				res, ok := want[cqe.UserData]
				if !ok || cqe.Res != res {
					return fmt.Errorf("CQE %+v, want ud 87 res -EINTR and ud 88 res -EALREADY", cqe)
				}
				delete(want, cqe.UserData)
			}
			return nil
		})
	})

	t.Run("ring_close_interrupts_blocked_fifo_open", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-path-close")
		h.run(t, func(task *kernel.Task) error {
			ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
			if err != nil {
				return err
			}
			if err := makeTmpfsFIFO(task, "/close.fifo"); err != nil {
				return err
			}
			pAddr := h.scratch + 512
			if err := putCString(task, pAddr, "/close.fifo"); err != nil {
				return err
			}
			if err := ring.submitOnly(rawIOUringSQE{
				opcode:   linux.IORING_OP_OPENAT,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pAddr),
				opFlags:  linux.O_RDONLY,
				userData: 88,
			}); err != nil {
				return err
			}

			// Unmap ring VMAs and close ringFD so Ring.Release runs and interrupts the worker.
			done := make(chan error, 1)
			go func() {
				// Let the worker enter VFSPipe.Open before closing.
				time.Sleep(10 * time.Millisecond)
				done <- nil
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				return fmt.Errorf("timed out waiting for FIFO open setup goroutine")
			}
			if _, _, err := Close(task, 3, arch.SyscallArguments{{Value: uintptr(ring.ringFD)}}); err != nil {
				return fmt.Errorf("close(ringFD): %w", err)
			}
			return nil
		})
		// Kernel shutdown unmaps the ring VMAs and must finish cleanly without hanging.
	})

	t.Run("task_exit_interrupts_blocked_fifo_open", func(t *testing.T) {
		hParent := bootIOUringTestTask(t, "iouring-path-exit")
		hChild := spawnPeerTaskWithCreds(t, hParent, auth.NewRootCredentials(hParent.k.RootUserNamespace()), nil)

		var (
			ringFile *vfs.FileDescription
			parentR  *taskRingHelper
		)
		hParent.run(t, func(task *kernel.Task) error {
			if err := makeTmpfsFIFO(task, "/exit.fifo"); err != nil {
				return err
			}
			var err error
			parentR, err = newTaskRingHelper(task, hParent.scratch, 16, 0)
			if err != nil {
				return err
			}
			ringFile = task.GetFile(parentR.ringFD)
			return nil
		})
		defer func() {
			if ringFile != nil {
				ringFile.DecRef(hParent.k.SupervisorContext())
			}
		}()

		// Child submits blocking FIFO OPENAT on the shared ring and exits immediately.
		hChild.run(t, func(task *kernel.Task) error {
			fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
			if err != nil {
				return err
			}
			ringsAddr, sqesAddr, err := mapExistingRingForTask(task, fd, &parentR.params)
			if err != nil {
				return err
			}
			childR := &taskRingHelper{
				task:      task,
				ringFD:    fd,
				params:    parentR.params,
				ringsAddr: ringsAddr,
				sqesAddr:  sqesAddr,
			}
			pAddr := hChild.scratch + 512
			if err := putCString(task, pAddr, "/exit.fifo"); err != nil {
				return err
			}
			if err := childR.submitOnly(rawIOUringSQE{
				opcode:   linux.IORING_OP_OPENAT,
				fd:       linux.AT_FDCWD,
				addr:     uint64(pAddr),
				opFlags:  linux.O_RDONLY | linux.O_CREAT,
				userData: 99,
			}); err != nil {
				return err
			}
			return nil
		})

		// Wait until the open blocks in the FIFO wait, so the exit interrupts
		// that wait rather than a queued request.
		if err := waitIOUringFIFOOpenWait(hChild.k); err != nil {
			t.Fatal(err)
		}

		// Terminate child so onTaskExit cancels and interrupts the blocked FIFO worker.
		_ = hChild.k.SendExternalSignalThreadGroup(hChild.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		hChild.pctx.Interrupt()
		hChild.task.ThreadGroup().WaitExited()

		// Parent observes the cancelled/interrupted CQE on the shared ring.
		hParent.run(t, func(task *kernel.Task) error {
			cqe, err := parentR.waitOne()
			if err != nil {
				return err
			}
			if cqe.UserData != 99 {
				return fmt.Errorf("CQE user_data = %d, want 99", cqe.UserData)
			}
			if cqe.Res != -int32(linuxerr.EINTR.Errno()) {
				return fmt.Errorf("exited child FIFO OPENAT res = %d, want -EINTR (the FIFO wait was interrupted)", cqe.Res)
			}
			return nil
		})
	})
}

func TestIOUringPathSQPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-sqpoll")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 16, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		if err := registerSparseFiles(task, ringFD, h.scratch+512, 4); err != nil {
			return err
		}

		payload := []byte("sqpoll-path-chain")
		if _, err := createTaskRegularFD(task, "/sqp.txt", payload); err != nil {
			return err
		}

		pFile := h.scratch + 640
		pDir := h.scratch + 768
		pRead := h.scratch + 896
		stAddr := h.scratch + 1024
		if err := putCString(task, pFile, "/sqp.txt"); err != nil {
			return err
		}
		if err := putCString(task, pDir, "/sqp-dir"); err != nil {
			return err
		}

		// Push MKDIRAT, linked OPENAT (direct), READ (FIXED_FILE), CLOSE (direct), and STATX.
		sqes := []rawIOUringSQE{
			{opcode: linux.IORING_OP_MKDIRAT, fd: linux.AT_FDCWD, addr: uint64(pDir), length: 0o755, userData: 1},
			{opcode: linux.IORING_OP_OPENAT, flags: linux.IOSQE_IO_LINK, fd: linux.AT_FDCWD, addr: uint64(pFile), opFlags: linux.O_RDONLY, spliceFD: 1, userData: 2},
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE | linux.IOSQE_IO_LINK, fd: 0, addr: uint64(pRead), length: uint32(len(payload)), off: 0, userData: 3},
			{opcode: linux.IORING_OP_CLOSE, spliceFD: 1, userData: 4},
			{opcode: linux.IORING_OP_STATX, fd: linux.AT_FDCWD, addr: uint64(pFile), off: uint64(stAddr), length: linux.STATX_BASIC_STATS, userData: 5},
		}
		for i, sqe := range sqes {
			raw := sqe.marshal()
			if _, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(i)*64, raw[:]); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), uint32(len(sqes))); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, uint32(len(sqes)), linux.IORING_ENTER_SQ_WAKEUP, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("SQPOLL enter: %w", err)
		}

		resByID := make(map[uint64]int32, len(sqes))
		for i := range uint32(len(sqes)) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			resByID[cqe.UserData] = cqe.Res
		}
		var headBuf [4]byte
		binary.LittleEndian.PutUint32(headBuf[:], uint32(len(sqes)))
		if _, err := task.CopyOutBytes(ringsAddr+hostarch.Addr(params.CqOff.Head), headBuf[:]); err != nil {
			return err
		}

		if resByID[1] != 0 || resByID[2] != 0 || resByID[3] != int32(len(payload)) || resByID[4] != 0 || resByID[5] != 0 {
			return fmt.Errorf("SQPOLL results = %v, want {1:0 2:0 3:%d 4:0 5:0}", resByID, len(payload))
		}
		got := make([]byte, len(payload))
		if _, err := task.CopyInBytes(pRead, got); err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			return fmt.Errorf("SQPOLL linked read = %q, want %q", got, payload)
		}
		st, err := getUserStatx(task, stAddr)
		if err != nil || st.Size != uint64(len(payload)) {
			return fmt.Errorf("SQPOLL statx = (%+v, %v)", st, err)
		}
		return nil
	})
}

// waitIOUringFIFOOpenWait waits until one io_uring OPENAT with O_CREAT blocks
// in its FIFO open wait. Such an open counts in InterruptibleWorkers only
// there (Section 9.2.2).
func waitIOUringFIFOOpenWait(k *kernel.Kernel) error {
	deadline := time.Now().Add(5 * time.Second)
	for iouring.SandboxStats(k).InterruptibleWorkers < 1 {
		if time.Now().After(deadline) {
			return fmt.Errorf("io_uring OPENAT did not reach its FIFO open wait")
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}
