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

//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	registerSubtest("file", "fallocate", testFileFallocate)
	registerSubtest("file", "ftruncate", testFileFtruncate)
	registerSubtest("file", "fadvise", testFileFadvise)
	registerSubtest("file", "madvise", testFileMadvise)
	registerSubtest("file", "sync-file-range", testFileSyncFileRange)
	registerSubtest("file", "splice-pipe", testFileSplicePipe)
	registerSubtest("file", "tee", testFileTee)
	registerSubtest("file", "pipe-op", testFilePipeOp)
	registerSubtest("file", "pipe-op-direct", testFilePipeOpDirect)
}

func submitSingleFileSQE(r *probeRing, sqe ioUringSQE, timeout time.Duration) (ioUringCQE, error) {
	head := r.cqHead()
	r.pushSQE(sqe)
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return ioUringCQE{}, fmt.Errorf("submit = (%d, %v), want (1, 0)", n, errno)
	}
	if errno := waitCQETimeout(r, 1, timeout); errno != 0 {
		return ioUringCQE{}, fmt.Errorf("waitCQE: %v", errno)
	}
	cqe := r.readCQE(head)
	r.setCQHead(head + 1)
	return cqe, nil
}

func errToNegErrno(err error) int32 {
	if err == nil {
		return 0
	}
	if errno, ok := err.(syscall.Errno); ok {
		return -int32(errno)
	}
	return -int32(unix.EINVAL)
}

func fileSize(fd int) (int64, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	return st.Size, nil
}

func testFileFallocate() error {
	f1, err := os.CreateTemp("", "iouring-falloc-sys-*")
	if err != nil {
		return err
	}
	defer os.Remove(f1.Name())
	defer f1.Close()

	f2, err := os.CreateTemp("", "iouring-falloc-uring-*")
	if err != nil {
		return err
	}
	defer os.Remove(f2.Name())
	defer f2.Close()

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Compare mode 0 allocation against plain fallocate(2).
	sysRes := errToNegErrno(unix.Fallocate(int(f1.Fd()), 0, 0, 8192))
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFallocate,
		FD:       int32(f2.Fd()),
		Off:      0,
		Addr:     8192,
		Len:      0,
		UserData: 1,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysRes || cqe.Res != 0 {
		return fmt.Errorf("fallocate(0, 8192): uring=%d syscall=%d, want 0", cqe.Res, sysRes)
	}
	sz1, err := fileSize(int(f1.Fd()))
	if err != nil {
		return err
	}
	sz2, err := fileSize(int(f2.Fd()))
	if err != nil {
		return err
	}
	if sz1 != 8192 || sz2 != sz1 {
		return fmt.Errorf("sizes after fallocate = (%d, %d), want (8192, 8192)", sz1, sz2)
	}

	// Compare negative offset error against plain fallocate(2).
	sysNeg := errToNegErrno(unix.Fallocate(int(f1.Fd()), 0, -1, 64))
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFallocate,
		FD:       int32(f2.Fd()),
		Off:      ^uint64(0),
		Addr:     64,
		UserData: 2,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysNeg || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("fallocate(neg off): uring=%d syscall=%d, want -EINVAL", cqe.Res, sysNeg)
	}

	// Compare pipe error against plain fallocate(2).
	var pfds [2]int
	if err := unix.Pipe(pfds[:]); err != nil {
		return err
	}
	defer unix.Close(pfds[0])
	defer unix.Close(pfds[1])

	sysPipe := errToNegErrno(unix.Fallocate(pfds[1], 0, 0, 64))
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFallocate,
		FD:       int32(pfds[1]),
		Off:      0,
		Addr:     64,
		UserData: 3,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysPipe || cqe.Res != -int32(unix.ESPIPE) {
		return fmt.Errorf("fallocate(pipe): uring=%d syscall=%d, want -ESPIPE", cqe.Res, sysPipe)
	}

	// Unused SQE field must return -EINVAL.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFallocate,
		FD:       int32(f2.Fd()),
		Addr:     64,
		OpFlags:  1,
		UserData: 4,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("fallocate(unused opFlags) = %d, want -EINVAL", cqe.Res)
	}

	// Verify off-task RLIMIT_FSIZE returns -EFBIG without delivering SIGXFSZ.
	var origLim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &origLim); err != nil {
		return fmt.Errorf("getrlimit: %w", err)
	}
	defer unix.Setrlimit(unix.RLIMIT_FSIZE, &origLim)

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGXFSZ)
	defer signal.Stop(sigCh)

	smallLim := unix.Rlimit{Cur: 4096, Max: origLim.Max}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &smallLim); err != nil {
		return fmt.Errorf("setrlimit: %w", err)
	}
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFallocate,
		Flags:    ioSQEAsync,
		FD:       int32(f2.Fd()),
		Off:      0,
		Addr:     16384,
		UserData: 5,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EFBIG) {
		return fmt.Errorf("fallocate(>RLIMIT_FSIZE) = %d, want -EFBIG", cqe.Res)
	}
	select {
	case sig := <-sigCh:
		return fmt.Errorf("unexpected %v delivered on off-task FALLOCATE EFBIG", sig)
	case <-time.After(25 * time.Millisecond):
	}
	return nil
}

func testFileFtruncate() error {
	f1, err := os.CreateTemp("", "iouring-ftrunc-sys-*")
	if err != nil {
		return err
	}
	defer os.Remove(f1.Name())
	defer f1.Close()

	f2, err := os.CreateTemp("", "iouring-ftrunc-uring-*")
	if err != nil {
		return err
	}
	defer os.Remove(f2.Name())
	defer f2.Close()

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, targetSize := range []int64{4096, 123, 0} {
		sysRes := errToNegErrno(unix.Ftruncate(int(f1.Fd()), targetSize))
		cqe, err := submitSingleFileSQE(r, ioUringSQE{
			Opcode:   ioRingOpFtruncate,
			FD:       int32(f2.Fd()),
			Off:      uint64(targetSize),
			UserData: uint64(targetSize + 1),
		}, 5*time.Second)
		if err != nil {
			return err
		}
		if cqe.Res != sysRes || cqe.Res != 0 {
			return fmt.Errorf("ftruncate(%d): uring=%d syscall=%d, want 0", targetSize, cqe.Res, sysRes)
		}
		sz1, err := fileSize(int(f1.Fd()))
		if err != nil {
			return err
		}
		sz2, err := fileSize(int(f2.Fd()))
		if err != nil {
			return err
		}
		if sz1 != targetSize || sz2 != sz1 {
			return fmt.Errorf("size after ftruncate(%d) = (%d, %d)", targetSize, sz1, sz2)
		}
	}

	// Compare read-only fd error against plain ftruncate(2).
	roFD, err := unix.Open(f2.Name(), unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(roFD)

	sysRO := errToNegErrno(unix.Ftruncate(roFD, 16))
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFtruncate,
		FD:       int32(roFD),
		Off:      16,
		UserData: 20,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysRO || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("ftruncate(ro): uring=%d syscall=%d, want -EINVAL", cqe.Res, sysRO)
	}

	// Unused SQE field must return -EINVAL.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFtruncate,
		FD:       int32(f2.Fd()),
		Off:      16,
		Len:      1,
		UserData: 21,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("ftruncate(unused len) = %d, want -EINVAL", cqe.Res)
	}

	// Verify off-task RLIMIT_FSIZE returns -EFBIG without delivering SIGXFSZ.
	var origLim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &origLim); err != nil {
		return err
	}
	defer unix.Setrlimit(unix.RLIMIT_FSIZE, &origLim)

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGXFSZ)
	defer signal.Stop(sigCh)

	smallLim := unix.Rlimit{Cur: 1024, Max: origLim.Max}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &smallLim); err != nil {
		return err
	}
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFtruncate,
		Flags:    ioSQEAsync,
		FD:       int32(f2.Fd()),
		Off:      8192,
		UserData: 22,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != -int32(unix.EFBIG) {
		return fmt.Errorf("ftruncate(>RLIMIT_FSIZE) = %d, want -EFBIG", cqe.Res)
	}
	select {
	case sig := <-sigCh:
		return fmt.Errorf("unexpected %v delivered on off-task FTRUNCATE EFBIG", sig)
	case <-time.After(25 * time.Millisecond):
	}
	return nil
}

func testFileFadvise() error {
	f, err := os.CreateTemp("", "iouring-fadvise-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, adv := range []int{
		unix.FADV_NORMAL,
		unix.FADV_RANDOM,
		unix.FADV_SEQUENTIAL,
		unix.FADV_WILLNEED,
		unix.FADV_DONTNEED,
		unix.FADV_NOREUSE,
		99,
	} {
		sysRes := errToNegErrno(unix.Fadvise(int(f.Fd()), 0, 4096, adv))
		cqe, err := submitSingleFileSQE(r, ioUringSQE{
			Opcode:   ioRingOpFadvise,
			FD:       int32(f.Fd()),
			Off:      0,
			Len:      4096,
			OpFlags:  uint32(adv),
			UserData: uint64(adv + 100),
		}, 5*time.Second)
		if err != nil {
			return err
		}
		if cqe.Res != sysRes {
			return fmt.Errorf("fadvise(adv=%d): uring=%d syscall=%d", adv, cqe.Res, sysRes)
		}
	}

	// 64-bit length in sqe.addr must succeed.
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFadvise,
		FD:       int32(f.Fd()),
		Off:      0,
		Addr:     4096,
		OpFlags:  unix.FADV_SEQUENTIAL,
		UserData: 300,
	}, 5*time.Second)
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("fadvise64 = (%+v, %v), want 0", cqe, err)
	}

	// Compare pipe error against plain fadvise64(2).
	var pfds [2]int
	if err := unix.Pipe(pfds[:]); err != nil {
		return err
	}
	defer unix.Close(pfds[0])
	defer unix.Close(pfds[1])

	sysPipe := errToNegErrno(unix.Fadvise(pfds[0], 0, 64, unix.FADV_NORMAL))
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpFadvise,
		FD:       int32(pfds[0]),
		Len:      64,
		OpFlags:  unix.FADV_NORMAL,
		UserData: 301,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysPipe || cqe.Res != -int32(unix.ESPIPE) {
		return fmt.Errorf("fadvise(pipe): uring=%d syscall=%d, want -ESPIPE", cqe.Res, sysPipe)
	}
	return nil
}

func testFileMadvise() error {
	pageSize := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	defer unix.Munmap(mem)

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Fill page and run IORING_OP_MADVISE(MADV_DONTNEED); bytes must zero out.
	for i := range mem {
		mem[i] = 0xab
	}
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpMadvise,
		FD:       -1,
		Addr:     uint64(uintptr(unsafe.Pointer(&mem[0]))),
		Len:      uint32(pageSize),
		OpFlags:  unix.MADV_DONTNEED,
		UserData: 1,
	}, 5*time.Second)
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("madvise(MADV_DONTNEED) = (%+v, %v), want 0", cqe, err)
	}
	if !bytes.Equal(mem[:64], make([]byte, 64)) {
		return fmt.Errorf("page not zeroed after MADV_DONTNEED: %x", mem[:8])
	}

	// Verify IOSQE_ASYNC with 64-bit length in sqe.off.
	for i := range mem {
		mem[i] = 0xcd
	}
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpMadvise,
		Flags:    ioSQEAsync,
		FD:       -1,
		Off:      uint64(pageSize),
		Addr:     uint64(uintptr(unsafe.Pointer(&mem[0]))),
		OpFlags:  unix.MADV_DONTNEED,
		UserData: 2,
	}, 5*time.Second)
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("madvise(ASYNC, MADV_DONTNEED) = (%+v, %v), want 0", cqe, err)
	}
	if !bytes.Equal(mem[:64], make([]byte, 64)) {
		return fmt.Errorf("page not zeroed after ASYNC MADV_DONTNEED: %x", mem[:8])
	}

	// Compare error and no-op advices directly against plain madvise(2).
	for _, adv := range []int{
		unix.MADV_WILLNEED,
		unix.MADV_DONTFORK,
		unix.MADV_DOFORK,
		unix.MADV_REMOVE,
		unix.MADV_HWPOISON,
		0x7fff,
	} {
		sysRes := errToNegErrno(unix.Madvise(mem, adv))
		cqe, err := submitSingleFileSQE(r, ioUringSQE{
			Opcode:   ioRingOpMadvise,
			FD:       -1,
			Addr:     uint64(uintptr(unsafe.Pointer(&mem[0]))),
			Len:      uint32(pageSize),
			OpFlags:  uint32(adv),
			UserData: uint64(10 + adv),
		}, 5*time.Second)
		if err != nil {
			return err
		}
		if cqe.Res != sysRes {
			return fmt.Errorf("madvise(adv=%d): uring=%d syscall=%d", adv, cqe.Res, sysRes)
		}
	}
	return nil
}

func testFileSyncFileRange() error {
	f, err := os.CreateTemp("", "iouring-sfr-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	if _, err := f.Write([]byte("sync-file-range-payload")); err != nil {
		return err
	}

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	for _, flags := range []int{
		0,
		unix.SYNC_FILE_RANGE_WRITE,
		unix.SYNC_FILE_RANGE_WRITE | unix.SYNC_FILE_RANGE_WAIT_AFTER,
		unix.SYNC_FILE_RANGE_WAIT_BEFORE | unix.SYNC_FILE_RANGE_WRITE | unix.SYNC_FILE_RANGE_WAIT_AFTER,
		unix.SYNC_FILE_RANGE_WAIT_BEFORE,
		0x80,
	} {
		sysRes := errToNegErrno(unix.SyncFileRange(int(f.Fd()), 0, 4096, flags))
		cqe, err := submitSingleFileSQE(r, ioUringSQE{
			Opcode:   ioRingOpSyncFileRange,
			FD:       int32(f.Fd()),
			Off:      0,
			Len:      4096,
			OpFlags:  uint32(flags),
			UserData: uint64(flags + 1),
		}, 5*time.Second)
		if err != nil {
			return err
		}
		if cqe.Res != sysRes {
			return fmt.Errorf("sync_file_range(flags=%#x): uring=%d syscall=%d", flags, cqe.Res, sysRes)
		}
	}

	// Unused SQE field must return -EINVAL.
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSyncFileRange,
		FD:       int32(f.Fd()),
		Addr:     1,
		UserData: 99,
	}, 5*time.Second)
	if err != nil || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("sync_file_range(unused addr) = (%+v, %v), want -EINVAL", cqe, err)
	}
	return nil
}

func testFileSplicePipe() error {
	fIn, err := os.CreateTemp("", "iouring-splice-in-*")
	if err != nil {
		return err
	}
	defer os.Remove(fIn.Name())
	defer fIn.Close()

	fOut, err := os.CreateTemp("", "iouring-splice-out-*")
	if err != nil {
		return err
	}
	defer os.Remove(fOut.Name())
	defer fOut.Close()

	if _, err := fIn.Write([]byte("ABCDEFGHIJKLMNOP")); err != nil {
		return err
	}
	if _, err := unix.Seek(int(fIn.Fd()), 0, unix.SEEK_SET); err != nil {
		return err
	}

	var p1, p2 [2]int
	if err := unix.Pipe(p1[:]); err != nil {
		return err
	}
	defer unix.Close(p1[0])
	defer unix.Close(p1[1])
	if err := unix.Pipe(p2[:]); err != nil {
		return err
	}
	defer unix.Close(p2[0])
	defer unix.Close(p2[1])

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Compare pipe offset != -1 against plain splice(2) expecting -ESPIPE.
	var zeroOff int64
	_, sysErr := unix.Splice(int(fIn.Fd()), nil, p1[1], &zeroOff, 4, 0)
	sysESPIPE := errToNegErrno(sysErr)
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(p1[1]),
		Off:      0,
		Addr:     ^uint64(0),
		Len:      4,
		SpliceFD: int32(fIn.Fd()),
		UserData: 1,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysESPIPE || cqe.Res != -int32(unix.ESPIPE) {
		return fmt.Errorf("splice(pipe off=0): uring=%d syscall=%d, want -ESPIPE", cqe.Res, sysESPIPE)
	}

	// Compare two regular files against plain splice(2) expecting -EINVAL.
	_, sysErr = unix.Splice(int(fIn.Fd()), nil, int(fOut.Fd()), nil, 4, 0)
	sysReg := errToNegErrno(sysErr)
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(fOut.Fd()),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      4,
		SpliceFD: int32(fIn.Fd()),
		UserData: 2,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysReg || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("splice(reg->reg): uring=%d syscall=%d, want -EINVAL", cqe.Res, sysReg)
	}

	// SPLICE_F_FD_IN_FIXED without a registered fixed file table returns -EBADF.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(p1[1]),
		Off:      ^uint64(0),
		Addr:     0,
		Len:      4,
		OpFlags:  spliceFFdInFixed,
		SpliceFD: 0,
		UserData: 3,
	}, 5*time.Second)
	if err != nil || cqe.Res != -int32(unix.EBADF) {
		return fmt.Errorf("splice(FD_IN_FIXED, no table) = (%+v, %v), want -EBADF", cqe, err)
	}

	// SPLICE regular file (offIn=-1) to pipe (offOut=-1) advances file offset.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(p1[1]),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      6,
		SpliceFD: int32(fIn.Fd()),
		UserData: 4,
	}, 5*time.Second)
	if err != nil || cqe.Res != 6 {
		return fmt.Errorf("splice(file->pipe cur pos) = (%+v, %v), want 6", cqe, err)
	}
	pos, err := unix.Seek(int(fIn.Fd()), 0, unix.SEEK_CUR)
	if err != nil || pos != 6 {
		return fmt.Errorf("file pos after offIn=-1 splice = (%d, %v), want 6", pos, err)
	}

	// SPLICE p1 to fOut at explicit offset 4 writes "ABCDEF" without moving fOut pos.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(fOut.Fd()),
		Off:      4,
		Addr:     ^uint64(0),
		Len:      6,
		SpliceFD: int32(p1[0]),
		UserData: 5,
	}, 5*time.Second)
	if err != nil || cqe.Res != 6 {
		return fmt.Errorf("splice(pipe->file) = (%+v, %v), want 6", cqe, err)
	}
	got := make([]byte, 6)
	if n, err := unix.Pread(int(fOut.Fd()), got, 4); err != nil || n != 6 || string(got) != "ABCDEF" {
		return fmt.Errorf("fOut[4:10] = (%d, %q, %v), want (6, ABCDEF, nil)", n, got, err)
	}

	// Armed SPLICE on empty p1 to p2 wakes when a writer feeds p1.
	head := r.cqHead()
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(p2[1]),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      8,
		SpliceFD: int32(p1[0]),
		UserData: 6,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed splice = (%d, %v)", n, errno)
	}
	if r.cqTail() != head {
		return fmt.Errorf("armed splice completed before write: tail=%d head=%d", r.cqTail(), head)
	}
	writeErr := make(chan error, 1)
	go func() {
		time.Sleep(15 * time.Millisecond)
		_, err := unix.Write(p1[1], []byte("armed-ok"))
		writeErr <- err
	}()
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait armed splice: %v", errno)
	}
	if err := <-writeErr; err != nil {
		return fmt.Errorf("pipe write: %w", err)
	}
	cqe = r.readCQE(head)
	r.setCQHead(head + 1)
	if cqe.UserData != 6 || cqe.Res != 8 {
		return fmt.Errorf("armed splice cqe = %+v, want UserData=6 Res=8", cqe)
	}
	outBuf := make([]byte, 8)
	if n, err := unix.Read(p2[0], outBuf); err != nil || n != 8 || string(outBuf) != "armed-ok" {
		return fmt.Errorf("read p2 = (%d, %q, %v), want (8, armed-ok, nil)", n, outBuf, err)
	}

	// Armed SPLICE on full p2 wakes when a reader drains p2.
	if err := unix.SetNonblock(p2[1], true); err != nil {
		return err
	}
	fillChunk := bytes.Repeat([]byte("X"), 4096)
	for {
		_, werr := unix.Write(p2[1], fillChunk)
		if werr == unix.EAGAIN {
			break
		}
		if werr != nil {
			return fmt.Errorf("fill p2: %w", werr)
		}
	}
	if err := unix.SetNonblock(p2[1], false); err != nil {
		return err
	}
	if _, err := unix.Write(p1[1], []byte("full-ok!")); err != nil {
		return err
	}

	head = r.cqHead()
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpSplice,
		Flags:    ioSQEAsync,
		FD:       int32(p2[1]),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      8,
		SpliceFD: int32(p1[0]),
		UserData: 7,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit full-out splice = (%d, %v)", n, errno)
	}
	drainErr := make(chan error, 1)
	go func() {
		time.Sleep(15 * time.Millisecond)
		buf := make([]byte, 16384)
		_, err := unix.Read(p2[0], buf)
		drainErr <- err
	}()
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait full-out splice: %v", errno)
	}
	if err := <-drainErr; err != nil {
		return fmt.Errorf("drain p2: %w", err)
	}
	cqe = r.readCQE(head)
	r.setCQHead(head + 1)
	if cqe.UserData != 7 || cqe.Res != 8 {
		return fmt.Errorf("full-out splice cqe = %+v, want UserData=7 Res=8", cqe)
	}

	// SPLICE_F_NONBLOCK on empty p1 returns -EAGAIN immediately.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpSplice,
		FD:       int32(p2[1]),
		Off:      ^uint64(0),
		Addr:     ^uint64(0),
		Len:      4,
		OpFlags:  unix.SPLICE_F_NONBLOCK,
		SpliceFD: int32(p1[0]),
		UserData: 8,
	}, 5*time.Second)
	if err != nil || cqe.Res != -int32(unix.EAGAIN) {
		return fmt.Errorf("splice(NONBLOCK) = (%+v, %v), want -EAGAIN", cqe, err)
	}
	return nil
}

func testFileTee() error {
	var p1, p2 [2]int
	if err := unix.Pipe(p1[:]); err != nil {
		return err
	}
	defer unix.Close(p1[0])
	defer unix.Close(p1[1])
	if err := unix.Pipe(p2[:]); err != nil {
		return err
	}
	defer unix.Close(p2[0])
	defer unix.Close(p2[1])

	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Compare same-pipe error against plain tee(2) expecting -EINVAL.
	_, sysErr := unix.Tee(p1[0], p1[1], 4, 0)
	sysSame := errToNegErrno(sysErr)
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpTee,
		FD:       int32(p1[1]),
		Len:      4,
		SpliceFD: int32(p1[0]),
		UserData: 1,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysSame || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("tee(same pipe): uring=%d syscall=%d, want -EINVAL", cqe.Res, sysSame)
	}

	// Nonzero offset in TEE must return -EINVAL.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpTee,
		FD:       int32(p2[1]),
		Off:      ^uint64(0),
		Len:      4,
		SpliceFD: int32(p1[0]),
		UserData: 2,
	}, 5*time.Second)
	if err != nil || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("tee(nonzero off) = (%+v, %v), want -EINVAL", cqe, err)
	}

	// Armed TEE on empty p1 to p2 wakes on write and preserves data in p1.
	head := r.cqHead()
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpTee,
		FD:       int32(p2[1]),
		Len:      7,
		SpliceFD: int32(p1[0]),
		UserData: 3,
	})
	if n, errno := r.enter(1, 0, 0, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("submit armed tee = (%d, %v)", n, errno)
	}
	if r.cqTail() != head {
		return fmt.Errorf("armed tee completed before write")
	}
	writeErr := make(chan error, 1)
	go func() {
		time.Sleep(15 * time.Millisecond)
		_, err := unix.Write(p1[1], []byte("tee-msg"))
		writeErr <- err
	}()
	if errno := waitCQETimeout(r, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait armed tee: %v", errno)
	}
	if err := <-writeErr; err != nil {
		return err
	}
	cqe = r.readCQE(head)
	r.setCQHead(head + 1)
	if cqe.UserData != 3 || cqe.Res != 7 {
		return fmt.Errorf("armed tee cqe = %+v, want UserData=3 Res=7", cqe)
	}

	b1 := make([]byte, 7)
	b2 := make([]byte, 7)
	if n, err := unix.Read(p1[0], b1); err != nil || n != 7 || string(b1) != "tee-msg" {
		return fmt.Errorf("p1 read after tee = (%d, %q, %v), want (7, tee-msg, nil)", n, b1, err)
	}
	if n, err := unix.Read(p2[0], b2); err != nil || n != 7 || string(b2) != "tee-msg" {
		return fmt.Errorf("p2 read after tee = (%d, %q, %v), want (7, tee-msg, nil)", n, b2, err)
	}
	return nil
}

func testFilePipeOp() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Normal IORING_OP_PIPE with O_CLOEXEC|O_NONBLOCK and IOSQE_ASYNC.
	var fds [2]int32
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpPipe,
		Flags:    ioSQEAsync,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		OpFlags:  unix.O_CLOEXEC | unix.O_NONBLOCK,
		UserData: 1,
	}, 5*time.Second)
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("pipe(CLOEXEC|NONBLOCK, ASYNC) = (%+v, %v), want 0", cqe, err)
	}
	defer unix.Close(int(fds[0]))
	defer unix.Close(int(fds[1]))

	fdFlags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0)
	if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		return fmt.Errorf("F_GETFD(read) = (%#x, %v), want FD_CLOEXEC", fdFlags, err)
	}
	flFlags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFL, 0)
	if err != nil || flFlags&unix.O_NONBLOCK == 0 {
		return fmt.Errorf("F_GETFL(read) = (%#x, %v), want O_NONBLOCK", flFlags, err)
	}
	if _, err := unix.Write(int(fds[1]), []byte("pipe-ok")); err != nil {
		return fmt.Errorf("write created pipe: %w", err)
	}
	buf := make([]byte, 7)
	if n, err := unix.Read(int(fds[0]), buf); err != nil || n != 7 || string(buf) != "pipe-ok" {
		return fmt.Errorf("read created pipe = (%d, %q, %v), want (7, pipe-ok, nil)", n, buf, err)
	}

	// Compare invalid flags error against plain pipe2(2).
	var sysFDs [2]int
	sysInv := errToNegErrno(unix.Pipe2(sysFDs[:], 0x1))
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		OpFlags:  0x1,
		UserData: 2,
	}, 5*time.Second)
	if err != nil {
		return err
	}
	if cqe.Res != sysInv || cqe.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("pipe(bad flags): uring=%d syscall=%d, want -EINVAL", cqe.Res, sysInv)
	}

	// Bad user pointer returns -EFAULT.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     1,
		UserData: 3,
	}, 5*time.Second)
	if err != nil || cqe.Res != -int32(unix.EFAULT) {
		return fmt.Errorf("pipe(bad addr) = (%+v, %v), want -EFAULT", cqe, err)
	}
	return nil
}

func testFilePipeOpDirect() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	var fds [2]int32
	// Without a registered fixed file table, Linux io_uring returns -ENXIO for
	// an explicit slot (io_install_fixed_file) and -ENFILE for
	// IORING_FILE_INDEX_ALLOC (io_file_bitmap_get).
	for _, tc := range []struct {
		idx  int32
		want int32
	}{
		{1, -int32(unix.ENXIO)},
		{-1, -int32(unix.ENFILE)},
	} {
		cqe, err := submitSingleFileSQE(r, ioUringSQE{
			Opcode:   ioRingOpPipe,
			Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
			SpliceFD: tc.idx,
			UserData: uint64(tc.idx + 10),
		}, 5*time.Second)
		if err != nil {
			return err
		}
		if cqe.Res != tc.want {
			return fmt.Errorf("pipe(file_index=%d, no table) = %d, want %d", tc.idx, cqe.Res, tc.want)
		}
	}

	// Register a 6-slot sparse fixed file table.
	reg := ioUringRsrcRegister{Nr: 6, Flags: ioRingRsrcRegisterSparse}
	if _, errno := rawRegister(r.fd, ioRingRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("register sparse files: %v", errno)
	}

	// Explicit 1-based file_index=2 installs into slots [1, 2].
	cqe, err := submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		SpliceFD: 2,
		UserData: 20,
	}, 5*time.Second)
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("pipe(file_index=2) = (%+v, %v), want 0", cqe, err)
	}
	if fds[0] != 1 || fds[1] != 2 {
		return fmt.Errorf("pipe(file_index=2) slots = %v, want [1 2]", fds)
	}

	// Occupied slot returns -EEXIST.
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&fds[0]))),
		SpliceFD: 2,
		UserData: 21,
	}, 5*time.Second)
	if err != nil || cqe.Res != -int32(unix.EEXIST) {
		return fmt.Errorf("pipe(occupied slot) = (%+v, %v), want -EEXIST", cqe, err)
	}

	// IORING_FILE_INDEX_ALLOC allocates two free slots.
	var allocFDs [2]int32
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpPipe,
		Addr:     uint64(uintptr(unsafe.Pointer(&allocFDs[0]))),
		SpliceFD: -1,
		UserData: 22,
	}, 5*time.Second)
	if err != nil || cqe.Res != 0 {
		return fmt.Errorf("pipe(ALLOC) = (%+v, %v), want 0", cqe, err)
	}
	if allocFDs[0] == allocFDs[1] || allocFDs[0] < 0 || allocFDs[1] < 0 || allocFDs[0] >= 6 || allocFDs[1] >= 6 {
		return fmt.Errorf("pipe(ALLOC) invalid slots = %v", allocFDs)
	}

	// Verify data flows through the allocated direct pipe via IOSQE_FIXED_FILE.
	msg := []byte("dirpipe!")
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpWrite,
		Flags:    ioSQEFixedFile,
		FD:       allocFDs[1],
		Addr:     uint64(uintptr(unsafe.Pointer(&msg[0]))),
		Len:      uint32(len(msg)),
		UserData: 23,
	}, 5*time.Second)
	if err != nil || cqe.Res != int32(len(msg)) {
		return fmt.Errorf("fixed write to direct pipe = (%+v, %v), want %d", cqe, err, len(msg))
	}
	buf := make([]byte, len(msg))
	cqe, err = submitSingleFileSQE(r, ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       allocFDs[0],
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 24,
	}, 5*time.Second)
	if err != nil || cqe.Res != int32(len(msg)) || string(buf) != "dirpipe!" {
		return fmt.Errorf("fixed read from direct pipe = (%+v, %q, %v)", cqe, buf, err)
	}
	return nil
}
