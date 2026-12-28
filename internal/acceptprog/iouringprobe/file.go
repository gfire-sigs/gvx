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
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var fileSubtests = []subtest{
	{"fallocate", withOpRig(ioUringParams{}, testFileFallocate)},
	{"ftruncate", withOpRig(ioUringParams{}, testFileFtruncate)},
	{"fadvise", withOpRig(ioUringParams{}, testFileFadvise)},
	{"madvise", withOpRig(ioUringParams{}, testFileMadvise)},
	{"sync-file-range", withOpRig(ioUringParams{}, testFileSyncFileRange)},
	{"splice-errors", withOpRig(ioUringParams{}, testFileSpliceErrors)},
	{"splice-pipe", withOpRig(ioUringParams{}, testFileSplicePipe)},
	{"tee", withOpRig(ioUringParams{}, testFileTee)},
	{"pipe-op", withOpRig(ioUringParams{}, testFilePipeOp)},
	{"pipe-op-direct", withOpRig(ioUringParams{}, testFilePipeOpDirect)},
}

// filePair holds two equal files, one for the system call and one for the ring.
type filePair struct{ sys, uring int }

func (g *opRig) filePair(content string) (p filePair, err error) {
	if p.sys, err = g.file(content); err != nil {
		return p, err
	}
	p.uring, err = g.file(content)
	return p, err
}

// sameSize reports files whose sizes differ.
func (p filePair) sameSize(step string) error {
	var sys, uring unix.Stat_t
	if err := errors.Join(unix.Fstat(p.sys, &sys), unix.Fstat(p.uring, &uring)); err != nil {
		return err
	}
	if sys.Size != uring.Size {
		return fmt.Errorf("%s: size = %d, want %d as after the system call", step, uring.Size, sys.Size)
	}
	return nil
}

func fallocateOp(fd int, off, length int64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpFallocate, FD: int32(fd), Off: uint64(off), Addr: uint64(length)}
}

func ftruncateOp(fd int, size int64) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpFtruncate, FD: int32(fd), Off: uint64(size)}
}

// sysFallocate calls fallocate(2) and retries on EINTR, which Go's async
// preemption signal (SIGURG) can trigger while tmpfs checks for interrupts.
func sysFallocate(fd int, mode uint32, off, length int64) error {
	for {
		err := unix.Fallocate(fd, mode, off, length)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func testFileFallocate(g *opRig) error {
	p, err := g.filePair("")
	if err != nil {
		return err
	}
	_, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	unused := fallocateOp(p.uring, 0, 64)
	unused.OpFlags = 1
	if err := g.steps([]opStep{
		{"two pages", fallocateOp(p.uring, 0, 8192), sysRes(sysFallocate(p.sys, 0, 0, 8192))},
		{"negative offset", fallocateOp(p.uring, -1, 64), sysRes(sysFallocate(p.sys, 0, -1, 64))},
		{"pipe", fallocateOp(wfd, 0, 64), sysRes(sysFallocate(wfd, 0, 0, 64))},
		{"unused field", unused, -int32(unix.EINVAL)},
	}); err != nil {
		return err
	}
	if err := p.sameSize("FALLOCATE"); err != nil {
		return err
	}
	return g.fileSizeLimit(withSQEFlags(fallocateOp(p.uring, 0, 1<<20), ioSQEAsync))
}

func testFileFtruncate(g *opRig) error {
	p, err := g.filePair("content")
	if err != nil {
		return err
	}
	for _, size := range []int64{4096, 123, 0, -1} {
		step := fmt.Sprintf("size %d", size)
		if err := g.step(step, ftruncateOp(p.uring, size), sysRes(unix.Ftruncate(p.sys, size))); err != nil {
			return err
		}
		if err := p.sameSize(step); err != nil {
			return err
		}
	}
	unused := ftruncateOp(p.uring, 16)
	unused.Len = 1
	if err := g.step("unused field", unused, -int32(unix.EINVAL)); err != nil {
		return err
	}
	return g.fileSizeLimit(withSQEFlags(ftruncateOp(p.uring, 1<<20), ioSQEAsync))
}

// fileSizeLimit runs sqe on a worker with RLIMIT_FSIZE below its size. Linux
// returns EFBIG, and the worker sends no SIGXFSZ to the process.
func (g *opRig) fileSizeLimit(sqe ioUringSQE) error {
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		return fmt.Errorf("getrlimit: %w", err)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGXFSZ)
	defer signal.Stop(signals)
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 4096, Max: old.Max}); err != nil {
		return fmt.Errorf("setrlimit: %w", err)
	}
	err := g.step("above RLIMIT_FSIZE", sqe, -int32(unix.EFBIG))
	if err := errors.Join(err, unix.Setrlimit(unix.RLIMIT_FSIZE, &old)); err != nil {
		return err
	}
	select {
	case sig := <-signals:
		return fmt.Errorf("the worker sent %v", sig)
	case <-time.After(20 * time.Millisecond):
		return nil
	}
}

func testFileFadvise(g *opRig) error {
	fd, err := g.file("content")
	if err != nil {
		return err
	}
	rfd, _, err := g.pipe()
	if err != nil {
		return err
	}
	const badAdvice = 99
	for _, advice := range []int{unix.FADV_NORMAL, unix.FADV_WILLNEED, unix.FADV_DONTNEED, unix.FADV_NOREUSE, badAdvice} {
		sqe := ioUringSQE{Opcode: ioRingOpFadvise, FD: int32(fd), Len: 4096, OpFlags: uint32(advice)}
		if err := g.step(fmt.Sprintf("advice %d", advice), sqe, sysRes(unix.Fadvise(fd, 0, 4096, advice))); err != nil {
			return err
		}
	}
	return g.steps([]opStep{
		{"64-bit length", ioUringSQE{Opcode: ioRingOpFadvise, FD: int32(fd), Addr: 4096}, 0},
		{"pipe", ioUringSQE{Opcode: ioRingOpFadvise, FD: int32(rfd), Len: 64}, sysRes(unix.Fadvise(rfd, 0, 64, 0))},
	})
}

func testFileMadvise(g *opRig) error {
	page, addr := g.allocPage()
	size := uint32(len(page))
	madvise := func(advice uint32) ioUringSQE {
		return ioUringSQE{Opcode: ioRingOpMadvise, FD: -1, Addr: addr, Len: size, OpFlags: advice}
	}
	long := withSQEFlags(madvise(unix.MADV_DONTNEED), ioSQEAsync)
	long.Len, long.Off = 0, uint64(size)
	for _, s := range []opStep{
		{"MADV_DONTNEED", madvise(unix.MADV_DONTNEED), 0},
		{"MADV_DONTNEED with a 64-bit length on a worker", long, 0},
	} {
		copy(page, "discard me")
		if err := g.step(s.name, s.sqe, s.want); err != nil {
			return err
		}
		if !bytes.Equal(page, make([]byte, len(page))) {
			return fmt.Errorf("%s: the page still has data %q", s.name, page[:10])
		}
	}
	const badAdvice = 0x7fff
	for _, advice := range []int{unix.MADV_WILLNEED, unix.MADV_DONTFORK, unix.MADV_DOFORK, unix.MADV_REMOVE, badAdvice} {
		if err := g.step(fmt.Sprintf("advice %d", advice), madvise(uint32(advice)), sysRes(unix.Madvise(page, advice))); err != nil {
			return err
		}
	}
	return nil
}

func testFileSyncFileRange(g *opRig) error {
	fd, err := g.file("content")
	if err != nil {
		return err
	}
	const write, before, after = unix.SYNC_FILE_RANGE_WRITE, unix.SYNC_FILE_RANGE_WAIT_BEFORE, unix.SYNC_FILE_RANGE_WAIT_AFTER
	const badFlag = 0x80
	for _, flags := range []int{0, write, write | after, before | write | after, before, badFlag} {
		sqe := ioUringSQE{Opcode: ioRingOpSyncFileRange, FD: int32(fd), Len: 4096, OpFlags: uint32(flags)}
		if err := g.step(fmt.Sprintf("flags %#x", flags), sqe, sysRes(unix.SyncFileRange(fd, 0, 4096, flags))); err != nil {
			return err
		}
	}
	return g.step("unused field", ioUringSQE{Opcode: ioRingOpSyncFileRange, FD: int32(fd), Addr: 1}, -int32(unix.EINVAL))
}

// spliceOp returns a SPLICE of n bytes without offsets.
func spliceOp(in, out int, n uint32) ioUringSQE {
	return ioUringSQE{
		Opcode: ioRingOpSplice, FD: int32(out), Off: noFileOffset, Addr: noFileOffset, Len: n, SpliceFD: int32(in),
	}
}

func teeOp(in, out int, n uint32) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpTee, FD: int32(out), Len: n, SpliceFD: int32(in)}
}

func testFileSpliceErrors(g *opRig) error {
	files, err := g.filePair("0123456789")
	if err != nil {
		return err
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	var zero int64
	_, pipeOffset := unix.Splice(files.sys, nil, wfd, &zero, 4, 0)
	_, twoFiles := unix.Splice(files.sys, nil, files.uring, nil, 4, 0)
	_, samePipe := unix.Tee(rfd, wfd, 4, 0)
	offset := spliceOp(files.uring, wfd, 4)
	offset.Off = 0
	fixed, nonblock := spliceOp(0, wfd, 4), spliceOp(rfd, wfd, 4)
	fixed.OpFlags, nonblock.OpFlags = spliceFFdInFixed, unix.SPLICE_F_NONBLOCK
	teeOffset := teeOp(rfd, wfd, 4)
	teeOffset.Off = noFileOffset
	return g.steps([]opStep{
		{"offset of a pipe", offset, sysRes(pipeOffset)},
		{"two regular files", spliceOp(files.uring, files.sys, 4), sysRes(twoFiles)},
		{"fixed input without a table", fixed, -int32(unix.EBADF)},
		{"SPLICE within one pipe", nonblock, -int32(unix.EINVAL)},
		{"TEE within one pipe", teeOp(rfd, wfd, 4), sysRes(samePipe)},
		{"TEE with an offset", teeOffset, -int32(unix.EINVAL)},
	})
}

func testFileSplicePipe(g *opRig) error {
	in, err := g.file("0123456789")
	if err != nil {
		return err
	}
	out, err := g.file("")
	if err != nil {
		return err
	}
	if _, err := unix.Seek(in, 0, unix.SEEK_SET); err != nil {
		return err
	}
	r1, w1, err := g.pipe()
	if err != nil {
		return err
	}
	r2, w2, err := g.pipe()
	if err != nil {
		return err
	}
	toFile := spliceOp(r1, out, 6)
	toFile.Off = 4
	nonblock := spliceOp(r1, w2, 4)
	nonblock.OpFlags = unix.SPLICE_F_NONBLOCK
	if err := g.steps([]opStep{
		{"file position to pipe", spliceOp(in, w1, 6), 6},
		{"pipe to file offset", toFile, 6},
		{"empty pipe with SPLICE_F_NONBLOCK", nonblock, -int32(unix.EAGAIN)},
	}); err != nil {
		return err
	}
	if pos, err := unix.Seek(in, 0, unix.SEEK_CUR); err != nil || pos != 6 {
		return errors.Join(err, fmt.Errorf("position of the input = %d, want 6", pos))
	}
	buf := make([]byte, 16)
	n, err := unix.Pread(out, buf, 0)
	if err != nil {
		return err
	}
	if got, want := string(buf[:n]), "\x00\x00\x00\x00012345"; got != want {
		return fmt.Errorf("output file = %q, want %q", got, want)
	}

	if err := g.submit(spliceOp(r1, w2, 8)); err != nil {
		return err
	}
	if err := g.quiet("SPLICE from an empty pipe"); err != nil {
		return err
	}
	if err := writeAll(w1, "armed-ok"); err != nil {
		return err
	}
	if err := g.next("SPLICE after the write", ioUringCQE{Res: 8}); err != nil {
		return err
	}
	return expectRead("SPLICE between pipes", r2, "armed-ok")
}

func testFileTee(g *opRig) error {
	r1, w1, err := g.pipe()
	if err != nil {
		return err
	}
	r2, w2, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.submit(teeOp(r1, w2, 7)); err != nil {
		return err
	}
	if err := g.quiet("TEE from an empty pipe"); err != nil {
		return err
	}
	if err := writeAll(w1, "tee-msg"); err != nil {
		return err
	}
	if err := g.next("TEE after the write", ioUringCQE{Res: 7}); err != nil {
		return err
	}
	return errors.Join(expectRead("input of TEE", r1, "tee-msg"), expectRead("output of TEE", r2, "tee-msg"))
}

// pipeOp returns a PIPE that stores two descriptors or slots at addr.
func pipeOp(addr uint64, flags uint32, fileIndex int32) ioUringSQE {
	return ioUringSQE{Opcode: ioRingOpPipe, Addr: addr, OpFlags: flags, SpliceFD: fileIndex}
}

// int32Pair allocates the output of a PIPE.
func (g *opRig) int32Pair() (*[2]int32, uint64) {
	buf, addr := g.alloc(8)
	return (*[2]int32)(unsafe.Pointer(&buf[0])), addr
}

func testFilePipeOp(g *opRig) error {
	fds, addr := g.int32Pair()
	const badFlag = 1
	if err := g.steps([]opStep{
		{"unknown flag", pipeOp(addr, badFlag, 0), sysRes(unix.Pipe2(make([]int, 2), badFlag))},
		{"unmapped output", pipeOp(1, 0, 0), -int32(unix.EFAULT)},
		{"PIPE on a worker", withSQEFlags(pipeOp(addr, unix.O_CLOEXEC|unix.O_NONBLOCK, 0), ioSQEAsync), 0},
	}); err != nil {
		return err
	}
	g.fds = append(g.fds, int(fds[0]), int(fds[1]))
	fdFlags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	status, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if fdFlags&unix.FD_CLOEXEC == 0 || status&unix.O_NONBLOCK == 0 {
		return fmt.Errorf("descriptor flags = %#x and status flags = %#x, want FD_CLOEXEC and O_NONBLOCK", fdFlags, status)
	}
	if err := writeAll(int(fds[1]), "pipe-ok"); err != nil {
		return err
	}
	return expectRead("PIPE", int(fds[0]), "pipe-ok")
}

func testFilePipeOpDirect(g *opRig) error {
	const alloc = -1
	slots, addr := g.int32Pair()
	if err := g.steps([]opStep{
		{"slot without a table", pipeOp(addr, 0, 1), -int32(unix.ENXIO)},
		{"allocation without a table", pipeOp(addr, 0, alloc), -int32(unix.ENFILE)},
	}); err != nil {
		return err
	}
	reg := rsrcRegister{Nr: 4, Flags: rsrcRegisterSparse}
	if _, errno := g.register(registerFiles2Op, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2: %w", errno)
	}
	if err := g.steps([]opStep{
		{"slots 1 and 2", pipeOp(addr, 0, 2), 0},
		{"occupied slots", pipeOp(addr, 0, 2), 0},
		{"allocated slots", pipeOp(addr, 0, alloc), 0},
		{"full table", pipeOp(addr, 0, alloc), -int32(unix.ENFILE)},
	}); err != nil {
		return err
	}
	if *slots != [2]int32{0, 3} {
		return fmt.Errorf("allocated slots = %v, want 0 and 3", *slots)
	}
	buf, bufAddr := g.alloc(8)
	if err := g.steps([]opStep{
		{"WRITE to slot 3", ioUringSQE{Opcode: ioRingOpWrite, Flags: ioSQEFixedFile, FD: 3, Addr: g.text("dirpipe!"), Len: 8}, 8},
		{"READ from slot 0", ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEFixedFile, FD: 0, Addr: bufAddr, Len: 8}, 8},
	}); err != nil {
		return err
	}
	return expectMem("data of the direct pipe", buf, "dirpipe!")
}
