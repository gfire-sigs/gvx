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
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and structs for fixed buffers from
// include/uapi/linux/io_uring.h.
const (
	ioRingFeatRsrcTags = 1 << 10

	ioRingRegisterBuffers       = 0
	ioRingUnregisterBuffers     = 1
	ioRingRegisterBuffers2      = 15
	ioRingRegisterBuffersUpdate = 16
	ioRingRegisterCloneBuffers  = 30

	ioRingRegisterSrcRegistered = 1 << 0
	ioRingRegisterDstReplace    = 1 << 1
)

type probeIovec struct {
	Base uint64
	Len  uint64
}

func mmapAnonBuf(pages int) ([]byte, error) {
	size := pages * os.Getpagesize()
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
}

func runMaxBufBytes(expect string) bool {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		fmt.Printf("FAIL max-buf-bytes-%s: openRing: %v\n", expect, err)
		return false
	}
	defer r.Close()

	mem, err := mmapAnonBuf(4)
	if err != nil {
		fmt.Printf("FAIL max-buf-bytes-%s: mmap: %v\n", expect, err)
		return false
	}
	defer unix.Munmap(mem)

	iov := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: uint64(len(mem))}}
	_, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov[0]), 1)

	switch expect {
	case "enomem":
		if errno != unix.ENOMEM {
			fmt.Printf("FAIL max-buf-bytes-enomem: REGISTER_BUFFERS errno = %v, want ENOMEM\n", errno)
			return false
		}
		fmt.Println("PASS max-buf-bytes-enomem")
		return true
	case "ok":
		if errno != 0 {
			fmt.Printf("FAIL max-buf-bytes-ok: REGISTER_BUFFERS failed: %v\n", errno)
			return false
		}
		fmt.Println("PASS max-buf-bytes-ok")
		return true
	default:
		fmt.Printf("FAIL max-buf-bytes: unknown mode %q\n", expect)
		return false
	}
}

// rsrcUpdate2 is struct io_uring_rsrc_update2.
type rsrcUpdate2 struct {
	Offset uint32
	Resv   uint32
	Data   uint64
	Tags   uint64
	Nr     uint32
	Resv2  uint32
}

// cloneBuffers is struct io_uring_clone_buffers.
type cloneBuffers struct {
	SrcFD  uint32
	Flags  uint32
	SrcOff uint32
	DstOff uint32
	Nr     uint32
	Pad    [3]uint32
}

var buffersSubtests = []subtest{
	{"fixed-rw", withOpRig(ioUringParams{}, testBuffersRW)},
	{"fixed-rw-errors", withOpRig(ioUringParams{}, testBuffersErrors)},
	{"readv-fixed", withOpRig(ioUringParams{}, testBuffersReadvFixed)},
	{"clone-buffers", withOpRig(ioUringParams{}, testBuffersClone)},
	{"clone-buffers-offsets", withOpRig(ioUringParams{}, testBuffersCloneOffsets)},
	{"fixed-after-munmap-efault", withOpRig(ioUringParams{}, testBuffersAfterMunmap)},
	{"memlock-enomem", testBuffersMemlock},
	{"rsrc-tags-buffers", withOpRig(ioUringParams{}, testBuffersTags)},
	{"fixed-fork-sharer", withOpRig(ioUringParams{}, testBuffersForkSharer)},
	{"fixed-sqpoll", withOpRig(ioUringParams{Flags: ioRingSetupSQPoll, SQThreadIdle: 200}, testBuffersRW)},
	{"fixed-exit-inflight", withOpRig(ioUringParams{}, testBuffersExitInflight)},
}

func iovecOf(buf []byte) probeIovec { return probeIovec{Base: addrOf(&buf[0]), Len: uint64(len(buf))} }

// fixedOp returns an opcode on n bytes at addr in fixed buffer index.
func fixedOp(op uint8, fd int, addr uint64, n uint32, index uint16) ioUringSQE {
	return ioUringSQE{Opcode: op, FD: int32(fd), Addr: addr, Len: n, BufIndex: index}
}

func (r *probeRing) registerBuffers(iovs ...probeIovec) error {
	if _, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), uint32(len(iovs))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS: %w", errno)
	}
	return nil
}

func (r *probeRing) unregisterBuffers() error {
	if _, errno := r.register(ioRingUnregisterBuffers, nil, 0); errno != 0 {
		return fmt.Errorf("UNREGISTER_BUFFERS: %w", errno)
	}
	return nil
}

func testBuffersRW(g *opRig) error {
	if g.params.Features&ioRingFeatRsrcTags == 0 {
		return fmt.Errorf("features = %#x, want IORING_FEAT_RSRC_TAGS", g.params.Features)
	}
	page, addr := g.allocPage()
	copy(page, "fixed-buffer")
	if err := g.registerBuffers(iovecOf(page), probeIovec{}); err != nil {
		return err
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := g.steps([]opStep{
		{"WRITE_FIXED", fixedOp(ioRingOpWriteFixed, wfd, addr, 12, 0), 12},
		{"READ_FIXED", fixedOp(ioRingOpReadFixed, rfd, addr+64, 12, 0), 12},
	}); err != nil {
		return err
	}
	return expectMem("READ_FIXED", page[64:], "fixed-buffer")
}

func testBuffersErrors(g *opRig) error {
	page, addr := g.allocPage()
	if err := g.registerBuffers(iovecOf(page), probeIovec{}); err != nil {
		return err
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	efault := -int32(unix.EFAULT)
	return g.steps([]opStep{
		{"empty slot", fixedOp(ioRingOpWriteFixed, wfd, addr, 4, 1), efault},
		{"slot out of range", fixedOp(ioRingOpWriteFixed, wfd, addr, 4, 9), efault},
		{"range outside the buffer", fixedOp(ioRingOpWriteFixed, wfd, addr+uint64(len(page))-2, 4, 0), efault},
		{"WRITE_FIXED to a read end", fixedOp(ioRingOpWriteFixed, rfd, addr, 4, 0), -int32(unix.EBADF)},
		{"READ_FIXED from a write end", fixedOp(ioRingOpReadFixed, wfd, addr, 4, 0), -int32(unix.EBADF)},
	})
}

func testBuffersReadvFixed(g *opRig) error {
	page, addr := g.allocPage()
	copy(page, "abcdefgh")
	if err := g.registerBuffers(iovecOf(page)); err != nil {
		return err
	}
	fd, err := g.file("")
	if err != nil {
		return err
	}
	gather := g.iovecs(probeIovec{addr + 4, 4}, probeIovec{addr, 4})
	scatter := g.iovecs(probeIovec{addr + 64, 3}, probeIovec{addr + 128, 5})
	outside := g.iovecs(probeIovec{addr + 64, 3}, probeIovec{addr + uint64(len(page)), 5})
	if err := g.steps([]opStep{
		{"WRITEV_FIXED", fixedOp(ioRingOpWritevFixed, fd, gather, 2, 0), 8},
		{"READV_FIXED", fixedOp(ioRingOpReadvFixed, fd, scatter, 2, 0), 8},
		{"iovec outside the buffer", fixedOp(ioRingOpReadvFixed, fd, outside, 2, 0), -int32(unix.EFAULT)},
	}); err != nil {
		return err
	}
	return errors.Join(expectMem("first part", page[64:], "efg"), expectMem("second part", page[128:], "habcd"))
}

func testBuffersClone(g *opRig) error {
	b0, addr0 := g.allocPage()
	b1, addr1 := g.allocPage()
	copy(b0, "clone-0")
	copy(b1, "clone-1")
	if err := g.registerBuffers(iovecOf(b0), iovecOf(b1)); err != nil {
		return err
	}
	dst, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	defer dst.close()
	// Registered ring indices belong to the calling task, not the process.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	regFD := ioUringRsrcUpdate{Offset: ioRingRingFDAlloc, Data: uint64(g.fd)}
	if _, errno := g.register(ioRingRegisterRingFDs, unsafe.Pointer(&regFD), 1); errno != 0 {
		return fmt.Errorf("REGISTER_RING_FDS: %w", errno)
	}
	for _, c := range []struct {
		step string
		arg  cloneBuffers
		want unix.Errno
	}{
		{"clone from a registered ring", cloneBuffers{SrcFD: regFD.Offset, Flags: ioRingRegisterSrcRegistered}, 0},
		{"clone over a table", cloneBuffers{SrcFD: uint32(g.fd)}, unix.EBUSY},
		{"replace slot 0", cloneBuffers{SrcFD: uint32(g.fd), Flags: ioRingRegisterDstReplace, SrcOff: 1, Nr: 1}, 0},
	} {
		if _, errno := dst.register(ioRingRegisterCloneBuffers, unsafe.Pointer(&c.arg), 1); errno != c.want {
			return fmt.Errorf("%s: errno = %d, want %d", c.step, int(errno), int(c.want))
		}
	}
	unreg := ioUringRsrcUpdate{Offset: regFD.Offset}
	if _, errno := g.register(ioRingUnregisterRingFDs, unsafe.Pointer(&unreg), 1); errno != 0 {
		return fmt.Errorf("UNREGISTER_RING_FDS: %w", errno)
	}
	if err := g.unregisterBuffers(); err != nil {
		return err
	}
	rfd, wfd, err := dst.pipe()
	if err != nil {
		return err
	}
	if err := dst.steps([]opStep{
		{"clone of slot 1", fixedOp(ioRingOpWriteFixed, wfd, addr1, 7, 0), 7},
		{"replaced clone of slot 0", fixedOp(ioRingOpWriteFixed, wfd, addr0, 7, 0), -int32(unix.EFAULT)},
	}); err != nil {
		return err
	}
	return expectRead("clone of slot 1", rfd, "clone-1")
}

// testBuffersCloneOffsets clones ranges of a table of two buffers into a ring
// without buffers, and then grows the new table.
func testBuffersCloneOffsets(g *opRig) error {
	b0, addr0 := g.allocPage()
	b1, addr1 := g.allocPage()
	if err := g.registerBuffers(iovecOf(b0), iovecOf(b1)); err != nil {
		return err
	}
	dst, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	defer dst.close()
	fd, err := dst.file("")
	if err != nil {
		return err
	}
	src := uint32(g.fd)
	for _, c := range []struct {
		step string
		arg  cloneBuffers
		want unix.Errno
	}{
		{"non-ring source", cloneBuffers{SrcFD: uint32(fd)}, unix.EOPNOTSUPP},
		{"source range past the end", cloneBuffers{SrcFD: src, SrcOff: 1, Nr: 2}, unix.EOVERFLOW},
		{"count above the source table", cloneBuffers{SrcFD: src, Nr: 3}, unix.EINVAL},
		{"new table with an empty slot", cloneBuffers{SrcFD: src, DstOff: 1, Nr: 1}, 0},
		{"table before the source", cloneBuffers{SrcFD: uint32(fd)}, unix.EBUSY},
		{"growth", cloneBuffers{SrcFD: src, Flags: ioRingRegisterDstReplace, DstOff: 2, Nr: 2}, 0},
	} {
		if _, errno := dst.register(ioRingRegisterCloneBuffers, unsafe.Pointer(&c.arg), 1); errno != c.want {
			return fmt.Errorf("%s: errno = %d, want %d", c.step, int(errno), int(c.want))
		}
	}
	efault := -int32(unix.EFAULT)
	return dst.steps([]opStep{
		{"empty leading slot", fixedOp(ioRingOpWriteFixed, fd, addr0, 4, 0), efault},
		{"slot below the growth", fixedOp(ioRingOpWriteFixed, fd, addr0, 4, 1), 4},
		{"first new slot", fixedOp(ioRingOpWriteFixed, fd, addr0, 4, 2), 4},
		{"last new slot", fixedOp(ioRingOpWriteFixed, fd, addr1, 4, 3), 4},
		{"slot after the table", fixedOp(ioRingOpWriteFixed, fd, addr1, 4, 4), efault},
	})
}

func testBuffersAfterMunmap(g *opRig) error {
	page, err := mmapAnonBuf(1)
	if err != nil {
		return err
	}
	addr := addrOf(&page[0])
	err = g.registerBuffers(iovecOf(page))
	if err := errors.Join(err, unix.Munmap(page)); err != nil {
		return err
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	if err := writeAll(wfd, "data"); err != nil {
		return err
	}
	return g.steps([]opStep{
		{"WRITE_FIXED", fixedOp(ioRingOpWriteFixed, wfd, addr, 4, 0), -int32(unix.EFAULT)},
		{"READ_FIXED", fixedOp(ioRingOpReadFixed, rfd, addr, 4, 0), -int32(unix.EFAULT)},
	})
}

func testBuffersMemlock() error { return runProbeChild("buffers-memlock-child") }

// runProbeChild runs a mode of this program and reports its output on failure.
func runProbeChild(args ...string) error {
	if out, err := exec.Command("/proc/self/exe", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w\n%s", args[0], err, out)
	}
	return nil
}

func runBuffersMemlockChild() error {
	page := uint64(os.Getpagesize())
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: page, Max: page}); err != nil {
		return fmt.Errorf("setrlimit: %w", err)
	}
	// RLIMIT_MEMLOCK does not apply to a task with CAP_IPC_LOCK.
	if err := dropToNobody(); err != nil {
		return err
	}
	return withOpRig(ioUringParams{}, func(g *opRig) error {
		b0, _ := g.allocPage()
		b1, _ := g.allocPage()
		if err := g.registerBuffers(iovecOf(b0), iovecOf(b1)); !errors.Is(err, unix.ENOMEM) {
			return fmt.Errorf("two pages: %w, want ENOMEM", err)
		}
		// The second round needs the charge that UNREGISTER_BUFFERS returned.
		for range 2 {
			if err := errors.Join(g.registerBuffers(iovecOf(b0)), g.unregisterBuffers()); err != nil {
				return fmt.Errorf("one page: %w", err)
			}
		}
		return nil
	})()
}

func (g *opRig) registerTaggedBuffer(buf []byte, tag uint64) error {
	iov, tags := g.iovecs(iovecOf(buf)), g.tag(tag)
	reg := rsrcRegister{Nr: 1, Data: iov, Tags: tags}
	if _, errno := g.register(ioRingRegisterBuffers2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_BUFFERS2: %w", errno)
	}
	return nil
}

func (g *opRig) tag(v uint64) uint64 {
	buf, addr := g.alloc(8)
	*(*uint64)(unsafe.Pointer(&buf[0])) = v
	return addr
}

func testBuffersTags(g *opRig) error {
	b0, addr0 := g.allocPage()
	b1, addr1 := g.allocPage()
	if err := g.registerTaggedBuffer(b0, 100); err != nil {
		return err
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	for i, round := range []struct {
		addr    uint64
		buf     []byte
		release func() error
	}{
		{addr0, b0, func() error {
			up := rsrcUpdate2{Data: g.iovecs(iovecOf(b1)), Tags: g.tag(101), Nr: 1}
			if _, errno := g.register(ioRingRegisterBuffersUpdate, unsafe.Pointer(&up), uint32(unsafe.Sizeof(up))); errno != 0 {
				return fmt.Errorf("REGISTER_BUFFERS_UPDATE: %w", errno)
			}
			return nil
		}},
		{addr1, b1, g.unregisterBuffers},
	} {
		if err := g.submit(tagged(fixedOp(ioRingOpReadFixed, rfd, round.addr, 8, 0), 1)); err != nil {
			return err
		}
		if err := round.release(); err != nil {
			return err
		}
		if err := g.quiet("release of a buffer in use"); err != nil {
			return err
		}
		if err := writeAll(wfd, "inflight"); err != nil {
			return err
		}
		if err := g.next("READ_FIXED", ioUringCQE{UserData: 1, Res: 8}); err != nil {
			return err
		}
		if err := g.next("tag", ioUringCQE{UserData: uint64(100 + i)}); err != nil {
			return err
		}
		if err := expectMem("READ_FIXED", round.buf, "inflight"); err != nil {
			return err
		}
	}
	return nil
}

// testBuffersForkSharer lets a child process use a fixed buffer of its parent.
func testBuffersForkSharer(g *opRig) error {
	page, addr := g.allocPage()
	copy(page, "from-the-parent!")
	if err := g.registerBuffers(iovecOf(page)); err != nil {
		return err
	}
	rfd, wfd, err := g.pipe()
	if err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/exe", "buffers-fork-child", strconv.FormatUint(addr, 10), encodeParams(&g.params))
	for _, fd := range []int{g.fd, rfd, wfd} {
		dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, os.NewFile(uintptr(dup), "inherited"))
	}
	out, err := cmd.CombinedOutput()
	for _, f := range cmd.ExtraFiles {
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		return fmt.Errorf("buffers-fork-child: %w\n%s", err, out)
	}
	return expectMem("READ_FIXED of the child", page[64:], "from-the-parent!")
}

func paramsBytes(p *ioUringParams) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Sizeof(*p))
}

func encodeParams(p *ioUringParams) string { return hex.EncodeToString(paramsBytes(p)) }

// runBuffersForkChild uses descriptor 3 as the ring and descriptors 4 and 5 as
// a pipe. The fixed buffer is at args[0] in the memory of the parent.
func runBuffersForkChild(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("got %d arguments, want 2", len(args))
	}
	addr, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(args[1])
	if err != nil {
		return err
	}
	var params ioUringParams
	copy(paramsBytes(&params), raw)
	r, err := mapRing(3, params)
	if err != nil {
		return err
	}
	g := &opRig{probeRing: r}
	defer g.Close()
	if err := expectCloneRefused(3); err != nil {
		return err
	}
	return g.steps([]opStep{
		{"WRITE_FIXED of the child", fixedOp(ioRingOpWriteFixed, 5, addr, 16, 0), 16},
		{"READ_FIXED of the child", fixedOp(ioRingOpReadFixed, 4, addr+64, 16, 0), 16},
	})
}

// expectCloneRefused verifies that a ring created by this process cannot clone
// buffers from another process's ring srcFD.
func expectCloneRefused(srcFD uint32) error {
	own, err := newOpRig(ioUringParams{})
	if err != nil {
		return err
	}
	defer own.close()
	arg := cloneBuffers{SrcFD: srcFD}
	if _, errno := own.register(ioRingRegisterCloneBuffers, unsafe.Pointer(&arg), 1); errno != unix.EINVAL {
		return fmt.Errorf("clone from a ring of the parent: errno = %d, want EINVAL", int(errno))
	}
	return nil
}

func testBuffersExitInflight(g *opRig) error {
	page, addr := g.allocPage()
	if err := g.registerTaggedBuffer(page, 100); err != nil {
		return err
	}
	rfd, _, err := g.pipe()
	if err != nil {
		return err
	}
	if err := runOnExitingOSThread(func() error {
		return g.submit(tagged(fixedOp(ioRingOpReadFixed, rfd, addr, 16, 0), 1))
	}); err != nil {
		return err
	}
	if err := g.next("READ_FIXED after the thread exit", ioUringCQE{UserData: 1, Res: -int32(unix.ECANCELED)}); err != nil {
		return err
	}
	if err := g.unregisterBuffers(); err != nil {
		return err
	}
	return g.next("tag", ioUringCQE{UserData: 100})
}
