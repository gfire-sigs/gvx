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
	"errors"
	"fmt"
	"maps"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for the file, fixed-buffer, and
// provided-buffer opcode groups (include/uapi/linux/io_uring.h).
const (
	ioRingOpReadFixed      = 4
	ioRingOpWriteFixed     = 5
	ioRingOpSyncFileRange  = 8
	ioRingOpFallocate      = 17
	ioRingOpFadvise        = 24
	ioRingOpMadvise        = 25
	ioRingOpSplice         = 30
	ioRingOpProvideBuffers = 31
	ioRingOpRemoveBuffers  = 32
	ioRingOpTee            = 33
	ioRingOpReadMultishot  = 49
	ioRingOpFtruncate      = 55
	ioRingOpReadvFixed     = 60
	ioRingOpWritevFixed    = 61

	ioSQEBufferSelect    = 1 << 5
	ioRingCQEFBuffer     = 1 << 0
	ioRingCQEBufferShift = 16

	spliceFFdInFixed = 1 << 31
	noFileOffset     = ^uint64(0)

	registerFilesOp       = 2
	registerFiles2Op      = 13
	rsrcRegisterSparse    = 1 << 0
	opRigWait             = 5 * time.Second
	opRigPages            = 8
	asyncCancelByFDFixed  = 1 << 3
	asyncCancelFixedFlags = ioRingAsyncCancelFD | asyncCancelByFDFixed
)

// rsrcRegister is struct io_uring_rsrc_register.
type rsrcRegister struct {
	Nr    uint32
	Flags uint32
	Resv2 uint64
	Data  uint64
	Tags  uint64
}

// opRig is a ring with memory and descriptors that a subtest hands to the
// kernel. The memory does not move, and close releases everything.
type opRig struct {
	*probeRing

	mem  []byte
	used int
	fds  []int
}

func newOpRig(params ioUringParams) (*opRig, error) {
	params.Flags |= ioRingSetupNoSQArray
	mem, err := mmapAnonBuf(opRigPages)
	if err != nil {
		return nil, fmt.Errorf("mmap: %w", err)
	}
	r, err := openRingWithParams(16, params)
	if err != nil {
		return nil, errors.Join(err, unix.Munmap(mem))
	}
	return &opRig{probeRing: r, mem: mem}, nil
}

func (g *opRig) close() {
	for _, fd := range g.fds {
		_ = unix.Close(fd)
	}
	g.Close()
	_ = unix.Munmap(g.mem)
}

// withOpRig returns a subtest that runs fn on a new ring.
func withOpRig(params ioUringParams, fn func(*opRig) error) func() error {
	return func() error {
		g, err := newOpRig(params)
		if err != nil {
			return err
		}
		defer g.close()
		return fn(g)
	}
}

func addrOf[T any](p *T) uint64 { return uint64(uintptr(unsafe.Pointer(p))) }

// alloc returns n bytes of the memory of g, aligned to 16 bytes.
func (g *opRig) alloc(n int) (buf []byte, addr uint64) {
	buf = g.mem[g.used : g.used+n : g.used+n]
	g.used += (n + 15) &^ 15
	return buf, addrOf(&buf[0])
}

// allocPage returns one aligned page.
func (g *opRig) allocPage() (buf []byte, addr uint64) {
	size := os.Getpagesize()
	g.used = (g.used + size - 1) &^ (size - 1)
	return g.alloc(size)
}

// text stores s and returns its address.
func (g *opRig) text(s string) uint64 {
	buf, addr := g.alloc(len(s))
	copy(buf, s)
	return addr
}

// iovecs stores base and length pairs.
func (g *opRig) iovecs(iovs ...probeIovec) uint64 {
	_, addr := g.alloc(len(iovs) * int(unsafe.Sizeof(probeIovec{})))
	copy(unsafe.Slice((*probeIovec)(unsafe.Pointer(&g.mem[addr-addrOf(&g.mem[0])])), len(iovs)), iovs)
	return addr
}

// pipe creates a pipe that lives until close.
func (g *opRig) pipe() (rfd, wfd int, err error) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		return -1, -1, fmt.Errorf("pipe2: %w", err)
	}
	g.fds = append(g.fds, fds[0], fds[1])
	return fds[0], fds[1], nil
}

// closeFD closes fd before the end of the subtest.
func (g *opRig) closeFD(fd int) error {
	for i, have := range g.fds {
		if have == fd {
			g.fds = append(g.fds[:i], g.fds[i+1:]...)
			break
		}
	}
	return unix.Close(fd)
}

// file creates an unlinked regular file with content.
func (g *opRig) file(content string) (int, error) {
	fd, dir, err := probeTempFile("iouring-op-", []byte(content))
	if err != nil {
		return -1, err
	}
	g.fds = append(g.fds, fd)
	return fd, os.RemoveAll(dir)
}

// registerFiles registers fds as fixed files.
func (g *opRig) registerFiles(fds ...int) error {
	buf, addr := g.alloc(4 * len(fds))
	for i, fd := range fds {
		*(*int32)(unsafe.Pointer(&buf[4*i])) = int32(fd)
	}
	if _, errno := g.register(registerFilesOp, unsafe.Pointer(&buf[0]), uint32(len(fds))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES at %#x: %w", addr, errno)
	}
	return nil
}

// submit submits sqes without waiting. An SQPOLL ring consumes them itself.
func (g *opRig) submit(sqes ...ioUringSQE) error {
	for _, sqe := range sqes {
		g.pushSQE(sqe)
	}
	var flags uint32
	if g.params.Flags&ioRingSetupSQPoll != 0 {
		flags = ioRingEnterSQWakeup
	}
	n, errno := g.enter(uint32(len(sqes)), 0, flags, nil, 0)
	if errno != 0 {
		return fmt.Errorf("io_uring_enter: %w", errno)
	}
	if n != len(sqes) {
		return fmt.Errorf("io_uring_enter submitted %d SQEs, want %d", n, len(sqes))
	}
	return nil
}

// next waits for one CQE and compares it with want.
func (g *opRig) next(step string, want ioUringCQE) error {
	cqes, err := probeWaitCQE(g.probeRing, 1)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if cqes[0] != want {
		return fmt.Errorf("%s: CQE = %+v, want %+v", step, cqes[0], want)
	}
	return nil
}

// all waits for len(want) CQEs in any order and compares their results.
func (g *opRig) all(step string, want map[uint64]int32) error {
	return g.allOrRunning(step, want, 0)
}

// allOrRunning is all, but the cancel with user data cancelID may also report
// -EALREADY. Linux v6.18 io_wq_cancel_cb returns it for work that a worker
// runs, so the result depends on the progress of that worker.
func (g *opRig) allOrRunning(step string, want map[uint64]int32, cancelID uint64) error {
	cqes, err := probeWaitCQE(g.probeRing, uint32(len(want)))
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	got := make(map[uint64]int32, len(cqes))
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	if cancelID != 0 && got[cancelID] == -int32(unix.EALREADY) {
		got[cancelID] = want[cancelID]
	}
	if !maps.Equal(got, want) {
		return fmt.Errorf("%s: CQEs = %+v, want results %v", step, cqes, want)
	}
	return nil
}

// quiet reports a CQE that is already in the ring.
func (g *opRig) quiet(step string) error {
	if n := g.cqTail() - g.cqHead(); n != 0 {
		return fmt.Errorf("%s: %d CQEs, first %+v, want none", step, n, g.readCQE(g.cqHead()))
	}
	return nil
}

// silence reports a CQE that arrives within 30 milliseconds.
func (g *opRig) silence(step string) error {
	if errno := waitCQETimeout(g.probeRing, 1, 30*time.Millisecond); errno != unix.ETIME {
		return fmt.Errorf("%s: wait without an event: %w", step, errno)
	}
	return nil
}

// opStep is an SQE and the result of its only CQE.
type opStep struct {
	name string
	sqe  ioUringSQE
	want int32
}

func (g *opRig) step(name string, sqe ioUringSQE, want int32) error {
	return g.steps([]opStep{{name, sqe, want}})
}

func (g *opRig) steps(steps []opStep) error {
	for _, s := range steps {
		if err := g.submit(s.sqe); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		if err := g.next(s.name, ioUringCQE{UserData: s.sqe.UserData, Res: s.want}); err != nil {
			return err
		}
	}
	return nil
}

// batch submits sqes together and compares their results.
func (g *opRig) batch(step string, sqes []ioUringSQE, want map[uint64]int32) error {
	if err := g.submit(sqes...); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	return g.all(step, want)
}

// sysRes converts the error of a system call to the result of a CQE.
func sysRes(err error) int32 {
	var errno syscall.Errno
	switch {
	case err == nil:
		return 0
	case errors.As(err, &errno):
		return -int32(errno)
	default:
		return -int32(unix.EIO)
	}
}

// expectRead reads fd and compares the data.
func expectRead(step string, fd int, want string) error {
	buf := make([]byte, 64)
	n, err := unix.Read(fd, buf)
	if err != nil {
		return fmt.Errorf("%s: read: %w", step, err)
	}
	if got := string(buf[:n]); got != want {
		return fmt.Errorf("%s: data = %q, want %q", step, got, want)
	}
	return nil
}

// expectMem compares memory that the kernel wrote.
func expectMem(step string, buf []byte, want string) error {
	if got := string(buf[:len(want)]); got != want {
		return fmt.Errorf("%s: memory = %q, want %q", step, got, want)
	}
	return nil
}

func writeAll(fd int, data string) error {
	if _, err := unix.Write(fd, []byte(data)); err != nil {
		return fmt.Errorf("write %q: %w", data, err)
	}
	return nil
}

// withSQEFlags adds IOSQE flags.
func withSQEFlags(sqe ioUringSQE, flags uint8) ioUringSQE {
	sqe.Flags |= flags
	return sqe
}

// tagged sets the user data.
func tagged(sqe ioUringSQE, userData uint64) ioUringSQE {
	sqe.UserData = userData
	return sqe
}
