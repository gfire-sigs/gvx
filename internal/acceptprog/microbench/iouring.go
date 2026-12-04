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

//go:build linux && (amd64 || arm64)

package main

// The io_uring benchmarks use raw system calls and their own transcription of
// include/uapi/linux/io_uring.h, as iouringprobe does. Each one has a plain
// system call benchmark that does the same work. When io_uring_setup returns
// ENOSYS, the program prints MICROBENCH_SKIP for each io_uring benchmark, and
// the host harness records a skip.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Linux system call numbers on amd64 and arm64.
const (
	sysIOUringSetup    = 425
	sysIOUringEnter    = 426
	sysIOUringRegister = 427
)

const (
	ioRingSetupSQPoll    = 1 << 1
	ioRingSetupNoSQArray = 1 << 16

	ioRingFeatSingleMMap = 1 << 0

	ioRingEnterGetEvents = 1 << 0
	ioRingEnterSQWakeup  = 1 << 1

	ioRingSQNeedWakeup = 1 << 0

	ioRingOffSQRing = 0
	ioRingOffCQRing = 0x8000000
	ioRingOffSQEs   = 0x10000000

	ioSQEFixedFile = 1 << 0
	ioSQEIOLink    = 1 << 2

	ioRingOpNOP       = 0
	ioRingOpReadFixed = 4
	ioRingOpRead      = 22
	ioRingOpWrite     = 23

	ioRingRegisterBuffers = 0
	ioRingRegisterFiles   = 2
)

type ioSQRingOffsets struct {
	Head, Tail, RingMask, RingEntries, Flags, Dropped, Array, Resv1 uint32
	UserAddr                                                        uint64
}

type ioCQRingOffsets struct {
	Head, Tail, RingMask, RingEntries, Overflow, Cqes, Flags, Resv1 uint32
	UserAddr                                                        uint64
}

type ioUringParams struct {
	SQEntries, CQEntries, Flags, SQThreadCPU, SQThreadIdle, Features, WQFd uint32
	Resv                                                                   [3]uint32
	SQOff                                                                  ioSQRingOffsets
	CQOff                                                                  ioCQRingOffsets
}

type ioUringSQE struct {
	Opcode      uint8
	Flags       uint8
	IOPrio      uint16
	FD          int32
	Off         uint64
	Addr        uint64
	Len         uint32
	OpFlags     uint32
	UserData    uint64
	BufIndex    uint16
	Personality uint16
	SpliceFD    int32
	Addr3       uint64
	Pad2        uint64
}

type ioUringCQE struct {
	UserData uint64
	Res      int32
	Flags    uint32
}

// errNoIOUring reports that the sandbox does not offer io_uring.
var errNoIOUring = errors.New("io_uring_setup: ENOSYS")

// ring is one io_uring instance that one thread drives.
type ring struct {
	fd     int
	p      ioUringParams
	sq     []byte
	cq     []byte
	sqes   []byte
	single bool
	sqTail uint32
	cqHead uint32
}

func newRing(entries, flags uint32) (*ring, error) {
	r := &ring{p: ioUringParams{Flags: flags | ioRingSetupNoSQArray}}
	fd, _, errno := syscall.RawSyscall(sysIOUringSetup, uintptr(entries), uintptr(unsafe.Pointer(&r.p)), 0)
	if errno == syscall.ENOSYS {
		return nil, errNoIOUring
	}
	if errno != 0 {
		return nil, fmt.Errorf("io_uring_setup(%d, %#x): %v", entries, flags, errno)
	}
	r.fd = int(fd)
	sqSize := int(r.p.SQOff.Array)
	if r.p.Flags&ioRingSetupNoSQArray != 0 {
		sqSize = int(r.p.CQOff.Cqes)
	}
	cqSize := int(r.p.CQOff.Cqes) + int(r.p.CQEntries)*int(unsafe.Sizeof(ioUringCQE{}))
	var err error
	if r.p.Features&ioRingFeatSingleMMap != 0 {
		r.single = true
		if r.sq, err = mmapRing(r.fd, ioRingOffSQRing, max(sqSize, cqSize)); err != nil {
			r.close()
			return nil, err
		}
		r.cq = r.sq
	} else {
		if r.sq, err = mmapRing(r.fd, ioRingOffSQRing, sqSize); err != nil {
			r.close()
			return nil, err
		}
		if r.cq, err = mmapRing(r.fd, ioRingOffCQRing, cqSize); err != nil {
			r.close()
			return nil, err
		}
	}
	if r.sqes, err = mmapRing(r.fd, ioRingOffSQEs, int(r.p.SQEntries)*int(unsafe.Sizeof(ioUringSQE{}))); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func mmapRing(fd int, off int64, size int) ([]byte, error) {
	mem, err := syscall.Mmap(fd, off, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap ring offset %#x (%d bytes): %w", off, size, err)
	}
	return mem, nil
}

func (r *ring) close() {
	if r.sqes != nil {
		syscall.Munmap(r.sqes)
	}
	if r.cq != nil && !r.single {
		syscall.Munmap(r.cq)
	}
	if r.sq != nil {
		syscall.Munmap(r.sq)
	}
	syscall.Close(r.fd)
}

func word(mem []byte, off uint32) *uint32 {
	return (*uint32)(unsafe.Pointer(&mem[off]))
}

// push writes one SQE into the next free slot. submit publishes it.
func (r *ring) push(sqe ioUringSQE) {
	slot := r.sqTail & (r.p.SQEntries - 1)
	*(*ioUringSQE)(unsafe.Pointer(&r.sqes[uintptr(slot)*unsafe.Sizeof(sqe)])) = sqe
	r.sqTail++
}

// submitAndWait publishes the pushed SQEs and returns when want CQEs are
// visible. io_uring_enter can return before that: a short submission returns
// at once, and an interrupted wait returns the submitted count (Linux does the
// same; an SQPOLL ring reports to_submit). So the loop reads the SQ head and
// the CQ tail after every return. It submits what the SQ head says is still
// pending, wakes an idle SQPOLL poller while SQEs are pending, and waits with
// IORING_ENTER_GETEVENTS until the whole batch is visible.
func (r *ring) submitAndWait(want uint32) error {
	sqpoll := r.p.Flags&ioRingSetupSQPoll != 0
	atomic.StoreUint32(word(r.sq, r.p.SQOff.Tail), r.sqTail)
	for {
		if r.cqReady() >= want {
			return nil
		}
		pending := r.sqTail - atomic.LoadUint32(word(r.sq, r.p.SQOff.Head))
		flags := uintptr(ioRingEnterGetEvents)
		if sqpoll && pending > 0 && atomic.LoadUint32(word(r.sq, r.p.SQOff.Flags))&ioRingSQNeedWakeup != 0 {
			flags |= ioRingEnterSQWakeup
		}
		ret, _, errno := syscall.Syscall6(sysIOUringEnter, uintptr(r.fd), uintptr(pending), uintptr(want), flags, 0, 0)
		enterStats.record(r, pending, want, flags, int(ret), errno)
		if errno != 0 && errno != syscall.EINTR {
			return fmt.Errorf("io_uring_enter(%d, %d, %#x): %v", pending, want, flags, errno)
		}
	}
}

// enterDiag counts io_uring_enter returns that leave fewer than min_complete
// CQEs visible. Most are Linux behavior: an interrupted wait after a
// submission returns the submitted count, and an interrupted wait with some
// CQEs visible returns 0. A return of 0 without error, with no SQE passed and
// no CQE visible, is not Linux behavior: Linux io_cqring_wait returns EINTR or
// restarts in that case. measureSetup prints the counts as MICROBENCH_DIAG.
type enterDiag struct {
	mu sync.Mutex
	// eintr counts EINTR returns.
	eintr int
	// shortSubmit counts returns that submitted fewer SQEs than passed.
	shortSubmit int
	// earlyAfterSubmit counts returns of the submitted count with fewer than
	// want CQEs visible.
	earlyAfterSubmit int
	// earlyPartial counts returns of 0 with some, but fewer than want, CQEs.
	earlyPartial int
	// emptySuccess counts returns of 0 with no SQE passed and no CQE visible.
	emptySuccess int
	// firstEmpty records the ring state at the first emptySuccess.
	firstEmpty string
	// firstEarly records the ring state at the first earlyAfterSubmit.
	firstEarly string
}

var enterStats enterDiag

func (d *enterDiag) record(r *ring, toSubmit, want uint32, flags uintptr, ret int, errno syscall.Errno) {
	if errno == syscall.EINTR {
		d.mu.Lock()
		d.eintr++
		d.mu.Unlock()
		return
	}
	if errno != 0 {
		return
	}
	ready := r.cqReady()
	if ready >= want {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case r.p.Flags&ioRingSetupSQPoll == 0 && uint32(ret) < toSubmit:
		d.shortSubmit++
	case ret > 0:
		d.earlyAfterSubmit++
		if d.firstEarly == "" {
			d.firstEarly = r.state(ret, toSubmit, want, flags)
		}
	case ready > 0:
		d.earlyPartial++
	case toSubmit == 0:
		d.emptySuccess++
		if d.firstEmpty == "" {
			d.firstEmpty = r.state(ret, toSubmit, want, flags)
		}
	default:
		// ret == 0 with SQEs passed and none submitted, without an error.
		d.shortSubmit++
	}
}

// state describes one io_uring_enter return and the ring words after it.
func (r *ring) state(ret int, toSubmit, want uint32, flags uintptr) string {
	return fmt.Sprintf("ret=%d to_submit=%d min_complete=%d flags=%#x cq_head=%d cq_tail=%d sq_head=%d sq_tail=%d sq_flags=%#x cq_overflow=%d",
		ret, toSubmit, want, flags,
		atomic.LoadUint32(word(r.cq, r.p.CQOff.Head)), atomic.LoadUint32(word(r.cq, r.p.CQOff.Tail)),
		atomic.LoadUint32(word(r.sq, r.p.SQOff.Head)), r.sqTail,
		atomic.LoadUint32(word(r.sq, r.p.SQOff.Flags)), atomic.LoadUint32(word(r.cq, r.p.CQOff.Overflow)))
}

// reset clears the counts before a benchmark.
func (d *enterDiag) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.eintr, d.shortSubmit, d.earlyAfterSubmit, d.earlyPartial, d.emptySuccess = 0, 0, 0, 0, 0
	d.firstEmpty, d.firstEarly = "", ""
}

// report prints a MICROBENCH_DIAG line when any count is not zero.
func (d *enterDiag) report(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.eintr+d.shortSubmit+d.earlyAfterSubmit+d.earlyPartial+d.emptySuccess == 0 {
		return
	}
	fmt.Printf("MICROBENCH_DIAG {\"name\":%q,\"eintr\":%d,\"short_submit\":%d,\"early_after_submit\":%d,\"early_partial\":%d,\"empty_success\":%d,\"first_early\":%q,\"first_empty\":%q}\n",
		name, d.eintr, d.shortSubmit, d.earlyAfterSubmit, d.earlyPartial, d.emptySuccess, d.firstEarly, d.firstEmpty)
}

// cqReady returns the number of CQEs that the ring holds for the reader.
func (r *ring) cqReady() uint32 {
	return atomic.LoadUint32(word(r.cq, r.p.CQOff.Tail)) - r.cqHead
}

// reap consumes n CQEs and checks that each result equals want.
func (r *ring) reap(n uint32, want int32) error {
	tail := atomic.LoadUint32(word(r.cq, r.p.CQOff.Tail))
	if tail-r.cqHead < n {
		return fmt.Errorf("CQ holds %d entries, want %d", tail-r.cqHead, n)
	}
	for range n {
		off := uintptr(r.p.CQOff.Cqes) + uintptr(r.cqHead&(r.p.CQEntries-1))*unsafe.Sizeof(ioUringCQE{})
		cqe := *(*ioUringCQE)(unsafe.Pointer(&r.cq[off]))
		if cqe.Res != want {
			return fmt.Errorf("CQE user_data %d res %d, want %d", cqe.UserData, cqe.Res, want)
		}
		r.cqHead++
	}
	atomic.StoreUint32(word(r.cq, r.p.CQOff.Head), r.cqHead)
	return nil
}

func (r *ring) register(op uint32, arg unsafe.Pointer, n uint32) error {
	_, _, errno := syscall.Syscall6(sysIOUringRegister, uintptr(r.fd), uintptr(op), uintptr(arg), uintptr(n), 0, 0)
	if errno != 0 {
		return fmt.Errorf("io_uring_register(%d): %v", op, errno)
	}
	return nil
}

// ioUringAvailable reports whether io_uring_setup works. It returns
// errNoIOUring on ENOSYS.
func ioUringAvailable() error {
	r, err := newRing(1, 0)
	if err != nil {
		return err
	}
	r.close()
	return nil
}

// isIOUringCase reports whether name is an io_uring benchmark.
func isIOUringCase(name string) bool {
	return strings.HasPrefix(name, "uring_")
}

const (
	ioSize  = 4096
	ioSlots = 32
)

// mmapBuf maps size bytes of anonymous memory. The kernel reads and writes
// io_uring buffers after io_uring_enter returns, and other threads submit
// SQEs that name them, so every buffer that an SQE or a registration names
// lives outside the Go heap and stacks, where nothing can move it.
func mmapBuf(size int) ([]byte, error) {
	mem, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("mmap %d bytes: %w", size, err)
	}
	return mem, nil
}

func addrOf(b []byte) uint64 {
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

// ioFile is a file of ioSlots blocks of ioSize bytes, and one buffer for each
// block.
type ioFile struct {
	fd   int
	bufs []byte
}

func openIOFile(path string) (*ioFile, error) {
	bufs, err := mmapBuf(ioSlots * ioSize)
	if err != nil {
		return nil, err
	}
	for i := range bufs {
		bufs[i] = byte(i)
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644)
	if err != nil {
		syscall.Munmap(bufs)
		return nil, err
	}
	f := &ioFile{fd: fd, bufs: bufs}
	if _, err := syscall.Pwrite(fd, f.bufs, 0); err != nil {
		f.close()
		return nil, err
	}
	return f, nil
}

func (f *ioFile) buf(slot int) []byte {
	return f.bufs[slot*ioSize : (slot+1)*ioSize]
}

func (f *ioFile) close() {
	syscall.Close(f.fd)
	syscall.Munmap(f.bufs)
}

// benchSetup prepares the fixtures of one benchmark outside the measured time.
// It returns the measured operation and the teardown.
type benchSetup func() (op func(n int) error, cleanup func(), err error)

// pread4k reads 4 KiB blocks with pread64. Op i reads block i mod ioSlots. It
// is the baseline of the uring_pread4k cases.
func pread4k(path string) benchSetup {
	return syscallFile(path, false)
}

// pwrite4k writes 4 KiB blocks with pwrite64. Op i writes block i mod ioSlots.
// It is the baseline of the uring_pwrite4k cases.
func pwrite4k(path string) benchSetup {
	return syscallFile(path, true)
}

func syscallFile(path string, write bool) benchSetup {
	return func() (func(n int) error, func(), error) {
		f, err := openIOFile(path)
		if err != nil {
			return nil, nil, err
		}
		op := func(n int) error {
			for i := range n {
				slot := i % ioSlots
				var got int
				var err error
				if write {
					got, err = syscall.Pwrite(f.fd, f.buf(slot), int64(slot*ioSize))
				} else {
					got, err = syscall.Pread(f.fd, f.buf(slot), int64(slot*ioSize))
				}
				if err != nil || got != ioSize {
					return fmt.Errorf("pread64 or pwrite64 = (%d, %v), want %d", got, err, ioSize)
				}
			}
			return nil
		}
		return op, f.close, nil
	}
}

// uringNop submits NOP SQEs in batches of batch and reaps them. One op is one
// SQE.
func uringNop(batch int) benchSetup {
	return func() (func(n int) error, func(), error) {
		r, err := newRing(64, 0)
		if err != nil {
			return nil, nil, err
		}
		op := func(n int) error {
			for done := 0; done < n; {
				k := min(batch, n-done)
				for i := range k {
					r.push(ioUringSQE{Opcode: ioRingOpNOP, UserData: uint64(done + i)})
				}
				if err := r.submitAndWait(uint32(k)); err != nil {
					return err
				}
				if err := r.reap(uint32(k), 0); err != nil {
					return err
				}
				done += k
			}
			return nil
		}
		return op, r.close, nil
	}
}

// uringFileOpts selects the variant of a uring file benchmark.
type uringFileOpts struct {
	write  bool
	qd     int
	sqpoll bool
	// fixed registers the file and the buffers and uses READ_FIXED.
	fixed bool
}

// uringFile reads or writes 4 KiB blocks, qd SQEs for each io_uring_enter
// call. One op is one SQE. SQE i uses block, buffer, and registered buffer i
// mod ioSlots, as pread4k and pwrite4k do.
func uringFile(path string, o uringFileOpts) benchSetup {
	return func() (func(n int) error, func(), error) {
		f, err := openIOFile(path)
		if err != nil {
			return nil, nil, err
		}
		var flags uint32
		if o.sqpoll {
			flags = ioRingSetupSQPoll
		}
		r, err := newRing(64, flags)
		if err != nil {
			f.close()
			return nil, nil, err
		}
		cleanup := func() {
			r.close()
			f.close()
		}
		if o.fixed {
			if err := registerIOFile(r, f); err != nil {
				cleanup()
				return nil, nil, err
			}
		}
		opcode := uint8(ioRingOpRead)
		if o.write {
			opcode = ioRingOpWrite
		}
		op := func(n int) error {
			for done := 0; done < n; {
				k := min(o.qd, n-done)
				for i := range k {
					slot := (done + i) % ioSlots
					sqe := ioUringSQE{
						Opcode:   opcode,
						FD:       int32(f.fd),
						Off:      uint64(slot * ioSize),
						Addr:     addrOf(f.buf(slot)),
						Len:      ioSize,
						UserData: uint64(done + i),
					}
					if o.fixed {
						sqe.Opcode = ioRingOpReadFixed
						sqe.FD = 0
						sqe.Flags = ioSQEFixedFile
						sqe.BufIndex = uint16(slot)
					}
					r.push(sqe)
				}
				if err := r.submitAndWait(uint32(k)); err != nil {
					return err
				}
				if err := r.reap(uint32(k), ioSize); err != nil {
					return err
				}
				done += k
			}
			return nil
		}
		return op, cleanup, nil
	}
}

// registerIOFile registers the descriptor of f as fixed file 0 and each block
// buffer of f as fixed buffer i. The descriptor array and the iovecs also live
// in mapped memory.
func registerIOFile(r *ring, f *ioFile) error {
	ctl, err := mmapBuf(4096)
	if err != nil {
		return err
	}
	defer syscall.Munmap(ctl)
	fds := unsafe.Slice((*int32)(unsafe.Pointer(&ctl[0])), 1)
	fds[0] = int32(f.fd)
	if err := r.register(ioRingRegisterFiles, unsafe.Pointer(&fds[0]), 1); err != nil {
		return err
	}
	iovs := unsafe.Slice((*syscall.Iovec)(unsafe.Pointer(&ctl[1024])), ioSlots)
	for i := range iovs {
		iovs[i].Base = &f.buf(i)[0]
		iovs[i].SetLen(ioSize)
	}
	return r.register(ioRingRegisterBuffers, unsafe.Pointer(&iovs[0]), ioSlots)
}

// uringPipePingPong is pipePingPong with io_uring. Each thread owns one ring.
// The first thread links a WRITE to p1 with a READ from p2; the second links
// a READ from p1 with a WRITE to p2. One iteration is one round trip with one
// io_uring_enter call on each thread, where pipe_pingpong makes four system
// calls.
func uringPipePingPong() (func(n int) error, func(), error) {
	var p1, p2 [2]int
	var rings [2]*ring
	var bufs []byte
	closeFD := func(fd *int) {
		if *fd > 0 {
			syscall.Close(*fd)
			*fd = -1
		}
	}
	cleanup := func() {
		for _, r := range rings {
			if r != nil {
				r.close()
			}
		}
		if bufs != nil {
			syscall.Munmap(bufs)
		}
		for _, fd := range []*int{&p1[0], &p1[1], &p2[0], &p2[1]} {
			closeFD(fd)
		}
	}
	if err := syscall.Pipe(p1[:]); err != nil {
		return nil, nil, err
	}
	if err := syscall.Pipe(p2[:]); err != nil {
		cleanup()
		return nil, nil, err
	}
	var err error
	if bufs, err = mmapBuf(4096); err != nil {
		cleanup()
		return nil, nil, err
	}
	// Both rings exist before op starts either side, so a setup error never
	// leaves one side waiting for a peer that does not run.
	for i := range rings {
		if rings[i], err = newRing(8, 0); err != nil {
			cleanup()
			return nil, nil, err
		}
	}
	bufA, bufB := bufs[:64], bufs[2048:2048+64]
	sqe := func(op uint8, fd int, buf []byte) ioUringSQE {
		return ioUringSQE{Opcode: op, FD: int32(fd), Addr: addrOf(buf), Len: 64, UserData: uint64(op)}
	}
	// When one side fails, the other side can block in a READ for good. The
	// first failure closes both write ends, so the blocked READ completes with
	// end of file, and op returns the first error. The pipes are then closed,
	// so the case ends there.
	var (
		failOnce sync.Once
		firstErr error
	)
	fail := func(err error) error {
		failOnce.Do(func() {
			firstErr = err
			closeFD(&p1[1])
			closeFD(&p2[1])
		})
		return err
	}
	side := func(r *ring, first, second ioUringSQE, n int) func() error {
		first.Flags |= ioSQEIOLink
		return func() error {
			for range n {
				r.push(first)
				r.push(second)
				if err := r.submitAndWait(2); err != nil {
					return fail(err)
				}
				if err := r.reap(2, 64); err != nil {
					return fail(err)
				}
			}
			return nil
		}
	}
	op := func(n int) error {
		if p1[1] < 0 || p2[1] < 0 {
			return fmt.Errorf("an earlier run failed: %w", firstErr)
		}
		err := pingPong(
			side(rings[0], sqe(ioRingOpWrite, p1[1], bufA), sqe(ioRingOpRead, p2[0], bufA), n),
			side(rings[1], sqe(ioRingOpRead, p1[0], bufB), sqe(ioRingOpWrite, p2[1], bufB), n),
		)
		if firstErr != nil {
			return firstErr
		}
		return err
	}
	return op, cleanup, nil
}
