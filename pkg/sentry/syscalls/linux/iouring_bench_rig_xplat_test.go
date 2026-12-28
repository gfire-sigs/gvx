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
	"fmt"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
)

const (
	// benchIOSize is the size of one file operation.
	benchIOSize = 4096
	// benchMaxQD is the largest queue depth. The benchmark file has one block
	// of benchIOSize for each slot, and each slot has its own buffer.
	benchMaxQD = 32
	// benchRingEntries is the SQ size of every benchmark ring.
	benchRingEntries = 64
	// benchStepTimeout bounds one call of a benchmark body, so a hang in the
	// engine fails the benchmark with a message. It is below the default
	// timeout of go test.
	benchStepTimeout = 3 * time.Minute
)

// benchBody prepares one benchmark on the harness task. It returns the measured
// loop and the function that releases the fixtures.
type benchBody func(task *kernel.Task, scratch hostarch.Addr) (loop func(n int) error, release func(), err error)

// bootBenchTask boots a task for benchmarks. It silences the informational log
// of the Sentry, which splits the result lines that benchstat reads.
func bootBenchTask(b *testing.B, name string) *ioUringTaskHarness {
	b.Helper()
	prev := log.Warning
	switch {
	case log.IsLogging(log.Debug):
		prev = log.Debug
	case log.IsLogging(log.Info):
		prev = log.Info
	}
	log.SetLevel(log.Warning)
	b.Cleanup(func() { log.SetLevel(prev) })
	return bootIOUringTestTask(b, name)
}

// runTaskBench runs body as the sub-benchmark name on the task of h. The timer
// covers only the loop. The benchmark goroutine blocks meanwhile, so the two
// goroutines never use b at the same time.
func runTaskBench(b *testing.B, h *ioUringTaskHarness, name string, opBytes int64, body benchBody) {
	b.Run(name, func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(opBytes)
		h.runWithin(b, benchStepTimeout, func(task *kernel.Task) error {
			loop, release, err := body(task, h.scratch)
			if err != nil {
				return err
			}
			defer release()
			b.ResetTimer()
			if err := loop(b.N); err != nil {
				return err
			}
			b.StopTimer()
			return nil
		})
	})
}

// runBatches calls step for batches of at most qd ops until n ops ran. first is
// the ordinal of the first op of the batch.
func runBatches(n, qd int, step func(first, count int) error) error {
	for done := 0; done < n; {
		count := min(qd, n-done)
		if err := step(done, count); err != nil {
			return err
		}
		done += count
	}
	return nil
}

// pinnedUserView maps pinned guest pages into the host. The benchmarks access
// ring memory through it with plain loads and stores, as a guest does.
type pinnedUserView struct {
	prs   []mm.PinnedRange
	pages []unsafe.Pointer
}

func pinUserView(task *kernel.Task, addr hostarch.Addr, length uint64) (*pinnedUserView, error) {
	ar := hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(length)}
	prs, err := task.MemoryManager().Pin(task, ar, hostarch.ReadWrite, false)
	if err != nil {
		// Pin can return the ranges that it pinned before the error.
		mm.Unpin(prs)
		return nil, fmt.Errorf("Pin(%v): %w", ar, err)
	}
	v := &pinnedUserView{prs: prs}
	for _, pr := range prs {
		for off := uint64(0); off < uint64(pr.Source.Length()); off += uint64(hostarch.PageSize) {
			fr := memmap.FileRange{Start: pr.Offset + off, End: pr.Offset + off + uint64(hostarch.PageSize)}
			bs, err := pr.File.MapInternal(fr, hostarch.ReadWrite)
			if err != nil {
				v.release()
				return nil, fmt.Errorf("MapInternal(%v): %w", fr, err)
			}
			v.pages = append(v.pages, unsafe.Pointer(&bs.Head().ToSlice()[0]))
		}
	}
	return v, nil
}

// at returns a pointer to the byte at offset off. An access through it must not
// cross a page boundary.
func (v *pinnedUserView) at(off uint64) unsafe.Pointer {
	ps := uint64(hostarch.PageSize)
	return unsafe.Add(v.pages[off/ps], off%ps)
}

func (v *pinnedUserView) load32(off uint32) uint32 {
	return atomic.LoadUint32((*uint32)(v.at(uint64(off))))
}

func (v *pinnedUserView) store32(off, val uint32) {
	atomic.StoreUint32((*uint32)(v.at(uint64(off))), val)
}

func (v *pinnedUserView) release() {
	mm.Unpin(v.prs)
}

// benchRing is a ring that the benchmark task drives with direct memory access.
// Each field keeps its invalid value (descriptor -1, address 0, view nil) until
// its resource exists, so close releases exactly the acquired resources.
type benchRing struct {
	task      *kernel.Task
	fd        int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	ringsLen  uint64
	sqesAddr  hostarch.Addr
	sqesLen   uint64
	rings     *pinnedUserView
	sqes      *pinnedUserView
	sqTail    uint32
	cqHead    uint32
	sqpoll    bool
}

// newBenchRing creates a ring, maps its regions, and pins them. On an error it
// releases everything that it acquired, because all benchmarks share the task.
func newBenchRing(task *kernel.Task, scratch hostarch.Addr, flags uint32) (*benchRing, error) {
	r := &benchRing{task: task, fd: -1, sqpoll: flags&linux.IORING_SETUP_SQPOLL != 0}
	if err := r.setup(scratch, flags|linux.IORING_SETUP_NO_SQARRAY); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *benchRing) setup(scratch hostarch.Addr, flags uint32) error {
	r.params.Flags = flags
	if _, err := r.params.CopyOut(r.task, scratch); err != nil {
		return fmt.Errorf("params.CopyOut: %w", err)
	}
	fd, _, err := ioUringSetupXplat(r.task, ioUringSetupNo, arch.SyscallArguments{
		{Value: benchRingEntries}, {Value: uintptr(scratch)},
	})
	if err != nil {
		return fmt.Errorf("io_uring_setup: %w", err)
	}
	r.fd = int32(fd)
	if _, err := r.params.CopyIn(r.task, scratch); err != nil {
		return fmt.Errorf("params.CopyIn: %w", err)
	}
	r.ringsLen = pageRoundUp(uint64(r.params.CqOff.Cqes) + uint64(r.params.CqEntries)*16)
	r.sqesLen = pageRoundUp(uint64(r.params.SqEntries) * 64)

	file := r.task.GetFile(r.fd)
	if file == nil {
		return linuxerr.EBADF
	}
	defer file.DecRef(r.task)
	if r.ringsAddr, err = mmapRingRegionForTask(r.task, file, r.ringsLen, linux.IORING_OFF_SQ_RING); err != nil {
		return fmt.Errorf("mmap the rings: %w", err)
	}
	if r.sqesAddr, err = mmapRingRegionForTask(r.task, file, r.sqesLen, linux.IORING_OFF_SQES); err != nil {
		return fmt.Errorf("mmap the SQEs: %w", err)
	}
	if r.rings, err = pinUserView(r.task, r.ringsAddr, r.ringsLen); err != nil {
		return err
	}
	r.sqes, err = pinUserView(r.task, r.sqesAddr, r.sqesLen)
	return err
}

func pageRoundUp(n uint64) uint64 {
	return uint64(hostarch.Addr(n).MustRoundUp())
}

// close releases the resources that r acquired, in reverse order.
func (r *benchRing) close() {
	if r.sqes != nil {
		r.sqes.release()
	}
	if r.rings != nil {
		r.rings.release()
	}
	unmapTaskPages(r.task, r.sqesAddr, r.sqesLen)
	unmapTaskPages(r.task, r.ringsAddr, r.ringsLen)
	closeTaskFD(r.task, r.fd)
}

// unmapTaskPages unmaps addr unless it is 0.
func unmapTaskPages(task *kernel.Task, addr hostarch.Addr, length uint64) {
	if addr != 0 {
		_ = task.MemoryManager().MUnmap(task, addr, length)
	}
}

// push writes one SQE into the next free slot. submitAndWait publishes it.
func (r *benchRing) push(sqe rawIOUringSQE) {
	slot := r.sqTail & (r.params.SqEntries - 1)
	*(*[64]byte)(r.sqes.at(uint64(slot) * 64)) = sqe.marshal()
	r.sqTail++
}

// submitAndWait publishes the pushed SQEs and returns when want CQEs are
// visible. io_uring_enter can return earlier: a short submission returns at
// once, and an interrupted wait returns the submitted count. So the loop reads
// the SQ head and the CQ tail after every return and submits what is still
// pending. It wakes an idle SQPOLL poller while SQEs are pending. Every wait of
// a killed task returns at once, so the loop then stops with an error.
func (r *benchRing) submitAndWait(want uint32) error {
	r.rings.store32(r.params.SqOff.Tail, r.sqTail)
	for r.ready() < want {
		pending := r.sqTail - r.rings.load32(r.params.SqOff.Head)
		flags := uint32(linux.IORING_ENTER_GETEVENTS)
		if r.sqpoll && pending > 0 && r.rings.load32(r.params.SqOff.Flags)&linux.IORING_SQ_NEED_WAKEUP != 0 {
			flags |= linux.IORING_ENTER_SQ_WAKEUP
		}
		_, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(r.fd)}, {Value: uintptr(pending)}, {Value: uintptr(want)}, {Value: uintptr(flags)},
		})
		if err != nil && !linuxerr.Equals(linuxerr.EINTR, err) && !linuxerr.Equals(linuxerr.ERESTART_RESTARTBLOCK, err) {
			return fmt.Errorf("io_uring_enter(%d, %d, %#x): %w", pending, want, flags, err)
		}
		if ready := r.ready(); ready < want && r.task.Killed() {
			return fmt.Errorf("the task was killed with %d of %d CQEs", ready, want)
		}
	}
	return nil
}

// ready returns the number of CQEs that reap can consume.
func (r *benchRing) ready() uint32 {
	return r.rings.load32(r.params.CqOff.Tail) - r.cqHead
}

// reap consumes n CQEs and reports a result other than want.
func (r *benchRing) reap(n uint32, want int32) error {
	if ready := r.ready(); ready < n {
		return fmt.Errorf("CQ has %d entries, want %d", ready, n)
	}
	for range n {
		slot := r.cqHead & (r.params.CqEntries - 1)
		off := uint64(r.params.CqOff.Cqes) + uint64(slot)*16
		if res := *(*int32)(r.rings.at(off + 8)); res != want {
			return fmt.Errorf("CQE user_data %d res %d, want %d", *(*uint64)(r.rings.at(off)), res, want)
		}
		r.cqHead++
	}
	r.rings.store32(r.params.CqOff.Head, r.cqHead)
	return nil
}

// benchFile is a tmpfs file of benchMaxQD blocks and one buffer for each block.
type benchFile struct {
	task *kernel.Task
	fd   int32
	bufs hostarch.Addr
}

// newBenchFile creates the file name. It touches every buffer page and fills
// every block, so no benchmark counts a first-touch fault or a file extension.
func newBenchFile(task *kernel.Task, name string) (*benchFile, error) {
	fd, err := openTmpfsFileFD(task, name, linux.O_CREAT|linux.O_RDWR|linux.O_TRUNC)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := &benchFile{task: task, fd: fd}
	if err := f.fill(); err != nil {
		f.close()
		return nil, err
	}
	return f, nil
}

func (f *benchFile) fill() error {
	bufs, err := mmapTaskAnonPages(f.task, benchMaxQD*benchIOSize/uint64(hostarch.PageSize))
	if err != nil {
		return err
	}
	f.bufs = bufs
	data := make([]byte, benchMaxQD*benchIOSize)
	for i := range data {
		data[i] = byte(i)
	}
	if _, err := f.task.CopyOutBytes(bufs, data); err != nil {
		return err
	}
	for i := range benchMaxQD {
		if err := f.transfer(Pwrite64, i); err != nil {
			return err
		}
	}
	return nil
}

func (f *benchFile) close() {
	unmapTaskPages(f.task, f.bufs, benchMaxQD*benchIOSize)
	closeTaskFD(f.task, f.fd)
}

func (f *benchFile) buf(i int) hostarch.Addr {
	return f.bufs + hostarch.Addr(i*benchIOSize)
}

// transfer runs Pread64 or Pwrite64 on block i and buffer i.
func (f *benchFile) transfer(fn kernel.SyscallFn, i int) error {
	n, _, err := fn(f.task, 0, arch.SyscallArguments{
		{Value: uintptr(f.fd)}, {Value: uintptr(f.buf(i))}, {Value: benchIOSize}, {Value: uintptr(i * benchIOSize)},
	})
	if err != nil {
		return fmt.Errorf("transfer block %d: %w", i, err)
	}
	if n != benchIOSize {
		return fmt.Errorf("transfer block %d = %d bytes, want %d", i, n, benchIOSize)
	}
	return nil
}

// benchPair is a pair of descriptors for a round trip: the benchmark writes to
// wfd and reads the same bytes back from rfd.
type benchPair struct {
	task     *kernel.Task
	rfd, wfd int32
	size     uint32
	wbuf     hostarch.Addr
	rbuf     hostarch.Addr
}

// newBenchPair creates the descriptors and the buffer page of a "pipe" or
// "eventfd" pair. On an error it releases everything that it acquired.
func newBenchPair(task *kernel.Task, scratch hostarch.Addr, kind string) (*benchPair, error) {
	p := &benchPair{task: task, rfd: -1, wfd: -1}
	if err := p.setup(scratch, kind); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (p *benchPair) setup(scratch hostarch.Addr, kind string) error {
	page, err := mmapTaskAnonPages(p.task, 1)
	if err != nil {
		return err
	}
	p.wbuf, p.rbuf = page, page+2048
	switch kind {
	case "pipe":
		p.size = 64
		p.rfd, p.wfd, err = makeFileOpsPipeFDs(p.task, scratch)
	case "eventfd":
		p.size = 8
		var fd uintptr
		if fd, _, err = Eventfd2(p.task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}}); err == nil {
			p.rfd, p.wfd = int32(fd), int32(fd)
		}
	default:
		err = fmt.Errorf("unknown pair kind %q", kind)
	}
	if err != nil {
		return err
	}
	// The value 1 is also a valid eventfd increment.
	msg := make([]byte, p.size)
	hostarch.ByteOrder.PutUint64(msg, 1)
	_, err = p.task.CopyOutBytes(p.wbuf, msg)
	return err
}

func (p *benchPair) close() {
	closeTaskFD(p.task, p.rfd)
	if p.wfd != p.rfd {
		closeTaskFD(p.task, p.wfd)
	}
	unmapTaskPages(p.task, p.wbuf, uint64(hostarch.PageSize))
}

// roundTrip writes the message and reads it back with two system calls.
func (p *benchPair) roundTrip() error {
	n, _, err := Write(p.task, 0, arch.SyscallArguments{{Value: uintptr(p.wfd)}, {Value: uintptr(p.wbuf)}, {Value: uintptr(p.size)}})
	if err != nil || n != uintptr(p.size) {
		return fmt.Errorf("write = (%d, %w), want %d", n, err, p.size)
	}
	n, _, err = Read(p.task, 0, arch.SyscallArguments{{Value: uintptr(p.rfd)}, {Value: uintptr(p.rbuf)}, {Value: uintptr(p.size)}})
	if err != nil || n != uintptr(p.size) {
		return fmt.Errorf("read = (%d, %w), want %d", n, err, p.size)
	}
	return nil
}
