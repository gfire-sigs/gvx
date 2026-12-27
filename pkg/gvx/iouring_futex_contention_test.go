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

package gvx

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

const (
	ckptSysIOUringEnter = 426

	futexSharedU32  = linux.FUTEX2_SIZE_U32
	futexPrivateU32 = linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE
)

// receiveWithin receives from ch, or reports false after d. A closed channel
// counts as a value.
func receiveWithin[T any](ch <-chan T, d time.Duration) (T, bool) {
	select {
	case v := <-ch:
		return v, true
	case <-time.After(d):
		var zero T
		return zero, false
	}
}

// blockingFaultMappable models host-backed shared memory whose page fault
// blocks in a non-interruptible host call: Translate signals started and
// returns EFAULT only after release closes. mm calls Translate with the
// MemoryManager locks held, from whichever goroutine touches the page.
type blockingFaultMappable struct {
	startOnce   sync.Once
	started     chan struct{}
	releaseOnce sync.Once
	released    chan struct{}
}

func newBlockingFault(t *testing.T) *blockingFaultMappable {
	m := &blockingFaultMappable{started: make(chan struct{}), released: make(chan struct{})}
	t.Cleanup(m.release)
	return m
}

func (m *blockingFaultMappable) release() {
	m.releaseOnce.Do(func() { close(m.released) })
}

func (m *blockingFaultMappable) waitStarted(t *testing.T) {
	t.Helper()
	if _, ok := receiveWithin(m.started, 5*time.Second); !ok {
		t.Fatal("no request faulted on the blocking page")
	}
}

// mmap maps one page of m in task.
func (m *blockingFaultMappable) mmap(task *kernel.Task) (hostarch.Addr, error) {
	return task.MemoryManager().MMap(task, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		Mappable: m,
	})
}

func (*blockingFaultMappable) AddMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (*blockingFaultMappable) RemoveMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

func (*blockingFaultMappable) CopyMapping(gvcontext.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (m *blockingFaultMappable) Translate(gvcontext.Context, memmap.MappableRange, memmap.MappableRange, hostarch.AccessType) ([]memmap.Translation, error) {
	m.startOnce.Do(func() { close(m.started) })
	<-m.released
	return nil, linuxerr.EFAULT
}

func (*blockingFaultMappable) MayUseHugepages() bool { return false }

func (*blockingFaultMappable) InvalidateUnsavable(gvcontext.Context) error { return nil }

// mmapSharedFutex maps a zeroed MAP_SHARED anonymous page in task, so a waiter
// on it sits in the shared futex bucket.
func mmapSharedFutex(task *kernel.Task) (hostarch.Addr, error) {
	shm, err := tmpfs.NewZeroFile(task, task.Credentials(), task.Kernel().ShmMount(), uint64(hostarch.PageSize))
	if err != nil {
		return 0, err
	}
	defer shm.DecRef(task)
	opts := memmap.MMapOpts{Length: uint64(hostarch.PageSize), Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess}
	if err := shm.ConfigureMMap(task, &opts); err != nil {
		return 0, err
	}
	return task.MemoryManager().MMap(task, opts)
}

// ckptSQE is an SQE with the union fields that linux.IOUringSqe does not
// name.
type ckptSQE struct {
	linux.IOUringSqe

	opFlags   uint32
	fileIndex uint32
	addr3     uint64
}

func ckptFutexSQE(opcode uint8, flags int32, addr hostarch.Addr, val, userData uint64) ckptSQE {
	return ckptSQE{
		Opcode: opcode, Fd: flags, AddrOrSpliceOff: uint64(addr), OffOrAddrOrCmdOp: val, UserData: userData,
		addr3: linux.FUTEX_BITSET_MATCH_ANY,
	}
}

func ckptNopSQE(userData uint64) ckptSQE {
	return ckptSQE{Opcode: linux.IORING_OP_NOP, UserData: userData}
}

func ckptCancelSQE(target, userData uint64) ckptSQE {
	return ckptSQE{Opcode: linux.IORING_OP_ASYNC_CANCEL, AddrOrSpliceOff: target, UserData: userData}
}

// linked returns sqe with IOSQE_IO_LINK.
func (sqe ckptSQE) linked() ckptSQE {
	sqe.Flags |= linux.IOSQE_IO_LINK
	return sqe
}

// waitOpRing is a ring of the process owner.
type waitOpRing struct {
	owner     *ckptTaskHarness
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

// newWaitOpRing creates a ring on the task of owner. It uses the start of the
// scratch memory of owner only during the call.
func newWaitOpRing(task *kernel.Task, owner *ckptTaskHarness, flags uint32) (*waitOpRing, error) {
	r := &waitOpRing{owner: owner}
	var err error
	r.ringFD, r.params, r.ringsAddr, r.sqesAddr, err = ckptSetupRing(task, owner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|flags)
	return r, err
}

// submit writes sqes and enters the ring once.
func (r *waitOpRing) submit(task *kernel.Task, sqes ...ckptSQE) error {
	for _, sqe := range sqes {
		var buf [64]byte
		sqe.MarshalBytes(buf[:])
		hostarch.ByteOrder.PutUint32(buf[28:32], sqe.opFlags)
		hostarch.ByteOrder.PutUint32(buf[44:48], sqe.fileIndex)
		hostarch.ByteOrder.PutUint64(buf[48:56], sqe.addr3)
		slot := r.sqTail & (r.params.SqEntries - 1)
		if _, err := task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, buf[:]); err != nil {
			return err
		}
		r.sqTail++
	}
	if err := ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	flags := uintptr(0)
	if r.params.Flags&linux.IORING_SETUP_SQPOLL != 0 {
		flags = linux.IORING_ENTER_SQ_WAKEUP
	}
	n, err := ckptInvokeSyscall(task, ckptSysIOUringEnter, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(len(sqes))}, {}, {Value: flags},
	})
	if err != nil {
		return fmt.Errorf("io_uring_enter: %w", err)
	}
	if n != uintptr(len(sqes)) {
		return fmt.Errorf("io_uring_enter submitted %d SQEs, want %d", n, len(sqes))
	}
	return nil
}

// peekCQEs reads up to want CQEs within 5 s. It never blocks the task in
// io_uring_enter.
func (r *waitOpRing) peekCQEs(t *testing.T, want int) []linux.IOUringCqe {
	t.Helper()
	var out []linux.IOUringCqe
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		r.owner.run(t, func(task *kernel.Task) error {
			cqes, err := r.popCQEs(task, want-len(out))
			out = append(out, cqes...)
			return err
		})
		if len(out) >= want || time.Now().After(deadline) {
			return out
		}
	}
}

// popCQEs reads at most limit visible CQEs and advances the CQ head.
func (r *waitOpRing) popCQEs(task *kernel.Task, limit int) ([]linux.IOUringCqe, error) {
	tail, err := ckptGetU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail))
	if err != nil {
		return nil, err
	}
	var out []linux.IOUringCqe
	for r.cqHead != tail && len(out) < limit {
		slot := r.cqHead & (r.params.CqEntries - 1)
		var cqe linux.IOUringCqe
		if _, err := cqe.CopyIn(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
			return out, err
		}
		out = append(out, cqe)
		r.cqHead++
	}
	return out, ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead)
}

// expectCQEs waits for the CQEs of want in this order.
func (r *waitOpRing) expectCQEs(t *testing.T, what string, want ...linux.IOUringCqe) {
	t.Helper()
	if got := r.peekCQEs(t, len(want)); !slices.Equal(got, want) {
		t.Fatalf("%s: CQEs = %+v, want %+v", what, got, want)
	}
}

// unmap drops both ring mappings, so a close of the descriptor drops the last
// reference.
func (r *waitOpRing) unmap(task *kernel.Task) error {
	for _, addr := range []hostarch.Addr{r.ringsAddr, r.sqesAddr} {
		if err := task.MemoryManager().MUnmap(task, addr, uint64(hostarch.PageSize)); err != nil {
			return err
		}
	}
	return nil
}

func ckptCQE(userData uint64, res int32) linux.IOUringCqe {
	return linux.IOUringCqe{UserData: userData, Res: res}
}

func ckptErrno(err error) int32 {
	return -int32(kernel.ExtractErrno(err, -1))
}

// holdSharedFutexBucket makes the SQPOLL poller of a new process hold the
// shared futex bucket mutex: its FUTEX_WAIT runs WaitPrepare on a page whose
// fault blocks until the returned mappable is released.
func holdSharedFutexBucket(t *testing.T, h *ckptTaskHarness) *blockingFaultMappable {
	t.Helper()
	fault := newBlockingFault(t)
	blocker := spawnCkptPeerTask(t, h)
	blocker.run(t, func(task *kernel.Task) error {
		addr, err := fault.mmap(task)
		if err != nil {
			return err
		}
		r, err := newWaitOpRing(task, blocker, linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		return r.submit(task, ckptFutexSQE(linux.IORING_OP_FUTEX_WAIT, futexSharedU32, addr, 0, 0x8901))
	})
	fault.waitStarted(t)
	return fault
}

// waitIOUringStats waits until ok accepts the statistics of the sandbox of h.
func waitIOUringStats(t *testing.T, h *ckptTaskHarness, what string, ok func(iouring.Stats) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(h.k)
		if ok(st) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: stats = %+v", what, st)
		}
		time.Sleep(time.Millisecond)
	}
}

func waitIOUringInflight(t *testing.T, h *ckptTaskHarness, what string, want uint64) {
	t.Helper()
	waitIOUringStats(t, h, what, func(st iouring.Stats) bool { return uint64(st.Inflight) == want })
}

// pauseDuringFault verifies that Kernel.Pause returns while fault blocks, and
// runs paused before it resumes the kernel.
func pauseDuringFault(t *testing.T, h *ckptTaskHarness, fault *blockingFaultMappable, paused func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		h.k.Pause()
		close(done)
	}()
	select {
	case <-done:
		defer h.k.Unpause()
		if paused != nil {
			paused()
		}
	case <-time.After(5 * time.Second):
		fault.release()
		<-done
		h.k.Unpause()
		t.Fatal("Kernel.Pause blocked behind the futex watcher")
	}
}

// quiesceOnce runs both quiesce phases on the paused kernel of h and resumes
// the rings.
func quiesceOnce(h *ckptTaskHarness, timeout time.Duration) error {
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, timeout); err != nil {
		return err
	}
	if err := iouring.QuiesceForSave(context.Background(), h.k, timeout); err != nil {
		return err
	}
	iouring.ResumeAfterSave(h.k)
	return nil
}
