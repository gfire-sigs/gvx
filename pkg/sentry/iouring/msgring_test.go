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
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

func TestMsgRingBidirectionalConcurrentNoDeadlock(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-msg-bidir")

	paramsA := linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: 32}
	fdA, err := New(ctx, 16, &paramsA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	defer fdA.DecRef(ctx)
	ringA, ok := FromFile(fdA)
	if !ok {
		t.Fatalf("FromFile(A) failed")
	}
	viewA := mapGuestRingView(t, ctx, fdA, paramsA)

	paramsB := linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: 32}
	fdB, err := New(ctx, 16, &paramsB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	defer fdB.DecRef(ctx)
	ringB, ok := FromFile(fdB)
	if !ok {
		t.Fatalf("FromFile(B) failed")
	}
	viewB := mapGuestRingView(t, ctx, fdB, paramsB)

	const count = 200
	errCh := make(chan error, 4)
	var wg sync.WaitGroup

	// Two senders posting concurrently in opposite directions while two
	// consumers drain CQs and overflow queues.
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := range count {
			if err := DeliverMsgData(ctx, ringB, uint64(0x1000+i), int32(i), uint32(i&0xff)); err != nil {
				errCh <- fmt.Errorf("A->B[%d]: %w", i, err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range count {
			if err := DeliverMsgData(ctx, ringA, uint64(0x2000+i), int32(i*3), uint32((i+7)&0xff)); err != nil {
				errCh <- fmt.Errorf("B->A[%d]: %w", i, err)
				return
			}
		}
	}()

	drain := func(name string, r *Ring, v *guestRingView, baseUD uint64, resMul int32, flagOff int) {
		defer wg.Done()
		var head uint32
		deadline := time.Now().Add(10 * time.Second)
		for got := 0; got < count; {
			tail := v.loadWord(v.params.CqOff.Tail)
			for head != tail && got < count {
				cqe := v.readCQE(head & (v.params.CqEntries - 1))
				wantUD := baseUD + uint64(got)
				wantRes := int32(got) * resMul
				wantFlags := uint32((got + flagOff) & 0xff)
				if cqe.UserData != wantUD || cqe.Res != wantRes || cqe.Flags != wantFlags {
					errCh <- fmt.Errorf("%s cqe[%d] = %+v, want {UD=%#x Res=%d Flags=%#x}", name, got, cqe, wantUD, wantRes, wantFlags)
					return
				}
				head++
				got++
			}
			v.storeWord(v.params.CqOff.Head, head)
			// Flush overflowed messages into freed CQ slots.
			r.mu.Lock()
			flushed := r.flushOverflowLocked()
			r.mu.Unlock()
			r.registry.releaseInflight(flushed)
			if got < count {
				if time.Now().After(deadline) {
					errCh <- fmt.Errorf("%s timed out after %d/%d CQEs", name, got, count)
					return
				}
				time.Sleep(time.Millisecond)
			}
		}
	}

	go drain("ringB", ringB, viewB, 0x1000, 1, 0)
	go drain("ringA", ringA, viewA, 0x2000, 3, 7)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("bidirectional MSG_RING deadlocked or timed out")
	}
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := ringA.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount after bidirectional drain = %d, want 0", got)
	}
}

func TestMsgRingOverflowAndMaxInflightCap(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-msg-overflow")
	lim := DefaultLimits()
	lim.MaxInflight = 8
	if err := SetLimits(k, lim); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	params := linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: 4}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, ok := FromFile(fd)
	if !ok {
		t.Fatalf("FromFile failed")
	}
	view := mapGuestRingView(t, ctx, fd, params)

	// First 4 go directly into CQ; next 4 enter overflow queue.
	for i := range 8 {
		if err := DeliverMsgData(ctx, r, uint64(100+i), int32(i), 0); err != nil {
			t.Fatalf("DeliverMsgData(%d): %v", i, err)
		}
	}
	// Overflow flag must be visible and 4 overflow entries must occupy inflight slots.
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW == 0 {
		t.Fatalf("sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW set", flags)
	}
	if got := r.registry.inflightCount(); got != 4 {
		t.Fatalf("inflightCount = %d, want 4", got)
	}

	// Fill remaining 4 inflight capacity (4 CQ slots released inflight immediately,
	// 4 overflow hold 4 of MaxInflight=8; sending 4 more reaches 8/8).
	for i := 8; i < 12; i++ {
		if err := DeliverMsgData(ctx, r, uint64(100+i), int32(i), 0); err != nil {
			t.Fatalf("DeliverMsgData(%d): %v", i, err)
		}
	}
	// 13th message exceeds sandbox MaxInflight=8 and must fail with EOVERFLOW.
	if err := DeliverMsgData(ctx, r, 999, 999, 0); !linuxerr.Equals(linuxerr.EOVERFLOW, err) {
		t.Fatalf("DeliverMsgData at cap err = %v, want EOVERFLOW", err)
	}

	// Drain all 12 messages in strict FIFO order.
	var head uint32
	for want := range 12 {
		tail := view.loadWord(params.CqOff.Tail)
		if head == tail {
			r.mu.Lock()
			flushed := r.flushOverflowLocked()
			r.mu.Unlock()
			r.registry.releaseInflight(flushed)
			tail = view.loadWord(params.CqOff.Tail)
		}
		if head == tail {
			t.Fatalf("no CQE available at index %d", want)
		}
		cqe := view.readCQE(head & (params.CqEntries - 1))
		if cqe.UserData != uint64(100+want) || cqe.Res != int32(want) {
			t.Fatalf("cqe[%d] = %+v, want UserData=%d Res=%d", want, cqe, 100+want, want)
		}
		head++
		view.storeWord(params.CqOff.Head, head)
	}
	r.mu.Lock()
	flushed := r.flushOverflowLocked()
	r.mu.Unlock()
	r.registry.releaseInflight(flushed)

	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
		t.Fatalf("sq.flags = %#x after drain, want IORING_SQ_CQ_OVERFLOW cleared", flags)
	}
	if got := r.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount = %d, want 0", got)
	}
}

func TestMsgRingTargetCloseDuringSend(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-msg-close-race")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_CQSIZE, CqEntries: 8}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, ok := FromFile(fd)
	if !ok {
		t.Fatalf("FromFile failed")
	}
	reg := r.registry

	const workers = 6
	var started sync.WaitGroup
	var wg sync.WaitGroup
	var badErr atomic.Value
	started.Add(workers)
	wg.Add(workers)

	for w := range workers {
		go func(id int) {
			defer wg.Done()
			// Hold a real file reference only if still open, matching Submit's
			// target fd pinning contract.
			started.Done()
			for i := range 200 {
				if !fd.TryIncRef() {
					return
				}
				err := DeliverMsgData(ctx, r, uint64(id*1000+i), int32(i), 0)
				fd.DecRef(ctx)
				if err != nil && !linuxerr.Equals(linuxerr.EBADFD, err) {
					badErr.Store(err)
					return
				}
			}
		}(w)
	}

	started.Wait()
	// Close the target ring concurrently with active senders.
	fd.DecRef(ctx)
	wg.Wait()

	if v := badErr.Load(); v != nil {
		t.Fatalf("unexpected DeliverMsgData error during close: %v", v)
	}
	if got := reg.inflightCount(); got != 0 {
		t.Fatalf("inflightCount after target close = %d, want 0", got)
	}
}

func TestMsgRingDeferTaskrunDelivery(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-msg-defer")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, ok := FromFile(fd)
	if !ok {
		t.Fatalf("FromFile failed")
	}
	view := mapGuestRingView(t, ctx, fd, params)

	for i := range 3 {
		if err := DeliverMsgData(ctx, r, uint64(700+i), int32(i+10), uint32(i+1)); err != nil {
			t.Fatalf("DeliverMsgData(%d): %v", i, err)
		}
	}

	// Before the issuer drains deferred task work, CQ stays empty and
	// IORING_SQ_TASKRUN is advertised.
	if tail := view.loadWord(params.CqOff.Tail); tail != 0 {
		t.Fatalf("cq.tail before drain = %d, want 0", tail)
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_TASKRUN == 0 {
		t.Fatalf("sq.flags = %#x, want IORING_SQ_TASKRUN set", flags)
	}

	r.drainDeferredMsgs(ctx)

	if tail := view.loadWord(params.CqOff.Tail); tail != 3 {
		t.Fatalf("cq.tail after drain = %d, want 3", tail)
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_TASKRUN != 0 {
		t.Fatalf("sq.flags after drain = %#x, want IORING_SQ_TASKRUN cleared", flags)
	}
	for i := range uint32(3) {
		cqe := view.readCQE(i)
		if cqe.UserData != uint64(700+i) || cqe.Res != int32(i+10) || cqe.Flags != i+1 {
			t.Fatalf("cqe[%d] = %+v, want {UD=%d Res=%d Flags=%d}", i, cqe, 700+i, i+10, i+1)
		}
	}
	if got := r.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount = %d, want 0", got)
	}
}

func TestMsgRingDisabledSelfAndCycleRejection(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-msg-disabled")

	paramsA := linux.IOUringParams{}
	fdA, err := New(ctx, 4, &paramsA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	defer fdA.DecRef(ctx)
	ringA, _ := FromFile(fdA)

	paramsB := linux.IOUringParams{Flags: linux.IORING_SETUP_R_DISABLED}
	fdB, err := New(ctx, 4, &paramsB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	defer fdB.DecRef(ctx)
	ringB, _ := FromFile(fdB)

	if err := DeliverMsgData(ctx, ringB, 1, 2, 0); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("DeliverMsgData(disabled) err = %v, want EBADFD", err)
	}
	if _, _, err := SendMsgFD(ctx, ringA, ringB, nil, false, 0, 1, 1, false); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("SendMsgFD(disabled) err = %v, want EBADFD", err)
	}
	if _, _, err := SendMsgFD(ctx, ringA, ringA, nil, false, 0, 1, 1, false); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SendMsgFD(self) err = %v, want EINVAL", err)
	}

	// Installing a ring file into a fixed-file table must fail with EBADF to
	// prevent reference cycles.
	if _, err := ringA.InstallDirectFile(ctx, fdB, linux.IORING_FILE_INDEX_ALLOC); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Fatalf("InstallDirectFile(ring fd) err = %v, want EBADF", err)
	}
}
