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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/waiter"
)

func sqeWithSpliceFD(sqe linux.IOUringSqe, spliceFD int32) linux.IOUringSqe {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	v := uint32(spliceFD)
	buf[44] = byte(v)
	buf[45] = byte(v >> 8)
	buf[46] = byte(v >> 16)
	buf[47] = byte(v >> 24)
	var out linux.IOUringSqe
	out.UnmarshalBytes(buf[:])
	return out
}

func TestParsePollEventsRules(t *testing.T) {
	cases := []struct {
		name      string
		raw       uint32
		lenFlags  uint32
		wantMask  waiter.EventMask
		wantMulti bool
		wantET    bool
		wantExcl  bool
	}{
		{
			name:      "oneshot default",
			raw:       linux.POLLIN,
			lenFlags:  0,
			wantMask:  waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			wantMulti: false,
			wantET:    true,
			wantExcl:  false,
		},
		{
			name:      "multishot default edge",
			raw:       linux.POLLIN | linux.POLLRDNORM,
			lenFlags:  linux.IORING_POLL_ADD_MULTI,
			wantMask:  waiter.ReadableEvents | waiter.EventErr | waiter.EventHUp,
			wantMulti: true,
			wantET:    true,
			wantExcl:  false,
		},
		{
			name:      "multishot overridden by 32-bit EPOLLONESHOT",
			raw:       linux.POLLIN | linux.EPOLLONESHOT,
			lenFlags:  linux.IORING_POLL_ADD_MULTI,
			wantMask:  waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			wantMulti: false,
			wantET:    true,
			wantExcl:  false,
		},
		{
			name:      "level multishot clears EPOLLET",
			raw:       linux.POLLIN,
			lenFlags:  linux.IORING_POLL_ADD_MULTI | linux.IORING_POLL_ADD_LEVEL,
			wantMask:  waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			wantMulti: true,
			wantET:    false,
			wantExcl:  false,
		},
		{
			name:      "level with explicit EPOLLET stays edge",
			raw:       linux.POLLIN | linux.EPOLLET,
			lenFlags:  linux.IORING_POLL_ADD_MULTI | linux.IORING_POLL_ADD_LEVEL,
			wantMask:  waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			wantMulti: true,
			wantET:    true,
			wantExcl:  false,
		},
		{
			name:      "EPOLLEXCLUSIVE tracked and stripped from poll mask",
			raw:       linux.POLLIN | linux.EPOLLEXCLUSIVE,
			lenFlags:  0,
			wantMask:  waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			wantMulti: false,
			wantET:    true,
			wantExcl:  true,
		},
		{
			name:      "POLLRDHUP preserved",
			raw:       linux.POLLRDHUP,
			lenFlags:  0,
			wantMask:  waiter.EventRdHUp | waiter.EventErr | waiter.EventHUp,
			wantMulti: false,
			wantET:    true,
			wantExcl:  false,
		},
		{
			name:      "zero events still monitors ERR and HUP",
			raw:       0,
			lenFlags:  0,
			wantMask:  waiter.EventErr | waiter.EventHUp,
			wantMulti: false,
			wantET:    true,
			wantExcl:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parsePollEvents(tc.raw, tc.lenFlags)
			if got.pollMask != tc.wantMask {
				t.Errorf("pollMask = %#x, want %#x", got.pollMask, tc.wantMask)
			}
			if got.multishot != tc.wantMulti {
				t.Errorf("multishot = %v, want %v", got.multishot, tc.wantMulti)
			}
			if got.edgeTriggered != tc.wantET {
				t.Errorf("edgeTriggered = %v, want %v", got.edgeTriggered, tc.wantET)
			}
			if got.exclusive != tc.wantExcl {
				t.Errorf("exclusive = %v, want %v", got.exclusive, tc.wantExcl)
			}
			if got.pollMask.ToLinux()&linux.EP_PRIVATE_BITS != 0 {
				t.Errorf("pollMask.ToLinux() leaked private epoll bits: %#x", got.pollMask.ToLinux())
			}
		})
	}
}

func TestPollPrepRejectsInvalidSQEFields(t *testing.T) {
	addCases := []struct {
		name string
		sqe  linux.IOUringSqe
	}{
		{
			name: "poll_add nonzero buf_index",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, BufIndexOrGroup: 1},
		},
		{
			name: "poll_add nonzero splice_fd",
			sqe:  sqeWithSpliceFD(linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD}, 1),
		},
		{
			name: "poll_add unknown len flag",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Len: 1 << 4},
		},
		{
			name: "poll_add update flag rejected in add",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Len: linux.IORING_POLL_UPDATE_EVENTS},
		},
		{
			name: "poll_add multi with cqe_skip_success",
			sqe: linux.IOUringSqe{
				Opcode: linux.IORING_OP_POLL_ADD,
				Flags:  linux.IOSQE_CQE_SKIP_SUCCESS,
				Len:    linux.IORING_POLL_ADD_MULTI,
			},
		},
	}
	for _, tc := range addCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &Request{SQE: tc.sqe}
			if err := prepPollAdd(nil, &req.SQE, req); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("prepPollAdd err = %v, want EINVAL", err)
			}
		})
	}

	remCases := []struct {
		name string
		sqe  linux.IOUringSqe
	}{
		{
			name: "poll_remove nonzero buf_index",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE, BufIndexOrGroup: 1},
		},
		{
			name: "poll_remove nonzero splice_fd",
			sqe:  sqeWithSpliceFD(linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE}, 1),
		},
		{
			name: "poll_remove unknown len flag",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE, Len: 1 << 5},
		},
		{
			name: "poll_remove multi without update_events",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE, Len: linux.IORING_POLL_ADD_MULTI},
		},
		{
			name: "poll_remove level without update_events",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE, Len: linux.IORING_POLL_ADD_LEVEL},
		},
		{
			name: "poll_remove nonzero off without update_user_data",
			sqe:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE, OffOrAddrOrCmdOp: 99},
		},
		{
			name: "poll_remove nonzero events without update_events",
			sqe:  sqeWithOpFlags(linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE}, linux.POLLIN),
		},
	}
	for _, tc := range remCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &Request{SQE: tc.sqe}
			if err := prepPollRemove(nil, &req.SQE, req); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("prepPollRemove err = %v, want EINVAL", err)
			}
		})
	}
}

func TestPollRingWeakRefReleaseNotifiesHUp(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-ring-weak-ref")

	var pA, pB linux.IOUringParams
	fdA, err := New(ctx, 8, &pA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	defer fdA.DecRef(ctx)
	fdB, err := New(ctx, 8, &pB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	ringB, ok := FromFile(fdB)
	if !ok {
		t.Fatal("FromFile(B) returned false")
	}

	entry, ch := waiter.NewChannelEntry(waiter.EventIn | waiter.EventErr | waiter.EventHUp)
	if err := ringB.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer ringB.EventUnregister(&entry)

	if ready, closed := ringB.pollReadiness(waiter.EventIn | waiter.EventErr | waiter.EventHUp); ready != 0 || closed {
		t.Fatalf("initial pollReadiness = (%#x, %v), want (0, false)", ready, closed)
	}

	// Closing ring B drops its last VFS reference and triggers Release.
	fdB.DecRef(ctx)
	select {
	case <-ch:
	default:
		t.Fatal("ringB.Release did not notify EventHUp on registered waiter")
	}

	ready, closed := ringB.pollReadiness(waiter.EventIn | waiter.EventErr | waiter.EventHUp)
	if !closed || ready != waiter.EventHUp {
		t.Fatalf("post-Release pollReadiness = (%#x, %v), want (%#x, true)", ready, closed, waiter.EventHUp)
	}
}

func TestPollMultishotTerminatesOnCQOverflow(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-poll-mshot-overflow")

	var params linux.IOUringParams
	params.Flags = linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY
	params.CqEntries = 4
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	efdFile, err := eventfd.New(ctx, k.VFS(), 1, false, 0)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	defer efdFile.DecRef(ctx)

	// Fill all 4 CQ slots with NOPs so the CQ ring is full.
	for i := range uint32(4) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i + 1)})
	}
	view.storeWord(params.SqOff.Tail, 4)
	if n, err := ring.submitWithContext(ctx, 4); err != nil || n != 4 {
		t.Fatalf("submit 4 NOPs = (%d, %v), want (4, nil)", n, err)
	}

	// Simulate an armed multishot POLL_ADD waking up while CQ is full.
	if err := ring.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	efdFile.IncRef()
	req := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: 0xfeed},
		ring: ring,
		file: efdFile,
		args: &pollArgs{
			rawEvents:     linux.POLLIN,
			pollMask:      waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			multishot:     true,
			edgeTriggered: true,
			armed:         true,
		},
	}
	req.state.Store(reqIssuing)
	if !ring.registerInflight(req) {
		t.Fatal("registerInflight returned false")
	}

	ic := &IssueContext{Ctx: ctx, Ring: ring}
	res := issuePollAdd(ic, req)
	if req.state.Load() != reqIssuing {
		t.Fatalf("state after full-CQ multishot = %d, want reqIssuing for finalization", req.state.Load())
	}
	if res.Err != nil || res.Res&linux.POLLIN == 0 {
		t.Fatalf("issuePollAdd result = %+v, want POLLIN without error", res)
	}
	req.finishFromIssuing(ctx, res, true)

	// Drain the 4 NOP CQEs, flush overflow, and verify the final multishot CQE
	// has no IORING_CQE_F_MORE bit.
	view.storeWord(params.CqOff.Head, 4)
	if flushed := ring.FlushOverflow(ctx); flushed != 1 {
		t.Fatalf("FlushOverflow = %d, want 1", flushed)
	}
	cqe := view.readCQE(4 & (params.CqEntries - 1))
	if cqe.UserData != 0xfeed {
		t.Fatalf("cqe.UserData = %#x, want 0xfeed", cqe.UserData)
	}
	if cqe.Res&linux.POLLIN == 0 {
		t.Fatalf("cqe.Res = %#x, want POLLIN set", cqe.Res)
	}
	if cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
		t.Fatalf("cqe.Flags = %#x, want IORING_CQE_F_MORE cleared on overflow termination", cqe.Flags)
	}
	if got := ring.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount = %d, want 0", got)
	}
}

func TestPollConcurrencySingleWinnerAndNoCQEAfterFinal(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-poll-race")

	var params linux.IOUringParams
	params.Flags = linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY
	params.CqEntries = 32
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	efdFile, err := eventfd.New(ctx, k.VFS(), 1, false, 0)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	defer efdFile.DecRef(ctx)

	// Race multishot wake, POLL_REMOVE (remove), POLL_REMOVE (update), and
	// req.cancel on a single multishot request. Exactly one final CQE without
	// F_MORE must appear, and no CQE may appear after it.
	var seq uint32
	const trials = 4
	for i := range trials {
		ud := uint64(0x2000 + i*10)
		newUD := ud + 1
		if err := ring.registry.tryReserveInflight(); err != nil {
			t.Fatalf("trial %d: tryReserveInflight: %v", i, err)
		}
		efdFile.IncRef()
		pa := &pollArgs{
			rawEvents:     linux.POLLIN,
			pollMask:      waiter.EventIn | waiter.EventErr | waiter.EventHUp,
			multishot:     true,
			edgeTriggered: true,
			armed:         true,
		}
		req := &Request{
			SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: ud},
			ring: ring,
			file: efdFile,
			args: pa,
		}
		req.ownerTaskCtx = newTaskCtx(nil, ring.registry)
		if err := req.registerGatedWaiter(efdFile, pa.pollMask); err != nil {
			t.Fatalf("trial %d: registerGatedWaiter: %v", i, err)
		}
		req.state.Store(reqArmed)
		if !ring.registerInflight(req) {
			t.Fatalf("trial %d: registerInflight returned false", i)
		}

		start := make(chan struct{})
		var wakeWon atomic.Int32
		var wg sync.WaitGroup
		wg.Add(4)

		// Goroutine 1: wake and deliver one multishot readiness probe.
		go func() {
			defer wg.Done()
			<-start
			if req.tryClaimArmedForUpdate() {
				wakeWon.Add(1)
				res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: ring}, req)
				if !res.Parked {
					req.finishFromIssuing(ctx, res, true)
				}
			}
		}()

		// Goroutine 2: POLL_REMOVE update user_data.
		go func() {
			defer wg.Done()
			<-start
			updReq := &Request{
				ring: ring,
				args: &pollRemoveArgs{
					oldUserData:    ud,
					newUserData:    newUD,
					updateUserData: true,
				},
			}
			_ = issuePollRemove(&IssueContext{Ctx: ctx, Ring: ring}, updReq)
		}()

		// Goroutine 3: POLL_REMOVE remove (try old and new user_data).
		go func() {
			defer wg.Done()
			<-start
			for _, targetUD := range []uint64{ud, newUD} {
				remReq := &Request{
					ring: ring,
					args: &pollRemoveArgs{oldUserData: targetUD},
				}
				res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: ring}, remReq)
				if res.Err == nil {
					break
				}
			}
		}()

		// Goroutine 4: direct cancel (Ring.Release / task exit path).
		go func() {
			defer wg.Done()
			<-start
			req.cancel(ctx)
		}()

		close(start)
		wg.Wait()

		// Ensure the request finishes if update or wake re-armed it before cancel.
		req.cancel(ctx)
		ring.inflightWG.Wait()

		tail := view.loadWord(params.CqOff.Tail)
		if tail <= seq {
			t.Fatalf("trial %d: no CQE posted (seq=%d tail=%d)", i, seq, tail)
		}
		finalCount := 0
		for seq < tail {
			cqe := view.readCQE(seq & (params.CqEntries - 1))
			if cqe.UserData != ud && cqe.UserData != newUD {
				t.Fatalf("trial %d: unexpected UserData %#x (want %#x or %#x)", i, cqe.UserData, ud, newUD)
			}
			if finalCount > 0 {
				t.Fatalf("trial %d: CQE posted after final CQE: %+v", i, cqe)
			}
			if cqe.Flags&linux.IORING_CQE_F_MORE == 0 {
				finalCount++
			}
			seq++
		}
		view.storeWord(params.CqOff.Head, seq)
		if finalCount != 1 {
			t.Fatalf("trial %d: final CQE count = %d, want 1", i, finalCount)
		}
	}

	if got := ring.registry.inflightCount(); got != 0 {
		t.Fatalf("inflightCount = %d, want 0", got)
	}
	fd.DecRef(ctx)
	if got := ring.registry.ringCount(); got != 0 {
		t.Fatalf("ringCount after DecRef = %d, want 0", got)
	}
}

// TestPollReadyMultishotReportsWakeDroppedByQuiesce verifies the CQE of a
// multishot request whose first task work waits across a checkpoint quiesce. The
// quiesce gate drops the wake of a later event without setting req.woken. The
// task work must still report that event, because the request then stays armed
// and gets no second wake.
func TestPollReadyMultishotReportsWakeDroppedByQuiesce(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-poll-ready-quiesce")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)
	efdFile := newTestEventFD(t, ctx, k.VFS())

	spec := parsePollEvents(linux.POLLIN|linux.POLLOUT, linux.IORING_POLL_ADD_MULTI)
	efdFile.IncRef()
	req := &Request{
		SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: 1},
		ring:         r,
		file:         efdFile,
		ownerTaskCtx: newTaskCtx(nil, r.registry),
		desc:         opTable[linux.IORING_OP_POLL_ADD],
	}
	req.SetArgs(&pollArgs{rawEvents: spec.rawEvents, pollMask: spec.pollMask, multishot: true, edgeTriggered: true})
	req.state.Store(reqIssuing)
	req.seqAccounted.Store(1)
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}

	ic := &IssueContext{Ctx: ctx, Ring: r}
	if res := issuePollAdd(ic, req); !res.Parked || ic.WroteToCQ || req.state.Load() != reqQueued {
		t.Fatalf("ready poll = %+v, WroteToCQ = %v, state = %d, want a parked request in reqQueued", res, ic.WroteToCQ, req.state.Load())
	}
	if err := r.registry.beginQuiesceCallbacksUntil(ctx, time.Now().Add(time.Second)); err != nil {
		t.Fatalf("beginQuiesceCallbacksUntil: %v", err)
	}
	if err := efdFile.Impl().(*eventfd.EventFileDescription).Signal(1); err != nil {
		t.Fatalf("Signal: %v", err)
	}
	r.registry.endQuiesceCallbacks()
	if req.woken.Load() != 0 {
		t.Fatal("the quiesce gate let the wake through")
	}

	if !req.tryEnterIssuingFromQueued() {
		t.Fatalf("state = %d, want reqQueued", req.state.Load())
	}
	if res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req); !res.Parked || req.state.Load() != reqArmed {
		t.Fatalf("task work = %+v, state = %d, want an armed request", res, req.state.Load())
	}
	want := linux.IOUringCqe{UserData: 1, Res: linux.POLLIN | linux.POLLOUT, Flags: linux.IORING_CQE_F_MORE}
	if got := waitForCQEs(t, r, view, 1, 2*time.Second)[0]; got != want {
		t.Fatalf("CQE = %+v, want %+v", got, want)
	}
}
