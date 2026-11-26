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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestPollAddSingleOwnerUnderConcurrentUpdate verifies that racing
// issuePollAdd (returning from parkPollRequest) against POLL_UPDATE never lets
// the original issuer see reqIssuing and post a spurious Res=0 CQE.
func TestPollAddSingleOwnerUnderConcurrentUpdate(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-poll-single-owner")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 32, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	g := mapGuestRingView(t, ctx, ringFD, params)

	evFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	defer evFile.DecRef(ctx)

	if err := r.registry.tryReserveFixedFiles(1); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	evFile.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{registered: true, slots: []*rsrcNode{newFileRsrcNode(evFile, 0)}, allocEnd: 1}
	r.tableMu.Unlock()

	for round := range 50 {
		ud := uint64(10000 + round*2)
		newUD := ud + 1
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		node, err := r.getFixedFile(0)
		if err != nil {
			t.Fatalf("getFixedFile: %v", err)
		}
		r.mu.Lock()
		seq, _, _ := r.assignChainSeqsLocked(1, false)
		r.mu.Unlock()
		spec := parsePollEvents(linux.POLLIN, 0)
		req := &Request{
			SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, Flags: linux.IOSQE_FIXED_FILE, Fd: 0, UserData: ud},
			ring:         r,
			desc:         opTable[linux.IORING_OP_POLL_ADD],
			file:         node.file,
			rsrcNode:     node,
			args:         &pollArgs{rawEvents: spec.rawEvents, pollMask: spec.pollMask, edgeTriggered: true},
			submitSeq:    seq,
			ownerTaskCtx: newTaskCtx(nil, r.registry),
		}
		req.seqAccounted.Store(1)
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatalf("registerInflight failed")
		}

		// Race initial issuePollAdd (parking req) against POLL_UPDATE
		// claiming req back into reqIssuing.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			upd := &Request{ring: r}
			upd.SetArgs(&pollRemoveArgs{
				oldUserData:    ud,
				newUserData:    newUD,
				updateUserData: true,
				updateEvents:   true,
				rawEvents:      linux.POLLIN,
				pollMask:       spec.pollMask,
			})
			for range 20 {
				res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, upd)
				if res.Err == nil {
					break
				}
			}
		}()

		ic := &IssueContext{Ctx: ctx, Ring: r}
		res := issuePollAdd(ic, req)
		if !res.Parked {
			req.finishFromIssuing(ctx, res, true)
		}
		wg.Wait()

		// Deterministic ownership check: even if an updater moves req back to
		// reqIssuing right after parkPollRequest, res.Parked is true so the
		// issuer never treats reqIssuing as still owned.
		if !res.Parked {
			t.Fatalf("round %d: issuePollAdd parked req without setting Result.Parked", round)
		}

		// No CQE should have been posted yet (eventfd is silent), and cancelling
		// must produce exactly 1 -ECANCELED CQE (never a spurious Res=0 CQE).
		early := readAllCQEs(t, r, g)
		if len(early) != 0 {
			t.Fatalf("round %d: spurious CQE posted while silent: %+v", round, early)
		}
		if !req.cancel(ctx) {
			t.Fatalf("round %d: cancel returned false (poll already completed spuriously)", round)
		}
		cqes := waitForCQEs(t, r, g, 1, time.Second)
		if cqes[0].Res != -int32(linuxerr.ECANCELED.Errno()) {
			t.Fatalf("round %d: cqe = %+v, want -ECANCELED", round, cqes[0])
		}
	}
}

// TestTimeoutEtimeSuccessPostsEtimeAndKeepsLinkAlive verifies Linux 6.12
// io_uring/timeout.c:io_timeout_fn and liburing test/timeout.c:test_not_failing_links:
// IORING_TIMEOUT_ETIME_SUCCESS posts -ETIME (not 0) and keeps the link alive.
func TestTimeoutEtimeSuccessPostsEtimeAndKeepsLinkAlive(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-etime-success")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, ringFD, params)

	// Build a linked chain: TIMEOUT(ETIME_SUCCESS, 5ms, IO_LINK) linked to NOP.
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve 1: %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve 2: %v", err)
	}
	r.mu.Lock()
	baseSeq, _, _ := r.assignChainSeqsLocked(2, false)
	r.mu.Unlock()

	treq := &Request{
		SQE:       sqeWithOpFlags(linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, Flags: linux.IOSQE_IO_LINK, Len: 1, UserData: 10}, linux.IORING_TIMEOUT_ETIME_SUCCESS),
		ring:      r,
		desc:      opTable[linux.IORING_OP_TIMEOUT],
		submitSeq: baseSeq,
	}
	treq.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(5 * time.Millisecond), Flags: linux.IORING_TIMEOUT_ETIME_SUCCESS})
	treq.state.Store(reqIssuing)
	treq.seqAccounted.Store(1)

	nop := &Request{
		SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 11},
		ring:      r,
		desc:      opTable[linux.IORING_OP_NOP],
		submitSeq: baseSeq + 1,
	}
	nop.state.Store(reqDeferred)
	nop.seqAccounted.Store(1)
	treq.linkNext = nop

	if !r.registerInflight(treq) {
		t.Fatalf("registerInflight failed")
	}
	treq.armTimeout(ctx)

	cqes := waitForCQEs(t, r, g, 2, 2*time.Second)
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	// Linux io_uring/timeout.c:io_timeout_fn posts -ETIME even with ETIME_SUCCESS;
	// liburing test/timeout.c:test_not_failing_links asserts the linked NOP gets 0.
	if seen[10] != -int32(linuxerr.ETIME.Errno()) {
		t.Fatalf("TIMEOUT(ETIME_SUCCESS) Res = %d, want %d (-ETIME)", seen[10], -int32(linuxerr.ETIME.Errno()))
	}
	if seen[11] != 0 {
		t.Fatalf("linked NOP after TIMEOUT(ETIME_SUCCESS) Res = %d, want 0", seen[11])
	}
}

// TestCQESkipSuccessSuppressesCancelledLinkCQEs verifies Linux 6.12
// io_uring/io_uring.h:req_set_fail (REQ_F_SKIP_LINK_CQES) and io_fail_links:
// when a failing request has IOSQE_CQE_SKIP_SUCCESS, cancelled successors post
// no CQEs.
func TestCQESkipSuccessSuppressesCancelledLinkCQEs(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-skip-link-cqes")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	g := mapGuestRingView(t, ctx, ringFD, params)

	// 1. Runtime failure (ASYNC_CANCEL returning ENOENT) with CQE_SKIP_SUCCESS
	// and IO_LINK suppresses cancelled successor CQEs.
	g.writeSQE(0, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_ASYNC_CANCEL,
		Flags:           linux.IOSQE_CQE_SKIP_SUCCESS | linux.IOSQE_IO_LINK,
		AddrOrSpliceOff: 0xdeadbeef,
		UserData:        100,
	})
	g.writeSQE(1, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		Flags:    linux.IOSQE_IO_LINK,
		UserData: 101,
	})
	g.writeSQE(2, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		UserData: 102,
	})
	g.storeWord(params.SqOff.Tail, 3)
	if n, err := r.submitWithContext(ctx, nil, 3); err != nil || n != 3 {
		t.Fatalf("submit = (%d, %v), want (3, nil)", n, err)
	}
	cqes := readAllCQEs(t, r, g)
	if len(cqes) != 1 || cqes[0].UserData != 100 || cqes[0].Res != -int32(linuxerr.ENOENT.Errno()) {
		t.Fatalf("runtime fail: got CQEs %+v, want only failing head {100 -ENOENT} (REQ_F_SKIP_LINK_CQES)", cqes)
	}

	// 2. Prep failure on head with CQE_SKIP_SUCCESS | IO_LINK also suppresses
	// cancelled successor CQEs.
	g.writeSQE(3, linux.IOUringSqe{
		Opcode:           linux.IORING_OP_POLL_ADD,
		Flags:            linux.IOSQE_CQE_SKIP_SUCCESS | linux.IOSQE_IO_LINK,
		OffOrAddrOrCmdOp: 1, // invalid nonzero off
		UserData:         110,
	})
	g.writeSQE(4, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		UserData: 111,
	})
	g.storeWord(params.SqOff.Tail, 5)
	if n, err := r.submitWithContext(ctx, nil, 2); err != nil || n != 2 {
		t.Fatalf("submit prep fail = (%d, %v), want (2, nil)", n, err)
	}
	cqes = readAllCQEs(t, r, g)
	if len(cqes) != 1 || cqes[0].UserData != 110 || cqes[0].Res != -int32(linuxerr.EINVAL.Errno()) {
		t.Fatalf("prep fail: got CQEs %+v, want only failing head {110 -EINVAL}", cqes)
	}
}

// TestPollUpdatePreservesMultishotAndEdge verifies Linux 6.12
// io_uring/poll.c:io_poll_update and liburing test/poll-mshot-update: updating
// events replaces only the low 16 bits and preserves multishot and edge state.
func TestPollUpdatePreservesMultishotAndEdge(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-poll-mshot-update")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	g := mapGuestRingView(t, ctx, ringFD, params)

	evFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	defer evFile.DecRef(ctx)

	if err := r.registry.tryReserveFixedFiles(1); err != nil {
		t.Fatalf("reserve fixed: %v", err)
	}
	evFile.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{registered: true, slots: []*rsrcNode{newFileRsrcNode(evFile, 0)}, allocEnd: 1}
	r.tableMu.Unlock()

	req := armTestFixedPoll(t, r, 300, true)

	// Update events to POLLIN|POLLPRI WITHOUT passing IORING_POLL_ADD_MULTI.
	upd := &Request{ring: r}
	upd.SetArgs(&pollRemoveArgs{
		oldUserData:  300,
		updateEvents: true,
		rawEvents:    linux.POLLIN | linux.POLLPRI,
	})
	if res := issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, upd); res.Err != nil {
		t.Fatalf("poll update err = %v", res.Err)
	}

	// Signal eventfd and drive wake: MUST still be multishot (F_MORE set).
	one := [8]byte{1}
	if _, err := evFile.Write(ctx, usermem.BytesIOSequence(one[:]), vfs.WriteOptions{}); err != nil {
		t.Fatalf("eventfd write: %v", err)
	}
	if !req.tryEnterIssuingFromQueued() && !req.tryClaimArmedForUpdate() {
		t.Fatalf("failed to claim updated multishot poll")
	}
	res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req)
	if !res.Parked {
		req.finishFromIssuing(ctx, res, true)
	}
	cqes := waitForCQEs(t, r, g, 1, time.Second)
	if cqes[0].Flags&linux.IORING_CQE_F_MORE == 0 {
		t.Fatalf("updated multishot poll lost IORING_CQE_F_MORE: %+v", cqes[0])
	}
	req.cancel(ctx)
}

// TestLinkTimeoutNotCancellableAndPostsEALREADY verifies Linux 6.12
// io_uring/cancel.c and io_uring/timeout.c: LINK_TIMEOUT is not cancelled by
// ASYNC_CANCEL (returns -ENOENT and excluded from ANY count), and posts
// -EALREADY when racing with an already-completed master.
func TestLinkTimeoutNotCancellableAndPostsEALREADY(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-lt-cancel-ealready")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, ringFD, params)

	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve master: %v", err)
	}
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve lt: %v", err)
	}
	r.mu.Lock()
	baseSeq, _, _ := r.assignChainSeqsLocked(2, false)
	r.mu.Unlock()

	master := &Request{
		SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: 400},
		ring:      r,
		desc:      opTable[linux.IORING_OP_NOP],
		submitSeq: baseSeq,
	}
	master.state.Store(reqArmed)
	master.seqAccounted.Store(1)
	if !r.registerInflight(master) {
		t.Fatalf("registerInflight master failed")
	}

	lt := &Request{
		SQE:        linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 401},
		ring:       r,
		desc:       opTable[linux.IORING_OP_LINK_TIMEOUT],
		submitSeq:  baseSeq + 1,
		linkMaster: master,
	}
	lt.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(30 * time.Second)})
	lt.state.Store(reqDeferred)
	lt.seqAccounted.Store(1)
	master.linkTimeout = lt
	r.armLinkTimeout(ctx, lt)

	// 1. ASYNC_CANCEL targeting LINK_TIMEOUT by user_data must return -ENOENT.
	res := r.tryCancel(ctx, nil, &cancelCriteria{userData: 401})
	if !linuxerr.Equals(linuxerr.ENOENT, res.Err) {
		t.Fatalf("ASYNC_CANCEL(lt user_data) = %+v, want -ENOENT", res)
	}

	// 2. ASYNC_CANCEL(ANY) must count only master (Res=1), not LINK_TIMEOUT.
	res = r.tryCancel(ctx, nil, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ANY})
	if res.Err != nil || res.Res != 1 {
		t.Fatalf("ASYNC_CANCEL(ANY) = %+v, want {Res:1}", res)
	}
	_ = waitForCQEs(t, r, g, 2, time.Second)

	// 3. LINK_TIMEOUT firing after master already entered reqDone posts -EALREADY.
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("reserve lt2: %v", err)
	}
	r.mu.Lock()
	seq2, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()
	doneMaster := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: 410}, ring: r}
	doneMaster.state.Store(reqDone)
	lt2 := &Request{
		SQE:        linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 411},
		ring:       r,
		desc:       opTable[linux.IORING_OP_LINK_TIMEOUT],
		submitSeq:  seq2,
		linkMaster: doneMaster,
	}
	lt2.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(time.Millisecond)})
	lt2.state.Store(reqDeferred)
	lt2.seqAccounted.Store(1)
	r.armLinkTimeout(ctx, lt2)

	cqes := waitForCQEs(t, r, g, 1, time.Second)
	if cqes[0].UserData != 411 || cqes[0].Res != -int32(linuxerr.EALREADY.Errno()) {
		t.Fatalf("LINK_TIMEOUT on completed master = %+v, want {411 -EALREADY}", cqes[0])
	}
}

// TestMultishotTimeoutPostsOneCQEPerFire verifies Linux 6.12
// io_uring/timeout.c:io_timeout_fn: a multishot timeout posts one CQE per
// timer fire, not exp catch-up CQEs.
func TestMultishotTimeoutPostsOneCQEPerFire(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-mshot-1cqe")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ringFD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, ringFD, params)

	req := armTestTimeout(t, r, 600, 30*time.Second, 3, linux.IORING_TIMEOUT_MULTISHOT)
	// Deliver exp=5 in a single NotifyTimer callback; Linux posts 1 CQE, not 3.
	req.timeout.listener.NotifyTimer(5)

	cqes := readAllCQEs(t, r, g)
	if len(cqes) != 1 || cqes[0].Flags&linux.IORING_CQE_F_MORE == 0 {
		t.Fatalf("NotifyTimer(5) posted %d CQEs (%+v), want exactly 1 CQE with F_MORE", len(cqes), cqes)
	}
	req.cancel(ctx)
}

// TestPollAddRejectsNonzeroOffAndAddr verifies Linux 6.12
// io_uring/poll.c:io_poll_add_prep rejects nonzero sqe.off or sqe.addr with EINVAL.
func TestPollAddRejectsNonzeroOffAndAddr(t *testing.T) {
	for _, tc := range []struct {
		name string
		sqe  linux.IOUringSqe
	}{
		{"nonzero off", linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, OffOrAddrOrCmdOp: 1}},
		{"nonzero addr", linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, AddrOrSpliceOff: 1}},
	} {
		req := &Request{SQE: tc.sqe}
		if err := prepPollAdd(nil, &req.SQE, req); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("%s: prepPollAdd err = %v, want EINVAL", tc.name, err)
		}
	}
}

// TestPollRingFDInitConcurrentCancelFD verifies poll.go mutates req.file and
// pa.targetRing under r.mu so concurrent ASYNC_CANCEL_FD has zero data race.
func TestPollRingFDInitConcurrentCancelFD(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-ring-poll-cancel-race")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ring1FD, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New 1: %v", err)
	}
	defer ring1FD.DecRef(ctx)
	r1, _ := FromFile(ring1FD)

	params2 := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	ring2FD, err := New(ctx, 8, &params2)
	if err != nil {
		t.Fatalf("New 2: %v", err)
	}
	defer ring2FD.DecRef(ctx)

	for i := range 50 {
		if err := r1.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		r1.mu.Lock()
		seq, _, _ := r1.assignChainSeqsLocked(1, false)
		r1.mu.Unlock()
		ring2FD.IncRef()
		spec := parsePollEvents(linux.POLLIN, 0)
		req := &Request{
			SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: uint64(900 + i)},
			ring:         r1,
			desc:         opTable[linux.IORING_OP_POLL_ADD],
			file:         ring2FD,
			args:         &pollArgs{rawEvents: spec.rawEvents, pollMask: spec.pollMask, edgeTriggered: true},
			submitSeq:    seq,
			ownerTaskCtx: newTaskCtx(nil, r1.registry),
		}
		req.seqAccounted.Store(1)
		req.state.Store(reqIssuing)
		if !r1.registerInflight(req) {
			t.Fatalf("registerInflight failed")
		}

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = r1.tryCancel(ctx, nil, &cancelCriteria{
				flags: linux.IORING_ASYNC_CANCEL_FD,
				file:  ring2FD,
			})
		}()
		res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r1}, req)
		if !res.Parked {
			req.finishFromIssuing(ctx, res, true)
		}
		wg.Wait()
		req.cancel(ctx)
	}
}

func TestCQTimeoutsBumpedOnAllTimeoutCompletionPaths(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-cqtimeouts-all-paths")
	var params linux.IOUringParams
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	g := mapGuestRingView(t, ctx, fd, params)
	r.clockOverride = func(uint32) ktime.SampledClock { return &wallSampledClock{} }

	cqTimeouts := func() uint64 {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.cqTimeouts
	}
	armTestTimeout := func(ud uint64, dur time.Duration, count uint64, skipSuccess bool) *Request {
		t.Helper()
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("tryReserveInflight: %v", err)
		}
		req := &Request{
			SQE:         linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: ud},
			ring:        r,
			skipSuccess: skipSuccess,
			desc:        OpDesc{Name: "TIMEOUT", Class: ClassWait},
		}
		req.SetArgs(&timeoutArgs{
			TS:    linux.DurationToTimespec(dur),
			Count: count,
		})
		req.state.Store(reqIssuing)
		if !r.registerInflight(req) {
			t.Fatalf("registerInflight(%d) failed", ud)
		}
		req.armTimeout(ctx)
		return req
	}

	// 1. Timer expiry increments cqTimeouts.
	before := cqTimeouts()
	armTestTimeout(101, 5*time.Millisecond, 0, false)
	_ = waitForCQEs(t, r, g, 1, 2*time.Second)
	if got := cqTimeouts(); got != before+1 {
		t.Fatalf("after timer expiry: cqTimeouts = %d, want %d", got, before+1)
	}

	// 2. Explicit cancel (ASYNC_CANCEL / TIMEOUT_REMOVE) increments cqTimeouts.
	before = cqTimeouts()
	reqCancel := armTestTimeout(102, time.Hour, 0, false)
	if !reqCancel.cancel(ctx) {
		t.Fatal("cancel timeout 102 returned false")
	}
	_ = waitForCQEs(t, r, g, 1, 2*time.Second)
	if got := cqTimeouts(); got != before+1 {
		t.Fatalf("after cancel: cqTimeouts = %d, want %d", got, before+1)
	}

	// 3. Count-satisfied flush (normal + CQE_SKIP_SUCCESS) increments cqTimeouts.
	before = cqTimeouts()
	armTestTimeout(103, time.Hour, 1, false)
	armTestTimeout(104, time.Hour, 1, true)
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(nop): %v", err)
	}
	nop := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 105},
		ring: r,
		desc: OpDesc{Name: "NOP", Class: ClassInline},
	}
	nop.state.Store(reqIssuing)
	nop.finishFromIssuing(ctx, Result{Res: 0}, true)
	// Wait for NOP (105) and non-skipped count timeout (103); 104 skips CQE
	// but must still increment cqTimeouts.
	_ = waitForCQEs(t, r, g, 2, 2*time.Second)
	r.inflightWG.Wait()
	if got := cqTimeouts(); got != before+2 {
		t.Fatalf("after count-satisfied flush (normal+skip): cqTimeouts = %d, want %d", got, before+2)
	}

	// 4. Un-armed deferred-chain cancel (io_fail_links) does not bump cqTimeouts.
	before = cqTimeouts()
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight(def): %v", err)
	}
	defTimeout := &Request{
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT, UserData: 106},
		ring: r,
		desc: OpDesc{Name: "TIMEOUT", Class: ClassWait},
	}
	defTimeout.state.Store(reqDeferred)
	_, _, _, _ = r.cancelDeferredChain(ctx, defTimeout, false)
	_ = waitForCQEs(t, r, g, 1, 2*time.Second)
	if got := cqTimeouts(); got != before {
		t.Fatalf("after un-armed cancelDeferredChain: cqTimeouts = %d, want %d", got, before)
	}

	// 5. Ring close / kill increments cqTimeouts.
	before = cqTimeouts()
	armTestTimeout(107, time.Hour, 0, false)
	r.mu.Lock()
	inflight := append([]*Request(nil), r.inflight...)
	r.mu.Unlock()
	for _, req := range inflight {
		req.cancel(ctx)
	}
	r.inflightWG.Wait()
	if got := cqTimeouts(); got != before+1 {
		t.Fatalf("after kill: cqTimeouts = %d, want %d", got, before+1)
	}
}

func TestEventFDExternalWriteDoesNotDisableMultishotPoll(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-efd-wake-scope")
	var params linux.IOUringParams
	ringFD, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ringFD.DecRef(ctx)
	r, _ := FromFile(ringFD)

	evFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	defer evFile.DecRef(ctx)
	efd := evFile.Impl().(*eventfd.EventFileDescription)

	// Register evFile as the ring's CQ eventfd.
	evFile.IncRef()
	r.tableMu.Lock()
	r.eventFDFile = evFile
	r.eventFD = efd
	r.eventFDAtomic.Store(efd)
	r.tableMu.Unlock()

	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	evFile.IncRef()
	req := &Request{
		SQE:          linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_ADD, UserData: 880},
		ring:         r,
		file:         evFile,
		ownerTaskCtx: newTaskCtx(nil, r.registry),
		desc:         OpDesc{Name: "POLL_ADD", Class: ClassWait},
	}
	spec := parsePollEvents(linux.POLLIN, linux.IORING_POLL_ADD_MULTI)
	req.SetArgs(&pollArgs{
		rawEvents: spec.rawEvents,
		pollMask:  spec.pollMask,
		multishot: true,
	})
	req.state.Store(reqIssuing)
	if !r.registerInflight(req) {
		t.Fatal("registerInflight failed")
	}
	if res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, req); !res.Parked {
		t.Fatalf("issuePollAdd = %+v, want Parked", res)
	}

	// An external Signal(1) (no eventUringWake bit) wakes the poll WITHOUT
	// setting pollOneshot, keeping multishot active.
	if err := efd.Signal(1); err != nil {
		t.Fatalf("external efd.Signal: %v", err)
	}
	if req.pollOneshot.Load() != 0 {
		t.Fatal("external eventfd Signal unexpectedly set pollOneshot")
	}

	// Re-arm and send a ring-originated SignalWithMask(..., eventUringWake):
	// this exact wake MUST set pollOneshot to terminate the loop.
	if !req.tryEnterIssuingFromQueued() {
		t.Fatal("tryEnterIssuingFromQueued failed")
	}
	req.woken.Store(0)
	if !req.tryArmFromIssuing() {
		t.Fatal("tryArmFromIssuing failed")
	}
	if err := efd.SignalWithMask(1, eventUringWake); err != nil {
		t.Fatalf("SignalWithMask: %v", err)
	}
	if req.pollOneshot.Load() == 0 {
		t.Fatal("ring SignalWithMask(eventUringWake) did not set pollOneshot")
	}
	req.cancel(ctx)
	r.inflightWG.Wait()
}
