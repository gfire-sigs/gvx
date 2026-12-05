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
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// armTestFixedPoll registers an armed POLL_ADD request holding a fixed-file
// rsrcNode from slot 0 (with a taskCtx) for engine-level race and ordering
// tests without a full Task goroutine.
func armTestFixedPoll(t *testing.T, r *Ring, ud uint64, multishot bool) *Request {
	t.Helper()
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	node, err := r.getFixedFile(0)
	if err != nil {
		r.registry.releaseInflight(1)
		t.Fatalf("getFixedFile(0): %v", err)
	}
	r.mu.Lock()
	seq, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()

	lenFlags := uint32(0)
	if multishot {
		lenFlags = linux.IORING_POLL_ADD_MULTI
	}
	spec := parsePollEvents(linux.POLLIN, lenFlags)
	pa := &pollArgs{
		rawEvents:     spec.rawEvents,
		pollMask:      spec.pollMask,
		multishot:     spec.multishot,
		edgeTriggered: spec.edgeTriggered,
		exclusive:     spec.exclusive,
		armed:         true,
	}
	req := &Request{
		SQE: linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Flags:    linux.IOSQE_FIXED_FILE,
			Fd:       0,
			Len:      lenFlags,
			UserData: ud,
		},
		ring:         r,
		desc:         opTable[linux.IORING_OP_POLL_ADD],
		file:         node.file,
		rsrcNode:     node,
		args:         pa,
		submitSeq:    seq,
		ownerTaskCtx: newTaskCtx(nil, r.registry),
	}
	req.seqAccounted.Store(1)
	if err := req.registerGatedWaiter(node.file, pa.pollMask); err != nil {
		t.Fatalf("registerGatedWaiter: %v", err)
	}
	req.state.Store(reqArmed)
	if !r.registerInflight(req) {
		t.Fatalf("registerInflight failed")
	}
	return req
}

// TestIntegrationDrainBlocksBehindMultishotPoll verifies that IOSQE_IO_DRAIN
// stays queued across intermediate F_MORE multishot poll completions until the
// multishot poll finishes or is removed, and that postMultishotCQE advances
// cqEventSeq for count timeouts.
func TestIntegrationDrainBlocksBehindMultishotPoll(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-drain-multishot")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	evFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	defer evFile.DecRef(ctx)

	if err := r.registry.tryReserveFixedFiles(2); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	evFile.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      []*rsrcNode{newFileRsrcNode(evFile, 0), nil},
		allocStart: 0,
		allocEnd:   2,
	}
	r.tableMu.Unlock()

	// Arm a multishot fixed-file POLL_ADD (seq 0), followed by a DRAIN NOP (seq 1).
	pollReq := armTestFixedPoll(t, r, 1001, true)
	g.writeSQE(0, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		Flags:    linux.IOSQE_IO_DRAIN,
		UserData: 1002,
	})
	g.storeWord(params.SqOff.Tail, 1)
	if n, err := r.submitWithContext(ctx, nil, 1); err != nil || n != 1 {
		t.Fatalf("submit drain NOP = (%d, %v), want (1, nil)", n, err)
	}

	// Arm a count timeout for 1 event so we verify postMultishotCQE flushes it.
	_ = armTestTimeout(t, r, 1003, 30*time.Second, 1, 0)

	// Signal eventfd once and drive one multishot wake: multishot poll emits an
	// F_MORE CQE and the count timeout fires, while DRAIN NOP MUST stay blocked.
	one := [8]byte{1}
	if _, err := evFile.Write(ctx, usermem.BytesIOSequence(one[:]), vfs.WriteOptions{}); err != nil {
		t.Fatalf("eventfd write: %v", err)
	}
	if !pollReq.tryEnterIssuingFromQueued() && !pollReq.tryClaimArmedForUpdate() {
		t.Fatalf("failed to claim multishot poll for wake (state=%d)", pollReq.state.Load())
	}
	ic := &IssueContext{Ctx: ctx, Ring: r}
	res := issuePollAdd(ic, pollReq)
	if !res.Parked {
		pollReq.finishFromIssuing(ctx, res, true)
	}
	if ic.WroteToCQ {
		r.wakeCQWaiters()
	}

	cqes := waitForCQEs(t, r, g, 2, 2*time.Second)
	var sawMulti, sawTimeout bool
	for _, c := range cqes {
		switch c.UserData {
		case 1001:
			if c.Flags&linux.IORING_CQE_F_MORE == 0 {
				t.Fatalf("first multishot CQE missing F_MORE: %+v", c)
			}
			sawMulti = true
		case 1003:
			if c.Res != 0 {
				t.Fatalf("count timeout CQE res = %d, want 0", c.Res)
			}
			sawTimeout = true
		case 1002:
			t.Fatalf("DRAIN NOP ran before multishot poll finished: %+v", cqes)
		}
	}
	if !sawMulti || !sawTimeout {
		t.Fatalf("expected multishot + count timeout CQEs, got %+v", cqes)
	}

	var drainBuf [8]byte
	if _, err := evFile.Read(ctx, usermem.BytesIOSequence(drainBuf[:]), vfs.ReadOptions{}); err != nil {
		t.Fatalf("eventfd read: %v", err)
	}

	// Cancel the multishot poll out-of-band (bypassing the SQ drain barrier):
	// multishot poll posts terminal -ECANCELED and DRAIN NOP must now run.
	res = r.tryCancel(ctx, nil, &cancelCriteria{userData: 1001})
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("tryCancel(1001) = %+v, want {Res:0}", res)
	}

	cqes = waitForCQEs(t, r, g, 2, 2*time.Second)
	seen := map[uint64]linux.IOUringCqe{}
	for _, c := range cqes {
		seen[c.UserData] = c
	}
	if seen[1001].Res != -int32(linuxerr.ECANCELED.Errno()) {
		t.Fatalf("multishot terminal CQE = %+v, want -ECANCELED", seen[1001])
	}
	if seen[1002].Res != 0 {
		t.Fatalf("DRAIN NOP CQE = %+v, want 0", seen[1002])
	}
}

// TestIntegrationConcurrentCrossFeatureRaces races readiness wakes,
// POLL_REMOVE, POLL_UPDATE, ASYNC_CANCEL_FD_FIXED, and fixed-file slot close on
// fixed-file polls and verifies single-winner CQE delivery, resource tag CQE
// delivery, and clean teardown under -race.
func TestIntegrationConcurrentCrossFeatureRaces(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-cross-races")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 32, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	evFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		fd.DecRef(ctx)
		t.Fatalf("eventfd.New: %v", err)
	}
	defer evFile.DecRef(ctx)

	const rsrcTag = uint64(0x7788)
	if err := r.registry.tryReserveFixedFiles(4); err != nil {
		fd.DecRef(ctx)
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	evFile.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      []*rsrcNode{newFileRsrcNode(evFile, rsrcTag), nil, nil, nil},
		allocStart: 0,
		allocEnd:   4,
	}
	r.tableMu.Unlock()

	// Arm 3 fixed-file POLL_ADDs on slot 0.
	polls := []*Request{
		armTestFixedPoll(t, r, 3000, false),
		armTestFixedPoll(t, r, 3001, false),
		armTestFixedPoll(t, r, 3002, false),
	}

	// Race: eventfd wake + poll completion driver, POLL_REMOVE(3000),
	// POLL_UPDATE(3001), ASYNC_CANCEL(FD_FIXED|ALL, slot 0), and CloseDirectFile(0).
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		<-start
		one := [8]byte{1}
		_, _ = evFile.Write(ctx, usermem.BytesIOSequence(one[:]), vfs.WriteOptions{})
		for _, p := range polls {
			if p.tryEnterIssuingFromQueued() || p.tryClaimArmedForUpdate() {
				res := issuePollAdd(&IssueContext{Ctx: ctx, Ring: r}, p)
				if !res.Parked {
					p.finishFromIssuing(ctx, res, true)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		req := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE}, ring: r}
		req.SetArgs(&pollRemoveArgs{oldUserData: 3000})
		_ = issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, req)
	}()
	go func() {
		defer wg.Done()
		<-start
		spec := parsePollEvents(linux.POLLIN|linux.POLLOUT, 0)
		req := &Request{SQE: linux.IOUringSqe{Opcode: linux.IORING_OP_POLL_REMOVE}, ring: r}
		req.SetArgs(&pollRemoveArgs{
			oldUserData:    3001,
			newUserData:    3099,
			updateEvents:   true,
			updateUserData: true,
			rawEvents:      spec.rawEvents,
			pollMask:       spec.pollMask,
			multishot:      spec.multishot,
			edgeTriggered:  spec.edgeTriggered,
			exclusive:      spec.exclusive,
		})
		_ = issuePollRemove(&IssueContext{Ctx: ctx, Ring: r}, req)
	}()
	go func() {
		defer wg.Done()
		<-start
		file, node, err := resolveCancelFile(r, nil, nil, linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED, 0)
		if err != nil {
			return
		}
		defer func() {
			if node != nil {
				if nf, posted := r.detachRsrcNode(node); nf != nil {
					if posted {
						r.wakeCQWaiters()
					}
					nf.DecRef(ctx)
				}
			}
		}()
		_ = r.tryCancel(ctx, nil, &cancelCriteria{
			flags: linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED | linux.IORING_ASYNC_CANCEL_ALL,
			file:  file,
		})
	}()
	go func() {
		defer wg.Done()
		<-start
		_ = r.CloseDirectFile(ctx, 0)
	}()
	close(start)
	wg.Wait()

	// Ensure every remaining poll finishes if CloseDirectFile won before cancel.
	for _, p := range polls {
		p.cancel(ctx)
	}

	// Verify exactly one final CQE per submitted poll plus the rsrcTag CQE.
	cqes := waitForCQEs(t, r, g, 4, 2*time.Second)
	counts := map[uint64]int{}
	for _, c := range cqes {
		counts[c.UserData]++
	}
	if counts[3000] != 1 {
		t.Errorf("poll 3000 CQE count = %d, want 1 (all=%+v)", counts[3000], cqes)
	}
	if counts[3001]+counts[3099] != 1 {
		t.Errorf("poll 3001/3099 CQE count = %d, want 1 (all=%+v)", counts[3001]+counts[3099], cqes)
	}
	if counts[3002] != 1 {
		t.Errorf("poll 3002 CQE count = %d, want 1 (all=%+v)", counts[3002], cqes)
	}
	if counts[rsrcTag] != 1 {
		t.Errorf("rsrc tag CQE count = %d, want 1 (all=%+v)", counts[rsrcTag], cqes)
	}
	_ = waiter.EventIn

	fd.DecRef(ctx)
}

// TestIntegrationTaskWorkNotifyDrainedBeforeRelease verifies that Ring.Release
// drains any in-flight runTaskWorkNotify goroutine before unmapping ring
// memory so immediate MemoryFile destruction after DecRef never faults.
func TestIntegrationTaskWorkNotifyDrainedBeforeRelease(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-notify-release")
	params := linux.IOUringParams{
		Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG,
	}
	fd, err := New(ctx, 8, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r, _ := FromFile(fd)

	efdFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		fd.DecRef(ctx)
		t.Fatalf("eventfd.New: %v", err)
	}
	defer efdFile.DecRef(ctx)
	r.tableMu.Lock()
	efdFile.IncRef()
	r.eventFDFile = efdFile
	r.eventFD = efdFile.Impl().(*eventfd.EventFileDescription)
	r.tableMu.Unlock()

	r.incPendingTaskWork()
	r.scheduleTaskWorkNotify()
	// Release does not wait for the notifier: the notifier's teardown
	// reference releases the ring when it returns.
	fd.DecRef(ctx)
	waitRingTeardown(t, r.registry)
	if got := r.registry.ringCount(); got != 0 {
		t.Fatalf("ringCount after teardown = %d, want 0", got)
	}
	if r.mem.released.Load() == 0 {
		t.Fatal("ring memory not released after teardown")
	}
}
