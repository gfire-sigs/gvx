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
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type wallSampledClock struct {
	ktime.WallRateClock
	ktime.NoClockEvents
	id uint32
}

func (c *wallSampledClock) Now() ktime.Time {
	return ktime.FromNanoseconds(time.Now().UnixNano())
}

func (c *wallSampledClock) NewTimer(l ktime.Listener) ktime.Timer {
	return ktime.NewSampledTimer(c, l)
}

func attachTestClocks(r *Ring) (mono, boot *wallSampledClock) {
	mono = &wallSampledClock{id: linux.CLOCK_MONOTONIC}
	boot = &wallSampledClock{id: linux.CLOCK_BOOTTIME}
	real := &wallSampledClock{id: linux.CLOCK_REALTIME}
	r.clockOverride = func(clockID uint32) ktime.SampledClock {
		switch clockID {
		case linux.CLOCK_BOOTTIME:
			return boot
		case linux.CLOCK_REALTIME:
			return real
		default:
			return mono
		}
	}
	return mono, boot
}

func sqeWithOpFlags(sqe linux.IOUringSqe, opFlags uint32) linux.IOUringSqe {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	binary.LittleEndian.PutUint32(buf[28:32], opFlags)
	var out linux.IOUringSqe
	out.UnmarshalBytes(buf[:])
	return out
}

func readAllCQEs(t *testing.T, r *Ring, g *guestRingView) []linux.IOUringCqe {
	t.Helper()
	tail := g.loadWord(g.params.CqOff.Tail)
	head := g.loadWord(g.params.CqOff.Head)
	var out []linux.IOUringCqe
	for head != tail {
		out = append(out, g.readCQE(head&r.cqMask))
		head++
	}
	g.storeWord(g.params.CqOff.Head, head)
	return out
}

func waitForCQEs(t *testing.T, r *Ring, g *guestRingView, want uint32, timeout time.Duration) []linux.IOUringCqe {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		avail := g.loadWord(g.params.CqOff.Tail) - g.loadWord(g.params.CqOff.Head)
		if avail >= want {
			return readAllCQEs(t, r, g)
		}
		time.Sleep(time.Millisecond)
	}
	avail := g.loadWord(g.params.CqOff.Tail) - g.loadWord(g.params.CqOff.Head)
	t.Fatalf("timed out waiting for %d CQEs, got %d", want, avail)
	return nil
}

// armTestTimeout arms an IORING_OP_TIMEOUT directly on r without user memory
// copies so unit tests can exercise count ordering and timer races on a real
// Ring and ktime.SampledTimer.
func armTestTimeout(t *testing.T, r *Ring, userData uint64, dur time.Duration, count uint64, flags uint32) *Request {
	t.Helper()
	ctx := r.k.SupervisorContext()
	if err := r.registry.tryReserveInflight(); err != nil {
		t.Fatalf("tryReserveInflight: %v", err)
	}
	r.mu.Lock()
	seq, _, _ := r.assignChainSeqsLocked(1, false)
	r.mu.Unlock()

	sqe := sqeWithOpFlags(linux.IOUringSqe{
		Opcode:           linux.IORING_OP_TIMEOUT,
		OffOrAddrOrCmdOp: count,
		Len:              1,
		UserData:         userData,
	}, flags)
	req := &Request{
		SQE:       sqe,
		ring:      r,
		desc:      opTable[linux.IORING_OP_TIMEOUT],
		submitSeq: seq,
	}
	req.state.Store(reqPrepared)
	req.seqAccounted.Store(1)
	req.SetArgs(&timeoutArgs{
		TS:    linux.DurationToTimespec(dur),
		Flags: flags,
		Count: count,
	})
	if !req.tryEnterIssuingFromPrepared() {
		t.Fatalf("tryEnterIssuingFromPrepared failed")
	}
	if !r.registerInflight(req) {
		t.Fatalf("registerInflight failed")
	}
	req.armTimeout(ctx)
	return req
}

func TestLinkFailureCancelsSuccessors(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "link-fail")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	g := mapGuestRingView(t, ctx, fd, params)

	// 1. Failed head (ASYNC_CANCEL for missing user_data returning ENOENT) linked
	// via IOSQE_IO_LINK cancels both succeeding NOPs with ECANCELED.
	g.writeSQE(0, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_ASYNC_CANCEL,
		Flags:           linux.IOSQE_IO_LINK,
		AddrOrSpliceOff: 0xdeadbeef,
		UserData:        101,
	})
	g.writeSQE(1, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		Flags:    linux.IOSQE_IO_LINK,
		UserData: 102,
	})
	g.writeSQE(2, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		UserData: 103,
	})
	g.storeWord(params.SqOff.Tail, 3)

	n, err := r.submitWithContext(ctx, 3)
	if err != nil || n != 3 {
		t.Fatalf("submit failed-head chain = (%d, %v), want (3, nil)", n, err)
	}
	cqes := readAllCQEs(t, r, g)
	if len(cqes) != 3 {
		t.Fatalf("got %d CQEs, want 3: %+v", len(cqes), cqes)
	}
	wantECanceled := -int32(linuxerr.ECANCELED.Errno())
	wantENOENT := -int32(linuxerr.ENOENT.Errno())
	if cqes[0].UserData != 101 || cqes[0].Res != wantENOENT {
		t.Errorf("cqe[0] = %+v, want {101 %d}", cqes[0], wantENOENT)
	}
	if cqes[1].UserData != 102 || cqes[1].Res != wantECanceled {
		t.Errorf("cqe[1] = %+v, want {102 %d}", cqes[1], wantECanceled)
	}
	if cqes[2].UserData != 103 || cqes[2].Res != wantECanceled {
		t.Errorf("cqe[2] = %+v, want {103 %d}", cqes[2], wantECanceled)
	}

	// 2. Short I/O head cancels IOSQE_IO_LINK successor but continues under
	// IOSQE_IO_HARDLINK.
	for _, tc := range []struct {
		name    string
		hard    bool
		wantRes int32
	}{
		{name: "soft-link-short-io", hard: false, wantRes: wantECanceled},
		{name: "hardlink-short-io", hard: true, wantRes: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := r.registry.tryReserveInflight(); err != nil {
				t.Fatalf("reserve head: %v", err)
			}
			if err := r.registry.tryReserveInflight(); err != nil {
				t.Fatalf("reserve next: %v", err)
			}
			r.mu.Lock()
			baseSeq, _, _ := r.assignChainSeqsLocked(2, false)
			r.mu.Unlock()

			head := &Request{
				SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_READ, UserData: 201},
				ring:      r,
				desc:      opTable[linux.IORING_OP_NOP],
				submitSeq: baseSeq,
				linkHard:  tc.hard,
			}
			next := &Request{
				SQE:       linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 202},
				ring:      r,
				desc:      opTable[linux.IORING_OP_NOP],
				submitSeq: baseSeq + 1,
			}
			head.linkNext = next
			head.state.Store(reqIssuing)
			next.state.Store(reqDeferred)
			head.seqAccounted.Store(1)
			next.seqAccounted.Store(1)

			nextToRun, _ := r.completeInlineSubmitter(ctx, nil, head, Result{Res: 4, ShortIO: true})
			if nextToRun != nil {
				r.issueChainFromSubmitter(ctx, nil, nextToRun)
			}

			got := readAllCQEs(t, r, g)
			if len(got) != 2 {
				t.Fatalf("got %d CQEs, want 2: %+v", len(got), got)
			}
			if got[0].UserData != 201 || got[0].Res != 4 {
				t.Errorf("head cqe = %+v, want {201 4}", got[0])
			}
			if got[1].UserData != 202 || got[1].Res != tc.wantRes {
				t.Errorf("next cqe = %+v, want {202 %d}", got[1], tc.wantRes)
			}
		})
	}

	// 3. Prep failure in the middle of a chain posts EINVAL for the failing
	// SQE and ECANCELED for both earlier and later members.
	g.writeSQE(3, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		Flags:    linux.IOSQE_IO_LINK,
		UserData: 301,
	})
	g.writeSQE(4, linux.IOUringSqe{
		Opcode:   255, // invalid opcode
		Flags:    linux.IOSQE_IO_LINK,
		UserData: 302,
	})
	g.writeSQE(5, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		UserData: 303,
	})
	g.storeWord(params.SqOff.Tail, 6)

	n, err = r.submitWithContext(ctx, 3)
	if err != nil || n != 3 {
		t.Fatalf("submit prep-fail chain = (%d, %v), want (3, nil)", n, err)
	}
	cqes = readAllCQEs(t, r, g)
	if len(cqes) != 3 {
		t.Fatalf("prep-fail CQEs = %+v, want 3", cqes)
	}
	wantEINVAL := -int32(linuxerr.EINVAL.Errno())
	if cqes[0].UserData != 301 || cqes[0].Res != wantECanceled {
		t.Errorf("cqe[0] = %+v, want {301 %d}", cqes[0], wantECanceled)
	}
	if cqes[1].UserData != 302 || cqes[1].Res != wantEINVAL {
		t.Errorf("cqe[1] = %+v, want {302 %d}", cqes[1], wantEINVAL)
	}
	if cqes[2].UserData != 303 || cqes[2].Res != wantECanceled {
		t.Errorf("cqe[2] = %+v, want {303 %d}", cqes[2], wantECanceled)
	}
}

func TestTimeoutCountFiresInOrder(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "timeout-count")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	// Arm count timeouts out of target order: count=3, count=1, count=2, count=2.
	armTestTimeout(t, r, 503, 30*time.Second, 3, 0)
	armTestTimeout(t, r, 501, 30*time.Second, 1, 0)
	armTestTimeout(t, r, 502, 30*time.Second, 2, 0)
	armTestTimeout(t, r, 522, 30*time.Second, 2, 0)

	// 1st NOP triggers only count=1 (501); 501's own CQE must not advance
	// count timeouts toward 502. Without a task, the submitter has
	// capNoBlock, so fired count timeouts complete on laneCont.
	g.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1})
	g.storeWord(params.SqOff.Tail, 1)
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submit NOP 1 = (%d, %v)", n, err)
	}
	cqes := waitForCQEs(t, r, g, 2, 5*time.Second)
	if len(cqes) != 2 || cqes[0].UserData != 1 || cqes[1].UserData != 501 || cqes[1].Res != 0 {
		t.Fatalf("after 1st NOP: cqes = %+v, want [1(0), 501(0)]", cqes)
	}

	// 2nd NOP triggers both count=2 timeouts in submission order (502 then 522).
	g.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 2})
	g.storeWord(params.SqOff.Tail, 2)
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submit NOP 2 = (%d, %v)", n, err)
	}
	cqes = waitForCQEs(t, r, g, 3, 5*time.Second)
	if len(cqes) != 3 || cqes[0].UserData != 2 || cqes[1].UserData != 502 || cqes[2].UserData != 522 {
		t.Fatalf("after 2nd NOP: cqes = %+v, want [2, 502, 522]", cqes)
	}

	// 3rd NOP triggers count=3 (503).
	g.writeSQE(2, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 3})
	g.storeWord(params.SqOff.Tail, 3)
	if n, err := r.submitWithContext(ctx, 1); err != nil || n != 1 {
		t.Fatalf("submit NOP 3 = (%d, %v)", n, err)
	}
	cqes = waitForCQEs(t, r, g, 2, 5*time.Second)
	if len(cqes) != 2 || cqes[0].UserData != 3 || cqes[1].UserData != 503 || cqes[1].Res != 0 {
		t.Fatalf("after 3rd NOP: cqes = %+v, want [3(0), 503(0)]", cqes)
	}

	// Verify insertTimeoutLocked ordering directly when multiple targets become
	// due simultaneously: arm count=3 (603) then count=1 (601), advance
	// cqEventSeq by 3 under r.mu, and collect; 601 must precede 603.
	armTestTimeout(t, r, 603, 30*time.Second, 3, 0)
	armTestTimeout(t, r, 601, 30*time.Second, 1, 0)
	r.mu.Lock()
	r.cqEventSeq += 3
	fired := r.collectExpiredCountTimeoutsLocked()
	r.mu.Unlock()
	r.runFollowUps(ctx, fired, nil, nil)
	if len(fired) != 2 || fired[0].SQE.UserData != 601 || fired[1].SQE.UserData != 603 {
		t.Fatalf("simultaneous collect order = [%v], want [601, 603]", fired)
	}
	cqes = readAllCQEs(t, r, g)
	if len(cqes) != 2 || cqes[0].UserData != 601 || cqes[1].UserData != 603 {
		t.Fatalf("simultaneous fired CQEs = %+v, want [601, 603]", cqes)
	}
}

func TestCancelMatchRules(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "cancel-match")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)

	fileA, err := eventfd.New(ctx, k.VFS(), 0, false, 0)
	if err != nil {
		t.Fatalf("eventfd A: %v", err)
	}
	defer fileA.DecRef(ctx)
	fileB, err := eventfd.New(ctx, k.VFS(), 0, false, 0)
	if err != nil {
		t.Fatalf("eventfd B: %v", err)
	}
	defer fileB.DecRef(ctx)

	// Validation rules.
	for _, badFlags := range []uint32{
		linux.IORING_ASYNC_CANCEL_FD_FIXED, // without FD
		linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_FD,
		linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_USERDATA,
		linux.IORING_ASYNC_CANCEL_ANY | linux.IORING_ASYNC_CANCEL_OP,
		1 << 30, // unknown bit
	} {
		if err := validateCancelFlags(badFlags); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("validateCancelFlags(%#x) = %v, want EINVAL", badFlags, err)
		}
	}
	// FD_FIXED without a fixed file table returns EBADF.
	if _, _, err := resolveCancelFile(r, nil, nil, linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED, 0); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("resolveCancelFile(FD_FIXED, no table) = %v, want EBADF", err)
	}
	// Register a fixed file table with fileA at slot 0 and verify FD_FIXED resolves it.
	if err := r.registry.tryReserveFixedFiles(2); err != nil {
		t.Fatalf("tryReserveFixedFiles: %v", err)
	}
	fileA.IncRef()
	r.tableMu.Lock()
	r.files = fileTable{
		registered: true,
		slots:      []*rsrcNode{newFileRsrcNode(fileA, 0), nil},
		allocStart: 0,
		allocEnd:   2,
	}
	r.tableMu.Unlock()
	if gotFile, gotNode, err := resolveCancelFile(r, nil, nil, linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED, 0); err != nil || gotFile != fileA || gotNode == nil {
		t.Fatalf("resolveCancelFile(FD_FIXED, slot 0) = (%v, %v, %v), want (fileA, non-nil node, nil)", gotFile, gotNode, err)
	} else {
		if nf, _ := r.detachRsrcNode(gotNode); nf != nil {
			nf.DecRef(ctx)
		}
	}
	if _, _, err := resolveCancelFile(r, nil, nil, linux.IORING_ASYNC_CANCEL_FD|linux.IORING_ASYNC_CANCEL_FD_FIXED, 1); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("resolveCancelFile(FD_FIXED, empty slot 1) = %v, want EBADF", err)
	}

	newInfl := func(op uint8, ud uint64, f *vfs.FileDescription) *Request {
		if err := r.registry.tryReserveInflight(); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		r.mu.Lock()
		seq, _, _ := r.assignChainSeqsLocked(1, false)
		r.mu.Unlock()
		req := &Request{
			SQE:       linux.IOUringSqe{Opcode: op, UserData: ud},
			ring:      r,
			desc:      opTable[linux.IORING_OP_NOP],
			submitSeq: seq,
		}
		if f != nil {
			f.IncRef()
			req.file = f
		}
		req.state.Store(reqArmed)
		req.seqAccounted.Store(1)
		if !r.registerInflight(req) {
			t.Fatalf("registerInflight failed")
		}
		return req
	}

	req1 := newInfl(linux.IORING_OP_READ, 10, fileA)
	req2 := newInfl(linux.IORING_OP_READ, 20, fileA)
	req3 := newInfl(linux.IORING_OP_WRITE, 10, fileB)
	req4 := armTestTimeout(t, r, 30, 30*time.Second, 0, 0)

	// 1. FD | USERDATA matches only req1 (fileA + ud=10), leaving req2 and req3 alive.
	res := r.tryCancel(ctx, &cancelCriteria{
		flags:    linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_USERDATA,
		file:     fileA,
		userData: 10,
	})
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("cancel FD|USERDATA = %+v, want {Res:0}", res)
	}
	if req1.state.Load() != reqDone || req2.state.Load() == reqDone || req3.state.Load() == reqDone {
		t.Fatalf("after FD|USERDATA: states = (%d,%d,%d)", req1.state.Load(), req2.state.Load(), req3.state.Load())
	}

	// 2. OP | ALL matches only TIMEOUT (req4), returning count=1 while leaving
	// req2 (READ) and req3 (WRITE) armed.
	res = r.tryCancel(ctx, &cancelCriteria{
		flags:  linux.IORING_ASYNC_CANCEL_OP | linux.IORING_ASYNC_CANCEL_ALL,
		opcode: linux.IORING_OP_TIMEOUT,
	})
	if res.Err != nil || res.Res != 1 {
		t.Fatalf("cancel OP|ALL(TIMEOUT) = %+v, want {Res:1}", res)
	}
	if req4.state.Load() != reqDone || req2.state.Load() == reqDone || req3.state.Load() == reqDone {
		t.Fatalf("after OP|ALL(TIMEOUT): states = (req2=%d, req3=%d, req4=%d)", req2.state.Load(), req3.state.Load(), req4.state.Load())
	}

	// 3. Default USERDATA matches req3 (ud=10).
	res = r.tryCancel(ctx, &cancelCriteria{userData: 10})
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("cancel USERDATA=10 = %+v, want {Res:0}", res)
	}
	if req3.state.Load() != reqDone {
		t.Fatalf("req3 not cancelled by USERDATA")
	}

	// 4. ANY cancels remaining req2 and returns count=1.
	res = r.tryCancel(ctx, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ANY})
	if res.Err != nil || res.Res != 1 {
		t.Fatalf("cancel ANY = %+v, want {Res:1}", res)
	}
	if req2.state.Load() != reqDone {
		t.Fatalf("req2 not cancelled by ANY")
	}

	// 5. Subsequent ANY matches nothing. Linux v6.18 __io_async_cancel
	// returns its match count for ALL and ANY, so the result is 0.
	res = r.tryCancel(ctx, &cancelCriteria{flags: linux.IORING_ASYNC_CANCEL_ANY})
	if res.Err != nil || res.Res != 0 {
		t.Fatalf("empty cancel ANY = %+v, want {Res:0}", res)
	}
}

func TestLinkTimeoutInterruptsRunningWorkerWithEINTR(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "link-timeout-worker-eintr")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	started := make(chan struct{})
	never := make(chan struct{})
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
		SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_FSYNC, UserData: 8801},
		ring: r,
		desc: OpDesc{
			Name:  "BLOCKING_WORKER",
			Class: ClassWorker,
			Issue: func(ic *IssueContext, _ *Request) Result {
				close(started)
				err := ic.Ctx.Block(never)
				return Result{Err: err}
			},
		},
		submitSeq: baseSeq,
	}
	master.state.Store(reqIssuing)
	master.seqAccounted.Store(1)
	if !r.registerInflight(master) {
		t.Fatalf("registerInflight master failed")
	}

	lt := &Request{
		SQE:        linux.IOUringSqe{Opcode: linux.IORING_OP_LINK_TIMEOUT, UserData: 8802},
		ring:       r,
		desc:       opTable[linux.IORING_OP_LINK_TIMEOUT],
		submitSeq:  baseSeq + 1,
		linkMaster: master,
	}
	lt.state.Store(reqDeferred)
	lt.seqAccounted.Store(1)
	lt.SetArgs(&timeoutArgs{TS: linux.DurationToTimespec(25 * time.Millisecond)})
	master.linkTimeout = lt

	master.dispatchWorker(ctx)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for link-timeout master worker to start")
	}
	r.armLinkTimeout(ctx, lt)

	cqes := waitForCQEs(t, r, g, 2, 2*time.Second)
	seen := map[uint64]int32{}
	for _, c := range cqes {
		seen[c.UserData] = c.Res
	}
	wantEINTR := -int32(linuxerr.EINTR.Errno())
	wantETIME := -int32(linuxerr.ETIME.Errno())
	if seen[8801] != wantEINTR || seen[8802] != wantETIME {
		t.Fatalf("worker link-timeout cqes = %+v, want 8801:%d(-EINTR) 8802:%d(-ETIME)", seen, wantEINTR, wantETIME)
	}
}

func TestDrainWaitsForEarlierAndKeepsLaterUncancellable(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "drain-ooo-cancel")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	// Request 0 (seq=0): long armed timeout.
	req0 := armTestTimeout(t, r, 700, 30*time.Second, 0, 0)

	// Request 1 (seq=1): DRAIN NOP. Request 2 (seq=2): normal NOP behind drain.
	g.writeSQE(0, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		Flags:    linux.IOSQE_IO_DRAIN,
		UserData: 701,
	})
	g.writeSQE(1, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		UserData: 702,
	})
	g.storeWord(params.SqOff.Tail, 2)
	if n, err := r.submitWithContext(ctx, 2); err != nil || n != 2 {
		t.Fatalf("submit drain batch = (%d, %v)", n, err)
	}
	if got := readAllCQEs(t, r, g); len(got) != 0 {
		t.Fatalf("drain fired prematurely: %+v", got)
	}

	// Request 2 waits behind the drain, so Linux v6.18 io_try_cancel cannot
	// find it: the cancel returns -ENOENT, and Request 1 (DRAIN) still waits
	// for Request 0.
	res := r.tryCancel(ctx, &cancelCriteria{userData: 702})
	if !linuxerr.Equals(linuxerr.ENOENT, res.Err) {
		t.Fatalf("cancel 702 = %+v, want -ENOENT", res)
	}
	if got := readAllCQEs(t, r, g); len(got) != 0 {
		t.Fatalf("after cancelling deferred 702: got %+v, want no CQEs", got)
	}

	// Now cancel Request 0: Request 1 (DRAIN) and then Request 2 execute.
	if !req0.cancel(ctx) {
		t.Fatalf("req0.cancel returned false")
	}
	got := waitForCQEs(t, r, g, 3, 2*time.Second)
	if len(got) != 3 || got[0].UserData != 700 || got[1].UserData != 701 || got[1].Res != 0 || got[2].UserData != 702 || got[2].Res != 0 {
		t.Fatalf("after req0 cancel: got %+v, want [700(-ECANCELED), 701(0), 702(0)]", got)
	}
}

func TestTimeoutSingleWinnerRace(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "timeout-single-winner")
	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 16, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)
	mono, boot := attachTestClocks(r)
	g := mapGuestRingView(t, ctx, fd, params)

	// Race timer expiry (1ms), ASYNC_CANCEL, TIMEOUT_REMOVE, and count-timeout
	// flush on the same timeout request; exactly one CQE must be posted.
	const ud = uint64(0x9999)
	_ = armTestTimeout(t, r, ud, time.Millisecond, 1, 0)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		_ = r.tryCancel(ctx, &cancelCriteria{userData: ud})
	}()
	go func() {
		defer wg.Done()
		remReq := &Request{
			SQE:  linux.IOUringSqe{Opcode: linux.IORING_OP_TIMEOUT_REMOVE, AddrOrSpliceOff: ud},
			ring: r,
		}
		remReq.SetArgs(&timeoutRemoveArgs{TargetUserData: ud})
		if res := issueTimeoutRemove(&IssueContext{Ctx: ctx, Ring: r}, remReq); res.postFinish != nil {
			res.postFinish.finishFromIssuing(ctx, Result{Err: res.postFinishErr}, true)
		}
	}()
	go func() {
		defer wg.Done()
		g.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1})
		g.storeWord(params.SqOff.Tail, 1)
		_, _ = r.submitWithContext(ctx, 1)
	}()
	wg.Wait()

	cqes := waitForCQEs(t, r, g, 2, 2*time.Second)
	time.Sleep(5 * time.Millisecond)
	cqes = append(cqes, readAllCQEs(t, r, g)...)

	timeoutCount := 0
	for _, cqe := range cqes {
		if cqe.UserData == ud {
			timeoutCount++
		}
	}
	if timeoutCount != 1 {
		t.Fatalf("timeout posted %d CQEs, want exactly 1: %+v", timeoutCount, cqes)
	}

	if r.Clock() != mono {
		t.Fatalf("default clock != MonotonicClock")
	}
	r.mu.Lock()
	r.clockID = linux.CLOCK_BOOTTIME
	r.mu.Unlock()
	if r.Clock() != boot {
		t.Fatalf("registered clock != BoottimeClock")
	}
}
