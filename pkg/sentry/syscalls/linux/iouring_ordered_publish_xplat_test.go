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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// linkTimeoutExpiryRounds repeats each expiry so that an unordered
// publication shows up even when the race goes the right way once.
const linkTimeoutExpiryRounds = 10

// linkTimeoutExpiry is the LINK_TIMEOUT of the expiry tests.
const linkTimeoutExpiry = 5 * time.Millisecond

// runLinkTimeoutExpiryRounds calls submit and then check until
// linkTimeoutExpiryRounds rounds had their READ parked before the
// LINK_TIMEOUT could expire. The engine arms the timer before it parks the
// READ. On a slow host the timer can expire in between; it then claims no
// master, and the CQE order is not defined. check gets parked=false for such a
// round and must not require an order.
func runLinkTimeoutExpiryRounds(task *kernel.Task, submit func() error, check func(round int, parked bool) error) error {
	const maxRounds = 20 * linkTimeoutExpiryRounds
	clock := task.Kernel().MonotonicClock()
	parkedRounds := 0
	for round := range maxRounds {
		start := clock.Now()
		if err := submit(); err != nil {
			return err
		}
		parked := clock.Now().Sub(start) < linkTimeoutExpiry
		if err := check(round, parked); err != nil {
			return err
		}
		if parked {
			parkedRounds++
		}
		if parkedRounds == linkTimeoutExpiryRounds {
			return nil
		}
	}
	return fmt.Errorf("READ parked before the LINK_TIMEOUT expiry in %d of %d rounds, want %d", parkedRounds, maxRounds, linkTimeoutExpiryRounds)
}

// checkExpiryResults requires the READ (user data 1) to complete with
// -ECANCELED and its LINK_TIMEOUT (user data 2) with -ETIME, in any order.
func checkExpiryResults(round int, cqes []linux.IOUringCqe) error {
	want := map[uint64]int32{
		1: -int32(linuxerr.ECANCELED.Errno()),
		2: -int32(linuxerr.ETIME.Errno()),
	}
	for _, c := range cqes {
		if res, ok := want[c.UserData]; ok && c.Res == res {
			delete(want, c.UserData)
		}
	}
	if len(want) != 0 {
		return fmt.Errorf("round %d: CQEs = %+v, missing results %v", round, cqes, want)
	}
	return nil
}

// TestIOUringLinkTimeoutExpiryPostsMasterBeforeTimeoutCQE lets a real
// LINK_TIMEOUT timer expire on a READ parked on an empty pipe. The master
// CQE (-ECANCELED) must precede the LINK_TIMEOUT CQE (-ETIME), also when
// both CQEs go to the CQ overflow list.
func TestIOUringLinkTimeoutExpiryPostsMasterBeforeTimeoutCQE(t *testing.T) {
	for _, tc := range []struct {
		name     string
		overflow bool
	}{
		{name: "cq"},
		{name: "cq overflow", overflow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-lt-expiry-order")
			h.run(t, func(task *kernel.Task) error {
				return linkTimeoutExpiryOrder(task, h.scratch, tc.overflow)
			})
		})
	}
}

// ltOrderCQEntries is the CQ size of the LINK_TIMEOUT ordering rings.
const ltOrderCQEntries = 4

// ltOrderRig holds a small ring and an empty pipe for the LINK_TIMEOUT
// ordering tests. A READ of rPipe linked to a LINK_TIMEOUT at tsAddr forms
// each chain.
type ltOrderRig struct {
	task     *kernel.Task
	ring     *taskRingHelper
	rPipe    int32
	wPipe    int32
	tsAddr   hostarch.Addr
	bufAddr  hostarch.Addr
	overflow bool
}

// newLTOrderRig sets up the ring, the pipe, and a LINK_TIMEOUT timespec of
// timeout in scratch.
func newLTOrderRig(task *kernel.Task, scratch hostarch.Addr, timeout time.Duration, overflow bool) (*ltOrderRig, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 4, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, ltOrderCQEntries)
	if err != nil {
		return nil, err
	}
	rPipe, wPipe, err := makeFileOpsPipeFDs(task, scratch+2048)
	if err != nil {
		return nil, err
	}
	ts := linux.DurationToTimespec(timeout)
	tsAddr := scratch + 2100
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return nil, err
	}
	return &ltOrderRig{
		task:     task,
		ring:     &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr},
		rPipe:    rPipe,
		wPipe:    wPipe,
		tsAddr:   tsAddr,
		bufAddr:  scratch + 2160,
		overflow: overflow,
	}, nil
}

// submitChain fills the CQ with NOP CQEs when r.overflow is set, so both CQEs
// of the chain go to the overflow list. It then submits the chain.
func (r *ltOrderRig) submitChain() error {
	if r.overflow {
		fill := make([]rawIOUringSQE, ltOrderCQEntries)
		for i := range fill {
			fill[i] = rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 0xf00 + uint64(i)}
		}
		if err := r.ring.submitBatch(fill); err != nil {
			return err
		}
	}
	return r.ring.submitBatch([]rawIOUringSQE{
		{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_LINK, fd: r.rPipe, addr: uint64(r.bufAddr), length: 8, userData: 1},
		{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(r.tsAddr), length: 1, userData: 2},
	})
}

// awaitOverflowAndDrainFill waits for IORING_SQ_CQ_OVERFLOW, runs settle,
// and then consumes the NOP CQEs that filled the CQ.
func (r *ltOrderRig) awaitOverflowAndDrainFill(round int, settle func()) error {
	if err := waitCQOverflowFlag(r.task, r.ring.ringsAddr, r.ring.params); err != nil {
		return fmt.Errorf("round %d: %w", round, err)
	}
	settle()
	if _, err := r.ring.waitN(ltOrderCQEntries); err != nil {
		return fmt.Errorf("round %d: drain fill CQEs: %w", round, err)
	}
	return nil
}

// checkMasterThenTimeout waits for the two chain CQEs and requires the master
// CQE with wantMaster before the LINK_TIMEOUT CQE with wantTimeout.
func (r *ltOrderRig) checkMasterThenTimeout(round int, wantMaster, wantTimeout int32) error {
	cqes, err := r.ring.waitN(2)
	if err != nil {
		return fmt.Errorf("round %d: %w", round, err)
	}
	if cqes[0].UserData != 1 || cqes[0].Res != wantMaster || cqes[1].UserData != 2 || cqes[1].Res != wantTimeout {
		return fmt.Errorf("round %d: CQEs = [%d:%d, %d:%d], want [1:%d, 2:%d] (master before LINK_TIMEOUT)",
			round, cqes[0].UserData, cqes[0].Res, cqes[1].UserData, cqes[1].Res, wantMaster, wantTimeout)
	}
	return nil
}

func linkTimeoutExpiryOrder(task *kernel.Task, scratch hostarch.Addr, overflow bool) error {
	r, err := newLTOrderRig(task, scratch, linkTimeoutExpiry, overflow)
	if err != nil {
		return err
	}
	wantMaster := -int32(linuxerr.ECANCELED.Errno())
	wantTimeout := -int32(linuxerr.ETIME.Errno())

	return runLinkTimeoutExpiryRounds(task, r.submitChain, func(round int, parked bool) error {
		if overflow {
			// Let the timer expire while the CQ stays full, then free it.
			if err := r.awaitOverflowAndDrainFill(round, func() { time.Sleep(20 * time.Millisecond) }); err != nil {
				return err
			}
		}
		if parked {
			return r.checkMasterThenTimeout(round, wantMaster, wantTimeout)
		}
		cqes, err := r.ring.waitN(2)
		if err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		return checkExpiryResults(round, cqes)
	})
}

// TestIOUringLinkTimeoutDisarmPostsMasterBeforeTimeoutCQE completes a READ
// parked on an empty pipe with a write, before its LINK_TIMEOUT expires.
// The master CQE must precede the disarmed LINK_TIMEOUT CQE (-ECANCELED),
// as on the inline completion path and in Linux v6.12
// io_uring/timeout.c:io_disarm_next, also when both go to CQ overflow.
func TestIOUringLinkTimeoutDisarmPostsMasterBeforeTimeoutCQE(t *testing.T) {
	for _, tc := range []struct {
		name     string
		overflow bool
	}{
		{name: "cq"},
		{name: "cq overflow", overflow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-lt-disarm-order")
			h.run(t, func(task *kernel.Task) error {
				return linkTimeoutDisarmOrder(task, h.scratch, tc.overflow)
			})
		})
	}
}

func linkTimeoutDisarmOrder(task *kernel.Task, scratch hostarch.Addr, overflow bool) error {
	r, err := newLTOrderRig(task, scratch, time.Minute, overflow)
	if err != nil {
		return err
	}
	w := task.GetFile(r.wPipe)
	if w == nil {
		return fmt.Errorf("GetFile(%d) returned nil", r.wPipe)
	}
	defer w.DecRef(task)
	wantTimeout := -int32(linuxerr.ECANCELED.Errno())
	for round := range linkTimeoutExpiryRounds {
		if err := r.submitChain(); err != nil {
			return err
		}
		if _, err := w.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if overflow {
			if err := r.completeWokenReadIntoOverflow(round); err != nil {
				return err
			}
		}
		if err := r.checkMasterThenTimeout(round, 1, wantTimeout); err != nil {
			return err
		}
	}
	return nil
}

// completeWokenReadIntoOverflow runs io_uring_enter(GETEVENTS) so the task
// work of the pipe wake completes the READ while the CQ stays full. It then
// waits for the overflow flag and drains the NOP CQEs.
func (r *ltOrderRig) completeWokenReadIntoOverflow(round int) error {
	if _, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ring.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_GETEVENTS},
	}); err != nil {
		return fmt.Errorf("round %d: enter(GETEVENTS): %w", round, err)
	}
	return r.awaitOverflowAndDrainFill(round, func() {})
}

// waitCQOverflowFlag waits until the ring sets IORING_SQ_CQ_OVERFLOW.
func waitCQOverflowFlag(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		flags, err := getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if flags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW set", flags)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIOUringLinkTimeoutExpiryPostsTimeoutBeforeMasterFollowUps lets a real
// LINK_TIMEOUT expire on a READ parked on an empty pipe. The master's
// follow-ups, a hard-linked successor or a count TIMEOUT that the master
// CQE fires, must post after the LINK_TIMEOUT CQE, as Linux posts both
// CQEs of io_req_task_link_timeout before any follow-up runs.
func TestIOUringLinkTimeoutExpiryPostsTimeoutBeforeMasterFollowUps(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count bool
	}{
		{name: "hardlink successor"},
		{name: "count timeout", count: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-lt-expiry-followups")
			h.run(t, func(task *kernel.Task) error {
				return linkTimeoutExpiryFollowUpOrder(task, h.scratch, tc.count)
			})
		})
	}
}

// linkTimeoutFollowUpChain returns a READ of rPipe hard-linked to a
// LINK_TIMEOUT at tsAddr and the user data order the CQEs must follow. With
// count, a count=1 TIMEOUT at longTSAddr fires on the master CQE; otherwise a
// NOP follows the LINK_TIMEOUT.
func linkTimeoutFollowUpChain(count bool, rPipe int32, tsAddr, longTSAddr, bufAddr hostarch.Addr) ([]rawIOUringSQE, []uint64) {
	read := rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_HARDLINK, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 1}
	lt := rawIOUringSQE{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 2}
	if count {
		// A count=1 TIMEOUT fires on the master CQE.
		return []rawIOUringSQE{
			{opcode: linux.IORING_OP_TIMEOUT, addr: uint64(longTSAddr), length: 1, off: 1, userData: 10},
			read,
			lt,
		}, []uint64{1, 2, 10}
	}
	// The LINK_TIMEOUT's IO_LINK carries the chain on to the NOP.
	lt.flags = linux.IOSQE_IO_LINK
	return []rawIOUringSQE{read, lt, {opcode: linux.IORING_OP_NOP, userData: 3}}, []uint64{1, 2, 3}
}

func linkTimeoutExpiryFollowUpOrder(task *kernel.Task, scratch hostarch.Addr, count bool) error {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return err
	}
	ring := &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	rPipe, _, err := makeFileOpsPipeFDs(task, scratch+2048)
	if err != nil {
		return err
	}
	ts := linux.DurationToTimespec(linkTimeoutExpiry)
	tsAddr := scratch + 2100
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return err
	}
	longTS := linux.DurationToTimespec(time.Minute)
	longTSAddr := scratch + 2120
	if _, err := longTS.CopyOut(task, longTSAddr); err != nil {
		return err
	}
	bufAddr := scratch + 2160
	wantMaster := -int32(linuxerr.ECANCELED.Errno())
	wantTimeout := -int32(linuxerr.ETIME.Errno())

	sqes, want := linkTimeoutFollowUpChain(count, rPipe, tsAddr, longTSAddr, bufAddr)
	submit := func() error { return ring.submitBatch(sqes) }
	return runLinkTimeoutExpiryRounds(task, submit, func(round int, parked bool) error {
		cqes, err := ring.waitN(3)
		if err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		if !parked {
			return checkExpiryResults(round, cqes)
		}
		got := []uint64{cqes[0].UserData, cqes[1].UserData, cqes[2].UserData}
		if got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || cqes[0].Res != wantMaster || cqes[1].Res != wantTimeout {
			return fmt.Errorf("round %d: CQEs = %+v, want user data %v with master %d then LINK_TIMEOUT %d", round, cqes, want, wantMaster, wantTimeout)
		}
		return nil
	})
}

// TestIOUringImmediateLinkTimeoutUpdatePostsTimeoutBeforeMasterFollowUps
// expires a LINK_TIMEOUT at once with a linked timeout update (both update
// flags, as liburing io_uring_prep_timeout_update sends) and a zero timespec
// while its READ master waits on an empty pipe. The master's
// hard-linked successor must post after the LINK_TIMEOUT CQE, as on a
// timer expiry.
func TestIOUringImmediateLinkTimeoutUpdatePostsTimeoutBeforeMasterFollowUps(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-lt-update-followups")
	h.run(t, func(task *kernel.Task) error {
		return linkTimeoutUpdateFollowUpOrder(task, h.scratch)
	})
}

func linkTimeoutUpdateFollowUpOrder(task *kernel.Task, scratch hostarch.Addr) error {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return err
	}
	ring := &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	rPipe, _, err := makeFileOpsPipeFDs(task, scratch+2048)
	if err != nil {
		return err
	}
	longTS := linux.DurationToTimespec(time.Minute)
	longTSAddr := scratch + 2120
	if _, err := longTS.CopyOut(task, longTSAddr); err != nil {
		return err
	}
	var zeroTS linux.Timespec
	zeroTSAddr := scratch + 2140
	if _, err := zeroTS.CopyOut(task, zeroTSAddr); err != nil {
		return err
	}
	bufAddr := scratch + 2160
	for round := range linkTimeoutExpiryRounds {
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_HARDLINK, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 1},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, flags: linux.IOSQE_IO_LINK, addr: uint64(longTSAddr), length: 1, userData: 2},
			{opcode: linux.IORING_OP_NOP, userData: 3},
		}); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_TIMEOUT_REMOVE, addr: 2, off: uint64(zeroTSAddr), opFlags: linux.IORING_TIMEOUT_UPDATE | linux.IORING_LINK_TIMEOUT_UPDATE, userData: 4},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(4)
		if err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		pos := map[uint64]int{}
		for i, c := range cqes {
			pos[c.UserData] = i
		}
		if len(pos) != 4 || pos[1] > pos[2] || pos[2] > pos[3] {
			return fmt.Errorf("round %d: CQEs = %+v, want READ(1) then LINK_TIMEOUT(2) then its successor(3)", round, cqes)
		}
		if cqes[pos[2]].Res != -int32(linuxerr.ETIME.Errno()) {
			return fmt.Errorf("round %d: LINK_TIMEOUT CQE = %+v, want -ETIME", round, cqes[pos[2]])
		}
	}
	return nil
}
