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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// linkTimeoutExpiryRounds repeats each expiry so that an unordered
// publication shows up even when the race goes the right way once.
const linkTimeoutExpiryRounds = 10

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

func linkTimeoutExpiryOrder(task *kernel.Task, scratch hostarch.Addr, overflow bool) error {
	const cqEntries = 4
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 4, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, cqEntries)
	if err != nil {
		return err
	}
	ring := &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	rPipe, _, err := makeFileOpsPipeFDs(task, scratch+2048, 0)
	if err != nil {
		return err
	}
	ts := linux.DurationToTimespec(2 * time.Millisecond)
	tsAddr := scratch + 2100
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return err
	}
	bufAddr := scratch + 2160
	wantMaster := -int32(linuxerr.ECANCELED.Errno())
	wantTimeout := -int32(linuxerr.ETIME.Errno())

	for round := range linkTimeoutExpiryRounds {
		if overflow {
			// Fill the CQ so both CQEs of the chain go to the overflow
			// list.
			fill := make([]rawIOUringSQE, cqEntries)
			for i := range fill {
				fill[i] = rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 0xf00 + uint64(i)}
			}
			if err := ring.submitBatch(fill); err != nil {
				return err
			}
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_LINK, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 1},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 2},
		}); err != nil {
			return err
		}
		if overflow {
			if err := waitCQOverflowFlag(task, ringsAddr, params); err != nil {
				return fmt.Errorf("round %d: %w", round, err)
			}
			// Let the timer expire while the CQ stays full, then free it.
			time.Sleep(20 * time.Millisecond)
			if _, err := ring.waitN(cqEntries); err != nil {
				return fmt.Errorf("round %d: drain fill CQEs: %w", round, err)
			}
		}
		cqes, err := ring.waitN(2)
		if err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		if cqes[0].UserData != 1 || cqes[0].Res != wantMaster || cqes[1].UserData != 2 || cqes[1].Res != wantTimeout {
			return fmt.Errorf("round %d: CQEs = [%d:%d, %d:%d], want [1:%d, 2:%d] (master before LINK_TIMEOUT)",
				round, cqes[0].UserData, cqes[0].Res, cqes[1].UserData, cqes[1].Res, wantMaster, wantTimeout)
		}
	}
	return nil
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
	const cqEntries = 4
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 4, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, cqEntries)
	if err != nil {
		return err
	}
	ring := &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	rPipe, wPipe, err := makeFileOpsPipeFDs(task, scratch+2048, 0)
	if err != nil {
		return err
	}
	ts := linux.DurationToTimespec(time.Minute)
	tsAddr := scratch + 2100
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return err
	}
	w := task.GetFile(wPipe)
	if w == nil {
		return fmt.Errorf("GetFile(%d) returned nil", wPipe)
	}
	defer w.DecRef(task)
	wantTimeout := -int32(linuxerr.ECANCELED.Errno())
	for round := range linkTimeoutExpiryRounds {
		if overflow {
			fill := make([]rawIOUringSQE, cqEntries)
			for i := range fill {
				fill[i] = rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 0xf00 + uint64(i)}
			}
			if err := ring.submitBatch(fill); err != nil {
				return err
			}
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_LINK, fd: rPipe, addr: uint64(scratch + 2160), length: 8, userData: 1},
			{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 2},
		}); err != nil {
			return err
		}
		if _, err := w.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if overflow {
			// The pipe wake completes the READ through task work, which
			// io_uring_enter(GETEVENTS) runs while the CQ stays full.
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_GETEVENTS},
			}); err != nil {
				return fmt.Errorf("round %d: enter(GETEVENTS): %w", round, err)
			}
			if err := waitCQOverflowFlag(task, ringsAddr, params); err != nil {
				return fmt.Errorf("round %d: %w", round, err)
			}
			if _, err := ring.waitN(cqEntries); err != nil {
				return fmt.Errorf("round %d: drain fill CQEs: %w", round, err)
			}
		}
		cqes, err := ring.waitN(2)
		if err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		if cqes[0].UserData != 1 || cqes[0].Res != 1 || cqes[1].UserData != 2 || cqes[1].Res != wantTimeout {
			return fmt.Errorf("round %d: CQEs = [%d:%d, %d:%d], want [1:1, 2:%d] (master before LINK_TIMEOUT)",
				round, cqes[0].UserData, cqes[0].Res, cqes[1].UserData, cqes[1].Res, wantTimeout)
		}
	}
	return nil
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

// blockingFaultMappable models host-backed memory whose page fault blocks
// in a host call that cannot be interrupted. Translate closes started and
// returns EFAULT only after release closes. It runs on whichever goroutine
// touches the page.
type blockingFaultMappable struct {
	startOnce sync.Once
	started   chan struct{}
	release   chan struct{}
}

func (*blockingFaultMappable) AddMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (*blockingFaultMappable) RemoveMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

func (*blockingFaultMappable) CopyMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (m *blockingFaultMappable) Translate(context.Context, memmap.MappableRange, memmap.MappableRange, hostarch.AccessType) ([]memmap.Translation, error) {
	m.startOnce.Do(func() { close(m.started) })
	<-m.release
	return nil, linuxerr.EFAULT
}

func (*blockingFaultMappable) MayUseHugepages() bool { return false }

func (*blockingFaultMappable) InvalidateUnsavable(context.Context) error { return nil }

// fillTCPSendBuffer sends on fd with MSG_DONTWAIT until the socket stays
// full across a short pause, so a later blocking send parks.
func fillTCPSendBuffer(task *kernel.Task, fd int32) error {
	chunk := 4 * hostarch.PageSize
	buf, err := mmapTaskAnonPages(task, 4)
	if err != nil {
		return err
	}
	for full, total := 0, 0; full < 3; {
		n, _, err := SendTo(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(buf)},
			{Value: uintptr(chunk)},
			{Value: linux.MSG_DONTWAIT},
			{Value: 0},
			{Value: 0},
		})
		switch {
		case err == nil:
			full = 0
			if total += int(n); total > 256<<20 {
				return fmt.Errorf("the TCP socket took %d bytes without filling", total)
			}
		case linuxerr.Equals(linuxerr.ErrWouldBlock, err):
			// Loopback delivery can free room after a short delay.
			full++
			time.Sleep(20 * time.Millisecond)
		default:
			return fmt.Errorf("send(MSG_DONTWAIT): %w", err)
		}
	}
	return nil
}

// TestIOUringSendZCCancelOnNonSQPollOffloadsCountTimeoutFollowUp shares a
// non-SQPOLL ring between process P1, which parks a SEND_ZC on a full TCP
// socket, and process P2, which arms TIMEOUT(count=1) linked to a tmpfs
// READ into a page whose fault blocks. Exit of P1 cancels the SEND_ZC on
// its task goroutine. Its CQE pair [-ECANCELED|F_MORE, F_NOTIF] fires the
// count timeout. The exit must not run that follow-up, or the linked READ,
// itself: Kernel.Pause would wait for it. The CQEs must also keep the pair
// together: [SEND_ZC F_MORE, SEND_ZC F_NOTIF, TIMEOUT, READ].
func TestIOUringSendZCCancelOnNonSQPollOffloadsCountTimeoutFollowUp(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-cancel-follow-up", withIOUringTestNetwork(t))
	bm := &blockingFaultMappable{started: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	releaseFault := func() { releaseOnce.Do(func() { close(bm.release) }) }
	t.Cleanup(releaseFault)

	const (
		sendUD    = 0x7c01
		timeoutUD = 0x7c02
		readUD    = 0x7c03
	)
	var (
		ringFD              int32
		params              linux.IOUringParams
		ringsAddr, sqesAddr hostarch.Addr
		client              int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		page, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		if client, _, err = loopbackTCPPair(task, page); err != nil {
			return err
		}
		return fillTCPSendBuffer(task, client)
	})

	// P1 shares the descriptor table, maps the ring, and parks a SEND_ZC
	// that it owns.
	p1 := spawnPeerTaskWithCreds(t, h, h.task.Credentials(), h.task.FDTable())
	p1.run(t, func(task *kernel.Task) error {
		p1Rings, p1SQEs, err := mapRingForTask(task, ringFD, params, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		payload, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		if err := putUserSQE(task, p1SQEs, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_SEND_ZC,
			Fd:              client,
			AddrOrSpliceOff: uint64(payload),
			Len:             64,
			UserData:        sendUD,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, p1Rings+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("enter(SEND_ZC) = (%d, %v), want 1", n, err)
		}
		return nil
	})

	// P2 arms TIMEOUT(count=1) linked to a READ into the blocking page.
	h.run(t, func(task *kernel.Task) error {
		if tail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || tail != 0 {
			return fmt.Errorf("CQ tail after SEND_ZC = (%d, %v), want 0: the SEND_ZC did not park", tail, err)
		}
		fileFD, err := openTmpfsFileFD(task, "/sendzc-follow-up", linux.O_RDWR|linux.O_CREAT)
		if err != nil {
			return err
		}
		file := task.GetFile(fileFD)
		if file == nil {
			return fmt.Errorf("GetFile(%d) returned nil", fileFD)
		}
		_, err = file.PWrite(task, usermem.BytesIOSequence([]byte("follow-up")), 0, vfs.WriteOptions{})
		file.DecRef(task)
		if err != nil {
			return err
		}
		blockAddr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
			Mappable: bm,
		})
		if err != nil {
			return err
		}
		ts := linux.Timespec{Sec: 60}
		tsAddr := h.scratch + 2048
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_TIMEOUT,
			Flags:            linux.IOSQE_IO_LINK,
			Fd:               -1,
			AddrOrSpliceOff:  uint64(tsAddr),
			Len:              1,
			OffOrAddrOrCmdOp: 1,
			UserData:         timeoutUD,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              fileFD,
			AddrOrSpliceOff: uint64(blockAddr),
			Len:             8,
			UserData:        readUD,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2},
		}); err != nil || n != 2 {
			return fmt.Errorf("enter(TIMEOUT, READ) = (%d, %v), want 2", n, err)
		}
		return nil
	})

	// Exit of P1 cancels its SEND_ZC on the P1 task goroutine.
	if err := h.k.SendExternalSignalThreadGroup(p1.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL P1: %v", err)
	}
	select {
	case <-bm.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the linked READ never faulted on the blocking page")
	}
	exited := make(chan struct{})
	go func() {
		p1.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		releaseFault()
		<-exited
		t.Fatal("exit of P1 ran the count timeout follow-up and its linked READ inline (Kernel.Pause waits for this goroutine)")
	}
	pauseDone := make(chan struct{})
	go func() {
		h.k.Pause()
		close(pauseDone)
	}()
	select {
	case <-pauseDone:
		h.k.Unpause()
	case <-time.After(5 * time.Second):
		releaseFault()
		<-pauseDone
		h.k.Unpause()
		t.Fatal("Kernel.Pause blocked behind the follow-up of the SEND_ZC cancel")
	}
	releaseFault()

	notifFlags := uint32(linux.IORING_CQE_F_NOTIF)
	want := []linux.IOUringCqe{
		{UserData: sendUD, Res: -int32(linuxerr.ECANCELED.Errno()), Flags: linux.IORING_CQE_F_MORE},
		{UserData: sendUD, Res: 0, Flags: notifFlags},
		{UserData: timeoutUD, Res: 0},
		{UserData: readUD, Res: -int32(linuxerr.EFAULT.Errno())},
	}
	h.run(t, func(task *kernel.Task) error {
		if _, err := ioUringEnterBounded(task, ringFD, 0, uint32(len(want)), 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		for i, w := range want {
			got, err := getUserCQE(task, ringsAddr, params, uint32(i))
			if err != nil {
				return err
			}
			if got.UserData != w.UserData || got.Res != w.Res || got.Flags != w.Flags {
				return fmt.Errorf("CQE %d = {%#x %d %#x}, want {%#x %d %#x}", i, got.UserData, got.Res, got.Flags, w.UserData, w.Res, w.Flags)
			}
		}
		return nil
	})
	if st := iouring.SandboxStats(h.k); st.Inflight != 0 {
		t.Fatalf("stats after the follow-ups = %+v, want nothing inflight", st)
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

func linkTimeoutExpiryFollowUpOrder(task *kernel.Task, scratch hostarch.Addr, count bool) error {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return err
	}
	ring := &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
	rPipe, _, err := makeFileOpsPipeFDs(task, scratch+2048, 0)
	if err != nil {
		return err
	}
	ts := linux.DurationToTimespec(2 * time.Millisecond)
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

	for round := range linkTimeoutExpiryRounds {
		var sqes []rawIOUringSQE
		want := []uint64{1, 2, 3}
		if count {
			// A count=1 TIMEOUT fires on the master CQE.
			sqes = append(sqes, rawIOUringSQE{opcode: linux.IORING_OP_TIMEOUT, addr: uint64(longTSAddr), length: 1, off: 1, userData: 10})
			want = []uint64{1, 2, 10}
		}
		lt := rawIOUringSQE{opcode: linux.IORING_OP_LINK_TIMEOUT, addr: uint64(tsAddr), length: 1, userData: 2}
		if !count {
			// The LINK_TIMEOUT's IO_LINK carries the chain on to the NOP.
			lt.flags = linux.IOSQE_IO_LINK
		}
		sqes = append(sqes,
			rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_IO_HARDLINK, fd: rPipe, addr: uint64(bufAddr), length: 8, userData: 1},
			lt,
		)
		if !count {
			sqes = append(sqes, rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: 3})
		}
		if err := ring.submitBatch(sqes); err != nil {
			return err
		}
		cqes, err := ring.waitN(3)
		if err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		got := []uint64{cqes[0].UserData, cqes[1].UserData, cqes[2].UserData}
		if got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || cqes[0].Res != wantMaster || cqes[1].Res != wantTimeout {
			return fmt.Errorf("round %d: CQEs = %+v, want user data %v with master %d then LINK_TIMEOUT %d", round, cqes, want, wantMaster, wantTimeout)
		}
	}
	return nil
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
	rPipe, _, err := makeFileOpsPipeFDs(task, scratch+2048, 0)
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
