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
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func reapCQEsBounded(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr hostarch.Addr, cqHead *uint32, want int) ([]linux.IOUringCqe, error) {
	out := make([]linux.IOUringCqe, 0, want)
	deadline := time.Now().Add(defaultTestEnterTimeout)
	for len(out) < want {
		rem := time.Until(deadline)
		if rem <= 0 {
			return out, fmt.Errorf("timed out reaping %d CQEs (got %d: %+v)", want, len(out), out)
		}
		tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return out, err
		}
		for *cqHead != tail && len(out) < want {
			c, err := popUserCQE(task, params, ringsAddr, cqHead)
			if err != nil {
				return out, err
			}
			out = append(out, c)
		}
		if len(out) >= want {
			break
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, uint32(want-len(out)), 0, rem); err != nil {
			if linuxerr.Equals(linuxerr.EINTR, err) || linuxerr.Equals(linuxerr.ErrInterrupted, err) || linuxerr.Equals(linuxerr.ERESTART_RESTARTBLOCK, err) {
				runtime.Gosched()
				continue
			}
			return out, err
		}
	}
	return out, nil
}

func waitIOUringRingsReleased(t *testing.T, h *ioUringTaskHarness, what string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if st := iouring.SandboxStats(h.k); st.Rings == 0 && st.Workers == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	buf := make([]byte, 8<<20)
	n := runtime.Stack(buf, true)
	var out []string
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if strings.Contains(g, "iouring.") {
			out = append(out, g)
		}
	}
	t.Fatalf("%s: rings never released.\n%s", what, strings.Join(out, "\n\n"))
}

// TestIOUringNetworkShortIOLinkBehavior verifies Linux v6.12 short-I/O link
// breaking rules: RECV, RECVMSG, and SEND only break an IOSQE_IO_LINK chain on
// short transfer or EOF when MSG_WAITALL is set, while SPLICE and TEE always
// break a link on any short transfer or EOF.
func TestIOUringNetworkShortIOLinkBehavior(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-shortio-links")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 32, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		svAddr := h.scratch + 512
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM | linux.SOCK_NONBLOCK)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		var svRaw [8]byte
		if _, err := task.CopyInBytes(svAddr, svRaw[:]); err != nil {
			return err
		}
		sockA := int32(hostarch.ByteOrder.Uint32(svRaw[0:4]))
		sockB := int32(hostarch.ByteOrder.Uint32(svRaw[4:8]))

		bufAddr := h.scratch + 640
		msgAddr := h.scratch + 768
		iovAddr := h.scratch + 896
		var sqTail, cqHead uint32

		writeAllToSock := func(fd int32, data []byte) error {
			f := task.GetFile(fd)
			if f == nil {
				return linuxerr.EBADF
			}
			defer f.DecRef(task)
			_, err := f.Write(task, usermem.BytesIOSequence(data), vfs.WriteOptions{})
			return err
		}

		// 1. Short RECV WITHOUT MSG_WAITALL must NOT break a linked NOP.
		if err := writeAllToSock(sockA, []byte("hi")); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_IO_LINK,
			fd:       sockB,
			addr:     uint64(bufAddr),
			length:   16,
			userData: 1,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 2,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c1, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c2, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c1.Res != 2 || c2.Res != 0 {
			return fmt.Errorf("short RECV without MSG_WAITALL broke link: c1=%+v c2=%+v, want (2, 0)", c1, c2)
		}

		// 2. Short RECVMSG WITHOUT MSG_WAITALL must NOT break a linked NOP.
		if err := writeAllToSock(sockA, []byte("abc")); err != nil {
			return err
		}
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(bufAddr), 16}}); err != nil {
			return err
		}
		msg := MessageHeader64{Iov: uint64(iovAddr), IovLen: 1}
		msgBytes := make([]byte, msg.SizeBytes())
		msg.MarshalUnsafe(msgBytes)
		if _, err := task.CopyOutBytes(msgAddr, msgBytes); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECVMSG,
			flags:    linux.IOSQE_IO_LINK,
			fd:       sockB,
			addr:     uint64(msgAddr),
			length:   1,
			userData: 3,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 4,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c3, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c4, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c3.Res != 3 || c4.Res != 0 {
			return fmt.Errorf("short RECVMSG without MSG_WAITALL broke link: c3=%+v c4=%+v, want (3, 0)", c3, c4)
		}

		// 3. Stream EOF on RECV WITHOUT MSG_WAITALL must NOT break link; WITH
		// MSG_WAITALL it MUST break the link.
		if _, _, err := Shutdown(task, 0, arch.SyscallArguments{
			{Value: uintptr(sockA)},
			{Value: linux.SHUT_WR},
		}); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_IO_LINK,
			fd:       sockB,
			addr:     uint64(bufAddr),
			length:   16,
			userData: 5,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 6,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c5, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c6, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c5.Res != 0 || c6.Res != 0 {
			return fmt.Errorf("EOF RECV without MSG_WAITALL broke link: c5=%+v c6=%+v, want (0, 0)", c5, c6)
		}

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_IO_LINK,
			fd:       sockB,
			addr:     uint64(bufAddr),
			length:   16,
			opFlags:  linux.MSG_WAITALL,
			userData: 7,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 8,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c7, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c8, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c7.Res != 0 || c8.Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("EOF RECV with MSG_WAITALL did not break link: c7=%+v c8=%+v, want (0, -ECANCELED)", c7, c8)
		}

		// 4. Short SPLICE and short TEE MUST break a linked NOP.
		inRFD, _, inRF, inWF, err := makePipeFDs(task, h.scratch+1024)
		if err != nil {
			return err
		}
		defer inRF.DecRef(task)
		defer inWF.DecRef(task)
		outRFD, outWFD, outRF, outWF, err := makePipeFDs(task, h.scratch+1056)
		if err != nil {
			return err
		}
		defer outRF.DecRef(task)
		defer outWF.DecRef(task)
		_ = outRFD
		if _, err := inWF.Write(task, usermem.BytesIOSequence([]byte("abcd")), vfs.WriteOptions{}); err != nil {
			return err
		}

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_TEE,
			flags:    linux.IOSQE_IO_LINK,
			fd:       outWFD,
			spliceFD: inRFD,
			length:   16,
			userData: 9,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 10,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c9, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c10, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c9.Res != 4 || c10.Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("short TEE did not break link: c9=%+v c10=%+v, want (4, -ECANCELED)", c9, c10)
		}

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SPLICE,
			flags:    linux.IOSQE_IO_LINK,
			fd:       outWFD,
			spliceFD: inRFD,
			addr:     ^uint64(0),
			off:      ^uint64(0),
			length:   16,
			userData: 11,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 12,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c11, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c12, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c11.Res != 4 || c12.Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("short SPLICE did not break link: c11=%+v c12=%+v, want (4, -ECANCELED)", c11, c12)
		}
		return nil
	})
}

// TestIOUringSendMsgControlCopiedAtIssueAndPrepCopyLimits verifies that
// SENDMSG does not pin control buffers at prep time, that MaxPrepCopyBytes caps
// parked prep-copied data (returning ENOMEM and releasing on completion), and
// that two concurrent sandboxes maintain independent MaxPrepCopyBytes budgets.
func TestIOUringSendMsgControlCopiedAtIssueAndPrepCopyLimits(t *testing.T) {
	h1 := bootIOUringTestTask(t, "iouring-prep-cap-1")
	h2 := bootIOUringTestTask(t, "iouring-prep-cap-2")

	// Set a tight 8 KiB MaxPrepCopyBytes on both sandboxes independently.
	lim := iouring.DefaultLimits()
	lim.MaxPrepCopyBytes = 8192
	if err := iouring.SetLimits(h1.k, lim); err != nil {
		t.Fatalf("SetLimits(h1): %v", err)
	}
	if err := iouring.SetLimits(h2.k, lim); err != nil {
		t.Fatalf("SetLimits(h2): %v", err)
	}

	h1.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h1.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		pages, err := mmapTaskAnonPages(task, 8)
		if err != nil {
			return err
		}
		var sqTail, cqHead uint32

		// 1. SENDMSG with a 12 KiB control buffer (> 8 KiB MaxPrepCopyBytes)
		// must NOT fail prep with ENOMEM because control data is copied only at
		// issue time, not pinned during prep.
		svAddr := pages
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_DGRAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		var svRaw [8]byte
		if _, err := task.CopyInBytes(svAddr, svRaw[:]); err != nil {
			return err
		}
		sockA := int32(hostarch.ByteOrder.Uint32(svRaw[0:4]))

		dataAddr := pages + 64
		if _, err := task.CopyOutBytes(dataAddr, []byte("x")); err != nil {
			return err
		}
		iovAddr := pages + 128
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(dataAddr), 1}}); err != nil {
			return err
		}
		ctrlAddr := pages + hostarch.Addr(hostarch.PageSize)
		// Zeroed 12 KiB control buffer triggers EINVAL inside control.Parse at
		// issue time (proving prep did NOT reject it with ENOMEM).
		msg := MessageHeader64{
			Iov:        uint64(iovAddr),
			IovLen:     1,
			Control:    uint64(ctrlAddr),
			ControlLen: 12288,
		}
		msgAddr := pages + 256
		msgBytes := make([]byte, msg.SizeBytes())
		msg.MarshalUnsafe(msgBytes)
		if _, err := task.CopyOutBytes(msgAddr, msgBytes); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SENDMSG,
			fd:       sockA,
			addr:     uint64(msgAddr),
			length:   1,
			userData: 1,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		cqe, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if cqe.Res == -int32(linuxerr.ENOMEM.Errno()) {
			return fmt.Errorf("SENDMSG with 12 KiB control returned -ENOMEM; control must not be prep-copied")
		}

		// 2. Park a 6 KiB FSETXATTR behind an armed POLL_ADD so it holds 6 KiB
		// of h1's 8 KiB MaxPrepCopyBytes budget. A second 6 KiB FSETXATTR on h1
		// must fail with -ENOMEM.
		pRFD, _, pRF, pWF, err := makePipeFDs(task, pages+512)
		if err != nil {
			return err
		}
		defer pRF.DecRef(task)
		defer pWF.DecRef(task)

		regFD, err := createTaskRegularFD(task, "/prep-cap-file", []byte("a"))
		if err != nil {
			return err
		}
		nameAddr := pages + 600
		if err := putCString(task, nameAddr, "user.k"); err != nil {
			return err
		}
		valAddr := pages + hostarch.Addr(2*hostarch.PageSize)

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_POLL_ADD,
			flags:    linux.IOSQE_IO_LINK,
			fd:       pRFD,
			opFlags:  linux.EPOLLIN,
			userData: 10,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			fd:       regFD,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			length:   6144,
			userData: 11,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("submit parked FSETXATTR: %w", err)
		}

		// Second 6 KiB FSETXATTR on h1 exceeds h1's 8 KiB cap -> -ENOMEM.
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			fd:       regFD,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			length:   6144,
			userData: 12,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		cqe, _ = popUserCQE(task, params, ringsAddr, &cqHead)
		if cqe.UserData != 12 || cqe.Res != -int32(linuxerr.ENOMEM.Errno()) {
			return fmt.Errorf("h1 over-cap FSETXATTR = %+v, want -ENOMEM", cqe)
		}

		// While h1 holds 6 KiB parked, sandbox h2 still has its full 8 KiB
		// budget and succeeds on a 6 KiB FSETXATTR.
		h2.run(t, func(task2 *kernel.Task) error {
			ring2, err := newTaskRingHelper(task2, h2.scratch, 8, 0)
			if err != nil {
				return err
			}
			pages2, err := mmapTaskAnonPages(task2, 4)
			if err != nil {
				return err
			}
			regFD2, err := createTaskRegularFD(task2, "/prep-cap-file-2", []byte("b"))
			if err != nil {
				return err
			}
			name2 := pages2
			if err := putCString(task2, name2, "user.k"); err != nil {
				return err
			}
			cqe2, err := ring2.submitAndWait(rawIOUringSQE{
				opcode:   linux.IORING_OP_FSETXATTR,
				fd:       regFD2,
				addr:     uint64(name2),
				off:      uint64(pages2 + hostarch.Addr(hostarch.PageSize)),
				length:   6144,
				userData: 20,
			})
			if err != nil || cqe2.Res != 0 {
				return fmt.Errorf("h2 independent FSETXATTR = (%+v, %v), want Res=0", cqe2, err)
			}
			return nil
		})

		// Unblock h1's parked chain; once completed, h1's budget returns to 0
		// and a fresh 6 KiB FSETXATTR succeeds.
		if _, err := pWF.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, err := reapCQEsBounded(task, ringFD, params, ringsAddr, &cqHead, 2); err != nil {
			return err
		}

		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_FSETXATTR,
			fd:       regFD,
			addr:     uint64(nameAddr),
			off:      uint64(valAddr),
			length:   6144,
			userData: 13,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		cqe, _ = popUserCQE(task, params, ringsAddr, &cqHead)
		if cqe.UserData != 13 || cqe.Res != 0 {
			return fmt.Errorf("h1 post-release FSETXATTR = %+v, want Res=0", cqe)
		}
		return nil
	})
}

// TestIOUringWaitAllPreservesPartialProgressOnCancelAndTimeout verifies that
// MSG_WAITALL RECV (regular and provided-buffer), RECVMSG, SEND, and SEND_ZC
// report already-transferred partial byte counts (and F_BUFFER / F_NOTIF flags)
// when canceled via ASYNC_CANCEL or LINK_TIMEOUT instead of discarding progress
// with -ECANCELED.
func TestIOUringWaitAllPreservesPartialProgressOnCancelAndTimeout(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitall-cancel", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 32, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		pages, err := mmapTaskAnonPages(task, 6)
		if err != nil {
			return err
		}
		svAddr := pages
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		var svRaw [8]byte
		if _, err := task.CopyInBytes(svAddr, svRaw[:]); err != nil {
			return err
		}
		sockA := int32(hostarch.ByteOrder.Uint32(svRaw[0:4]))
		sockB := int32(hostarch.ByteOrder.Uint32(svRaw[4:8]))
		fileA := task.GetFile(sockA)
		defer fileA.DecRef(task)

		var sqTail, cqHead uint32

		// 1. RECV(MSG_WAITALL, 32) reads 5 bytes, parks waiting for 27 more,
		// then ASYNC_CANCEL cancels it -> must complete with Res=5 (not -ECANCELED)
		// and break its linked NOP.
		recvBuf := pages + 64
		if _, err := fileA.Write(task, usermem.BytesIOSequence([]byte("hello")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_IO_LINK,
			fd:       sockB,
			addr:     uint64(recvBuf),
			length:   32,
			opFlags:  linux.MSG_WAITALL,
			userData: 100,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_NOP,
			userData: 101,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			addr:     100,
			userData: 102,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 3, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		got := make(map[uint64]linux.IOUringCqe)
		for range 3 {
			c, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			got[c.UserData] = c
		}
		if got[100].Res != 5 || got[101].Res != -int32(linuxerr.ECANCELED.Errno()) || got[102].Res != 0 {
			return fmt.Errorf("RECV(WAITALL) cancel cqes = %+v, want 100=5, 101=-ECANCELED, 102=0", got)
		}

		// 2. RECV(MSG_WAITALL | BUFFER_SELECT) preserves partial count AND
		// IORING_CQE_F_BUFFER | (bid << 16) on LINK_TIMEOUT expiry.
		pbufAddr := pages + hostarch.Addr(hostarch.PageSize)
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_PROVIDE_BUFFERS,
			fd:       1,
			addr:     uint64(pbufAddr),
			length:   32,
			off:      7, // bid = 7
			bufIndex: 3, // bgid = 3
			userData: 199,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		_, _ = popUserCQE(task, params, ringsAddr, &cqHead)

		if _, err := fileA.Write(task, usermem.BytesIOSequence([]byte("world!")), vfs.WriteOptions{}); err != nil {
			return err
		}
		tsAddr := pages + 256
		var ts [16]byte
		hostarch.ByteOrder.PutUint64(ts[8:], uint64((20 * time.Millisecond).Nanoseconds()))
		if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_BUFFER_SELECT | linux.IOSQE_IO_LINK,
			fd:       sockB,
			length:   32,
			bufIndex: 3,
			opFlags:  linux.MSG_WAITALL,
			userData: 200,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_LINK_TIMEOUT,
			addr:     uint64(tsAddr),
			length:   1,
			userData: 201,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		got = make(map[uint64]linux.IOUringCqe)
		for range 2 {
			c, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			got[c.UserData] = c
		}
		wantFlags := uint32(linux.IORING_CQE_F_BUFFER | (7 << linux.IORING_CQE_BUFFER_SHIFT))
		if got[200].Res != 6 || got[200].Flags&wantFlags != wantFlags {
			return fmt.Errorf("RECV(WAITALL|BUFFER_SELECT) timeout cqe = %+v, want Res=6 Flags&0x%x", got[200], wantFlags)
		}

		// 3. RECVMSG(MSG_WAITALL) preserves partial count on ASYNC_CANCEL.
		iovAddr := pages + 384
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(recvBuf), 32}}); err != nil {
			return err
		}
		msg := MessageHeader64{Iov: uint64(iovAddr), IovLen: 1}
		msgBytes := make([]byte, msg.SizeBytes())
		msg.MarshalUnsafe(msgBytes)
		msgAddr := pages + 448
		if _, err := task.CopyOutBytes(msgAddr, msgBytes); err != nil {
			return err
		}
		if _, err := fileA.Write(task, usermem.BytesIOSequence([]byte("partial")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECVMSG,
			fd:       sockB,
			addr:     uint64(msgAddr),
			length:   1,
			opFlags:  linux.MSG_WAITALL,
			userData: 300,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			addr:     300,
			userData: 301,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		got = make(map[uint64]linux.IOUringCqe)
		for range 2 {
			c, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			got[c.UserData] = c
		}
		if got[300].Res != 7 || got[301].Res != 0 {
			return fmt.Errorf("RECVMSG(WAITALL) cancel cqes = %+v, want 300=7, 301=0", got)
		}

		// 4. SEND_ZC(MSG_WAITALL) on a stream socket that cannot take the
		// whole payload sends partial bytes, parks, and on ASYNC_CANCEL posts
		// BOTH data CQE (Res > 0, F_MORE) and F_NOTIF CQE. Zero copy needs a
		// TCP or UDP socket, so use a loopback TCP pair whose peer never
		// reads. The payload exceeds the send and receive buffers together.
		zcClient, zcServer, err := loopbackTCPPair(task, pages+512)
		if err != nil {
			return err
		}
		defer func() {
			for _, fd := range []int32{zcClient, zcServer} {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}
		}()
		const zcPages = 2048 // 8 MiB
		bigPages, err := mmapTaskAnonPages(task, zcPages)
		if err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_SEND_ZC,
			fd:       zcClient,
			addr:     uint64(bigPages),
			length:   uint32(zcPages * hostarch.PageSize),
			opFlags:  linux.MSG_WAITALL,
			userData: 400,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			addr:     400,
			userData: 401,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 3, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		var zcData, zcNotif, zcCancel linux.IOUringCqe
		var gotData, gotNotif, gotCancel bool
		for range 3 {
			c, err := popUserCQE(task, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			switch {
			case c.UserData == 401:
				zcCancel = c
				gotCancel = true
			case c.UserData == 400 && c.Flags&linux.IORING_CQE_F_NOTIF != 0:
				zcNotif = c
				gotNotif = true
			case c.UserData == 400:
				zcData = c
				gotData = true
			}
		}
		if !gotData || !gotNotif || !gotCancel {
			return fmt.Errorf("SEND_ZC(WAITALL) cancel missing CQE: data=%v(%+v) notif=%v(%+v) cancel=%v(%+v)", gotData, zcData, gotNotif, zcNotif, gotCancel, zcCancel)
		}
		if zcData.Res <= 0 || zcData.Flags&linux.IORING_CQE_F_MORE == 0 || zcNotif.Res != 0 {
			return fmt.Errorf("SEND_ZC(WAITALL) cancel unexpected CQEs: data=%+v notif=%+v", zcData, zcNotif)
		}
		// The cancel must find the request parked with partial progress.
		if zcCancel.Res != 0 || zcData.Res >= int32(zcPages*hostarch.PageSize) {
			return fmt.Errorf("SEND_ZC(WAITALL) did not park: data=%+v cancel=%+v", zcData, zcCancel)
		}
		return nil
	})
}

// TestIOUringMultishotRecvAndRecvMsgWithLegacyProvidedBuffers verifies that
// multishot RECV and multishot RECVMSG work with legacy IORING_OP_PROVIDE_BUFFERS
// groups (not only registered buffer rings).
func TestIOUringMultishotRecvAndRecvMsgWithLegacyProvidedBuffers(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-legacy-pbuf")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 32, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		pages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		svAddr := pages
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_DGRAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		var svRaw [8]byte
		if _, err := task.CopyInBytes(svAddr, svRaw[:]); err != nil {
			return err
		}
		sockA := int32(hostarch.ByteOrder.Uint32(svRaw[0:4]))
		sockB := int32(hostarch.ByteOrder.Uint32(svRaw[4:8]))
		fileA := task.GetFile(sockA)
		defer fileA.DecRef(task)

		var sqTail, cqHead uint32

		// 1. Provide 2 legacy buffers of 64 bytes in bgid=10 (bids 0, 1).
		pbufBase := pages + 256
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_PROVIDE_BUFFERS,
			fd:       2,
			addr:     uint64(pbufBase),
			length:   64,
			off:      0,
			bufIndex: 10,
			userData: 1,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		if c, _ := popUserCQE(task, params, ringsAddr, &cqHead); c.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS(bgid=10) = %+v", c)
		}

		// Queue 3 datagrams so 2 succeed via legacy buffers and the 3rd exhausts
		// the legacy group with -ENOBUFS.
		for _, msg := range []string{"one", "two", "three"} {
			if _, err := fileA.Write(task, usermem.BytesIOSequence([]byte(msg)), vfs.WriteOptions{}); err != nil {
				return err
			}
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECV,
			flags:    linux.IOSQE_BUFFER_SELECT,
			ioPrio:   linux.IORING_RECV_MULTISHOT,
			fd:       sockB,
			bufIndex: 10,
			userData: 2,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 3, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c1, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c2, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c3, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c1.Res != 3 || c1.Flags&(linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE) != linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE {
			return fmt.Errorf("multishot RECV legacy c1 = %+v, want Res=3 F_BUFFER|F_MORE", c1)
		}
		if c2.Res != 3 || c2.Flags&(linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE) != linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE {
			return fmt.Errorf("multishot RECV legacy c2 = %+v, want Res=3 F_BUFFER|F_MORE", c2)
		}
		if c3.Res != -int32(linuxerr.ENOBUFS.Errno()) || c3.Flags&linux.IORING_CQE_F_MORE != 0 {
			return fmt.Errorf("multishot RECV legacy c3 = %+v, want -ENOBUFS without F_MORE", c3)
		}

		// 2. Multishot RECVMSG with legacy PROVIDE_BUFFERS (bgid=11, 2 buffers of 128 B).
		pbuf2 := pages + hostarch.Addr(hostarch.PageSize)
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_PROVIDE_BUFFERS,
			fd:       2,
			addr:     uint64(pbuf2),
			length:   128,
			off:      20,
			bufIndex: 11,
			userData: 3,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		_, _ = popUserCQE(task, params, ringsAddr, &cqHead)

		// "three" is already queued; add "four" and "five" so 2 succeed and 3rd hits -ENOBUFS.
		for _, msg := range []string{"four", "five"} {
			if _, err := fileA.Write(task, usermem.BytesIOSequence([]byte(msg)), vfs.WriteOptions{}); err != nil {
				return err
			}
		}
		tmpl := MessageHeader64{}
		tmplBytes := make([]byte, tmpl.SizeBytes())
		tmpl.MarshalUnsafe(tmplBytes)
		tmplAddr := pages + 512
		if _, err := task.CopyOutBytes(tmplAddr, tmplBytes); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_RECVMSG,
			flags:    linux.IOSQE_BUFFER_SELECT,
			ioPrio:   linux.IORING_RECV_MULTISHOT,
			fd:       sockB,
			addr:     uint64(tmplAddr),
			length:   1,
			bufIndex: 11,
			userData: 4,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 3, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		m1, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		m2, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		m3, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		hdrSize := int32((*linux.IOUringRecvmsgOut)(nil).SizeBytes())
		if m1.Res != hdrSize+5 || m1.Flags&(linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE) != linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE {
			return fmt.Errorf("multishot RECVMSG legacy m1 = %+v, want Res=%d F_BUFFER|F_MORE", m1, hdrSize+5)
		}
		if m2.Res != hdrSize+4 || m2.Flags&(linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE) != linux.IORING_CQE_F_BUFFER|linux.IORING_CQE_F_MORE {
			return fmt.Errorf("multishot RECVMSG legacy m2 = %+v, want Res=%d F_BUFFER|F_MORE", m2, hdrSize+4)
		}
		if m3.Res != -int32(linuxerr.ENOBUFS.Errno()) || m3.Flags&linux.IORING_CQE_F_MORE != 0 {
			return fmt.Errorf("multishot RECVMSG legacy m3 = %+v, want -ENOBUFS without F_MORE", m3)
		}
		return nil
	})
}

// TestIOUringCancelFDConcurrentWithDeferredHardlinkChains exercises
// IORING_ASYNC_CANCEL_FD concurrently with timer-fired hardlinked WRITE chains
// to verify there is no data race on unresolved deferred requests' FDTable.
func TestIOUringCancelFDConcurrentWithDeferredHardlinkChains(t *testing.T) {
	const chains = 128
	for i := range 3 {
		h := bootIOUringTestTask(t, fmt.Sprintf("iouring-cancelfd-race-%d", i))
		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 1024, linux.IORING_SETUP_NO_SQARRAY, 4096)
			if err != nil {
				return err
			}
			_, wFD, rFile, wFile, err := makePipeFDs(task, h.scratch+512)
			if err != nil {
				return err
			}
			defer rFile.DecRef(task)
			defer wFile.DecRef(task)

			tsAddr := h.scratch + 600
			var ts [16]byte
			hostarch.ByteOrder.PutUint64(ts[8:], 150000) // 150 us
			if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
				return err
			}
			bufAddr := h.scratch + 640
			var tail uint32
			for range chains {
				if err := putUserSQE(task, sqesAddr, tail&(params.SqEntries-1), linux.IOUringSqe{
					Opcode:          linux.IORING_OP_TIMEOUT,
					Flags:           linux.IOSQE_IO_HARDLINK,
					AddrOrSpliceOff: uint64(tsAddr),
					Len:             1,
					UserData:        1,
				}); err != nil {
					return err
				}
				tail++
				if err := putUserSQE(task, sqesAddr, tail&(params.SqEntries-1), linux.IOUringSqe{
					Opcode:          linux.IORING_OP_WRITE,
					Fd:              wFD,
					AddrOrSpliceOff: uint64(bufAddr),
					Len:             1,
					UserData:        2,
				}); err != nil {
					return err
				}
				tail++
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), tail); err != nil {
				return err
			}
			if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: uintptr(2 * chains)}, {Value: 0}, {Value: 0},
			}); err != nil || rval != 2*chains {
				return fmt.Errorf("enter(chains) = (%d, %v)", rval, err)
			}
			for range 500 {
				if err := putUserSQEWithOpFlags(task, sqesAddr, tail&(params.SqEntries-1), linux.IOUringSqe{
					Opcode:   linux.IORING_OP_ASYNC_CANCEL,
					Fd:       wFD,
					UserData: 3,
				}, linux.IORING_ASYNC_CANCEL_FD); err != nil {
					return err
				}
				tail++
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), tail); err != nil {
					return err
				}
				if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
					{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
				}); err != nil || rval != 1 {
					return fmt.Errorf("enter(cancel) = (%d, %v)", rval, err)
				}
				cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
				if err != nil {
					return err
				}
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqTail); err != nil {
					return err
				}
			}
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
			return nil
		})
	}
}

// TestIOUringMsgRingCrossSQPollLastRef exercises two SQPOLL rings messaging
// each other while the guest drops every reference to both rings, verifying
// both rings release cleanly without deadlock.
func TestIOUringMsgRingCrossSQPollLastRef(t *testing.T) {
	const n = 512
	for i := range 3 {
		h := bootIOUringTestTask(t, fmt.Sprintf("iouring-msgring-sqpoll-ref-%d", i))
		h.run(t, func(task *kernel.Task) error {
			type ring struct {
				fd     int32
				params linux.IOUringParams
				rings  hostarch.Addr
				sqes   hostarch.Addr
			}
			var rs [2]ring
			for j := range rs {
				fd, p, ra, sa, err := setupSQPollRingForTask(task, h.scratch+hostarch.Addr(j*1024), n, linux.IOUringParams{
					Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
					SqThreadIdle: 1000,
				})
				if err != nil {
					return err
				}
				rs[j] = ring{fd, p, ra, sa}
			}
			for j := range rs {
				peer := rs[1-j].fd
				for k := uint32(0); k < n; k++ {
					if err := putUserSQE(task, rs[j].sqes, k, linux.IOUringSqe{
						Opcode:           linux.IORING_OP_MSG_RING,
						Fd:               peer,
						AddrOrSpliceOff:  linux.IORING_MSG_DATA,
						OffOrAddrOrCmdOp: uint64(k),
						Len:              1,
						UserData:         uint64(k),
					}); err != nil {
						return err
					}
				}
			}
			for j := range rs {
				if err := putUserU32(task, rs[j].rings+hostarch.Addr(rs[j].params.SqOff.Tail), n); err != nil {
					return err
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				a, err := sqPollGetUserU32(task, rs[0].rings+hostarch.Addr(rs[0].params.CqOff.Tail))
				if err != nil {
					return err
				}
				b, err := sqPollGetUserU32(task, rs[1].rings+hostarch.Addr(rs[1].params.CqOff.Tail))
				if err != nil {
					return err
				}
				if a >= 1 && b >= 1 {
					break
				}
				if time.Now().After(deadline) {
					return fmt.Errorf("pollers idle: a=%d b=%d", a, b)
				}
				runtime.Gosched()
			}
			for j := range rs {
				sqesLen, _ := hostarch.Addr(uint64(rs[j].params.SqEntries) * 64).RoundUp()
				ringsEnd := uint64(rs[j].params.CqOff.Cqes) + uint64(rs[j].params.CqEntries)*16
				ringsLen, _ := hostarch.Addr(ringsEnd).RoundUp()
				if err := task.MemoryManager().MUnmap(task, rs[j].sqes, uint64(sqesLen)); err != nil {
					return err
				}
				if err := task.MemoryManager().MUnmap(task, rs[j].rings, uint64(ringsLen)); err != nil {
					return err
				}
			}
			for j := range rs {
				if f := task.FDTable().Remove(task, rs[j].fd); f != nil {
					f.DecRef(task)
				}
			}
			return nil
		})
		waitIOUringRingsReleased(t, h, fmt.Sprintf("msgring attempt %d", i))
	}
}

// TestIOUringFutexWaitWakeVsLastRef races concurrent futex wakes against
// dropping the last ring reference on both regular and SQPOLL rings.
func TestIOUringFutexWaitWakeVsLastRef(t *testing.T) {
	const n = 128
	for i := range 3 {
		for _, sqpoll := range []bool{false, true} {
			h := bootIOUringTestTask(t, fmt.Sprintf("iouring-futex-ref-%d-%v", i, sqpoll))
			h.run(t, func(task *kernel.Task) error {
				var (
					ringFD            int32
					params            linux.IOUringParams
					ringsAddr, sqAddr hostarch.Addr
					err               error
				)
				if sqpoll {
					ringFD, params, ringsAddr, sqAddr, err = setupSQPollRingForTask(task, h.scratch, n, linux.IOUringParams{
						Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
						SqThreadIdle: 1000,
					})
				} else {
					ringFD, params, ringsAddr, sqAddr, err = setupRingForTask(task, h.scratch, n, linux.IORING_SETUP_NO_SQARRAY, 0)
				}
				if err != nil {
					return err
				}
				futexAddr := h.scratch + 2048
				if err := putUserU32(task, futexAddr, 7); err != nil {
					return err
				}
				for k := uint32(0); k < n; k++ {
					if err := putUserFutexSQE(task, sqAddr, k, linux.IOUringSqe{
						Opcode:           linux.IORING_OP_FUTEX_WAIT,
						Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
						AddrOrSpliceOff:  uint64(futexAddr),
						OffOrAddrOrCmdOp: 7,
						UserData:         uint64(k),
					}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
						return err
					}
				}
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), n); err != nil {
					return err
				}
				if !sqpoll {
					if rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
						{Value: uintptr(ringFD)}, {Value: n}, {Value: 0}, {Value: 0},
					}); err != nil || rval != n {
						return fmt.Errorf("enter = (%d, %v)", rval, err)
					}
				} else {
					deadline := time.Now().Add(5 * time.Second)
					for {
						head, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Head))
						if err != nil {
							return err
						}
						if head >= n/2 {
							break
						}
						if time.Now().After(deadline) {
							return fmt.Errorf("poller idle")
						}
						runtime.Gosched()
					}
				}
				sqesLen, _ := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
				ringsEnd := uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16
				ringsLen, _ := hostarch.Addr(ringsEnd).RoundUp()
				if _, err := task.Futex().Wake(task, futexAddr, true, linux.FUTEX_BITSET_MATCH_ANY, n/2); err != nil {
					return fmt.Errorf("futex wake: %w", err)
				}
				if err := task.MemoryManager().MUnmap(task, sqAddr, uint64(sqesLen)); err != nil {
					return err
				}
				if err := task.MemoryManager().MUnmap(task, ringsAddr, uint64(ringsLen)); err != nil {
					return err
				}
				if f := task.FDTable().Remove(task, ringFD); f != nil {
					f.DecRef(task)
				}
				return nil
			})
			waitIOUringRingsReleased(t, h, fmt.Sprintf("futex attempt %d sqpoll=%v", i, sqpoll))
		}
	}
}

// TestIOUringMsgRingSendFDAllocOverflowKeepsInstalledSlot verifies that when
// MSG_RING(SEND_FD, IORING_FILE_INDEX_ALLOC) installs a file into the target's
// fixed file table and target CQE posting fails with EOVERFLOW, the installed
// direct descriptor is NOT rolled back.
func TestIOUringMsgRingSendFDAllocOverflowKeepsInstalledSlot(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendfd-no-rollback")
	lim := iouring.DefaultLimits()
	lim.MaxInflight = 2
	if err := iouring.SetLimits(h.k, lim); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		ringA, paramsA, ringsA, sqesA, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 4)
		if err != nil {
			return err
		}
		ringB, paramsB, ringsB, sqesB, err := setupRingForTask(task, h.scratch+256, 4, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_SINGLE_ISSUER, 4)
		if err != nil {
			return err
		}

		regFD, err := createTaskRegularFD(task, "/sendfd-keep", []byte("kept-slot"))
		if err != nil {
			return err
		}
		var fdBytes [4]byte
		hostarch.ByteOrder.PutUint32(fdBytes[:], uint32(regFD))
		fdArrAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(fdArrAddr, fdBytes[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringA)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdArrAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_FILES(A): %w", err)
		}
		if err := registerSparseFixedFiles(task, ringB, h.scratch+600, 2); err != nil {
			return fmt.Errorf("registerSparse(B): %w", err)
		}

		// Hold 1 inflight reservation on ringB via a deferred MSG_DATA (1 of 2
		// used). Then ringA submits SEND_FD (taking slot 2 of 2), so
		// target.postRemoteCQE hits MaxInflight -> -EOVERFLOW.
		var sqA, cqA uint32
		if err := putUserMsgRingSQE(task, sqesA, sqA&(paramsA.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringB,
			AddrOrSpliceOff:  linux.IORING_MSG_DATA,
			OffOrAddrOrCmdOp: 1,
			Len:              1,
			UserData:         1,
		}, 0, 0, 0); err != nil {
			return err
		}
		sqA++
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), sqA); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringA, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		_, _ = popUserCQE(task, paramsA, ringsA, &cqA)

		if err := putUserMsgRingSQE(task, sqesA, sqA&(paramsA.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_MSG_RING,
			Fd:               ringB,
			AddrOrSpliceOff:  linux.IORING_MSG_SEND_FD,
			OffOrAddrOrCmdOp: 2,
			UserData:         2,
		}, 0, linux.IORING_FILE_INDEX_ALLOC, 0); err != nil {
			return err
		}
		sqA++
		if err := putUserU32(task, ringsA+hostarch.Addr(paramsA.SqOff.Tail), sqA); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringA, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		cqe, err := popUserCQE(task, paramsA, ringsA, &cqA)
		if err != nil {
			return err
		}
		if cqe.Res != -int32(linuxerr.EOVERFLOW.Errno()) {
			return fmt.Errorf("SEND_FD under cap = %+v, want -EOVERFLOW", cqe)
		}

		// Drain ringB's deferred MSG_DATA to free inflight slots, then read
		// slot 0 on ringB to prove the installed file was kept.
		var cqB uint32
		if _, err := ioUringEnterBounded(task, ringB, 0, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		_, _ = popUserCQE(task, paramsB, ringsB, &cqB)

		readBuf := h.scratch + 768
		var sqB uint32
		if err := pushRawSQE(task, paramsB, ringsB, sqesB, &sqB, rawIOUringSQE{
			opcode:   linux.IORING_OP_READ,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			addr:     uint64(readBuf),
			length:   9,
			userData: 3,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringB, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		rcqe, err := popUserCQE(task, paramsB, ringsB, &cqB)
		if err != nil {
			return err
		}
		if rcqe.Res != 9 {
			return fmt.Errorf("ringB read installed slot 0 = %+v, want Res=9 (must not roll back)", rcqe)
		}
		got := make([]byte, 9)
		if _, err := task.CopyInBytes(readBuf, got); err != nil {
			return err
		}
		if string(got) != "kept-slot" {
			return fmt.Errorf("ringB slot 0 content = %q, want %q", got, "kept-slot")
		}
		return nil
	})
}

// TestIOUringDescriptorCreatingOpsInstallIntoCurrentFDTableAfterUnshare
// verifies that OPENAT, PIPE, and FIXED_FD_INSTALL install new descriptors into
// the executing owner task's current FDTable after unshare(CLONE_FILES).
func TestIOUringDescriptorCreatingOpsInstallIntoCurrentFDTableAfterUnshare(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-unshare-create-ops")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		pRFD, _, pRF, pWF, err := makePipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		defer pRF.DecRef(task)
		defer pWF.DecRef(task)

		regFD, err := createTaskRegularFD(task, "/unshare-openat-target", []byte("ok"))
		if err != nil {
			return err
		}
		var fdBytes [4]byte
		hostarch.ByteOrder.PutUint32(fdBytes[:], uint32(regFD))
		fdArrAddr := h.scratch + 600
		if _, err := task.CopyOutBytes(fdArrAddr, fdBytes[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdArrAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}

		pathAddr := h.scratch + 640
		if err := putCString(task, pathAddr, "/unshare-openat-target"); err != nil {
			return err
		}
		pipeOutAddr := h.scratch + 768

		origFDT := task.FDTable()
		origFDT.IncRef()
		defer origFDT.DecRef(task)

		var sqTail, cqHead uint32
		// Chain: POLL_ADD -> OPENAT -> PIPE -> FIXED_FD_INSTALL.
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_POLL_ADD,
			flags:    linux.IOSQE_IO_LINK,
			fd:       pRFD,
			opFlags:  linux.EPOLLIN,
			userData: 1,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_OPENAT,
			flags:    linux.IOSQE_IO_LINK,
			fd:       linux.AT_FDCWD,
			addr:     uint64(pathAddr),
			opFlags:  linux.O_RDONLY,
			userData: 2,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_PIPE,
			flags:    linux.IOSQE_IO_LINK,
			addr:     uint64(pipeOutAddr),
			userData: 3,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_FIXED_FD_INSTALL,
			flags:    linux.IOSQE_FIXED_FILE,
			fd:       0,
			userData: 4,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 4}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}

		// Owner unshares FDTable before the chain fires.
		if _, _, err := Unshare(task, 0, arch.SyscallArguments{{Value: linux.CLONE_FILES}}); err != nil {
			return fmt.Errorf("unshare(CLONE_FILES): %w", err)
		}
		curFDT := task.FDTable()
		if curFDT == origFDT {
			return fmt.Errorf("expected new FDTable after unshare")
		}

		if _, err := pWF.Write(task, usermem.BytesIOSequence([]byte("w")), vfs.WriteOptions{}); err != nil {
			return err
		}
		cqes, err := reapCQEsBounded(task, ringFD, params, ringsAddr, &cqHead, 4)
		if err != nil {
			return err
		}
		got := make(map[uint64]int32, len(cqes))
		for _, c := range cqes {
			got[c.UserData] = c.Res
		}
		if len(got) != 4 || got[2] < 0 || got[3] != 0 || got[4] < 0 {
			return fmt.Errorf("post-unshare chain cqes = %+v (len=%d), want OPENAT>=0 PIPE=0 FIXED_FD_INSTALL>=0", got, len(got))
		}
		var pipeFDs [8]byte
		if _, err := task.CopyInBytes(pipeOutAddr, pipeFDs[:]); err != nil {
			return err
		}
		pipeR := int32(hostarch.ByteOrder.Uint32(pipeFDs[0:4]))
		pipeW := int32(hostarch.ByteOrder.Uint32(pipeFDs[4:8]))

		for name, fd := range map[string]int32{
			"OPENAT":           got[2],
			"PIPE[0]":          pipeR,
			"PIPE[1]":          pipeW,
			"FIXED_FD_INSTALL": got[4],
		} {
			if f, _ := curFDT.Get(fd); f == nil {
				return fmt.Errorf("%s fd %d missing from current FDTable", name, fd)
			} else {
				f.DecRef(task)
			}
			if f, _ := origFDT.Get(fd); f != nil {
				f.DecRef(task)
				return fmt.Errorf("%s fd %d unexpectedly installed into pre-unshare origFDT", name, fd)
			}
		}
		return nil
	})
}

// TestIOUringFixedRWPinsBufferAtPrepTime verifies that READ_FIXED, WRITE_FIXED,
// READV_FIXED, and WRITEV_FIXED resolve and pin their registered buffer at prep
// time so subsequent REGISTER_BUFFERS_UPDATE2 cannot redirect an already-prepped
// deferred request.
func TestIOUringFixedRWPinsBufferAtPrepTime(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fixed-prep-pin")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		pages, err := mmapTaskAnonPages(task, 3)
		if err != nil {
			return err
		}
		buf0 := pages + hostarch.Addr(hostarch.PageSize)
		buf1 := pages + hostarch.Addr(2*hostarch.PageSize)
		if _, err := task.CopyOutBytes(buf0, []byte("from-buf0")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(buf1, []byte("from-buf1")); err != nil {
			return err
		}

		iovAddr := pages
		tagAddr := pages + 32
		regAddr := pages + 64
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(buf0), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		var tagBuf [8]byte
		hostarch.ByteOrder.PutUint64(tagBuf[:], 0xBEEF)
		if _, err := task.CopyOutBytes(tagAddr, tagBuf[:]); err != nil {
			return err
		}
		reg := linux.IOUringRsrcRegister{Nr: 1, Data: uint64(iovAddr), Tags: uint64(tagAddr)}
		var regRaw [32]byte
		reg.MarshalBytes(regRaw[:])
		if _, err := task.CopyOutBytes(regAddr, regRaw[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_BUFFERS2}, {Value: uintptr(regAddr)}, {Value: uintptr(reg.SizeBytes())},
		}); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS2: %w", err)
		}

		pRFD, _, pRF, pWF, err := makePipeFDs(task, pages+128)
		if err != nil {
			return err
		}
		defer pRF.DecRef(task)
		defer pWF.DecRef(task)

		regFD, err := createTaskRegularFD(task, "/fixed-pin-file", []byte("0123456789"))
		if err != nil {
			return err
		}

		// Queue POLL_ADD | LINK -> WRITE_FIXED(slot 0, buf0). Because WRITE_FIXED
		// pins slot 0 at prep time, replacing slot 0 with buf1 before POLL_ADD
		// fires must NOT redirect WRITE_FIXED or fire tag 0xBEEF early.
		var sqTail, cqHead uint32
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_POLL_ADD,
			flags:    linux.IOSQE_IO_LINK,
			fd:       pRFD,
			opFlags:  linux.EPOLLIN,
			userData: 1,
		}); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_WRITE_FIXED,
			fd:       regFD,
			addr:     uint64(buf0),
			length:   9,
			off:      0,
			bufIndex: 0,
			userData: 2,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		}); err != nil {
			return err
		}

		// Replace slot 0 with buf1 while WRITE_FIXED is still deferred.
		if err := putUserFixedIovecs(task, iovAddr, [][2]uint64{{uint64(buf1), uint64(hostarch.PageSize)}}); err != nil {
			return err
		}
		upd := linux.IOUringRsrcUpdate2{Offset: 0, Data: uint64(iovAddr), Nr: 1}
		var updRaw [32]byte
		upd.MarshalBytes(updRaw[:])
		if _, err := task.CopyOutBytes(regAddr, updRaw[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_BUFFERS_UPDATE}, {Value: uintptr(regAddr)}, {Value: uintptr(upd.SizeBytes())},
		}); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS_UPDATE: %w", err)
		}
		// Tag 0xBEEF must NOT have posted yet because deferred WRITE_FIXED pins buf0.
		if tail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil {
			return err
		} else if tail != cqHead {
			return fmt.Errorf("tag 0xBEEF fired while deferred WRITE_FIXED still pinned buf0")
		}

		// Trigger POLL_ADD; WRITE_FIXED succeeds using pinned buf0 and tag 0xBEEF posts.
		if _, err := pWF.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		cqes, err := reapCQEsBounded(task, ringFD, params, ringsAddr, &cqHead, 3)
		if err != nil {
			return err
		}
		got := make(map[uint64]int32, len(cqes))
		for _, c := range cqes {
			got[c.UserData] = c.Res
		}
		if got[2] != 9 || got[0xBEEF] != 0 {
			return fmt.Errorf("deferred WRITE_FIXED + tag cqes = %+v, want {2:9, 0xBEEF:0}", got)
		}
		f := task.GetFile(regFD)
		defer f.DecRef(task)
		var content [9]byte
		if _, err := f.PRead(task, usermem.BytesIOSequence(content[:]), 0, vfs.ReadOptions{}); err != nil {
			return err
		}
		if string(content[:]) != "from-buf0" {
			return fmt.Errorf("written content = %q, want %q", content[:], "from-buf0")
		}
		return nil
	})
}

// TestIOUringMultishotAcceptCopiesPeerAddressAndSetsSockNonEmpty verifies that
// multishot ACCEPT accepts addr/addrlen and copies out peer addresses, and that
// both single-shot and multishot ACCEPT set IORING_CQE_F_SOCK_NONEMPTY while
// another connection remains queued.
func TestIOUringMultishotAcceptCopiesPeerAddressAndSetsSockNonEmpty(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-accept-addr-nonempty")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		srvFD, err := createListeningAbstractUnixSocket(task, h.scratch+512, "accept-nonempty-test")
		if err != nil {
			return err
		}

		// Queue 3 pending client connections before accepting.
		for i := range 3 {
			cliFD, err := connectAbstractUnixSocket(task, h.scratch+640+hostarch.Addr(i*64), "accept-nonempty-test")
			if err != nil {
				return fmt.Errorf("connect %d: %w", i, err)
			}
			defer func(fd int32) {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}(cliFD)
		}

		var sqTail, cqHead uint32
		// 1. Single-shot ACCEPT: 2 connections remain -> F_SOCK_NONEMPTY must be set.
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ACCEPT,
			fd:       srvFD,
			userData: 1,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c1, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c1.Res < 0 || c1.Flags&linux.IORING_CQE_F_SOCK_NONEMPTY == 0 {
			return fmt.Errorf("single-shot ACCEPT with backlog = %+v, want Res>=0 and F_SOCK_NONEMPTY", c1)
		}

		// 2. Multishot ACCEPT with addr/addrlen: accepts remaining 2 connections;
		// first sets F_SOCK_NONEMPTY, second clears it, and addr/addrlen receives
		// AF_UNIX peer address without EINVAL.
		peerAddr := h.scratch + 1024
		peerLenAddr := h.scratch + 1152
		if err := putUserU32(task, peerLenAddr, 110); err != nil {
			return err
		}
		if err := pushRawSQE(task, params, ringsAddr, sqesAddr, &sqTail, rawIOUringSQE{
			opcode:   linux.IORING_OP_ACCEPT,
			ioPrio:   linux.IORING_ACCEPT_MULTISHOT,
			fd:       srvFD,
			addr:     uint64(peerAddr),
			off:      uint64(peerLenAddr),
			userData: 2,
		}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		c2, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		c3, _ := popUserCQE(task, params, ringsAddr, &cqHead)
		if c2.Res < 0 || c2.Flags&(linux.IORING_CQE_F_MORE|linux.IORING_CQE_F_SOCK_NONEMPTY) != linux.IORING_CQE_F_MORE|linux.IORING_CQE_F_SOCK_NONEMPTY {
			return fmt.Errorf("multishot ACCEPT c2 = %+v, want F_MORE|F_SOCK_NONEMPTY", c2)
		}
		if c3.Res < 0 || c3.Flags&linux.IORING_CQE_F_MORE == 0 || c3.Flags&linux.IORING_CQE_F_SOCK_NONEMPTY != 0 {
			return fmt.Errorf("multishot ACCEPT c3 = %+v, want F_MORE without F_SOCK_NONEMPTY", c3)
		}
		var familyBytes [2]byte
		if _, err := task.CopyInBytes(peerAddr, familyBytes[:]); err != nil {
			return err
		}
		if fam := hostarch.ByteOrder.Uint16(familyBytes[:]); fam != linux.AF_UNIX {
			return fmt.Errorf("multishot ACCEPT peer family = %d, want AF_UNIX (%d)", fam, linux.AF_UNIX)
		}
		outLen, err := getUserU32(task, peerLenAddr)
		if err != nil {
			return err
		}
		if outLen < 2 {
			return fmt.Errorf("multishot ACCEPT peer addrlen = %d, want >= 2", outLen)
		}
		return nil
	})
}

// TestIOUringFutexWakeAboveIntMaxWakesSingleWaiter verifies Linux v6.12
// io_uring/futex.c:io_futex_wake semantics when val exceeds INT_MAX:
// futex_wake receives negative int nr_wake and breaks after waking 1 waiter.
func TestIOUringFutexWakeAboveIntMaxWakesSingleWaiter(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-futex-wake-intmax")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		futexAddr := h.scratch + 512
		if err := putUserU32(task, futexAddr, 42); err != nil {
			return err
		}
		var sq, cq uint32
		// Park 3 waiters.
		for k := uint64(1); k <= 3; k++ {
			if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:           linux.IORING_OP_FUTEX_WAIT,
				Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
				AddrOrSpliceOff:  uint64(futexAddr),
				OffOrAddrOrCmdOp: 42,
				UserData:         k,
			}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
				return err
			}
			sq++
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 3}, {Value: 0}, {Value: 0},
		}); err != nil || n != 3 {
			return fmt.Errorf("submit 3 waits = (%d, %v)", n, err)
		}

		// Wake with val = 0x80000000 (> INT_MAX): must wake exactly 1 waiter.
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAKE,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 0x80000000,
			UserData:         10,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		got := make(map[uint64]int32)
		for range 2 {
			c, err := popUserCQE(task, params, ringsAddr, &cq)
			if err != nil {
				return err
			}
			got[c.UserData] = c.Res
		}
		if got[10] != 1 {
			return fmt.Errorf("FUTEX_WAKE(0x80000000) res = %d, want 1", got[10])
		}

		// Wake remaining 2 waiters with INT_MAX to confirm 2 were still parked.
		if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAKE,
			Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 0x7fffffff,
			UserData:         11,
		}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
			return err
		}
		sq++
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 3, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		var wakeAllRes int32 = -1
		for range 3 {
			c, err := popUserCQE(task, params, ringsAddr, &cq)
			if err != nil {
				return err
			}
			if c.UserData == 11 {
				wakeAllRes = c.Res
			}
		}
		if wakeAllRes != 2 {
			return fmt.Errorf("FUTEX_WAKE(INT_MAX) remaining = %d, want 2", wakeAllRes)
		}
		return nil
	})
}
