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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"

	"bytes"
	"time"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func sqPollPushTail(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, tail uint32) error {
	var buf [4]byte
	hostarch.ByteOrder.PutUint32(buf[:], tail)
	_, err := task.CopyOutBytes(ringsAddr+hostarch.Addr(params.SqOff.Tail), buf[:])
	return err
}

func sqPollSetCQHead(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, head uint32) error {
	var buf [4]byte
	hostarch.ByteOrder.PutUint32(buf[:], head)
	_, err := task.CopyOutBytes(ringsAddr+hostarch.Addr(params.CqOff.Head), buf[:])
	return err
}

// TestIOUringSQPollPersonalityInlineAsyncAndLinked verifies registered
// personalities under IORING_SETUP_SQPOLL across worker, linked, IOSQE_ASYNC,
// and task-bound (IORING_OP_PIPE) paths using real credentials and real files.
func TestIOUringSQPollPersonalityInlineAsyncAndLinked(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "sqpoll-personality")
	unprivCreds := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUnpriv := spawnPeerTaskWithCreds(t, hRoot, unprivCreds, nil)

	var (
		ringFile  *vfs.FileDescription
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		gateFD    int32
		persUnp   uint16
		persRoot  uint16
	)

	hRoot.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupSQPollRingForTask(task, hRoot.scratch, 16, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 100,
		})
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_PERSONALITY)},
		})
		if err != nil {
			return fmt.Errorf("register root personality: %w", err)
		}
		persRoot = uint16(rval)

		gateFile := openCredCheckedFileForTest(t, hRoot.k)
		gateFD, err = task.NewFDFrom(0, gateFile, kernel.FDFlags{})
		return err
	})
	defer ringFile.DecRef(hRoot.k.SupervisorContext())

	// Unprivileged peer registers its UID 1000 personality on the SQPOLL ring.
	hUnpriv.run(t, func(task *kernel.Task) error {
		peerRingFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, peerRingFD); f != nil {
				f.DecRef(task)
			}
		}()
		rval, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(peerRingFD)},
			{Value: uintptr(linux.IORING_REGISTER_PERSONALITY)},
		})
		if err != nil {
			return fmt.Errorf("register unpriv personality: %w", err)
		}
		persUnp = uint16(rval)
		return nil
	})

	hRoot.run(t, func(task *kernel.Task) error {
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		wBuf := hRoot.scratch + 512
		if _, err := task.CopyOutBytes(wBuf, []byte("ok")); err != nil {
			return err
		}
		pipeOut := hRoot.scratch + 768

		// SQE 0: WRITE(gateFD) with unpriv personality (UID 1000) returns EACCES.
		if err := putSQEWithPersonality(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Flags:           linux.IOSQE_ASYNC,
			Fd:              gateFD,
			AddrOrSpliceOff: uint64(wBuf),
			Len:             2,
			UserData:        101,
		}, persUnp); err != nil {
			return err
		}
		// SQE 1 linked to SQE 2: NOP then WRITE(gateFD) with unpriv personality returns EACCES.
		if err := putSQEWithPersonality(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			Flags:    linux.IOSQE_IO_LINK,
			UserData: 102,
		}, 0); err != nil {
			return err
		}
		if err := putSQEWithPersonality(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              gateFD,
			AddrOrSpliceOff: uint64(wBuf),
			Len:             2,
			UserData:        103,
		}, persUnp); err != nil {
			return err
		}
		// SQE 3: WRITE(gateFD) with root personality succeeds with 2.
		if err := putSQEWithPersonality(task, sqesAddr, 3, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              gateFD,
			AddrOrSpliceOff: uint64(wBuf),
			Len:             2,
			UserData:        104,
		}, persRoot); err != nil {
			return err
		}
		// SQE 4: task-bound PIPE with unpriv personality creates pipe owned by UID 1000.
		if err := putSQEWithPersonality(task, sqesAddr, 4, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_PIPE,
			AddrOrSpliceOff: uint64(pipeOut),
			UserData:        105,
		}, persUnp); err != nil {
			return err
		}
		// SQE 5: invalid personality fails with EINVAL.
		if err := putSQEWithPersonality(task, sqesAddr, 5, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 106,
		}, 9999); err != nil {
			return err
		}

		if err := sqPollPushTail(task, ringsAddr, params, 6); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, 6, linux.IORING_ENTER_SQ_WAKEUP, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("io_uring_enter(SQ_WAKEUP|GETEVENTS): %w", err)
		}

		seen := map[uint64]int32{}
		for i := uint32(0); i < 6; i++ {
			cqe, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			seen[cqe.UserData] = cqe.Res
		}
		wantEACCES := -int32(linuxerr.EACCES.Errno())
		wantEINVAL := -int32(linuxerr.EINVAL.Errno())
		want := map[uint64]int32{
			101: wantEACCES,
			102: 0,
			103: wantEACCES,
			104: 2,
			105: 0,
			106: wantEINVAL,
		}
		if len(seen) != len(want) {
			return fmt.Errorf("SQPOLL personality cqes = %+v, want %+v", seen, want)
		}
		for k, w := range want {
			if got, ok := seen[k]; !ok || got != w {
				return fmt.Errorf("SQPOLL personality cqes = %+v, want %+v", seen, want)
			}
		}

		// Verify task-bound PIPE created under unpriv personality is owned by UID 1000.
		var fdsBuf [8]byte
		if _, err := task.CopyInBytes(pipeOut, fdsBuf[:]); err != nil {
			return err
		}
		pipeRFD := int32(hostarch.ByteOrder.Uint32(fdsBuf[0:4]))
		pf := task.GetFile(pipeRFD)
		if pf == nil {
			return fmt.Errorf("pipe read fd %d missing", pipeRFD)
		}
		defer pf.DecRef(task)
		st, err := pf.Stat(task, vfs.StatOptions{Mask: linux.STATX_UID | linux.STATX_GID})
		if err != nil {
			return fmt.Errorf("pipe Stat: %w", err)
		}
		if st.UID != 1000 || st.GID != 1000 {
			return fmt.Errorf("SQPOLL PIPE(persUnp) uid/gid = (%d, %d), want (1000, 1000)", st.UID, st.GID)
		}
		return nil
	})
}

// TestIOUringSQPollRestrictionsAndRegisteredRingFD verifies SQE and register
// allowlists installed while R_DISABLED on an SQPOLL ring, plus wakeup through
// IORING_ENTER_REGISTERED_RING.
func TestIOUringSQPollRestrictionsAndRegisteredRingFD(t *testing.T) {
	h := bootIOUringTestTask(t, "sqpoll-restrictions")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_R_DISABLED | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		if err := installSQPollRestrictions(task, ringFD, h.scratch+512, h.scratch+768); err != nil {
			return err
		}

		// SQE 0: allowed NOP returns 0.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 201,
		}); err != nil {
			return err
		}
		// SQE 1: disallowed opcode READ returns EACCES.
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_READ,
			UserData: 202,
		}); err != nil {
			return err
		}
		// SQE 2: allowed NOP with disallowed flag IOSQE_ASYNC returns EACCES.
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			Flags:    linux.IOSQE_ASYNC,
			UserData: 203,
		}); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 3); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, 0, 0, 3, linux.IORING_ENTER_REGISTERED_RING|linux.IORING_ENTER_SQ_WAKEUP, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter(REGISTERED_RING|SQ_WAKEUP|GETEVENTS): %w", err)
		}

		seen := map[uint64]int32{}
		for i := range uint32(3) {
			cqe, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			seen[cqe.UserData] = cqe.Res
		}
		wantEACCES := -int32(linuxerr.EACCES.Errno())
		if seen[201] != 0 || seen[202] != wantEACCES || seen[203] != wantEACCES {
			return fmt.Errorf("restricted SQPOLL cqes = %+v, want 201:0 202:%d 203:%d", seen, wantEACCES, wantEACCES)
		}
		return nil
	})
}

// TestIOUringPbufLinksHardlinksCancelMultishotAndFixedFiles exercises provided
// buffers combined with links, hardlinks, LINK_TIMEOUT, fixed files,
// READ_MULTISHOT, and ASYNC_CANCEL (by fixed FD and by opcode).
func TestIOUringPbufLinksHardlinksCancelMultishotAndFixedFiles(t *testing.T) {
	h := bootIOUringTestTask(t, "pbuf-cross-feature")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ring.ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		rFD, wFD, err := makeFileOpsPipeFDs(task, h.scratch+512, linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		if err := registerFixedFilesWithTags(task, ring.ringFD, h.scratch+600, []int32{rFD}, nil); err != nil {
			return err
		}
		wFile := task.GetFile(wFD)
		if wFile == nil {
			return fmt.Errorf("GetFile(wFD) nil")
		}
		defer func() {
			if wFile != nil {
				wFile.DecRef(task)
			}
		}()

		dataPages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		if _, err := wFile.Write(task, writeBytesIOSeq("linked-pbuf"), vfsWriteOpts()); err != nil {
			return err
		}

		// 1. PROVIDE_BUFFERS linked to READ|BUFFER_SELECT|FIXED_FILE linked to NOP.
		if err := ring.submitBatch([]rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_PROVIDE_BUFFERS,
				flags:    linux.IOSQE_IO_LINK,
				fd:       1, // nbufs
				addr:     uint64(dataPages),
				length:   32,
				bufIndex: 7,
				off:      42, // start bid
				userData: 301,
			},
			{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_IO_LINK | linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT,
				fd:       0, // fixed slot 0 = pipe read end
				off:      ^uint64(0),
				length:   uint32(len("linked-pbuf")),
				bufIndex: 7,
				userData: 302,
			},
			{
				opcode:   linux.IORING_OP_NOP,
				userData: 303,
			},
		}); err != nil {
			return err
		}
		cqes, err := ring.waitN(3)
		if err != nil {
			return err
		}
		byUD := map[uint64]linux.IOUringCqe{}
		for _, c := range cqes {
			byUD[c.UserData] = c
		}
		if byUD[301].Res != 0 || byUD[302].Res != int32(len("linked-pbuf")) || byUD[303].Res != 0 {
			return fmt.Errorf("PROVIDE/READ/NOP cqes = %+v", byUD)
		}
		if byUD[302].Flags&linux.IORING_CQE_F_BUFFER == 0 || (byUD[302].Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 42 {
			return fmt.Errorf("READ flags = %#x, want F_BUFFER with bid=42", byUD[302].Flags)
		}
		got := make([]byte, len("linked-pbuf"))
		if _, err := task.CopyInBytes(dataPages, got); err != nil {
			return err
		}
		if !bytes.Equal(got, []byte("linked-pbuf")) {
			return fmt.Errorf("linked pbuf read = %q, want %q", got, "linked-pbuf")
		}

		// 2. Empty group 7 returns -ENOBUFS: breaks LINK, continues HARDLINK.
		if _, err := wFile.Write(task, writeBytesIOSeq("x"), vfsWriteOpts()); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_IO_LINK | linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT,
				fd:       0,
				off:      ^uint64(0),
				length:   16,
				bufIndex: 7,
				userData: 311,
			},
			{opcode: linux.IORING_OP_NOP, userData: 312},
			{
				opcode:   linux.IORING_OP_READ,
				flags:    linux.IOSQE_IO_HARDLINK | linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT,
				fd:       0,
				off:      ^uint64(0),
				length:   16,
				bufIndex: 7,
				userData: 313,
			},
			{opcode: linux.IORING_OP_NOP, userData: 314},
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(4)
		if err != nil {
			return err
		}
		byUD = map[uint64]linux.IOUringCqe{}
		for _, c := range cqes {
			byUD[c.UserData] = c
		}
		wantENOBUFS := -int32(linuxerr.ENOBUFS.Errno())
		wantECANCELED := -int32(linuxerr.ECANCELED.Errno())
		if byUD[311].Res != wantENOBUFS || byUD[312].Res != wantECANCELED ||
			byUD[313].Res != wantENOBUFS || byUD[314].Res != 0 {
			return fmt.Errorf("ENOBUFS link/hardlink cqes = %+v, want 311:%d 312:%d 313:%d 314:0",
				byUD, wantENOBUFS, wantECANCELED, wantENOBUFS)
		}

		// 3. Register an mmap buffer ring (bgid=9) and test READ_MULTISHOT +
		// FIXED_FILE + ASYNC_CANCEL_FD_FIXED + LINK_TIMEOUT + link-to-NOP on EOF.
		regAddr := h.scratch + 1024
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingEntries: 8,
			Bgid:        9,
			Flags:       linux.IOU_PBUF_RING_MMAP,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_PBUF_RING)},
			{Value: uintptr(regAddr)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING(9): %w", err)
		}
		pbufAddr, _, err := mmapTaskPbufRing(task, ring.ringFD, 9, 8)
		if err != nil {
			return err
		}
		for i := uint16(0); i < 6; i++ {
			if err := putUserBufRingEntry(task, pbufAddr, i, linux.IOUringBuf{
				Addr: uint64(dataPages) + uint64(i)*64,
				Len:  64,
				Bid:  100 + i,
			}); err != nil {
				return err
			}
		}
		if err := putUserBufRingTail(task, pbufAddr, 6); err != nil {
			return err
		}

		// Submit READ_MULTISHOT|FIXED_FILE|BUFFER_SELECT; pipe has "x" ready,
		// so first chunk posts immediately with F_MORE, then arms for next write.
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_READ_MULTISHOT,
			flags:    linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT,
			fd:       0,
			bufIndex: 9,
			userData: 320,
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(1)
		if err != nil {
			return err
		}
		if cqes[0].UserData != 320 || cqes[0].Res != 1 || cqes[0].Flags&linux.IORING_CQE_F_MORE == 0 ||
			cqes[0].Flags&linux.IORING_CQE_F_BUFFER == 0 {
			return fmt.Errorf("first multishot cqe = %+v, want ud=320 res=1 F_MORE|F_BUFFER", cqes[0])
		}

		// Cancel armed READ_MULTISHOT using ASYNC_CANCEL_FD|FD_FIXED|OP.
		if err := ring.submitOnly(rawIOUringSQE{
			opcode:   linux.IORING_OP_ASYNC_CANCEL,
			fd:       0,
			length:   linux.IORING_OP_READ_MULTISHOT,
			opFlags:  linux.IORING_ASYNC_CANCEL_FD | linux.IORING_ASYNC_CANCEL_FD_FIXED | linux.IORING_ASYNC_CANCEL_OP,
			userData: 321,
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(2)
		if err != nil {
			return err
		}
		byUD = map[uint64]linux.IOUringCqe{}
		for _, c := range cqes {
			byUD[c.UserData] = c
		}
		if byUD[321].Res != 0 || byUD[320].Res != wantECANCELED || byUD[320].Flags&linux.IORING_CQE_F_MORE != 0 {
			return fmt.Errorf("cancel multishot cqes = %+v, want 321:0 320:-ECANCELED without F_MORE", byUD)
		}

		// Confirm unused buffers remain in bgid=9 (head should be 1).
		stAddr := h.scratch + 1280
		if err := putUserBufStatus(task, stAddr, linux.IOUringBufStatus{BufGroup: 9}); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_PBUF_STATUS)},
			{Value: uintptr(stAddr)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("PBUF_STATUS: %w", err)
		}
		st, err := getUserBufStatus(task, stAddr)
		if err != nil {
			return err
		}
		if st.Head != 1 {
			return fmt.Errorf("pbuf ring head after cancel = %d, want 1", st.Head)
		}

		// 4. READ_MULTISHOT + LINK_TIMEOUT fires with -ETIME and cancels multishot.
		tsAddr := h.scratch + 1408
		ts := linux.DurationToTimespec(20 * time.Millisecond)
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_READ_MULTISHOT,
				flags:    linux.IOSQE_IO_LINK | linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT,
				fd:       0,
				bufIndex: 9,
				userData: 330,
			},
			{
				opcode:   linux.IORING_OP_LINK_TIMEOUT,
				addr:     uint64(tsAddr),
				length:   1,
				userData: 331,
			},
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(2)
		if err != nil {
			return err
		}
		byUD = map[uint64]linux.IOUringCqe{}
		for _, c := range cqes {
			byUD[c.UserData] = c
		}
		wantETIME := -int32(linuxerr.ETIME.Errno())
		if byUD[330].Res != wantECANCELED || byUD[331].Res != wantETIME {
			return fmt.Errorf("multishot+link_timeout cqes = %+v, want 330:%d 331:%d", byUD, wantECANCELED, wantETIME)
		}

		// 5. READ_MULTISHOT linked to NOP: deliver one chunk, then close write end
		// for EOF (res=0 without F_MORE), which triggers linked NOP.
		if _, err := wFile.Write(task, writeBytesIOSeq("eof-chunk"), vfsWriteOpts()); err != nil {
			return err
		}
		if err := ring.submitBatch([]rawIOUringSQE{
			{
				opcode:   linux.IORING_OP_READ_MULTISHOT,
				flags:    linux.IOSQE_IO_LINK | linux.IOSQE_FIXED_FILE | linux.IOSQE_BUFFER_SELECT,
				fd:       0,
				bufIndex: 9,
				userData: 340,
			},
			{
				opcode:   linux.IORING_OP_NOP,
				userData: 341,
			},
		}); err != nil {
			return err
		}
		cqes, err = ring.waitN(1)
		if err != nil {
			return err
		}
		if cqes[0].UserData != 340 || cqes[0].Res != int32(len("eof-chunk")) || cqes[0].Flags&linux.IORING_CQE_F_MORE == 0 {
			return fmt.Errorf("eof-chunk cqe = %+v", cqes[0])
		}
		// Close write end to trigger EOF.
		if f := task.FDTable().Remove(task, wFD); f != nil {
			f.DecRef(task)
		}
		wFile.DecRef(task)
		wFile = nil
		cqes, err = ring.waitN(2)
		if err != nil {
			return err
		}
		byUD = map[uint64]linux.IOUringCqe{}
		for _, c := range cqes {
			byUD[c.UserData] = c
		}
		if byUD[340].Res != 0 || byUD[340].Flags&linux.IORING_CQE_F_MORE != 0 || byUD[341].Res != 0 {
			return fmt.Errorf("EOF linked NOP cqes = %+v, want 340:0(no F_MORE) 341:0", byUD)
		}
		return nil
	})
}

// TestIOUringSQPollGuestPbufRingAndNoExitCycle verifies provided buffer rings
// (guest-supplied) under SQPOLL with READ_MULTISHOT and confirms that exiting
// a task with an open mapped ring and registered guest pbuf ring does not leak
// the Ring through a Ring, ringMM, and ring VMA reference cycle.
func TestIOUringSQPollGuestPbufRingAndNoExitCycle(t *testing.T) {
	hMain := bootIOUringTestTask(t, "sqpoll-guest-pbuf")
	if err := iouring.SetLimits(hMain.k, iouring.Limits{
		MaxWorkers: 2,
	}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	hChild := spawnPeerTaskWithCreds(t, hMain, auth.NewRootCredentials(hMain.k.RootUserNamespace()), nil)

	hChild.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, hChild.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}

		// Verify IORING_REGISTER_IOWQ_MAX_WORKERS clamps to sandbox MaxWorkers=2.
		mwAddr := hChild.scratch + 512
		var mwBuf [8]byte
		hostarch.ByteOrder.PutUint32(mwBuf[0:4], 16)
		hostarch.ByteOrder.PutUint32(mwBuf[4:8], 16)
		if _, err := task.CopyOutBytes(mwAddr, mwBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_IOWQ_MAX_WORKERS)},
			{Value: uintptr(mwAddr)},
			{Value: 2},
		}); err != nil {
			return fmt.Errorf("IOWQ_MAX_WORKERS: %w", err)
		}
		if _, err := task.CopyInBytes(mwAddr, mwBuf[:]); err != nil {
			return err
		}
		if gotB, gotU := hostarch.ByteOrder.Uint32(mwBuf[0:4]), hostarch.ByteOrder.Uint32(mwBuf[4:8]); gotB != 2 || gotU != 2 {
			return fmt.Errorf("IOWQ_MAX_WORKERS previous = (%d, %d), want (2, 2)", gotB, gotU)
		}
		mwBuf = [8]byte{}
		if _, err := task.CopyOutBytes(mwAddr, mwBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_IOWQ_MAX_WORKERS)},
			{Value: uintptr(mwAddr)},
			{Value: 2},
		}); err != nil {
			return fmt.Errorf("IOWQ_MAX_WORKERS(query): %w", err)
		}
		if _, err := task.CopyInBytes(mwAddr, mwBuf[:]); err != nil {
			return err
		}
		if gotB, gotU := hostarch.ByteOrder.Uint32(mwBuf[0:4]), hostarch.ByteOrder.Uint32(mwBuf[4:8]); gotB != 2 || gotU != 2 {
			return fmt.Errorf("IOWQ_MAX_WORKERS clamped = (%d, %d), want (2, 2)", gotB, gotU)
		}

		// Register a guest-supplied pbuf ring (no IOU_PBUF_RING_MMAP) and leave
		// both the ring VMA and pbuf ring registered when the child exits.
		ringPages, err := mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		dataPages := ringPages + hostarch.Addr(hostarch.PageSize)
		regAddr := hChild.scratch + 768
		if err := putUserBufReg(task, regAddr, linux.IOUringBufReg{
			RingAddr:    uint64(ringPages),
			RingEntries: 4,
			Bgid:        3,
		}); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: uintptr(linux.IORING_REGISTER_PBUF_RING)},
			{Value: uintptr(regAddr)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING(guest): %w", err)
		}
		if err := putUserBufRingEntry(task, ringPages, 0, linux.IOUringBuf{
			Addr: uint64(dataPages),
			Len:  64,
			Bid:  11,
		}); err != nil {
			return err
		}
		if err := putUserBufRingTail(task, ringPages, 1); err != nil {
			return err
		}

		rFD, wFD, err := makeFileOpsPipeFDs(task, hChild.scratch+1024, linux.O_NONBLOCK)
		if err != nil {
			return err
		}
		wFile := task.GetFile(wFD)
		if _, err := wFile.Write(task, writeBytesIOSeq("sqpoll-pbuf"), vfsWriteOpts()); err != nil {
			wFile.DecRef(task)
			return err
		}
		wFile.DecRef(task)

		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_BUFFER_SELECT,
			Fd:               rFD,
			OffOrAddrOrCmdOp: ^uint64(0),
			Len:              64,
			BufIndexOrGroup:  3,
			UserData:         401,
		}); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 1); err != nil {
			return err
		}
		if err := waitUserCQTail(task, ringsAddr, params, 1, 2*time.Second); err != nil {
			return err
		}
		cqe, err := sqPollGetUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 401 || cqe.Res != int32(len("sqpoll-pbuf")) ||
			cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 || (cqe.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 11 {
			return fmt.Errorf("SQPOLL guest pbuf READ cqe = %+v", cqe)
		}
		got := make([]byte, len("sqpoll-pbuf"))
		if _, err := task.CopyInBytes(dataPages, got); err != nil {
			return err
		}
		if !bytes.Equal(got, []byte("sqpoll-pbuf")) {
			return fmt.Errorf("SQPOLL guest pbuf data = %q, want %q", got, "sqpoll-pbuf")
		}
		_ = sqPollSetCQHead(task, ringsAddr, params, 1)

		// Close ringFD while leaving the mmap'd ring VMA and guest pbuf ring
		// registered; exiting hChild must still drop the ring to zero refs.
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		return nil
	})

	// Terminate child task: its MemoryManager unmaps the ring VMA, which must
	// release the Ring and allow QuiesceForSave to succeed.
	_ = hChild.k.SendExternalSignalThreadGroup(hChild.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	hChild.pctx.Interrupt()
	hChild.task.ThreadGroup().WaitExited()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if st := iouring.SandboxStats(hMain.k); st.Rings == 0 && st.Workers == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Ring leaked after child exit with guest-supplied pbuf ring")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIOUringWaitDoesNotReturnEarlyOnTaskWorkInterrupt verifies that a
// synthetic Task.Interrupt sent by taskCtx.enqueue before Ring.Wait installs
// enterWakeCh does not cause io_uring_enter(GETEVENTS) to return before
// min_complete CQEs are visible.
func TestIOUringWaitDoesNotReturnEarlyOnTaskWorkInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-wait-tw-intr")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		rFD1, _, rF1, wF1, err := makePipeFDs(task, h.scratch+256)
		if err != nil {
			return err
		}
		defer rF1.DecRef(task)
		defer wF1.DecRef(task)

		rFD2, _, rF2, wF2, err := makePipeFDs(task, h.scratch+288)
		if err != nil {
			return err
		}
		defer rF2.DecRef(task)
		defer wF2.DecRef(task)

		buf1 := h.scratch + 512
		buf2 := h.scratch + 576
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rFD1,
			AddrOrSpliceOff: uint64(buf1),
			Len:             4,
			UserData:        501,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rFD2,
			AddrOrSpliceOff: uint64(buf2),
			Len:             4,
			UserData:        502,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 2},
		}); err != nil || n != 2 {
			return fmt.Errorf("submit two pipe reads = (%d, %v), want (2, nil)", n, err)
		}

		// Trigger taskCtx.enqueue from another goroutine while enterWakeCh is
		// nil so taskCtx.enqueue calls task.Interrupt before Ring.Wait starts.
		sctx := h.k.SupervisorContext()
		wrote1 := make(chan struct{})
		wF1.IncRef()
		go func() {
			defer wF1.DecRef(sctx)
			_, _ = wF1.Write(sctx, usermem.BytesIOSequence([]byte("aa")), vfs.WriteOptions{})
			close(wrote1)
		}()
		<-wrote1

		// Complete the second pipe read shortly after Ring.Wait blocks.
		wF2.IncRef()
		go func() {
			defer wF2.DecRef(sctx)
			time.Sleep(20 * time.Millisecond)
			_, _ = wF2.Write(sctx, usermem.BytesIOSequence([]byte("bbb")), vfs.WriteOptions{})
		}()

		if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("io_uring_enter(GETEVENTS, min=2): %w", err)
		}
		cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 2 {
			return fmt.Errorf("cq.tail after GETEVENTS(min=2) = %d, want 2", cqTail)
		}
		seen := map[uint64]int32{}
		for i := range uint32(2) {
			cqe, err := sqPollGetUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			seen[cqe.UserData] = cqe.Res
		}
		if len(seen) != 2 || seen[501] != 2 || seen[502] != 3 {
			return fmt.Errorf("cqes = %+v, want 501:2 and 502:3", seen)
		}
		return nil
	})
}

// TestIOUringWaitPreservesRealSignalWithTaskWorkInterrupt verifies that
// clearing a synthetic task-work interrupt in Ring.Wait never swallows a
// concurrent real signal delivered to the waiting task.
func TestIOUringWaitPreservesRealSignalWithTaskWorkInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-wait-tw-real-sig")
	h.run(t, func(task *kernel.Task) error {
		act := linux.SigAction{Handler: 0x1000}
		actAddr := h.scratch + 128
		if _, err := act.CopyOut(task, actAddr); err != nil {
			return err
		}
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(linux.SIGUSR1)},
			{Value: uintptr(actAddr)},
			{Value: 0},
			{Value: 8},
		}); err != nil {
			return fmt.Errorf("rt_sigaction(SIGUSR1): %w", err)
		}

		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, ringFD); f != nil {
				f.DecRef(task)
			}
		}()

		rFD1, _, rF1, wF1, err := makePipeFDs(task, h.scratch+256)
		if err != nil {
			return err
		}
		defer rF1.DecRef(task)
		defer wF1.DecRef(task)

		rFD2, _, rF2, wF2, err := makePipeFDs(task, h.scratch+288)
		if err != nil {
			return err
		}
		defer rF2.DecRef(task)
		defer wF2.DecRef(task)

		buf1 := h.scratch + 512
		buf2 := h.scratch + 576
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rFD1,
			AddrOrSpliceOff: uint64(buf1),
			Len:             4,
			UserData:        601,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rFD2,
			AddrOrSpliceOff: uint64(buf2),
			Len:             4,
			UserData:        602,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 2},
		}); err != nil || n != 2 {
			return fmt.Errorf("submit two pipe reads = (%d, %v), want (2, nil)", n, err)
		}

		sctx := h.k.SupervisorContext()
		wrote1 := make(chan struct{})
		wF1.IncRef()
		go func() {
			defer wF1.DecRef(sctx)
			_, _ = wF1.Write(sctx, usermem.BytesIOSequence([]byte("aa")), vfs.WriteOptions{})
			close(wrote1)
		}()
		<-wrote1

		// Deliver a real unmasked SIGUSR1 alongside the synthetic task-work
		// interrupt while the second pipe read stays blocked.
		if err := h.k.SendExternalSignalThreadGroup(task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGUSR1)}); err != nil {
			return fmt.Errorf("SendExternalSignalThreadGroup(SIGUSR1): %w", err)
		}

		start := time.Now()
		if _, err := ioUringEnterBounded(task, ringFD, 0, 2, 0, 2*time.Second); err != nil {
			return fmt.Errorf("io_uring_enter(GETEVENTS, min=2) with SIGUSR1: %w", err)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			return fmt.Errorf("io_uring_enter waited %v despite pending SIGUSR1", elapsed)
		}
		cqTail, err := sqPollGetUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 1 {
			return fmt.Errorf("cq.tail after SIGUSR1-interrupted GETEVENTS = %d, want 1", cqTail)
		}
		return nil
	})
}

// installSQPollRestrictions registers NOP-only restrictions on the R_DISABLED
// ring ringFD, enables it, and registers it in registered ring slot 0.
func installSQPollRestrictions(task *kernel.Task, ringFD int32, restAddr, updAddr hostarch.Addr) error {
	// Allow only NOP (with optional IOSQE_IO_LINK), and allow only
	// REGISTER_RING_FDS + REGISTER_ENABLE_RINGS as register ops.
	entries := []linux.IOUringRestriction{
		{Opcode: linux.IORING_RESTRICTION_SQE_OP, OpOrFlags: linux.IORING_OP_NOP},
		{Opcode: linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED, OpOrFlags: linux.IOSQE_IO_LINK},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_RING_FDS},
		{Opcode: linux.IORING_RESTRICTION_REGISTER_OP, OpOrFlags: linux.IORING_REGISTER_ENABLE_RINGS},
	}
	raw := make([]byte, len(entries)*16)
	rem := raw
	for i := range entries {
		rem = entries[i].MarshalBytes(rem)
	}
	if _, err := task.CopyOutBytes(restAddr, raw); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_RESTRICTIONS)},
		{Value: uintptr(restAddr)},
		{Value: uintptr(len(entries))},
	}); err != nil {
		return fmt.Errorf("REGISTER_RESTRICTIONS: %w", err)
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_ENABLE_RINGS)},
	}); err != nil {
		return fmt.Errorf("REGISTER_ENABLE_RINGS: %w", err)
	}

	// Disallowed register op returns EACCES.
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_PERSONALITY)},
	}); !linuxerr.Equals(linuxerr.EACCES, err) {
		return fmt.Errorf("disallowed REGISTER_PERSONALITY err = %w, want EACCES", err)
	}

	// Register ringFD in slot 0 and wake/wait using IORING_ENTER_REGISTERED_RING.
	var upd [16]byte
	hostarch.ByteOrder.PutUint32(upd[0:4], 0)
	hostarch.ByteOrder.PutUint64(upd[8:16], uint64(ringFD))
	if _, err := task.CopyOutBytes(updAddr, upd[:]); err != nil {
		return err
	}
	if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(linux.IORING_REGISTER_RING_FDS)},
		{Value: uintptr(updAddr)},
		{Value: 1},
	}); err != nil {
		return fmt.Errorf("REGISTER_RING_FDS: %w", err)
	}
	return nil
}
