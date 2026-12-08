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

//go:build linux

package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for MSG_RING from include/uapi/linux/io_uring.h (v6.12).
const (
	ioRingOpMsgRing           = 40
	ioRingRegisterSendMsgRing = 31

	ioRingMsgData          = 0
	ioRingMsgSendFD        = 1
	ioRingMsgRingCQESkip   = 1 << 0
	ioRingMsgRingFlagsPass = 1 << 1
)

func init() {
	registerSubtest("msg", "msg-ring-data", testMsgRingData)
	registerSubtest("msg", "msg-ring-flags-pass", testMsgRingFlagsPass)
	registerSubtest("msg", "msg-ring-self", testMsgRingSelf)
	registerSubtest("msg", "msg-ring-errors", testMsgRingErrors)
	registerSubtest("msg", "msg-ring-overflow", testMsgRingOverflow)
	registerSubtest("msg", "msg-ring-defer-taskrun", testMsgRingDeferTaskrun)
	registerSubtest("msg", "msg-ring-send-fd", testMsgRingSendFD)
	registerSubtest("msg", "msg-ring-send-fd-alloc", testMsgRingSendFDAlloc)
	registerSubtest("msg", "msg-ring-cqe-skip", testMsgRingCQESkip)
	registerSubtest("msg", "msg-ring-bidirectional", testMsgRingBidirectional)
	registerSubtest("msg", "send-msg-ring", testRegisterSendMsgRing)
	registerSubtest("msg", "msg-ring-sqpoll", testMsgRingSQPoll)
}

func testMsgRingData() error {
	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgData,
		Off:      0x12345678,
		Len:      42,
		UserData: 1,
	})
	if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter A = (%d, %v), want (1, 0)", n, errno)
	}
	src := a.readCQE(0)
	a.setCQHead(1)
	if src.UserData != 1 || src.Res != 0 {
		return fmt.Errorf("src cqe = %+v, want {1 0 0}", src)
	}

	if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait B: %v", errno)
	}
	dst := b.readCQE(0)
	b.setCQHead(1)
	if dst.UserData != 0x12345678 || dst.Res != 42 || dst.Flags != 0 {
		return fmt.Errorf("dst cqe = %+v, want {0x12345678 42 0}", dst)
	}
	return nil
}

func testMsgRingFlagsPass() error {
	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgData,
		Off:      0xaa01,
		Len:      7,
		OpFlags:  ioRingMsgRingFlagsPass,
		SpliceFD: 0x55aa0010,
		UserData: 10,
	})
	if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("enter A = (%d, %v)", n, errno)
	}
	src := a.readCQE(0)
	a.setCQHead(1)
	if src.Res != 0 {
		return fmt.Errorf("src cqe = %+v, want Res=0", src)
	}

	if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait B: %v", errno)
	}
	dst := b.readCQE(0)
	b.setCQHead(1)
	if dst.UserData != 0xaa01 || dst.Res != 7 || dst.Flags != 0x55aa0010 {
		return fmt.Errorf("dst cqe = %+v, want {0xaa01 7 0x55aa0010}", dst)
	}
	return nil
}

func testMsgRingSelf() error {
	r, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	// Self MSG_DATA is permitted and delivers both target and source CQEs.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(r.fd),
		Addr:     ioRingMsgData,
		Off:      0x5e1f,
		Len:      19,
		UserData: 20,
	})
	if n, errno := r.enter(1, 2, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("self MSG_DATA enter = (%d, %v)", n, errno)
	}
	var sawTgt, sawSrc bool
	for i := range uint32(2) {
		c := r.readCQE(i)
		switch c.UserData {
		case 0x5e1f:
			if c.Res != 19 {
				return fmt.Errorf("self target cqe = %+v, want Res=19", c)
			}
			sawTgt = true
		case 20:
			if c.Res != 0 {
				return fmt.Errorf("self src cqe = %+v, want Res=0", c)
			}
			sawSrc = true
		}
	}
	r.setCQHead(2)
	if !sawTgt || !sawSrc {
		return fmt.Errorf("self MSG_DATA missing CQEs tgt=%v src=%v", sawTgt, sawSrc)
	}

	// Self MSG_SEND_FD returns -EINVAL.
	r.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(r.fd),
		Addr:     ioRingMsgSendFD,
		SpliceFD: 1,
		UserData: 21,
	})
	if n, errno := r.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("self SEND_FD enter = (%d, %v)", n, errno)
	}
	c := r.readCQE(2)
	r.setCQHead(3)
	if c.Res != -int32(unix.EINVAL) {
		return fmt.Errorf("self SEND_FD res = %d, want -EINVAL", c.Res)
	}
	return nil
}

func testMsgRingErrors() error {
	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()

	dis, _, err := openRing(4, ioRingSetupNoSQArray|ioRingSetupRDisabled, 0)
	if err != nil {
		return err
	}
	defer dis.Close()

	f, err := os.CreateTemp("", "iouring-msg-err-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	cases := []struct {
		name string
		sqe  ioUringSQE
		want int32
	}{
		{
			name: "non-ring fd",
			sqe:  ioUringSQE{Opcode: ioRingOpMsgRing, FD: int32(f.Fd()), Addr: ioRingMsgData, UserData: 1},
			want: -int32(unix.EBADFD),
		},
		{
			name: "bad fd",
			sqe:  ioUringSQE{Opcode: ioRingOpMsgRing, FD: 99999, Addr: ioRingMsgData, UserData: 2},
			want: -int32(unix.EBADF),
		},
		{
			name: "disabled target",
			sqe:  ioUringSQE{Opcode: ioRingOpMsgRing, FD: int32(dis.fd), Addr: ioRingMsgData, UserData: 3},
			want: -int32(unix.EBADFD),
		},
		{
			name: "CQE_SKIP on MSG_DATA",
			sqe:  ioUringSQE{Opcode: ioRingOpMsgRing, FD: int32(a.fd), Addr: ioRingMsgData, OpFlags: ioRingMsgRingCQESkip, UserData: 4},
			want: -int32(unix.EINVAL),
		},
	}

	var cq uint32
	for _, tc := range cases {
		a.pushSQE(tc.sqe)
		if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
			return fmt.Errorf("%s enter = (%d, %v)", tc.name, n, errno)
		}
		c := a.readCQE(cq)
		cq++
		a.setCQHead(cq)
		if c.Res != tc.want {
			return fmt.Errorf("%s: res = %d, want %d", tc.name, c.Res, tc.want)
		}
	}
	return nil
}

func testMsgRingOverflow() error {
	a, _, err := openRing(16, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(4, ioRingSetupNoSQArray|ioRingSetupCQSize, 4)
	if err != nil {
		return err
	}
	defer b.Close()

	const total = 10
	for i := range uint32(total) {
		a.pushSQE(ioUringSQE{
			Opcode:   ioRingOpMsgRing,
			FD:       int32(b.fd),
			Addr:     ioRingMsgData,
			Off:      uint64(0x800 + i),
			Len:      i + 1,
			UserData: uint64(i + 1),
		})
	}
	if n, errno := a.enter(total, total, ioRingEnterGetEvents, nil, 0); errno != 0 || n != total {
		return fmt.Errorf("submit %d msgs = (%d, %v)", total, n, errno)
	}
	for i := range uint32(total) {
		c := a.readCQE(i)
		if c.Res != 0 {
			return fmt.Errorf("src[%d] res = %d, want 0", i, c.Res)
		}
	}
	a.setCQHead(total)

	if b.sqFlags()&ioRingSQCQOverflow == 0 {
		return fmt.Errorf("B sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW", b.sqFlags())
	}

	var head uint32
	for i := range uint32(total) {
		if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
			return fmt.Errorf("drain B[%d]: %v", i, errno)
		}
		c := b.readCQE(head)
		head++
		b.setCQHead(head)
		if c.UserData != uint64(0x800+i) || c.Res != int32(i+1) {
			return fmt.Errorf("B overflow cqe[%d] = %+v, want {UD=%#x Res=%d}", i, c, 0x800+i, i+1)
		}
	}
	return nil
}

func testMsgRingDeferTaskrun() error {
	ready := make(chan int, 1)
	sent := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		flags := uint32(ioRingSetupNoSQArray | ioRingSetupSingleIssuer | ioRingSetupDeferTaskrun | ioRingSetupTaskrunFlag)
		b, _, err := openRing(8, flags, 0)
		if err != nil {
			ready <- -1
			done <- err
			return
		}
		defer b.Close()
		ready <- b.fd
		<-sent

		if b.cqTail() != 0 {
			done <- fmt.Errorf("B cq.tail before GETEVENTS = %d, want 0", b.cqTail())
			return
		}
		if b.sqFlags()&ioRingSQTaskrun == 0 {
			done <- fmt.Errorf("B sq.flags = %#x, want IORING_SQ_TASKRUN", b.sqFlags())
			return
		}
		if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
			done <- fmt.Errorf("B GETEVENTS: %v", errno)
			return
		}
		c := b.readCQE(0)
		b.setCQHead(1)
		if c.UserData != 0xdefe || c.Res != 33 {
			done <- fmt.Errorf("B cqe = %+v, want {0xdefe 33 0}", c)
			return
		}
		done <- nil
	}()

	bFD := <-ready
	if bFD < 0 {
		return <-done
	}

	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		close(sent)
		<-done
		return err
	}
	defer a.Close()

	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(bFD),
		Addr:     ioRingMsgData,
		Off:      0xdefe,
		Len:      33,
		UserData: 1,
	})
	if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		close(sent)
		<-done
		return fmt.Errorf("A enter = (%d, %v)", n, errno)
	}
	src := a.readCQE(0)
	a.setCQHead(1)
	close(sent)
	if src.Res != 0 {
		<-done
		return fmt.Errorf("A src res = %d, want 0", src.Res)
	}
	return <-done
}

func testMsgRingSendFD() error {
	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	f, err := os.CreateTemp("", "iouring-sendfd-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	const payload = "msg-ring-send-fd-data"
	if _, err := f.WriteString(payload); err != nil {
		return err
	}

	srcFDs := [1]int32{int32(f.Fd())}
	if _, errno := a.register(ioRingRegisterFiles, unsafe.Pointer(&srcFDs[0]), 1); errno != 0 {
		return fmt.Errorf("register files A: %v", errno)
	}
	dstFDs := [4]int32{-1, -1, -1, -1}
	if _, errno := b.register(ioRingRegisterFiles, unsafe.Pointer(&dstFDs[0]), 4); errno != 0 {
		return fmt.Errorf("register files B: %v", errno)
	}

	// Install into explicit target slot 2 (1-based SpliceFD = 3).
	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgSendFD,
		Off:      0x5f01,
		SpliceFD: 3,
		Addr3:    0,
		UserData: 1,
	})
	if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("A enter = (%d, %v)", n, errno)
	}
	if c := a.readCQE(0); c.Res != 0 {
		return fmt.Errorf("A send-fd res = %d, want 0", c.Res)
	}
	a.setCQHead(1)

	if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("B wait: %v", errno)
	}
	bc := b.readCQE(0)
	b.setCQHead(1)
	if bc.UserData != 0x5f01 || bc.Res != 0 {
		return fmt.Errorf("B send-fd cqe = %+v, want {0x5f01 0 0}", bc)
	}

	// Read from slot 2 on B using IOSQE_FIXED_FILE.
	buf := make([]byte, len(payload))
	b.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       2,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 2,
	})
	if n, errno := b.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("B read enter = (%d, %v)", n, errno)
	}
	rc := b.readCQE(1)
	b.setCQHead(2)
	if rc.Res != int32(len(payload)) || string(buf) != payload {
		return fmt.Errorf("B fixed read = (%d, %q), want (%d, %q)", rc.Res, string(buf), len(payload), payload)
	}
	return nil
}

func testMsgRingSendFDAlloc() error {
	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	f, err := os.CreateTemp("", "iouring-sendfd-alloc-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	const payload = "alloc-slot-ok"
	if _, err := f.WriteString(payload); err != nil {
		return err
	}

	srcFDs := [1]int32{int32(f.Fd())}
	if _, errno := a.register(ioRingRegisterFiles, unsafe.Pointer(&srcFDs[0]), 1); errno != 0 {
		return fmt.Errorf("register A: %v", errno)
	}
	dstFDs := [4]int32{-1, -1, -1, -1}
	if _, errno := b.register(ioRingRegisterFiles, unsafe.Pointer(&dstFDs[0]), 4); errno != 0 {
		return fmt.Errorf("register B: %v", errno)
	}

	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgSendFD,
		Off:      0x5f02,
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		Addr3:    0,
		UserData: 1,
	})
	if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("A enter = (%d, %v)", n, errno)
	}
	if c := a.readCQE(0); c.Res != 0 {
		return fmt.Errorf("A alloc res = %d, want 0", c.Res)
	}
	a.setCQHead(1)

	if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("B wait: %v", errno)
	}
	bc := b.readCQE(0)
	b.setCQHead(1)
	if bc.UserData != 0x5f02 || bc.Res < 0 || bc.Res >= 4 {
		return fmt.Errorf("B alloc cqe = %+v, want slot in [0,4)", bc)
	}

	buf := make([]byte, len(payload))
	b.pushSQE(ioUringSQE{
		Opcode:   ioRingOpRead,
		Flags:    ioSQEFixedFile,
		FD:       bc.Res,
		Off:      0,
		Addr:     uint64(uintptr(unsafe.Pointer(&buf[0]))),
		Len:      uint32(len(buf)),
		UserData: 2,
	})
	if n, errno := b.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("B read = (%d, %v)", n, errno)
	}
	rc := b.readCQE(1)
	b.setCQHead(2)
	if rc.Res != int32(len(payload)) || string(buf) != payload {
		return fmt.Errorf("B alloc read = (%d, %q), want (%d, %q)", rc.Res, string(buf), len(payload), payload)
	}
	return nil
}

func testMsgRingCQESkip() error {
	a, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	f, err := os.CreateTemp("", "iouring-sendfd-skip-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()

	srcFDs := [1]int32{int32(f.Fd())}
	if _, errno := a.register(ioRingRegisterFiles, unsafe.Pointer(&srcFDs[0]), 1); errno != 0 {
		return fmt.Errorf("register A: %v", errno)
	}
	dstFDs := [4]int32{-1, -1, -1, -1}
	if _, errno := b.register(ioRingRegisterFiles, unsafe.Pointer(&dstFDs[0]), 4); errno != 0 {
		return fmt.Errorf("register B: %v", errno)
	}

	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgSendFD,
		OpFlags:  ioRingMsgRingCQESkip,
		SpliceFD: -1, // IORING_FILE_INDEX_ALLOC
		Addr3:    0,
		UserData: 1,
	})
	if n, errno := a.enter(1, 1, ioRingEnterGetEvents, nil, 0); errno != 0 || n != 1 {
		return fmt.Errorf("A enter = (%d, %v)", n, errno)
	}
	c := a.readCQE(0)
	a.setCQHead(1)
	if c.Res < 0 || c.Res >= 4 {
		return fmt.Errorf("CQE_SKIP src res = %d, want allocated slot in [0,4)", c.Res)
	}
	if b.cqTail() != 0 {
		return fmt.Errorf("B cq.tail = %d after CQE_SKIP, want 0", b.cqTail())
	}
	return nil
}

func testMsgRingBidirectional() error {
	a, _, err := openRing(32, ioRingSetupNoSQArray|ioRingSetupCQSize, 64)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(32, ioRingSetupNoSQArray|ioRingSetupCQSize, 64)
	if err != nil {
		return err
	}
	defer b.Close()

	const count = 64
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	runSide := func(me, peer *probeRing, sendBase, recvBase uint64) {
		defer wg.Done()
		var cq uint32
		var gotRecv, gotSrc int
		for i := range count {
			me.pushSQE(ioUringSQE{
				Opcode:   ioRingOpMsgRing,
				FD:       int32(peer.fd),
				Addr:     ioRingMsgData,
				Off:      sendBase + uint64(i),
				Len:      uint32(i),
				UserData: uint64(i + 1),
			})
			if _, errno := me.enter(1, 0, 0, nil, 0); errno != 0 {
				errCh <- fmt.Errorf("enter send %d: %v", i, errno)
				return
			}
			for tail := me.cqTail(); cq != tail; {
				c := me.readCQE(cq)
				cq++
				if c.UserData >= recvBase && c.UserData < recvBase+count {
					gotRecv++
				} else if c.UserData >= 1 && c.UserData <= count {
					if c.Res != 0 {
						errCh <- fmt.Errorf("src res = %d", c.Res)
						return
					}
					gotSrc++
				}
			}
			me.setCQHead(cq)
		}
		for gotRecv < count || gotSrc < count {
			if errno := waitCQETimeout(me, 1, 5*time.Second); errno != 0 {
				errCh <- fmt.Errorf("wait remaining (recv=%d src=%d): %v", gotRecv, gotSrc, errno)
				return
			}
			for tail := me.cqTail(); cq != tail; {
				c := me.readCQE(cq)
				cq++
				if c.UserData >= recvBase && c.UserData < recvBase+count {
					gotRecv++
				} else if c.UserData >= 1 && c.UserData <= count {
					if c.Res != 0 {
						errCh <- fmt.Errorf("src res = %d", c.Res)
						return
					}
					gotSrc++
				}
			}
			me.setCQHead(cq)
		}
	}

	go runSide(a, b, 0xA000, 0xB000)
	go runSide(b, a, 0xB000, 0xA000)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		return fmt.Errorf("bidirectional MSG_RING deadlocked")
	}
	close(errCh)
	for err := range errCh {
		return err
	}
	return nil
}

func testRegisterSendMsgRing() error {
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	sqe := ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgData,
		Off:      0x9988,
		Len:      51,
		OpFlags:  ioRingMsgRingFlagsPass,
		SpliceFD: 0x3300,
	}
	if _, errno := rawRegister(-1, ioRingRegisterSendMsgRing, unsafe.Pointer(&sqe), 1); errno != 0 {
		return fmt.Errorf("IORING_REGISTER_SEND_MSG_RING: %v", errno)
	}
	if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait B: %v", errno)
	}
	c := b.readCQE(0)
	b.setCQHead(1)
	if c.UserData != 0x9988 || c.Res != 51 || c.Flags != 0x3300 {
		return fmt.Errorf("B blind cqe = %+v, want {0x9988 51 0x3300}", c)
	}
	return nil
}

func testMsgRingSQPoll() error {
	a, _, err := openRingWithParams(8, ioUringParams{
		Flags:        ioRingSetupSQPoll | ioRingSetupNoSQArray,
		SQThreadIdle: 200,
	})
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer b.Close()

	a.pushSQE(ioUringSQE{
		Opcode:   ioRingOpMsgRing,
		FD:       int32(b.fd),
		Addr:     ioRingMsgData,
		Off:      0x5901,
		Len:      66,
		UserData: 1,
	})
	if err := waitCQTailSpin(a, 1, 5*time.Second); err != nil {
		return fmt.Errorf("SQPOLL A cqe: %w", err)
	}
	if c := a.readCQE(0); c.Res != 0 {
		return fmt.Errorf("SQPOLL A res = %d, want 0", c.Res)
	}
	a.setCQHead(1)

	if errno := waitCQETimeout(b, 1, 5*time.Second); errno != 0 {
		return fmt.Errorf("wait B: %v", errno)
	}
	bc := b.readCQE(0)
	b.setCQHead(1)
	if bc.UserData != 0x5901 || bc.Res != 66 {
		return fmt.Errorf("B sqpoll cqe = %+v, want {0x5901 66 0}", bc)
	}
	return nil
}
