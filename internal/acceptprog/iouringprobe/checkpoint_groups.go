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
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ckptArmed is the state that runCheckpointArmed keeps across a checkpoint.
type ckptArmed struct {
	*opRig

	slot               int
	peer               int
	readW, pollW       int
	linkW, fixedW      int
	recv, read, linked []byte
	fixed              []byte
	fixedAddr          uint64
	word               *uint32
}

// enterSlot enters the ring through its registered descriptor.
func (a *ckptArmed) enterSlot(sqes ...ioUringSQE) error {
	for _, sqe := range sqes {
		a.pushSQE(sqe)
	}
	n, errno := rawEnter(a.slot, uint32(len(sqes)), 0, ioRingEnterRegisteredRing, nil, 0)
	if errno != 0 || n != len(sqes) {
		return fmt.Errorf("enter through the registered ring = (%d, %w), want %d", n, errno, len(sqes))
	}
	return nil
}

// newCkptArmed registers the ring, one file, and one buffer, then arms a RECV,
// a pipe READ, a POLL_ADD, a TIMEOUT, a FUTEX_WAIT, and a linked chain.
func newCkptArmed(g *opRig) (*ckptArmed, error) {
	a := &ckptArmed{opRig: g, word: newShared[uint32]()}
	reg := ioUringRsrcUpdate{Offset: ^uint32(0), Data: uint64(g.fd)}
	if n, errno := g.register(ioRingRegisterRingFDs, unsafe.Pointer(&reg), 1); errno != 0 || n != 1 {
		return nil, fmt.Errorf("REGISTER_RING_FDS = (%d, %w), want 1", n, errno)
	}
	a.slot = int(reg.Offset)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	g.fds = append(g.fds, pair[0], pair[1])
	a.peer = pair[1]
	var readers [4]int
	for i, writer := range []*int{&a.readW, &a.pollW, &a.linkW, &a.fixedW} {
		if readers[i], *writer, err = g.pipe(); err != nil {
			return nil, err
		}
	}
	if err := g.registerFiles(readers[3]); err != nil {
		return nil, err
	}
	a.fixed, a.fixedAddr = g.alloc(16)
	iov := unix.Iovec{Base: &a.fixed[0], Len: uint64(len(a.fixed))}
	if _, errno := g.register(ioRingRegisterBuffers, unsafe.Pointer(&iov), 1); errno != 0 {
		return nil, fmt.Errorf("REGISTER_BUFFERS: %w", errno)
	}

	var recvAddr, readAddr, linkAddr uint64
	a.recv, recvAddr = g.alloc(16)
	a.read, readAddr = g.alloc(16)
	a.linked, linkAddr = g.alloc(16)
	return a, a.enterSlot(
		ioUringSQE{Opcode: ioRingOpRecv, FD: int32(pair[0]), Addr: recvAddr, Len: 8, UserData: 1},
		ioUringSQE{Opcode: ioRingOpRead, FD: int32(readers[0]), Addr: readAddr, Len: 8, UserData: 2},
		ioUringSQE{Opcode: ioRingOpPollAdd, FD: int32(readers[1]), OpFlags: pollIn, UserData: 3},
		g.timeoutOp(4),
		futexWaitSQE(a.word, 0, futexBitsetMatchAny, 5),
		ioUringSQE{Opcode: ioRingOpRead, Flags: ioSQEIOLink, FD: int32(readers[2]), Addr: linkAddr, Len: 4, UserData: 6},
		ioUringSQE{Opcode: ioRingOpNOP, UserData: 7},
	)
}

// timeoutOp returns a TIMEOUT that expires around the checkpoint.
func (g *opRig) timeoutOp(userData uint64) ioUringSQE {
	buf, addr := g.alloc(int(unsafe.Sizeof(kernelTimespec{})))
	*(*kernelTimespec)(unsafe.Pointer(&buf[0])) = kernelTimespec{Nsec: 300_000_000}
	return ioUringSQE{Opcode: ioRingOpTimeout, Addr: addr, Len: 1, UserData: userData}
}

// complete makes every armed request ready. It also submits a READ_FIXED that
// uses the registered ring, file, and buffer.
func (a *ckptArmed) complete() error {
	if err := errors.Join(
		writeAll(a.peer, "socket"), writeAll(a.readW, "pipe"), writeAll(a.pollW, "p"),
		writeAll(a.linkW, "link"), writeAll(a.fixedW, "fixed"),
	); err != nil {
		return err
	}
	if err := wakeRestoredFutex(a.word); err != nil {
		return err
	}
	if err := a.enterSlot(ioUringSQE{
		Opcode: ioRingOpReadFixed, Flags: ioSQEFixedFile, Addr: a.fixedAddr, Len: 8, UserData: 8,
	}); err != nil {
		return err
	}
	if err := a.all("after the restore", map[uint64]int32{
		1: 6, 2: 4, 3: pollIn, 4: -int32(unix.ETIME), 5: 0, 6: 4, 7: 0, 8: 5,
	}); err != nil {
		return err
	}
	return errors.Join(
		expectMem("RECV", a.recv, "socket"), expectMem("READ", a.read, "pipe"),
		expectMem("linked READ", a.linked, "link"), expectMem("READ_FIXED", a.fixed, "fixed"),
	)
}

// runCheckpointArmed keeps requests of several opcode groups armed in one ring
// across a checkpoint. A second thread waits for a CQE of another ring, so the
// checkpoint also interrupts a blocked io_uring_enter call.
func runCheckpointArmed() error {
	// Linux keeps registered ring descriptors per thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return withOpRig(ioUringParams{}, func(g *opRig) error {
		return withRing(0, func(waited *probeRing) error {
			a, err := newCkptArmed(g)
			if err != nil {
				return err
			}
			waitDone := make(chan error, 1)
			go func() { waitDone <- waitForNOP(waited, 9) }()

			fmt.Println("READY:armed")
			if err := waitContinueLine(); err != nil {
				return err
			}
			if err := a.complete(); err != nil {
				return err
			}
			if err := submitOps(waited, ioUringSQE{Opcode: ioRingOpNOP, UserData: 9}); err != nil {
				return err
			}
			if err := <-waitDone; err != nil {
				return err
			}
			_, err = fmt.Println("VERIFIED:armed")
			return err
		})()
	})()
}

// waitForNOP blocks in io_uring_enter until the NOP with userData completes.
func waitForNOP(r *probeRing, userData uint64) error {
	errno := unix.EINTR
	for errno == unix.EINTR {
		// A signal, such as SIGURG of the Go runtime, ends the wait.
		_, errno = r.enter(0, 1, ioRingEnterGetEvents, nil, 0)
	}
	if errno != 0 {
		return fmt.Errorf("blocked io_uring_enter: %w", errno)
	}
	if got := r.readCQE(r.cqHead()); got != (ioUringCQE{UserData: userData}) {
		return fmt.Errorf("CQE of the blocked io_uring_enter = %+v, want user data %d", got, userData)
	}
	return nil
}

// runCheckpointFIFOWorker submits an OPENAT that waits in a worker for a FIFO
// writer, next to an armed TIMEOUT, FUTEX_WAIT, and pipe READ. An open without
// O_CREAT has no side effect, so the checkpoint requeues it. The writer that
// opens the FIFO after the restore must release it.
func runCheckpointFIFOWorker() error {
	return withOpRig(ioUringParams{}, func(g *opRig) error {
		path := fmt.Sprintf("/tmp/iouring-ckpt-fifo-%d", os.Getpid())
		if err := unix.Mkfifo(path, 0o600); err != nil {
			return fmt.Errorf("mkfifo: %w", err)
		}
		defer os.Remove(path)
		rfd, wfd, err := g.pipe()
		if err != nil {
			return err
		}
		word := newShared[uint32]()
		buf, addr := g.alloc(16)
		if err := g.submit(
			ioUringSQE{Opcode: ioRingOpOpenat, FD: unix.AT_FDCWD, Addr: g.text(path + "\x00"), OpFlags: unix.O_RDONLY, UserData: 1},
			g.timeoutOp(2),
			futexWaitSQE(word, 0, futexBitsetMatchAny, 3),
			ioUringSQE{Opcode: ioRingOpRead, FD: int32(rfd), Addr: addr, Len: 8, UserData: 4},
		); err != nil {
			return err
		}

		fmt.Println("READY:fifo-worker")
		if err := waitContinueLine(); err != nil {
			return err
		}
		fifo, err := unix.Open(path, unix.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("open the FIFO writer: %w", err)
		}
		g.fds = append(g.fds, fifo)
		if err := errors.Join(writeAll(fifo, "fifo"), writeAll(wfd, "go")); err != nil {
			return err
		}
		if err := wakeRestoredFutex(word); err != nil {
			return err
		}
		if err := g.expectFIFOWorker(); err != nil {
			return err
		}
		if err := expectMem("pipe READ", buf, "go"); err != nil {
			return err
		}
		_, err = fmt.Println("VERIFIED:fifo-worker")
		return err
	})()
}

// expectFIFOWorker verifies the results of runCheckpointFIFOWorker and reads
// the FIFO through the descriptor that OPENAT returned.
func (g *opRig) expectFIFOWorker() error {
	cqes, err := probeWaitCQE(g.probeRing, 4)
	if err != nil {
		return fmt.Errorf("after the restore: %w", err)
	}
	got := make(map[uint64]int32)
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	if len(got) != 4 || got[1] < 0 || got[2] != -int32(unix.ETIME) || got[3] != 0 || got[4] != 2 {
		return fmt.Errorf("CQEs after the restore = %+v, want a descriptor, -ETIME, 0, and 2", cqes)
	}
	g.fds = append(g.fds, int(got[1]))
	return expectRead("FIFO", int(got[1]), "fifo")
}
