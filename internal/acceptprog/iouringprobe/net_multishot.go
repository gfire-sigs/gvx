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
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for provided buffer rings from
// include/uapi/linux/io_uring.h.
const (
	netRegisterPbufRing   = 22
	netSQEBufferSelect    = 1 << 5
	netCQEFBuffer         = 1 << 0
	netCQEBufferShift     = 16
	netBufRingEntries     = 8
	netBufRingEntrySize   = 16
	netBufRingTailWord    = 12
	netRecvMsgOutHdrBytes = 16
)

// netBufReg is struct io_uring_buf_reg.
type netBufReg struct {
	RingAddr    uint64
	RingEntries uint32
	Bgid        uint16
	Flags       uint16
	Resv        [3]uint64
}

// netRecvMsgOut is struct io_uring_recvmsg_out.
type netRecvMsgOut struct {
	NameLen    uint32
	ControlLen uint32
	PayloadLen uint32
	Flags      uint32
}

// bufferRing registers buffer group bgid with count buffers of size bytes. The
// buffer IDs start at 0. The caller unmaps ring.
func (r *netRing) bufferRing(bgid uint16, count, size int) (ring, bufs []byte, err error) {
	if ring, err = mmapAnonBuf(1); err != nil {
		return nil, nil, fmt.Errorf("mmap buffer ring: %w", err)
	}
	reg := netBufReg{RingAddr: netAddr(ring), RingEntries: netBufRingEntries, Bgid: bgid}
	if _, errno := r.register(netRegisterPbufRing, unsafe.Pointer(&reg), 1); errno != 0 {
		_ = unix.Munmap(ring)
		return nil, nil, fmt.Errorf("REGISTER_PBUF_RING: %w", errno)
	}
	bufs = r.alloc(count * size)
	for i := range count {
		entry := ring[i*netBufRingEntrySize:]
		binary.LittleEndian.PutUint64(entry, netAddr(bufs[i*size:]))
		binary.LittleEndian.PutUint32(entry[8:], uint32(size))
		binary.LittleEndian.PutUint16(entry[12:], uint16(i))
	}
	// The ring tail is the upper half of this word. The lower half is the ID
	// of buffer 0.
	atomic.StoreUint32(u32Ptr(ring, netBufRingTailWord), uint32(count)<<16)
	return ring, bufs, nil
}

func netBufFlags(bid uint32) uint32 { return bid<<netCQEBufferShift | netCQEFBuffer }

func testNetRecvMultishotPbuf(r *netRing) error {
	ring, bufs, err := r.bufferRing(1, 4, 8)
	if err != nil {
		return err
	}
	defer unix.Munmap(ring)
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	recv := ioUringSQE{
		Opcode: ioRingOpRecv, Flags: netSQEBufferSelect, IOPrio: ioRingRecvMultishot, FD: int32(server), BufIndex: 1,
	}
	if err := r.submit(recv); err != nil {
		return err
	}
	for bid, text := range []string{"aaaa1111", "bbbb2222"} {
		if err := netWrite(client, text); err != nil {
			return err
		}
		if err := r.want("multishot RECV",
			ioUringCQE{UserData: 1, Res: 8, Flags: netBufFlags(uint32(bid)) | ioRingCQEFMore}); err != nil {
			return err
		}
		if err := wantBuf("multishot RECV", bufs[bid*8:bid*8+8], text); err != nil {
			return err
		}
	}
	if err := r.cancel(1); err != nil {
		return err
	}

	// Closing a ring with an armed multishot RECV must not hang.
	return withNetRing(func(r2 *netRing) error {
		ring2, _, err := r2.bufferRing(1, 1, 8)
		if err != nil {
			return err
		}
		defer unix.Munmap(ring2)
		return r2.submit(recv)
	})()
}

func testNetRecvMsgMultishotHeader(r *netRing) error {
	const size = 128
	ring, bufs, err := r.bufferRing(3, 4, size)
	if err != nil {
		return err
	}
	defer unix.Munmap(ring)
	from, fromAddr, err := r.bound(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	to, toAddr, err := r.bound(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	_, msg := netPut(r, rawMsgHdr{NameLen: unix.SizeofSockaddrInet4})
	if err := r.submit(ioUringSQE{
		Opcode: ioRingOpRecvMsg, Flags: netSQEBufferSelect, IOPrio: ioRingRecvMultishot, FD: int32(to), Addr: msg, BufIndex: 3,
	}); err != nil {
		return err
	}
	const payloadOff = netRecvMsgOutHdrBytes + unix.SizeofSockaddrInet4
	for bid, text := range []string{"pkt-one", "pkt-three"} {
		if err := unix.Sendto(from, []byte(text), 0, toAddr); err != nil {
			return fmt.Errorf("sendto: %w", err)
		}
		if err := r.want("multishot RECVMSG", ioUringCQE{
			UserData: 1, Res: int32(payloadOff + len(text)), Flags: netBufFlags(uint32(bid)) | ioRingCQEFMore,
		}); err != nil {
			return err
		}
		buf := bufs[bid*size : (bid+1)*size]
		hdr := *(*netRecvMsgOut)(unsafe.Pointer(&buf[0]))
		if want := (netRecvMsgOut{NameLen: unix.SizeofSockaddrInet4, PayloadLen: uint32(len(text))}); hdr != want {
			return fmt.Errorf("multishot RECVMSG header = %+v, want %+v", hdr, want)
		}
		if name := *(*unix.RawSockaddrInet4)(unsafe.Pointer(&buf[netRecvMsgOutHdrBytes])); name != rawInet4(fromAddr) {
			return fmt.Errorf("multishot RECVMSG sender = %+v, want %+v", name, rawInet4(fromAddr))
		}
		if err := wantBuf("multishot RECVMSG", buf[payloadOff:payloadOff+len(text)], text); err != nil {
			return err
		}
	}
	return r.cancel(1)
}

// User data of the requests that runCheckpointNetArmed parks.
const (
	netCkptRecvUD   = 101
	netCkptAcceptUD = 102
)

// runCheckpointNetArmed parks a RECV that already holds a selected buffer with
// partial data, and a multishot ACCEPT. Both must complete after the restore.
func runCheckpointNetArmed() error {
	return withNetRing(func(r *netRing) error {
		ring, bufs, err := r.bufferRing(7, 1, 32)
		if err != nil {
			return err
		}
		defer unix.Munmap(ring)
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		r.own(pair[:]...)
		path := netSocketPath()
		defer os.Remove(path)
		listener, err := r.unixListener(path)
		if err != nil {
			return err
		}
		if err := netWrite(pair[1], "PART"); err != nil {
			return err
		}
		if err := r.submit(
			ioUringSQE{
				Opcode: ioRingOpRecv, Flags: netSQEBufferSelect, FD: int32(pair[0]), Len: 8,
				OpFlags: unix.MSG_WAITALL, BufIndex: 7, UserData: netCkptRecvUD,
			},
			ioUringSQE{
				Opcode: ioRingOpAccept, IOPrio: ioRingAcceptMultishot, FD: int32(listener), UserData: netCkptAcceptUD,
			},
		); err != nil {
			return err
		}
		// The RECV must hold its partial data before the checkpoint.
		if err := wantBuf("RECV before the checkpoint", bufs[:4], "PART"); err != nil {
			return err
		}

		fmt.Println("READY:net-armed")
		if err := waitContinueLine(); err != nil {
			return err
		}
		if err := r.completeNetArmed(pair[1], path); err != nil {
			return err
		}
		if err := wantBuf("RECV after the restore", bufs[:8], "PARTDONE"); err != nil {
			return err
		}
		_, err = fmt.Println("VERIFIED:net-armed")
		return err
	})()
}

// unixListener listens on an AF_UNIX stream socket at path.
func (r *netRing) unixListener(path string) (int, error) {
	fd, err := r.socket(unix.AF_UNIX, unix.SOCK_STREAM)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return -1, fmt.Errorf("bind %s: %w", path, err)
	}
	if err := unix.Listen(fd, 8); err != nil {
		return -1, fmt.Errorf("listen: %w", err)
	}
	return fd, nil
}

// completeNetArmed makes both parked requests of runCheckpointNetArmed ready
// and verifies their CQEs.
func (r *netRing) completeNetArmed(peer int, path string) error {
	if err := netWrite(peer, "DONE"); err != nil {
		return err
	}
	if err := r.want("RECV after the restore", ioUringCQE{UserData: netCkptRecvUD, Res: 8, Flags: netBufFlags(0)}); err != nil {
		return err
	}
	for range 2 {
		client, err := r.socket(unix.AF_UNIX, unix.SOCK_STREAM)
		if err != nil {
			return err
		}
		if err := unix.Connect(client, &unix.SockaddrUnix{Name: path}); err != nil {
			return fmt.Errorf("connect: %w", err)
		}
		got, err := readCQEsWithTimeout(r.probeRing, 1, netWait)
		if err != nil {
			return err
		}
		if got[0].UserData != netCkptAcceptUD || got[0].Res < 0 || got[0].Flags != ioRingCQEFMore {
			return fmt.Errorf("multishot ACCEPT after the restore = %+v", got[0])
		}
		r.own(int(got[0].Res))
	}
	return r.cancel(netCkptAcceptUD)
}
