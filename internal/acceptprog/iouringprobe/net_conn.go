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
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants for fixed file tables from
// include/uapi/linux/io_uring.h.
const (
	netRegisterFiles2     = 13
	netRsrcRegisterSparse = 1 << 0
	netFileIndexAlloc     = -1
)

// netRsrcRegister is struct io_uring_rsrc_register.
type netRsrcRegister struct {
	Nr    uint32
	Flags uint32
	Resv2 uint64
	Data  uint64
	Tags  uint64
}

// sparseFiles registers a fixed file table with nr empty slots.
func (r *netRing) sparseFiles(nr uint32) error {
	reg := netRsrcRegister{Nr: nr, Flags: netRsrcRegisterSparse}
	if _, errno := r.register(netRegisterFiles2, unsafe.Pointer(&reg), uint32(unsafe.Sizeof(reg))); errno != 0 {
		return fmt.Errorf("REGISTER_FILES2: %w", errno)
	}
	return nil
}

func testNetAcceptMultishot(r *netRing) error {
	listener, sa, err := r.bound(unix.SOCK_STREAM)
	if err != nil {
		return err
	}
	accept := ioUringSQE{
		Opcode: ioRingOpAccept, IOPrio: ioRingAcceptMultishot, FD: int32(listener), OpFlags: unix.SOCK_CLOEXEC,
	}
	if err := r.submit(accept); err != nil {
		return err
	}
	for i := range 3 {
		if _, err := r.dial(sa); err != nil {
			return err
		}
		got, err := readCQEsWithTimeout(r.probeRing, 1, netWait)
		if err != nil {
			return err
		}
		if got[0].Res < 0 || got[0].Flags != ioRingCQEFMore {
			return fmt.Errorf("multishot ACCEPT %d = %+v, want a descriptor and IORING_CQE_F_MORE", i, got[0])
		}
		r.own(int(got[0].Res))
	}
	if err := r.cancel(1); err != nil {
		return err
	}

	// Closing a ring with an armed multishot ACCEPT must not hang.
	return withNetRing(func(r2 *netRing) error { return r2.submit(accept) })()
}

func testNetAcceptDirectAlloc(r *netRing) error {
	if err := r.sparseFiles(8); err != nil {
		return err
	}
	listener, sa, err := r.bound(unix.SOCK_STREAM)
	if err != nil {
		return err
	}
	client, err := r.dial(sa)
	if err != nil {
		return err
	}
	peer, peerAddr := netPut(r, unix.RawSockaddrInet4{})
	_, peerLen := netPut(r, uint32(unix.SizeofSockaddrInet4))
	slot, err := r.fd("ACCEPT into a fixed slot", ioUringSQE{
		Opcode: ioRingOpAccept, FD: int32(listener), Addr: peerAddr, Off: peerLen, SpliceFD: netFileIndexAlloc,
	})
	if err != nil {
		return err
	}
	if peer.Family != unix.AF_INET {
		return fmt.Errorf("ACCEPT peer = %+v, want AF_INET", *peer)
	}
	if err := netWrite(client, "direct-ok"); err != nil {
		return err
	}
	buf := r.alloc(9)
	recv := netBufSQE(ioRingOpRecv, slot, buf, unix.MSG_WAITALL)
	recv.Flags = ioSQEFixedFile
	if err := r.expect("RECV on a fixed slot", recv, 9); err != nil {
		return err
	}
	return wantBuf("RECV on a fixed slot", buf, "direct-ok")
}

// testNetConnectInProgress connects nonblocking sockets. CONNECT waits for the
// handshake and reports its result instead of EINPROGRESS.
func testNetConnectInProgress(r *netRing) error {
	listener, sa, err := r.bound(unix.SOCK_STREAM)
	if err != nil {
		return err
	}
	_, addr := netPut(r, rawInet4(sa))
	connect := func(step string, res int32) error {
		fd, err := r.socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK)
		if err != nil {
			return err
		}
		return r.expect(step, ioUringSQE{
			Opcode: ioRingOpConnect, FD: int32(fd), Addr: addr, Off: unix.SizeofSockaddrInet4,
		}, res)
	}
	if err := connect("CONNECT", 0); err != nil {
		return err
	}
	// Shutting the listener down frees its port and keeps its descriptor owned.
	if err := unix.Shutdown(listener, unix.SHUT_RDWR); err != nil {
		return fmt.Errorf("shutdown listener: %w", err)
	}
	return connect("CONNECT to a closed port", -int32(unix.ECONNREFUSED))
}

func testNetSocketDirect(r *netRing) error {
	if err := r.sparseFiles(4); err != nil {
		return err
	}
	slot, err := r.fd("SOCKET into a fixed slot", ioUringSQE{
		Opcode: ioRingOpSocket, FD: unix.AF_INET, Off: unix.SOCK_STREAM, SpliceFD: netFileIndexAlloc,
	})
	if err != nil {
		return err
	}
	if slot != 0 {
		return fmt.Errorf("SOCKET slot = %d, want 0", slot)
	}
	_, addr := netPut(r, rawInet4(&unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
	return r.expect("BIND on a fixed slot", ioUringSQE{
		Opcode: ioRingOpBind, Flags: ioSQEFixedFile, Addr: addr, Off: unix.SizeofSockaddrInet4,
	}, 0)
}

func testNetBindListen(r *netRing) error {
	fd, err := r.fd("SOCKET", ioUringSQE{
		Opcode: ioRingOpSocket, FD: unix.AF_INET, Off: unix.SOCK_STREAM | unix.SOCK_CLOEXEC,
	})
	if err != nil {
		return err
	}
	r.own(fd)
	_, addr := netPut(r, rawInet4(&unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
	if err := r.submit(
		netLinked(ioUringSQE{Opcode: ioRingOpBind, FD: int32(fd), Addr: addr, Off: unix.SizeofSockaddrInet4}),
		ioUringSQE{Opcode: ioRingOpListen, FD: int32(fd), Len: 8},
	); err != nil {
		return err
	}
	if err := r.want("BIND and LISTEN", ioUringCQE{UserData: 1}, ioUringCQE{UserData: 2}); err != nil {
		return err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return fmt.Errorf("getsockname: %w", err)
	}
	_, err = r.dial(sa)
	return err
}

// testNetLinkAcceptRecv links a RECV to an ACCEPT that waits for a client.
func testNetLinkAcceptRecv(r *netRing) error {
	listener, sa, err := r.bound(unix.SOCK_STREAM)
	if err != nil {
		return err
	}
	client, server, err := r.tcpPair()
	if err != nil {
		return err
	}
	if err := netWrite(client, "after-accept"); err != nil {
		return err
	}
	buf := r.alloc(12)
	if err := r.submit(
		netLinked(ioUringSQE{Opcode: ioRingOpAccept, FD: int32(listener), OpFlags: unix.SOCK_CLOEXEC}),
		netBufSQE(ioRingOpRecv, server, buf, unix.MSG_WAITALL),
	); err != nil {
		return err
	}
	if _, err := r.dial(sa); err != nil {
		return err
	}
	got, err := readCQEsWithTimeout(r.probeRing, 2, netWait)
	if err != nil {
		return err
	}
	if got[0].UserData != 1 || got[0].Res < 0 || got[1] != (ioUringCQE{UserData: 2, Res: 12}) {
		return fmt.Errorf("ACCEPT and RECV CQEs = %+v", got)
	}
	r.own(int(got[0].Res))
	return wantBuf("linked RECV", buf, "after-accept")
}
