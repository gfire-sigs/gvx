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

package netlink

import (
	"bytes"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
)

// ueEventPayload is a device event as the kernel sends it.
const ueEventPayload = "add@/devices/virtual/block/loop0\x00ACTION=add\x00"

// ueCredentialer is the credential control message of a kernel sender. It has
// the method Credentials of socket/control.SCMCredentials.
type ueCredentialer interface {
	Credentials(*kernel.Task) (kernel.ThreadID, auth.UID, auth.GID)
}

// ueRecv reads one datagram from s on the task of w. It does not wait for a
// datagram, because it passes MSG_DONTWAIT.
func ueRecv(t *testing.T, w *nlWorker, s *Socket, size int) ([]byte, *linux.SockAddrNetlink, socket.ControlMessages, *syserr.Error) {
	t.Helper()
	buf := make([]byte, size)
	var n int
	var from linux.SockAddr
	var cm socket.ControlMessages
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		n, _, from, _, cm, err = s.RecvMsg(task, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 0)
	})
	if err != nil {
		return nil, nil, cm, err
	}
	sa, ok := from.(*linux.SockAddrNetlink)
	if !ok {
		t.Fatalf("RecvMsg address has type %T, want *linux.SockAddrNetlink", from)
	}
	return buf[:n], sa, cm, nil
}

// ueSendKernel sends payload from s as the kernel, on the task of w.
func ueSendKernel(w *nlWorker, s *Socket, payload []byte) *syserr.Error {
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		err = s.SendKernelDatagram(task, payload)
	})
	return err
}

// ueCredsOf returns the uid and the gid of the kernel credentials in cm.
func ueCredsOf(t *testing.T, w *nlWorker, cm socket.ControlMessages) (auth.UID, auth.GID) {
	t.Helper()
	c, ok := cm.Unix.Credentials.(ueCredentialer)
	if !ok {
		t.Fatalf("control message credentials have type %T, want a kernel credential", cm.Unix.Credentials)
	}
	var uid auth.UID
	var gid auth.GID
	w.run(func(task *kernel.Task) {
		_, uid, gid = c.Credentials(task)
	})
	return uid, gid
}

// ueInUeventGroup reports whether the multicast table of the namespace of s
// visits s as a member of group 1 of NETLINK_KOBJECT_UEVENT.
func ueInUeventGroup(s *Socket) bool {
	visited := false
	s.NetworkNamespace().NetlinkMcastTable().ForEachMcastSock(linux.NETLINK_KOBJECT_UEVENT, 1, func(ns inet.NetlinkSocket) {
		if ns == inet.NetlinkSocket(s) {
			visited = true
		}
	})
	return visited
}

// ueSeqDatagram returns a datagram of size bytes that starts with the sequence
// number i.
func ueSeqDatagram(i, size int) []byte {
	b := make([]byte, size)
	copy(b, fmt.Sprintf("seq=%04d", i))
	return b
}

// TestUeventAndroidBindGroups binds a uevent socket on an Android guest with
// every group. The socket then joins group 1 of the multicast table.
func TestUeventAndroidBindGroups(t *testing.T) {
	f := newNlFixture(t, true)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := nlBind(f.a, s, 0xffffffff); err != nil {
		t.Fatalf("Bind(0xffffffff) = %v, want success", err)
	}
	if got := s.Groups(); got != 0xffffffff {
		t.Errorf("Groups() = %#x, want 0xffffffff", got)
	}
	if !ueInUeventGroup(s) {
		t.Errorf("ForEachMcastSock(NETLINK_KOBJECT_UEVENT, 1) did not visit the socket")
	}
}

// TestUeventAnotherGuestBind binds a uevent socket on a guest that is not
// Android. The bind fails as before, and the socket joins no group.
func TestUeventAnotherGuestBind(t *testing.T) {
	f := newNlFixture(t, false)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := nlBind(f.a, s, 0xffffffff); nlErrno(err) != errno.EOPNOTSUPP {
		t.Fatalf("Bind(0xffffffff) errno = %d, want EOPNOTSUPP", nlErrno(err))
	}
	if got := s.Groups(); got != 0 {
		t.Errorf("Groups() = %#x, want 0", got)
	}
	if ueInUeventGroup(s) {
		t.Errorf("ForEachMcastSock visited a uevent socket that joined no group")
	}
}

// TestUeventKernelDatagram sends a kernel datagram to an Android uevent socket
// that has SO_PASSCRED set. The reader gets the exact bytes, the source address
// of group 1, and the credentials of root.
func TestUeventKernelDatagram(t *testing.T) {
	f := newNlFixture(t, true)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := nlBind(f.a, s, 0xffffffff); err != nil {
		t.Fatalf("Bind(0xffffffff) = %v, want success", err)
	}
	if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_PASSCRED, nlUint32(1)); err != nil {
		t.Fatalf("SO_PASSCRED = %v, want success", err)
	}
	if err := ueSendKernel(f.a, s, []byte(ueEventPayload)); err != nil {
		t.Fatalf("SendKernelDatagram = %v, want success", err)
	}
	got, from, cm, err := ueRecv(t, f.a, s, 256)
	if err != nil {
		t.Fatalf("RecvMsg = %v, want a datagram", err)
	}
	if string(got) != ueEventPayload {
		t.Errorf("RecvMsg data = %q, want %q", got, ueEventPayload)
	}
	if from.PortID != 0 || from.Groups != 1 {
		t.Errorf("RecvMsg address has port %d and groups %#x, want port 0 and groups 0x1", from.PortID, from.Groups)
	}
	uid, gid := ueCredsOf(t, f.a, cm)
	if uid != 0 || gid != 0 {
		t.Errorf("credentials have uid %d and gid %d, want uid 0 and gid 0", uid, gid)
	}
}

// TestUeventRouteAddressGroups verifies that a route datagram keeps group 0 in
// the source address of RecvMsg.
func TestUeventRouteAddressGroups(t *testing.T) {
	f := newNlFixture(t, true)
	s := nlSocket(t, f.a)
	if err := ueSendKernel(f.a, s, []byte("route")); err != nil {
		t.Fatalf("SendKernelDatagram = %v, want success", err)
	}
	_, from, _, err := ueRecv(t, f.a, s, 64)
	if err != nil {
		t.Fatalf("RecvMsg = %v, want a datagram", err)
	}
	if from.PortID != 0 || from.Groups != 0 {
		t.Errorf("RecvMsg address has port %d and groups %#x, want port 0 and groups 0", from.PortID, from.Groups)
	}
}

// TestUeventAnotherGuestRecvGroups sends a kernel datagram to a uevent socket on
// a guest that is not Android. RecvMsg keeps group 0 in the source address.
func TestUeventAnotherGuestRecvGroups(t *testing.T) {
	f := newNlFixture(t, false)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := ueSendKernel(f.a, s, []byte(ueEventPayload)); err != nil {
		t.Fatalf("SendKernelDatagram = %v, want success", err)
	}
	_, from, _, err := ueRecv(t, f.a, s, 256)
	if err != nil {
		t.Fatalf("RecvMsg = %v, want a datagram", err)
	}
	if from.PortID != 0 || from.Groups != 0 {
		t.Errorf("RecvMsg address has port %d and groups %#x, want port 0 and groups 0", from.PortID, from.Groups)
	}
}

// TestUeventKernelDatagramTooLong sends a payload above the queue limit. The
// call returns ErrMessageTooLong, and the reader gets no datagram.
func TestUeventKernelDatagramTooLong(t *testing.T) {
	const size = 256 << 10 // above the 208 KiB queue limit
	f := newNlFixture(t, true)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := nlBind(f.a, s, 0xffffffff); err != nil {
		t.Fatalf("Bind(0xffffffff) = %v, want success", err)
	}
	if err := ueSendKernel(f.a, s, make([]byte, size)); err == nil || err.ToLinux() != errno.EMSGSIZE {
		t.Fatalf("SendKernelDatagram(%d bytes) = %v, want ErrMessageTooLong", size, err)
	}
	if _, _, _, err := ueRecv(t, f.a, s, 256); nlErrno(err) != errno.EAGAIN {
		t.Errorf("RecvMsg after the oversized send errno = %d, want EAGAIN", nlErrno(err))
	}
}

// TestUeventFullQueue sends more datagrams than the receive queue holds. Every
// send returns nil. The queue drops the datagrams that do not fit, and the
// first datagram stays at the head of the queue.
func TestUeventFullQueue(t *testing.T) {
	const (
		count = 1000
		size  = 1024
	)
	f := newNlFixture(t, true)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := nlBind(f.a, s, 0xffffffff); err != nil {
		t.Fatalf("Bind(0xffffffff) = %v, want success", err)
	}

	sendErrs := 0
	f.a.run(func(task *kernel.Task) {
		for i := range count {
			if err := s.SendKernelDatagram(task, ueSeqDatagram(i, size)); err != nil {
				sendErrs++
			}
		}
	})
	if sendErrs != 0 {
		t.Errorf("%d of %d sends returned an error, want none", sendErrs, count)
	}

	var first []byte
	received := 0
	for {
		got, _, _, err := ueRecv(t, f.a, s, size)
		if err != nil {
			if nlErrno(err) != errno.EAGAIN {
				t.Fatalf("RecvMsg = %v, want EAGAIN when the queue is empty", err)
			}
			break
		}
		if received == 0 {
			first = got
		}
		received++
	}
	if received == 0 || received >= count {
		t.Fatalf("received %d of %d datagrams, want some but not all", received, count)
	}
	if !bytes.Equal(first, ueSeqDatagram(0, size)) {
		t.Errorf("first received datagram starts with %q, want the sequence number 0000", first[:9])
	}
}
