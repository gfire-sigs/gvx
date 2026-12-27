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

package uevent

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/usermem"
)

// ueEventPayload is a device event as the kernel sends it.
const ueEventPayload = "add@/devices/virtual/block/loop0\x00ACTION=add\x00"

// ueSockAddr returns a SockAddrNetlink with the multicast mask groups.
func ueSockAddr(groups uint32) []byte {
	sa := linux.SockAddrNetlink{Family: linux.AF_NETLINK, Groups: groups}
	buf := make([]byte, linux.SockAddrNetlinkSize)
	sa.MarshalBytes(buf)
	return buf
}

// ueSocket creates a NETLINK_KOBJECT_UEVENT socket on the task of w.
func ueSocket(t *testing.T, w *ueWorker) *netlink.Socket {
	t.Helper()
	var s *netlink.Socket
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		s, err = netlink.New(task, linux.SOCK_RAW, &Protocol{})
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// ueBind binds s on the task of w to the multicast mask groups.
func ueBind(t *testing.T, w *ueWorker, s *netlink.Socket, groups uint32) {
	t.Helper()
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		err = s.Bind(task, ueSockAddr(groups))
	})
	if err != nil {
		t.Fatalf("Bind(%#x) = %v, want success", groups, err)
	}
}

// ueRecv reads one datagram from s on the task of w without waiting. The
// error is EAGAIN when the queue of s is empty. The buffer holds the 1 KiB
// datagrams of the queue test.
func ueRecv(t *testing.T, w *ueWorker, s *netlink.Socket) ([]byte, *syserr.Error) {
	t.Helper()
	buf := make([]byte, 2048)
	var n int
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		n, _, _, _, _, err = s.RecvMsg(task, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, true, 0)
	})
	return buf[:n], err
}

// ueBroadcast calls Broadcast on the task of w.
func ueBroadcast(w *ueWorker, ns *inet.Namespace, payload []byte) {
	w.run(func(task *kernel.Task) {
		Broadcast(task, ns, payload)
	})
}

// ueIsEmpty reports whether the queue of s has no datagram. It reports an
// error when the queue has one.
func ueIsEmpty(t *testing.T, w *ueWorker, s *netlink.Socket) bool {
	t.Helper()
	data, err := ueRecv(t, w, s)
	if err == nil {
		t.Errorf("RecvMsg returned %q, want no datagram", data)
		return false
	}
	return err.ToLinux() == errno.EAGAIN
}

// ueSeqDatagram returns a datagram of size bytes that starts with the sequence
// number i.
func ueSeqDatagram(i, size int) []byte {
	b := make([]byte, size)
	copy(b, fmt.Sprintf("seq=%04d", i))
	return b
}

// TestUeventBroadcastToGroupOne sends a datagram to group 1. Both sockets of
// group 1 get it. A socket of group 2 and a socket without a group get nothing.
func TestUeventBroadcastToGroupOne(t *testing.T) {
	f := newUeFixture(t, true)
	inGroup1a := ueSocket(t, f.a)
	ueBind(t, f.a, inGroup1a, 1)
	inGroup1b := ueSocket(t, f.a)
	ueBind(t, f.a, inGroup1b, 1)
	inGroup2 := ueSocket(t, f.a)
	ueBind(t, f.a, inGroup2, 1<<1)
	noGroup := ueSocket(t, f.a)

	payload := []byte(ueEventPayload)
	ueBroadcast(f.a, f.k.RootNetworkNamespace(), payload)

	for _, s := range []*netlink.Socket{inGroup1a, inGroup1b} {
		got, err := ueRecv(t, f.a, s)
		if err != nil {
			t.Errorf("RecvMsg = %v, want the datagram", err)
			continue
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("RecvMsg data = %q, want %q", got, payload)
		}
	}
	if !ueIsEmpty(t, f.a, inGroup2) {
		t.Errorf("socket of group 2 received the group 1 datagram")
	}
	if !ueIsEmpty(t, f.a, noGroup) {
		t.Errorf("socket without a group received the group 1 datagram")
	}
}

// TestUeventBroadcastOtherNamespace sends a datagram in a namespace that holds
// no uevent socket. The socket of the root namespace gets nothing. A datagram
// to the root namespace then reaches the socket, so the namespace selects the
// receivers.
func TestUeventBroadcastOtherNamespace(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.a)
	ueBind(t, f.a, s, 1)

	other := inet.NewNamespace(f.k.RootNetworkNamespace(), f.k.RootUserNamespace())
	ueBroadcast(f.a, other, []byte(ueEventPayload))
	if !ueIsEmpty(t, f.a, s) {
		t.Errorf("socket of the root namespace received a datagram sent to another namespace")
	}

	payload := []byte(ueEventPayload)
	ueBroadcast(f.a, f.k.RootNetworkNamespace(), payload)
	got, err := ueRecv(t, f.a, s)
	if err != nil {
		t.Fatalf("RecvMsg = %v, want the datagram sent to the root namespace", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("RecvMsg data = %q, want %q", got, payload)
	}
}

// TestUeventBroadcastNilNamespace calls Broadcast without a namespace. The call
// does nothing, and the socket of group 1 gets nothing.
func TestUeventBroadcastNilNamespace(t *testing.T) {
	f := newUeFixture(t, true)
	s := ueSocket(t, f.a)
	ueBind(t, f.a, s, 1)

	ueBroadcast(f.a, nil, []byte(ueEventPayload))
	if !ueIsEmpty(t, f.a, s) {
		t.Errorf("socket received a datagram sent without a namespace")
	}
}

// TestUeventBroadcastGuestThatIsNotAndroid binds a socket to group 1 on a guest
// that is not Android. The guest refuses the bind, and the socket gets nothing.
func TestUeventBroadcastGuestThatIsNotAndroid(t *testing.T) {
	f := newUeFixture(t, false)
	s := ueSocket(t, f.a)
	var err *syserr.Error
	f.a.run(func(task *kernel.Task) {
		err = s.Bind(task, ueSockAddr(1))
	})
	if err != syserr.ErrNotSupported {
		t.Errorf("Bind to group 1 = %v, want %v", err, syserr.ErrNotSupported)
	}

	ueBroadcast(f.a, f.k.RootNetworkNamespace(), []byte(ueEventPayload))
	if !ueIsEmpty(t, f.a, s) {
		t.Errorf("socket of a guest that is not Android received a kernel event")
	}
}

// TestUeventBroadcastFullQueue fills the receive queue of the first of two
// sockets in group 1. Broadcast returns within 5 seconds. The second socket gets
// the datagram. The first socket keeps the datagrams that it queued before.
func TestUeventBroadcastFullQueue(t *testing.T) {
	const (
		// fill is more than the 208 KiB queue of one socket holds, so
		// SendKernelDatagram drops some of these datagrams.
		fill = 1000
		size = 1024
	)
	f := newUeFixture(t, true)
	first := ueSocket(t, f.a)
	ueBind(t, f.a, first, 1)
	second := ueSocket(t, f.a)
	ueBind(t, f.a, second, 1)

	sendErrs := 0
	f.a.run(func(task *kernel.Task) {
		for i := range fill {
			if err := first.SendKernelDatagram(task, ueSeqDatagram(i, size)); err != nil {
				sendErrs++
			}
		}
	})
	if sendErrs != 0 {
		t.Fatalf("%d of %d sends to the first socket returned an error, want none", sendErrs, fill)
	}

	payload := []byte(ueEventPayload)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ueBroadcast(f.a, f.k.RootNetworkNamespace(), payload)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Broadcast did not return within 5 seconds with a full queue")
	}

	got, err := ueRecv(t, f.a, second)
	if err != nil {
		t.Fatalf("second socket RecvMsg = %v, want the datagram", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("second socket RecvMsg data = %q, want %q", got, payload)
	}

	got, err = ueRecv(t, f.a, first)
	if err != nil {
		t.Fatalf("first socket RecvMsg = %v, want its first queued datagram", err)
	}
	if !bytes.Equal(got, ueSeqDatagram(0, size)) {
		t.Errorf("first socket RecvMsg returned a datagram of length %d that is not the first one sent", len(got))
	}
	queued := 1
	for {
		data, err := ueRecv(t, f.a, first)
		if err != nil {
			if err.ToLinux() != errno.EAGAIN {
				t.Fatalf("first socket RecvMsg = %v, want EAGAIN when the queue is empty", err)
			}
			break
		}
		if bytes.Equal(data, payload) {
			t.Errorf("first socket received the broadcast datagram, want it dropped")
		}
		queued++
	}
	if queued >= fill {
		t.Errorf("first socket queued %d of %d datagrams, want some of them dropped", queued, fill)
	}
}

// TestUeventBroadcastContinuesAfterError makes every send fail with one error.
// Broadcast still tries each socket of group 1, because the error of one socket
// does not stop the others.
func TestUeventBroadcastContinuesAfterError(t *testing.T) {
	const sockets = 3
	f := newUeFixture(t, true)
	for range sockets {
		s := ueSocket(t, f.a)
		ueBind(t, f.a, s, 1)
	}

	calls := 0
	fail := func(*netlink.Socket, context.Context, []byte) (netlink.DatagramMark, *syserr.Error) {
		calls++
		return netlink.DatagramMark{}, syserr.ErrMessageTooLong
	}
	f.a.run(func(task *kernel.Task) {
		broadcast(task, f.k.RootNetworkNamespace(), []byte(ueEventPayload), fail)
	})
	if calls != sockets {
		t.Errorf("send was called %d times, want %d", calls, sockets)
	}
}

// TestUeventBroadcastEmptyPayload calls Broadcast with an empty payload. It
// sends nothing: the send function is not called, and no socket gets a datagram.
func TestUeventBroadcastEmptyPayload(t *testing.T) {
	f := newUeFixture(t, true)
	s1 := ueSocket(t, f.a)
	ueBind(t, f.a, s1, 1)
	s2 := ueSocket(t, f.a)
	ueBind(t, f.a, s2, 1)

	calls := 0
	count := func(*netlink.Socket, context.Context, []byte) (netlink.DatagramMark, *syserr.Error) {
		calls++
		return netlink.DatagramMark{}, nil
	}
	f.a.run(func(task *kernel.Task) {
		broadcast(task, f.k.RootNetworkNamespace(), nil, count)
	})
	if calls != 0 {
		t.Errorf("send was called %d times for an empty payload, want 0", calls)
	}

	ueBroadcast(f.a, f.k.RootNetworkNamespace(), nil)
	ueIsEmpty(t, f.a, s1)
	ueIsEmpty(t, f.a, s2)
}

// TestUeventBroadcastCopiesPayload changes the payload of the caller after
// Broadcast returns. Each socket still reads the bytes that Broadcast sent.
func TestUeventBroadcastCopiesPayload(t *testing.T) {
	f := newUeFixture(t, true)
	socks := []*netlink.Socket{ueSocket(t, f.a), ueSocket(t, f.a)}
	for _, s := range socks {
		ueBind(t, f.a, s, 1)
	}

	payload := []byte(ueEventPayload)
	ueBroadcast(f.a, f.k.RootNetworkNamespace(), payload)
	for i := range payload {
		payload[i] = 'X'
	}

	for _, s := range socks {
		got, err := ueRecv(t, f.a, s)
		if err != nil {
			t.Errorf("RecvMsg = %v, want the datagram", err)
			continue
		}
		if string(got) != ueEventPayload {
			t.Errorf("RecvMsg data = %q, want %q", got, ueEventPayload)
		}
	}
}

// TestUeventBroadcastOversizedPayload broadcasts a payload above the queue
// limit. Each socket of group 1 drops it, and Broadcast returns without an error.
func TestUeventBroadcastOversizedPayload(t *testing.T) {
	const size = 256 << 10 // above the 208 KiB queue limit
	f := newUeFixture(t, true)
	socks := []*netlink.Socket{ueSocket(t, f.a), ueSocket(t, f.a)}
	for _, s := range socks {
		ueBind(t, f.a, s, 1)
	}

	ueBroadcast(f.a, f.k.RootNetworkNamespace(), make([]byte, size))
	for _, s := range socks {
		ueIsEmpty(t, f.a, s)
	}
}
