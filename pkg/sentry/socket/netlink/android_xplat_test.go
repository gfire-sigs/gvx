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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

// nlLinkBit is the bit of RTNLGRP_LINK in a multicast mask.
const nlLinkBit = uint64(1) << (linux.RTNLGRP_LINK - 1)

// nlErrno returns the Linux errno of err, or zero when err is nil.
func nlErrno(err *syserr.Error) errno.Errno {
	if err == nil {
		return 0
	}
	return err.ToLinux()
}

// nlFakeProtocol is a netlink protocol with the number number. It sends and
// receives nothing. The tests call the socket methods only.
type nlFakeProtocol struct {
	number int
}

// Protocol implements Protocol.Protocol.
func (p nlFakeProtocol) Protocol() int { return p.number }

// CanSend implements Protocol.CanSend.
func (nlFakeProtocol) CanSend() bool { return false }

// Receive implements Protocol.Receive.
func (nlFakeProtocol) Receive(context.Context, *Socket, []byte) *syserr.Error {
	return nil
}

// ProcessMessage implements Protocol.ProcessMessage.
func (nlFakeProtocol) ProcessMessage(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
	return nil
}

// nlSocket creates a socket of NETLINK_ROUTE on the task of w.
func nlSocket(t *testing.T, w *nlWorker) *Socket {
	t.Helper()
	return nlSocketOf(t, w, linux.NETLINK_ROUTE)
}

// nlSocketOf creates a socket of the protocol with the number protocol on the
// task of w.
func nlSocketOf(t *testing.T, w *nlWorker, protocol int) *Socket {
	t.Helper()
	var s *Socket
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		s, err = New(task, linux.SOCK_RAW, nlFakeProtocol{number: protocol})
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// nlSockAddr returns a SockAddrNetlink with the multicast mask groups.
func nlSockAddr(groups uint32) []byte {
	sa := linux.SockAddrNetlink{Family: linux.AF_NETLINK, Groups: groups}
	buf := make([]byte, linux.SockAddrNetlinkSize)
	sa.MarshalBytes(buf)
	return buf
}

// nlBind binds s on the task of w to the multicast mask groups.
func nlBind(w *nlWorker, s *Socket, groups uint32) *syserr.Error {
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		err = s.Bind(task, nlSockAddr(groups))
	})
	return err
}

// nlSetSockOpt calls setsockopt on s on the task of w.
func nlSetSockOpt(w *nlWorker, s *Socket, level, name int, opt []byte) *syserr.Error {
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		err = s.SetSockOpt(task, level, name, opt)
	})
	return err
}

// nlUint32 returns v in the byte order of the host, as the guest passes it.
func nlUint32(v uint32) []byte {
	b := make([]byte, 4)
	hostarch.ByteOrder.PutUint32(b, v)
	return b
}

// TestNetlinkAndroidBindGroupsFor checks the groups that a bind joins.
func TestNetlinkAndroidBindGroupsFor(t *testing.T) {
	const bindMask = uint64(1)<<19 | uint64(1)<<0 // groups 20 and RTNLGRP_LINK
	tests := []struct {
		name     string
		android  bool
		protocol int
		groups   uint64
		want     uint64
	}{
		{"android route keeps the supported group", true, linux.NETLINK_ROUTE, bindMask, nlLinkBit},
		{"another guest keeps every group", false, linux.NETLINK_ROUTE, bindMask, bindMask},
		{"android uevent keeps every group", true, linux.NETLINK_KOBJECT_UEVENT, bindMask, bindMask},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := bindGroupsForGuest(tc.android, tc.protocol, tc.groups); got != tc.want {
				t.Errorf("bindGroupsForGuest(%v, %d, %#x) = %#x, want %#x", tc.android, tc.protocol, tc.groups, got, tc.want)
			}
		})
	}
}

// TestNetlinkAndroidMembershipFor checks the membership requests of a socket.
func TestNetlinkAndroidMembershipFor(t *testing.T) {
	tests := []struct {
		name     string
		android  bool
		protocol int
		group    uint32
		wantDone bool
		wantErr  errno.Errno
	}{
		{"android route group 20 succeeds without joining", true, linux.NETLINK_ROUTE, 20, true, 0},
		{"android route group 36 succeeds without joining", true, linux.NETLINK_ROUTE, 36, true, 0},
		{"android route group 37 is invalid", true, linux.NETLINK_ROUTE, 37, true, errno.EINVAL},
		{"android route group 0 is invalid", true, linux.NETLINK_ROUTE, 0, true, errno.EINVAL},
		{"android route group 1 runs the present code", true, linux.NETLINK_ROUTE, 1, false, 0},
		{"android uevent group 20 runs the present code", true, linux.NETLINK_KOBJECT_UEVENT, 20, false, 0},
		{"android uevent group 37 runs the present code", true, linux.NETLINK_KOBJECT_UEVENT, 37, false, 0},
		{"another guest group 20 runs the present code", false, linux.NETLINK_ROUTE, 20, false, 0},
		{"another guest group 37 runs the present code", false, linux.NETLINK_ROUTE, 37, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			done, err := membershipForGuest(tc.android, tc.protocol, tc.group)
			if done != tc.wantDone || nlErrno(err) != tc.wantErr {
				t.Errorf("membershipForGuest(%v, %d, %d) = %v, errno %d; want %v, errno %d", tc.android, tc.protocol, tc.group, done, nlErrno(err), tc.wantDone, tc.wantErr)
			}
		})
	}
}

// TestNetlinkAndroidSoTimestampFor checks the SO_TIMESTAMP result for each option length.
func TestNetlinkAndroidSoTimestampFor(t *testing.T) {
	tests := []struct {
		name    string
		android bool
		optLen  int
		want    errno.Errno
	}{
		{"android 8 bytes is accepted", true, 8, 0},
		{"android 4 bytes is accepted", true, 4, 0},
		{"android 3 bytes is invalid", true, 3, errno.EINVAL},
		{"another guest 4 bytes is not available", false, 4, errno.ENOPROTOOPT},
		{"another guest 3 bytes is not available", false, 3, errno.ENOPROTOOPT},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := nlErrno(soTimestampForGuest(tc.android, tc.optLen)); got != tc.want {
				t.Errorf("soTimestampForGuest(%v, %d) errno = %d, want %d", tc.android, tc.optLen, got, tc.want)
			}
		})
	}
}

// TestNetlinkAndroidSocketBind binds a route socket through Socket.Bind.
func TestNetlinkAndroidSocketBind(t *testing.T) {
	const bindMask = uint32(1)<<19 | uint32(1)<<0 // groups 20 and RTNLGRP_LINK

	t.Run("android", func(t *testing.T) {
		f := newNlFixture(t, true)
		s := nlSocket(t, f.a)
		if err := nlBind(f.a, s, bindMask); err != nil {
			t.Fatalf("Bind(%#x) = %v, want success", bindMask, err)
		}
		if got := s.Groups(); got != nlLinkBit {
			t.Errorf("Groups() = %#x, want %#x", got, nlLinkBit)
		}
		visited := false
		s.NetworkNamespace().NetlinkMcastTable().ForEachMcastSock(linux.NETLINK_ROUTE, linux.RTNLGRP_LINK, func(ns inet.NetlinkSocket) {
			if ns == inet.NetlinkSocket(s) {
				visited = true
			}
		})
		if !visited {
			t.Errorf("ForEachMcastSock(NETLINK_ROUTE, RTNLGRP_LINK) did not visit the socket")
		}
	})

	t.Run("another guest", func(t *testing.T) {
		f := newNlFixture(t, false)
		s := nlSocket(t, f.a)
		if err := nlBind(f.a, s, bindMask); nlErrno(err) != errno.EOPNOTSUPP {
			t.Fatalf("Bind(%#x) errno = %d, want EOPNOTSUPP", bindMask, nlErrno(err))
		}
		if got := s.Groups(); got != 0 {
			t.Errorf("Groups() = %#x, want 0", got)
		}
	})
}

// TestNetlinkAndroidSocketNonRouteMembership checks that an Android socket of a
// non-route protocol keeps the present membership result. The supportedGroups
// check of joinGroup rejects group 37 with EOPNOTSUPP, so the result is not
// EINVAL.
func TestNetlinkAndroidSocketNonRouteMembership(t *testing.T) {
	f := newNlFixture(t, true)
	s := nlSocketOf(t, f.a, linux.NETLINK_KOBJECT_UEVENT)
	if err := nlSetSockOpt(f.a, s, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, nlUint32(37)); nlErrno(err) != errno.EOPNOTSUPP {
		t.Errorf("ADD_MEMBERSHIP(37) errno = %d, want EOPNOTSUPP", nlErrno(err))
	}
}

// TestNetlinkAndroidSocketMembership sends membership requests through Socket.SetSockOpt.
func TestNetlinkAndroidSocketMembership(t *testing.T) {
	t.Run("android", func(t *testing.T) {
		f := newNlFixture(t, true)
		s := nlSocket(t, f.a)
		if err := nlBind(f.a, s, uint32(nlLinkBit)); err != nil {
			t.Fatalf("Bind(RTNLGRP_LINK) = %v, want success", err)
		}
		for _, group := range []uint32{20, 36} {
			if err := nlSetSockOpt(f.a, s, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, nlUint32(group)); err != nil {
				t.Errorf("ADD_MEMBERSHIP(%d) = %v, want success", group, err)
			}
			if got := s.Groups(); got != nlLinkBit {
				t.Errorf("Groups() after ADD_MEMBERSHIP(%d) = %#x, want %#x", group, got, nlLinkBit)
			}
		}
		if err := nlSetSockOpt(f.a, s, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, nlUint32(37)); nlErrno(err) != errno.EINVAL {
			t.Errorf("ADD_MEMBERSHIP(37) errno = %d, want EINVAL", nlErrno(err))
		}
		if err := nlSetSockOpt(f.a, s, linux.SOL_NETLINK, linux.NETLINK_DROP_MEMBERSHIP, nlUint32(20)); err != nil {
			t.Errorf("DROP_MEMBERSHIP(20) = %v, want success", err)
		}
		if got := s.Groups(); got != nlLinkBit {
			t.Errorf("Groups() after DROP_MEMBERSHIP(20) = %#x, want %#x", got, nlLinkBit)
		}
	})

	t.Run("another guest", func(t *testing.T) {
		f := newNlFixture(t, false)
		s := nlSocket(t, f.a)
		if err := nlSetSockOpt(f.a, s, linux.SOL_NETLINK, linux.NETLINK_ADD_MEMBERSHIP, nlUint32(20)); nlErrno(err) != errno.EOPNOTSUPP {
			t.Errorf("ADD_MEMBERSHIP(20) errno = %d, want EOPNOTSUPP", nlErrno(err))
		}
	})
}

// TestNetlinkAndroidSocketSoTimestamp sets SO_TIMESTAMP through Socket.SetSockOpt.
func TestNetlinkAndroidSocketSoTimestamp(t *testing.T) {
	t.Run("android", func(t *testing.T) {
		f := newNlFixture(t, true)
		s := nlSocket(t, f.a)
		if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP, nlUint32(1)); err != nil {
			t.Errorf("SO_TIMESTAMP with 4 bytes = %v, want success", err)
		}
		if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP, make([]byte, 8)); err != nil {
			t.Errorf("SO_TIMESTAMP with 8 bytes = %v, want success", err)
		}
		if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP, nlUint32(1)[:3]); nlErrno(err) != errno.EINVAL {
			t.Errorf("SO_TIMESTAMP with 3 bytes errno = %d, want EINVAL", nlErrno(err))
		}
	})

	t.Run("another guest", func(t *testing.T) {
		f := newNlFixture(t, false)
		s := nlSocket(t, f.a)
		if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP, nlUint32(1)); nlErrno(err) != errno.ENOPROTOOPT {
			t.Errorf("SO_TIMESTAMP with 4 bytes errno = %d, want ENOPROTOOPT", nlErrno(err))
		}
		if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP, nlUint32(1)[:3]); nlErrno(err) != errno.ENOPROTOOPT {
			t.Errorf("SO_TIMESTAMP with 3 bytes errno = %d, want ENOPROTOOPT", nlErrno(err))
		}
	})
}

// nlGetSockOpt calls getsockopt on s on the task of w. It returns the int value
// that the option gives, or the error.
func nlGetSockOpt(w *nlWorker, s *Socket, level, name int) (int32, *syserr.Error) {
	var v int32
	var err *syserr.Error
	w.run(func(task *kernel.Task) {
		var m marshal.Marshallable
		m, err = s.GetSockOpt(task, level, name, 0, 4)
		if err == nil {
			v = int32(*m.(*primitive.Int32))
		}
	})
	return v, err
}

// TestNetlinkAndroidSocketSoTimestampRead verifies that getsockopt returns the
// SO_TIMESTAMP flag that setsockopt stored. Linux reports the flag as 0 or 1.
// Another guest has no SO_TIMESTAMP option.
func TestNetlinkAndroidSocketSoTimestampRead(t *testing.T) {
	t.Run("android", func(t *testing.T) {
		f := newNlFixture(t, true)
		s := nlSocket(t, f.a)
		if v, err := nlGetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP); err != nil || v != 0 {
			t.Errorf("SO_TIMESTAMP before any set = %d, %v; want 0", v, err)
		}
		for _, tc := range []struct {
			set  uint32
			want int32
		}{{1, 1}, {0, 0}, {7, 1}} {
			if err := nlSetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP, nlUint32(tc.set)); err != nil {
				t.Fatalf("SO_TIMESTAMP set %d: %v", tc.set, err)
			}
			if v, err := nlGetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP); err != nil || v != tc.want {
				t.Errorf("SO_TIMESTAMP after set %d = %d, %v; want %d", tc.set, v, err, tc.want)
			}
		}
	})

	t.Run("another guest", func(t *testing.T) {
		f := newNlFixture(t, false)
		s := nlSocket(t, f.a)
		if _, err := nlGetSockOpt(f.a, s, linux.SOL_SOCKET, linux.SO_TIMESTAMP); nlErrno(err) != errno.ENOPROTOOPT {
			t.Errorf("SO_TIMESTAMP get errno = %d, want ENOPROTOOPT", nlErrno(err))
		}
	})
}
