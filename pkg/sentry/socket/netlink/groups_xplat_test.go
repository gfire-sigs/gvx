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
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/port"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/syserr"
)

// Unsupported RTNetlink multicast groups from uapi/linux/rtnetlink.h.
const (
	testRTNLGRPNeigh = 3
	testRTNLGRPTC    = 4
)

type groupsTestStack struct {
	*inet.TestStack
}

func (*groupsTestStack) AddInterfaceEventSubscriber(inet.InterfaceEventSubscriber) {}

type groupsTestProtocol struct {
	proto int
}

func (p *groupsTestProtocol) Protocol() int { return p.proto }
func (*groupsTestProtocol) CanSend() bool   { return true }
func (*groupsTestProtocol) Receive(context.Context, *Socket, []byte) *syserr.Error {
	return nil
}
func (*groupsTestProtocol) ProcessMessage(context.Context, *Socket, *nlmsg.Message, *nlmsg.MessageSet) *syserr.Error {
	return nil
}

func newGroupsTestSocket(t *testing.T, netns *inet.Namespace, proto int) *Socket {
	t.Helper()
	ctx := context.Background()
	ep := transport.NewConnectionless(ctx)
	if err := ep.Bind(transport.Address{Addr: "dummy"}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	conn, err := ep.(transport.BoundEndpoint).UnidirectionalConnect(ctx)
	if err != nil {
		t.Fatalf("UnidirectionalConnect: %v", err)
	}
	s := &Socket{
		ports:      port.New(),
		protocol:   &groupsTestProtocol{proto: proto},
		netns:      netns,
		ep:         ep,
		connection: conn,
	}
	t.Cleanup(func() {
		conn.Release(ctx)
		ep.Close(ctx)
	})
	return s
}

func bindGroups(s *Socket, portID, groups uint32) *syserr.Error {
	sa := &linux.SockAddrNetlink{
		Family: linux.AF_NETLINK,
		PortID: portID,
		Groups: groups,
	}
	buf := make([]byte, sa.SizeBytes())
	sa.MarshalBytes(buf)
	return s.Bind(nil, buf)
}

func setGroupOpt(s *Socket, name int, group uint32) *syserr.Error {
	var opt [sizeOfInt32]byte
	binary.NativeEndian.PutUint32(opt[:], group)
	return s.SetSockOpt(nil, linux.SOL_NETLINK, name, opt[:])
}

func listMemberships(t *testing.T, s *Socket) uint64 {
	t.Helper()
	v, serr := s.GetSockOpt(nil, linux.SOL_NETLINK, linux.NETLINK_LIST_MEMBERSHIPS, 0, 8)
	if serr != nil {
		t.Fatalf("GetSockOpt(NETLINK_LIST_MEMBERSHIPS) = %v, want nil", serr)
	}
	if got := v.SizeBytes(); got != 8 {
		t.Fatalf("NETLINK_LIST_MEMBERSHIPS SizeBytes() = %d, want 8", got)
	}
	buf := make([]byte, v.SizeBytes())
	v.MarshalBytes(buf)
	return binary.NativeEndian.Uint64(buf)
}

func mcastHasSocket(table *inet.McastTable, proto, group int, want *Socket) bool {
	found := false
	table.ForEachMcastSock(proto, group, func(ns inet.NetlinkSocket) {
		if ns.(*Socket) == want {
			found = true
		}
	})
	return found
}

func TestRouteSocketNotifyGroupLifecycle(t *testing.T) {
	const (
		chromiumMask uint32 = 1<<(linux.RTNLGRP_LINK-1) |
			1<<(linux.RTNLGRP_NOTIFY-1) |
			1<<(linux.RTNLGRP_IPV4_IFADDR-1) |
			1<<(linux.RTNLGRP_IPV6_IFADDR-1)
		notifyBit = uint64(1) << (linux.RTNLGRP_NOTIFY - 1)
		v4RuleBit = uint64(1) << (linux.RTNLGRP_IPV4_RULE - 1)
		v6RuleBit = uint64(1) << (linux.RTNLGRP_IPV6_RULE - 1)
	)

	t.Run("bind chromium mask and drop notify", func(t *testing.T) {
		netns := inet.NewRootNamespace(&groupsTestStack{TestStack: inet.NewTestStack()}, nil, nil)
		table := netns.NetlinkMcastTable()
		s := newGroupsTestSocket(t, netns, linux.NETLINK_ROUTE)

		if serr := bindGroups(s, 100, chromiumMask); serr != nil {
			t.Fatalf("Bind(%#x) = %v, want nil", chromiumMask, serr)
		}
		if got := listMemberships(t, s); got != uint64(chromiumMask) {
			t.Fatalf("NETLINK_LIST_MEMBERSHIPS = %#x, want %#x", got, chromiumMask)
		}
		if !mcastHasSocket(table, linux.NETLINK_ROUTE, linux.RTNLGRP_NOTIFY, s) {
			t.Fatal("socket missing from McastTable for RTNLGRP_NOTIFY after Bind")
		}

		if serr := setGroupOpt(s, linux.NETLINK_DROP_MEMBERSHIP, linux.RTNLGRP_NOTIFY); serr != nil {
			t.Fatalf("NETLINK_DROP_MEMBERSHIP(RTNLGRP_NOTIFY) = %v, want nil", serr)
		}
		wantRemaining := uint64(chromiumMask) &^ notifyBit
		if got := listMemberships(t, s); got != wantRemaining {
			t.Fatalf("NETLINK_LIST_MEMBERSHIPS after drop = %#x, want %#x", got, wantRemaining)
		}
		if mcastHasSocket(table, linux.NETLINK_ROUTE, linux.RTNLGRP_NOTIFY, s) {
			t.Fatal("socket still matches RTNLGRP_NOTIFY after NETLINK_DROP_MEMBERSHIP")
		}
		if !mcastHasSocket(table, linux.NETLINK_ROUTE, linux.RTNLGRP_IPV4_IFADDR, s) {
			t.Fatal("socket lost RTNLGRP_IPV4_IFADDR after dropping RTNLGRP_NOTIFY")
		}
	})

	t.Run("add and drop notify alone", func(t *testing.T) {
		netns := inet.NewRootNamespace(&groupsTestStack{TestStack: inet.NewTestStack()}, nil, nil)
		table := netns.NetlinkMcastTable()
		s := newGroupsTestSocket(t, netns, linux.NETLINK_ROUTE)

		if serr := setGroupOpt(s, linux.NETLINK_ADD_MEMBERSHIP, linux.RTNLGRP_NOTIFY); serr != nil {
			t.Fatalf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_NOTIFY) = %v, want nil", serr)
		}
		if got := listMemberships(t, s); got != notifyBit {
			t.Fatalf("NETLINK_LIST_MEMBERSHIPS = %#x, want %#x", got, notifyBit)
		}
		if !mcastHasSocket(table, linux.NETLINK_ROUTE, linux.RTNLGRP_NOTIFY, s) {
			t.Fatal("socket missing from McastTable after NETLINK_ADD_MEMBERSHIP(RTNLGRP_NOTIFY)")
		}

		if serr := setGroupOpt(s, linux.NETLINK_DROP_MEMBERSHIP, linux.RTNLGRP_NOTIFY); serr != nil {
			t.Fatalf("NETLINK_DROP_MEMBERSHIP(RTNLGRP_NOTIFY) = %v, want nil", serr)
		}
		if got := listMemberships(t, s); got != 0 {
			t.Fatalf("NETLINK_LIST_MEMBERSHIPS = %#x, want 0", got)
		}
		if mcastHasSocket(table, linux.NETLINK_ROUTE, linux.RTNLGRP_NOTIFY, s) {
			t.Fatal("socket remained in McastTable after dropping sole RTNLGRP_NOTIFY group")
		}
	})

	t.Run("policy rule groups accepted", func(t *testing.T) {
		netns := inet.NewRootNamespace(&groupsTestStack{TestStack: inet.NewTestStack()}, nil, nil)
		s := newGroupsTestSocket(t, netns, linux.NETLINK_ROUTE)

		if serr := setGroupOpt(s, linux.NETLINK_ADD_MEMBERSHIP, linux.RTNLGRP_IPV4_RULE); serr != nil {
			t.Fatalf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_IPV4_RULE) = %v, want nil", serr)
		}
		if serr := setGroupOpt(s, linux.NETLINK_ADD_MEMBERSHIP, linux.RTNLGRP_IPV6_RULE); serr != nil {
			t.Fatalf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_IPV6_RULE) = %v, want nil", serr)
		}
		if got, want := listMemberships(t, s), v4RuleBit|v6RuleBit; got != want {
			t.Fatalf("NETLINK_LIST_MEMBERSHIPS = %#x, want %#x", got, want)
		}
	})
}

func TestUnsupportedGroupsAndNonRouteProtocolsRejected(t *testing.T) {
	t.Run("unsupported rtnetlink groups", func(t *testing.T) {
		netns := inet.NewRootNamespace(&groupsTestStack{TestStack: inet.NewTestStack()}, nil, nil)
		for _, group := range []uint32{testRTNLGRPNeigh, testRTNLGRPTC} {
			s := newGroupsTestSocket(t, netns, linux.NETLINK_ROUTE)
			mask := uint32(1) << (group - 1)
			if serr := bindGroups(s, 200+group, mask); serr != syserr.ErrNotSupported {
				t.Errorf("NETLINK_ROUTE Bind(group=%d) = %v, want EOPNOTSUPP", group, serr)
			}
			if serr := setGroupOpt(s, linux.NETLINK_ADD_MEMBERSHIP, group); serr != syserr.ErrNotSupported {
				t.Errorf("NETLINK_ROUTE NETLINK_ADD_MEMBERSHIP(%d) = %v, want EOPNOTSUPP", group, serr)
			}
			if serr := setGroupOpt(s, linux.NETLINK_DROP_MEMBERSHIP, group); serr != syserr.ErrNotSupported {
				t.Errorf("NETLINK_ROUTE NETLINK_DROP_MEMBERSHIP(%d) = %v, want EOPNOTSUPP", group, serr)
			}
			if got := listMemberships(t, s); got != 0 {
				t.Errorf("NETLINK_ROUTE group=%d left memberships %#x, want 0", group, got)
			}
		}
	})

	t.Run("non-route protocols", func(t *testing.T) {
		netns := inet.NewRootNamespace(&groupsTestStack{TestStack: inet.NewTestStack()}, nil, nil)
		const notifyMask = uint32(1) << (linux.RTNLGRP_NOTIFY - 1)
		for _, proto := range []int{linux.NETLINK_NETFILTER, linux.NETLINK_KOBJECT_UEVENT, linux.NETLINK_GENERIC} {
			s := newGroupsTestSocket(t, netns, proto)
			if serr := bindGroups(s, uint32(300+proto), notifyMask); serr != syserr.ErrNotSupported {
				t.Errorf("proto %d Bind(RTNLGRP_NOTIFY) = %v, want EOPNOTSUPP", proto, serr)
			}
			if serr := setGroupOpt(s, linux.NETLINK_ADD_MEMBERSHIP, linux.RTNLGRP_NOTIFY); serr != syserr.ErrNotSupported {
				t.Errorf("proto %d NETLINK_ADD_MEMBERSHIP(RTNLGRP_NOTIFY) = %v, want EOPNOTSUPP", proto, serr)
			}
			if serr := setGroupOpt(s, linux.NETLINK_DROP_MEMBERSHIP, linux.RTNLGRP_NOTIFY); serr != syserr.ErrNotSupported {
				t.Errorf("proto %d NETLINK_DROP_MEMBERSHIP(RTNLGRP_NOTIFY) = %v, want EOPNOTSUPP", proto, serr)
			}
			if got := listMemberships(t, s); got != 0 {
				t.Errorf("proto %d left memberships %#x, want 0", proto, got)
			}
		}
	})

	t.Run("stack without interface event publisher", func(t *testing.T) {
		netns := inet.NewRootNamespace(inet.NewTestStack(), nil, nil)
		s := newGroupsTestSocket(t, netns, linux.NETLINK_ROUTE)
		const notifyMask = uint32(1) << (linux.RTNLGRP_NOTIFY - 1)
		if serr := bindGroups(s, 400, notifyMask); serr != syserr.ErrNotSupported {
			t.Errorf("Bind(RTNLGRP_NOTIFY) without InterfaceEventPublisher = %v, want EOPNOTSUPP", serr)
		}
		if serr := setGroupOpt(s, linux.NETLINK_ADD_MEMBERSHIP, linux.RTNLGRP_NOTIFY); serr != syserr.ErrNotSupported {
			t.Errorf("NETLINK_ADD_MEMBERSHIP(RTNLGRP_NOTIFY) without InterfaceEventPublisher = %v, want EOPNOTSUPP", serr)
		}
		if got := listMemberships(t, s); got != 0 {
			t.Errorf("memberships = %#x, want 0", got)
		}
	})
}
