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

package netstack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
)

// vethIdx is the index of the link veth in ifaddrTest.
const vethIdx = 2

// addrEventLog records the address events of a stack as text, such as
// "add 2 10.0.2.15/24".
type addrEventLog struct {
	events []string
}

// OnInterfaceChangeEvent implements inet.InterfaceEventSubscriber.
func (l *addrEventLog) OnInterfaceChangeEvent(context.Context, int32, inet.Interface, uint32) {}

// OnInterfaceDeleteEvent implements inet.InterfaceEventSubscriber.
func (l *addrEventLog) OnInterfaceDeleteEvent(context.Context, int32, inet.Interface) {}

// OnAddressEvent implements inet.InterfaceEventSubscriber.
func (l *addrEventLog) OnAddressEvent(_ context.Context, idx int32, _ inet.Interface, a inet.InterfaceAddr, added bool) {
	verb := "remove"
	if added {
		verb = "add"
	}
	l.events = append(l.events, fmt.Sprintf("%s %d %s", verb, idx, v4String(a)))
}

// OnRouteEvent implements inet.InterfaceEventSubscriber.
func (l *addrEventLog) OnRouteEvent(context.Context, inet.Route, bool, uint16) {}

// ifaddrTest returns a stack with the links lo and veth, as ethtoolStack
// returns, and the context of an ioctl on that stack. The stack logs the
// address events.
func ifaddrTest(t *testing.T) (*Stack, *addrEventLog, context.Context) {
	t.Helper()
	s := ethtoolStack(t, "lo", "veth")
	log := &addrEventLog{}
	s.AddInterfaceEventSubscriber(log)
	return s, log, context.WithValue(context.Background(), inet.CtxStack, s)
}

// v4PrefixLen is the prefix length of the addresses that v4Addr returns.
const v4PrefixLen = 24

// v4Addr returns an IPv4 address with the prefix length v4PrefixLen.
func v4Addr(a, b, c, d byte) inet.InterfaceAddr {
	return inet.InterfaceAddr{Family: linux.AF_INET, PrefixLen: v4PrefixLen, Addr: []byte{a, b, c, d}}
}

// v4String formats an IPv4 address with its prefix length, such as 10.0.2.15/24.
func v4String(a inet.InterfaceAddr) string {
	return fmt.Sprintf("%s/%d", netip.AddrFrom4([4]byte(a.Addr)), a.PrefixLen)
}

// v4Addrs returns the IPv4 addresses of the link veth, sorted.
func v4Addrs(s *Stack) []string {
	var got []string
	for _, a := range s.InterfaceAddrs()[vethIdx] {
		if a.Family == linux.AF_INET {
			got = append(got, v4String(a))
		}
	}
	slices.Sort(got)
	return got
}

// hasMainRoute reports whether the main table has a route to dst with the
// prefix length prefix.
func hasMainRoute(s *Stack, dst [4]byte, prefix int) bool {
	for _, rt := range s.RouteTable() {
		if rt.Table == tcpip.RouteTableMain && int(rt.DstLen) == prefix && bytes.Equal(rt.DstAddr, dst[:]) {
			return true
		}
	}
	return false
}

// ifreqAddr returns a request whose ifr_addr has the family and the IPv4
// address a, for the link name.
func ifreqAddr(name string, family uint16, a [4]byte) *linux.IFReq {
	ifr := &linux.IFReq{}
	ifr.SetName(name)
	hostarch.ByteOrder.PutUint16(ifr.Data[0:], family)
	copy(ifr.Data[4:8], a[:])
	return ifr
}

// ifreqMask returns a request whose ifr_netmask is the IPv4 mask, for the link
// name.
func ifreqMask(name string, mask uint32) *linux.IFReq {
	ifr := &linux.IFReq{}
	ifr.SetName(name)
	hostarch.ByteOrder.PutUint16(ifr.Data[0:], linux.AF_INET)
	binary.BigEndian.PutUint32(ifr.Data[4:8], mask)
	return ifr
}

// requireSyserr fails the test unless got is want.
func requireSyserr(t *testing.T, what string, got, want *syserr.Error) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

// TestSetInterfaceAddrIoctlRequiresNetAdmin verifies that a caller without
// CAP_NET_ADMIN gets EPERM, and that the refused request changes nothing.
func TestSetInterfaceAddrIoctlRequiresNetAdmin(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	if err := s.AddInterfaceAddr(ctx, vethIdx, v4Addr(10, 0, 2, 15)); err != nil {
		t.Fatal(err)
	}
	log.events = nil
	requireSyserr(t, "SIOCSIFADDR without CAP_NET_ADMIN",
		setInterfaceAddrIoctl(ctx, false, siocSetIfAddr, ifreqAddr("veth", linux.AF_INET, [4]byte{10, 0, 2, 16})),
		syserr.ErrNotPermittedNet)
	requireSyserr(t, "SIOCSIFNETMASK without CAP_NET_ADMIN",
		setInterfaceAddrIoctl(ctx, false, siocSetIfNetmask, ifreqMask("veth", 0xffff0000)),
		syserr.ErrNotPermittedNet)
	if got := v4Addrs(s); !slices.Equal(got, []string{"10.0.2.15/24"}) {
		t.Errorf("addresses after the refused requests = %v, want [10.0.2.15/24]", got)
	}
	if len(log.events) != 0 {
		t.Errorf("events after the refused requests = %v, want none", log.events)
	}
}

// TestSetInterfaceAddrIoctlRejectsAnUnknownLinkAndAFamily verifies the errors
// for a missing link and for a sockaddr that is not AF_INET. The permission
// rule comes first.
func TestSetInterfaceAddrIoctlRejectsAnUnknownLinkAndAFamily(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	requireSyserr(t, "SIOCSIFADDR on a missing link",
		setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("nosuch", linux.AF_INET, [4]byte{10, 0, 2, 16})),
		syserr.ErrNoDevice)
	requireSyserr(t, "SIOCSIFNETMASK on a missing link",
		setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, ifreqMask("nosuch", 0xffffff00)),
		syserr.ErrNoDevice)
	requireSyserr(t, "missing link without CAP_NET_ADMIN",
		setInterfaceAddrIoctl(ctx, false, siocSetIfAddr, ifreqAddr("nosuch", linux.AF_INET, [4]byte{10, 0, 2, 16})),
		syserr.ErrNotPermittedNet)
	for _, family := range []uint16{linux.AF_UNSPEC, linux.AF_INET6} {
		requireSyserr(t, fmt.Sprintf("SIOCSIFADDR with family %d", family),
			setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("veth", family, [4]byte{10, 0, 2, 16})),
			syserr.ErrInvalidArgument)
		requireSyserr(t, fmt.Sprintf("SIOCSIFNETMASK with family %d", family),
			setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, func() *linux.IFReq {
				ifr := ifreqMask("veth", 0xffffff00)
				hostarch.ByteOrder.PutUint16(ifr.Data[0:], family)
				return ifr
			}()),
			syserr.ErrInvalidArgument)
	}
	if got := v4Addrs(s); len(got) != 0 || len(log.events) != 0 {
		t.Errorf("addresses = %v, events = %v after the refused requests, want none", got, log.events)
	}
}

// TestSetInterfaceAddrIoctlSetsTheClassPrefix verifies that a link without an
// IPv4 address gets the prefix of the class of the new address. A class D or
// class E address gives EINVAL, with or without a present address on the link.
// The present address, if any, is 10.0.2.15/24 or 224.0.0.1/24.
func TestSetInterfaceAddrIoctlSetsTheClassPrefix(t *testing.T) {
	for _, tc := range []struct {
		name      string
		present   []byte
		addr      [4]byte
		wantAddrs []string
		wantErr   *syserr.Error
	}{
		{"class A", nil, [4]byte{10, 0, 2, 15}, []string{"10.0.2.15/8"}, nil},
		{"class B", nil, [4]byte{172, 16, 0, 1}, []string{"172.16.0.1/16"}, nil},
		{"class C", nil, [4]byte{192, 168, 1, 1}, []string{"192.168.1.1/24"}, nil},
		{"class D", nil, [4]byte{224, 0, 0, 1}, nil, syserr.ErrInvalidArgument},
		{"class E", nil, [4]byte{240, 0, 0, 1}, nil, syserr.ErrInvalidArgument},
		{"class D with a present address", []byte{10, 0, 2, 15}, [4]byte{224, 0, 0, 1}, []string{"10.0.2.15/24"}, syserr.ErrInvalidArgument},
		{"class E with a present address", []byte{10, 0, 2, 15}, [4]byte{240, 0, 0, 1}, []string{"10.0.2.15/24"}, syserr.ErrInvalidArgument},
		{"class D equal to the present address", []byte{224, 0, 0, 1}, [4]byte{224, 0, 0, 1}, []string{"224.0.0.1/24"}, syserr.ErrInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, log, ctx := ifaddrTest(t)
			if tc.present != nil {
				p := tc.present
				if err := s.AddInterfaceAddr(ctx, vethIdx, v4Addr(p[0], p[1], p[2], p[3])); err != nil {
					t.Fatal(err)
				}
			}
			log.events = nil
			requireSyserr(t, "SIOCSIFADDR", setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("veth", linux.AF_INET, tc.addr)), tc.wantErr)
			if got := v4Addrs(s); !slices.Equal(got, tc.wantAddrs) {
				t.Errorf("addresses = %v, want %v", got, tc.wantAddrs)
			}
			var wantEvents []string
			if tc.wantErr == nil {
				wantEvents = []string{fmt.Sprintf("add %d %s", vethIdx, tc.wantAddrs[0])}
			}
			if !slices.Equal(log.events, wantEvents) {
				t.Errorf("events = %v, want %v", log.events, wantEvents)
			}
		})
	}
}

// TestSetInterfaceAddrIoctlZeroRemovesTheAddress verifies that address 0.0.0.0
// removes the IPv4 address of the link, and that a second request does nothing.
func TestSetInterfaceAddrIoctlZeroRemovesTheAddress(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	if err := s.AddInterfaceAddr(ctx, vethIdx, v4Addr(10, 0, 2, 15)); err != nil {
		t.Fatal(err)
	}
	log.events = nil
	zero := ifreqAddr("veth", linux.AF_INET, [4]byte{})
	requireSyserr(t, "SIOCSIFADDR 0.0.0.0", setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, zero), nil)
	if got := v4Addrs(s); len(got) != 0 {
		t.Errorf("addresses after 0.0.0.0 = %v, want none", got)
	}
	if want := []string{"remove 2 10.0.2.15/24"}; !slices.Equal(log.events, want) {
		t.Errorf("events = %v, want %v", log.events, want)
	}
	requireSyserr(t, "second SIOCSIFADDR 0.0.0.0", setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, zero), nil)
	if want := []string{"remove 2 10.0.2.15/24"}; !slices.Equal(log.events, want) {
		t.Errorf("events after the second request = %v, want %v", log.events, want)
	}
}

// TestSetInterfaceAddrIoctlReplacesAndKeepsThePrefix verifies that a new address
// replaces the IPv4 address and keeps its prefix. The connected route of the
// subnet must survive the replacement, so the old address goes first.
func TestSetInterfaceAddrIoctlReplacesAndKeepsThePrefix(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	if err := s.AddInterfaceAddr(ctx, vethIdx, v4Addr(10, 0, 2, 15)); err != nil {
		t.Fatal(err)
	}
	log.events = nil
	requireSyserr(t, "SIOCSIFADDR 10.0.2.16", setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("veth", linux.AF_INET, [4]byte{10, 0, 2, 16})), nil)
	if got := v4Addrs(s); !slices.Equal(got, []string{"10.0.2.16/24"}) {
		t.Errorf("addresses = %v, want [10.0.2.16/24]", got)
	}
	if want := []string{"remove 2 10.0.2.15/24", "add 2 10.0.2.16/24"}; !slices.Equal(log.events, want) {
		t.Errorf("events = %v, want %v", log.events, want)
	}
	if !hasMainRoute(s, [4]byte{10, 0, 2, 0}, 24) {
		t.Error("the main table has no route to 10.0.2.0/24 after the replacement")
	}
	log.events = nil
	requireSyserr(t, "SIOCSIFADDR of the present address", setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("veth", linux.AF_INET, [4]byte{10, 0, 2, 16})), nil)
	if len(log.events) != 0 {
		t.Errorf("events for the present address = %v, want none", log.events)
	}
}

// TestSetInterfaceAddrIoctlReplaceRollsBack verifies that a replacement that the
// stack refuses leaves the old address on the link. The new address is the
// second address of the link, so the stack refuses it as a duplicate with
// EEXIST.
func TestSetInterfaceAddrIoctlReplaceRollsBack(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	for _, a := range []inet.InterfaceAddr{v4Addr(10, 0, 2, 15), v4Addr(10, 0, 2, 16)} {
		if err := s.AddInterfaceAddr(ctx, vethIdx, a); err != nil {
			t.Fatal(err)
		}
	}
	before := v4Addrs(s)
	log.events = nil
	err := setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("veth", linux.AF_INET, [4]byte{10, 0, 2, 16}))
	if err == nil {
		t.Fatal("SIOCSIFADDR to an address that the link has already succeeded")
	}
	if got, want := err.ToLinux(), errno.Errno(errno.EEXIST); got != want {
		t.Errorf("errno of the refused replacement = %d, want %d (EEXIST)", got, want)
	}
	if got := v4Addrs(s); !slices.Equal(got, before) {
		t.Errorf("addresses after the refused replacement = %v, want %v", got, before)
	}
	if want := []string{"remove 2 10.0.2.15/24", "add 2 10.0.2.15/24"}; !slices.Equal(log.events, want) {
		t.Errorf("events = %v, want %v", log.events, want)
	}
}

// TestSetInterfaceAddrIoctlConcurrentRequestsKeepOneAddress starts two
// SIOCSIFADDR requests at the same time on a link without an IPv4 address. Each
// request reads the address of the link before it changes the link. Without the
// lock on s.linkMu, both requests can read "no address" and both add an
// address. The test repeats the race many times.
func TestSetInterfaceAddrIoctlConcurrentRequestsKeepOneAddress(t *testing.T) {
	const rounds = 300
	for round := range rounds {
		s := ethtoolStack(t, "lo", "veth")
		ctx := context.WithValue(context.Background(), inet.CtxStack, s)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, a := range [][4]byte{{10, 0, 2, 15}, {10, 0, 2, 16}} {
			wg.Add(1)
			go func(a [4]byte) {
				defer wg.Done()
				<-start
				if err := setInterfaceAddrIoctl(ctx, true, siocSetIfAddr, ifreqAddr("veth", linux.AF_INET, a)); err != nil {
					t.Errorf("round %d: SIOCSIFADDR %v: %v", round, a, err)
				}
			}(a)
		}
		close(start)
		wg.Wait()
		got := v4Addrs(s)
		if len(got) != 1 || (got[0] != "10.0.2.15/8" && got[0] != "10.0.2.16/8") {
			t.Fatalf("round %d: addresses = %v, want exactly one of 10.0.2.15/8 and 10.0.2.16/8", round, got)
		}
	}
}

// TestSetInterfaceAddrIoctlNetmaskChangesThePrefix verifies that SIOCSIFNETMASK
// changes the prefix of the IPv4 address, and that the same mask does nothing.
func TestSetInterfaceAddrIoctlNetmaskChangesThePrefix(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	if err := s.AddInterfaceAddr(ctx, vethIdx, v4Addr(10, 0, 2, 15)); err != nil {
		t.Fatal(err)
	}
	log.events = nil
	requireSyserr(t, "SIOCSIFNETMASK 255.255.0.0", setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, ifreqMask("veth", 0xffff0000)), nil)
	if got := v4Addrs(s); !slices.Equal(got, []string{"10.0.2.15/16"}) {
		t.Errorf("addresses = %v, want [10.0.2.15/16]", got)
	}
	if want := []string{"remove 2 10.0.2.15/24", "add 2 10.0.2.15/16"}; !slices.Equal(log.events, want) {
		t.Errorf("events = %v, want %v", log.events, want)
	}
	log.events = nil
	requireSyserr(t, "SIOCSIFNETMASK of the present prefix", setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, ifreqMask("veth", 0xffff0000)), nil)
	if len(log.events) != 0 {
		t.Errorf("events for the present prefix = %v, want none", log.events)
	}
}

// TestSetInterfaceAddrIoctlNetmaskNeedsAnAddressAndContiguousMask verifies that
// SIOCSIFNETMASK gives EADDRNOTAVAIL on a link without an IPv4 address, even for
// a mask with a gap, and that a mask with a gap gives EINVAL on a link with one.
func TestSetInterfaceAddrIoctlNetmaskNeedsAnAddressAndContiguousMask(t *testing.T) {
	s, log, ctx := ifaddrTest(t)
	requireSyserr(t, "SIOCSIFNETMASK without an address",
		setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, ifreqMask("veth", 0xff000000)),
		syserr.ErrAddressNotAvailable)
	requireSyserr(t, "SIOCSIFNETMASK with a gap in the mask and without an address",
		setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, ifreqMask("veth", 0xff00ff00)),
		syserr.ErrAddressNotAvailable)
	if err := s.AddInterfaceAddr(ctx, vethIdx, v4Addr(10, 0, 2, 15)); err != nil {
		t.Fatal(err)
	}
	log.events = nil
	requireSyserr(t, "SIOCSIFNETMASK with a gap in the mask",
		setInterfaceAddrIoctl(ctx, true, siocSetIfNetmask, ifreqMask("veth", 0xff00ff00)),
		syserr.ErrInvalidArgument)
	if got := v4Addrs(s); !slices.Equal(got, []string{"10.0.2.15/24"}) || len(log.events) != 0 {
		t.Errorf("addresses = %v, events = %v after the refused mask, want [10.0.2.15/24] and no event", got, log.events)
	}
}

// TestSetInterfaceAddrIoctlMaskAndClassHelpers verifies the prefix that a mask
// gives, and the class prefix of an address.
func TestSetInterfaceAddrIoctlMaskAndClassHelpers(t *testing.T) {
	for _, tc := range []struct {
		mask   uint32
		prefix uint8
		ok     bool
	}{
		{0x00000000, 0, true},
		{0x80000000, 1, true},
		{0xffffff00, 24, true},
		{0xffffffff, 32, true},
		{0xff00ff00, 0, false},
		{0x00000001, 0, false},
	} {
		if prefix, ok := maskPrefixLen(tc.mask); prefix != tc.prefix || ok != tc.ok {
			t.Errorf("maskPrefixLen(%#x) = %d, %t, want %d, %t", tc.mask, prefix, ok, tc.prefix, tc.ok)
		}
	}
	for _, tc := range []struct {
		addr   []byte
		prefix uint8
		ok     bool
	}{
		{[]byte{10, 0, 0, 1}, 8, true},
		{[]byte{127, 0, 0, 1}, 8, true},
		{[]byte{128, 0, 0, 1}, 16, true},
		{[]byte{191, 255, 0, 1}, 16, true},
		{[]byte{192, 0, 0, 1}, 24, true},
		{[]byte{223, 1, 1, 1}, 24, true},
		{[]byte{224, 0, 0, 1}, 0, false},
		{[]byte{240, 0, 0, 1}, 0, false},
	} {
		if prefix, ok := classPrefixLen(tc.addr); prefix != tc.prefix || ok != tc.ok {
			t.Errorf("classPrefixLen(%v) = %d, %t, want %d, %t", tc.addr, prefix, ok, tc.prefix, tc.ok)
		}
	}
}

// TestSetInterfaceAddrIoctlIsServedOnlyForAndroid verifies that SIOCSIFADDR and
// SIOCSIFNETMASK give ENOTTY on a guest that is not Android, as they did before
// an Android guest served them. The zero task has no kernel, so it is not an
// Android guest. The refused request copies no memory from the task.
func TestSetInterfaceAddrIoctlIsServedOnlyForAndroid(t *testing.T) {
	ctx := context.WithValue(context.Background(), kernel.CtxTask, &kernel.Task{})
	for _, cmd := range []int{siocSetIfAddr, siocSetIfNetmask} {
		var args arch.SyscallArguments
		args[1].Value = uintptr(cmd)
		if _, err := Ioctl(ctx, nil, nil, 0, args); !linuxerr.Equals(linuxerr.ENOTTY, err) {
			t.Errorf("ioctl %#x on a guest that is not Android: err = %v, want ENOTTY", cmd, err)
		}
	}
}
