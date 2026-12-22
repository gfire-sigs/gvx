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

package stack_test

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// markTarget sets the mark of a packet, as iptables -j MARK --set-mark does.
type markTarget struct{ mark uint32 }

// Action implements stack.Target.Action.
func (m *markTarget) Action(pkt *stack.PacketBuffer, _ stack.Hook, _ *stack.Route, _ stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	pkt.Mark = m.mark
	return stack.RuleAccept, 0
}

// localDeliveryStack is a host with eth0 (10.0.0.2/24, default route via
// 10.0.0.1) and lo, the rule and the table of newAmbientStack, and
//
//	ip route add local 10.88.0.0/16 dev lo
//
// in the main table. A UDP socket listens on 0.0.0.0:9000.
type localDeliveryStack struct {
	s        *stack.Stack
	eth      *channel.Endpoint
	listener tcpip.Endpoint
	received <-chan struct{}
}

func newLocalDeliveryStack(t *testing.T) *localDeliveryStack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})
	t.Cleanup(func() { s.Close() })
	eth := channel.New(8, 1500, "")
	if err := s.CreateNICWithOptions(fibEth0, eth, stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNIC eth0: %v", err)
	}
	if err := s.CreateNICWithOptions(fibLo, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNIC lo: %v", err)
	}
	for _, a := range []struct {
		nic  tcpip.NICID
		addr netip.Prefix
	}{
		{fibEth0, netip.PrefixFrom(fibAddr(10, 0, 0, 2), 24)},
		{fibLo, netip.PrefixFrom(fibAddr(127, 0, 0, 1), 8)},
	} {
		if err := s.AddProtocolAddress(a.nic, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.addr}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress %s: %v", a.addr, err)
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4LoopbackSubnet, NIC: fibLo})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 0, 0, 0, 24), NIC: fibEth0})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), Gateway: fibAddr(10, 0, 0, 1), NIC: fibEth0})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 88, 0, 0, 16), NIC: fibLo, Type: tcpip.RouteTypeLocal})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibLo, Table: ambientTable, Type: tcpip.RouteTypeLocal})
	rule := stack.PolicyRule{Priority: 32764, Action: stack.RuleActionToTable, Table: ambientTable, Mark: ambientMark, MarkMask: ambientMask, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	var wq waiter.Queue
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	t.Cleanup(func() { wq.EventUnregister(&we) })
	listener, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	t.Cleanup(listener.Close)
	if err := listener.Bind(tcpip.FullAddress{Port: 9000}); err != nil {
		t.Fatalf("Bind 0.0.0.0:9000: %s", err)
	}
	return &localDeliveryStack{s: s, eth: eth, listener: listener, received: ch}
}

// send sends a datagram to dst:9000 from a socket with the given mark, bound
// to src unless src is unspecified.
func (l *localDeliveryStack) send(t *testing.T, mark uint32, src, dst netip.Addr) {
	t.Helper()
	ep, err := l.s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer ep.Close()
	ep.SocketOptions().SetMark(mark)
	if src.BitLen() != 0 {
		if err := ep.Bind(tcpip.FullAddress{Addr: src}); err != nil {
			t.Fatalf("Bind %s: %s", src, err)
		}
	}
	to := tcpip.FullAddress{Addr: dst, Port: 9000}
	var r bytes.Reader
	r.Reset([]byte("ping"))
	if _, err := ep.Write(&r, tcpip.WriteOptions{To: &to}); err != nil {
		t.Fatalf("Write to %s with mark %#x: %s", dst, mark, err)
	}
}

// delivered reports whether the listener received a datagram.
func (l *localDeliveryStack) delivered(t *testing.T) bool {
	t.Helper()
	deadline := time.After(time.Second)
	for {
		var buf bytes.Buffer
		_, err := l.listener.Read(&buf, tcpip.ReadOptions{})
		if _, ok := err.(*tcpip.ErrWouldBlock); ok {
			select {
			case <-l.received:
				continue
			case <-deadline:
				return false
			}
		}
		if err != nil {
			t.Fatalf("Read: %s", err)
		}
		return true
	}
}

// A local route in the main table makes this host accept a whole prefix
// ("AnyIP"), and a local route in a table that a fwmark rule selects
// delivers the marked packets of any destination here, as Istio ambient
// relies on to return the replies of a pod to ztunnel.
func TestLocalRouteDeliversToThisHost(t *testing.T) {
	pod := fibAddr(10, 0, 0, 2)
	for _, tc := range []struct {
		name string
		mark uint32
		src  netip.Addr
		dst  netip.Addr
		want bool
	}{
		{name: "main table prefix", dst: fibAddr(10, 88, 0, 9), want: true},
		{name: "main table prefix, from eth0's address", src: pod, dst: fibAddr(10, 88, 0, 9), want: true},
		{name: "marked, table 100", mark: ambientMark, dst: fibAddr(10, 77, 0, 9), want: true},
		{name: "marked, table 100, from eth0's address", mark: ambientMark, src: pod, dst: fibAddr(10, 77, 0, 9), want: true},
		{name: "unmarked goes out eth0", src: pod, dst: fibAddr(10, 77, 0, 9), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLocalDeliveryStack(t)
			l.send(t, tc.mark, tc.src, tc.dst)
			if got := l.delivered(t); got != tc.want {
				t.Errorf("datagram to %s with mark %#x delivered = %t, want %t", tc.dst, tc.mark, got, tc.want)
			}
			if sentOut := l.eth.Drain() != 0; sentOut == tc.want {
				t.Errorf("datagram to %s with mark %#x sent out of eth0 = %t, want %t", tc.dst, tc.mark, sentOut, !tc.want)
			}
		})
	}
}

// A packet whose mark mangle OUTPUT sets is routed again with the mark, as
// ip_route_me_harder() does, so a fwmark rule can still select the local
// route.
func TestMarkSetInOutputReroutesThePacket(t *testing.T) {
	l := newLocalDeliveryStack(t)
	ipt := l.s.IPTables()
	table := ipt.GetTable(stack.MangleID, false /* ipv6 */)
	table.Rules[table.BuiltinChains[stack.Output]].Target = &markTarget{mark: ambientMark}
	ipt.ForceReplaceTable(stack.MangleID, table, false /* ipv6 */)

	dst := fibAddr(10, 77, 0, 9)
	l.send(t, 0, fibAddr(10, 0, 0, 2), dst)
	if !l.delivered(t) {
		t.Errorf("datagram to %s that mangle OUTPUT marked was not delivered here", dst)
	}
	if n := l.eth.Drain(); n != 0 {
		t.Errorf("%d packets went out of eth0, want 0", n)
	}
}

// The reply to a packet that came in on lo is routed by the table, not
// pinned to lo, as Linux leaves the output interface of an unbound socket's
// reply unset (inet_request_bound_dev_if). In Istio ambient, the app's reply
// to ztunnel goes out of eth0 until mangle OUTPUT restores its mark.
func TestReplyToLoopedPacketIsNotPinnedToLo(t *testing.T) {
	l := newLocalDeliveryStack(t)
	pod, client := fibAddr(10, 0, 0, 2), fibAddr(10, 77, 0, 9)
	r, err := l.s.FindRouteFlow(stack.RouteFlow{}, fibLo, pod, client, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow from NIC %d (lo): %s", fibLo, err)
	}
	defer r.Release()
	if r.NICID() != fibEth0 || r.LocalAddress() != pod {
		t.Errorf("route = NIC %d from %s, want NIC %d (eth0) from %s", r.NICID(), r.LocalAddress(), fibEth0, pod)
	}
}

// SO_BINDTODEVICE("lo") must never escape through eth0, even when forwarding is
// enabled on eth0, while SO_BINDTODEVICE("eth0") must ignore a dev lo local
// route and still permit weak-host source addresses on eth0 itself.
func TestBindToDeviceEnforcesNICBoundary(t *testing.T) {
	l := newLocalDeliveryStack(t)
	if err := l.s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %s", err)
	}
	pod := fibAddr(10, 0, 0, 2)
	offHost := fibAddr(10, 77, 0, 9)
	localPrefixDst := fibAddr(10, 88, 0, 9)

	t.Run("FindRouteFlow BoundToDevice lo rejects off-host destination", func(t *testing.T) {
		r, err := l.s.FindRouteFlow(stack.RouteFlow{BoundToDevice: true}, fibLo, pod, offHost, ipv4.ProtocolNumber, false)
		if err == nil {
			r.Release()
			t.Fatalf("BoundToDevice(lo) unexpectedly routed to NIC %d", r.NICID())
		}
	})

	t.Run("FindRouteFlow BoundToDevice eth0 skips dev lo local route", func(t *testing.T) {
		r, err := l.s.FindRouteFlow(stack.RouteFlow{BoundToDevice: true}, fibEth0, pod, localPrefixDst, ipv4.ProtocolNumber, false)
		if err != nil {
			t.Fatalf("BoundToDevice(eth0) to %s failed: %s", localPrefixDst, err)
		}
		defer r.Release()
		if r.NICID() != fibEth0 {
			t.Errorf("BoundToDevice(eth0) selected NIC %d, want %d (eth0)", r.NICID(), fibEth0)
		}
	})

	t.Run("FindRouteFlow BoundToDevice eth0 allows sameNIC weak-host source", func(t *testing.T) {
		loIP := fibAddr(127, 0, 0, 1)
		r, err := l.s.FindRouteFlow(stack.RouteFlow{BoundToDevice: true}, fibEth0, loIP, offHost, ipv4.ProtocolNumber, false)
		if err != nil {
			t.Fatalf("BoundToDevice(eth0) with source %s failed: %s", loIP, err)
		}
		defer r.Release()
		if r.NICID() != fibEth0 || r.LocalAddress() != loIP {
			t.Errorf("route = NIC %d from %s, want NIC %d (eth0) from %s", r.NICID(), r.LocalAddress(), fibEth0, loIP)
		}
	})

	t.Run("TCP and UDP sockets bound to lo cannot reach off-host via eth0", func(t *testing.T) {
		dst := tcpip.FullAddress{Addr: offHost, Port: 9000}

		tcpEP, err := l.s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(TCP): %s", err)
		}
		defer tcpEP.Close()
		if err := tcpEP.SocketOptions().SetBindToDevice(int32(fibLo)); err != nil {
			t.Fatalf("TCP SetBindToDevice(lo): %s", err)
		}
		if err := tcpEP.Connect(dst); err == nil {
			t.Fatalf("TCP Connect with SO_BINDTODEVICE(lo) to %s unexpectedly succeeded", offHost)
		}

		udpEP, err := l.s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(UDP): %s", err)
		}
		defer udpEP.Close()
		if err := udpEP.SocketOptions().SetBindToDevice(int32(fibLo)); err != nil {
			t.Fatalf("UDP SetBindToDevice(lo): %s", err)
		}
		if err := udpEP.Connect(dst); err == nil {
			t.Fatalf("UDP Connect with SO_BINDTODEVICE(lo) to %s unexpectedly succeeded", offHost)
		}
		var payload bytes.Reader
		payload.Reset([]byte("blocked"))
		if _, err := udpEP.Write(&payload, tcpip.WriteOptions{To: &dst}); err == nil {
			t.Fatalf("UDP Write with SO_BINDTODEVICE(lo) to %s unexpectedly succeeded", offHost)
		}
		if n := l.eth.Drain(); n != 0 {
			t.Errorf("%d packets escaped via eth0 from SO_BINDTODEVICE(lo) sockets, want 0", n)
		}
	})
}

func newLocalDeliveryV6Stack(t *testing.T, podV6 netip.Addr) *localDeliveryStack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		HandleLocal:        true,
	})
	t.Cleanup(s.Close)
	eth := channel.New(8, 1500, "")
	if err := s.CreateNICWithOptions(fibEth0, eth, stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("CreateNIC eth0: %v", err)
	}
	if err := s.CreateNICWithOptions(fibLo, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNIC lo: %v", err)
	}
	for _, a := range []struct {
		nic  tcpip.NICID
		addr netip.Prefix
	}{
		{fibEth0, netip.PrefixFrom(podV6, 64)},
		{fibLo, netip.PrefixFrom(header.IPv6Loopback, 128)},
	} {
		if err := s.AddProtocolAddress(a.nic, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: a.addr}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress %s: %v", a.addr, err)
		}
	}
	s.AddRoute(tcpip.Route{Destination: netip.PrefixFrom(header.IPv6Loopback, 128), NIC: fibLo})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, Gateway: netip.MustParseAddr("fd00:1::1"), NIC: fibEth0})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: fibLo, Table: ambientTable, Type: tcpip.RouteTypeLocal})
	rule := stack.PolicyRule{Priority: 32764, Action: stack.RuleActionToTable, Table: ambientTable, Mark: ambientMark, MarkMask: ambientMask, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv6.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule v6: %v", err)
	}

	var wq waiter.Queue
	we, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	wq.EventRegister(&we)
	t.Cleanup(func() { wq.EventUnregister(&we) })
	ln, err := s.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint listener: %s", err)
	}
	t.Cleanup(ln.Close)
	if err := ln.Bind(tcpip.FullAddress{Port: 9000}); err != nil {
		t.Fatalf("Bind [::]:9000: %s", err)
	}
	return &localDeliveryStack{s: s, eth: eth, listener: ln, received: ch}
}

func TestLocalRouteIPv6DeliveryAndMarkReroute(t *testing.T) {
	podV6 := netip.MustParseAddr("fd00:1::2")
	dstV6 := netip.MustParseAddr("fd00:99::9")
	l := newLocalDeliveryV6Stack(t, podV6)

	// Case 1: marked packet from bound IPv6 pod address loops back and delivers locally.
	ep, err := l.s.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint sender: %s", err)
	}
	defer ep.Close()
	ep.SocketOptions().SetMark(ambientMark)
	if err := ep.Bind(tcpip.FullAddress{Addr: podV6}); err != nil {
		t.Fatalf("Bind %s: %s", podV6, err)
	}
	to := tcpip.FullAddress{Addr: dstV6, Port: 9000}
	var r bytes.Reader
	r.Reset([]byte("ping-v6"))
	if _, err := ep.Write(&r, tcpip.WriteOptions{To: &to}); err != nil {
		t.Fatalf("Write marked v6: %s", err)
	}
	if !l.delivered(t) {
		t.Fatalf("marked IPv6 datagram from %s to %s was not delivered locally", podV6, dstV6)
	}
	if n := l.eth.Drain(); n != 0 {
		t.Errorf("%d marked IPv6 packets escaped eth0, want 0", n)
	}

	// Case 2: mangle OUTPUT sets mark on unmarked IPv6 packet and reroutes locally.
	ipt := l.s.IPTables()
	table := ipt.GetTable(stack.MangleID, true /* ipv6 */)
	table.Rules[table.BuiltinChains[stack.Output]].Target = &markTarget{mark: ambientMark}
	ipt.ForceReplaceTable(stack.MangleID, table, true /* ipv6 */)

	ep.SocketOptions().SetMark(0)
	r.Reset([]byte("mangle-v6"))
	if _, err := ep.Write(&r, tcpip.WriteOptions{To: &to}); err != nil {
		t.Fatalf("Write mangle v6: %s", err)
	}
	if !l.delivered(t) {
		t.Fatalf("mangle-marked IPv6 datagram to %s was not delivered locally", dstV6)
	}
	if n := l.eth.Drain(); n != 0 {
		t.Errorf("%d mangle-marked IPv6 packets escaped eth0, want 0", n)
	}
}

func TestMangleOutputFwmarkReroutesToSecondNICWithoutForwarding(t *testing.T) {
	const (
		fibEth1  tcpip.NICID = 3
		altTable uint32      = 200
		altMark  uint32      = 0x200
		altMask  uint32      = 0xfff
	)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		HandleLocal:        true,
	})
	defer s.Close()

	eth0 := channel.New(8, 1500, "")
	eth1 := channel.New(8, 1500, "")
	for _, n := range []struct {
		id   tcpip.NICID
		name string
		ep   stack.LinkEndpoint
		addr netip.Prefix
	}{
		{fibEth0, "eth0", eth0, netip.MustParsePrefix("10.0.0.2/24")},
		{fibEth1, "eth1", eth1, netip.MustParsePrefix("10.1.0.2/24")},
	} {
		if err := s.CreateNICWithOptions(n.id, n.ep, stack.NICOptions{Name: n.name}); err != nil {
			t.Fatalf("CreateNIC %s: %v", n.name, err)
		}
		if err := s.AddProtocolAddress(n.id, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: n.addr}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress %s: %v", n.name, err)
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: netip.MustParseAddr("10.0.0.1"), NIC: fibEth0})
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, Gateway: netip.MustParseAddr("10.1.0.1"), NIC: fibEth1, Table: altTable})
	rule := stack.PolicyRule{Priority: 32764, Action: stack.RuleActionToTable, Table: altTable, Mark: altMark, MarkMask: altMask, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	ipt := s.IPTables()
	table := ipt.GetTable(stack.MangleID, false /* ipv6 */)
	table.Rules[table.BuiltinChains[stack.Output]].Target = &markTarget{mark: altMark}
	ipt.ForceReplaceTable(stack.MangleID, table, false /* ipv6 */)

	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer ep.Close()
	to := tcpip.FullAddress{Addr: netip.MustParseAddr("198.51.100.7"), Port: 9000}
	var r bytes.Reader
	r.Reset([]byte("reroute-eth1"))
	if _, err := ep.Write(&r, tcpip.WriteOptions{To: &to}); err != nil {
		t.Fatalf("Write: %s", err)
	}
	if eth1.Drain() != 1 || eth0.Drain() != 0 {
		t.Fatalf("expected packet rerouted to eth1 with forwarding disabled")
	}
}
