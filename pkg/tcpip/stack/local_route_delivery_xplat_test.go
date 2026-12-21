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
	"z.gfire.dev/gvx/pkg/tcpip/stack"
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
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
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
		addr tcpip.AddressWithPrefix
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
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 88, 0, 0, 16), NIC: fibLo, RouteAttrs: tcpip.RouteAttrs{Type: tcpip.RouteTypeLocal}})
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 0, 0, 0, 0, 0), NIC: fibLo, RouteAttrs: tcpip.RouteAttrs{Table: ambientTable, Type: tcpip.RouteTypeLocal}})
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
func (l *localDeliveryStack) send(t *testing.T, mark uint32, src, dst tcpip.Address) {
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
		src  tcpip.Address
		dst  tcpip.Address
		want bool
	}{
		{name: "main table prefix", dst: fibAddr(10, 88, 0, 9), want: true},
		{name: "main table prefix, from eth0's address", src: pod, dst: fibAddr(10, 88, 0, 9), want: true},
		{name: "marked, table 100", mark: ambientMark, dst: fibAddr(10, 77, 0, 9), want: true},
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
