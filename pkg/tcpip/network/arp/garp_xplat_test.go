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

package arp_test

import (
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const testNICID tcpip.NICID = 1

var (
	hostIP          = netip.MustParseAddr("10.9.0.1")
	peerIP          = netip.MustParseAddr("10.9.0.2")
	otherIP         = netip.MustParseAddr("10.9.0.99")
	subnetBroadcast = netip.MustParseAddr("10.9.0.255")
	hostMAC         = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	oldMAC          = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0a")
	newMAC          = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	staticMAC       = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x55")
)

type garpTestEnv struct {
	s     *stack.Stack
	ep    *channel.Endpoint
	clock *faketime.ManualClock
}

func newGARPTestEnv(t *testing.T) *garpTestEnv {
	t.Helper()
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocolWithOptions(arp.Options{
				DADConfigs: stack.DADConfigurations{
					DupAddrDetectTransmits: 1,
					RetransmitTimer:        time.Second,
				},
			}),
		},
		Clock: clock,
	})
	t.Cleanup(s.Close)

	ep := channel.New(16, 1500, hostMAC)
	ep.LinkEPCapabilities = stack.CapabilityResolutionRequired
	if err := s.CreateNIC(testNICID, ep); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(hostIP, 24),
	}
	if err := s.AddProtocolAddress(testNICID, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	return &garpTestEnv{s: s, ep: ep, clock: clock}
}

func (e *garpTestEnv) drainOutbound() int {
	n := 0
	for {
		pkt := e.ep.Read()
		if pkt == nil {
			return n
		}
		pkt.DecRef()
		n++
	}
}

func (e *garpTestEnv) injectARP(op header.ARPOp, spa, tpa netip.Addr, sha, tha tcpip.LinkAddress, pktType tcpip.PacketType) {
	buf := make([]byte, header.ARPSize)
	h := header.ARP(buf)
	h.SetIPv4OverEthernet()
	h.SetOp(op)
	copy(h.HardwareAddressSender(), sha)
	copy(h.ProtocolAddressSender(), spa.AsSlice())
	copy(h.HardwareAddressTarget(), tha)
	copy(h.ProtocolAddressTarget(), tpa.AsSlice())

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
	pkt.PktType = pktType
	e.ep.InjectInbound(arp.ProtocolNumber, pkt)
	pkt.DecRef()
}

func arpOpName(op header.ARPOp) string {
	switch op {
	case header.ARPRequest:
		return "request"
	case header.ARPReply:
		return "reply"
	default:
		return "unknown"
	}
}

func (e *garpTestEnv) seedReachableNeighbor(t *testing.T, addr netip.Addr, mac tcpip.LinkAddress) {
	t.Helper()
	// Start resolution (Incomplete), flush its immediate multicast probe, then
	// complete via solicited unicast ARP reply to reach Reachable.
	resCh := make(chan stack.LinkResolutionResult, 1)
	err := e.s.GetLinkAddress(testNICID, addr, hostIP, ipv4.ProtocolNumber, func(r stack.LinkResolutionResult) {
		resCh <- r
	})
	if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Fatalf("GetLinkAddress(%s) = %v, want ErrWouldBlock", addr, err)
	}
	e.clock.RunImmediatelyScheduledJobs()
	e.drainOutbound()

	e.injectARP(header.ARPReply, addr, hostIP, mac, hostMAC, tcpip.PacketHost)
	res := <-resCh
	if res.Err != nil {
		t.Fatalf("GetLinkAddress(%s) callback err = %v", addr, res.Err)
	}

	got := e.mustFindNeighbor(t, addr)
	if got.LinkAddr != mac || got.State != stack.Reachable {
		t.Fatalf("seeded neighbor %s = (%s, %s), want (%s, Reachable)", addr, got.LinkAddr, got.State, mac)
	}
}

func (e *garpTestEnv) seedStaleNeighbor(t *testing.T, addr netip.Addr, mac tcpip.LinkAddress) {
	t.Helper()
	e.seedReachableNeighbor(t, addr, mac)
	// Advance past max ReachableTime (default 30s * 1.5 = 45s) -> Stale.
	e.clock.Advance(60 * time.Second)
	got := e.mustFindNeighbor(t, addr)
	if got.State != stack.Stale {
		t.Fatalf("neighbor %s state = %s, want Stale", addr, got.State)
	}
}

func (e *garpTestEnv) seedDelayNeighbor(t *testing.T, addr netip.Addr, mac tcpip.LinkAddress) {
	t.Helper()
	e.seedStaleNeighbor(t, addr, mac)
	if err := e.s.GetLinkAddress(testNICID, addr, hostIP, ipv4.ProtocolNumber, nil); err != nil {
		t.Fatalf("GetLinkAddress(%s) on Stale = %v, want nil", addr, err)
	}
	got := e.mustFindNeighbor(t, addr)
	if got.State != stack.Delay {
		t.Fatalf("neighbor %s state = %s, want Delay", addr, got.State)
	}
}

func (e *garpTestEnv) seedProbeNeighbor(t *testing.T, addr netip.Addr, mac tcpip.LinkAddress) {
	t.Helper()
	e.seedDelayNeighbor(t, addr, mac)
	// Advance past DelayFirstProbeTime (default 5s) -> Probe.
	e.clock.Advance(6 * time.Second)
	e.drainOutbound()
	got := e.mustFindNeighbor(t, addr)
	if got.State != stack.Probe {
		t.Fatalf("neighbor %s state = %s, want Probe", addr, got.State)
	}
}

func (e *garpTestEnv) seedUnreachableNeighbor(t *testing.T, addr netip.Addr, mac tcpip.LinkAddress) {
	t.Helper()
	e.seedProbeNeighbor(t, addr, mac)
	// Exhaust MaxUnicastProbes (default 3 * 1s) -> Unreachable (NUD_FAILED).
	e.clock.Advance(10 * time.Second)
	e.drainOutbound()
	got := e.mustFindNeighbor(t, addr)
	if got.State != stack.Unreachable || got.LinkAddr != mac {
		t.Fatalf("neighbor %s = (%s, %s), want (%s, Unreachable)", addr, got.LinkAddr, got.State, mac)
	}
}

func (e *garpTestEnv) findNeighbor(t *testing.T, addr netip.Addr) (stack.NeighborEntry, bool) {
	t.Helper()
	entry, ok, err := e.s.NeighborLookup(testNICID, ipv4.ProtocolNumber, addr)
	if err != nil {
		t.Fatalf("NeighborLookup(%s): %s", addr, err)
	}
	return entry, ok
}

func (e *garpTestEnv) mustFindNeighbor(t *testing.T, addr netip.Addr) stack.NeighborEntry {
	t.Helper()
	entry, ok := e.findNeighbor(t, addr)
	if !ok {
		t.Fatalf("neighbor %s missing", addr)
	}
	return entry
}

type garpKind struct {
	name    string
	op      header.ARPOp
	tha     tcpip.LinkAddress
	pktType tcpip.PacketType
}

var garpKinds = []garpKind{
	{name: "garp_request_broadcast", op: header.ARPRequest, tha: tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), pktType: tcpip.PacketBroadcast},
	{name: "garp_request_unicast", op: header.ARPRequest, tha: hostMAC, pktType: tcpip.PacketHost},
	{name: "garp_reply_broadcast", op: header.ARPReply, tha: header.EthernetBroadcastAddress, pktType: tcpip.PacketBroadcast},
	{name: "garp_reply_unicast", op: header.ARPReply, tha: hostMAC, pktType: tcpip.PacketHost},
}

func TestGratuitousARPUpdatesAllDynamicNUDStates(t *testing.T) {
	for _, kind := range garpKinds {
		t.Run(kind.name+"/Reachable", func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedReachableNeighbor(t, peerIP, oldMAC)

			env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)

			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
			}
			if n := env.drainOutbound(); n != 0 {
				t.Fatalf("unexpected %d outbound ARP packets", n)
			}
		})

		t.Run(kind.name+"/Incomplete", func(t *testing.T) {
			env := newGARPTestEnv(t)
			resCh := make(chan stack.LinkResolutionResult, 1)
			err := env.s.GetLinkAddress(testNICID, peerIP, hostIP, ipv4.ProtocolNumber, func(r stack.LinkResolutionResult) {
				resCh <- r
			})
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("GetLinkAddress = %v, want ErrWouldBlock", err)
			}
			env.clock.RunImmediatelyScheduledJobs()
			env.drainOutbound()

			env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)
			res := <-resCh
			if res.Err != nil {
				t.Fatalf("callback err = %v, want nil", res.Err)
			}
			if res.LinkAddress != newMAC {
				t.Fatalf("callback LinkAddress = %s, want %s", res.LinkAddress, newMAC)
			}
			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
			}
			// Multicast probes must be cancelled.
			env.clock.Advance(10 * time.Second)
			if n := env.drainOutbound(); n != 0 {
				t.Fatalf("unexpected %d probe packets after GARP resolved Incomplete", n)
			}
		})

		t.Run(kind.name+"/Stale_refreshes_UpdatedAt", func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedStaleNeighbor(t, peerIP, oldMAC)
			before := env.mustFindNeighbor(t, peerIP).UpdatedAt

			env.clock.Advance(10 * time.Second)
			env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)

			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
			}
			if !got.UpdatedAt.After(before) {
				t.Fatalf("UpdatedAt = %v did not advance past %v on Stale GARP update", got.UpdatedAt, before)
			}
		})

		t.Run(kind.name+"/Delay_cancels_timer", func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedDelayNeighbor(t, peerIP, oldMAC)

			env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)

			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
			}
			// Advancing past DelayFirstProbeTime must not transition to Probe.
			env.clock.Advance(15 * time.Second)
			if n := env.drainOutbound(); n != 0 {
				t.Fatalf("unexpected %d probe packets after GARP cancelled Delay timer", n)
			}
			if got := env.mustFindNeighbor(t, peerIP); got.State != stack.Stale {
				t.Fatalf("state = %s after Delay timer window, want Stale", got.State)
			}
		})

		t.Run(kind.name+"/Probe_stops_retransmits", func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedProbeNeighbor(t, peerIP, oldMAC)

			env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)

			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
			}
			env.clock.Advance(15 * time.Second)
			if n := env.drainOutbound(); n != 0 {
				t.Fatalf("unexpected %d unicast probe packets after GARP moved Probe to Stale", n)
			}
		})

		t.Run(kind.name+"/Unreachable_recovers_to_Stale", func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedUnreachableNeighbor(t, peerIP, oldMAC)

			env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)

			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
			}
		})
	}
}

func TestGratuitousARPDoesNotCreateUnknownNeighborOrPolluteStats(t *testing.T) {
	env := newGARPTestEnv(t)

	beforeDropped := env.s.Stats().NICs.Neighbor.DroppedConfirmationForNoninitiatedNeighbor.Value()
	env.injectARP(header.ARPRequest, peerIP, peerIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)
	if _, ok := env.findNeighbor(t, peerIP); ok {
		t.Fatalf("gratuitous ARP request created entry for unknown neighbor %s", peerIP)
	}
	afterReqDropped := env.s.Stats().NICs.Neighbor.DroppedConfirmationForNoninitiatedNeighbor.Value()
	if afterReqDropped != beforeDropped {
		t.Fatalf("DroppedConfirmationForNoninitiatedNeighbor = %d after unknown GARP request, want %d", afterReqDropped, beforeDropped)
	}

	env.injectARP(header.ARPReply, peerIP, peerIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)
	if _, ok := env.findNeighbor(t, peerIP); ok {
		t.Fatalf("gratuitous ARP reply created entry for unknown neighbor %s", peerIP)
	}
}

func TestGratuitousARPPreservesStaticNeighbor(t *testing.T) {
	env := newGARPTestEnv(t)
	if err := env.s.AddStaticNeighbor(testNICID, ipv4.ProtocolNumber, peerIP, staticMAC); err != nil {
		t.Fatalf("AddStaticNeighbor: %s", err)
	}

	for _, kind := range garpKinds {
		env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)
	}

	got := env.mustFindNeighbor(t, peerIP)
	if got.LinkAddr != staticMAC || got.State != stack.Static {
		t.Fatalf("static neighbor %s = (%s, %s), want (%s, Static)", peerIP, got.LinkAddr, got.State, staticMAC)
	}
}

func TestGratuitousARPSameMACDoesNotPromoteOrDemote(t *testing.T) {
	t.Run("reachable_not_demoted", func(t *testing.T) {
		env := newGARPTestEnv(t)
		env.seedReachableNeighbor(t, peerIP, oldMAC)
		for _, kind := range garpKinds {
			env.injectARP(kind.op, peerIP, peerIP, oldMAC, kind.tha, kind.pktType)
		}
		got := env.mustFindNeighbor(t, peerIP)
		if got.LinkAddr != oldMAC || got.State != stack.Reachable {
			t.Fatalf("neighbor %s = (%s, %s), want (%s, Reachable)", peerIP, got.LinkAddr, got.State, oldMAC)
		}
	})

	t.Run("stale_not_promoted", func(t *testing.T) {
		env := newGARPTestEnv(t)
		env.seedStaleNeighbor(t, peerIP, oldMAC)
		for _, kind := range garpKinds {
			env.injectARP(kind.op, peerIP, peerIP, oldMAC, kind.tha, kind.pktType)
		}
		got := env.mustFindNeighbor(t, peerIP)
		if got.LinkAddr != oldMAC || got.State != stack.Stale {
			t.Fatalf("neighbor %s = (%s, %s), want (%s, Stale)", peerIP, got.LinkAddr, got.State, oldMAC)
		}
	})
}

func TestGratuitousARPWithProxyARPDoesNotReplyOrCreateEntry(t *testing.T) {
	env := newGARPTestEnv(t)
	const otherNIC tcpip.NICID = 2
	otherEP := channel.New(8, 1500, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02"))
	if err := env.s.CreateNIC(otherNIC, otherEP); err != nil {
		t.Fatalf("CreateNIC(other): %s", err)
	}
	// Route peerIP out otherNIC and enable forwarding + proxy_arp on testNICID.
	env.s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: otherNIC},
	})
	if _, err := env.s.SetNICForwarding(testNICID, ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetNICForwarding: %s", err)
	}
	env.s.SetProxyARPPolicy(func(id tcpip.NICID) bool { return id == testNICID })

	// 1. Unknown peer GARP must neither create an entry nor emit a proxy reply.
	env.injectARP(header.ARPRequest, peerIP, peerIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)
	if _, ok := env.findNeighbor(t, peerIP); ok {
		t.Fatalf("proxy-ARP NIC created neighbor entry for unknown GARP sender %s", peerIP)
	}
	if n := env.drainOutbound(); n != 0 {
		t.Fatalf("proxy-ARP NIC transmitted %d bogus ARP replies for GARP request", n)
	}

	// 2. Existing neighbor GARP must update cached MAC without emitting a proxy reply.
	env.seedReachableNeighbor(t, peerIP, oldMAC)
	env.injectARP(header.ARPRequest, peerIP, peerIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)
	got := env.mustFindNeighbor(t, peerIP)
	if got.LinkAddr != newMAC || got.State != stack.Stale {
		t.Fatalf("neighbor = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
	}
	if n := env.drainOutbound(); n != 0 {
		t.Fatalf("proxy-ARP NIC transmitted %d bogus ARP replies for existing-neighbor GARP", n)
	}
}

func TestDropGratuitousARPPolicyDropsGARPOnly(t *testing.T) {
	env := newGARPTestEnv(t)
	env.seedReachableNeighbor(t, peerIP, oldMAC)
	env.s.SetDropGratuitousARPPolicy(func(id tcpip.NICID) bool { return id == testNICID })

	for _, kind := range garpKinds {
		env.injectARP(kind.op, peerIP, peerIP, newMAC, kind.tha, kind.pktType)
	}

	got := env.mustFindNeighbor(t, peerIP)
	if got.LinkAddr != oldMAC || got.State != stack.Reachable {
		t.Fatalf("neighbor = (%s, %s) with drop_gratuitous_arp=1, want (%s, Reachable)", got.LinkAddr, got.State, oldMAC)
	}

	// Regular non-gratuitous unicast reply still resolves an Incomplete entry.
	resCh := make(chan stack.LinkResolutionResult, 1)
	err := env.s.GetLinkAddress(testNICID, otherIP, hostIP, ipv4.ProtocolNumber, func(r stack.LinkResolutionResult) {
		resCh <- r
	})
	if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Fatalf("GetLinkAddress(%s) = %v, want ErrWouldBlock", otherIP, err)
	}
	env.clock.RunImmediatelyScheduledJobs()
	env.drainOutbound()

	env.injectARP(header.ARPReply, otherIP, hostIP, newMAC, hostMAC, tcpip.PacketHost)
	if res := <-resCh; res.Err != nil {
		t.Fatalf("GetLinkAddress(%s) callback err = %v", otherIP, res.Err)
	}
	gotOther := env.mustFindNeighbor(t, otherIP)
	if gotOther.LinkAddr != newMAC || gotOther.State != stack.Reachable {
		t.Fatalf("regular reply neighbor = (%s, %s), want (%s, Reachable)", gotOther.LinkAddr, gotOther.State, newMAC)
	}

	// Clearing policies with nil must not panic and must resume GARP updates.
	env.s.SetDropGratuitousARPPolicy(nil)
	env.s.SetProxyARPPolicy(nil)
	env.injectARP(header.ARPRequest, peerIP, peerIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)
	got = env.mustFindNeighbor(t, peerIP)
	if got.LinkAddr != newMAC || got.State != stack.Stale {
		t.Fatalf("neighbor after clearing drop policy = (%s, %s), want (%s, Stale)", got.LinkAddr, got.State, newMAC)
	}
}

func TestLocalIPConflictGARPDefendsAddressWithoutPoisoningNeighbor(t *testing.T) {
	t.Run("drop_garp_0_defends_without_neighbor_entry", func(t *testing.T) {
		env := newGARPTestEnv(t)
		env.injectARP(header.ARPRequest, hostIP, hostIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)
		pkt := env.ep.Read()
		if pkt == nil {
			t.Fatalf("expected ARP reply defending local IP %s", hostIP)
		}
		defer pkt.DecRef()
		h := header.ARP(pkt.NetworkHeader().Slice())
		if h.Op() != header.ARPReply || tcpip.LinkAddress(h.HardwareAddressSender()) != hostMAC {
			t.Fatalf("reply = (op=%d, sha=%s), want (ARPReply, %s)", h.Op(), tcpip.LinkAddress(h.HardwareAddressSender()), hostMAC)
		}
		if got, ok := env.findNeighbor(t, hostIP); ok {
			t.Fatalf("local-IP GARP poisoned neighbor cache with %+v", got)
		}
	})

	t.Run("drop_garp_1_drops_local_ip_garp", func(t *testing.T) {
		env := newGARPTestEnv(t)
		env.s.SetDropGratuitousARPPolicy(func(id tcpip.NICID) bool { return id == testNICID })
		env.injectARP(header.ARPRequest, hostIP, hostIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)
		if n := env.drainOutbound(); n != 0 {
			t.Fatalf("drop_gratuitous_arp=1 sent %d ARP replies for local-IP GARP", n)
		}
		if got, ok := env.findNeighbor(t, hostIP); ok {
			t.Fatalf("drop_gratuitous_arp=1 created neighbor entry %+v", got)
		}
	})
}

func TestGratuitousARPPointToPointAndHostSubnets(t *testing.T) {
	for _, tc := range []struct {
		name     string
		local    netip.Prefix
		peer     netip.Addr
	}{
		{"rfc3021_slash31", netip.MustParsePrefix("10.9.1.0/31"), netip.MustParseAddr("10.9.1.1")},
		{"host_route_slash32", netip.MustParsePrefix("10.9.2.1/32"), netip.MustParseAddr("10.9.2.2")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := faketime.NewManualClock()
			s := stack.New(stack.Options{
				NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
				Clock:            clock,
			})
			t.Cleanup(s.Close)
			ep := channel.New(16, 1500, hostMAC)
			ep.LinkEPCapabilities = stack.CapabilityResolutionRequired
			if err := s.CreateNIC(testNICID, ep); err != nil {
				t.Fatalf("CreateNIC: %s", err)
			}
			pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tc.local}
			if err := s.AddProtocolAddress(testNICID, pa, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %s", err)
			}
			env := &garpTestEnv{s: s, ep: ep, clock: clock}
			resCh := make(chan stack.LinkResolutionResult, 1)
			err := s.GetLinkAddress(testNICID, tc.peer, tc.local.Addr(), ipv4.ProtocolNumber, func(r stack.LinkResolutionResult) {
				resCh <- r
			})
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("GetLinkAddress = %v, want ErrWouldBlock", err)
			}
			clock.RunImmediatelyScheduledJobs()
			env.drainOutbound()
			env.injectARP(header.ARPReply, tc.peer, tc.local.Addr(), oldMAC, hostMAC, tcpip.PacketHost)
			<-resCh

			env.injectARP(header.ARPRequest, tc.peer, tc.peer, newMAC, "\x00\x00\x00\x00\x00\x00", tcpip.PacketBroadcast)
			got := env.mustFindNeighbor(t, tc.peer)
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("%s neighbor = (%s, %s), want (%s, Stale)", tc.name, got.LinkAddr, got.State, newMAC)
			}
		})
	}
}

func TestNonGratuitousBroadcastAndMulticastRepliesKeepOverrideFalse(t *testing.T) {
	cases := []struct {
		name      string
		op        header.ARPOp
		spa, tpa  netip.Addr
		pktType   tcpip.PacketType
		wantState stack.NeighborState
	}{
		{
			name:      "unicast_spa_ne_tpa",
			op:        header.ARPReply,
			spa:       peerIP,
			tpa:       hostIP,
			pktType:   tcpip.PacketHost,
			wantState: stack.Stale,
		},
		{
			name:      "broadcast_spa_ne_tpa",
			op:        header.ARPReply,
			spa:       peerIP,
			tpa:       hostIP,
			pktType:   tcpip.PacketBroadcast,
			wantState: stack.Stale,
		},
		{
			name:      "multicast_garp_reply_ignored",
			op:        header.ARPReply,
			spa:       peerIP,
			tpa:       peerIP,
			pktType:   tcpip.PacketMulticast,
			wantState: stack.Reachable,
		},
		{
			name:      "multicast_garp_request_ignored",
			op:        header.ARPRequest,
			spa:       peerIP,
			tpa:       peerIP,
			pktType:   tcpip.PacketMulticast,
			wantState: stack.Reachable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedReachableNeighbor(t, peerIP, oldMAC)

			env.injectARP(tc.op, tc.spa, tc.tpa, newMAC, header.EthernetBroadcastAddress, tc.pktType)

			got := env.mustFindNeighbor(t, peerIP)
			if got.LinkAddr != oldMAC || got.State != tc.wantState {
				t.Fatalf("neighbor = (%s, %s), want (%s, %s)", got.LinkAddr, got.State, oldMAC, tc.wantState)
			}
		})
	}
}

func TestGratuitousARPRejectsInvalidSenderAddressOrMAC(t *testing.T) {
	badMACs := []struct {
		name string
		mac  tcpip.LinkAddress
	}{
		{"zero_mac", tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00")},
		{"broadcast_mac", header.EthernetBroadcastAddress},
		{"multicast_mac", tcpip.LinkAddress("\x01\x00\x5e\x00\x00\x01")},
	}
	for _, bm := range badMACs {
		for _, op := range []header.ARPOp{header.ARPRequest, header.ARPReply} {
			t.Run(bm.name+"_op_"+arpOpName(op), func(t *testing.T) {
				env := newGARPTestEnv(t)
				env.seedReachableNeighbor(t, peerIP, oldMAC)

				env.injectARP(op, peerIP, peerIP, bm.mac, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

				got := env.mustFindNeighbor(t, peerIP)
				if got.LinkAddr != oldMAC || got.State != stack.Reachable {
					t.Fatalf("neighbor corrupted to (%s, %s), want (%s, Reachable)", got.LinkAddr, got.State, oldMAC)
				}
			})
		}
	}

	// Non-gratuitous unicast reply with zero or multicast MAC must not poison
	// an Incomplete neighbor entry.
	for _, bm := range badMACs {
		t.Run("incomplete_reply_"+bm.name, func(t *testing.T) {
			env := newGARPTestEnv(t)
			err := env.s.GetLinkAddress(testNICID, peerIP, hostIP, ipv4.ProtocolNumber, nil)
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("GetLinkAddress = %v, want ErrWouldBlock", err)
			}
			env.clock.RunImmediatelyScheduledJobs()
			env.drainOutbound()

			env.injectARP(header.ARPReply, peerIP, hostIP, bm.mac, hostMAC, tcpip.PacketHost)

			got := env.mustFindNeighbor(t, peerIP)
			if got.State != stack.Incomplete || got.LinkAddr != "" {
				t.Fatalf("neighbor poisoned to (%s, %s), want (empty, Incomplete)", got.LinkAddr, got.State)
			}
		})
	}

	// Invalid IPv4 sender/target addresses (including 255.255.255.255 and local
	// subnet broadcast 10.9.0.255) must never create neighbor entries, corrupt
	// existing entries, or elicit ARP replies.
	badIPs := []struct {
		name string
		ip   netip.Addr
	}{
		{"unspecified_0.0.0.0", netip.MustParseAddr("0.0.0.0")},
		{"current_net_0.1.2.3", netip.MustParseAddr("0.1.2.3")},
		{"loopback_127.0.0.1", netip.MustParseAddr("127.0.0.1")},
		{"multicast_224.0.0.1", netip.MustParseAddr("224.0.0.1")},
		{"reserved_240.0.0.1", netip.MustParseAddr("240.0.0.1")},
		{"limited_broadcast", header.IPv4Broadcast},
		{"subnet_broadcast", subnetBroadcast},
	}
	for _, bi := range badIPs {
		for _, op := range []header.ARPOp{header.ARPRequest, header.ARPReply} {
			t.Run(bi.name+"_op_"+arpOpName(op), func(t *testing.T) {
				env := newGARPTestEnv(t)
				env.seedReachableNeighbor(t, peerIP, oldMAC)

				env.injectARP(op, bi.ip, bi.ip, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

				if got, ok := env.findNeighbor(t, bi.ip); ok {
					t.Fatalf("invalid IP %s created neighbor entry %+v", bi.ip, got)
				}
				if n := env.drainOutbound(); n != 0 {
					t.Fatalf("invalid IP %s elicited %d outbound ARP packets", bi.ip, n)
				}
				got := env.mustFindNeighbor(t, peerIP)
				if got.LinkAddr != oldMAC || got.State != stack.Reachable {
					t.Fatalf("peer neighbor corrupted to (%s, %s), want (%s, Reachable)", got.LinkAddr, got.State, oldMAC)
				}
			})
		}
	}
}

func TestARPReplyValidatesSenderMACBeforeStoppingDAD(t *testing.T) {
	env := newGARPTestEnv(t)
	probeIP := netip.MustParseAddr("10.9.0.50")

	results := make(chan stack.DADResult, 1)
	disp, err := env.s.CheckDuplicateAddress(testNICID, ipv4.ProtocolNumber, probeIP, func(r stack.DADResult) {
		results <- r
	})
	if err != nil {
		t.Fatalf("CheckDuplicateAddress: %s", err)
	}
	if disp != stack.DADStarting {
		t.Fatalf("CheckDuplicateAddress disp = %v, want DADStarting", disp)
	}
	env.clock.RunImmediatelyScheduledJobs()
	env.drainOutbound()

	// Invalid sender MAC (all-zero and broadcast) must NOT abort DAD.
	env.injectARP(header.ARPReply, probeIP, probeIP, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), header.EthernetBroadcastAddress, tcpip.PacketBroadcast)
	env.injectARP(header.ARPReply, probeIP, probeIP, header.EthernetBroadcastAddress, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)
	select {
	case r := <-results:
		t.Fatalf("invalid sender MAC unexpectedly completed DAD: %#v", r)
	default:
	}

	// Valid peer MAC must stop DAD with DADDupAddrDetected.
	env.injectARP(header.ARPReply, probeIP, probeIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)
	select {
	case r := <-results:
		dup, ok := r.(*stack.DADDupAddrDetected)
		if !ok || dup.HolderLinkAddress != newMAC {
			t.Fatalf("DAD result = %#v, want DADDupAddrDetected(%s)", r, newMAC)
		}
	default:
		t.Fatalf("valid ARP reply did not complete DAD")
	}
}

func TestUnknownTargetNonGratuitousRequestIgnored(t *testing.T) {
	env := newGARPTestEnv(t)
	env.seedReachableNeighbor(t, peerIP, oldMAC)

	// ARP request for an unknown target otherIP != peerIP is not a GARP.
	env.injectARP(header.ARPRequest, peerIP, otherIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

	got := env.mustFindNeighbor(t, peerIP)
	if got.LinkAddr != oldMAC || got.State != stack.Reachable {
		t.Fatalf("neighbor %s = (%s, %s), want (%s, Reachable)", peerIP, got.LinkAddr, got.State, oldMAC)
	}
}
