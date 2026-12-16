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

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const testNICID tcpip.NICID = 1

var (
	hostIP    = netip.MustParseAddr("10.9.0.1")
	peerIP    = netip.MustParseAddr("10.9.0.2")
	otherIP   = netip.MustParseAddr("10.9.0.99")
	hostMAC   = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01")
	oldMAC    = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0a")
	newMAC    = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")
	staticMAC = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x55")
)

type garpTestEnv struct {
	s  *stack.Stack
	ep *channel.Endpoint
}

func newGARPTestEnv(t *testing.T) *garpTestEnv {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
	})
	t.Cleanup(s.Close)

	ep := channel.New(16, 1500, hostMAC)
	ep.LinkEPCapabilities = stack.CapabilityResolutionRequired
	if err := s.CreateNIC(testNICID, ep); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(testNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(hostIP, 24),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	return &garpTestEnv{s: s, ep: ep}
}

func (e *garpTestEnv) injectARP(op header.ARPOp, senderIP, targetIP netip.Addr, senderMAC, targetMAC tcpip.LinkAddress, pktType tcpip.PacketType) {
	raw := make([]byte, header.ARPSize)
	h := header.ARP(raw)
	h.SetIPv4OverEthernet()
	h.SetOp(op)
	copy(h.HardwareAddressSender(), senderMAC)
	copy(h.ProtocolAddressSender(), senderIP.AsSlice())
	copy(h.HardwareAddressTarget(), targetMAC)
	copy(h.ProtocolAddressTarget(), targetIP.AsSlice())

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	pkt.PktType = pktType
	e.ep.InjectInbound(arp.ProtocolNumber, pkt)
	pkt.DecRef()
}

func (e *garpTestEnv) seedReachableNeighbor(t *testing.T, addr netip.Addr, mac tcpip.LinkAddress) {
	t.Helper()
	// Trigger neighbor resolution to create an Incomplete entry, then deliver a
	// solicited unicast ARP reply so the entry enters Reachable.
	err := e.s.GetLinkAddress(testNICID, addr, hostIP, ipv4.ProtocolNumber, nil)
	if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
		t.Fatalf("GetLinkAddress(%s) = %v, want ErrWouldBlock", addr, err)
	}
	// Drain the outgoing ARP request so channel stays clear.
	_ = e.ep.Read()
	e.injectARP(header.ARPReply, addr, hostIP, mac, hostMAC, tcpip.PacketHost)

	got, ok := e.findNeighbor(t, addr)
	if !ok {
		t.Fatalf("neighbor %s not found after seeding", addr)
	}
	if got.LinkAddr != mac || got.State != stack.Reachable {
		t.Fatalf("seeded neighbor %s = (%s, %s), want (%s, Reachable)", addr, got.LinkAddr, got.State, mac)
	}
}

func (e *garpTestEnv) findNeighbor(t *testing.T, addr netip.Addr) (stack.NeighborEntry, bool) {
	t.Helper()
	entries, err := e.s.Neighbors(testNICID, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("Neighbors: %v", err)
	}
	for _, entry := range entries {
		if entry.Addr == addr {
			return entry, true
		}
	}
	return stack.NeighborEntry{}, false
}

func TestGratuitousARPRequestUpdatesExistingReachableNeighbor(t *testing.T) {
	env := newGARPTestEnv(t)
	env.seedReachableNeighbor(t, peerIP, oldMAC)

	// Gratuitous ARP request: sender IP == target IP, target MAC zero/broadcast.
	env.injectARP(header.ARPRequest, peerIP, peerIP, newMAC, tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00"), tcpip.PacketBroadcast)

	got, ok := env.findNeighbor(t, peerIP)
	if !ok {
		t.Fatalf("neighbor %s disappeared after GARP request", peerIP)
	}
	if got.LinkAddr != newMAC || got.State != stack.Stale {
		t.Fatalf("neighbor %s after GARP request = (%s, %s), want (%s, Stale)", peerIP, got.LinkAddr, got.State, newMAC)
	}
	// Must not send an ARP reply to an unknown target address.
	if pkt := env.ep.Read(); pkt != nil {
		pkt.DecRef()
		t.Fatal("unexpected ARP reply sent for gratuitous ARP request")
	}
}

func TestGratuitousARPReplyUpdatesExistingReachableNeighbor(t *testing.T) {
	cases := []struct {
		name      string
		targetIP  netip.Addr
		targetMAC tcpip.LinkAddress
		pktType   tcpip.PacketType
	}{
		{
			name:      "broadcast_spa_eq_tpa",
			targetIP:  peerIP,
			targetMAC: header.EthernetBroadcastAddress,
			pktType:   tcpip.PacketBroadcast,
		},
		{
			name:      "unicast_spa_eq_tpa",
			targetIP:  peerIP,
			targetMAC: hostMAC,
			pktType:   tcpip.PacketHost,
		},
		{
			name:      "broadcast_spa_ne_tpa",
			targetIP:  hostIP,
			targetMAC: header.EthernetBroadcastAddress,
			pktType:   tcpip.PacketBroadcast,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedReachableNeighbor(t, peerIP, oldMAC)

			env.injectARP(header.ARPReply, peerIP, tc.targetIP, newMAC, tc.targetMAC, tc.pktType)

			got, ok := env.findNeighbor(t, peerIP)
			if !ok {
				t.Fatalf("neighbor %s disappeared after GARP reply", peerIP)
			}
			if got.LinkAddr != newMAC || got.State != stack.Stale {
				t.Fatalf("neighbor %s after GARP reply = (%s, %s), want (%s, Stale)", peerIP, got.LinkAddr, got.State, newMAC)
			}
		})
	}
}

func TestGratuitousARPSameMACKeepsReachableState(t *testing.T) {
	for _, op := range []header.ARPOp{header.ARPRequest, header.ARPReply} {
		env := newGARPTestEnv(t)
		env.seedReachableNeighbor(t, peerIP, oldMAC)

		env.injectARP(op, peerIP, peerIP, oldMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

		got, ok := env.findNeighbor(t, peerIP)
		if !ok {
			t.Fatalf("op=%d: neighbor %s disappeared", op, peerIP)
		}
		if got.LinkAddr != oldMAC || got.State != stack.Reachable {
			t.Fatalf("op=%d: neighbor %s = (%s, %s), want (%s, Reachable)", op, peerIP, got.LinkAddr, got.State, oldMAC)
		}
	}
}

func TestGratuitousARPDoesNotCreateUnknownNeighbor(t *testing.T) {
	env := newGARPTestEnv(t)

	env.injectARP(header.ARPRequest, otherIP, otherIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)
	env.injectARP(header.ARPReply, otherIP, otherIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

	if got, ok := env.findNeighbor(t, otherIP); ok {
		t.Fatalf("GARP unexpectedly created neighbor entry %+v for unknown IP %s", got, otherIP)
	}
}

func TestGratuitousARPDoesNotOverwriteStaticNeighbor(t *testing.T) {
	env := newGARPTestEnv(t)
	if err := env.s.AddStaticNeighbor(testNICID, ipv4.ProtocolNumber, peerIP, staticMAC); err != nil {
		t.Fatalf("AddStaticNeighbor: %v", err)
	}

	env.injectARP(header.ARPRequest, peerIP, peerIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)
	env.injectARP(header.ARPReply, peerIP, peerIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

	got, ok := env.findNeighbor(t, peerIP)
	if !ok {
		t.Fatalf("static neighbor %s disappeared", peerIP)
	}
	if got.LinkAddr != staticMAC || got.State != stack.Static {
		t.Fatalf("static neighbor %s = (%s, %s), want (%s, Static)", peerIP, got.LinkAddr, got.State, staticMAC)
	}
}

func TestGratuitousARPRejectsInvalidSenderAddressOrMAC(t *testing.T) {
	zeroMAC := tcpip.LinkAddress("\x00\x00\x00\x00\x00\x00")
	mcastMAC := tcpip.LinkAddress("\x01\x00\x5e\x00\x00\x01")
	bcastMAC := header.EthernetBroadcastAddress

	cases := []struct {
		name string
		op   header.ARPOp
		ip   netip.Addr
		mac  tcpip.LinkAddress
	}{
		{"req_zero_mac", header.ARPRequest, peerIP, zeroMAC},
		{"req_multicast_mac", header.ARPRequest, peerIP, mcastMAC},
		{"req_broadcast_mac", header.ARPRequest, peerIP, bcastMAC},
		{"reply_zero_mac", header.ARPReply, peerIP, zeroMAC},
		{"reply_multicast_mac", header.ARPReply, peerIP, mcastMAC},
		{"reply_broadcast_mac", header.ARPReply, peerIP, bcastMAC},
		{"req_unspecified_ip", header.ARPRequest, netip.MustParseAddr("0.0.0.0"), newMAC},
		{"req_loopback_ip", header.ARPRequest, netip.MustParseAddr("127.0.0.1"), newMAC},
		{"req_multicast_ip", header.ARPRequest, netip.MustParseAddr("224.0.0.1"), newMAC},
		{"req_broadcast_ip", header.ARPRequest, netip.MustParseAddr("255.255.255.255"), newMAC},
		{"reply_unspecified_ip", header.ARPReply, netip.MustParseAddr("0.0.0.0"), newMAC},
		{"reply_loopback_ip", header.ARPReply, netip.MustParseAddr("127.0.0.1"), newMAC},
		{"reply_multicast_ip", header.ARPReply, netip.MustParseAddr("224.0.0.1"), newMAC},
		{"reply_broadcast_ip", header.ARPReply, netip.MustParseAddr("255.255.255.255"), newMAC},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newGARPTestEnv(t)
			env.seedReachableNeighbor(t, peerIP, oldMAC)

			env.injectARP(tc.op, tc.ip, tc.ip, tc.mac, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

			got, ok := env.findNeighbor(t, peerIP)
			if !ok {
				t.Fatalf("neighbor %s disappeared", peerIP)
			}
			if got.LinkAddr != oldMAC || got.State != stack.Reachable {
				t.Fatalf("neighbor %s corrupted to (%s, %s), want (%s, Reachable)", peerIP, got.LinkAddr, got.State, oldMAC)
			}
		})
	}
}

func TestNonGratuitousUnicastReplyKeepsOverrideFalse(t *testing.T) {
	env := newGARPTestEnv(t)
	env.seedReachableNeighbor(t, peerIP, oldMAC)

	// Unicast ARP reply with SPA != TPA and a different MAC follows upstream
	// RFC 4861 Override: false: transitions Reachable to Stale without
	// immediately replacing the cached link address.
	env.injectARP(header.ARPReply, peerIP, hostIP, newMAC, hostMAC, tcpip.PacketHost)

	got, ok := env.findNeighbor(t, peerIP)
	if !ok {
		t.Fatalf("neighbor %s disappeared", peerIP)
	}
	if got.LinkAddr != oldMAC || got.State != stack.Stale {
		t.Fatalf("neighbor %s = (%s, %s), want (%s, Stale)", peerIP, got.LinkAddr, got.State, oldMAC)
	}
}

func TestUnknownTargetNonGratuitousRequestIgnored(t *testing.T) {
	env := newGARPTestEnv(t)
	env.seedReachableNeighbor(t, peerIP, oldMAC)

	// ARP request for an unknown target otherIP != peerIP is not a GARP.
	env.injectARP(header.ARPRequest, peerIP, otherIP, newMAC, header.EthernetBroadcastAddress, tcpip.PacketBroadcast)

	got, ok := env.findNeighbor(t, peerIP)
	if !ok {
		t.Fatalf("neighbor %s disappeared", peerIP)
	}
	if got.LinkAddr != oldMAC || got.State != stack.Reachable {
		t.Fatalf("neighbor %s = (%s, %s), want (%s, Reachable)", peerIP, got.LinkAddr, got.State, oldMAC)
	}
}
