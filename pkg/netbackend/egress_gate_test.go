// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package netbackend

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/outputgate"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func egressTestPacket(payload string) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte(payload))})
}

func writeEgress(t *testing.T, ep stack.LinkEndpoint, pkts ...*stack.PacketBuffer) {
	t.Helper()
	var list stack.PacketBufferList
	for _, pkt := range pkts {
		list.PushBack(pkt)
	}
	if n, err := ep.WritePackets(list); err != nil || n != len(pkts) {
		t.Fatalf("WritePackets = (%d, %v), want (%d, nil)", n, err, len(pkts))
	}
}

// readEgress returns the payloads that reached the inner link, in order. It
// gives up the reference of the inner link to each packet.
func readEgress(inner *channel.Endpoint) []string {
	var got []string
	for {
		pkt := inner.Read()
		if pkt == nil {
			return got
		}
		got = append(got, string(pkt.ToView().AsSlice()))
		pkt.DecRef()
	}
}

// waitEgress waits until the gate of the link holds no packet.
func waitEgress(t *testing.T, l *gatedLink) {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for l.q.Len() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the gate still holds %d packets", l.q.Len())
		}
		time.Sleep(time.Millisecond)
	}
}

// waitHeldEgress waits until the gate of the link holds a packet.
func waitHeldEgress(t *testing.T, l *gatedLink) {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for l.q.Len() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the gate holds no packet")
		}
		time.Sleep(time.Millisecond)
	}
}

// gatedEth0 returns the gated eth0 link of a guest stack.
func gatedEth0(t *testing.T, s *stack.Stack) *gatedLink {
	t.Helper()
	l, ok := s.GetLinkEndpointByName(Eth0NICName).(*gatedLink)
	if !ok {
		t.Fatalf("eth0 of the guest stack is %T, want the gated link", s.GetLinkEndpointByName(Eth0NICName))
	}
	return l
}

func TestGateEgressWithoutAGateKeepsTheLink(t *testing.T) {
	inner := channel.New(4, 1500, "")
	defer inner.Close()
	if got := gateEgress(inner, nil); got != stack.LinkEndpoint(inner) {
		t.Fatalf("gateEgress without a gate returned %T, want the link itself", got)
	}
}

func TestEgressGateHoldsPacketsUntilThePromiseIsDurable(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	inner := channel.New(16, 1500, "")
	defer inner.Close()
	l := gateEgress(inner, &g).(*gatedLink)

	// Without a promise a packet leaves at once.
	first := egressTestPacket("before")
	writeEgress(t, l, first)
	first.DecRef()
	if got := readEgress(inner); len(got) != 1 || got[0] != "before" {
		t.Fatalf("without a promise the link sent %q, want one packet", got)
	}

	src.Promised(1)
	a, b := egressTestPacket("a"), egressTestPacket("b")
	writeEgress(t, l, a, b)
	c := egressTestPacket("c")
	writeEgress(t, l, c)
	if got := readEgress(inner); len(got) != 0 {
		t.Fatalf("while a promise waits the link sent %q", got)
	}
	if got := l.q.Len(); got != 3 {
		t.Fatalf("the gate holds %d packets, want 3", got)
	}
	// The sender gives up its references. The packets stay alive in the gate.
	for _, pkt := range []*stack.PacketBuffer{a, b, c} {
		if refs := pkt.ReadRefs(); refs != 2 {
			t.Fatalf("a held packet has %d references, want 2", refs)
		}
		pkt.DecRef()
	}

	src.Durable(1)
	waitEgress(t, l)
	if got := readEgress(inner); len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("after the flush the link sent %q, want a, b, c", got)
	}
	last := egressTestPacket("after")
	writeEgress(t, l, last)
	last.DecRef()
	if got := readEgress(inner); len(got) != 1 || got[0] != "after" {
		t.Fatalf("after the flush a new packet gave %q", got)
	}
	if got := l.dropped.Load(); got != 0 {
		t.Fatalf("the link dropped %d packets", got)
	}
}

func TestEgressGateDropsPacketsThatDoNotFit(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	inner := channel.New(16, 1500, "")
	defer inner.Close()
	l := gateEgress(inner, &g).(*gatedLink)

	src.Promised(1)
	big := string(make([]byte, egressGateLimit/2))
	pkts := []*stack.PacketBuffer{egressTestPacket(big), egressTestPacket(big), egressTestPacket("late")}
	writeEgress(t, l, pkts...)
	if held, dropped := l.q.Len(), l.dropped.Load(); held != 2 || dropped != 1 {
		t.Fatalf("the gate holds %d packets and dropped %d, want 2 and 1", held, dropped)
	}
	if refs := pkts[2].ReadRefs(); refs != 1 {
		t.Fatalf("a dropped packet has %d references, want only that of the sender", refs)
	}
	for _, pkt := range pkts {
		pkt.DecRef()
	}
	src.Durable(1)
	waitEgress(t, l)
	if got := readEgress(inner); len(got) != 2 {
		t.Fatalf("after the flush the link sent %d packets, want 2", len(got))
	}
}

func TestEgressGateDropsPacketsAfterALostChange(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	inner := channel.New(16, 1500, "")
	defer inner.Close()
	l := gateEgress(inner, &g).(*gatedLink)

	src.Promised(1)
	held := egressTestPacket("held")
	writeEgress(t, l, held)
	src.Failed(errors.New("injected flush failure"))
	waitEgress(t, l)
	if refs := held.ReadRefs(); refs != 1 {
		t.Fatalf("a packet that the gate dropped has %d references, want only that of the sender", refs)
	}
	held.DecRef()
	later := egressTestPacket("later")
	writeEgress(t, l, later)
	if refs := later.ReadRefs(); refs != 1 {
		t.Fatalf("a packet after the failure has %d references, want only that of the sender", refs)
	}
	later.DecRef()
	if got := readEgress(inner); len(got) != 0 {
		t.Fatalf("after a lost change the link sent %q", got)
	}
	if got := l.dropped.Load(); got != 2 {
		t.Fatalf("the link dropped %d packets, want 2", got)
	}
}

// expectNoDatagram reads from c for a short time and fails when a datagram
// arrives.
func expectNoDatagram(t *testing.T, c net.Conn, what string) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [256]byte
	if n, err := c.Read(buf[:]); err == nil {
		t.Fatalf("%s: the datagram %q left the guest stack", what, buf[:n])
	}
}

func expectDatagram(t *testing.T, c net.Conn, want string) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	var buf [256]byte
	n, err := c.Read(buf[:])
	if err != nil || string(buf[:n]) != want {
		t.Fatalf("read = (%q, %v), want %q", buf[:n], err, want)
	}
}

// TestNATEgressWaitsForTheGate sends a datagram from the guest stack to a host
// socket through the NAT forwarder. The datagram must stay in the gate of eth0
// while a promise waits.
func TestNATEgressWaitsForTheGate(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	s, nf, err := NewNATStack(NATConfig{Stack: StackOptions{EgressGate: &g}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() { _ = nf.Close() })
	l := gatedEth0(t, s)

	host, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	port := uint16(host.LocalAddr().(*net.UDPAddr).Port)
	guest := dialUDP(t, s, netip.MustParseAddr("10.0.2.2"), port)

	src.Promised(1)
	if _, err := guest.Write([]byte("held")); err != nil {
		t.Fatalf("guest write: %v", err)
	}
	waitHeldEgress(t, l)
	expectNoDatagram(t, host, "while a promise waits")
	src.Durable(1)
	expectDatagram(t, host, "held")
}

// TestPacketLinkEgressWaitsForTheGate does the same on a packet link.
func TestPacketLinkEgressWaitsForTheGate(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	guestConn, peerConn := newTCPStreamPair(t)
	st, pl, err := NewPacketLinkStack(PacketLinkConfig{Conn: guestConn, Stack: StackOptions{EgressGate: &g}})
	if err != nil {
		_ = peerConn.Close()
		t.Fatalf("NewPacketLinkStack: %v", err)
	}
	t.Cleanup(func() { _ = pl.Close() })
	l := gatedEth0(t, st)

	peerAddr := netip.MustParseAddr("203.0.113.10")
	peer := newFramedPeerStack(t, peerConn, DefaultPacketLinkMTU, peerAddr.String())
	sink := listenUDP(t, peer.st, peerAddr, 9000)
	t.Cleanup(func() { _ = sink.Close() })
	guest := dialUDP(t, st, peerAddr, 9000)

	src.Promised(1)
	if _, err := guest.Write([]byte("held")); err != nil {
		t.Fatalf("guest write: %v", err)
	}
	waitHeldEgress(t, l)
	expectNoDatagram(t, sink, "while a promise waits")
	src.Durable(1)
	expectDatagram(t, sink, "held")
}

// TestWireGuardEgressWaitsForTheGate does the same on a WireGuard link. The
// held packet is the first one, so the tunnel also sends no handshake before
// the flush.
func TestWireGuardEgressWaitsForTheGate(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	p := newWGPair(t, wgPairOptions{gate: &g})
	l := gatedEth0(t, p.guestStack)

	sink := listenUDP(t, p.peer.stack, peerPrefixV4.Addr(), 9000)
	t.Cleanup(func() { _ = sink.Close() })
	guest := dialUDP(t, p.guestStack, peerPrefixV4.Addr(), 9000)

	src.Promised(1)
	if _, err := guest.Write([]byte("held")); err != nil {
		t.Fatalf("guest write: %v", err)
	}
	waitHeldEgress(t, l)
	expectNoDatagram(t, sink, "while a promise waits")
	if hs := handshakeTime(t, p.peer.dev); hs != "0" {
		t.Fatalf("the peer saw a handshake at %s while the first packet waited in the gate", hs)
	}
	src.Durable(1)
	expectDatagram(t, sink, "held")
}

// TestFlushEgressWaitsForTheHeldPackets holds a packet of a NAT stack and
// calls FlushEgress. The call must return only after the packet left.
func TestFlushEgressWaitsForTheHeldPackets(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	s, nf, err := NewNATStack(NATConfig{Stack: StackOptions{EgressGate: &g}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() { _ = nf.Close() })
	l := gatedEth0(t, s)
	if err := FlushEgress(t.Context(), s); err != nil {
		t.Fatalf("FlushEgress of an empty gate: %v", err)
	}

	host, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	guest := dialUDP(t, s, netip.MustParseAddr("10.0.2.2"), uint16(host.LocalAddr().(*net.UDPAddr).Port))
	src.Promised(1)
	if _, err := guest.Write([]byte("held")); err != nil {
		t.Fatalf("guest write: %v", err)
	}
	waitHeldEgress(t, l)
	done := make(chan error, 1)
	go func() { done <- FlushEgress(t.Context(), s) }()
	select {
	case err := <-done:
		t.Fatalf("FlushEgress returned %v while the gate held a packet", err)
	case <-time.After(50 * time.Millisecond):
	}
	src.Durable(1)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("FlushEgress: %v", err)
		}
	case <-time.After(testTimeout):
		t.Fatalf("FlushEgress still waits after the flush")
	}
	if held, dropped := l.q.Len(), l.dropped.Load(); held != 0 || dropped != 0 {
		t.Fatalf("after FlushEgress the gate holds %d packets and dropped %d", held, dropped)
	}
	expectDatagram(t, host, "held")

	// A stack without a gated link has nothing to flush.
	plain, plainNF, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() { _ = plainNF.Close() })
	if err := FlushEgress(t.Context(), plain); err != nil {
		t.Fatalf("FlushEgress without a gate: %v", err)
	}
	if err := FlushEgress(t.Context(), nil); err != nil {
		t.Fatalf("FlushEgress without a stack: %v", err)
	}
}

// TestEgressGateDropsHeldPacketsWhenTheGateCloses closes the gate, as the
// sandbox does for a canceled run and in Close. The held packet must not
// leave, and the gate must give up its reference.
func TestEgressGateDropsHeldPacketsWhenTheGateCloses(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	inner := channel.New(16, 1500, "")
	defer inner.Close()
	l := gateEgress(inner, &g).(*gatedLink)

	src.Promised(1)
	held := egressTestPacket("held")
	writeEgress(t, l, held)
	g.Close()
	waitEgress(t, l)
	if refs := held.ReadRefs(); refs != 1 {
		t.Fatalf("a packet of a closed gate has %d references, want only that of the sender", refs)
	}
	held.DecRef()
	src.Durable(1)
	if got := readEgress(inner); len(got) != 0 {
		t.Fatalf("a closed gate sent %q", got)
	}
}

// TestNATRestoreKeepsTheEgressGate attaches a restored guest stack to a NAT
// forwarder. The new eth0 link must be behind the gate of the forwarder.
func TestNATRestoreKeepsTheEgressGate(t *testing.T) {
	var g outputgate.Gate
	src := g.NewSource("data")
	_, nf, err := NewNATStack(NATConfig{Stack: StackOptions{EgressGate: &g}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() { _ = nf.Close() })
	restored, err := newStack(StackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restored.Destroy)
	if err := nf.AttachRestoredStack(restored); err != nil {
		t.Fatalf("AttachRestoredStack: %v", err)
	}
	l := gatedEth0(t, restored)

	host, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	guest := dialUDP(t, restored, netip.MustParseAddr("10.0.2.2"), uint16(host.LocalAddr().(*net.UDPAddr).Port))
	src.Promised(1)
	if _, err := guest.Write([]byte("held")); err != nil {
		t.Fatalf("guest write: %v", err)
	}
	waitHeldEgress(t, l)
	expectNoDatagram(t, host, "while a promise waits")
	src.Durable(1)
	expectDatagram(t, host, "held")
}
