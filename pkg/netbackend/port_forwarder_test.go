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

package netbackend

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// newForwardStack returns the Track A Netstack for forwarder tests.
func newForwardStack(t *testing.T) *stack.Stack {
	t.Helper()
	s, nf, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		s.Close()
	})
	return s
}

func guestFullAddr(port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}), Port: port}
}

// preBoundUDPForward binds one UDP rule on a free loopback port.
func preBoundUDPForward(t *testing.T, guestPort uint16) (*PortForwarder, *net.UDPAddr) {
	t.Helper()
	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	if err := pf.PreBind([]PortForwardRule{{Proto: "udp", HostIP: "127.0.0.1", GuestPort: guestPort}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	rules := pf.BoundRules()
	if len(rules) != 1 || rules[0].HostPort == 0 {
		t.Fatalf("BoundRules() = %+v, want one rule with a bound port", rules)
	}
	return pf, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(rules[0].HostPort)}
}

func newClientSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func recvFrom(t *testing.T, c *net.UDPConn) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	return string(buf[:n])
}

// guestSeen is one datagram that the guest UDP server received.
type guestSeen struct {
	payload string
	from    string
}

// startGuestUDPServer listens in the guest on port. For each datagram it
// reports the payload and the source, then sends replyCount copies of
// "<payload>#<i>" back.
func startGuestUDPServer(t *testing.T, s *stack.Stack, port uint16, replyCount int) <-chan guestSeen {
	t.Helper()
	addr := guestFullAddr(port)
	srv, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest UDP listen: %v", err)
	}
	seen := make(chan guestSeen, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			seen <- guestSeen{payload: string(buf[:n]), from: from.String()}
			for i := range replyCount {
				_, _ = srv.WriteTo(append(append([]byte(nil), buf[:n]...), '#', byte('0'+i)), from)
			}
		}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
	return seen
}

func TestPortForwarderUDPSessionsForwardEveryReply(t *testing.T) {
	s := newForwardStack(t)
	seen := startGuestUDPServer(t, s, 5300, 3)
	pf, hostAddr := preBoundUDPForward(t, 5300)
	pf.Start(s)

	clientA, clientB := newClientSocket(t), newClientSocket(t)
	if _, err := clientA.WriteToUDP([]byte("a1"), hostAddr); err != nil {
		t.Fatal(err)
	}
	first := <-seen
	// One request produces three replies. The forwarder must deliver all of them.
	for i, want := range []string{"a1#0", "a1#1", "a1#2"} {
		if got := recvFrom(t, clientA); got != want {
			t.Fatalf("client A reply %d = %q, want %q", i, got, want)
		}
	}

	// A second datagram from the same client reuses its guest endpoint.
	if _, err := clientA.WriteToUDP([]byte("a2"), hostAddr); err != nil {
		t.Fatal(err)
	}
	second := <-seen
	if second.from != first.from {
		t.Fatalf("guest saw client A from %s then %s, want one stable source per client", first.from, second.from)
	}
	for range 3 {
		recvFrom(t, clientA)
	}

	// A different client gets its own guest endpoint and its own replies.
	if _, err := clientB.WriteToUDP([]byte("b1"), hostAddr); err != nil {
		t.Fatal(err)
	}
	other := <-seen
	if other.from == first.from {
		t.Fatalf("clients A and B share the guest source %s, want separate sessions", other.from)
	}
	for i, want := range []string{"b1#0", "b1#1", "b1#2"} {
		if got := recvFrom(t, clientB); got != want {
			t.Fatalf("client B reply %d = %q, want %q", i, got, want)
		}
	}
	pf.mu.Lock()
	sessions := len(pf.udpList[0].sessions)
	pf.mu.Unlock()
	if sessions != 2 {
		t.Fatalf("forwarder holds %d sessions, want 2", sessions)
	}
}

func TestPortForwarderUDPBandwidthKeepsEstablishedSession(t *testing.T) {
	s := newForwardStack(t)
	seen := startGuestUDPServer(t, s, 5300, 1)
	pf, hostAddr := preBoundUDPForward(t, 5300)
	shaper := NewBandwidthShaper(BandwidthRates{})
	t.Cleanup(shaper.Close)
	pf.SetBandwidthShaper(shaper)
	pf.Start(s)
	client := newClientSocket(t)

	exchange := func(payload string) guestSeen {
		t.Helper()
		if _, err := client.WriteToUDP([]byte(payload), hostAddr); err != nil {
			t.Fatal(err)
		}
		if got, want := recvFrom(t, client), payload+"#0"; got != want {
			t.Fatalf("host received %q, want %q", got, want)
		}
		select {
		case packet := <-seen:
			if packet.payload != payload {
				t.Fatalf("guest received %q, want %q", packet.payload, payload)
			}
			return packet
		default:
			t.Fatal("reply arrived without a matching guest datagram")
			return guestSeen{}
		}
	}

	first := exchange("before")
	loopbackAddr := guestLoopbackAddr(5300)
	loopback, err := gonet.DialUDP(s, &loopbackAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("bind competing loopback listener: %v", err)
	}
	t.Cleanup(func() { _ = loopback.Close() })

	shaper.SetRates(BandwidthRates{TXBPS: 8_000_000, RXBPS: 8_000_000})
	next := exchange("after")
	if next.from != first.from {
		t.Errorf("guest peer changed from %s to %s on live bandwidth update", first.from, next.from)
	}

	const count = 8
	for i := range count {
		if _, err := client.WriteToUDP([]byte(strconv.Itoa(i)), hostAddr); err != nil {
			t.Fatal(err)
		}
	}
	for i := range count {
		if got, want := recvFrom(t, client), strconv.Itoa(i)+"#0"; got != want {
			t.Fatalf("bandwidth-limited burst reply %d = %q, want %q", i, got, want)
		}
	}
}

func TestPortForwarderUDPSessionExpiresWhenIdle(t *testing.T) {
	s := newForwardStack(t)
	seen := startGuestUDPServer(t, s, 5300, 1)
	pf, hostAddr := preBoundUDPForward(t, 5300)
	pf.udpIdle = 200 * time.Millisecond
	pf.Start(s)

	client := newClientSocket(t)
	if _, err := client.WriteToUDP([]byte("one"), hostAddr); err != nil {
		t.Fatal(err)
	}
	first := <-seen
	recvFrom(t, client)

	// The expired session releases its guest endpoint. The next datagram
	// opens a new one, so the guest sees a new source port.
	waitForSessions(t, pf, 0)
	if _, err := client.WriteToUDP([]byte("two"), hostAddr); err != nil {
		t.Fatal(err)
	}
	second := <-seen
	if second.from == first.from {
		t.Fatalf("guest saw source %s again after the session expired, want a new endpoint", first.from)
	}
	if got := recvFrom(t, client); got != "two#0" {
		t.Fatalf("reply after expiry = %q, want two#0", got)
	}
}

func TestPortForwarderUDPLateLoopbackListener(t *testing.T) {
	const (
		guestPort     = 12439
		packetTimeout = 2 * time.Second
	)
	s := newForwardStack(t)
	pf, hostAddr := preBoundUDPForward(t, guestPort)
	pf.Start(s)

	send := func(client *net.UDPConn, payload string) {
		t.Helper()
		if err := client.SetWriteDeadline(time.Now().Add(packetTimeout)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.WriteToUDP([]byte(payload), hostAddr); err != nil {
			t.Fatalf("send %q from %s: %v", payload, client.LocalAddr(), err)
		}
	}

	original := newClientSocket(t)
	unknownPorts := s.Stats().UDP.UnknownPortErrors
	beforeProbe := unknownPorts.Value()
	send(original, "before-listen")

	// This is the only datagram on the stack. Wait for guest demux to reject
	// it so binding the listener cannot race with its dispatch.
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(packetTimeout)
	for unknownPorts.Value() == beforeProbe {
		if time.Now().After(deadline) {
			t.Fatalf("guest stack did not reject the pre-listener probe from %s", original.LocalAddr())
		}
		<-tick.C
	}

	addr := guestLoopbackAddr(guestPort)
	listener, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("bind guest loopback UDP port %d: %v", guestPort, err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var buf [64]byte
	for _, probe := range []struct {
		client  *net.UDPConn
		payload string
	}{
		{newClientSocket(t), "fresh-client"},
		{original, "original-client"},
	} {
		before := unknownPorts.Value()
		send(probe.client, probe.payload)
		if err := listener.SetReadDeadline(time.Now().Add(packetTimeout)); err != nil {
			t.Fatal(err)
		}
		n, peer, err := listener.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("guest loopback did not receive %q from %s (UDP unknown-port drops: %d): %v", probe.payload, probe.client.LocalAddr(), unknownPorts.Value()-before, err)
		}
		if got := string(buf[:n]); got != probe.payload {
			t.Fatalf("guest loopback received %q, want %q from %s", got, probe.payload, probe.client.LocalAddr())
		}
		if _, err := listener.WriteTo(buf[:n], peer); err != nil {
			t.Fatalf("reply to %s: %v", probe.client.LocalAddr(), err)
		}
		if got := recvFrom(t, probe.client); got != probe.payload {
			t.Fatalf("host received %q, want %q", got, probe.payload)
		}
	}
}

type udpDestinationPort uint16

func (port udpDestinationPort) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	udp := header.UDP(pkt.TransportHeader().Slice())
	return len(udp) >= header.UDPMinimumSize && udp.DestinationPort() == uint16(port), false
}

func TestPortForwarderUDPOneWayDNATSurvivesLateLoopbackListener(t *testing.T) {
	const (
		forwardPort   = 12440
		receiverPort  = 12441
		packetTimeout = 2 * time.Second
	)
	s, err := NewLoopbackStack(StackOptions{})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	t.Cleanup(s.Close)
	guest := guestFullAddr(receiverPort)
	link := channel.New(0, 1500, "")
	t.Cleanup(link.Close)
	if err := s.CreateNIC(guest.NIC, link); err != nil {
		t.Fatalf("create guest NIC: %s", err)
	}
	if err := s.AddProtocolAddress(guest.NIC, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: guest.Addr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add guest address %s: %s", guest.Addr, err)
	}

	table := s.IPTables().GetTable(stack.NATID, false)
	output := table.BuiltinChains[stack.Output]
	rule := stack.Rule{
		Filter:   stack.EmptyFilter4(),
		Matchers: []stack.Matcher{udpDestinationPort(forwardPort)},
		Target: &stack.DNATTarget{
			NetworkProtocol: ipv4.ProtocolNumber,
			Port:            receiverPort,
			ChangePort:      true,
		},
	}
	rule.Filter.Protocol = header.UDPProtocolNumber
	rule.Filter.CheckProtocol = true
	rule.Filter.Dst = guest.Addr
	rule.Filter.DstMask = tcpip.AddrFrom4([4]byte{255, 255, 255, 255})
	table.Rules = slices.Insert(table.Rules, output, rule)
	for hook := range table.BuiltinChains {
		if table.BuiltinChains[hook] > output {
			table.BuiltinChains[hook]++
		}
		if table.Underflows[hook] >= output {
			table.Underflows[hook]++
		}
	}
	s.IPTables().ForceReplaceTable(stack.NATID, table, false)

	receiver, err := gonet.DialUDP(s, &guest, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	pf, hostAddr := preBoundUDPForward(t, forwardPort)
	pf.Start(s)
	client := newClientSocket(t)
	if err := client.SetWriteDeadline(time.Now().Add(2 * packetTimeout)); err != nil {
		t.Fatal(err)
	}

	send := func(payload string) string {
		t.Helper()
		if _, err := client.WriteToUDP([]byte(payload), hostAddr); err != nil {
			t.Fatalf("send %q to %s: %v", payload, hostAddr, err)
		}
		if err := receiver.SetReadDeadline(time.Now().Add(packetTimeout)); err != nil {
			t.Fatal(err)
		}
		var buf [64]byte
		n, peer, err := receiver.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("one-way receiver did not receive %q: %v", payload, err)
		}
		if got := string(buf[:n]); got != payload {
			t.Fatalf("one-way receiver got %q, want %q", got, payload)
		}
		return peer.String()
	}

	firstPeer := send("before loopback bind")
	loopbackAddr := guestLoopbackAddr(forwardPort)
	loopback, err := gonet.DialUDP(s, &loopbackAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = loopback.Close() })
	if got := send("after loopback bind"); got != firstPeer {
		t.Errorf("one-way receiver saw peer %s after loopback bind, want %s", got, firstPeer)
	}
}

func TestPortForwarderUDPReplyDuringHandoff(t *testing.T) {
	for _, tc := range []struct {
		name       string
		replyFirst bool
	}{
		{"reply first", true},
		{"retirement first", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const port = 12303
			s := newForwardStack(t)
			pf, _ := preBoundUDPForward(t, port)
			pf.Start(s)
			b := pf.udpList[0]
			host := newClientSocket(t)
			client := host.LocalAddr().(*net.UDPAddr).AddrPort()
			old := pf.udpSession(b, client)
			if old == nil {
				t.Fatal("open initial published UDP session")
			}
			pf.forwardUDPToGuest(b, old, []byte("before bind"))

			// The reply pump has admitted an empty datagram but has not delivered it yet.
			if !old.clock.beginSend() {
				t.Fatal("initial session closed before reply admission")
			}
			defer old.clock.finishSend(false)

			addr := guestLoopbackAddr(port)
			listener, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			if tc.replyFirst {
				if err := pf.replyUDPToHost(b, old, nil); err != nil {
					t.Fatalf("deliver reply before handoff: %v", err)
				}
				if got := recvFrom(t, host); got != "" {
					t.Fatalf("host received %q, want an empty UDP datagram", got)
				}
				if current := pf.udpSession(b, client); current != old {
					t.Error("replaced the endpoint after its first reply reached the client")
				}
				return
			}
			current := pf.udpSession(b, client)
			if current == nil || current.target != addr {
				t.Fatal("did not select the newly bound loopback endpoint")
			}
			if err := pf.replyUDPToHost(b, old, nil); !errors.Is(err, net.ErrClosed) {
				t.Errorf("retired endpoint delivered a pending reply: got %v, want net.ErrClosed", err)
			}
			const replacementReply = "replacement reply"
			if err := pf.replyUDPToHost(b, current, []byte(replacementReply)); err != nil {
				t.Fatalf("deliver reply from replacement: %v", err)
			}
			if got := recvFrom(t, host); got != replacementReply {
				t.Errorf("host received %q first, want %q", got, replacementReply)
			}
		})
	}
}

func TestPortForwarderUDPQueuedDeliverySupersedesRefusal(t *testing.T) {
	const port = 12304
	s := newForwardStack(t)
	pf, _ := preBoundUDPForward(t, port)
	shaper := NewBandwidthShaper(BandwidthRates{RXBPS: 1 << 20})
	t.Cleanup(shaper.Close)
	pf.SetBandwidthShaper(shaper)
	pf.Start(s)
	b := pf.udpList[0]
	host := newClientSocket(t)
	client := host.LocalAddr().(*net.UDPAddr).AddrPort()
	old := pf.udpSession(b, client)
	if old == nil {
		t.Fatal("open initial published UDP session")
	}
	if _, err := pf.sendPublishedDatagram(b, old, []byte("before bind")); err != nil {
		t.Fatalf("send before bind: %v", err)
	}

	guest := guestFullAddr(port)
	receiver, err := gonet.DialUDP(s, &guest, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	if err := receiver.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	const delivered = "delivered without reply"
	pf.forwardUDPToGuest(b, old, []byte(delivered))
	var buf [64]byte
	n, _, err := receiver.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("receive queued datagram: %v", err)
	}
	if got := string(buf[:n]); got != delivered {
		t.Fatalf("guest received %q, want %q", got, delivered)
	}
	// Local delivery can wake the receiver before the write returns.
	pf.udpHandoff.Lock()
	pf.udpHandoff.Unlock()
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}

	loopbackAddr := guestLoopbackAddr(port)
	loopback, err := gonet.DialUDP(s, &loopbackAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = loopback.Close() })
	if current := pf.udpSession(b, client); current != old {
		t.Error("replaced the default endpoint after a newer queued datagram was delivered")
	}
}

// waitForSessions blocks until the first UDP rule holds n sessions.
func waitForSessions(t *testing.T, pf *PortForwarder, n int) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(testTimeout)
	for {
		pf.mu.Lock()
		got := len(pf.udpList[0].sessions)
		pf.mu.Unlock()
		if got == n {
			return
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatalf("forwarder holds %d sessions, want %d", got, n)
		}
	}
}

func TestPortForwarderCloseDoesNotWaitForUnansweredDatagrams(t *testing.T) {
	s := newForwardStack(t)
	// No guest server exists, so no datagram ever gets an answer.
	pf, hostAddr := preBoundUDPForward(t, 5300)
	pf.Start(s)

	const clients = 8
	for range clients {
		if _, err := newClientSocket(t).WriteToUDP([]byte("nobody-answers"), hostAddr); err != nil {
			t.Fatal(err)
		}
	}
	// The serve loop reads datagrams in order. A probe from a ninth client
	// that gets an answer proves that it also created the earlier sessions.
	seen := startGuestUDPServer(t, s, 5300, 1)
	probe := newClientSocket(t)
	if _, err := probe.WriteToUDP([]byte("probe"), hostAddr); err != nil {
		t.Fatal(err)
	}
	// The server may also see some of the earlier datagrams, so skip them.
	for got := range seen {
		if got.payload == "probe" {
			break
		}
	}
	waitForSessions(t, pf, clients+1)

	closed := make(chan error, 1)
	go func() { closed <- pf.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("PortForwarder.Close hangs while sessions wait for guest replies")
	}
	pf.mu.Lock()
	left := len(pf.udpList[0].sessions)
	pf.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d sessions remain after Close, want 0", left)
	}
	if err := waitNoGoroutines(testContext(t), "(*PortForwarder)"); err != nil {
		t.Fatalf("forwarder goroutines remain after Close: %v", err)
	}
}

func TestPortForwarderUDPSessionLimit(t *testing.T) {
	s := newForwardStack(t)
	seen := startGuestUDPServer(t, s, 5300, 1)
	pf, hostAddr := preBoundUDPForward(t, 5300)
	pf.udpMaxSessions = 2
	pf.Start(s)

	c1, c2, c3 := newClientSocket(t), newClientSocket(t), newClientSocket(t)
	for _, c := range []*net.UDPConn{c1, c2} {
		if _, err := c.WriteToUDP([]byte("in"), hostAddr); err != nil {
			t.Fatal(err)
		}
		<-seen
		recvFrom(t, c)
	}
	if _, err := c3.WriteToUDP([]byte("over-limit"), hostAddr); err != nil {
		t.Fatal(err)
	}
	// The serve loop reads datagrams in order, so the probe from client 1
	// reaches the guest after the over-limit datagram would have.
	if _, err := c1.WriteToUDP([]byte("probe"), hostAddr); err != nil {
		t.Fatal(err)
	}
	if got := <-seen; got.payload != "probe" {
		t.Fatalf("guest received %q, want the probe only: the third client is over the limit", got.payload)
	}
}

func TestPortForwarderHasOpenUDPSessions(t *testing.T) {
	s := newForwardStack(t)
	tv, err := (tuning.Values{}).WithDuration(tuning.UDPIdleTimeout, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("WithDuration: %v", err)
	}
	pf := NewPortForwarder(tv)
	t.Cleanup(func() { _ = pf.Close() })
	if pf.HasOpenUDPSessions() {
		t.Fatal("HasOpenUDPSessions() = true with no rules; want false")
	}

	// Static UDP rule via PreBind.
	seenStatic := startGuestUDPServer(t, s, 5310, 1)
	if err := pf.PreBind([]PortForwardRule{{Proto: "udp", HostIP: "127.0.0.1", GuestPort: 5310}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	staticHost := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pf.BoundRules()[0].HostPort)}

	// Auto-published loopback UDP rule via EnableDynamicLoopback (discovered from NAT DNAT).
	autoPort := reserveFreeLoopbackPort(t, "udp")
	loAddr := guestLoopbackAddr(autoPort)
	autoSrv, err := gonet.DialUDP(s, &loAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest loopback UDP listen: %v", err)
	}
	seenAuto := make(chan guestSeen, 8)
	autoDone := make(chan struct{})
	go func() {
		defer close(autoDone)
		buf := make([]byte, 2048)
		for {
			n, from, err := autoSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			seenAuto <- guestSeen{payload: string(buf[:n]), from: from.String()}
			_, _ = autoSrv.WriteTo(buf[:n], from)
		}
	}()
	t.Cleanup(func() {
		_ = autoSrv.Close()
		<-autoDone
	})
	it := s.IPTables()
	withRule := it.GetTable(stack.NATID, false)
	withRule.Rules = append(withRule.Rules, stack.Rule{
		Filter: stack.IPHeaderFilter{
			Protocol:      header.UDPProtocolNumber,
			CheckProtocol: true,
			Dst:           guestLoopbackIPv4,
			DstMask:       tcpip.AddrFrom4([4]byte{255, 255, 255, 255}),
		},
		Matchers: []stack.Matcher{fakeDstPortMatcher{start: autoPort, end: autoPort}},
		Target:   &embeddedDNATTarget{DNATTarget: stack.DNATTarget{NetworkProtocol: header.IPv4ProtocolNumber}},
	})
	it.ForceReplaceTable(stack.NATID, withRule, false)
	pf.EnableDynamicLoopback(DynamicForwardOptions{PollInterval: 20 * time.Millisecond})
	pf.Start(s)

	// Dynamic UDP rule via AddDynamicRule.
	seenDyn := startGuestUDPServer(t, s, 5311, 1)
	dynRule, err := pf.AddDynamicRule(PortForwardRule{Proto: "udp", HostIP: "127.0.0.1", GuestPort: 5311}, false, nil, nil)
	if err != nil {
		t.Fatalf("AddDynamicRule: %v", err)
	}
	dynHost := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(dynRule.HostPort)}

	var autoHost *net.UDPAddr
	waitUntil(t, 5*time.Second, "auto-published UDP rule", func() bool {
		for _, br := range pf.BoundRulesWithSource() {
			if br.Source == PortSourceAuto && br.Rule.Proto == "udp" && br.Rule.GuestPort == autoPort {
				autoHost = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(br.Rule.HostPort)}
				return true
			}
		}
		return false
	})

	if pf.HasOpenUDPSessions() {
		t.Fatal("HasOpenUDPSessions() = true before traffic; want false")
	}

	exercise := func(name string, hostAddr *net.UDPAddr, seen <-chan guestSeen) {
		t.Helper()
		c := newClientSocket(t)
		if _, err := c.WriteToUDP([]byte(name), hostAddr); err != nil {
			t.Fatalf("%s write: %v", name, err)
		}
		<-seen
		_ = recvFrom(t, c)
		if !pf.HasOpenUDPSessions() {
			t.Fatalf("%s: HasOpenUDPSessions() = false with active session; want true", name)
		}
		waitUntil(t, 5*time.Second, name+" UDP session expiry", func() bool {
			return !pf.HasOpenUDPSessions()
		})
	}

	exercise("static", staticHost, seenStatic)
	exercise("dynamic", dynHost, seenDyn)
	exercise("auto", autoHost, seenAuto)
}

func TestPortForwarderSetGuestTCPDialerNilNormalizes(t *testing.T) {
	s := newForwardStack(t)
	guestLn, err := gonet.ListenTCP(s, guestFullAddr(18095), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest listen: %v", err)
	}
	tcpEchoServer(t, guestLn)

	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	pf.SetGuestTCPDialer(nil)
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 18095}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	pf.Start(s)

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))), testTimeout)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("echo = %q, %v; want hi", buf, err)
	}
}

func TestPortForwarderRelayTCPAbortsShapedAndHalfClosedOnDrain(t *testing.T) {
	s := newForwardStack(t)
	guestLn, err := gonet.ListenTCP(s, guestFullAddr(18096), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest listen: %v", err)
	}
	t.Cleanup(func() { _ = guestLn.Close() })

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := guestLn.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	var dialer GuestTCPDialer
	shaper := NewBandwidthShaper(BandwidthRates{RXBPS: 8000})
	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	pf.SetGuestTCPDialer(&dialer)
	pf.SetBandwidthShaper(shaper)
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 18096}}); err != nil {
		t.Fatalf("PreBind: %v", err)
	}
	pf.Start(s)
	hostAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort)))

	host1, err := net.DialTimeout("tcp", hostAddr, testTimeout)
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	defer host1.Close()
	guest1 := <-accepted
	defer guest1.Close()
	// Half-close from guest side and wait for host1 to observe EOF so TX exits
	// while RX stays alive.
	if err := guest1.(*gonet.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := host1.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := host1.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("host1 read after guest half-close = %d, %v; want 0, io.EOF", n, err)
	}
	// Queue 64 KiB on RX and wait until the RX pump blocks in the shaper (would
	// take ~64s at 8000 bps if Drain did not abort RX).
	if _, err := host1.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 3*time.Second, "RX pump queued in bandwidth shaper", func() bool {
		shaper.mu.Lock()
		queued := shaper.queues[BandwidthRX].head != nil
		shaper.mu.Unlock()
		return queued
	})
	if err := dialer.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	dialer.Resume()

	// A new connection must deliver a small payload promptly instead of stalling behind host1.
	host2, err := net.DialTimeout("tcp", hostAddr, testTimeout)
	if err != nil {
		t.Fatalf("dial2: %v", err)
	}
	defer host2.Close()
	guest2 := <-accepted
	defer guest2.Close()
	if _, err := host2.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := guest2.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got [2]byte
	if _, err := io.ReadFull(guest2, got[:]); err != nil || string(got[:]) != "ok" {
		t.Fatalf("second connection after drained shaped relay = %q, %v; want ok", got, err)
	}
}

func TestPortForwarderTCPRetriesAcceptErrors(t *testing.T) {
	s := newForwardStack(t)
	guestLn, err := gonet.ListenTCP(s, guestFullAddr(8080), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest listen: %v", err)
	}
	tcpEchoServer(t, guestLn)

	clientEnd, relayEnd := net.Pipe()
	defer clientEnd.Close()
	ln := &scriptListener{accepts: make(chan acceptResult, 8), closed: make(chan struct{})}
	const failures = 3
	for range failures {
		ln.accepts <- acceptResult{err: errors.New("accept tcp: too many open files")}
	}
	ln.accepts <- acceptResult{conn: relayEnd}

	pf := NewPortForwarder(tuning.Values{})
	pf.tcpList = []*boundTCPForward{{rule: PortForwardRule{Proto: "tcp", GuestIP: DefaultGuestIPv4, GuestPort: 8080}, listener: ln}}
	pf.Start(s)

	// The listener survived three accept errors and still relays the next connection.
	if _, err := clientEnd.Write([]byte("after-accept-errors")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 19)
	if _, err := io.ReadFull(clientEnd, buf); err != nil || string(buf) != "after-accept-errors" {
		t.Fatalf("echo = (%q, %v), want the payload", buf, err)
	}
	if got := ln.calls(); got < failures+1 {
		t.Fatalf("Accept ran %d times, want at least %d", got, failures+1)
	}
	if err := pf.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close: %v", err)
	}
}

type acceptResult struct {
	conn net.Conn
	err  error
}

// scriptListener is a net.Listener whose Accept returns scripted results.
type scriptListener struct {
	accepts chan acceptResult
	closed  chan struct{}
	once    sync.Once
	mu      sync.Mutex
	n       int
}

func (l *scriptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.n++
	l.mu.Unlock()
	select {
	case r := <-l.accepts:
		return r.conn, r.err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *scriptListener) calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}

func (l *scriptListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *scriptListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestPortForwarderTCPWaitsForGuestListener(t *testing.T) {
	s := newForwardStack(t)
	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 8081}}); err != nil {
		t.Fatal(err)
	}
	pf.Start(s)
	hostPort := pf.BoundRules()[0].HostPort

	// The host client connects before the guest listens. The forwarder keeps
	// dialing the guest, so the connection works once the guest listens.
	client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(hostPort))))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	guestLn, err := gonet.ListenTCP(s, guestFullAddr(8081), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	tcpEchoServer(t, guestLn)
	roundTripTCP(t, client, []byte("late-guest"))
}

func TestPortForwarderCloseEndsActiveTCPRelays(t *testing.T) {
	s := newForwardStack(t)
	guestLn, err := gonet.ListenTCP(s, guestFullAddr(8082), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	tcpEchoServer(t, guestLn)
	pf := NewPortForwarder(tuning.Values{})
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 8082}}); err != nil {
		t.Fatal(err)
	}
	pf.Start(s)
	client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	roundTripTCP(t, client, []byte("open-relay"))

	closed := make(chan error, 1)
	go func() { closed <- pf.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("PortForwarder.Close hangs with an open relay")
	}
	// The relay closed the host connection, so the client sees EOF or a reset.
	if err := client.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("client read data after Close, want the connection closed")
	}
}

func TestPortForwarderLifecycleErrors(t *testing.T) {
	pf := NewPortForwarder(tuning.Values{})
	if err := pf.PreBind([]PortForwardRule{{Proto: "sctp", HostIP: "127.0.0.1"}}); err == nil {
		t.Fatal("PreBind accepted protocol sctp")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := uint16(busy.Addr().(*net.TCPAddr).Port)
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", HostPort: port}}); err == nil {
		t.Fatal("PreBind succeeded on a port that is in use")
	}
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "192.0.2.77", HostPort: 1}}); err == nil {
		t.Fatal("PreBind succeeded with a host address that no interface owns")
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1"}}); err == nil {
		t.Fatal("PreBind after Close succeeded")
	}
	// Start after Close must start no goroutine.
	s := newForwardStack(t)
	pf.Start(s)
	if err := waitNoGoroutines(testContext(t), "(*PortForwarder).serve"); err != nil {
		t.Fatalf("Start after Close started goroutines: %v", err)
	}
}

func TestPortForwarderStartRunsOnce(t *testing.T) {
	s := newForwardStack(t)
	pf := NewPortForwarder(tuning.Values{})
	t.Cleanup(func() { _ = pf.Close() })
	if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 8083}}); err != nil {
		t.Fatal(err)
	}
	pf.Start(s)
	pf.Start(s)
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if !pf.started {
		t.Fatal("Start did not mark the forwarder as started")
	}
}

func TestParsePortForwardRule(t *testing.T) {
	good := map[string]PortForwardRule{
		"8080:80":              {Proto: "tcp", HostIP: "127.0.0.1", HostPort: 8080, GuestIP: DefaultGuestIPv4, GuestPort: 80},
		"127.0.0.1:8080:80":    {Proto: "tcp", HostIP: "127.0.0.1", HostPort: 8080, GuestIP: DefaultGuestIPv4, GuestPort: 80},
		"0.0.0.0:8080:80/tcp":  {Proto: "tcp", HostIP: "0.0.0.0", HostPort: 8080, GuestIP: DefaultGuestIPv4, GuestPort: 80},
		"5353:53/UDP":          {Proto: "udp", HostIP: "127.0.0.1", HostPort: 5353, GuestIP: DefaultGuestIPv4, GuestPort: 53},
		":8080:80":             {Proto: "tcp", HostIP: "127.0.0.1", HostPort: 8080, GuestIP: DefaultGuestIPv4, GuestPort: 80},
		"0:80":                 {Proto: "tcp", HostIP: "127.0.0.1", HostPort: 0, GuestIP: DefaultGuestIPv4, GuestPort: 80},
		"  127.0.0.1:1:2/udp ": {Proto: "udp", HostIP: "127.0.0.1", HostPort: 1, GuestIP: DefaultGuestIPv4, GuestPort: 2},
	}
	for in, want := range good {
		got, err := ParsePortForwardRule(in)
		if err != nil || got != want {
			t.Fatalf("ParsePortForwardRule(%q) = (%+v, %v), want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "80", "a:b", "1:2:3:4", "8080:0", "70000:80", "8080:80/sctp", "8080:x"} {
		if _, err := ParsePortForwardRule(in); err == nil {
			t.Fatalf("ParsePortForwardRule(%q) succeeded, want an error", in)
		}
	}
}

func TestPortForwarderGuestLoopbackFallback(t *testing.T) {
	t.Run("tcp_loopback_only", func(t *testing.T) {
		s := newForwardStack(t)
		guestLn, err := gonet.ListenTCP(s, guestLoopbackAddr(25433), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("ListenTCP(127.0.0.1:25433): %v", err)
		}
		tcpEchoServer(t, guestLn)

		pf := NewPortForwarder(tuning.Values{})
		t.Cleanup(func() { _ = pf.Close() })
		if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 25433}}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		pf.Start(s)

		client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))))
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer client.Close()
		roundTripTCP(t, client, []byte("loopback-tcp"))
	})

	t.Run("tcp_loopback_late_listener", func(t *testing.T) {
		s := newForwardStack(t)
		pf := NewPortForwarder(tuning.Values{})
		t.Cleanup(func() { _ = pf.Close() })
		if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 25434}}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		pf.Start(s)

		client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))))
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer client.Close()

		guestLn, err := gonet.ListenTCP(s, guestLoopbackAddr(25434), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("ListenTCP(127.0.0.1:25434): %v", err)
		}
		tcpEchoServer(t, guestLn)
		roundTripTCP(t, client, []byte("late-loopback"))
	})

	t.Run("udp_loopback_only", func(t *testing.T) {
		s := newForwardStack(t)
		loAddr := guestLoopbackAddr(25435)
		guestConn, err := gonet.DialUDP(s, &loAddr, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP(127.0.0.1:25435): %v", err)
		}
		done := make(chan struct{})
		t.Cleanup(func() {
			_ = guestConn.Close()
			<-done
		})
		go func() {
			defer close(done)
			buf := make([]byte, 2048)
			for {
				n, from, err := guestConn.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = guestConn.WriteTo(buf[:n], from)
			}
		}()

		pf, target := preBoundUDPForward(t, 25435)
		pf.Start(s)

		client := newClientSocket(t)
		if _, err := client.WriteToUDP([]byte("loopback-udp"), target); err != nil {
			t.Fatalf("WriteToUDP: %v", err)
		}
		if got := recvFrom(t, client); got != "loopback-udp" {
			t.Fatalf("UDP reply = %q, want %q", got, "loopback-udp")
		}
	})

	t.Run("eth0_takes_precedence_over_loopback", func(t *testing.T) {
		s := newForwardStack(t)
		serveTag := func(addr tcpip.FullAddress, tag string) {
			ln, err := gonet.ListenTCP(s, addr, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("ListenTCP(%v): %v", addr, err)
			}
			done := make(chan struct{})
			t.Cleanup(func() {
				_ = ln.Close()
				<-done
			})
			go func() {
				defer close(done)
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_, _ = c.Write([]byte(tag))
					_ = c.Close()
				}
			}()
		}
		serveTag(tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}), Port: 25437}, "eth0")
		serveTag(guestLoopbackAddr(25437), "loopback")

		pf := NewPortForwarder(tuning.Values{})
		t.Cleanup(func() { _ = pf.Close() })
		if err := pf.PreBind([]PortForwardRule{{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 25437}}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		pf.Start(s)

		client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))))
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer client.Close()
		if err := client.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(client)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != "eth0" {
			t.Fatalf("reply = %q, want %q", string(got), "eth0")
		}
	})

	t.Run("explicit_loopback_guest_ip", func(t *testing.T) {
		s := newForwardStack(t)
		guestLn, err := gonet.ListenTCP(s, guestLoopbackAddr(25438), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("ListenTCP(127.0.0.1:25438): %v", err)
		}
		tcpEchoServer(t, guestLn)

		pf := NewPortForwarder(tuning.Values{})
		t.Cleanup(func() { _ = pf.Close() })
		if err := pf.PreBind([]PortForwardRule{{
			Proto:     "tcp",
			HostIP:    "127.0.0.1",
			GuestIP:   "127.0.0.1",
			GuestPort: 25438,
		}}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		pf.Start(s)

		client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))))
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer client.Close()
		roundTripTCP(t, client, []byte("explicit-loopback"))
	})

	t.Run("explicit_non_default_guest_ip_skips_loopback_fallback", func(t *testing.T) {
		s := newForwardStack(t)
		guestLn, err := gonet.ListenTCP(s, guestLoopbackAddr(25436), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("ListenTCP(127.0.0.1:25436): %v", err)
		}
		tcpEchoServer(t, guestLn)

		tv, err := (tuning.Values{}).Set("net.forward.guest_dial_window", "80ms")
		if err != nil {
			t.Fatal(err)
		}
		pf := NewPortForwarder(tv)
		t.Cleanup(func() { _ = pf.Close() })
		if err := pf.PreBind([]PortForwardRule{{
			Proto:     "tcp",
			HostIP:    "127.0.0.1",
			GuestIP:   "10.0.2.77",
			GuestPort: 25436,
		}}); err != nil {
			t.Fatalf("PreBind: %v", err)
		}
		pf.Start(s)

		client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pf.BoundRules()[0].HostPort))))
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer client.Close()
		if err := client.SetDeadline(time.Now().Add(testTimeout)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte("probe")); err != nil {
			t.Fatalf("Write probe: %v", err)
		}
		buf := make([]byte, 16)
		n, err := client.Read(buf)
		if err == nil {
			t.Fatalf("client read %q through explicit GuestIP 10.0.2.77, want no loopback fallback", string(buf[:n]))
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatalf("client read timed out instead of closing after guestDialWindow: %v", err)
		}
	})
}
