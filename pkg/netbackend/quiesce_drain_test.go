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
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

type blockingLinkEndpoint struct {
	*channel.Endpoint
	entered chan struct{}
	release chan struct{}
	writes  atomic.Int64
}

func (b *blockingLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	b.writes.Add(1)
	if b.entered != nil {
		select {
		case b.entered <- struct{}{}:
		default:
		}
		<-b.release
	}
	return pkts.Len(), nil
}

func testPktList() stack.PacketBufferList {
	var pkts stack.PacketBufferList
	pkts.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{}))
	return pkts
}

func TestGatedPausableLinkDrainsDropsAndLatchesClosed(t *testing.T) {
	var paused atomic.Bool
	base := &blockingLinkEndpoint{
		Endpoint: channel.New(4, 1500, ""),
		entered:  make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
	var releaseOnce sync.Once
	releaseWrite := func() { releaseOnce.Do(func() { close(base.release) }) }
	defer releaseWrite()
	defer base.Close()

	gate := &gatedPausableLink{LinkEndpoint: base, paused: &paused}

	inFlightDone := make(chan struct{})
	go func() {
		pkts := testPktList()
		defer pkts.DecRef()
		_, _ = gate.WritePackets(pkts)
		close(inFlightDone)
	}()
	<-base.entered

	paused.Store(true)
	drainDone := make(chan struct{})
	go func() {
		gate.drain()
		close(drainDone)
	}()

	quiet := time.NewTimer(25 * time.Millisecond)
	defer quiet.Stop()
	select {
	case <-drainDone:
		t.Fatal("drain returned while an in-flight WritePackets was still running")
	case <-quiet.C:
	}

	releaseWrite()
	<-inFlightDone
	<-drainDone

	// Writes while paused must drop without reaching base.
	base.entered = nil
	beforeDrop := base.writes.Load()
	pkts := testPktList()
	_, _ = gate.WritePackets(pkts)
	pkts.DecRef()
	if base.writes.Load() != beforeDrop {
		t.Fatal("WritePackets reached base endpoint while paused")
	}

	// Resuming restores delivery; closing latches permanently dropped even when unpaused.
	paused.Store(false)
	pkts = testPktList()
	_, _ = gate.WritePackets(pkts)
	pkts.DecRef()
	if base.writes.Load() != beforeDrop+1 {
		t.Fatal("WritePackets did not resume after unpause")
	}

	gate.close()
	pkts = testPktList()
	_, _ = gate.WritePackets(pkts)
	pkts.DecRef()
	if base.writes.Load() != beforeDrop+1 {
		t.Fatal("WritePackets reached base endpoint after gate.close()")
	}
}

type saveQuiescer interface {
	QuiesceForSave()
	ResumeAfterSave() error
}

func packDNSQueryA(t *testing.T, name string) []byte {
	t.Helper()
	var msg dnsmessage.Message
	msg.Header.ID = 0x5241
	msg.Header.RecursionDesired = true
	msg.Questions = []dnsmessage.Question{{
		Name:  dnsmessage.MustNewName(name + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack DNS query: %v", err)
	}
	return wire
}

func sendDNSUDPQuery(t *testing.T, s *stack.Stack, dst netip.AddrPort, name string, timeout time.Duration) ([]byte, error) {
	t.Helper()
	wire := packDNSQueryA(t, name)
	remote := &tcpip.FullAddress{Addr: dst.Addr(), Port: dst.Port()}
	conn, err := gonet.DialUDP(s, nil, remote, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

type dnsQuiesceHarness struct {
	lookupStarted  chan struct{}
	lookupRelease  chan struct{}
	releaseOnce    sync.Once
	holdOnce       atomic.Bool
	quiesceLookups atomic.Int64
	wantIP         netip.Addr
}

func newDNSQuiesceHarness(wantIP netip.Addr) *dnsQuiesceHarness {
	h := &dnsQuiesceHarness{
		lookupStarted: make(chan struct{}),
		lookupRelease: make(chan struct{}),
		wantIP:        wantIP,
	}
	h.holdOnce.Store(true)
	return h
}

func (h *dnsQuiesceHarness) releaseLookup() {
	h.releaseOnce.Do(func() { close(h.lookupRelease) })
}

func (h *dnsQuiesceHarness) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	switch strings.TrimSuffix(host, ".") {
	case "hold.test":
		if h.holdOnce.CompareAndSwap(true, false) {
			close(h.lookupStarted)
			select {
			case <-h.lookupRelease:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return []netip.Addr{h.wantIP}, nil
	case "quiesce.test":
		h.quiesceLookups.Add(1)
		return []netip.Addr{h.wantIP}, nil
	default:
		return nil, &net.DNSError{IsNotFound: true}
	}
}

func waitQuiesceSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func assertDNSQuiesceDrainsInFlight(t *testing.T, guestStack *stack.Stack, q saveQuiescer, h *dnsQuiesceHarness) {
	t.Helper()
	dnsDst := netip.MustParseAddrPort("10.0.2.3:53")
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseReply := func() { releaseOnce.Do(func() { close(release) }) }
	defer h.releaseLookup()
	defer releaseReply()

	var holdReply atomic.Bool
	holdReply.Store(true)

	// Replies to a closed guest UDP port invoke the default UDP handler
	// synchronously inside hostGate/dnsGate WritePackets. Each subtest owns a
	// fresh stack so the handler stays registered until stack teardown.
	guestStack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, _ *stack.PacketBuffer) bool {
		if id.Remote.Port() == DefaultDNSPort && holdReply.CompareAndSwap(true, false) {
			close(entered)
			<-release
			return true
		}
		return false
	})

	remote := &tcpip.FullAddress{Addr: dnsDst.Addr(), Port: dnsDst.Port()}
	conn, err := gonet.DialUDP(guestStack, nil, remote, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP(hold.test): %v", err)
	}
	if _, err := conn.Write(packDNSQueryA(t, "hold.test")); err != nil {
		_ = conn.Close()
		t.Fatalf("Write(hold.test): %v", err)
	}
	waitQuiesceSignal(t, h.lookupStarted, "DNS relay lookup to start")
	// Close the guest socket before releasing the lookup so the reply misses
	// demux and enters the synchronous transport handler inside the gate.
	_ = conn.Close()
	h.releaseLookup()
	waitQuiesceSignal(t, entered, "in-flight DNS reply to reach guest stack")

	quiesceDone := make(chan struct{})
	go func() {
		q.QuiesceForSave()
		close(quiesceDone)
	}()

	quiet := time.NewTimer(30 * time.Millisecond)
	defer quiet.Stop()
	select {
	case <-quiesceDone:
		t.Fatal("QuiesceForSave returned while an in-flight host DNS delivery was running")
	case <-quiet.C:
	}

	releaseReply()
	waitQuiesceSignal(t, quiesceDone, "QuiesceForSave after releasing in-flight delivery")

	if resp, err := sendDNSUDPQuery(t, guestStack, dnsDst, "quiesce.test", 80*time.Millisecond); err == nil {
		t.Fatalf("received %d-byte DNS reply while backend was quiesced", len(resp))
	}
	if got := h.quiesceLookups.Load(); got != 0 {
		t.Fatalf("DNS relay executed %d lookups while quiesced, want 0", got)
	}

	if err := q.ResumeAfterSave(); err != nil {
		t.Fatalf("ResumeAfterSave: %v", err)
	}
	resp, err := sendDNSUDPQuery(t, guestStack, dnsDst, "quiesce.test", 3*time.Second)
	if err != nil {
		t.Fatalf("post-ResumeAfterSave DNS query failed: %v", err)
	}
	assertDNSAnswerA(t, resp, h.wantIP)
	if got := h.quiesceLookups.Load(); got == 0 {
		t.Fatal("expected DNS lookup after ResumeAfterSave")
	}
}

func TestNATAndWireGuardQuiesceDrainGates(t *testing.T) {
	wantIP := netip.MustParseAddr("192.0.2.42")

	t.Run("NATForwarder", func(t *testing.T) {
		h := newDNSQuiesceHarness(wantIP)
		s, nf, err := NewNATStack(NATConfig{LookupHost: h.lookup})
		if err != nil {
			t.Fatalf("NewNATStack: %v", err)
		}
		defer func() {
			_ = nf.Close()
			s.Destroy()
		}()
		assertDNSQuiesceDrainsInFlight(t, s, nf, h)
	})

	t.Run("WireGuardEndpoint", func(t *testing.T) {
		h := newDNSQuiesceHarness(wantIP)
		guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
		peer := newWGPeer(t, wgPeerOptions{
			key:       peerKey,
			remotePub: guestKey.public,
			addrs:     []netip.Prefix{peerPrefixV4},
			remoteIPs: []netip.Prefix{netip.PrefixFrom(guestPrefixV4.Addr(), 32)},
		})
		wg, err := NewWireGuardEndpoint(WireGuardConfig{
			PrivateKey:    guestKey.private,
			PeerPublicKey: peerKey.public,
			PeerEndpoint:  net.JoinHostPort("127.0.0.1", strconv.Itoa(int(peer.port))),
			GuestIPv4:     guestPrefixV4,
			LookupHost:    h.lookup,
		})
		if err != nil {
			t.Fatalf("NewWireGuardEndpoint: %v", err)
		}
		t.Cleanup(func() { _ = wg.Close() })
		if err := wg.PreBindUDP(); err != nil {
			t.Fatalf("PreBindUDP: %v", err)
		}
		s, err := wg.Start()
		if err != nil {
			t.Fatalf("WireGuardEndpoint.Start: %v", err)
		}
		assertDNSQuiesceDrainsInFlight(t, s, wg, h)
	})
}

func startWireGuardStackDialTestEnv(t *testing.T) (*wgPeer, *WireGuardEndpoint, *stack.Stack) {
	t.Helper()
	guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
	peer := newWGPeer(t, wgPeerOptions{
		key:       peerKey,
		remotePub: guestKey.public,
		addrs:     []netip.Prefix{peerPrefixV4},
		remoteIPs: []netip.Prefix{netip.PrefixFrom(guestPrefixV4.Addr(), 32)},
	})
	wg, err := NewWireGuardEndpoint(WireGuardConfig{
		PrivateKey:    guestKey.private,
		PeerPublicKey: peerKey.public,
		PeerEndpoint:  net.JoinHostPort("127.0.0.1", strconv.Itoa(int(peer.port))),
		GuestIPv4:     guestPrefixV4,
		DNSServers:    []string{peerPrefixV4.Addr().String()},
	})
	if err != nil {
		t.Fatalf("NewWireGuardEndpoint: %v", err)
	}
	t.Cleanup(func() { _ = wg.Close() })
	if err := wg.PreBindUDP(); err != nil {
		t.Fatalf("PreBindUDP: %v", err)
	}
	s, err := wg.Start()
	if err != nil {
		t.Fatalf("WireGuardEndpoint.Start: %v", err)
	}
	return peer, wg, s
}

func assertWireGuardQuiesceSavesCleanly(t *testing.T, wg *WireGuardEndpoint, s *stack.Stack) {
	t.Helper()
	if got := len(s.RegisteredEndpoints()); got != 1 {
		t.Fatalf("before QuiesceForSave: RegisteredEndpoints = %d, want 1 active stackDial socket", got)
	}
	wg.QuiesceForSave()
	if got := len(s.RegisteredEndpoints()); got != 0 {
		t.Fatalf("after QuiesceForSave: RegisteredEndpoints = %d, want 0", got)
	}
	if got := len(s.CleanupEndpoints()); got != 0 {
		t.Fatalf("after QuiesceForSave: CleanupEndpoints = %d, want 0", got)
	}

	s.SetRemoveConf(false)
	s.Pause()
	var buf bytes.Buffer
	_, saveErr := state.Save(context.Background(), &buf, s)
	s.Resume()
	if err := wg.ResumeAfterSave(); err != nil {
		t.Fatalf("ResumeAfterSave: %v", err)
	}
	if saveErr != nil {
		t.Fatalf("state.Save after WireGuardEndpoint.QuiesceForSave: %v", saveErr)
	}
}

func TestWireGuardStackDialQuiesceAllowsStateSave(t *testing.T) {
	t.Run("UDP", func(t *testing.T) {
		peer, wg, s := startWireGuardStackDialTestEnv(t)
		// The peer is already receiving packets. Bind a socket instead of
		// replacing the stack's initialization-only transport handler.
		upstream := listenUDP(t, peer.stack, peerPrefixV4.Addr(), DefaultDNSPort)
		defer upstream.Close()

		dnsDst := &tcpip.FullAddress{Addr: netip.MustParseAddr("10.0.2.3"), Port: DefaultDNSPort}
		conn, err := gonet.DialUDP(s, nil, dnsDst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP(10.0.2.3:53): %v", err)
		}
		if _, err := conn.Write(packDNSQueryA(t, "upstream.test")); err != nil {
			_ = conn.Close()
			t.Fatalf("Write DNS query: %v", err)
		}
		_ = conn.Close()
		if err := upstream.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [512]byte
		n, _, err := upstream.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("read upstream UDP query: %v", err)
		}
		_, question, _, err := parseDNSQuery(buf[:n])
		if err != nil {
			t.Fatalf("parse upstream UDP query: %v", err)
		}
		if question.Name.String() != "upstream.test." || question.Type != dnsmessage.TypeA {
			t.Fatalf("unexpected upstream DNS question: %v", question)
		}

		assertWireGuardQuiesceSavesCleanly(t, wg, s)
	})

	t.Run("TCP", func(t *testing.T) {
		peer, wg, s := startWireGuardStackDialTestEnv(t)
		ln, err := gonet.ListenTCP(peer.stack, fullAddr(peerPrefixV4.Addr(), DefaultDNSPort), ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("ListenTCP(peer:53): %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		upstreamSeen := make(chan struct{}, 1)
		releasePeer := make(chan struct{})
		var peerWG sync.WaitGroup
		t.Cleanup(func() {
			close(releasePeer)
			_ = ln.Close()
			peerWG.Wait()
		})
		peerWG.Go(func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
			if _, err := io.ReadFull(c, msg); err != nil {
				return
			}
			select {
			case upstreamSeen <- struct{}{}:
			default:
			}
			<-releasePeer
		})

		// Use zero-linger abort on the guest client test socket so closing it
		// leaves only the relay's established TCP stackDial socket on s.
		dnsDst := tcpip.FullAddress{Addr: netip.MustParseAddr("10.0.2.3"), Port: DefaultDNSPort}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := dialStackTCPAbortOnClose(ctx, s, dnsDst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("dialStackTCPAbortOnClose(10.0.2.3:53): %v", err)
		}
		wire := packDNSQueryA(t, "upstream-tcp.test")
		framed := make([]byte, 2+len(wire))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(wire)))
		copy(framed[2:], wire)
		if _, err := conn.Write(framed); err != nil {
			_ = conn.Close()
			t.Fatalf("Write framed TCP DNS query: %v", err)
		}
		select {
		case <-upstreamSeen:
		case <-time.After(5 * time.Second):
			_ = conn.Close()
			t.Fatal("timed out waiting for TCP stackDial upstream query to reach peer")
		}
		_ = conn.Close()

		assertWireGuardQuiesceSavesCleanly(t, wg, s)
	})

	t.Run("ResumeAfterSaveNoOpAfterClose", func(t *testing.T) {
		_, wg, _ := startWireGuardStackDialTestEnv(t)
		if err := wg.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := wg.ResumeAfterSave(); err != nil {
			t.Fatalf("ResumeAfterSave after Close = %v, want nil", err)
		}
		if !wg.dnsPaused.Load() {
			t.Fatal("ResumeAfterSave cleared dnsPaused on a closed WireGuardEndpoint")
		}
	})
}
