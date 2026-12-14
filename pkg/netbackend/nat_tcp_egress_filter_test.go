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
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestNATTCPEgressFilterDropsDeniedFlowBeforeHostDial(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  func(t *testing.T, intercepted *atomic.Int64) NATConfig
	}{
		{"stream interceptor", func(_ *testing.T, intercepted *atomic.Int64) NATConfig {
			return NATConfig{
				StreamInterceptor: func(ctx context.Context, _ string, guestConn, hostConn net.Conn) error {
					intercepted.Add(1)
					relayBidirectional(ctx, guestConn, hostConn, nil)
					return nil
				},
			}
		}},
		{"policy and shaper", func(t *testing.T, _ *atomic.Int64) NATConfig {
			policy := NewNATPolicy(nil, netip.AddrPort{})
			shaper := NewBandwidthShaper(BandwidthRates{})
			t.Cleanup(policy.Close)
			t.Cleanup(shaper.Close)
			return NATConfig{Policy: policy, Bandwidth: shaper}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { testNATTCPEgressFilter(t, tc.cfg) })
	}
}

func testNATTCPEgressFilter(t *testing.T, makeCfg func(t *testing.T, intercepted *atomic.Int64) NATConfig) {
	dns := startFakeDNSServer(t, answerWith("192.0.2.10"))

	startEcho := func() (uint16, *atomic.Int64) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		var accepts atomic.Int64
		go func() {
			for {
				c, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				accepts.Add(1)
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port), &accepts
	}

	allowedPort, allowedAccepts := startEcho()
	deniedPort, deniedAccepts := startEcho()
	deniedTarget := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), deniedPort)

	var intercepted atomic.Int64
	var mu sync.Mutex
	var filtered, dialed []string
	dialer := &net.Dialer{}

	cfg := makeCfg(t, &intercepted)
	cfg.DNSServers = []string{dns.addr}
	cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, network+" "+address)
		mu.Unlock()
		return dialer.DialContext(ctx, network, address)
	}
	cfg.TCPEgressFilter = func(dst netip.AddrPort) bool {
		mu.Lock()
		filtered = append(filtered, dst.String())
		mu.Unlock()
		return dst.Port() == allowedPort
	}

	s, nf, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer s.Close()
	defer nf.Close()

	// Denied TCP connection must drop silently (timeout, not reset) with zero
	// host dials and zero StreamInterceptor calls.
	denyCtx, denyCancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer denyCancel()
	if deniedConn, err := gonet.DialContextTCP(denyCtx, s, tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: hostGatewayAddr,
		Port: deniedPort,
	}, ipv4.ProtocolNumber); err == nil {
		_ = deniedConn.Close()
		t.Fatalf("denied TCP dial unexpectedly succeeded")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("denied TCP dial error = %v, want context.DeadlineExceeded (silent drop)", err)
	}

	// Allowed TCP connection succeeds and relays data.
	allowCtx, allowCancel := context.WithTimeout(t.Context(), testTimeout)
	defer allowCancel()
	conn, err := gonet.DialContextTCP(allowCtx, s, tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: hostGatewayAddr,
		Port: allowedPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("allowed TCP dial failed: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		_ = conn.Close()
		t.Fatalf("allowed TCP write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		_ = conn.Close()
		t.Fatalf("allowed TCP read: %v", err)
	}
	_ = conn.Close()
	if string(reply) != "ping" {
		t.Fatalf("allowed TCP echo = %q, want ping", reply)
	}

	// Virtual TCP DNS at 10.0.2.3:53 bypasses TCPEgressFilter.
	dnsConn, err := gonet.DialContextTCP(allowCtx, s, tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: netip.AddrFrom4([4]byte{10, 0, 2, 3}),
		Port: DefaultDNSPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("TCP DNS dial failed: %v", err)
	}
	defer func() { _ = dnsConn.Close() }()
	q := buildDNSQuery(11, "tcpfilter.example.test", dnsTypeA)
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := dnsConn.Write(frame); err != nil {
		t.Fatalf("TCP DNS write: %v", err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(dnsConn, hdr[:]); err != nil {
		t.Fatalf("TCP DNS read len: %v", err)
	}
	ans := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(dnsConn, ans); err != nil {
		t.Fatalf("TCP DNS read body: %v", err)
	}
	if got := answerIPs(t, ans); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) {
		t.Fatalf("TCP DNS answered %v, want [192.0.2.10]", got)
	}

	if deniedAccepts.Load() != 0 {
		t.Errorf("denied host accepted %d connections, want 0", deniedAccepts.Load())
	}
	if allowedAccepts.Load() == 0 {
		t.Errorf("allowed host accepted 0 connections, want >= 1")
	}
	if cfg.StreamInterceptor != nil && intercepted.Load() != 1 {
		t.Errorf("StreamInterceptor invoked %d times, want 1 (allowed flow only)", intercepted.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(filtered, deniedTarget.String()) {
		t.Errorf("filter saw %v, want host target %s", filtered, deniedTarget)
	}
	if slices.Contains(dialed, "tcp "+deniedTarget.String()) {
		t.Errorf("DialContext dialed denied TCP target %s: %v", deniedTarget, dialed)
	}
}

// TestNATTCPEgressResetRefusesDeniedFlowBeforeHostDial denies one port and
// admits another with TCPEgressReset set. The guest sees a refusal at once for
// the denied port, and the host sees no dial for it. The admitted port still
// connects, and the host sees its dial.
func TestNATTCPEgressResetRefusesDeniedFlowBeforeHostDial(t *testing.T) {
	// The kernel completes the handshake of a host dial in the backlog, so a
	// listener needs no Accept.
	listen := func() uint16 {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return uint16(ln.Addr().(*net.TCPAddr).Port)
	}
	allowedPort, deniedPort := listen(), listen()

	var allowedDials, deniedDials atomic.Int64
	dialer := &net.Dialer{}
	s, nf, err := NewNATStack(NATConfig{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			switch address {
			case net.JoinHostPort("127.0.0.1", strconv.Itoa(int(allowedPort))):
				allowedDials.Add(1)
			case net.JoinHostPort("127.0.0.1", strconv.Itoa(int(deniedPort))):
				deniedDials.Add(1)
			}
			return dialer.DialContext(ctx, network, address)
		},
		TCPEgressFilter: func(dst netip.AddrPort) bool { return dst.Port() == allowedPort },
		TCPEgressReset:  true,
	})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer s.Close()
	defer nf.Close()

	// A drop would end this dial at the deadline, so a refusal is the only way
	// to see a different error.
	denyCtx, denyCancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer denyCancel()
	deniedConn, err := gonet.DialContextTCP(denyCtx, s, tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: hostGatewayAddr,
		Port: deniedPort,
	}, ipv4.ProtocolNumber)
	if err == nil {
		_ = deniedConn.Close()
		t.Fatalf("denied TCP dial unexpectedly succeeded")
	}
	if errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "connection was refused") {
		t.Fatalf("denied TCP dial error = %v, want connection was refused", err)
	}

	// The forwarder completes the guest handshake only after the host dial
	// succeeds, so the dial counter is final when this dial returns.
	allowCtx, allowCancel := context.WithTimeout(t.Context(), testTimeout)
	defer allowCancel()
	conn, err := gonet.DialContextTCP(allowCtx, s, tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: hostGatewayAddr,
		Port: allowedPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("allowed TCP dial: %v", err)
	}
	_ = conn.Close()

	if n := deniedDials.Load(); n != 0 {
		t.Errorf("host dials of the denied port = %d, want 0", n)
	}
	if n := allowedDials.Load(); n != 1 {
		t.Errorf("host dials of the admitted port = %d, want 1", n)
	}
}
