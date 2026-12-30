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
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

// UDPEgressFilter keeps a denied flow from any host dial, and the virtual
// resolver keeps answering. A sandbox with a StreamInterceptor relays packets
// natively; one with a policy and a shaper relays them through the packet link.
func TestNATUDPEgressFilterDropsDeniedFlowBeforeHostDial(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  func(t *testing.T) NATConfig
	}{
		{"stream interceptor", func(*testing.T) NATConfig {
			return NATConfig{StreamInterceptor: func(context.Context, string, net.Conn, net.Conn) error { return nil }}
		}},
		{"policy and shaper", func(t *testing.T) NATConfig {
			policy := NewNATPolicy(nil, netip.AddrPort{})
			shaper := NewBandwidthShaper(BandwidthRates{})
			t.Cleanup(policy.Close)
			t.Cleanup(shaper.Close)
			return NATConfig{Policy: policy, Bandwidth: shaper}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) { testNATUDPEgressFilter(t, tc.cfg(t)) })
	}
}

// UDPEgressFlowFilter gets the port that the guest sends from, and what it
// denies is not dialed.
func TestNATUDPEgressFlowFilterSeesSource(t *testing.T) {
	allowedHost, deniedHost := newUDPEndpoint(t), newUDPEndpoint(t)
	deniedPort := uint16(deniedHost.addr().Port)
	var mu sync.Mutex
	sources := map[uint16]netip.AddrPort{}
	var dialed []string
	s, nf, err := NewNATStack(NATConfig{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		UDPEgressFlowFilter: func(src, dst netip.AddrPort) bool {
			mu.Lock()
			sources[dst.Port()] = src
			mu.Unlock()
			return dst.Port() != deniedPort
		},
	})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer s.Close()
	defer nf.Close()

	want := map[uint16]uint16{}
	for _, host := range []uint16{deniedPort, uint16(allowedHost.addr().Port)} {
		conn, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{NIC: Eth0NICID, Addr: hostGatewayAddr, Port: host}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		want[host] = uint16(conn.LocalAddr().(*net.UDPAddr).Port)
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := allowedHost.recv(); got != "hello" {
		t.Fatalf("allowed host received %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	for host, port := range want {
		if got := sources[host]; got.Port() != port || got.Addr() != netip.MustParseAddr("10.0.2.15") {
			t.Errorf("filter saw %v as the source of the flow to port %d, want 10.0.2.15:%d", got, host, port)
		}
	}
	if len(dialed) != 1 {
		t.Errorf("forwarder dialed %v, want only the allowed host", dialed)
	}
}

func testNATUDPEgressFilter(t *testing.T, cfg NATConfig) {
	dns := startFakeDNSServer(t, answerWith("192.0.2.9"))
	allowedHost, deniedHost := newUDPEndpoint(t), newUDPEndpoint(t)
	allowedPort, deniedPort := uint16(allowedHost.addr().Port), uint16(deniedHost.addr().Port)
	deniedTarget := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), deniedPort)

	var mu sync.Mutex
	var filtered, dialed []string
	dialer := &net.Dialer{}
	cfg.DNSServers = []string{dns.addr}
	cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, network+" "+address)
		mu.Unlock()
		return dialer.DialContext(ctx, network, address)
	}
	cfg.UDPEgressFilter = func(dst netip.AddrPort) bool {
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

	sendFromGuest := func(dst tcpip.FullAddress, payload []byte) *gonet.UDPConn {
		t.Helper()
		conn, err := gonet.DialUDP(s, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("guest dial %v: %v", dst, err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("guest send to %v: %v", dst, err)
		}
		return conn
	}
	gateway := func(port uint16) tcpip.FullAddress {
		return tcpip.FullAddress{NIC: Eth0NICID, Addr: hostGatewayAddr, Port: port}
	}

	// The guest sends the denied datagram first. The link delivers in order,
	// so the forwarder has decided it once the allowed datagram arrives.
	sendFromGuest(gateway(deniedPort), []byte("denied"))
	sendFromGuest(gateway(allowedPort), []byte("allowed"))
	if got, _ := allowedHost.recv(); got != "allowed" {
		t.Fatalf("allowed host received %q, want %q", got, "allowed")
	}

	resolver := sendFromGuest(tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: DefaultDNSPort}, buildDNSQuery(7, "filtered.example.test", dnsTypeA))
	if err := resolver.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 512)
	n, err := resolver.Read(answer)
	if err != nil {
		t.Fatalf("read the answer of the virtual resolver: %v", err)
	}
	if got := answerIPs(t, answer[:n]); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.9")}) {
		t.Fatalf("virtual resolver answered %v, want 192.0.2.9", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(filtered, deniedTarget.String()) {
		t.Errorf("filter saw %v, want the host dial address %s of the denied flow", filtered, deniedTarget)
	}
	if slices.Contains(dialed, "udp "+deniedTarget.String()) {
		t.Errorf("forwarder dialed %v, want no dial of the denied flow %s", dialed, deniedTarget)
	}
	for _, dst := range filtered {
		if dst == dns.addr || netip.MustParseAddrPort(dst).Port() == DefaultDNSPort {
			t.Errorf("filter saw resolver traffic %s, want the virtual resolver to bypass it", dst)
		}
	}
}
