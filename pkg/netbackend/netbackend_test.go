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
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestNATForwarderHostGatewayAndInboundPortForward(t *testing.T) {
	// 1. Start a host TCP echo server on 127.0.0.1:0.
	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer func() {
		_ = hostLn.Close()
	}()
	hostPort := uint16(hostLn.Addr().(*net.TCPAddr).Port)

	go func() {
		conn, acceptErr := hostLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			_ = conn.Close()
		}()
		_, _ = io.Copy(conn, conn)
	}()

	// 2. Create Netstack with Track A NAT forwarder.
	s, natFwd, err := NewNATStack(NATConfig{IsolateLAN: false})
	if err != nil {
		t.Fatalf("NewNATStack failed: %v", err)
	}
	defer func() {
		_ = natFwd.Close()
		s.Close()
	}()

	// 3. Dial outbound from Netstack to 10.0.2.2:hostPort (host.docker.internal).
	gwAddr := tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}),
		Port: hostPort,
	}
	guestOutConn, err := gonet.DialTCP(s, gwAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialTCP to 10.0.2.2:%d failed: %v", hostPort, err)
	}
	wantMsg := []byte("hello-host-gateway")
	if _, err := guestOutConn.Write(wantMsg); err != nil {
		t.Fatalf("guestOutConn.Write failed: %v", err)
	}
	gotMsg := make([]byte, len(wantMsg))
	if _, err := io.ReadFull(guestOutConn, gotMsg); err != nil {
		t.Fatalf("io.ReadFull from host echo failed: %v", err)
	}
	_ = guestOutConn.Close()
	if !bytes.Equal(gotMsg, wantMsg) {
		t.Fatalf("echoed payload = %q, want %q", gotMsg, wantMsg)
	}

	// 4. Listen inside Netstack on 10.0.2.15:8080 and forward inbound -p 0:8080.
	guestListenAddr := tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
		Port: 8080,
	}
	guestLn, err := gonet.ListenTCP(s, guestListenAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.ListenTCP failed: %v", err)
	}
	defer func() {
		_ = guestLn.Close()
	}()

	go func() {
		gc, acceptErr := guestLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			_ = gc.Close()
		}()
		_, _ = gc.Write([]byte("guest-http-200-ok"))
	}()

	rule, err := ParsePortForwardRule("127.0.0.1:0:8080/tcp")
	if err != nil {
		t.Fatalf("ParsePortForwardRule failed: %v", err)
	}
	pf := NewPortForwarder(tuning.Values{})
	defer func() {
		_ = pf.Close()
	}()
	if err := pf.PreBind([]PortForwardRule{rule}); err != nil {
		t.Fatalf("PreBind failed: %v", err)
	}
	pf.Start(s)

	bound := pf.BoundRules()
	if len(bound) != 1 || bound[0].HostPort == 0 {
		t.Fatalf("BoundRules() = %+v, want 1 bound port", bound)
	}

	hostClient, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", bound[0].HostPort), 3*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout to forwarded host port failed: %v", err)
	}
	defer func() {
		_ = hostClient.Close()
	}()
	resp, err := io.ReadAll(hostClient)
	if err != nil {
		t.Fatalf("io.ReadAll from forwarded port failed: %v", err)
	}
	if string(resp) != "guest-http-200-ok" {
		t.Fatalf("forwarded response = %q, want %q", string(resp), "guest-http-200-ok")
	}
}

func TestNATIsolateLANPolicy(t *testing.T) {
	nf := &NATForwarder{cfg: NATConfig{IsolateLAN: true}}
	blocked := []string{"10.0.2.2", "10.0.2.15", "127.0.0.1", "192.168.1.1", "172.16.0.5", "169.254.169.254"}
	for _, ipStr := range blocked {
		if _, err := nf.ResolveOutboundTarget(netip.MustParseAddr(ipStr), 443); err == nil {
			t.Fatalf("ResolveOutboundTarget(%s) succeeded under IsolateLAN, want error", ipStr)
		}
	}
	target, err := nf.ResolveOutboundTarget(netip.MustParseAddr("1.1.1.1"), 443)
	if err != nil || target != "1.1.1.1:443" {
		t.Fatalf("ResolveOutboundTarget(1.1.1.1) = (%q, %v), want (\"1.1.1.1:443\", nil)", target, err)
	}
}

// TestNATGuestLocalAddressesNeverReachHostServices proves that a guest dial to
// its own loopback or its own address fails while a host service listens on
// the same port. Netstack hands such a SYN to the forwarder when no guest
// socket listens, so a plain dial would reach the host service.
func TestNATGuestLocalAddressesNeverReachHostServices(t *testing.T) {
	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer func() {
		_ = hostLn.Close()
	}()
	hostPort := uint16(hostLn.Addr().(*net.TCPAddr).Port)
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			conn, acceptErr := hostLn.Accept()
			if acceptErr != nil {
				return
			}
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	s, natFwd, err := NewNATStack(NATConfig{IsolateLAN: false})
	if err != nil {
		t.Fatalf("NewNATStack failed: %v", err)
	}
	defer func() {
		_ = natFwd.Close()
		s.Close()
	}()

	for _, guestLocal := range [][4]byte{{127, 0, 0, 1}, {10, 0, 2, 15}} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{Addr: tcpip.AddrFrom4(guestLocal), Port: hostPort}, ipv4.ProtocolNumber)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Errorf("guest dial to %v:%d succeeded, want a refused connection", net.IP(guestLocal[:]), hostPort)
		}
	}
	select {
	case <-accepted:
		t.Error("the host service accepted a connection from a guest dial to a guest-local address")
	case <-time.After(200 * time.Millisecond):
	}

	nf := &NATForwarder{}
	for _, ipStr := range []string{"::1", "0.0.0.0", "::"} {
		if _, err := nf.ResolveOutboundTarget(netip.MustParseAddr(ipStr), hostPort); err == nil {
			t.Errorf("ResolveOutboundTarget(%s) succeeded, want an error", ipStr)
		}
	}
	if target, err := nf.ResolveOutboundTarget(netip.MustParseAddr(HostGatewayIPv4), hostPort); err != nil || target != fmt.Sprintf("127.0.0.1:%d", hostPort) {
		t.Errorf("ResolveOutboundTarget(gateway) = (%q, %v), want the host loopback", target, err)
	}
}

func TestNATVirtualDNSRelayUDPAndTCP(t *testing.T) {
	s, natFwd, err := NewNATStack(NATConfig{
		IsolateLAN: true,
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "registry.internal.corp" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		},
	})
	if err != nil {
		t.Fatalf("NewNATStack failed: %v", err)
	}
	defer func() {
		_ = natFwd.Close()
		s.Close()
	}()

	// Build an RFC 1035 A-record query for registry.internal.corp.
	var q []byte
	q = append(q,
		0x12, 0x34, // ID
		0x01, 0x00, // Standard query, RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	)
	for _, label := range []string{"registry", "internal", "corp"} {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN

	dnsAddr := tcpip.FullAddress{
		NIC:  Eth0NICID,
		Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}),
		Port: 53,
	}

	// 1. Verify UDP DNS query to 10.0.2.3:53 succeeds even under IsolateLAN=true.
	uConn, err := gonet.DialUDP(s, nil, &dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialUDP to 10.0.2.3:53 failed: %v", err)
	}
	defer func() {
		_ = uConn.Close()
	}()
	if _, err := uConn.Write(q); err != nil {
		t.Fatalf("uConn.Write DNS query failed: %v", err)
	}
	_ = uConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp := make([]byte, 512)
	n, err := uConn.Read(resp)
	if err != nil {
		t.Fatalf("uConn.Read DNS response failed: %v", err)
	}
	if n < 16 || binary.BigEndian.Uint16(resp[0:2]) != 0x1234 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("unexpected UDP DNS response header: len=%d id=0x%x ancount=%d", n, binary.BigEndian.Uint16(resp[0:2]), binary.BigEndian.Uint16(resp[6:8]))
	}
	gotIP := netip.AddrFrom4([4]byte{resp[n-4], resp[n-3], resp[n-2], resp[n-1]})
	if gotIP != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("resolved UDP DNS IP = %s, want 198.51.100.42", gotIP)
	}

	// 2. Verify TCP DNS query to 10.0.2.3:53.
	tConn, err := gonet.DialTCP(s, dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialTCP to 10.0.2.3:53 failed: %v", err)
	}
	defer func() {
		_ = tConn.Close()
	}()
	tcpFrame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(tcpFrame[0:2], uint16(len(q)))
	copy(tcpFrame[2:], q)
	if _, err := tConn.Write(tcpFrame); err != nil {
		t.Fatalf("tConn.Write DNS query failed: %v", err)
	}
	var lenHdr [2]byte
	if _, err := io.ReadFull(tConn, lenHdr[:]); err != nil {
		t.Fatalf("io.ReadFull TCP DNS length failed: %v", err)
	}
	tcpResp := make([]byte, binary.BigEndian.Uint16(lenHdr[:]))
	if _, err := io.ReadFull(tConn, tcpResp); err != nil {
		t.Fatalf("io.ReadFull TCP DNS body failed: %v", err)
	}
	gotTCPIP := netip.AddrFrom4([4]byte{tcpResp[len(tcpResp)-4], tcpResp[len(tcpResp)-3], tcpResp[len(tcpResp)-2], tcpResp[len(tcpResp)-1]})
	if gotTCPIP != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("resolved TCP DNS IP = %s, want 198.51.100.42", gotTCPIP)
	}
}

func TestNATResolveOutboundTargetRejectsSpecialAddresses(t *testing.T) {
	alwaysBlocked := []string{
		"0.0.0.0",
		"0.0.0.1",
		"0.123.45.67",
		"0.255.255.255",
		"::ffff:0.0.0.1",
		"::ffff:0.255.255.255",
		"255.255.255.255",
		"::ffff:255.255.255.255",
		"fe80::1%eth0",
		"2001:db8::1%eth0",
		"::ffff:1.1.1.1%eth0",
		"::ffff:10.0.2.2%eth0",
	}
	for _, isolateLAN := range []bool{false, true} {
		nf := &NATForwarder{cfg: NATConfig{IsolateLAN: isolateLAN}}
		for _, ipStr := range alwaysBlocked {
			ip := netip.MustParseAddr(ipStr)
			if _, err := nf.ResolveOutboundTarget(ip, 443); err == nil {
				t.Errorf("ResolveOutboundTarget(%s, 443) with IsolateLAN=%v succeeded, want error", ipStr, isolateLAN)
			}
			if _, err := nf.resolveOutboundTarget(header.UDPProtocolNumber, ip, 53); err == nil {
				t.Errorf("resolveOutboundTarget(UDP, %s, 53) with IsolateLAN=%v succeeded, want error", ipStr, isolateLAN)
			}
			if _, err := nf.resolveOutboundTarget(0, ip, 0); err == nil {
				t.Errorf("resolveOutboundTarget(proto=0, %s, 0) with IsolateLAN=%v succeeded, want error", ipStr, isolateLAN)
			}
		}

		// IP-only proto=0 lookups keep public ICMP destinations allowed.
		for _, ipStr := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
			ip := netip.MustParseAddr(ipStr)
			got, err := nf.resolveOutboundTarget(0, ip, 0)
			if err != nil {
				t.Errorf("resolveOutboundTarget(proto=0, %s, 0) with IsolateLAN=%v failed: %v", ipStr, isolateLAN, err)
			} else if got != netip.AddrPortFrom(ip, 0) {
				t.Errorf("resolveOutboundTarget(proto=0, %s, 0) = %v, want %v", ipStr, got, netip.AddrPortFrom(ip, 0))
			}
		}
	}

	// Verify the IsolateLAN false vs true differential matrix for gateway and multicast.
	nfOpen := &NATForwarder{cfg: NATConfig{IsolateLAN: false}}
	nfIsolated := &NATForwarder{cfg: NATConfig{IsolateLAN: true}}

	gw := netip.MustParseAddr(HostGatewayIPv4)
	if got, err := nfOpen.ResolveOutboundTarget(gw, 8080); err != nil || got != "127.0.0.1:8080" {
		t.Errorf("open ResolveOutboundTarget(gateway, 8080) = (%q, %v), want 127.0.0.1:8080", got, err)
	}
	if got, err := nfOpen.resolveOutboundTarget(header.UDPProtocolNumber, gw, 8080); err != nil || got != netip.MustParseAddrPort("127.0.0.1:8080") {
		t.Errorf("open resolveOutboundTarget(UDP, gateway, 8080) = (%v, %v), want 127.0.0.1:8080", got, err)
	}
	if got, err := nfOpen.resolveOutboundTarget(0, gw, 0); err != nil || got != netip.MustParseAddrPort("127.0.0.1:0") {
		t.Errorf("open resolveOutboundTarget(proto=0, gateway, 0) = (%v, %v), want 127.0.0.1:0", got, err)
	}
	if _, err := nfIsolated.ResolveOutboundTarget(gw, 8080); err == nil {
		t.Error("isolated ResolveOutboundTarget(gateway, 8080) succeeded, want error")
	}
	if _, err := nfIsolated.resolveOutboundTarget(header.UDPProtocolNumber, gw, 8080); err == nil {
		t.Error("isolated resolveOutboundTarget(UDP, gateway, 8080) succeeded, want error")
	}
	if _, err := nfIsolated.resolveOutboundTarget(0, gw, 0); err == nil {
		t.Error("isolated resolveOutboundTarget(proto=0, gateway, 0) succeeded, want error")
	}

	// IsolateLAN rejects multicast destinations while non-isolated mode allows them.
	multicast := []string{"239.255.255.250", "::ffff:239.255.255.250", "ff05::2", "ff01::1"}
	for _, ipStr := range multicast {
		ip := netip.MustParseAddr(ipStr)
		if _, err := nfOpen.ResolveOutboundTarget(ip, 1900); err != nil {
			t.Errorf("open ResolveOutboundTarget(%s, 1900) failed: %v", ipStr, err)
		}
		if _, err := nfOpen.resolveOutboundTarget(header.UDPProtocolNumber, ip, 1900); err != nil {
			t.Errorf("open resolveOutboundTarget(UDP, %s, 1900) failed: %v", ipStr, err)
		}
		if _, err := nfOpen.resolveOutboundTarget(0, ip, 0); err != nil {
			t.Errorf("open resolveOutboundTarget(proto=0, %s, 0) failed: %v", ipStr, err)
		}
		if _, err := nfIsolated.ResolveOutboundTarget(ip, 1900); err == nil {
			t.Errorf("isolated ResolveOutboundTarget(%s, 1900) succeeded, want error", ipStr)
		}
		if _, err := nfIsolated.resolveOutboundTarget(header.UDPProtocolNumber, ip, 1900); err == nil {
			t.Errorf("isolated resolveOutboundTarget(UDP, %s, 1900) succeeded, want error", ipStr)
		}
		if _, err := nfIsolated.resolveOutboundTarget(0, ip, 0); err == nil {
			t.Errorf("isolated resolveOutboundTarget(proto=0, %s, 0) succeeded, want error", ipStr)
		}
	}

	// isBlockedHostAddr matches the special addresses that resolveOutboundTarget rejects.
	for _, ipStr := range append(append([]string(nil), alwaysBlocked...), multicast...) {
		if !isBlockedHostAddr(netip.MustParseAddr(ipStr), nil) {
			t.Errorf("isBlockedHostAddr(%s) = false, want true", ipStr)
		}
	}
	for _, ipStr := range []string{"1.1.1.1", "::ffff:1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedHostAddr(netip.MustParseAddr(ipStr), nil) {
			t.Errorf("isBlockedHostAddr(%s) = true, want false", ipStr)
		}
	}
}

func TestNATResolveOutboundTargetRejectsPortZeroWithPolicy(t *testing.T) {
	ctrlAddr := netip.MustParseAddrPort("127.0.0.1:7401")
	compiled := compileNATPolicyForTest(t, NATPolicyConfig{
		Egress:  NATPolicyDirectionConfig{Default: "allow"},
		Ingress: NATPolicyDirectionConfig{Default: "allow"},
	})
	policy := NewNATPolicy(compiled, ctrlAddr)
	t.Cleanup(policy.Close)

	forwarders := []struct {
		name string
		nf   *NATForwarder
	}{
		{"no-policy", &NATForwarder{}},
		{"policy-with-control", &NATForwarder{cfg: NATConfig{Policy: policy}}},
		{"standalone-control", &NATForwarder{cfg: NATConfig{ControlTCPAddr: ctrlAddr}}},
		{"isolated-with-policy", &NATForwarder{cfg: NATConfig{IsolateLAN: true, Policy: policy}}},
	}
	for _, tc := range forwarders {
		t.Run(tc.name, func(t *testing.T) {
			for _, ipStr := range []string{"1.1.1.1", HostGatewayIPv4, "::ffff:1.1.1.1"} {
				ip := netip.MustParseAddr(ipStr)
				if _, err := tc.nf.ResolveOutboundTarget(ip, 0); err == nil {
					t.Errorf("ResolveOutboundTarget(%s, 0) succeeded, want error", ipStr)
				}
				if _, err := tc.nf.resolveOutboundTarget(header.UDPProtocolNumber, ip, 0); err == nil {
					t.Errorf("resolveOutboundTarget(UDP, %s, 0) succeeded, want error", ipStr)
				}
			}
			if tc.name != "no-policy" {
				if _, err := tc.nf.ResolveOutboundTarget(netip.MustParseAddr(HostGatewayIPv4), ctrlAddr.Port()); err == nil {
					t.Errorf("ResolveOutboundTarget(gateway, %d) reached control listener", ctrlAddr.Port())
				}
			}
		})
	}

	// allowsNATHostDial rejects port 0 and invalid targets for TCP and UDP.
	for _, target := range []netip.AddrPort{
		{},
		netip.MustParseAddrPort("127.0.0.1:0"),
		netip.MustParseAddrPort("1.1.1.1:0"),
	} {
		if allowsNATHostDial(header.TCPProtocolNumber, target, policy, ctrlAddr) {
			t.Errorf("allowsNATHostDial(TCP, %v, policy) = true, want false", target)
		}
		if allowsNATHostDial(header.UDPProtocolNumber, target, policy, ctrlAddr) {
			t.Errorf("allowsNATHostDial(UDP, %v, policy) = true, want false", target)
		}
	}
	if allowsNATHostDial(0, netip.AddrPort{}, policy, ctrlAddr) {
		t.Error("allowsNATHostDial(proto=0, invalid) = true, want false")
	}
	if !allowsNATHostDial(0, netip.MustParseAddrPort("1.1.1.1:0"), policy, ctrlAddr) {
		t.Error("allowsNATHostDial(proto=0, 1.1.1.1:0) = false, want true")
	}
}

func TestNATForwarderLivePacketsBlockSpecialTargetsAndPortZero(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		var mu sync.Mutex
		var dialed []string
		s, nf, err := NewNATStack(NATConfig{
			IsolateLAN: true,
			DNSServers: []string{"192.0.2.53:53"},
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, addr)
				mu.Unlock()
				return nil, net.ErrClosed
			},
		})
		if err != nil {
			t.Fatalf("NewNATStack: %v", err)
		}
		t.Cleanup(func() {
			_ = nf.Close()
			s.Close()
		})

		blocked := []struct {
			ip   [4]byte
			port uint16
		}{
			{[4]byte{0, 0, 0, 1}, 80},
			{[4]byte{255, 255, 255, 255}, 80},
			{[4]byte{239, 255, 255, 250}, 1900},
			{[4]byte{1, 1, 1, 1}, 0},
			{[4]byte{10, 0, 2, 2}, 0},
		}
		for _, dst := range blocked {
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			conn, dialErr := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{
				Addr: tcpip.AddrFrom4(dst.ip),
				Port: dst.port,
			}, ipv4.ProtocolNumber)
			cancel()
			if dialErr == nil {
				_ = conn.Close()
				t.Fatalf("guest TCP dial to %v:%d succeeded, want failure", dst.ip, dst.port)
			}
		}

		ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
		conn, _ := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{
			Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 1}),
			Port: 80,
		}, ipv4.ProtocolNumber)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}

		mu.Lock()
		got := slices.Clone(dialed)
		mu.Unlock()
		if !slices.Equal(got, []string{"198.51.100.1:80"}) {
			t.Fatalf("TCP dialed targets = %v, want [198.51.100.1:80]", got)
		}
	})

	t.Run("udp", func(t *testing.T) {
		var mu sync.Mutex
		var dialed []string
		f := natPacketFamilies()[0]
		s, _ := newNATPacketTestStack(t, f, NATConfig{
			IsolateLAN: true,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				mu.Lock()
				dialed = append(dialed, addr)
				mu.Unlock()
				return nil, net.ErrClosed
			},
		})
		cases := []struct {
			dst  tcpip.Address
			port uint16
		}{
			{tcpip.AddrFrom4([4]byte{0, 0, 0, 1}), 53},
			{tcpip.AddrFrom4([4]byte{255, 255, 255, 255}), 53},
			{tcpip.AddrFrom4([4]byte{239, 255, 255, 250}), 1900},
			{tcpip.AddrFrom4([4]byte{1, 1, 1, 1}), 0},
			{hostGatewayAddr, 0},
			{tcpip.AddrFrom4([4]byte{198, 51, 100, 1}), 5353},
		}
		for _, tc := range cases {
			udp := natTestUDP(f.guest, tc.dst, 40001, tc.port, "payload")
			f.send(t, s, Eth0NICID, f.packet(f.guest, tc.dst, header.UDPProtocolNumber, udp, 0, false))
		}
		mu.Lock()
		got := slices.Clone(dialed)
		mu.Unlock()
		if !slices.Equal(got, []string{"198.51.100.1:5353"}) {
			t.Fatalf("UDP dialed targets = %v, want [198.51.100.1:5353]", got)
		}
	})

	for _, withPolicy := range []bool{false, true} {
		name := "icmp-no-policy"
		if withPolicy {
			name = "icmp-with-policy"
		}
		t.Run(name, func(t *testing.T) {
			f := natPacketFamilies()[0]
			cfg := NATConfig{IsolateLAN: true}
			if withPolicy {
				compiled := compileNATPolicyForTest(t, NATPolicyConfig{
					Egress:  NATPolicyDirectionConfig{Default: "allow"},
					Ingress: NATPolicyDirectionConfig{Default: "allow"},
				})
				p := NewNATPolicy(compiled, netip.AddrPort{})
				t.Cleanup(p.Close)
				cfg.Policy = p
			}
			s, nf := newNATPacketTestStack(t, f, cfg)
			buildEcho := func() []byte {
				p := make([]byte, header.ICMPv4MinimumSize+4)
				icmp := header.ICMPv4(p)
				icmp.SetType(header.ICMPv4Echo)
				icmp.SetChecksum(^checksum.Checksum(p, 0))
				return p
			}
			for _, dst := range [][4]byte{
				{0, 0, 0, 1},
				{255, 255, 255, 255},
				{239, 255, 255, 250},
			} {
				addr := tcpip.AddrFrom4(dst)
				f.send(t, s, Eth0NICID, f.packet(f.guest, addr, header.ICMPv4ProtocolNumber, buildEcho(), 0, false))
			}
			if got := nf.stack.Stats().ICMP.V4.PacketsReceived.EchoRequest.Value(); got != 0 {
				t.Fatalf("blocked ICMP echo requests delivered = %d, want 0", got)
			}
			pub := tcpip.AddrFrom4([4]byte{198, 51, 100, 1})
			f.send(t, s, Eth0NICID, f.packet(f.guest, pub, header.ICMPv4ProtocolNumber, buildEcho(), 0, false))
			if got := nf.stack.Stats().ICMP.V4.PacketsReceived.EchoRequest.Value(); got != 1 {
				t.Fatalf("public ICMP echo requests delivered = %d, want 1", got)
			}
		})
	}
}
