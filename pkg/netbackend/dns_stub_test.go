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
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func TestParseAndValidateDNSStubAddrs(t *testing.T) {
	got, err := ParseDNSStubAddrs([]string{"", "127.0.0.11", "127.0.0.11:53", "10.0.2.3:53", "127.0.0.11:5353", "[::ffff:10.0.2.53]:53"})
	if err != nil {
		t.Fatalf("ParseDNSStubAddrs valid: %v", err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.11:53"),
		netip.MustParseAddrPort("127.0.0.11:5353"),
		netip.MustParseAddrPort("10.0.2.53:53"),
	}
	if len(got) != len(want) {
		t.Fatalf("ParseDNSStubAddrs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ParseDNSStubAddrs[%d] = %v, want %v", i, got[i], want[i])
		}
	}

	invalid := []struct {
		name string
		raw  []string
	}{
		{"port zero", []string{"127.0.0.11:0"}},
		{"port overflow", []string{"127.0.0.11:99999"}},
		{"port bogus", []string{"127.0.0.11:bogus"}},
		{"port service name", []string{"127.0.0.11:domain"}},
		{"port empty", []string{"127.0.0.11:"}},
		{"port negative", []string{"127.0.0.11:-1"}},
		{"unspecified v4", []string{"0.0.0.0:53"}},
		{"unspecified v6", []string{"[::]:53"}},
		{"multicast", []string{"224.0.0.1:53"}},
		{"link-local", []string{"169.254.1.1:53"}},
		{"broadcast", []string{"255.255.255.255:53"}},
		{"subnet base", []string{"10.0.2.0:53"}},
		{"subnet broadcast", []string{"10.0.2.255:53"}},
		{"loopback base", []string{"127.0.0.0:53"}},
		{"loopback broadcast", []string{"127.255.255.255:53"}},
		{"this network", []string{"0.1.2.3:53"}},
		{"guest ip", []string{"10.0.2.15:53"}},
		{"gateway ip", []string{"10.0.2.2:53"}},
		{"ipv6 loopback", []string{"[::1]:53"}},
		{"ipv6 global", []string{"[2001:db8::53]:53"}},
		{"ipv6 zone", []string{"[::ffff:10.0.2.53%eth0]:53"}},
		{"hostname", []string{"dns.local"}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseDNSStubAddrs(tc.raw); !errors.Is(err, ErrInvalidDNSStub) {
				t.Fatalf("ParseDNSStubAddrs(%v) = %v, want ErrInvalidDNSStub", tc.raw, err)
			}
		})
	}

	tooMany := make([]netip.AddrPort, maxDNSStubAddrs+1)
	for i := range tooMany {
		tooMany[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, byte(10 + i)}), 53)
	}
	if _, err := ValidateDNSStubAddrs(tooMany); !errors.Is(err, ErrInvalidDNSStub) {
		t.Fatalf("ValidateDNSStubAddrs(over limit) = %v, want ErrInvalidDNSStub", err)
	}
	duped := append(append([]netip.AddrPort(nil), tooMany[:maxDNSStubAddrs]...), tooMany[0], netip.MustParseAddrPort("10.0.2.3:53"))
	if got, err := ValidateDNSStubAddrs(duped); err != nil || len(got) != maxDNSStubAddrs {
		t.Fatalf("ValidateDNSStubAddrs(dedup to limit) = (len %d, %v), want (%d, nil)", len(got), err, maxDNSStubAddrs)
	}
}

func queryDNSUDPFrom(t *testing.T, s *stack.Stack, local *tcpip.FullAddress, dst netip.AddrPort, name string) []byte {
	t.Helper()
	var lAddr tcpip.FullAddress
	if local != nil {
		lAddr = *local
	}
	conn, err := gonet.DialUDP(s, &lAddr, &tcpip.FullAddress{Addr: dst.Addr(), Port: dst.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP(%v -> %v): %v", lAddr, dst, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(buildDNSQuery(0x1234, name, dnsTypeA)); err != nil {
		t.Fatalf("Write UDP DNS to %v: %v", dst, err)
	}
	var buf [1500]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatalf("Read UDP DNS from %v: %v", dst, err)
	}
	return append([]byte(nil), buf[:n]...)
}

func queryDNSTCPFrom(t *testing.T, s *stack.Stack, dst netip.AddrPort, name string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{Addr: dst.Addr(), Port: dst.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP(%v): %v", dst, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	q := buildDNSQuery(0x5678, name, dnsTypeA)
	pkt := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(q)))
	copy(pkt[2:], q)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("Write TCP DNS to %v: %v", dst, err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("Read TCP DNS length from %v: %v", dst, err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("Read TCP DNS body from %v: %v", dst, err)
	}
	return resp
}

func assertDNSAnswerA(t *testing.T, resp []byte, want netip.Addr) {
	t.Helper()
	if got := dnsRCode(resp); got != dnsRCodeNoErr {
		t.Fatalf("DNS rcode = %v, want NOERROR", got)
	}
	ips := answerIPs(t, resp)
	if len(ips) != 1 || ips[0] != want {
		t.Fatalf("DNS answers = %v, want [%v]", ips, want)
	}
}

func TestDNSStubLoopbackAndNonLoopbackUDPAndTCP(t *testing.T) {
	wantIP := netip.MustParseAddr("192.0.2.42")
	guestStack, nf, err := NewNATStack(NATConfig{
		DNSStubAddrs: []netip.AddrPort{
			netip.MustParseAddrPort("127.0.0.11:53"),
			netip.MustParseAddrPort("127.0.0.11:5353"),
			netip.MustParseAddrPort("10.0.2.53:53"),
		},
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			if strings.TrimSuffix(host, ".") == "app.test" {
				return []netip.Addr{wantIP}, nil
			}
			return nil, &net.DNSError{IsNotFound: true}
		},
	})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() {
		_ = nf.Close()
		guestStack.Destroy()
	}()

	// Default unconnected source (src == dst == 127.0.0.11).
	stub53 := netip.MustParseAddrPort("127.0.0.11:53")
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, stub53, "app.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, stub53, "app.test"), wantIP)

	// Explicit loopback source (127.0.0.1) and eth0 source (10.0.2.15).
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, &tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.1")}, stub53, "app.test"), wantIP)
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, &tcpip.FullAddress{Addr: netip.MustParseAddr("10.0.2.15")}, stub53, "app.test"), wantIP)

	// Custom port and non-loopback stub address.
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("127.0.0.11:5353"), "app.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, netip.MustParseAddrPort("127.0.0.11:5353"), "app.test"), wantIP)
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("10.0.2.53:53"), "app.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, netip.MustParseAddrPort("10.0.2.53:53"), "app.test"), wantIP)

	// Existing 10.0.2.3:53 continues to work.
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("10.0.2.3:53"), "app.test"), wantIP)

	// Non-DNS traffic on 127.0.0.11:8080 loops locally.
	ln, err := gonet.ListenTCP(guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("ListenTCP(127.0.0.11:8080): %v", err)
	}
	defer func() { _ = ln.Close() }()
	errCh := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		defer func() { _ = c.Close() }()
		_, err := c.Write([]byte("loop-ok"))
		errCh <- err
	}()
	c, err := gonet.DialTCP(guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 8080}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP(127.0.0.11:8080): %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	data, err := io.ReadAll(c)
	if err != nil || string(data) != "loop-ok" {
		t.Fatalf("loopback 127.0.0.11:8080 read = (%q, %v), want loop-ok", string(data), err)
	}
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("loopback server error: %v", sErr)
	}

	// Unbound port on 127.0.0.11 returns connection refused.
	if _, err := gonet.DialTCP(guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 9999}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("DialTCP(127.0.0.11:9999) succeeded on unbound port")
	}

	// Other loopback addresses such as 127.0.1.1:53 are unaffected.
	if _, err := gonet.DialTCP(guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.1.1"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("DialTCP(127.0.1.1:53) succeeded without a stub configured")
	}
}

func TestDNSStubForwardsUpstreamAndObeysPolicy(t *testing.T) {
	wantIP := netip.MustParseAddr("203.0.113.7")
	upstream := startFakeDNSServer(t, func(req []byte, _ bool) []byte {
		var p dnsmessage.Parser
		hdr, err := p.Start(req)
		if err != nil {
			return nil
		}
		q, err := p.Question()
		if err != nil {
			return nil
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: wantIP.As4()})
		wire, _ := b.Finish()
		return wire
	})

	upAP := netip.MustParseAddrPort(upstream.addr)
	compiled, err := CompileNATPolicy(&NATPolicyConfig{
		Egress: NATPolicyDirectionConfig{
			Default: "deny",
			Rules: []NATPolicyRule{
				{Action: "allow", CIDR: "10.0.2.3/32", Ports: "53"},
				{Action: "allow", CIDR: netip.PrefixFrom(upAP.Addr(), 32).String(), Ports: strconv.Itoa(int(upAP.Port()))},
			},
		},
		Ingress: NATPolicyDirectionConfig{Default: "deny"},
	})
	if err != nil {
		t.Fatalf("CompileNATPolicy: %v", err)
	}
	policy := NewNATPolicy(compiled, netip.AddrPort{})
	defer policy.Close()

	guestStack, nf, err := NewNATStack(NATConfig{
		DNSServers: []string{upstream.addr},
		DNSStubAddrs: []netip.AddrPort{
			netip.MustParseAddrPort("127.0.0.11:53"),
			netip.MustParseAddrPort("10.0.2.53:53"),
		},
		Policy: policy,
	})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() {
		_ = nf.Close()
		guestStack.Destroy()
	}()

	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("127.0.0.11:53"), "svc.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, netip.MustParseAddrPort("127.0.0.11:53"), "svc.test"), wantIP)
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("10.0.2.53:53"), "svc.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, netip.MustParseAddrPort("10.0.2.53:53"), "svc.test"), wantIP)

	// Deny-all policy refuses stub queries just like 10.0.2.3:53.
	denyCompiled, err := CompileNATPolicy(&NATPolicyConfig{
		Egress:  NATPolicyDirectionConfig{Default: "deny"},
		Ingress: NATPolicyDirectionConfig{Default: "deny"},
	})
	if err != nil {
		t.Fatalf("CompileNATPolicy deny: %v", err)
	}
	if err := policy.Replace(denyCompiled); err != nil {
		t.Fatalf("policy.Replace: %v", err)
	}
	denyCtx, denyCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer denyCancel()
	if _, err := gonet.DialContextTCP(denyCtx, guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("denied policy allowed TCP DNS query to 127.0.0.11:53")
	}
	denyCtx2, denyCancel2 := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer denyCancel2()
	if _, err := gonet.DialContextTCP(denyCtx2, guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("10.0.2.53"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("denied policy allowed TCP DNS query to 10.0.2.53:53")
	}
	uconn, err := gonet.DialUDP(guestStack, nil, &tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP denied: %v", err)
	}
	_ = uconn.SetDeadline(time.Now().Add(250 * time.Millisecond))
	_, _ = uconn.Write(buildDNSQuery(0x9999, "svc.test", dnsTypeA))
	var dbuf [512]byte
	if n, rErr := uconn.Read(dbuf[:]); rErr == nil {
		t.Fatalf("denied policy answered UDP DNS query to 127.0.0.11:53 (%d bytes)", n)
	}
	_ = uconn.Close()

	// Explicit deny on stub IP/port wins over default allow, and guest_cidr
	// matches normalized 10.0.2.15 for loopback stub queries.
	for _, tc := range []struct {
		name      string
		dst       string
		egress    NATPolicyDirectionConfig
		wantAllow bool
	}{
		{
			name:      "deny explicit stub ip",
			dst:       "10.0.2.53:53",
			egress:    NATPolicyDirectionConfig{Default: "allow", Rules: []NATPolicyRule{{Action: "deny", CIDR: "10.0.2.53/32", Ports: "53"}}},
			wantAllow: false,
		},
		{
			name:      "deny explicit loopback stub port",
			dst:       "127.0.0.11:5353",
			egress:    NATPolicyDirectionConfig{Default: "allow", Rules: []NATPolicyRule{{Action: "deny", CIDR: "127.0.0.11/32", Ports: "5353"}}},
			wantAllow: false,
		},
		{
			name:      "deny guest_cidr 10.0.2.15 on loopback stub",
			dst:       "127.0.0.11:53",
			egress:    NATPolicyDirectionConfig{Default: "allow", Rules: []NATPolicyRule{{Action: "deny", GuestCIDR: "10.0.2.15/32", CIDR: "10.0.2.3/32", Ports: "53"}}},
			wantAllow: false,
		},
		{
			name:      "allow guest_cidr 10.0.2.15 on loopback stub",
			dst:       "127.0.0.11:53",
			egress:    NATPolicyDirectionConfig{Default: "deny", Rules: []NATPolicyRule{{Action: "allow", GuestCIDR: "10.0.2.15/32", CIDR: "10.0.2.3/32", Ports: "53"}, {Action: "allow", CIDR: netip.PrefixFrom(upAP.Addr(), 32).String(), Ports: strconv.Itoa(int(upAP.Port()))}}},
			wantAllow: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			polCfg, err := CompileNATPolicy(&NATPolicyConfig{Egress: tc.egress, Ingress: NATPolicyDirectionConfig{Default: "deny"}})
			if err != nil {
				t.Fatalf("CompileNATPolicy: %v", err)
			}
			ap := netip.MustParseAddrPort(tc.dst)
			actual, virtual := dnsPolicyFlows(ap.Addr(), ap.Addr(), ap.Port(), uint8(header.TCPProtocolNumber))
			pol := NewNATPolicy(polCfg, netip.AddrPort{})
			defer pol.Close()
			if got := pol.AllowsDNSStub(actual, virtual); got != tc.wantAllow {
				t.Fatalf("AllowsDNSStub(%v, %v) = %v, want %v", actual, virtual, got, tc.wantAllow)
			}
		})
	}
}

func TestDNSStubLivePolicyReplace(t *testing.T) {
	wantIP := netip.MustParseAddr("203.0.113.7")
	upstream := startFakeDNSServer(t, func(req []byte, _ bool) []byte {
		var p dnsmessage.Parser
		hdr, err := p.Start(req)
		if err != nil {
			return nil
		}
		q, err := p.Question()
		if err != nil {
			return nil
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: wantIP.As4()})
		wire, _ := b.Finish()
		return wire
	})
	upAP := netip.MustParseAddrPort(upstream.addr)
	policy := NewNATPolicy(nil, netip.AddrPort{})
	defer policy.Close()
	guestStack, nf, err := NewNATStack(NATConfig{
		DNSServers:   []string{upstream.addr},
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
		Policy:       policy,
	})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() {
		_ = nf.Close()
		guestStack.Destroy()
	}()

	// Live replace: explicit allow on 127.0.0.11:53 succeeds on UDP, TCP, local,
	// and upstream even while 10.0.2.3:53 is denied.
	stubOnlyCompiled, err := CompileNATPolicy(&NATPolicyConfig{
		Egress: NATPolicyDirectionConfig{
			Default: "deny",
			Rules: []NATPolicyRule{
				{Action: "allow", CIDR: "127.0.0.11/32", Ports: "53"},
				{Action: "allow", CIDR: netip.PrefixFrom(upAP.Addr(), 32).String(), Ports: strconv.Itoa(int(upAP.Port()))},
			},
		},
		Ingress: NATPolicyDirectionConfig{Default: "deny"},
	})
	if err != nil {
		t.Fatalf("CompileNATPolicy stubOnly: %v", err)
	}
	if err := policy.Replace(stubOnlyCompiled); err != nil {
		t.Fatalf("policy.Replace stubOnly: %v", err)
	}
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("127.0.0.11:53"), "svc.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, netip.MustParseAddrPort("127.0.0.11:53"), "svc.test"), wantIP)
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("127.0.0.11:53"), "gvx"), netip.MustParseAddr("10.0.2.15"))
	denyVirtCtx, denyVirtCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer denyVirtCancel()
	if _, err := gonet.DialContextTCP(denyVirtCtx, guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("10.0.2.3"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("policy denying 10.0.2.3:53 allowed TCP DNS to 10.0.2.3:53")
	}

	// Live replace: explicit deny on 127.0.0.11:53 blocks the stub while 10.0.2.3:53 works.
	denyStubCompiled, err := CompileNATPolicy(&NATPolicyConfig{
		Egress: NATPolicyDirectionConfig{
			Default: "allow",
			Rules:   []NATPolicyRule{{Action: "deny", CIDR: "127.0.0.11/32", Ports: "53"}},
		},
		Ingress: NATPolicyDirectionConfig{Default: "deny"},
	})
	if err != nil {
		t.Fatalf("CompileNATPolicy denyStub: %v", err)
	}
	if err := policy.Replace(denyStubCompiled); err != nil {
		t.Fatalf("policy.Replace denyStub: %v", err)
	}
	denyStubCtx, denyStubCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer denyStubCancel()
	if _, err := gonet.DialContextTCP(denyStubCtx, guestStack, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("policy denying 127.0.0.11:53 allowed TCP DNS to 127.0.0.11:53")
	}
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("10.0.2.3:53"), "svc.test"), wantIP)
}

func TestDNSStubSurvivesSaveAndRestore(t *testing.T) {
	wantIP := netip.MustParseAddr("198.51.100.9")
	cfg := NATConfig{
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
		LookupHost: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{wantIP}, nil
		},
	}
	guestStack, nf, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	stub53 := netip.MustParseAddrPort("127.0.0.11:53")
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, stub53, "before.test"), wantIP)

	nf.QuiesceForSave()
	guestStack.SetRemoveConf(true)
	guestStack.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, guestStack); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	guestStack.Resume()
	_ = nf.ResumeAfterSave()
	_ = nf.Close()
	guestStack.Destroy()

	var restored stack.Stack
	if _, err := state.Load(context.Background(), &buf, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	_, nf2, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack restore: %v", err)
	}
	defer func() {
		_ = nf2.Close()
		restored.Destroy()
	}()
	if err := nf2.AttachRestoredStackWithConfig(&restored, nil); err != nil {
		t.Fatalf("AttachRestoredStackWithConfig: %v", err)
	}
	assertDNSAnswerA(t, queryDNSUDPFrom(t, &restored, nil, stub53, "after.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, &restored, stub53, "after.test"), wantIP)

	// Restore without DNSStubAddrs keeps restored stack clean on plain loopback.
	nf2.QuiesceForSave()
	restored.SetRemoveConf(true)
	restored.Pause()
	var buf2 bytes.Buffer
	if _, err := state.Save(context.Background(), &buf2, &restored); err != nil {
		t.Fatalf("state.Save 2: %v", err)
	}
	restored.Resume()
	var restoredPlain stack.Stack
	if _, err := state.Load(context.Background(), &buf2, &restoredPlain); err != nil {
		t.Fatalf("state.Load 2: %v", err)
	}
	_, nfPlain, err := NewNATStack(NATConfig{
		LookupHost: func(_ context.Context, _ string) ([]netip.Addr, error) { return []netip.Addr{wantIP}, nil },
	})
	if err != nil {
		t.Fatalf("NewNATStack plain: %v", err)
	}
	defer func() { _ = nfPlain.Close(); restoredPlain.Destroy() }()
	if err := nfPlain.AttachRestoredStackWithConfig(&restoredPlain, nil); err != nil {
		t.Fatalf("AttachRestoredStackWithConfig plain: %v", err)
	}
	if _, err := gonet.DialTCP(&restoredPlain, tcpip.FullAddress{Addr: stub53.Addr(), Port: stub53.Port()}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("restore without DNSStubAddrs answered 127.0.0.11:53")
	}
}

func TestDNSStubLeaveRunningSaveAndRestore(t *testing.T) {
	wantIP := netip.MustParseAddr("198.51.100.12")
	cfg := NATConfig{
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
		LookupHost: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{wantIP}, nil
		},
	}
	guestStack, nf, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	stub53 := netip.MustParseAddrPort("127.0.0.11:53")
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, stub53, "live.test"), wantIP)

	// SetRemoveConf(false) exercises LeaveRunning: true and CapabilitySaveRestore clearing.
	nf.QuiesceForSave()
	guestStack.SetRemoveConf(false)
	guestStack.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, guestStack); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	guestStack.Resume()
	_ = nf.ResumeAfterSave()
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, stub53, "after-live.test"), wantIP)
	_ = nf.Close()
	guestStack.Destroy()

	var restored stack.Stack
	if _, err := state.Load(context.Background(), &buf, &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	_, nf2, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack restore: %v", err)
	}
	defer func() {
		_ = nf2.Close()
		restored.Destroy()
	}()
	if err := nf2.AttachRestoredStackWithConfig(&restored, nil); err != nil {
		t.Fatalf("AttachRestoredStackWithConfig: %v", err)
	}
	assertDNSAnswerA(t, queryDNSUDPFrom(t, &restored, nil, stub53, "restored.test"), wantIP)
}

func TestDNSStubBandwidthAndFragmentRouting(t *testing.T) {
	wantIP := netip.MustParseAddr("192.0.2.88")
	upstream := startFakeDNSServer(t, func(req []byte, _ bool) []byte {
		var p dnsmessage.Parser
		hdr, err := p.Start(req)
		if err != nil {
			return nil
		}
		q, err := p.Question()
		if err != nil {
			return nil
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: wantIP.As4()})
		wire, _ := b.Finish()
		return wire
	})
	upAP := netip.MustParseAddrPort(upstream.addr)
	polCfg, err := CompileNATPolicy(&NATPolicyConfig{
		Egress: NATPolicyDirectionConfig{
			Default: "deny",
			Rules: []NATPolicyRule{
				{Action: "allow", GuestCIDR: "10.0.2.15/32", CIDR: "10.0.2.3/32", Ports: "53"},
				{Action: "allow", CIDR: netip.PrefixFrom(upAP.Addr(), 32).String(), Ports: strconv.Itoa(int(upAP.Port()))},
			},
		},
		Ingress: NATPolicyDirectionConfig{Default: "deny"},
	})
	if err != nil {
		t.Fatalf("CompileNATPolicy: %v", err)
	}
	policy := NewNATPolicy(polCfg, netip.AddrPort{})
	defer policy.Close()
	shaper := NewBandwidthShaper(BandwidthRates{TXBPS: 10 << 20, RXBPS: 10 << 20})
	guestStack, nf, err := NewNATStack(NATConfig{
		DNSServers:   []string{upstream.addr},
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
		Bandwidth:    shaper,
		Policy:       policy,
	})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() { _ = nf.Close(); guestStack.Destroy() }()
	assertDNSAnswerA(t, queryDNSUDPFrom(t, guestStack, nil, netip.MustParseAddrPort("127.0.0.11:53"), "bw.test"), wantIP)
	assertDNSAnswerA(t, queryDNSTCPFrom(t, guestStack, netip.MustParseAddrPort("127.0.0.11:53"), "bw.test"), wantIP)

	// Fragmented IPv4 UDP packets must route both fragments to stubStack.
	ep := &dnsStubLoopbackEndpoint{
		stubs: map[netip.AddrPort]struct{}{
			netip.MustParseAddrPort("127.0.0.11:53"): {},
		},
	}
	makeFrag := func(id uint16, fragOff uint16, more bool, payload []byte) *stack.PacketBuffer {
		hdr := make([]byte, header.IPv4MinimumSize+len(payload))
		h := header.IPv4(hdr)
		flags := uint8(0)
		if more {
			flags = header.IPv4FlagMoreFragments
		}
		h.Encode(&header.IPv4Fields{
			TotalLength:    uint16(len(hdr)),
			ID:             id,
			Flags:          flags,
			FragmentOffset: fragOff,
			TTL:            64,
			Protocol:       uint8(header.UDPProtocolNumber),
			SrcAddr:        netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			DstAddr:        netip.AddrFrom4([4]byte{127, 0, 0, 11}),
		})
		copy(hdr[header.IPv4MinimumSize:], payload)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(hdr)})
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		return pkt
	}
	udpHdr := make([]byte, header.UDPMinimumSize+8)
	uh := header.UDP(udpHdr)
	uh.Encode(&header.UDPFields{SrcPort: 40000, DstPort: 53, Length: 24})
	f1 := makeFrag(0x4242, 0, true, udpHdr)
	defer f1.DecRef()
	f2 := makeFrag(0x4242, 16, false, make([]byte, 8))
	defer f2.DecRef()
	if !ep.isStubPacket(f1, false) {
		t.Fatal("fragment 0 to 127.0.0.11:53 did not match stub")
	}
	if !ep.isStubPacket(f2, false) {
		t.Fatal("fragment 1 of 127.0.0.11:53 did not follow fragment 0 to stub")
	}
	// Paused fragment 0 must not insert a tracking entry.
	fPaused := makeFrag(0x4343, 0, true, udpHdr)
	defer fPaused.DecRef()
	fPaused2 := makeFrag(0x4343, 16, false, make([]byte, 8))
	defer fPaused2.DecRef()
	if !ep.isStubPacket(fPaused, true) {
		t.Fatal("paused fragment 0 did not match stub")
	}
	if ep.isStubPacket(fPaused2, false) {
		t.Fatal("paused fragment 0 leaked an entry into frags")
	}
	// When the fragment table is full, fragment 0 must not split from trailing fragments.
	for i := range maxDNSStubFrags {
		fp := makeFrag(uint16(0x5000+i), 0, true, udpHdr)
		ok := ep.isStubPacket(fp, false)
		fp.DecRef()
		if !ok {
			t.Fatalf("fragment table rejected entry %d before limit %d", i, maxDNSStubFrags)
		}
	}
	fOver := makeFrag(0x6000, 0, true, udpHdr)
	defer fOver.DecRef()
	if ep.isStubPacket(fOver, false) {
		t.Fatal("fragment 0 matched stub when fragment table was full")
	}
	// Existing key refreshes cleanly even when the fragment table is full.
	fExisting := makeFrag(0x5000, 0, true, udpHdr)
	defer fExisting.DecRef()
	if !ep.isStubPacket(fExisting, false) {
		t.Fatal("existing fragment key rejected when table was full")
	}

	// Split-view IPv4+TCP headers must not alias scratch and corrupt dst IP.
	makeSplitTCP := func(dst [4]byte, csum uint16, urg uint16) *stack.PacketBuffer {
		raw := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
		ip := header.IPv4(raw[:header.IPv4MinimumSize])
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(raw)),
			TTL:         64,
			Protocol:    uint8(header.TCPProtocolNumber),
			SrcAddr:     netip.AddrFrom4([4]byte{127, 0, 0, 1}),
			DstAddr:     netip.AddrFrom4(dst),
		})
		th := header.TCP(raw[header.IPv4MinimumSize:])
		th.Encode(&header.TCPFields{
			SrcPort:       40000,
			DstPort:       53,
			DataOffset:    header.TCPMinimumSize,
			Checksum:      csum,
			UrgentPointer: urg,
		})
		var buf buffer.Buffer
		for _, chunk := range [][]byte{raw[:10], raw[10:28], raw[28:]} {
			v := buffer.NewViewWithData(chunk)
			buf.Append(v)
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf})
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		return pkt
	}
	splitMatch := makeSplitTCP([4]byte{127, 0, 0, 11}, 0x0102, 0x0304)
	defer splitMatch.DecRef()
	if !ep.isStubPacket(splitMatch, false) {
		t.Fatal("split-view TCP packet to 127.0.0.11:53 did not match stub")
	}
	splitDecoy := makeSplitTCP([4]byte{127, 0, 0, 99}, 0x7f00, 0x000b)
	defer splitDecoy.DecRef()
	if ep.isStubPacket(splitDecoy, false) {
		t.Fatal("split-view TCP packet to 127.0.0.99:53 misrouted to stub via scratch aliasing")
	}
}

func TestDNSStubTrackLiveRevocation(t *testing.T) {
	actual, virtual := dnsPolicyFlows(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.11"), 53, uint8(header.UDPProtocolNumber))
	upstream := NATPolicyFlow{Direction: NATPolicyEgress, Protocol: uint8(header.UDPProtocolNumber), Guest: dnsGuestAddr, Remote: netip.MustParseAddr("192.0.2.53"), Port: 53, PortKnown: true}
	compile := func(rules ...NATPolicyRule) *CompiledNATPolicy {
		t.Helper()
		c, err := CompileNATPolicy(&NATPolicyConfig{
			Egress:  NATPolicyDirectionConfig{Default: "deny", Rules: rules},
			Ingress: NATPolicyDirectionConfig{Default: "deny"},
		})
		if err != nil {
			t.Fatalf("CompileNATPolicy: %v", err)
		}
		return c
	}
	allowUp := NATPolicyRule{Action: "allow", CIDR: "192.0.2.53/32", Ports: "53"}
	allowVirt := NATPolicyRule{Action: "allow", CIDR: "10.0.2.3/32", Ports: "53"}
	allowStub := NATPolicyRule{Action: "allow", CIDR: "127.0.0.11/32", Ports: "53"}
	denyStub := NATPolicyRule{Action: "deny", CIDR: "127.0.0.11/32", Ports: "53"}

	for _, tc := range []struct {
		name string
		next *CompiledNATPolicy
	}{
		{"deny stub while virtual allowed", compile(denyStub, allowVirt, allowUp)},
		{"deny virtual fallback", compile(allowUp)},
		{"deny upstream additional flow", compile(allowStub)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := NewNATPolicy(compile(allowStub, allowVirt, allowUp), netip.AddrPort{})
			defer pol.Close()
			ctx, release, ok := pol.TrackDNSStub(t.Context(), actual, virtual, upstream)
			if !ok {
				t.Fatal("initial TrackDNSStub denied")
			}
			defer release()
			if err := pol.Replace(tc.next); err != nil {
				t.Fatalf("Replace: %v", err)
			}
			if !errors.Is(context.Cause(ctx), ErrNATPolicyRevoked) {
				t.Fatalf("context cause = %v, want ErrNATPolicyRevoked", context.Cause(ctx))
			}
		})
	}
}

func TestDNSStubConcurrentForwarderIsolation(t *testing.T) {
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	s1, nf1, err := NewNATStack(NATConfig{
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
		LookupHost:   func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{ip1}, nil },
	})
	if err != nil {
		t.Fatalf("NewNATStack 1: %v", err)
	}
	defer func() { _ = nf1.Close(); s1.Destroy() }()

	s2, nf2, err := NewNATStack(NATConfig{
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.12:53")},
		LookupHost:   func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{ip2}, nil },
	})
	if err != nil {
		t.Fatalf("NewNATStack 2: %v", err)
	}
	defer func() { _ = nf2.Close(); s2.Destroy() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		assertDNSAnswerA(t, queryDNSUDPFrom(t, s1, nil, netip.MustParseAddrPort("127.0.0.11:53"), "a.test"), ip1)
	}()
	go func() {
		defer wg.Done()
		assertDNSAnswerA(t, queryDNSUDPFrom(t, s2, nil, netip.MustParseAddrPort("127.0.0.12:53"), "a.test"), ip2)
	}()
	wg.Wait()
	if _, err := gonet.DialTCP(s1, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.12"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("sandbox 1 answered sandbox 2's DNS stub address")
	}
	if _, err := gonet.DialTCP(s2, tcpip.FullAddress{Addr: netip.MustParseAddr("127.0.0.11"), Port: 53}, ipv4.ProtocolNumber); err == nil {
		t.Fatal("sandbox 2 answered sandbox 1's DNS stub address")
	}
}
