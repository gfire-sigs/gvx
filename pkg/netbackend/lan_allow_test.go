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
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func lanPrefixes(t testing.TB, texts ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			t.Fatalf("ParsePrefix(%q): %v", text, err)
		}
		out[i] = p
	}
	return out
}

// recordedDials stands in for the host dialer and records each dial. A dial
// fails, so no test needs a host peer at a private address.
type recordedDials struct {
	mu    sync.Mutex
	dials []string
}

func (r *recordedDials) dial(_ context.Context, network, addr string) (net.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dials = append(r.dials, network+" "+addr)
	return nil, net.ErrClosed
}

func (r *recordedDials) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.dials)
}

func lanTestAddr(text string) tcpip.Address {
	addr := netip.MustParseAddr(text)
	if addr.Is4() {
		return tcpip.AddrFrom4(addr.As4())
	}
	return tcpip.AddrFrom16(addr.As16())
}

// guestDialTCP dials ip:port from the guest stack and gives up after 500 ms.
// The recorded dials, not the result, carry the verdict of the forwarder.
func guestDialTCP(t *testing.T, s *stack.Stack, ip string, port uint16) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{Addr: lanTestAddr(ip), Port: port}, ipv4.ProtocolNumber)
	if err == nil {
		_ = conn.Close()
	}
}

func newLANAllowStack(t *testing.T, cfg NATConfig) (*stack.Stack, *NATForwarder) {
	t.Helper()
	cfg.IsolateLAN = true
	cfg.DNSServers = []string{"192.0.2.53:53"}
	s, nf, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		s.Close()
	})
	return s, nf
}

func TestValidateIsolateLANAllowAccepts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prefixes []string
	}{
		{"no prefixes", nil},
		{"a home network", []string{"192.168.1.0/24"}},
		{"one host", []string{"192.168.1.10/32"}},
		{"the three IPv4 blocks and the IPv6 unique local range", []string{"10.1.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fd12:3456::/32"}},
		{"the networks next to the guest network", []string{"10.0.1.0/24", "10.0.3.0/24"}},
		{"the last address of the 172 block", []string{"172.31.255.255/32"}},
		{"overlapping entries", []string{"192.168.0.0/16", "192.168.1.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateIsolateLANAllow(lanPrefixes(t, tc.prefixes...)); err != nil {
				t.Fatalf("ValidateIsolateLANAllow(%v) = %v, want nil", tc.prefixes, err)
			}
		})
	}
}

func TestValidateIsolateLANAllowRejects(t *testing.T) {
	// The last prefix of each row is the one that the error must name.
	for _, tc := range []struct {
		name     string
		prefixes []string
	}{
		{"host bits set", []string{"192.168.1.5/24"}},
		{"an IPv4 prefix written as IPv6", []string{"::ffff:10.1.0.0/112"}},
		{"a public range", []string{"8.8.8.0/24"}},
		{"every IPv4 address", []string{"0.0.0.0/0"}},
		{"every IPv6 address", []string{"::/0"}},
		{"a range that spills past 10.0.0.0/8", []string{"10.0.0.0/7"}},
		{"a range that spills past 192.168.0.0/16", []string{"192.168.0.0/15"}},
		{"a range that holds the 172 block and more", []string{"172.0.0.0/8"}},
		{"the first address past the 172 block", []string{"172.32.0.0/16"}},
		{"the last address before the 172 block", []string{"172.15.255.0/24"}},
		{"a range that spills past fc00::/7", []string{"fc00::/6"}},
		{"loopback", []string{"127.0.0.0/8"}},
		{"one loopback address", []string{"127.0.0.1/32"}},
		{"IPv6 loopback", []string{"::1/128"}},
		{"link-local, where cloud metadata answers", []string{"169.254.0.0/16"}},
		{"the metadata address", []string{"169.254.169.254/32"}},
		{"IPv6 link-local", []string{"fe80::/10"}},
		{"shared address space", []string{"100.64.0.0/10"}},
		{"a metadata address in shared space", []string{"100.100.100.200/32"}},
		{"the benchmarking range", []string{"198.18.0.0/15"}},
		{"multicast", []string{"224.0.0.0/4"}},
		{"IPv6 multicast", []string{"ff00::/8"}},
		{"the guest network", []string{"10.0.2.0/24"}},
		{"the host gateway", []string{"10.0.2.2/32"}},
		{"the virtual resolver", []string{"10.0.2.3/32"}},
		{"a block that holds the guest network", []string{"10.0.0.0/8"}},
		{"a narrower block that holds it", []string{"10.0.0.0/16"}},
		{"a good prefix, then a bad one", []string{"192.168.1.0/24", "8.8.8.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefixes := lanPrefixes(t, tc.prefixes...)
			bad := prefixes[len(prefixes)-1]
			err := ValidateIsolateLANAllow(prefixes)
			if err == nil {
				t.Fatalf("ValidateIsolateLANAllow(%v) = nil, want an error", prefixes)
			}
			if !strings.Contains(err.Error(), bad.String()) {
				t.Fatalf("ValidateIsolateLANAllow(%v) = %q, want it to name %s", prefixes, err, bad)
			}
		})
	}

	for name, p := range map[string]netip.Prefix{
		"the zero prefix":           {},
		"a length past the address": netip.PrefixFrom(netip.MustParseAddr("10.1.0.0"), 33),
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateIsolateLANAllow([]netip.Prefix{p}); err == nil {
				t.Fatalf("ValidateIsolateLANAllow(%v) = nil, want an error", p)
			}
		})
	}
}

// randomLANPrefix draws a prefix next to the edges of the private blocks, the
// guest network, and the always-refused ranges.
func randomLANPrefix(rng *rand.Rand) netip.Prefix {
	bases := []string{
		"0.0.0.0", "9.255.255.255", "10.0.0.0", "10.0.1.255", "10.0.2.2", "10.0.3.0", "10.255.255.255", "11.0.0.0",
		"100.64.0.0", "127.0.0.1", "169.254.169.254", "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
		"192.167.255.255", "192.168.0.0", "192.168.255.255", "192.169.0.0", "224.0.0.0", "255.255.255.255",
		"::", "::1", "::ffff:10.0.0.1", "2001:db8::", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fc00::",
		"fd00:ec2::254", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::", "fe80::", "ff00::",
	}
	raw := netip.MustParseAddr(bases[rng.IntN(len(bases))]).AsSlice()
	if rng.IntN(2) == 0 {
		raw[len(raw)-1] ^= byte(rng.IntN(8))
	}
	addr, _ := netip.AddrFromSlice(raw)
	p := netip.PrefixFrom(addr, rng.IntN(addr.BitLen()+1))
	if rng.IntN(4) != 0 {
		p = p.Masked()
	}
	return p
}

// randomAddrIn draws an address of p with random host bits.
func randomAddrIn(rng *rand.Rand, p netip.Prefix) netip.Addr {
	raw := p.Masked().Addr().AsSlice()
	for bit := p.Bits(); bit < len(raw)*8; bit++ {
		if rng.IntN(2) == 1 {
			raw[bit/8] |= 0x80 >> (bit % 8)
		}
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr
}

// The standard library is the oracle. An accepted prefix holds only addresses
// that Addr.IsPrivate reports. No address of it lies in the guest network or an
// always-refused range.
func TestValidateIsolateLANAllowAcceptsOnlyPrivateAddressesOutsideTheGuestNetwork(t *testing.T) {
	guestNetwork := netip.MustParsePrefix("10.0.2.0/24")
	rng := rand.New(rand.NewPCG(2026, 1210))
	accepted := 0
	for range 50000 {
		p := randomLANPrefix(rng)
		if ValidateIsolateLANAllow([]netip.Prefix{p}) != nil {
			continue
		}
		accepted++
		if p != p.Masked() || p.Addr().Is4In6() {
			t.Fatalf("accepted %v, want a canonical prefix that is not IPv4-mapped", p)
		}
		last := p.Masked().Addr().AsSlice()
		for bit := p.Bits(); bit < len(last)*8; bit++ {
			last[bit/8] |= 0x80 >> (bit % 8)
		}
		lastAddr, _ := netip.AddrFromSlice(last)
		samples := []netip.Addr{p.Masked().Addr(), lastAddr}
		for range 6 {
			samples = append(samples, randomAddrIn(rng, p))
		}
		for _, a := range samples {
			if !a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || guestNetwork.Contains(a) {
				t.Fatalf("accepted %v, which holds %v: want only private addresses outside %v", p, a, guestNetwork)
			}
		}
	}
	if accepted < 500 {
		t.Fatalf("the generator produced %d accepted prefixes, want at least 500 so the check covers the accepted region", accepted)
	}
}

func TestNATIsolateLANAllowDialsOnlyListedPrivateTCPTargets(t *testing.T) {
	var rec recordedDials
	s, _ := newLANAllowStack(t, NATConfig{
		IsolateLANAllow: lanPrefixes(t, "192.168.77.0/24"),
		DialContext:     rec.dial,
	})

	guestDialTCP(t, s, "192.168.78.5", 8080)  // private, not listed
	guestDialTCP(t, s, HostGatewayIPv4, 8080) // the host gateway
	guestDialTCP(t, s, "169.254.169.254", 80) // link-local, where cloud metadata answers
	guestDialTCP(t, s, "192.168.77.5", 8080)  // listed
	guestDialTCP(t, s, "198.51.100.1", 80)    // public

	want := []string{"tcp 192.168.77.5:8080", "tcp 198.51.100.1:80"}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Fatalf("host dials = %v, want %v", got, want)
	}
}

func TestNATIsolateLANAllowRelaysOnlyListedPrivateUDPTargets(t *testing.T) {
	for _, tc := range []struct {
		family int
		allow  string
		dsts   []string
		want   []string
	}{
		{0, "192.168.77.0/24", []string{"192.168.78.5", HostGatewayIPv4, "169.254.169.254", "192.168.77.5", "198.51.100.1"}, []string{"udp 192.168.77.5:5353", "udp 198.51.100.1:5353"}},
		{1, "fd00:77::/32", []string{"fd00:78::5", "fe80::5", "fd00:77::5", "2001:db8:1::1"}, []string{"udp [fd00:77::5]:5353", "udp [2001:db8:1::1]:5353"}},
	} {
		f := natPacketFamilies()[tc.family]
		t.Run(f.name, func(t *testing.T) {
			var rec recordedDials
			s, _ := newNATPacketTestStack(t, f, NATConfig{
				IsolateLAN:      true,
				IsolateLANAllow: lanPrefixes(t, tc.allow),
				DialContext:     rec.dial,
			})
			for _, dst := range tc.dsts {
				to := lanTestAddr(dst)
				udp := natTestUDP(f.guest, to, 40001, 5353, "payload")
				f.send(t, s, Eth0NICID, f.packet(f.guest, to, header.UDPProtocolNumber, udp, 0, false))
			}
			if got := rec.seen(); !slices.Equal(got, tc.want) {
				t.Fatalf("host dials = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNATIsolateLANAllowPassesOnlyListedPrivateICMPEchoes(t *testing.T) {
	for _, withPolicy := range []bool{false, true} {
		name := "no-policy"
		if withPolicy {
			name = "policy"
		}
		t.Run(name, func(t *testing.T) {
			f := natPacketFamilies()[0]
			cfg := NATConfig{IsolateLAN: true, IsolateLANAllow: lanPrefixes(t, "192.168.77.0/24")}
			if withPolicy {
				p := NewNATPolicy(compileNATPolicyForTest(t, NATPolicyConfig{
					Egress:  NATPolicyDirectionConfig{Default: "allow"},
					Ingress: NATPolicyDirectionConfig{Default: "allow"},
				}), netip.AddrPort{})
				t.Cleanup(p.Close)
				cfg.Policy = p
			}
			s, nf := newNATPacketTestStack(t, f, cfg)
			echo := func(dst string) {
				p := make([]byte, header.ICMPv4MinimumSize+4)
				icmp := header.ICMPv4(p)
				icmp.SetType(header.ICMPv4Echo)
				icmp.SetChecksum(^checksum.Checksum(p, 0))
				f.send(t, s, Eth0NICID, f.packet(f.guest, lanTestAddr(dst), header.ICMPv4ProtocolNumber, p, 0, false))
			}
			requests := nf.stack.Stats().ICMP.V4.PacketsReceived.EchoRequest
			for _, dst := range []string{"192.168.78.5", HostGatewayIPv4, "169.254.169.254"} {
				echo(dst)
			}
			if got := requests.Value(); got != 0 {
				t.Fatalf("echo requests relayed to refused targets = %d, want 0", got)
			}
			echo("192.168.77.5")
			if got := requests.Value(); got != 1 {
				t.Fatalf("echo requests relayed to the listed target = %d, want 1", got)
			}
		})
	}
}

func TestDNSRelayLookupHookKeepsOnlyListedPrivateAnswers(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.250"))
	nf := newTestForwarder(t, NATConfig{
		IsolateLAN:      true,
		IsolateLANAllow: lanPrefixes(t, "192.168.77.0/24"),
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("192.168.77.5"),
				netip.MustParseAddr("192.168.78.5"),
				netip.MustParseAddr("10.0.2.2"),
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("198.51.100.88"),
			}, nil
		},
	}, srv.addr)

	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(10, "nas.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("nas.test rcode = %d, want NOERROR", dnsRCode(resp))
	}
	want := []netip.Addr{netip.MustParseAddr("192.168.77.5"), netip.MustParseAddr("198.51.100.88")}
	if got := answerIPs(t, resp); !slices.Equal(got, want) {
		t.Fatalf("nas.test answers = %v, want %v", got, want)
	}

	resp = nf.handleDNSQuery(t.Context(), buildDNSQuery(11, "host.docker.internal", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNX {
		t.Fatalf("host.docker.internal rcode = %d, want NXDOMAIN while the host gateway stays refused", dnsRCode(resp))
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream queries = %d, want 0", srv.queries.Load())
	}
}

func TestNATIsolateLANAllowLeavesPolicyFiltersAndInterceptorInForce(t *testing.T) {
	listed := lanPrefixes(t, "192.168.77.0/24")
	newPolicy := func(t *testing.T, rules ...NATPolicyRule) *NATPolicy {
		p := NewNATPolicy(compileNATPolicyForTest(t, NATPolicyConfig{
			Egress:  NATPolicyDirectionConfig{Default: "deny", Rules: rules},
			Ingress: NATPolicyDirectionConfig{Default: "allow"},
		}), netip.AddrPort{})
		t.Cleanup(p.Close)
		return p
	}

	t.Run("a policy that denies the target", func(t *testing.T) {
		var rec recordedDials
		s, _ := newLANAllowStack(t, NATConfig{IsolateLANAllow: listed, DialContext: rec.dial, Policy: newPolicy(t)})
		guestDialTCP(t, s, "192.168.77.5", 8080)
		if got := rec.seen(); len(got) != 0 {
			t.Fatalf("host dials = %v, want none: the policy denies the listed target", got)
		}
	})

	t.Run("a policy that allows the target", func(t *testing.T) {
		var rec recordedDials
		s, _ := newLANAllowStack(t, NATConfig{
			IsolateLANAllow: listed,
			DialContext:     rec.dial,
			Policy:          newPolicy(t, NATPolicyRule{Action: "allow", CIDR: "192.168.77.0/24"}),
		})
		guestDialTCP(t, s, "192.168.77.5", 8080)
		if got, want := rec.seen(), []string{"tcp 192.168.77.5:8080"}; !slices.Equal(got, want) {
			t.Fatalf("host dials = %v, want %v", got, want)
		}
	})

	t.Run("an egress filter that drops the target", func(t *testing.T) {
		var (
			rec      recordedDials
			mu       sync.Mutex
			filtered []string
		)
		s, _ := newLANAllowStack(t, NATConfig{
			IsolateLANAllow: listed,
			DialContext:     rec.dial,
			TCPEgressFilter: func(dst netip.AddrPort) bool {
				mu.Lock()
				defer mu.Unlock()
				filtered = append(filtered, dst.String())
				return false
			},
		})
		guestDialTCP(t, s, "192.168.78.5", 8080)
		guestDialTCP(t, s, "192.168.77.5", 8080)
		mu.Lock()
		defer mu.Unlock()
		if want := []string{"192.168.77.5:8080"}; !slices.Equal(filtered, want) {
			t.Fatalf("egress filter saw %v, want %v: only the listed target reaches it", filtered, want)
		}
		if got := rec.seen(); len(got) != 0 {
			t.Fatalf("host dials = %v, want none: the filter dropped the listed target", got)
		}
	})

	t.Run("a stream interceptor", func(t *testing.T) {
		intercepted := make(chan string, 4)
		s, _ := newLANAllowStack(t, NATConfig{
			IsolateLANAllow: listed,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				host, peer := net.Pipe()
				t.Cleanup(func() { _ = peer.Close() })
				return host, nil
			},
			StreamInterceptor: func(_ context.Context, dst string, _, _ net.Conn) error {
				intercepted <- dst
				return nil
			},
		})
		guestDialTCP(t, s, "192.168.78.5", 8080)
		guestDialTCP(t, s, "192.168.77.5", 8080)
		select {
		case got := <-intercepted:
			if got != "192.168.77.5:8080" {
				t.Fatalf("interceptor saw %q, want 192.168.77.5:8080", got)
			}
		case <-time.After(testTimeout):
			t.Fatal("the interceptor never saw the listed target")
		}
	})

	t.Run("the control listener", func(t *testing.T) {
		var rec recordedDials
		s, _ := newLANAllowStack(t, NATConfig{
			IsolateLANAllow: listed,
			DialContext:     rec.dial,
			ControlTCPAddr:  netip.MustParseAddrPort("192.168.77.9:7000"),
		})
		guestDialTCP(t, s, "192.168.77.9", 7000)
		guestDialTCP(t, s, "192.168.77.9", 7001)
		if got, want := rec.seen(), []string{"tcp 192.168.77.9:7001"}; !slices.Equal(got, want) {
			t.Fatalf("host dials = %v, want %v: the control listener stays refused", got, want)
		}
	})
}

func TestNATIsolateLANAllowFollowsTheLiveIsolationSwitch(t *testing.T) {
	_, nf := newLANAllowStack(t, NATConfig{IsolateLANAllow: lanPrefixes(t, "192.168.77.0/24")})
	reaches := func(ip string) bool {
		_, err := nf.ResolveOutboundTarget(netip.MustParseAddr(ip), 80)
		return err == nil
	}
	for _, step := range []struct {
		isolate          bool
		listed, unlisted bool
	}{
		{true, true, false},
		{false, true, true},
		{true, true, false},
	} {
		nf.SetIsolateLAN(step.isolate)
		if got := reaches("192.168.77.5"); got != step.listed {
			t.Errorf("IsolateLAN=%v: listed target reachable = %v, want %v", step.isolate, got, step.listed)
		}
		if got := reaches("192.168.78.5"); got != step.unlisted {
			t.Errorf("IsolateLAN=%v: unlisted private target reachable = %v, want %v", step.isolate, got, step.unlisted)
		}
	}
}

func TestNATIsolateLANAllowIsOwnedByOneForwarder(t *testing.T) {
	list := lanPrefixes(t, "192.168.77.0/24")
	_, first := newLANAllowStack(t, NATConfig{IsolateLANAllow: list})
	_, second := newLANAllowStack(t, NATConfig{IsolateLANAllow: lanPrefixes(t, "192.168.78.0/24")})

	list[0] = netip.MustParsePrefix("192.168.79.0/24") // the caller reuses its slice

	reaches := func(nf *NATForwarder, ip string) bool {
		_, err := nf.ResolveOutboundTarget(netip.MustParseAddr(ip), 80)
		return err == nil
	}
	for _, tc := range []struct {
		forwarder *NATForwarder
		name, ip  string
		want      bool
	}{
		{first, "first forwarder, its own prefix", "192.168.77.5", true},
		{first, "first forwarder, the prefix of the second", "192.168.78.5", false},
		{first, "first forwarder, the prefix that the caller wrote later", "192.168.79.5", false},
		{second, "second forwarder, its own prefix", "192.168.78.5", true},
		{second, "second forwarder, the prefix of the first", "192.168.77.5", false},
	} {
		if got := reaches(tc.forwarder, tc.ip); got != tc.want {
			t.Errorf("%s: reachable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNewNATStackRejectsInvalidIsolateLANAllow(t *testing.T) {
	s, nf, err := NewNATStack(NATConfig{IsolateLAN: true, IsolateLANAllow: lanPrefixes(t, "10.0.2.0/24")})
	if err == nil {
		_ = nf.Close()
		s.Close()
		t.Fatal("NewNATStack accepted the guest network as an IsolateLAN exemption")
	}
	if s != nil || nf != nil {
		t.Fatalf("NewNATStack returned a stack and a forwarder together with the error %v", err)
	}
}

// One invariant, two deciders: the dialer refuses an address and the DNS filter
// drops it from an answer. Both must reach the same verdict for every address.
func TestIsolateLANDialAndDNSVerdictsAgree(t *testing.T) {
	allow := lanPrefixes(t, "10.0.1.0/24", "192.168.77.0/24", "fd00:77::/32")
	_, nf := newLANAllowStack(t, NATConfig{IsolateLANAllow: allow})
	for _, tc := range []struct {
		addr    string
		blocked bool
	}{
		{"10.0.1.5", false},
		{"10.0.1.255", false},
		{"192.168.77.0", false},
		{"192.168.77.255", false},
		{"::ffff:192.168.77.5", false},
		{"fd00:77::1", false},
		{"fd00:77:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
		{"10.0.0.255", true},
		{"10.0.3.0", true},
		{"192.168.76.255", true},
		{"192.168.78.0", true},
		{"fd00:78::1", true},
		{"fd00:76:ffff::1", true},
		{HostGatewayIPv4, true},
		{DefaultGuestIPv4, true},
		{HostDNSIPv4, true},
		{"127.0.0.1", true},
		{"::1", true},
		{"0.0.0.1", true},
		{"255.255.255.255", true},
		{"169.254.169.254", true},
		{"fe80::1", true},
		{"fe80::1%eth0", true},
		{"239.255.255.250", true},
		{"ff02::1", true},
	} {
		addr := netip.MustParseAddr(tc.addr)
		_, err := nf.resolveOutboundTarget(0, addr, 0)
		if got := err != nil; got != tc.blocked {
			t.Errorf("dialer verdict for %s: blocked = %v, want %v", tc.addr, got, tc.blocked)
		}
		if got := isBlockedHostAddr(addr, allow); got != tc.blocked {
			t.Errorf("DNS verdict for %s: blocked = %v, want %v", tc.addr, got, tc.blocked)
		}
	}
}

// NewNATStack validates the list. The two deciders must also hold when a list
// reaches them unvalidated, as the exemption relaxes only the private-range arm.
func TestIsolateLANAllowNeverOpensAddressesThatIsolationAlwaysRefuses(t *testing.T) {
	hostile := lanPrefixes(t, "0.0.0.0/0", "::/0", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "fe80::/10", "ff00::/8")
	nf := newNATForwarder(NATConfig{IsolateLAN: true, IsolateLANAllow: hostile, DNSServers: []string{"192.0.2.53:53"}})
	t.Cleanup(func() { _ = nf.Close() })
	for _, ip := range []string{HostGatewayIPv4, DefaultGuestIPv4, "127.0.0.1", "::1", "0.0.0.1", "169.254.169.254", "fe80::1", "239.255.255.250", "ff02::1"} {
		addr := netip.MustParseAddr(ip)
		if _, err := nf.resolveOutboundTarget(0, addr, 0); err == nil {
			t.Errorf("dialer accepted %s through a hostile list", ip)
		}
		if !isBlockedHostAddr(addr, hostile) {
			t.Errorf("DNS filter kept %s through a hostile list", ip)
		}
	}
}
