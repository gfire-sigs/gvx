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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const (
	dnsHeaderSize = 12
	dnsTypeA      = uint16(dnsmessage.TypeA)
	dnsTypeAAAA   = uint16(dnsmessage.TypeAAAA)
	dnsClassIN    = uint16(dnsmessage.ClassINET)
	dnsFlagQR     = 1 << 15
	dnsFlagTC     = 1 << 9
	dnsRCodeNoErr = dnsmessage.RCodeSuccess
	dnsRCodeFmt   = dnsmessage.RCodeFormatError
	dnsRCodeSrv   = dnsmessage.RCodeServerFailure
	dnsRCodeNX    = dnsmessage.RCodeNameError
	dnsRCodeRefus = dnsmessage.RCodeRefused
)

// buildDNSQuery returns a standard query with recursion desired.
func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0x00, byte(qtype>>8), byte(qtype), 0x00, byte(dnsClassIN))
}

func dnsRCode(resp []byte) dnsmessage.RCode {
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		return 0
	}
	return hdr.RCode
}

// answerIPs returns the A and AAAA addresses in the answer section of a response.
func answerIPs(t *testing.T, resp []byte) []netip.Addr {
	t.Helper()
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		t.Fatalf("parse response header: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skip response questions: %v", err)
	}
	var out []netip.Addr
	for {
		hdr, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("parse answer header: %v", err)
		}
		switch hdr.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				t.Fatalf("parse A resource: %v", err)
			}
			out = append(out, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				t.Fatalf("parse AAAA resource: %v", err)
			}
			out = append(out, netip.AddrFrom16(r.AAAA))
		default:
			if err := p.SkipAnswer(); err != nil {
				t.Fatalf("skip answer: %v", err)
			}
		}
	}
	return out
}

// fakeDNSServer is an upstream resolver on loopback. Its handler decides the
// answer for each query.
type fakeDNSServer struct {
	addr    string
	queries atomic.Int32
}

type dnsHandler func(req []byte, viaTCP bool) []byte

// listenUDPAndTCP opens a UDP and a TCP socket on one loopback port. Windows
// excludes different port ranges for UDP and TCP, and a hosted runner excludes
// large parts of the ephemeral range. So the attempts alternate: the first
// socket of an attempt takes a port that the OS allows for its protocol, and
// the second socket binds to that port.
func listenUDPAndTCP() (net.PacketConn, net.Listener, error) {
	var err error
	for i := range 100 {
		if i%2 == 0 {
			var ln net.Listener
			if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
				return nil, nil, err
			}
			var pc net.PacketConn
			if pc, err = net.ListenPacket("udp", ln.Addr().String()); err == nil {
				return pc, ln, nil
			}
			_ = ln.Close()
			continue
		}
		var pc net.PacketConn
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			return nil, nil, err
		}
		var ln net.Listener
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			return pc, ln, nil
		}
		_ = pc.Close()
	}
	return nil, nil, err
}

// startFakeDNSServer listens on UDP and TCP at one loopback port. A handler
// result of nil sends no answer.
func startFakeDNSServer(t *testing.T, handler dnsHandler) *fakeDNSServer {
	t.Helper()
	pc, ln, err := listenUDPAndTCP()
	if err != nil {
		t.Fatalf("no port is free for both UDP and TCP: %v", err)
	}
	srv := &fakeDNSServer{addr: pc.LocalAddr().String()}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			srv.queries.Add(1)
			if resp := handler(append([]byte(nil), buf[:n]...), false); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				req := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				srv.queries.Add(1)
				resp := handler(req, true)
				if resp == nil {
					return
				}
				out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
				_, _ = c.Write(append(out, resp...))
			}()
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
		wg.Wait()
	})
	return srv
}

// answerWith returns a handler that answers every A query with ip.
func answerWith(ip string) dnsHandler {
	return func(req []byte, _ bool) []byte {
		reqHdr, q, _, err := parseDNSQuery(req)
		if err != nil {
			return nil
		}
		return buildDNSAddressResponse(reqHdr, q, []netip.Addr{netip.MustParseAddr(ip)}, true)
	}
}

// rcodeResponse returns a handler that answers every query with rcode.
func rcodeResponse(rcode dnsmessage.RCode) dnsHandler {
	return func(req []byte, _ bool) []byte {
		reqHdr, q, _, err := parseDNSQuery(req)
		if err != nil {
			return nil
		}
		return buildDNSErrorResponse(reqHdr, &q, rcode)
	}
}

// newTestForwarder returns a NATForwarder whose relay uses only the given upstream servers.
func newTestForwarder(t *testing.T, cfg NATConfig, upstream ...string) *NATForwarder {
	t.Helper()
	s, nf, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		s.Close()
	})
	// NewNATStack reads the host resolver configuration when cfg has no
	// servers. Tests replace it so they never depend on the host.
	nf.upstreamDNS = upstream
	return nf
}

func TestDNSRelayForwardsQueriesToHostServers(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.7"))
	nf := newTestForwarder(t, NATConfig{}, srv.addr)

	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0xabcd, "example.test", dnsTypeA))
	if binary.BigEndian.Uint16(resp[0:2]) != 0xabcd || dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("response header = %x, want ID 0xabcd and NOERROR", resp[:dnsHeaderSize])
	}
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("answer = %v, want [198.51.100.7]", got)
	}
	if srv.queries.Load() != 1 {
		t.Fatalf("upstream saw %d queries, want 1", srv.queries.Load())
	}
}

func TestDNSRelayForwardsNonAddressQueriesUnchanged(t *testing.T) {
	var got atomic.Value
	srv := startFakeDNSServer(t, func(req []byte, _ bool) []byte {
		got.Store(append([]byte(nil), req...))
		return rcodeResponse(dnsRCodeNoErr)(req, false)
	})
	nf := newTestForwarder(t, NATConfig{}, srv.addr)

	const typeTXT = 16
	req := buildDNSQuery(7, "txt.example.test", typeTXT)
	resp := nf.handleDNSQuery(t.Context(), req)
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("response rcode = %d, want NOERROR", dnsRCode(resp))
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 7 {
		t.Fatalf("response transaction ID = %d, want 7", binary.BigEndian.Uint16(resp[0:2]))
	}
	forwarded, _ := got.Load().([]byte)
	if len(forwarded) != len(req) || string(forwarded[2:]) != string(req[2:]) {
		t.Fatalf("upstream received body %x, want %x", forwarded, req)
	}
}

func TestDNSRelayAnswersSERVFAILWithoutHostServers(t *testing.T) {
	nf := newTestForwarder(t, NATConfig{})
	req := buildDNSQuery(0x1111, "example.test", dnsTypeA)
	resp := nf.handleDNSQuery(t.Context(), req)
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1111 {
		t.Fatalf("transaction ID = %x, want 1111", resp[0:2])
	}
	if flags := binary.BigEndian.Uint16(resp[2:4]); flags&dnsFlagQR == 0 || dnsRCode(resp) != dnsRCodeSrv {
		t.Fatalf("flags = %#x, want a response with SERVFAIL", flags)
	}
	if binary.BigEndian.Uint16(resp[4:6]) != 1 || string(resp[dnsHeaderSize:]) != string(req[dnsHeaderSize:]) {
		t.Fatalf("response does not echo the question: %x", resp)
	}

	if _, err := nf.forwardRawDNSUpstream(t.Context(), req); !errors.Is(err, errNoDNSServers) {
		t.Fatalf("forwardRawDNSUpstream = %v, want errNoDNSServers", err)
	}
}

func TestDNSRelayTriesNextServerAfterFailure(t *testing.T) {
	silent := startFakeDNSServer(t, func([]byte, bool) []byte { return nil })
	servfail := startFakeDNSServer(t, rcodeResponse(dnsRCodeSrv))
	refused := startFakeDNSServer(t, rcodeResponse(dnsRCodeRefus))
	good := startFakeDNSServer(t, answerWith("203.0.113.9"))
	tuned, err := tuning.Values{}.WithDuration(tuning.DNSUpstreamTimeout, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	nf := newTestForwarder(t, NATConfig{Tuning: tuned}, silent.addr, servfail.addr, refused.addr, good.addr)

	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(5, "example.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("rcode = %d, want NOERROR from the last server", dnsRCode(resp))
	}
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("answer = %v, want [203.0.113.9]", got)
	}
	if silent.queries.Load() == 0 || servfail.queries.Load() != 1 || refused.queries.Load() != 1 {
		t.Fatalf("failing servers saw %d, %d, and %d queries", silent.queries.Load(), servfail.queries.Load(), refused.queries.Load())
	}
}

func TestDNSRelayAnswersSERVFAILWhenEveryServerFails(t *testing.T) {
	a := startFakeDNSServer(t, rcodeResponse(dnsRCodeSrv))
	b := startFakeDNSServer(t, rcodeResponse(dnsRCodeRefus))
	nf := newTestForwarder(t, NATConfig{}, a.addr, b.addr)
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(5, "example.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeSrv {
		t.Fatalf("rcode = %d, want SERVFAIL", dnsRCode(resp))
	}
}

func TestDNSRelayPassesNXDOMAINFromUpstream(t *testing.T) {
	srv := startFakeDNSServer(t, rcodeResponse(dnsRCodeNX))
	nf := newTestForwarder(t, NATConfig{}, srv.addr)
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(5, "missing.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNX {
		t.Fatalf("rcode = %d, want NXDOMAIN", dnsRCode(resp))
	}
	if srv.queries.Load() != 1 {
		t.Fatalf("upstream saw %d queries, want 1: a name error ends the search", srv.queries.Load())
	}
}

func TestDNSRelayRetriesTruncatedAnswerOverTCP(t *testing.T) {
	var tcpQueries atomic.Int32
	srv := startFakeDNSServer(t, func(req []byte, viaTCP bool) []byte {
		if !viaTCP {
			resp := answerWith("192.0.2.1")(req, false)
			binary.BigEndian.PutUint16(resp[2:4], binary.BigEndian.Uint16(resp[2:4])|dnsFlagTC)
			return resp
		}
		tcpQueries.Add(1)
		return answerWith("192.0.2.200")(req, true)
	})
	nf := newTestForwarder(t, NATConfig{}, srv.addr)
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(5, "big.test", dnsTypeA))
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.200") {
		t.Fatalf("answer = %v, want the TCP answer 192.0.2.200", got)
	}
	if tcpQueries.Load() != 1 {
		t.Fatalf("TCP queries = %d, want 1", tcpQueries.Load())
	}
}

func TestNATDNSBandwidthCountsUpstreamFallbackOnlyOnce(t *testing.T) {
	query := buildDNSQuery(5, "fallback.test", dnsTypeA)
	answer := answerWith("192.0.2.200")
	for _, tc := range []struct {
		name  string
		rates BandwidthRates
		bytes int
	}{
		{name: "requests", rates: BandwidthRates{TXBPS: 8000}, bytes: 2*len(query) + 2},
		{name: "replies", rates: BandwidthRates{RXBPS: 8000}, bytes: 3*len(answer(query, false)) + 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				shaper := NewBandwidthShaper(tc.rates)
				defer shaper.Close()
				var upstream sync.WaitGroup
				const server = "192.0.2.53:53"
				nf := newNATForwarder(NATConfig{
					Bandwidth:  shaper,
					DNSServers: []string{server},
					DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
						conn, peer := net.Pipe()
						upstream.Go(func() {
							defer peer.Close()
							req := make([]byte, len(query))
							if network == "tcp" {
								var size [2]byte
								if _, err := io.ReadFull(peer, size[:]); err != nil {
									t.Errorf("read upstream TCP length: %v", err)
									return
								}
								if n := binary.BigEndian.Uint16(size[:]); int(n) != len(req) {
									t.Errorf("upstream TCP length = %d, want %d", n, len(req))
									return
								}
							}
							if _, err := io.ReadFull(peer, req); err != nil {
								t.Errorf("read upstream %s query: %v", network, err)
								return
							}
							response := answer(req, network == "tcp")
							if network == "tcp" {
								frame := binary.BigEndian.AppendUint16(nil, uint16(len(response)))
								response = append(frame, response...)
							} else {
								flags := binary.BigEndian.Uint16(response[2:4])
								binary.BigEndian.PutUint16(response[2:4], flags|dnsFlagTC)
								// The relay still charges a reply with the wrong ID.
								wrongID := bytes.Clone(response)
								wrongID[0] ^= 1
								if _, err := peer.Write(wrongID); err != nil {
									t.Errorf("write mismatched upstream reply: %v", err)
									return
								}
							}
							if _, err := peer.Write(response); err != nil {
								t.Errorf("write upstream %s response: %v", network, err)
							}
						})
						return conn, nil
					},
				})
				defer nf.Close()

				ctx, cancel := context.WithCancel(t.Context())
				client, relay := net.Pipe()
				done := make(chan struct{})
				go func() {
					defer close(done)
					v := virtualDNSFlow(false)
					nf.serveUDPDNS(ctx, relay, v, v)
				}()
				defer func() {
					cancel()
					_ = client.Close()
					<-done
					upstream.Wait()
				}()
				start := time.Now()
				if _, err := client.Write(query); err != nil {
					t.Fatal(err)
				}
				_ = client.SetReadDeadline(start.Add(time.Second))
				var buf [512]byte
				n, err := client.Read(buf[:])
				if err != nil {
					t.Fatalf("read guest DNS reply: %v", err)
				}
				if got := answerIPs(t, buf[:n]); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.200")}) {
					t.Fatalf("guest answer = %v, want the TCP fallback reply", got)
				}
				if elapsed, want := time.Since(start), time.Duration(tc.bytes)*time.Millisecond; elapsed != want {
					t.Errorf("guest reply after %v, want %v for %d upstream bytes", elapsed, want, tc.bytes)
				}
			})
		})
	}
}

func TestDNSRelayIgnoresAnswersWithWrongTransactionID(t *testing.T) {
	// A dedicated server sends a spoofed answer first, then the right one.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req := buf[:n]
		spoof := answerWith("6.6.6.6")(req, false)
		binary.BigEndian.PutUint16(spoof[0:2], binary.BigEndian.Uint16(req[0:2])+1)
		_, _ = pc.WriteTo(spoof, from)
		_, _ = pc.WriteTo(answerWith("192.0.2.55")(req, false), from)
	}()
	nf := newTestForwarder(t, NATConfig{}, pc.LocalAddr().String())
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x4242, "example.test", dnsTypeA))
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.55") {
		t.Fatalf("answer = %v, want the answer with the matching ID", got)
	}
}

func TestDNSRelayAnswersOwnNamesWithoutUpstream(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.99"))
	nf := newTestForwarder(t, NATConfig{}, srv.addr)
	tests := []struct {
		name  string
		qtype uint16
		want  []string
	}{
		{"localhost", dnsTypeA, []string{"127.0.0.1"}},
		{"localhost", dnsTypeAAAA, []string{"::1"}},
		{"LOCALHOST.", dnsTypeA, []string{"127.0.0.1"}},
		{"host.docker.internal", dnsTypeA, []string{HostGatewayIPv4}},
		{"gateway.docker.internal", dnsTypeA, []string{HostGatewayIPv4}},
		{"host.docker.internal", dnsTypeAAAA, nil},
		{"gvx", dnsTypeA, []string{DefaultGuestIPv4}},
	}
	for _, tt := range tests {
		resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(9, tt.name, tt.qtype))
		if dnsRCode(resp) != dnsRCodeNoErr {
			t.Fatalf("%s type %d: rcode = %d, want NOERROR", tt.name, tt.qtype, dnsRCode(resp))
		}
		var got []string
		for _, a := range answerIPs(t, resp) {
			got = append(got, a.String())
		}
		if strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Fatalf("%s type %d: answer = %v, want %v", tt.name, tt.qtype, got, tt.want)
		}
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d queries for relay-owned names, want 0", srv.queries.Load())
	}

	isolated := newTestForwarder(t, NATConfig{IsolateLAN: true}, srv.addr)
	resp := isolated.handleDNSQuery(t.Context(), buildDNSQuery(9, "host.docker.internal", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNX {
		t.Fatalf("host.docker.internal under IsolateLAN: rcode = %d, want NXDOMAIN", dnsRCode(resp))
	}
}

func TestDNSRelayLookupHook(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.1"))
	nf := newTestForwarder(t, NATConfig{
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "hook.test":
				return []netip.Addr{netip.MustParseAddr("192.0.2.77")}, nil
			case "absent.test":
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return nil, errors.New("resolver unavailable")
		},
	}, srv.addr)

	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(1, "hook.test", dnsTypeA))
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.77") {
		t.Fatalf("hook answer = %v", got)
	}
	if resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(2, "absent.test", dnsTypeA)); dnsRCode(resp) != dnsRCodeNX {
		t.Fatalf("absent name: rcode = %d, want NXDOMAIN", dnsRCode(resp))
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d queries although the hook answered", srv.queries.Load())
	}
	// A hook error that is not a name error falls back to the host servers.
	resp = nf.handleDNSQuery(t.Context(), buildDNSQuery(3, "broken.test", dnsTypeA))
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.1") {
		t.Fatalf("fallback answer = %v, want the upstream answer", got)
	}
	// The hook serves only A and AAAA. Other types go to the host servers.
	if resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(4, "hook.test", 16)); srv.queries.Load() != 2 || dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("TXT query: upstream queries = %d, rcode = %d, want 2 and NOERROR", srv.queries.Load(), dnsRCode(resp))
	}
}

func TestDNSRelayLookupHookRefusesWithoutUpstreamLeak(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.1"))
	nf := newTestForwarder(t, NATConfig{
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "allowed.test":
				return []netip.Addr{netip.MustParseAddr("192.0.2.88")}, nil
			case "absent.test":
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			default:
				return nil, ErrDNSRefused
			}
		},
	}, srv.addr)

	for _, tc := range []struct {
		name      string
		qname     string
		qtype     uint16
		wantRCode dnsmessage.RCode
	}{
		{"refused_A", "exfil.blocked.test", dnsTypeA, dnsRCodeRefus},
		{"refused_AAAA", "exfil.blocked.test", dnsTypeAAAA, dnsRCodeRefus},
		{"refused_TXT", "exfil.blocked.test", uint16(dnsmessage.TypeTXT), dnsRCodeRefus},
		{"refused_SRV", "exfil.blocked.test", uint16(dnsmessage.TypeSRV), dnsRCodeRefus},
		{"absent_AAAA", "absent.test", dnsTypeAAAA, dnsRCodeNX},
		{"absent_TXT", "absent.test", uint16(dnsmessage.TypeTXT), dnsRCodeNX},
	} {
		resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(10, tc.qname, tc.qtype))
		if got := dnsRCode(resp); got != tc.wantRCode {
			t.Errorf("%s: rcode = %d, want %d", tc.name, got, tc.wantRCode)
		}
		if got := srv.queries.Load(); got != 0 {
			t.Fatalf("%s: upstream saw %d queries, want 0", tc.name, got)
		}
	}

	// Multi-question smuggling (QDCOUNT=2: allowed TXT + blocked A) and
	// non-standard opcodes (UPDATE) must be rejected locally with FORMERR.
	multiQ, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{ID: 11, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName("allowed.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			{Name: dnsmessage.MustNewName("exfil.blocked.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
	}).Pack()
	if err != nil {
		t.Fatalf("Pack multi-question query: %v", err)
	}
	if resp := nf.handleDNSQuery(t.Context(), multiQ); dnsRCode(resp) != dnsRCodeFmt {
		t.Fatalf("multi-question query rcode = %d, want FORMERR", dnsRCode(resp))
	}
	updateQ, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 15, OpCode: 5},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("allowed.test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatalf("Pack UPDATE query: %v", err)
	}
	if resp := nf.handleDNSQuery(t.Context(), updateQ); dnsRCode(resp) != dnsRCodeFmt {
		t.Fatalf("UPDATE opcode rcode = %d, want FORMERR", dnsRCode(resp))
	}
	if got := srv.queries.Load(); got != 0 {
		t.Fatalf("malformed/smuggled queries reached upstream (%d queries)", got)
	}

	// A LookupHost timeout must return SERVFAIL locally and never fail open to upstream.
	slowNF := newTestForwarder(t, NATConfig{
		LookupHost: func(ctx context.Context, _ string) ([]netip.Addr, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}, srv.addr)
	slowNF.SetDNSTimeouts(50*time.Millisecond, 50*time.Millisecond)
	if resp := slowNF.handleDNSQuery(t.Context(), buildDNSQuery(16, "slow.blocked.test", dnsTypeA)); dnsRCode(resp) != dnsRCodeSrv {
		t.Fatalf("timed-out LookupHost A rcode = %d, want SERVFAIL", dnsRCode(resp))
	}
	if resp := slowNF.handleDNSQuery(t.Context(), buildDNSQuery(17, "slow.blocked.test", uint16(dnsmessage.TypeTXT))); dnsRCode(resp) != dnsRCodeSrv {
		t.Fatalf("timed-out LookupHost TXT rcode = %d, want SERVFAIL", dnsRCode(resp))
	}
	if got := srv.queries.Load(); got != 0 {
		t.Fatalf("timed-out LookupHost leaked %d queries to upstream", got)
	}
	// A hook-internal timeout (rctx still live) must also return SERVFAIL locally.
	hookDeadlineNF := newTestForwarder(t, NATConfig{
		LookupHost: func(context.Context, string) ([]netip.Addr, error) {
			return nil, context.DeadlineExceeded
		},
	}, srv.addr)
	if resp := hookDeadlineNF.handleDNSQuery(t.Context(), buildDNSQuery(18, "inner-timeout.blocked.test", dnsTypeA)); dnsRCode(resp) != dnsRCodeSrv {
		t.Fatalf("hook-internal DeadlineExceeded rcode = %d, want SERVFAIL", dnsRCode(resp))
	}
	if got := srv.queries.Load(); got != 0 {
		t.Fatalf("hook-internal DeadlineExceeded leaked %d queries to upstream", got)
	}

	// Non-IN class query (CHAOS TXT version.bind) must be refused locally
	// when a LookupHost policy hook is configured.
	chaosQ, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{ID: 12, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("version.bind."),
			Type:  dnsmessage.TypeTXT,
			Class: dnsmessage.ClassCHAOS,
		}},
	}).Pack()
	if err != nil {
		t.Fatalf("Pack CHAOS query: %v", err)
	}
	if resp := nf.handleDNSQuery(t.Context(), chaosQ); dnsRCode(resp) != dnsRCodeRefus {
		t.Fatalf("CHAOS query rcode = %d, want REFUSED", dnsRCode(resp))
	}
	if got := srv.queries.Load(); got != 0 {
		t.Fatalf("CHAOS query reached upstream (%d queries)", got)
	}

	// Allowed A answers locally; allowed TXT still forwards upstream.
	if resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(13, "allowed.test", dnsTypeA)); !slices.Equal(answerIPs(t, resp), []netip.Addr{netip.MustParseAddr("192.0.2.88")}) {
		t.Fatalf("allowed A answer = %v, want [192.0.2.88]", answerIPs(t, resp))
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("allowed A hit upstream (%d queries)", srv.queries.Load())
	}
	if resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(14, "allowed.test", uint16(dnsmessage.TypeTXT))); dnsRCode(resp) != dnsRCodeNoErr || srv.queries.Load() != 1 {
		t.Fatalf("allowed TXT rcode=%d upstream=%d, want NOERROR and 1", dnsRCode(resp), srv.queries.Load())
	}
}

func TestDNSRelayRejectsMalformedQueries(t *testing.T) {
	nf := newTestForwarder(t, NATConfig{})
	if resp := nf.handleDNSQuery(t.Context(), []byte{1, 2, 3}); resp != nil {
		t.Fatalf("short message answered with %x, want no answer", resp)
	}
	noQuestion := []byte{0, 9, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if resp := nf.handleDNSQuery(t.Context(), noQuestion); dnsRCode(resp) != dnsRCodeFmt {
		t.Fatalf("query without question: rcode = %d, want FORMERR", dnsRCode(resp))
	}
	truncated := append([]byte{0, 9, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 5, 'a', 'b')
	if resp := nf.handleDNSQuery(t.Context(), truncated); dnsRCode(resp) != dnsRCodeFmt {
		t.Fatalf("truncated question: rcode = %d, want FORMERR", dnsRCode(resp))
	}
	compressed := append([]byte{0, 9, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 0xc0, 0x0c, 0, 1, 0, 1)
	if resp := nf.handleDNSQuery(t.Context(), compressed); dnsRCode(resp) != dnsRCodeFmt {
		t.Fatalf("compressed question: rcode = %d, want FORMERR", dnsRCode(resp))
	}
}

func TestDNSRelayStopsWaitingWhenContextEnds(t *testing.T) {
	// The upstream reads queries and never answers. Set a 30s upstream timeout
	// so returning within testTimeout proves cancellation unblocked the relay.
	received := make(chan struct{}, 4)
	silent := startFakeDNSServer(t, func([]byte, bool) []byte {
		received <- struct{}{}
		return nil
	})
	tuned, err := tuning.Values{}.WithDuration(tuning.DNSUpstreamTimeout, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	nf := newTestForwarder(t, NATConfig{Tuning: tuned}, silent.addr)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan []byte, 1)
	go func() { done <- nf.handleDNSQuery(ctx, buildDNSQuery(1, "slow.test", dnsTypeA)) }()
	// The upstream saw the query, so the relay now waits for an answer.
	select {
	case <-received:
	case <-time.After(testTimeout):
		t.Fatal("upstream never received the query")
	}
	cancel()
	select {
	case resp := <-done:
		if dnsRCode(resp) != dnsRCodeSrv {
			t.Fatalf("rcode = %d, want SERVFAIL after cancellation", dnsRCode(resp))
		}
	case <-time.After(testTimeout):
		t.Fatal("relay kept waiting for the upstream after the context ended")
	}
}

func TestDNSUpstreamTimeoutComesFromTheTunable(t *testing.T) {
	silent := startFakeDNSServer(t, func([]byte, bool) []byte { return nil })
	tuned, err := tuning.Values{}.WithDuration(tuning.DNSUpstreamTimeout, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	nf := newTestForwarder(t, NATConfig{Tuning: tuned}, silent.addr)
	start := time.Now()
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(1, "slow.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeSrv {
		t.Fatalf("rcode = %d, want SERVFAIL after the timeout", dnsRCode(resp))
	}
	if took := time.Since(start); took < 75*time.Millisecond || took > testTimeout {
		t.Errorf("relay waited %v with a 100 ms upstream timeout", took)
	}
}

func TestNATDNSRelayEndToEndThroughGuestSockets(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.42"))
	s, nf, err := NewNATStack(NATConfig{DNSServers: []string{srv.addr}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() {
		_ = nf.Close()
		s.Close()
	}()
	dns := tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	query := buildDNSQuery(0x7777, "service.example.test", dnsTypeA)

	u, err := gonet.DialUDP(s, nil, &dns, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.Write(query); err != nil {
		t.Fatal(err)
	}
	if err := u.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("UDP DNS read: %v", err)
	}
	if got := answerIPs(t, buf[:n]); len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("UDP answer = %v", got)
	}

	c, err := gonet.DialTCP(s, dns, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := c.Write(append(framed, query...)); err != nil {
		t.Fatal(err)
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("TCP answer = %v", got)
	}
}

func TestDNSRelayRespectsGuestUDPSizeAfterTCPFallback(t *testing.T) {
	const (
		id            = 0x7676
		ednsSize      = 1232
		roomyEDNSSize = 1400
		maxEDNSSize   = 65535
		ipv4UDPLimit  = 65507
	)
	questions := []dnsmessage.Question{{
		Name:  dnsmessage.MustNewName("large.example.test."),
		Type:  dnsmessage.TypeTXT,
		Class: dnsmessage.ClassINET,
	}}
	txt := make([]string, 5)
	for i := range txt {
		txt[i] = strings.Repeat(string(rune('a'+i)), 250)
	}
	var tcpQueries atomic.Int32
	srv := startFakeDNSServer(t, func(req []byte, viaTCP bool) []byte {
		var msg dnsmessage.Message
		if err := msg.Unpack(req); err != nil {
			t.Errorf("decode upstream DNS query: %v", err)
			return nil
		}
		msg.Response = true
		msg.RecursionAvailable = true
		msg.Truncated = !viaTCP
		nearMax := len(msg.Additionals) != 0 && msg.Additionals[0].Header.Class == maxEDNSSize
		if nearMax {
			msg.Additionals = nil // Also exercise truncation when upstream omitted OPT.
		}
		if viaTCP {
			answerTXT := txt
			if nearMax {
				// This TXT record and the DNS headers make a 65,508-byte reply.
				answerTXT = append(slices.Repeat([]string{strings.Repeat("x", 255)}, 255), strings.Repeat("x", 179))
			}
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.TXTResource{TXT: answerTXT},
			}}
			tcpQueries.Add(1)
		}
		wire, err := msg.Pack()
		if err != nil {
			t.Errorf("pack upstream DNS reply: %v", err)
			return nil
		}
		if viaTCP && nearMax && len(wire) != ipv4UDPLimit+1 {
			t.Errorf("pack upstream TCP reply: got %d bytes, want %d", len(wire), ipv4UDPLimit+1)
			return nil
		}
		return wire
	})
	s, nf, err := NewNATStack(NATConfig{DNSServers: []string{srv.addr}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		s.Close()
	})
	resolver := netip.MustParseAddr(HostDNSIPv4)
	dns := fullAddr(resolver, DefaultDNSPort)
	ctx := testContext(t)
	deadline, _ := ctx.Deadline()

	query := func(t *testing.T, ednsSize uint16) []byte {
		t.Helper()
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: questions,
		}
		if ednsSize != 0 {
			msg.Additionals = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(ednsSize)},
				Body:   &dnsmessage.OPTResource{},
			}}
		}
		wire, err := msg.Pack()
		if err != nil {
			t.Fatalf("pack guest DNS query: %v", err)
		}
		return wire
	}
	decodeReply := func(t *testing.T, wire []byte) dnsmessage.Message {
		t.Helper()
		var msg dnsmessage.Message
		if err := msg.Unpack(wire); err != nil {
			t.Fatalf("decode %d-byte guest DNS reply: %v", len(wire), err)
		}
		if !msg.Response || msg.RCode != dnsmessage.RCodeSuccess || msg.ID != id || !slices.Equal(msg.Questions, questions) {
			t.Errorf("%d-byte guest DNS reply: QR=%t, RCODE=%v, ID=%#x, questions=%v; want a NOERROR reply with ID %#x and questions %v",
				len(wire), msg.Response, msg.RCode, msg.ID, msg.Questions, id, questions)
		}
		return msg
	}
	t.Run("TCP", func(t *testing.T) {
		conn, err := dialTCP(ctx, t, s, resolver, DefaultDNSPort)
		if err != nil {
			t.Fatalf("dial guest TCP DNS: %v", err)
		}
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		req := query(t, 0)
		prefix := binary.BigEndian.AppendUint16(nil, uint16(len(req)))
		if _, err := conn.Write(append(prefix, req...)); err != nil {
			t.Fatalf("write guest TCP query: %v", err)
		}
		if _, err := io.ReadFull(conn, prefix); err != nil {
			t.Fatalf("read guest TCP reply length: %v", err)
		}
		wire := make([]byte, binary.BigEndian.Uint16(prefix))
		if _, err := io.ReadFull(conn, wire); err != nil {
			t.Fatalf("read %d-byte guest TCP reply: %v", len(wire), err)
		}
		msg := decodeReply(t, wire)
		if msg.Truncated || len(wire) <= ednsSize || len(msg.Answers) != 1 {
			t.Fatalf("guest TCP reply: %d bytes, TC=%t, %d answers; want more than %d bytes, TC=false, one answer",
				len(wire), msg.Truncated, len(msg.Answers), ednsSize)
		}
		rr := msg.Answers[0]
		body, ok := rr.Body.(*dnsmessage.TXTResource)
		if !ok || rr.Header.Name != questions[0].Name || rr.Header.Class != dnsmessage.ClassINET || !slices.Equal(body.TXT, txt) {
			t.Fatalf("%d-byte guest TCP reply did not preserve the complete TXT record", len(wire))
		}
		t.Logf("complete guest TCP reply: %d bytes", len(wire))
	})
	for _, tc := range []struct {
		name  string
		edns  uint16
		limit int
		full  bool
	}{
		{name: "UDP_without_EDNS", limit: 512},
		{name: "UDP_with_EDNS", edns: ednsSize, limit: ednsSize},
		{name: "UDP_with_roomy_EDNS", edns: roomyEDNSSize, limit: roomyEDNSSize, full: true},
		{name: "UDP_with_EDNS_above_IPv4_UDP_limit", edns: maxEDNSSize, limit: ipv4UDPLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := gonet.DialUDP(s, nil, &dns, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("dial guest UDP DNS: %v", err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			before := tcpQueries.Load()
			if _, err := conn.Write(query(t, tc.edns)); err != nil {
				t.Fatalf("write guest UDP query: %v", err)
			}
			var buf [64 << 10]byte
			n, err := conn.Read(buf[:])
			if err != nil {
				t.Fatalf("read guest UDP reply: %v", err)
			}
			msg := decodeReply(t, buf[:n])
			if tc.full {
				if n <= 512 || n > tc.limit || msg.Truncated || len(msg.Answers) != 1 {
					t.Fatalf("guest UDP reply: %d bytes, TC=%t, %d answers; want 513..%d bytes, TC=false, one answer",
						n, msg.Truncated, len(msg.Answers), tc.limit)
				}
				rr := msg.Answers[0]
				body, ok := rr.Body.(*dnsmessage.TXTResource)
				if !ok || rr.Header.Name != questions[0].Name || rr.Header.Class != dnsmessage.ClassINET || !slices.Equal(body.TXT, txt) {
					t.Errorf("%d-byte guest UDP reply did not preserve the complete TXT record", n)
				}
			} else {
				if n > tc.limit || !msg.Truncated || len(msg.Answers) != 0 || len(msg.Authorities) != 0 {
					t.Errorf("guest UDP reply: %d bytes, TC=%t, %d/%d answers/authorities; want at most %d bytes, TC=true, 0/0",
						n, msg.Truncated, len(msg.Answers), len(msg.Authorities), tc.limit)
				}
				if tc.edns == 0 {
					if len(msg.Additionals) != 0 {
						t.Errorf("truncated classic DNS reply: got %d additional records, want none", len(msg.Additionals))
					}
				} else if len(msg.Additionals) != 1 {
					t.Errorf("truncated EDNS reply: got %d additional records, want one OPT", len(msg.Additionals))
				} else {
					rr := msg.Additionals[0]
					opt, ok := rr.Body.(*dnsmessage.OPTResource)
					if !ok || rr.Header.Name != dnsmessage.MustNewName(".") || len(opt.Options) != 0 {
						t.Errorf("truncated EDNS reply: got %v, want a minimal root OPT", rr)
					}
					if tc.edns == ednsSize && rr.Header.Class != ednsSize {
						t.Errorf("rebuilt OPT advertises %d bytes, want upstream %d", rr.Header.Class, ednsSize)
					}
					if tc.edns == maxEDNSSize && rr.Header.Class != 4096 {
						t.Errorf("synthesized OPT advertises %d bytes, want 4096", rr.Header.Class)
					}
				}
			}
			if tcpQueries.Load() == before {
				t.Error("upstream did not receive a TCP retry after truncating its UDP reply")
			}
		})
	}
}

func TestWireGuardDNSRelayForwardsToHostDNSServers(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.43"))
	guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
	w, err := NewWireGuardEndpoint(WireGuardConfig{
		PrivateKey:     guestKey.private,
		PeerPublicKey:  peerKey.public,
		HostDNSServers: []string{srv.addr},
	})
	if err != nil {
		t.Fatalf("NewWireGuardEndpoint: %v", err)
	}
	defer func() { _ = w.Close() }()
	s, err := w.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	dns := tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	u, err := gonet.DialUDP(s, nil, &dns, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.Write(buildDNSQuery(0x4242, "service.example.test", dnsTypeA)); err != nil {
		t.Fatal(err)
	}
	if err := u.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("UDP DNS read: %v", err)
	}
	if got := answerIPs(t, buf[:n]); len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.43") {
		t.Fatalf("answer = %v, want [198.51.100.43] from the host DNS server %s", got, srv.addr)
	}
}

func TestWireGuardDNSRelayRespectsGuestUDPSizeLimit(t *testing.T) {
	const (
		ednsSmall = 1232
		ednsRoomy = 1400
	)
	questions := []dnsmessage.Question{{
		Name:  dnsmessage.MustNewName("wg-large.example.test."),
		Type:  dnsmessage.TypeTXT,
		Class: dnsmessage.ClassINET,
	}}
	txt := []string{
		strings.Repeat("a", 250),
		strings.Repeat("b", 250),
		strings.Repeat("c", 250),
		strings.Repeat("d", 250),
		strings.Repeat("e", 250),
	}
	srv := startFakeDNSServer(t, func(req []byte, viaTCP bool) []byte {
		var p dnsmessage.Parser
		hdr, err := p.Start(req)
		if err != nil {
			t.Errorf("parse upstream WG DNS query: %v", err)
			return nil
		}
		reply := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionDesired:   hdr.RecursionDesired,
				RecursionAvailable: true,
				Truncated:          !viaTCP,
			},
			Questions: questions,
		}
		if viaTCP {
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.TXTResource{TXT: txt},
			}}
		}
		wire, err := reply.Pack()
		if err != nil {
			t.Errorf("pack upstream WG DNS reply: %v", err)
			return nil
		}
		return wire
	})
	guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
	w, err := NewWireGuardEndpoint(WireGuardConfig{
		PrivateKey:     guestKey.private,
		PeerPublicKey:  peerKey.public,
		HostDNSServers: []string{srv.addr},
	})
	if err != nil {
		t.Fatalf("NewWireGuardEndpoint: %v", err)
	}
	defer func() { _ = w.Close() }()
	s, err := w.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	dns := tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	makeQuery := func(t *testing.T, edns uint16) []byte {
		t.Helper()
		msg := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 0x5151, RecursionDesired: true},
			Questions: questions,
		}
		if edns != 0 {
			msg.Additionals = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(edns)},
				Body:   &dnsmessage.OPTResource{},
			}}
		}
		return packEDNSTestMessage(t, msg)
	}
	for _, tc := range []struct {
		name  string
		edns  uint16
		limit int
		full  bool
	}{
		{name: "without_EDNS", limit: 512},
		{name: "with_small_EDNS", edns: ednsSmall, limit: ednsSmall},
		{name: "with_roomy_EDNS", edns: ednsRoomy, limit: ednsRoomy, full: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := gonet.DialUDP(s, nil, &dns, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			if err := u.SetDeadline(time.Now().Add(testTimeout)); err != nil {
				t.Fatal(err)
			}
			if _, err := u.Write(makeQuery(t, tc.edns)); err != nil {
				t.Fatal(err)
			}
			var buf [4096]byte
			n, err := u.Read(buf[:])
			if err != nil {
				t.Fatalf("read UDP DNS reply over WireGuard: %v", err)
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil {
				t.Fatalf("unpack WG DNS reply: %v", err)
			}
			if msg.ID != 0x5151 || !msg.Response || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Authorities) != 0 {
				t.Fatalf("unexpected header/authorities: ID=%#x Response=%t RCode=%s Authorities=%d",
					msg.ID, msg.Response, msg.RCode, len(msg.Authorities))
			}
			if tc.full {
				if n <= 512 || n > tc.limit || msg.Truncated || len(msg.Answers) != 1 {
					t.Fatalf("WG roomy EDNS reply = %d bytes TC=%t answers=%d; want 513..%d TC=false 1", n, msg.Truncated, len(msg.Answers), tc.limit)
				}
				ans, ok := msg.Answers[0].Body.(*dnsmessage.TXTResource)
				if !ok || !slices.Equal(ans.TXT, txt) {
					t.Fatalf("WG roomy EDNS TXT answer = %#v, want %q", msg.Answers[0].Body, txt)
				}
				return
			}
			if n > tc.limit || !msg.Truncated || len(msg.Answers) != 0 {
				t.Fatalf("WG truncated reply = %d bytes TC=%t answers=%d; want <=%d TC=true 0", n, msg.Truncated, len(msg.Answers), tc.limit)
			}
			if tc.edns == 0 {
				if len(msg.Additionals) != 0 {
					t.Fatalf("classic truncated reply had %d additionals, want 0", len(msg.Additionals))
				}
				return
			}
			if len(msg.Additionals) != 1 || msg.Additionals[0].Header.Name.String() != "." ||
				msg.Additionals[0].Header.Type != dnsmessage.TypeOPT || uint16(msg.Additionals[0].Header.Class) != 4096 {
				t.Fatalf("small-EDNS truncated additionals = %+v, want single root OPT with class 4096", msg.Additionals)
			}
		})
	}
}

func TestWireGuardRejectsAnInvalidHostDNSServer(t *testing.T) {
	guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
	_, err := NewWireGuardEndpoint(WireGuardConfig{
		PrivateKey:     guestKey.private,
		PeerPublicKey:  peerKey.public,
		HostDNSServers: []string{"dns.example.test"},
	})
	if err == nil || !strings.Contains(err.Error(), "host DNS servers") {
		t.Fatalf("NewWireGuardEndpoint with a host name as DNS server = %v, want a host DNS servers error", err)
	}
}

func TestParseDNSServersAcceptsBareIPsAndRejectsNames(t *testing.T) {
	got, err := ParseDNSServers([]string{" 10.0.2.3 ", "", "[2001:db8::1]:5353", "::1"})
	if err != nil {
		t.Fatalf("ParseDNSServers: %v", err)
	}
	want := []netip.AddrPort{
		netip.MustParseAddrPort("10.0.2.3:53"),
		netip.MustParseAddrPort("[2001:db8::1]:5353"),
		netip.MustParseAddrPort("[::1]:53"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("ParseDNSServers = %v, want %v", got, want)
	}
	if _, err := ParseDNSServers([]string{"dns.example.test"}); err == nil {
		t.Error("ParseDNSServers accepted a host name")
	}
}

func TestDNSRelayRandomizesUpstreamTXIDAndRejectsQuestionMismatch(t *testing.T) {
	seenIDs := make(map[uint16]struct{})
	var mu sync.Mutex
	srv := startFakeDNSServer(t, func(req []byte, _ bool) []byte {
		mu.Lock()
		seenIDs[binary.BigEndian.Uint16(req[0:2])] = struct{}{}
		mu.Unlock()
		return answerWith("198.51.100.12")(req, false)
	})
	nf := newTestForwarder(t, NATConfig{}, srv.addr)
	for range 16 {
		resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x1234, "rand.example.test", dnsTypeA))
		if binary.BigEndian.Uint16(resp[0:2]) != 0x1234 || dnsRCode(resp) != dnsRCodeNoErr {
			t.Fatalf("response = %x, want ID 0x1234 and NOERROR", resp[:dnsHeaderSize])
		}
	}
	mu.Lock()
	uniqueCount := len(seenIDs)
	mu.Unlock()
	if uniqueCount < 2 {
		t.Fatalf("upstream saw %d distinct TXIDs across 16 queries, want randomized TXIDs", uniqueCount)
	}

	// Verify UDP rejects spoofed responses that match the upstream TXID yet
	// carry a mismatched QNAME or QTYPE, while accepting case-folded QNAMEs.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req := buf[:n]
		upID := binary.BigEndian.Uint16(req[0:2])

		wrongNameHdr, wrongNameQ, _, _ := parseDNSQuery(buildDNSQuery(upID, "evil.example.test", dnsTypeA))
		spoofName := buildDNSAddressResponse(wrongNameHdr, wrongNameQ, []netip.Addr{netip.MustParseAddr("6.6.6.1")}, true)
		_, _ = pc.WriteTo(spoofName, from)

		wrongTypeHdr, wrongTypeQ, _, _ := parseDNSQuery(buildDNSQuery(upID, "target.example.test", dnsTypeAAAA))
		spoofType := buildDNSAddressResponse(wrongTypeHdr, wrongTypeQ, []netip.Addr{netip.MustParseAddr("2001:db8::6")}, true)
		_, _ = pc.WriteTo(spoofType, from)

		upperHdr, upperQ, _, _ := parseDNSQuery(buildDNSQuery(upID, "TARGET.EXAMPLE.TEST", dnsTypeA))
		valid := buildDNSAddressResponse(upperHdr, upperQ, []netip.Addr{netip.MustParseAddr("198.51.100.99")}, true)
		_, _ = pc.WriteTo(valid, from)
	}()

	nfMismatch := newTestForwarder(t, NATConfig{}, pc.LocalAddr().String())
	resp := nfMismatch.handleDNSQuery(t.Context(), buildDNSQuery(0xbeef, "target.example.test", dnsTypeA))
	if binary.BigEndian.Uint16(resp[0:2]) != 0xbeef {
		t.Fatalf("guest TXID = %#x, want 0xbeef", binary.BigEndian.Uint16(resp[0:2]))
	}
	if got := answerIPs(t, resp); len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.99") {
		t.Fatalf("answer = %v, want [198.51.100.99]", got)
	}
}

func TestDNSRelayEnforcesRFC1035QNAMELength(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.50"))
	nf := newTestForwarder(t, NATConfig{}, srv.addr)

	// 3 labels of 63 bytes + 1 label of 61 bytes: (1+63)*3 + (1+61) + 1 = 255 wire bytes.
	maxValid := strings.Join([]string{
		strings.Repeat("a", 63),
		strings.Repeat("b", 63),
		strings.Repeat("c", 63),
		strings.Repeat("d", 61),
	}, ".")
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(1, maxValid, dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("255-byte wire QNAME rcode = %d, want NOERROR", dnsRCode(resp))
	}

	// 1 byte longer (256 wire bytes) must be rejected with FORMERR.
	tooLong := strings.Join([]string{
		strings.Repeat("a", 63),
		strings.Repeat("b", 63),
		strings.Repeat("c", 63),
		strings.Repeat("d", 62),
	}, ".")
	resp = nf.handleDNSQuery(t.Context(), buildDNSQuery(2, tooLong, dnsTypeA))
	if dnsRCode(resp) != dnsRCodeFmt {
		t.Fatalf("256-byte wire QNAME rcode = %d, want FORMERR", dnsRCode(resp))
	}
}

func TestDNSRelayLookupHookIsolateLANBlocksRebinding(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.250"))
	nf := newTestForwarder(t, NATConfig{
		IsolateLAN: true,
		LookupHost: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "mixed.test":
				return []netip.Addr{
					netip.MustParseAddr("127.0.0.1"),
					netip.MustParseAddr("192.168.1.10"),
					netip.MustParseAddr("10.0.2.2"),
					netip.MustParseAddr("10.0.2.15"),
					netip.MustParseAddr("169.254.169.254"),
					netip.MustParseAddr("::ffff:127.0.0.1"),
					netip.MustParseAddr("0.0.0.1"),
					netip.MustParseAddr("::ffff:0.0.0.2"),
					netip.MustParseAddr("255.255.255.255"),
					netip.MustParseAddr("::ffff:255.255.255.255"),
					netip.MustParseAddr("239.255.255.250"),
					netip.MustParseAddr("ff05::2"),
					netip.MustParseAddr("fe80::1%eth0"),
					netip.MustParseAddr("2001:db8::1%eth0"),
					netip.MustParseAddr("::ffff:1.1.1.1%eth0"),
					netip.MustParseAddr("198.51.100.88"),
				}, nil
			case "rebind.test":
				return []netip.Addr{
					netip.MustParseAddr("127.0.0.1"),
					netip.MustParseAddr("10.0.0.9"),
				}, nil
			}
			return nil, errors.New("unexpected name")
		},
	}, srv.addr)

	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(10, "mixed.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("mixed.test rcode = %d, want NOERROR", dnsRCode(resp))
	}
	if got := answerIPs(t, resp); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.88")}) {
		t.Fatalf("mixed.test answers = %v, want [198.51.100.88]", got)
	}

	resp = nf.handleDNSQuery(t.Context(), buildDNSQuery(11, "rebind.test", dnsTypeA))
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("rebind.test rcode = %d, want NOERROR", dnsRCode(resp))
	}
	if got := answerIPs(t, resp); len(got) != 0 {
		t.Fatalf("rebind.test answers = %v, want empty", got)
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream queries = %d, want 0", srv.queries.Load())
	}
}

func TestDNSRelayRejectsDisallowedUpstreamTargetsBeforeDial(t *testing.T) {
	badServers := []string{
		"0.0.0.0:53",
		"0.0.0.1:53",
		"[::ffff:0.0.0.1]:53",
		"255.255.255.255:53",
		"[::ffff:255.255.255.255]:53",
		"[::%lo0]:53",
		"[::ffff:1.1.1.1%eth0]:53",
		"1.1.1.1:0",
	}
	allowAll := compileNATPolicyForTest(t, NATPolicyConfig{
		Egress:  NATPolicyDirectionConfig{Default: "allow"},
		Ingress: NATPolicyDirectionConfig{Default: "allow"},
	})
	ctrlAddr := netip.MustParseAddrPort("127.0.0.1:7401")

	for _, mode := range []string{"no-policy", "policy", "control-addr"} {
		t.Run(mode, func(t *testing.T) {
			for _, server := range badServers {
				var dialCalls atomic.Int32
				cfg := NATConfig{
					DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
						dialCalls.Add(1)
						return nil, errors.New("unexpected dial")
					},
				}
				switch mode {
				case "policy":
					p := NewNATPolicy(allowAll, ctrlAddr)
					t.Cleanup(p.Close)
					cfg.Policy = p
				case "control-addr":
					cfg.ControlTCPAddr = ctrlAddr
				}
				nf := newTestForwarder(t, cfg, server)
				resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(42, "example.test", dnsTypeA))
				if dnsRCode(resp) != dnsRCodeSrv {
					t.Errorf("mode=%s server=%q rcode = %d, want SERVFAIL", mode, server, dnsRCode(resp))
				}
				if got := dialCalls.Load(); got != 0 {
					t.Errorf("mode=%s server=%q invoked DialContext %d times, want 0", mode, server, got)
				}
				// Verify TCP DNS path rejects the same server before dialing.
				relay := nf.dnsRelay()
				var sent bool
				req := buildDNSQuery(43, "example.test", dnsTypeA)
				_, _, err := relay.queryUpstream(
					t.Context(),
					cfg.DialContext,
					"tcp",
					server,
					req,
					43,
					dnsmessage.Question{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
					&sent,
				)
				if err == nil {
					t.Errorf("mode=%s tcp queryUpstream(%q) succeeded, want error", mode, server)
				}
				if got := dialCalls.Load(); got != 0 {
					t.Errorf("mode=%s tcp server=%q invoked DialContext %d times, want 0", mode, server, got)
				}
			}
		})
	}

	// Zoned link-local IPv6 DNS servers on the host remain dialable.
	var gotAddr string
	nf := newTestForwarder(t, NATConfig{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			gotAddr = addr
			return nil, errors.New("dial stopped by spy")
		},
	}, "[fe80::1%en0]:53")
	_ = nf.handleDNSQuery(t.Context(), buildDNSQuery(44, "example.test", dnsTypeA))
	if gotAddr != "[fe80::1%en0]:53" {
		t.Fatalf("zoned link-local IPv6 DNS dial target = %q, want [fe80::1%%en0]:53", gotAddr)
	}
}

type closeTrackingConn struct {
	net.Conn
	closed atomic.Int32
}

func (c *closeTrackingConn) Close() error {
	c.closed.Add(1)
	return c.Conn.Close()
}

func TestNATForwarderServeUDPDNSClosesConnOnIdleTimeout(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.33"))
	tuned, err := tuning.Values{}.WithDuration(tuning.DNSTimeout, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	nf := newTestForwarder(t, NATConfig{Tuning: tuned}, srv.addr)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	tracked := &closeTrackingConn{Conn: serverConn}

	done := make(chan struct{})
	go func() {
		defer close(done)
		v := virtualDNSFlow(false)
		nf.serveUDPDNS(nf.ctx, tracked, v, v)
	}()

	req := buildDNSQuery(0x3131, "idle.example.test", dnsTypeA)
	if _, err := clientConn.Write(req); err != nil {
		t.Fatalf("write DNS query: %v", err)
	}
	buf := make([]byte, 512)
	_ = clientConn.SetReadDeadline(time.Now().Add(testTimeout))
	n, err := clientConn.Read(buf)
	if err != nil {
		t.Fatalf("read DNS reply: %v", err)
	}
	if got := answerIPs(t, buf[:n]); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.33")}) {
		t.Fatalf("answer = %v, want [198.51.100.33]", got)
	}

	select {
	case <-done:
	case <-time.After(testTimeout):
		t.Fatal("serveUDPDNS did not exit after idle timeout")
	}
	if tracked.closed.Load() == 0 {
		t.Fatal("serveUDPDNS returned on idle timeout without closing conn")
	}
}

func TestDNSRelayConcurrentUDPFlood(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var (
		inFlight       atomic.Int32
		peakInFlight   atomic.Int32
		releaseGate    = make(chan struct{})
		saturationOnce sync.Once
		srvWG          sync.WaitGroup
	)
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			srvWG.Add(1)
			go func(req []byte, peer net.Addr) {
				defer srvWG.Done()
				cur := inFlight.Add(1)
				for {
					prev := peakInFlight.Load()
					if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur >= maxConcurrentDNS {
					saturationOnce.Do(func() { close(releaseGate) })
				}
				select {
				case <-releaseGate:
				case <-t.Context().Done():
				}
				inFlight.Add(-1)
				if resp := answerWith("198.51.100.77")(req, false); resp != nil {
					_, _ = pc.WriteTo(resp, peer)
				}
			}(pkt, from)
		}
	}()
	t.Cleanup(func() {
		saturationOnce.Do(func() { close(releaseGate) })
		_ = pc.Close()
		srvWG.Wait()
	})

	guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
	w, err := NewWireGuardEndpoint(WireGuardConfig{
		PrivateKey:     guestKey.private,
		PeerPublicKey:  peerKey.public,
		HostDNSServers: []string{pc.LocalAddr().String()},
	})
	if err != nil {
		t.Fatalf("NewWireGuardEndpoint: %v", err)
	}
	defer func() { _ = w.Close() }()
	s, err := w.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	const floodCount = 200
	dnsAddr := tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}

	var (
		clientWG sync.WaitGroup
		errCh    = make(chan error, floodCount)
	)
	for i := range floodCount {
		clientWG.Add(1)
		go func(idx int) {
			defer clientWG.Done()
			u, err := gonet.DialUDP(s, nil, &dnsAddr, ipv4.ProtocolNumber)
			if err != nil {
				errCh <- err
				return
			}
			defer u.Close()

			txID := uint16(0x1000 + idx)
			if _, err := u.Write(buildDNSQuery(txID, "flood.example.test", dnsTypeA)); err != nil {
				errCh <- err
				return
			}
			if err := u.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, 512)
			n, err := u.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			if gotID := binary.BigEndian.Uint16(buf[0:2]); gotID != txID {
				errCh <- errors.New("mismatched guest transaction ID in flood reply")
				return
			}
			if got := answerIPs(t, buf[:n]); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.77")}) {
				errCh <- errors.New("unexpected DNS flood answer IP")
			}
		}(i)
	}
	clientWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("UDP DNS flood query failed: %v", err)
	}
	if peak := peakInFlight.Load(); peak != maxConcurrentDNS {
		t.Fatalf("peak concurrent upstream DNS queries = %d, want %d", peak, maxConcurrentDNS)
	}
}

func TestDNSRelaySemaphoreCancellationSkipsUpstream(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.11"))
	nf := newTestForwarder(t, NATConfig{}, srv.addr)

	sem := nf.dnsSemaphore()
	for range maxConcurrentDNS {
		sem <- struct{}{}
	}
	t.Cleanup(func() {
		for len(sem) > 0 {
			<-sem
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if resp := nf.handleDNSQuery(ctx, buildDNSQuery(1, "blocked.example.test", dnsTypeA)); resp != nil {
		t.Fatalf("cancelled handleDNSQuery while semaphore full returned %x, want nil", resp)
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d queries despite saturated semaphore cancellation, want 0", srv.queries.Load())
	}

	guestKey, peerKey := newWGKeyPair(t), newWGKeyPair(t)
	w, err := NewWireGuardEndpoint(WireGuardConfig{
		PrivateKey:     guestKey.private,
		PeerPublicKey:  peerKey.public,
		HostDNSServers: []string{srv.addr},
	})
	if err != nil {
		t.Fatalf("NewWireGuardEndpoint: %v", err)
	}
	s, err := w.Start()
	if err != nil {
		_ = w.Close()
		t.Fatalf("Start: %v", err)
	}

	wgSem := w.dnsSemaphore()
	for range maxConcurrentDNS {
		wgSem <- struct{}{}
	}

	dnsAddr := tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	tcpConn, err := gonet.DialTCP(s, dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		_ = w.Close()
		t.Fatalf("DialTCP: %v", err)
	}
	defer tcpConn.Close()

	req := buildDNSQuery(2, "wg-blocked.example.test", dnsTypeA)
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(req)))
	if _, err := tcpConn.Write(append(framed, req...)); err != nil {
		_ = w.Close()
		t.Fatalf("write TCP DNS query: %v", err)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- w.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("w.Close(): %v", err)
		}
	case <-time.After(testTimeout):
		for len(wgSem) > 0 {
			<-wgSem
		}
		t.Fatal("WireGuardEndpoint.Close hung waiting for TCP DNS listener with saturated semaphore")
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d queries after saturated TCP DNS cancellation, want 0", srv.queries.Load())
	}
}

func TestDNSRelayForwardsCNAMEAndPTRAnswersFromUpstream(t *testing.T) {
	srv := startFakeDNSServer(t, func(req []byte, _ bool) []byte {
		reqHdr, q, _, err := parseDNSQuery(req)
		if err != nil {
			return nil
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID:                 reqHdr.ID,
			Response:           true,
			RecursionDesired:   reqHdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		})
		b.EnableCompression()
		if err := b.StartQuestions(); err != nil {
			return nil
		}
		if err := b.Question(q); err != nil {
			return nil
		}
		if err := b.StartAnswers(); err != nil {
			return nil
		}
		switch q.Type {
		case dnsmessage.TypeA:
			target := dnsmessage.MustNewName("target.example.test.")
			_ = b.CNAMEResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.CNAMEResource{CNAME: target})
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  target,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.AResource{A: [4]byte{198, 51, 100, 88}})
		case dnsmessage.TypePTR:
			_ = b.PTRResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypePTR,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("ptr.example.test.")})
		}
		out, err := b.Finish()
		if err != nil {
			return nil
		}
		return out
	})
	nf := newTestForwarder(t, NATConfig{}, srv.addr)

	respA := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x2222, "alias.example.test", dnsTypeA))
	if got := answerIPs(t, respA); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.88")}) {
		t.Fatalf("CNAME+A answerIPs = %v, want [198.51.100.88]", got)
	}

	respPTR := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x3333, "88.100.51.198.in-addr.arpa", uint16(dnsmessage.TypePTR)))
	var p dnsmessage.Parser
	hdr, err := p.Start(respPTR)
	if err != nil || hdr.ID != 0x3333 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("PTR response header = %+v, err = %v", hdr, err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("SkipAllQuestions: %v", err)
	}
	ansHdr, err := p.AnswerHeader()
	if err != nil || ansHdr.Type != dnsmessage.TypePTR {
		t.Fatalf("AnswerHeader = %+v, err = %v", ansHdr, err)
	}
	ptrRes, err := p.PTRResource()
	if err != nil || ptrRes.PTR.String() != "ptr.example.test." {
		t.Fatalf("PTRResource = %+v, err = %v", ptrRes, err)
	}
}

func TestDNSRelayForwardsTCPQueriesDirectlyOverTCP(t *testing.T) {
	var udpQueries, tcpQueries atomic.Int32
	srv := startFakeDNSServer(t, func(req []byte, viaTCP bool) []byte {
		if viaTCP {
			tcpQueries.Add(1)
			return answerWith("198.51.100.53")(req, true)
		}
		udpQueries.Add(1)
		return answerWith("198.51.100.54")(req, false)
	})
	s, nf, err := NewNATStack(NATConfig{DNSServers: []string{srv.addr}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		s.Close()
	})

	dnsAddr := tcpip.FullAddress{NIC: Eth0NICID, Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}
	c, err := gonet.DialTCP(s, dnsAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer c.Close()

	query := buildDNSQuery(0x5353, "tcp-only.example.test", dnsTypeA)
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := c.Write(append(framed, query...)); err != nil {
		t.Fatalf("write TCP query: %v", err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		t.Fatalf("read TCP length: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("read TCP body: %v", err)
	}
	if got := answerIPs(t, resp); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("198.51.100.53")}) {
		t.Fatalf("TCP answer = %v, want [198.51.100.53]", got)
	}
	if udpQueries.Load() != 0 || tcpQueries.Load() != 1 {
		t.Fatalf("upstream counts = (udp %d, tcp %d), want (0, 1)", udpQueries.Load(), tcpQueries.Load())
	}
}

func TestDNSRelayAnswersNonAddressQueriesForOwnNamesWithoutUpstream(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("198.51.100.99"))
	nf := newTestForwarder(t, NATConfig{}, srv.addr)

	const (
		typeTXT   = uint16(dnsmessage.TypeTXT)
		typeSRV   = uint16(dnsmessage.TypeSRV)
		typeHTTPS = 65
	)
	for _, name := range []string{"host.docker.internal", "gateway.docker.internal", "localhost", "localhost.localdomain", "gvx"} {
		for _, qtype := range []uint16{typeTXT, typeSRV, typeHTTPS} {
			resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x21, name, qtype))
			if dnsRCode(resp) != dnsRCodeNoErr {
				t.Fatalf("%s type %d: rcode = %d, want NOERROR", name, qtype, dnsRCode(resp))
			}
			if got := answerIPs(t, resp); len(got) != 0 {
				t.Fatalf("%s type %d: answers = %v, want empty", name, qtype, got)
			}
		}
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d queries for relay-owned names, want 0", srv.queries.Load())
	}

	isolated := newTestForwarder(t, NATConfig{IsolateLAN: true}, srv.addr)
	resp := isolated.handleDNSQuery(t.Context(), buildDNSQuery(0x22, "host.docker.internal", typeTXT))
	if dnsRCode(resp) != dnsRCodeNX {
		t.Fatalf("isolated host.docker.internal TXT: rcode = %d, want NXDOMAIN", dnsRCode(resp))
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d queries under IsolateLAN, want 0", srv.queries.Load())
	}
}

func TestDNSRelaySuppressesExternalAAAAWithoutGuestIPv6Route(t *testing.T) {
	srv := startFakeDNSServer(t, answerWith("2001:db8::99"))
	s, nf, err := NewNATStack(NATConfig{DNSServers: []string{srv.addr}})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	t.Cleanup(func() {
		_ = nf.Close()
		s.Close()
	})

	// IPv4-only NAT suppresses external AAAA queries with empty NOERROR.
	resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x31, "archive.ubuntu.com", dnsTypeAAAA))
	if dnsRCode(resp) != dnsRCodeNoErr {
		t.Fatalf("external AAAA on IPv4-only NAT: rcode = %d, want NOERROR", dnsRCode(resp))
	}
	if got := answerIPs(t, resp); len(got) != 0 {
		t.Fatalf("external AAAA on IPv4-only NAT: answers = %v, want empty", got)
	}
	if srv.queries.Load() != 0 {
		t.Fatalf("upstream saw %d AAAA queries on IPv4-only NAT, want 0", srv.queries.Load())
	}

	// localhost AAAA still resolves ::1.
	loResp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x32, "localhost", dnsTypeAAAA))
	if got := answerIPs(t, loResp); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("::1")}) {
		t.Fatalf("localhost AAAA = %v, want [::1]", got)
	}

	// Adding an IPv6 route to eth0 enables upstream AAAA forwarding.
	guestV6 := tcpip.AddrFrom16(netip.MustParseAddr("2001:db8::2").As16())
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(guestV6, 64),
	}
	if err := s.AddProtocolAddress(Eth0NICID, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("add IPv6 address: %s", err)
	}
	s.SetRouteTable(append(s.GetRouteTable(), tcpip.Route{
		Destination: header.IPv6EmptySubnet,
		NIC:         Eth0NICID,
	}))
	v6Resp := nf.handleDNSQuery(t.Context(), buildDNSQuery(0x33, "archive.ubuntu.com", dnsTypeAAAA))
	if got := answerIPs(t, v6Resp); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("2001:db8::99")}) {
		t.Fatalf("external AAAA with IPv6 route = %v, want [2001:db8::99]", got)
	}
	if srv.queries.Load() != 1 {
		t.Fatalf("upstream saw %d queries after enabling IPv6 route, want 1", srv.queries.Load())
	}
}

func TestFormatGuestResolvConf(t *testing.T) {
	if got := formatGuestResolvConf(HostDNSIPv4, nil, nil); got != "nameserver 10.0.2.3\n" {
		t.Fatalf("minimal resolv.conf = %q, want %q", got, "nameserver 10.0.2.3\n")
	}
	got := formatGuestResolvConf(HostDNSIPv4, []string{"corp.example", "svc.local"}, []string{"ndots:2", "edns0"})
	want := "nameserver 10.0.2.3\nsearch corp.example svc.local\noptions ndots:2 edns0\n"
	if got != want {
		t.Fatalf("full resolv.conf = %q, want %q", got, want)
	}
}
