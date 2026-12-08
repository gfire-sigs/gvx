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
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSRelayPreservesEDNSOnTruncation(t *testing.T) {
	const (
		id             = 0x7677
		guestSize      = 512
		upstreamSize   = 8192
		virtualSize    = 4096
		cookieCode     = 10
		paddingCode    = 12
		clientCookie   = "client01"
		upstreamCookie = clientCookie + "server-cookie-01"
		badCookie      = 23
		dnssecOK       = 1 << 15
		upstreamOPTTTL = (badCookie>>4)<<24 | dnssecOK
	)
	questions := []dnsmessage.Question{{
		Name:  dnsmessage.MustNewName("cookie.example.test."),
		Type:  dnsmessage.TypeTXT,
		Class: dnsmessage.ClassINET,
	}}
	root := dnsmessage.MustNewName(".")
	query := packEDNSTestMessage(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: questions,
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: root, Class: guestSize, TTL: dnssecOK},
			Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{
				{Code: cookieCode, Data: []byte(clientCookie)},
				{Code: paddingCode},
			}},
		}},
	})
	upstream := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true, Truncated: true},
		Questions: questions,
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: root, Class: upstreamSize, TTL: dnssecOK},
			Body:   &dnsmessage.OPTResource{},
		}},
	}
	udpReply := packEDNSTestMessage(t, upstream)
	upstream.Truncated = false
	upstream.RCode = badCookie & 0xf
	upstream.Additionals[0].Header.TTL = upstreamOPTTTL
	upstream.Additionals[0].Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{
		{Code: cookieCode, Data: []byte(upstreamCookie)},
		{Code: paddingCode, Data: make([]byte, 640)},
	}}
	tcpReply := packEDNSTestMessage(t, upstream)
	if len(tcpReply) <= guestSize {
		t.Fatalf("upstream TCP fixture is %d bytes, want more than %d", len(tcpReply), guestSize)
	}

	wire := exchangeEDNSTestUDP(t, query, udpReply, tcpReply)
	var reply dnsmessage.Message
	if err := reply.Unpack(wire); err != nil {
		t.Fatalf("decode %d-byte guest UDP reply: %v", len(wire), err)
	}
	if !reply.Response || !reply.Truncated || reply.ID != id || len(wire) > guestSize {
		t.Errorf("guest UDP reply: QR=%t TC=%t ID=%#x size=%d; want QR=true TC=true ID=%#x size<=%d",
			reply.Response, reply.Truncated, reply.ID, len(wire), id, guestSize)
	}
	if len(reply.Additionals) != 1 {
		t.Fatalf("guest UDP reply contains %d additional records, want one OPT", len(reply.Additionals))
	}
	rr := reply.Additionals[0]
	opt, ok := rr.Body.(*dnsmessage.OPTResource)
	if !ok || rr.Header.Name != root {
		t.Fatalf("guest UDP additional has owner %v and type %v, want root OPT", rr.Header.Name, rr.Header.Type)
	}
	t.Run("upstream_COOKIE", func(t *testing.T) {
		if len(opt.Options) != 1 || opt.Options[0].Code != cookieCode || !bytes.Equal(opt.Options[0].Data, []byte(upstreamCookie)) {
			t.Errorf("guest OPT options = %v, want only COOKIE %x", opt.Options, upstreamCookie)
		}
	})
	t.Run("virtual_UDP_limit", func(t *testing.T) {
		if rr.Header.Class != virtualSize {
			t.Errorf("rebuilt OPT CLASS = %d, want %d", rr.Header.Class, virtualSize)
		}
		if rcode := uint16(rr.Header.TTL>>24)<<4 | uint16(reply.RCode); rcode != badCookie {
			t.Errorf("rebuilt reply RCODE = %d, want upstream BADCOOKIE (%d)", rcode, badCookie)
		}
		if flags := uint16(rr.Header.TTL); flags != dnssecOK {
			t.Errorf("rebuilt OPT flags = %#04x, want upstream flags %#04x", flags, dnssecOK)
		}
	})
}

func TestDNSRelayFindsEDNSAfterAdditionalOwnerLabel(t *testing.T) {
	const (
		id       = 0x7678
		ednsSize = 1232
	)
	name := dnsmessage.MustNewName("text.example.test.")
	baseQuery := buildDNSQuery(id, "text.example.test", uint16(dnsmessage.TypeTXT))
	upstream := packEDNSTestMessage(t, dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{
			Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET,
		}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("a", 250), strings.Repeat("b", 250), strings.Repeat("c", 250)}},
		}},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: ednsSize},
			Body:   &dnsmessage.OPTResource{},
		}},
	})
	if len(upstream) <= 512 || len(upstream) > ednsSize {
		t.Fatalf("upstream UDP fixture is %d bytes, want 513..%d", len(upstream), ednsSize)
	}
	for _, tc := range []struct {
		name      string
		separator byte
	}{
		{name: "plain_label", separator: '-'},
		{name: "literal_period_in_label", separator: '.'},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := bytes.Clone(baseQuery)
			binary.BigEndian.PutUint16(query[10:12], 2) // ARCOUNT
			// The first additional owner is one three-byte label. dnsmessage's
			// dotted string form cannot encode a period inside that label.
			query = append(query,
				3, 'a', tc.separator, 'b', 0, // owner
				0, byte(dnsmessage.TypeTXT), 0, byte(dnsmessage.ClassINET), // type, class
				0, 0, 0, 0, // TTL
				0, 2, 1, 'x', // RDLENGTH and one TXT string
				0, 0, byte(dnsmessage.TypeOPT), ednsSize>>8, ednsSize&0xff, // root, type, CLASS
				0, 0, 0, 0, 0, 0, // OPT TTL and RDLENGTH
			)
			wire := exchangeEDNSTestUDP(t, query, upstream, nil)
			if !bytes.Equal(wire, upstream) {
				var reply dnsmessage.Message
				if err := reply.Unpack(wire); err != nil {
					t.Fatalf("decode %d-byte guest UDP reply: %v", len(wire), err)
				}
				t.Errorf("guest UDP reply: %d bytes, TC=%t, RCODE=%v, %d answers; want the unchanged %d-byte upstream datagram (TC=false, one TXT answer) for guest OPT CLASS %d",
					len(wire), reply.Truncated, reply.RCode, len(reply.Answers), len(upstream), ednsSize)
			}
		})
	}
}

func TestDNSRelayUDPBudgetRequiresOneRootOPT(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	query := packEDNSTestMessage(t, dnsmessage.Message{Questions: []dnsmessage.Question{q}})
	upstream := packEDNSTestMessage(t, dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class},
			Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200), strings.Repeat("y", 200), strings.Repeat("z", 200)}},
		}},
	})
	opt := func(owner []byte, dataLen byte) []byte {
		return append(owner, 0, byte(dnsmessage.TypeOPT), 0x04, 0xd0, 0, 0, 0, 0, 0, dataLen)
	}
	nsRecord := func(owner []byte) []byte {
		return append(owner, 0, byte(dnsmessage.TypeNS), 0, 1, 0, 0, 0, 0, 0, 1, 0)
	}
	compressedName := func(prefixLen int) []byte {
		var name []byte
		for rem := prefixLen; rem > 0; {
			n := min(rem-1, 63)
			name = append(name, byte(n))
			name = append(name, bytes.Repeat([]byte{'a'}, n)...)
			rem -= n + 1
		}
		return append(name, 0xc0, 12)
	}
	root := opt([]byte{0}, 0)
	trailingRoot := []byte{0, 0, byte(dnsmessage.TypeTXT), 0, 1, 0, 0, 0, 0, 0, 2, 1, 'x'}
	for _, tc := range []struct {
		name        string
		records     [][]byte
		answerCount uint16
		nsCount     uint16
		wantFull    bool
	}{
		{name: "compressed root", records: [][]byte{opt([]byte{0xc0, 12}, 0)}, wantFull: true},
		{name: "duplicate OPT", records: [][]byte{root, root}},
		{name: "non-root OPT", records: [][]byte{opt([]byte{1, '.', 0}, 0)}},
		{name: "truncated RDATA", records: [][]byte{opt([]byte{0}, 1)}},
		{name: "header pointer", records: [][]byte{opt([]byte{0xc0, 6}, 0)}},
		{name: "self pointer loop", records: [][]byte{opt([]byte{0xc0, byte(len(query))}, 0)}},
		{name: "forward pointer", records: [][]byte{opt([]byte{0xc0, byte(len(query) + 12)}, 0), trailingRoot}},
		{name: "OPT in answer section", answerCount: 1, records: [][]byte{root, root}},
		{name: "OPT in authority section", nsCount: 1, records: [][]byte{root, root}},
		{name: "authority before valid OPT", nsCount: 1, records: [][]byte{nsRecord([]byte{0}), root}, wantFull: true},
		{name: "compressed 255-byte owner before OPT", nsCount: 1, records: [][]byte{nsRecord(compressedName(253)), root}, wantFull: true},
		{name: "compressed 256-byte owner before OPT", nsCount: 1, records: [][]byte{nsRecord(compressedName(254)), root}},
		{name: "reserved label bits 0x40 before OPT", nsCount: 1, records: [][]byte{nsRecord([]byte{0x40, 0}), root}},
		{name: "reserved label bits 0x80 before OPT", nsCount: 1, records: [][]byte{nsRecord([]byte{0x80, 0}), root}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := bytes.Clone(query)
			binary.BigEndian.PutUint16(req[6:8], tc.answerCount)
			binary.BigEndian.PutUint16(req[8:10], tc.nsCount)
			binary.BigEndian.PutUint16(req[10:12], uint16(len(tc.records))-tc.answerCount-tc.nsCount)
			for _, rr := range tc.records {
				req = append(req, rr...)
			}
			got := limitDNSUDPReply(req, bytes.Clone(upstream), q)
			if tc.wantFull {
				if !bytes.Equal(got, upstream) {
					t.Errorf("guest received %d bytes, want the unchanged %d-byte reply", len(got), len(upstream))
				}
				return
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(got); err != nil {
				t.Fatal(err)
			}
			if len(got) > 512 || !reply.Truncated || len(reply.Answers) != 0 || len(reply.Authorities) != 0 || len(reply.Additionals) != 0 {
				t.Errorf("guest received %d bytes, TC=%t, %d/%d/%d sections; want a truncated classic DNS reply",
					len(got), reply.Truncated, len(reply.Answers), len(reply.Authorities), len(reply.Additionals))
			}
		})
	}
}

func TestDNSRelayTruncatedOPTBoundsAndFallback(t *testing.T) {
	const dnssecOK = 1 << 15
	maxLabels := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + "."
	maxQ := dnsmessage.Question{Name: dnsmessage.MustNewName(maxLabels), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	bigTXT := []string{strings.Repeat("x", 250), strings.Repeat("y", 250)}
	maxCookie := bytes.Repeat([]byte{'c'}, 40)
	for _, tc := range []struct {
		name          string
		q             dnsmessage.Question
		reqClass      uint16
		reqTTL        uint32
		upRCode       dnsmessage.RCode
		upstreamClass uint16
		upstreamOPT   bool
		wantClass     uint16
		wantTTL       uint32
		wantCookie    []byte
	}{
		{
			name:          "upstream_class_below_512_clamps_to_512",
			q:             dnsmessage.Question{Name: dnsmessage.MustNewName("low.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			reqClass:      512,
			upstreamClass: 256,
			upstreamOPT:   true,
			wantClass:     512,
		},
		{
			name:          "upstream_class_below_4096_preserved",
			q:             dnsmessage.Question{Name: dnsmessage.MustNewName("mid.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			reqClass:      512,
			upstreamClass: 1232,
			upstreamOPT:   true,
			wantClass:     1232,
		},
		{
			name:        "synthesized_opt_preserves_DO_for_edns0",
			q:           dnsmessage.Question{Name: dnsmessage.MustNewName("do1.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			reqClass:    512,
			reqTTL:      dnssecOK,
			upRCode:     dnsmessage.RCodeNameError,
			upstreamOPT: false,
			wantClass:   4096,
			wantTTL:     dnssecOK,
		},
		{
			name:        "synthesized_opt_clears_DO_when_unset",
			q:           dnsmessage.Question{Name: dnsmessage.MustNewName("do0.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			reqClass:    512,
			reqTTL:      0,
			upstreamOPT: false,
			wantClass:   4096,
			wantTTL:     0,
		},
		{
			name:        "synthesized_opt_ignores_DO_for_nonzero_edns_version",
			q:           dnsmessage.Question{Name: dnsmessage.MustNewName("ver1.example.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			reqClass:    512,
			reqTTL:      (1 << 16) | dnssecOK,
			upstreamOPT: false,
			wantClass:   4096,
			wantTTL:     0,
		},
		{
			name:          "max_255_qname_with_40_byte_cookie_fits_512",
			q:             maxQ,
			reqClass:      512,
			upstreamClass: 4096,
			upstreamOPT:   true,
			wantClass:     4096,
			wantCookie:    maxCookie,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := packEDNSTestMessage(t, dnsmessage.Message{
				Questions: []dnsmessage.Question{tc.q},
				Additionals: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(tc.reqClass), TTL: tc.reqTTL},
					Body:   &dnsmessage.OPTResource{},
				}},
			})
			upMsg := dnsmessage.Message{
				Header:    dnsmessage.Header{Response: true, RCode: tc.upRCode},
				Questions: []dnsmessage.Question{tc.q},
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: tc.q.Name, Class: tc.q.Class},
					Body:   &dnsmessage.TXTResource{TXT: bigTXT},
				}},
			}
			if tc.upstreamOPT {
				optRes := &dnsmessage.OPTResource{}
				if tc.wantCookie != nil {
					optRes.Options = []dnsmessage.Option{{Code: 10, Data: tc.wantCookie}}
				}
				upMsg.Additionals = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(tc.upstreamClass)},
					Body:   optRes,
				}}
			}
			got := limitDNSUDPReply(req, packEDNSTestMessage(t, upMsg), tc.q)
			var reply dnsmessage.Message
			if err := reply.Unpack(got); err != nil {
				t.Fatal(err)
			}
			if len(got) > 512 || !reply.Truncated || reply.RCode != tc.upRCode || len(reply.Answers) != 0 || len(reply.Authorities) != 0 || len(reply.Additionals) != 1 {
				t.Fatalf("got %d bytes TC=%t RCode=%s sections=%d/%d/%d; want <=512 TC=true RCode=%s 0/0/1",
					len(got), reply.Truncated, reply.RCode, len(reply.Answers), len(reply.Authorities), len(reply.Additionals), tc.upRCode)
			}
			rr := reply.Additionals[0]
			if rr.Header.Name.String() != "." || rr.Header.Type != dnsmessage.TypeOPT {
				t.Fatalf("additional record = (%q, %s), want (\".\", TypeOPT)", rr.Header.Name.String(), rr.Header.Type)
			}
			if uint16(rr.Header.Class) != tc.wantClass || rr.Header.TTL != tc.wantTTL {
				t.Errorf("OPT class=%d TTL=%#08x; want class=%d TTL=%#08x", rr.Header.Class, rr.Header.TTL, tc.wantClass, tc.wantTTL)
			}
			optBody, ok := rr.Body.(*dnsmessage.OPTResource)
			if !ok {
				t.Fatalf("additional body = %T, want *dnsmessage.OPTResource", rr.Body)
			}
			if tc.wantCookie != nil {
				if len(optBody.Options) != 1 || optBody.Options[0].Code != 10 || !bytes.Equal(optBody.Options[0].Data, tc.wantCookie) {
					t.Errorf("OPT options = %+v, want single 40-byte COOKIE", optBody.Options)
				}
			} else if len(optBody.Options) != 0 {
				t.Errorf("OPT options = %+v, want none", optBody.Options)
			}
		})
	}
}

func TestDNSRelayTruncatedReplyKeepsOnlyBoundedResponseCOOKIE(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(strings.Repeat("q", 60) + "."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	query := packEDNSTestMessage(t, dnsmessage.Message{
		Questions: []dnsmessage.Question{q},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: 512},
			Body:   &dnsmessage.OPTResource{},
		}},
	})
	tail := packEDNSTestMessage(t, dnsmessage.Message{Additionals: []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class},
		Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 250), strings.Repeat("y", 250)}},
	}}})
	const optTTL = 0x01018000 // Extended RCODE 1, version 1, DO.
	for _, tc := range []struct {
		name       string
		cookieSize uint16
		cookie     string
		tail       []byte
		wantCookie bool
	}{
		{name: "minimum response cookie", cookieSize: 16, cookie: "client01server01", wantCookie: true},
		{name: "short 15-byte cookie", cookieSize: 15, cookie: "client01server0"},
		{name: "maximum response cookie", cookieSize: 40, cookie: strings.Repeat("c", 40), wantCookie: true},
		{name: "client cookie only", cookieSize: 8, cookie: "client01"},
		{name: "overlong cookie", cookieSize: 41, cookie: strings.Repeat("c", 41)},
		{name: "cookie crosses RDLENGTH into next record", cookieSize: 16, cookie: "client01"},
		{name: "incomplete option after cookie", cookieSize: 16, cookie: "client01server01", tail: []byte{0, 12}},
		{name: "overflowing option after cookie", cookieSize: 16, cookie: "client01server01", tail: []byte{0, 12, 0, 8, 1, 2}},
		{name: "duplicate valid cookie keeps first", cookieSize: 16, cookie: "client01server01", tail: append([]byte{0, 10, 0, 16}, []byte("second01second02")...), wantCookie: true},
		{name: "invalid first cookie rejects second", cookieSize: 8, cookie: "client01", tail: append([]byte{0, 10, 0, 16}, []byte("second01second02")...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := packEDNSTestMessage(t, dnsmessage.Message{Header: dnsmessage.Header{Response: true}})
			binary.BigEndian.PutUint16(wire[4:6], 1)
			binary.BigEndian.PutUint16(wire[10:12], 2)
			// Expanding this question in place overwrites the original cookie.
			wire = append(wire, 0, 0, 0, byte(q.Type), 0, byte(q.Class))
			wire = append(wire, 0, 0, byte(dnsmessage.TypeOPT), 0x20, 0)
			wire = binary.BigEndian.AppendUint32(wire, optTTL)
			wire = binary.BigEndian.AppendUint16(wire, uint16(8+len(tc.cookie)+len(tc.tail)))
			wire = append(wire, 0, 12, 0, 0) // Empty PADDING option.
			wire = binary.BigEndian.AppendUint16(wire, 10)
			wire = binary.BigEndian.AppendUint16(wire, tc.cookieSize)
			wire = append(wire, tc.cookie...)
			wire = append(wire, tc.tail...)
			binary.BigEndian.PutUint16(wire[12:14], 0xc000|uint16(len(wire)))
			wire = append(wire, tail[12:]...)

			got := limitDNSUDPReply(query, wire, q)
			var reply dnsmessage.Message
			if err := reply.Unpack(got); err != nil {
				t.Fatal(err)
			}
			if len(got) > 512 || !reply.Truncated || len(reply.Additionals) != 1 {
				t.Fatalf("guest received %d bytes, TC=%t, %d additionals; want a truncated reply with one OPT", len(got), reply.Truncated, len(reply.Additionals))
			}
			rr := reply.Additionals[0]
			opt, ok := rr.Body.(*dnsmessage.OPTResource)
			if !ok || rr.Header.Class != 4096 || rr.Header.TTL != optTTL {
				t.Fatalf("guest OPT type=%v class=%d TTL=%#08x; want OPT class 4096 TTL %#08x", rr.Header.Type, rr.Header.Class, rr.Header.TTL, optTTL)
			}
			if tc.wantCookie {
				if len(opt.Options) != 1 || opt.Options[0].Code != 10 || string(opt.Options[0].Data) != tc.cookie {
					t.Errorf("guest OPT options = %v, want only the original COOKIE", opt.Options)
				}
			} else if len(opt.Options) != 0 {
				t.Errorf("guest OPT options = %v, want none", opt.Options)
			}
		})
	}
}

func packEDNSTestMessage(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack DNS fixture: %v", err)
	}
	return wire
}

func exchangeEDNSTestUDP(t *testing.T, query, udpReply, tcpReply []byte) []byte {
	t.Helper()
	srv := startFakeDNSServer(t, func(req []byte, viaTCP bool) []byte {
		response := udpReply
		if viaTCP {
			if tcpReply == nil {
				t.Error("upstream received a TCP retry after sending a complete UDP reply")
				return nil
			}
			response = tcpReply
		}
		wire := bytes.Clone(response)
		copy(wire[:2], req[:2]) // Reply to the relay's upstream transaction ID.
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
	conn := dialUDP(t, s, netip.MustParseAddr(HostDNSIPv4), DefaultDNSPort)
	deadline, _ := testContext(t).Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatalf("set deadline for guest UDP DNS: %v", err)
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("write guest UDP query: %v", err)
	}
	var buf [64 << 10]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		t.Fatalf("read guest UDP reply: %v", err)
	}
	return buf[:n]
}
