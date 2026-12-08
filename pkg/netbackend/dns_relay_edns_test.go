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
		for _, option := range opt.Options {
			if option.Code == cookieCode {
				if !bytes.Equal(option.Data, []byte(upstreamCookie)) {
					t.Errorf("guest OPT COOKIE data = %x, want exact upstream data %x", option.Data, upstreamCookie)
				}
				return
			}
		}
		t.Errorf("guest OPT missing COOKIE option %d with upstream data %x", cookieCode, upstreamCookie)
	})
	t.Run("virtual_UDP_limit", func(t *testing.T) {
		if rr.Header.Class > virtualSize {
			t.Errorf("rebuilt OPT CLASS advertises %d bytes, virtual DNS server receives at most %d", rr.Header.Class, virtualSize)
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
		t.Fatalf("set guest UDP DNS deadline: %v", err)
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
