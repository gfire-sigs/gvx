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
	"net"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

// TestNATUDPMappingIsPerDestination pins the limit that
// docs/components/netbackend.md states. One guest socket reaches the host from
// a new source port for each destination, and each host socket accepts
// datagrams from its own destination only, as behind a symmetric NAT. A host
// socket is the oracle for the source port: the host kernel keeps one. A
// change to an endpoint-independent mapping must flip the test and the
// document.
func TestNATUDPMappingIsPerDestination(t *testing.T) {
	first, second := newUDPEndpoint(t), newUDPEndpoint(t)

	oracle, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer oracle.Close()
	for _, host := range []*udpEndpoint{first, second} {
		if _, err := oracle.WriteToUDP([]byte("probe"), host.addr()); err != nil {
			t.Fatalf("host send to %v: %v", host.addr(), err)
		}
	}
	_, fromFirst := first.recv()
	_, fromSecond := second.recv()
	if fromFirst.Port != fromSecond.Port {
		t.Fatalf("the host kernel used source ports %d and %d for one socket, want one port", fromFirst.Port, fromSecond.Port)
	}

	s, nf, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer s.Close()
	defer nf.Close()

	guest, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: Eth0NICID, Port: 40000}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest socket: %v", err)
	}
	defer guest.Close()
	for _, host := range []*udpEndpoint{first, second} {
		dst := &net.UDPAddr{IP: net.IP(hostGatewayAddr.AsSlice()), Port: host.addr().Port}
		if _, err := guest.WriteTo([]byte("probe"), dst); err != nil {
			t.Fatalf("guest send to %v: %v", dst, err)
		}
	}
	_, fromFirst = first.recv()
	_, fromSecond = second.recv()
	if fromFirst.Port == fromSecond.Port {
		t.Errorf("the NAT used source port %d for both destinations; the document says it uses one port for each destination", fromFirst.Port)
	}

	// The host socket of the first flow accepts its own destination and no
	// other source. The guest reads the reply and nothing before or after it.
	newUDPEndpoint(t).send("intruder", fromFirst)
	second.send("cross", fromFirst)
	first.send("reply", fromFirst)
	buf := make([]byte, 64)
	if err := guest.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	n, _, err := guest.ReadFrom(buf)
	if err != nil {
		t.Fatalf("guest read: %v", err)
	}
	if got := string(buf[:n]); got != "reply" {
		t.Fatalf("the guest read %q first, want %q: a host socket accepted a datagram from another source", got, "reply")
	}
	if err := guest.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := guest.ReadFrom(buf); err == nil {
		t.Errorf("the guest read %q after the reply, want nothing", buf[:n])
	}
}
