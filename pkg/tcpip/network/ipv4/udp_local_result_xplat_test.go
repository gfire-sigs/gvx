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

package ipv4_test

import (
	"bytes"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestLocalUDPPortRejectionDistinguishesLinkRefusal(t *testing.T) {
	const (
		nicID   = 1
		port    = 9000
		payload = "hello"
	)
	senderAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	peerAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	newStack := func(link stack.LinkEndpoint, addr tcpip.Address) *stack.Stack {
		t.Helper()
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			HandleLocal:        true,
		})
		t.Cleanup(s.Destroy)
		prefix := tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}
		if err := s.CreateNIC(nicID, link); err != nil {
			t.Fatalf("CreateNIC for %s: %v", addr, err)
		}
		pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: prefix}
		if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%s): %v", addr, err)
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: prefix.Subnet(), NIC: nicID},
			{Destination: header.IPv4EmptySubnet, NIC: nicID},
		})
		return s
	}
	senderLink, peerLink := pipe.New("", "", 1500)
	sender := newStack(senderLink, senderAddr)
	newStack(peerLink, peerAddr)

	newUDP := func() tcpip.Endpoint {
		t.Helper()
		ep, err := sender.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(UDP): %v", err)
		}
		t.Cleanup(ep.Close)
		return ep
	}
	type measuredEndpoint interface {
		tcpip.Endpoint
		LocalPortRejections() uint64
	}
	connect := func(addr tcpip.Address) measuredEndpoint {
		t.Helper()
		ep, ok := newUDP().(measuredEndpoint)
		if !ok {
			t.Fatal("UDP endpoint does not expose LocalPortRejections")
		}
		if err := ep.Connect(tcpip.FullAddress{Addr: addr, Port: port}); err != nil {
			t.Fatalf("Connect to %s: %v", addr, err)
		}
		if got := ep.LocalPortRejections(); got != 0 {
			t.Fatalf("Initial LocalPortRejections for %s = %d, want 0", addr, got)
		}
		return ep
	}
	write := func(ep tcpip.Endpoint, scenario string) {
		t.Helper()
		if n, err := ep.Write(strings.NewReader(payload), tcpip.WriteOptions{}); n != int64(len(payload)) || err != nil {
			t.Fatalf("Write to %s = (%d, %v), want (%d, nil)", scenario, n, err, len(payload))
		}
	}

	sender.SetICMPBurst(0)
	local := connect(senderAddr)
	unknownPorts := sender.Stats().UDP.UnknownPortErrors
	before := unknownPorts.Value()
	write(local, "closed local port")
	if got := unknownPorts.Value() - before; got != 1 {
		t.Errorf("UnknownPortErrors increase for closed local port = %d, want 1", got)
	}
	if got := local.LocalPortRejections(); got != 1 {
		t.Errorf("LocalPortRejections after local port refusal = %d, want 1", got)
	}
	if err := local.LastError(); err != nil {
		t.Errorf("LastError with local ICMP suppressed = %v, want nil", err)
	}

	receiver := newUDP()
	if err := receiver.Bind(tcpip.FullAddress{Addr: senderAddr, Port: port}); err != nil {
		t.Fatalf("Bind local receiver: %v", err)
	}
	write(local, "open local port")
	var received bytes.Buffer
	if _, err := receiver.Read(&received, tcpip.ReadOptions{}); err != nil {
		t.Fatalf("Read on local receiver: %v", err)
	}
	if got := received.String(); got != payload {
		t.Errorf("Datagram on local receiver = %q, want %q", got, payload)
	}
	if got := local.LocalPortRejections(); got != 1 {
		t.Errorf("LocalPortRejections after successful local delivery = %d, want 1", got)
	}

	remote := connect(peerAddr)
	write(remote, "closed peer port")
	err := remote.LastError()
	if _, ok := err.(*tcpip.ErrConnectionRefused); !ok {
		t.Errorf("LastError after peer ICMP port unreachable = %v, want connection refused", err)
	}
	if got := remote.LocalPortRejections(); got != 0 {
		t.Errorf("LocalPortRejections after peer port refusal = %d, want 0", got)
	}

	bcast := connect(tcpip.AddrFrom4([4]byte{192, 0, 2, 255}))
	bcast.SocketOptions().SetBroadcast(true)
	beforeBcast := unknownPorts.Value()
	write(bcast, "closed broadcast port")
	if got := unknownPorts.Value() - beforeBcast; got != 1 {
		t.Errorf("UnknownPortErrors increase for broadcast send = %d, want 1", got)
	}
	if got := bcast.LocalPortRejections(); got != 0 {
		t.Errorf("LocalPortRejections after broadcast send = %d, want 0", got)
	}

	mcastAddr := tcpip.AddrFrom4([4]byte{224, 0, 0, 251})
	if err := sender.JoinGroup(ipv4.ProtocolNumber, nicID, mcastAddr); err != nil {
		t.Fatalf("JoinGroup(%s): %v", mcastAddr, err)
	}
	mcast := connect(mcastAddr)
	beforeMcast := unknownPorts.Value()
	write(mcast, "closed multicast port")
	if got := unknownPorts.Value() - beforeMcast; got != 1 {
		t.Errorf("UnknownPortErrors increase for multicast send = %d, want 1", got)
	}
	if got := mcast.LocalPortRejections(); got != 0 {
		t.Errorf("LocalPortRejections after multicast send = %d, want 0", got)
	}
}
