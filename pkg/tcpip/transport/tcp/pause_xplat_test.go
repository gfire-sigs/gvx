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

package tcp_test

import (
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// TestPauseHoldsRetransmission verifies that a paused stack does not run a TCP
// retransmission, which changes endpoint state that a checkpoint reads.
func TestPauseHoldsRetransmission(t *testing.T) {
	t.Parallel()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer s.Destroy()

	link := channel.New(16, 1500, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), 24),
	}
	if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	var wq waiter.Queue
	ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer ep.Close()
	remote := tcpip.FullAddress{Addr: netip.AddrFrom4([4]byte{192, 0, 2, 2}), Port: 80}
	if err := ep.Connect(remote); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %s", err)
		}
	}
	// No peer answers, so the first retransmission is due after the initial
	// retransmission timeout.
	const firstRetransmit = time.Second
	s.Pause()
	sent := link.NumQueued()
	time.Sleep(firstRetransmit + 300*time.Millisecond)
	got := link.NumQueued()
	s.Resume()
	if sent == 0 {
		t.Fatal("Connect sent no SYN")
	}
	if got != sent {
		t.Fatalf("got %d packets at the end of the pause, want %d", got, sent)
	}

	deadline := time.Now().Add(10 * time.Second)
	for link.NumQueued() == sent {
		if time.Now().After(deadline) {
			t.Fatal("no retransmission after Resume")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
