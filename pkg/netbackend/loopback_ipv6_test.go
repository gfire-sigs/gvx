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
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// lo has ::1/128 and its route, as on Linux, in the stack of a new network
// namespace and in the root stack, and a server can listen on it at once.
// The admin server of Istio's ztunnel binds "localhost" on 127.0.0.1 and ::1
// in each pod and exits when either fails.
func TestLoopbackHasIPv6Loopback(t *testing.T) {
	ns, err := NewLoopbackStack(StackOptions{})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	defer ns.Close()
	nat, fwd, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer fwd.Close()
	defer nat.Close()

	for name, s := range map[string]*stack.Stack{"namespace": ns, "root": nat} {
		t.Run(name, func(t *testing.T) {
			var hasAddr bool
			for _, a := range s.AllAddresses()[LoopbackNICID] {
				if a.Protocol == ipv6.ProtocolNumber && a.AddressWithPrefix.Addr() == header.IPv6Loopback && a.AddressWithPrefix.Bits() == 128 {
					hasAddr = true
				}
			}
			if !hasAddr {
				t.Errorf("lo addresses = %v, want ::1/128 among them", s.AllAddresses()[LoopbackNICID])
			}
			var hasRoute bool
			for _, r := range s.GetRouteTable() {
				if r.NIC == LoopbackNICID && r.Destination.Addr() == header.IPv6Loopback && r.Destination.Bits() == 128 {
					hasRoute = true
				}
			}
			if !hasRoute {
				t.Errorf("route table = %v, want ::1/128 through lo", s.GetRouteTable())
			}

			ep, tcpErr := s.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, new(waiter.Queue))
			if tcpErr != nil {
				t.Fatalf("NewEndpoint: %s", tcpErr)
			}
			defer ep.Close()
			if tcpErr := ep.Bind(tcpip.FullAddress{Addr: header.IPv6Loopback, Port: 15000}); tcpErr != nil {
				t.Fatalf("Bind([::1]:15000): %s", tcpErr)
			}
			if tcpErr := ep.Listen(1); tcpErr != nil {
				t.Fatalf("Listen: %s", tcpErr)
			}
		})
	}
}
