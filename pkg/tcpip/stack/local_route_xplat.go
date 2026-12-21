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

package stack

import "z.gfire.dev/gvx/pkg/tcpip"

// Local routes (RTN_LOCAL) deliver packets to this host whatever their
// destination address. Linux sends a packet that a local route selects through
// the loopback device, and accepts a packet whose input lookup selects one as
// its own. Istio ambient depends on both: it routes marked replies to addresses
// of other hosts back to the transparent sockets of ztunnel with
// "ip route add local 0.0.0.0/0 dev lo table 100".

// localTypeRouteRLocked returns a route that loops a packet to remoteAddr back
// to this stack through the loopback NIC, as a local route does. Without a
// local address the packet keeps the destination as its source, as Linux picks
// the destination for a local route. It returns nil when the stack has no
// loopback NIC.
//
// +checklocksread:s.mu
func (s *Stack) localTypeRouteRLocked(localAddr, remoteAddr tcpip.Address, netProto tcpip.NetworkProtocolNumber) *Route {
	if s.loopbackNIC == nil {
		return nil
	}
	if localAddr.BitLen() == 0 {
		localAddr = remoteAddr
	}
	return s.loopbackLocalRoute(s.loopbackNIC, localAddr, remoteAddr, netProto)
}

// IsLocalRouteDestination reports whether a received packet to dst, which no
// NIC owns, is for this host because its input lookup selects a local route,
// as ip_route_input_slow() finds RTN_LOCAL. flow carries the mark, the input
// NIC, and the source of the packet.
//
// A stack without local routes, such as a node that forwards the packets of
// its pods, answers from an atomic snapshot without a lookup.
func (s *Stack) IsLocalRouteDestination(flow RouteFlow, dst tcpip.Address, proto tcpip.NetworkProtocolNumber) bool {
	if c := s.fib.routeTables.Load(); c != nil && c.gen == s.fib.routeGen.Load() && c.local == 0 {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.routeMu.RLock()
	defer s.routeMu.RUnlock()
	if s.routeCountsRLocked().local == 0 {
		return false
	}
	l := newRouteLookup(flow, 0 /* outputID */, tcpip.Address{} /* src */, dst, proto)
	for route := range s.fibRoutes(&l) {
		nic, ok := s.nics[route.NIC] // +checklocksforce: the loop body runs with s.mu held
		if !ok || !nic.Enabled() {
			continue
		}
		return route.RouteType() == tcpip.RouteTypeLocal
	}
	return false
}
