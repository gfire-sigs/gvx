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

import (
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

// Lightweight, allocation-free NIC link-layer metadata lookups for AF_PACKET
// getsockname(2), recvfrom(2), sendto(2), and PACKET_RX_RING framing.

// refreshNICLinkEPsLocked publishes an immutable snapshot mapping each NICID
// in s.nics to its NetworkLinkEndpoint without invoking link-endpoint methods
// eagerly. The caller must hold s.mu for writing.
//
// +checklocks:s.mu
func (s *Stack) refreshNICLinkEPsLocked() {
	if len(s.nics) == 0 {
		s.fib.nicLinkEPs.Store(nil)
		return
	}
	snap := make(map[tcpip.NICID]NetworkLinkEndpoint, len(s.nics))
	for id, nic := range s.nics {
		snap[id] = nic.NetworkLinkEndpoint
	}
	s.fib.nicLinkEPs.Store(&snap)
}

// NICARPHardwareType returns the ARP hardware type of the NIC with the given ID
// using a lock-free atomic snapshot. It never acquires Stack.mu or any link
// endpoint mutex, making it safe to call from DeliverLinkPacket and
// PACKET_RX_RING callbacks.
func (s *Stack) NICARPHardwareType(id tcpip.NICID) (header.ARPHardwareType, bool) {
	if s == nil {
		return header.ARPHardwareNone, false
	}
	snap := s.fib.nicLinkEPs.Load()
	if snap == nil {
		return header.ARPHardwareNone, false
	}
	ep, ok := (*snap)[id]
	if !ok || ep == nil {
		return header.ARPHardwareNone, false
	}
	return ep.ARPHardwareType(), true
}

// NICLinkInfo returns the ARP hardware type and current link-layer address of
// the NIC with the given ID without allocating a NICInfo snapshot. Callers must
// not hold Stack.mu or NIC packet-endpoint locks (use NICARPHardwareType on
// packet delivery hot paths).
func (s *Stack) NICLinkInfo(id tcpip.NICID) (header.ARPHardwareType, tcpip.LinkAddress, bool) {
	if s == nil {
		return header.ARPHardwareNone, "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[id]
	if !ok {
		return header.ARPHardwareNone, "", false
	}
	return nic.NetworkLinkEndpoint.ARPHardwareType(), nic.NetworkLinkEndpoint.LinkAddress(), true
}
