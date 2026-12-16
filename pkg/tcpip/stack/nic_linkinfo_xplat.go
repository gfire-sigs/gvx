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

// Lightweight, allocation-free NIC link-layer metadata lookup for AF_PACKET
// getsockname(2), recvfrom(2), and PACKET_RX_RING framing.

// NICLinkInfo returns the ARP hardware type and link-layer address of the NIC
// with the given ID without allocating a NICInfo snapshot.
func (s *Stack) NICLinkInfo(id tcpip.NICID) (header.ARPHardwareType, tcpip.LinkAddress, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[id]
	if !ok {
		return header.ARPHardwareNone, "", false
	}
	return nic.NetworkLinkEndpoint.ARPHardwareType(), nic.NetworkLinkEndpoint.LinkAddress(), true
}
