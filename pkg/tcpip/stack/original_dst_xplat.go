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
	"net/netip"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

// OriginalDst returns the destination that a connection had before NAT changed
// it. nftables tracks its connections apart from iptables, so both are asked.
// An IPv6 socket that accepts IPv4 connections has them in the IPv4 table.
func (s *Stack) OriginalDst(id TransportEndpointID, netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber) (netip.Addr, uint16, tcpip.Error) {
	if local := id.Local.Addr().Unmap(); local.Is4() {
		netProto = header.IPv4ProtocolNumber
		id.Local = netip.AddrPortFrom(local, id.Local.Port())
		id.Remote = netip.AddrPortFrom(id.Remote.Addr().Unmap(), id.Remote.Port())
	}
	addr, port, err := s.IPTables().OriginalDst(id, netProto, transProto)
	if err == nil {
		return addr, port, nil
	}
	nft, ok := s.NFTables().(interface {
		OriginalDst(TransportEndpointID, tcpip.NetworkProtocolNumber, tcpip.TransportProtocolNumber) (netip.Addr, uint16, tcpip.Error)
	})
	if !ok {
		return addr, port, err
	}
	if nftAddr, nftPort, nftErr := nft.OriginalDst(id, netProto, transProto); nftErr == nil {
		return nftAddr, nftPort, nil
	}
	return addr, port, err
}

// OriginalDst is originalDst for the connection table of nftables.
func (ct *ConnTrack) OriginalDst(id TransportEndpointID, netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber) (netip.Addr, uint16, tcpip.Error) {
	return ct.originalDst(id, netProto, transProto)
}
