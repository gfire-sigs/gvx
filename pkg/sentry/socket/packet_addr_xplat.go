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

package socket

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
)

// AF_PACKET sockaddr_ll decoding supporting Linux variable-length
// getsockname(2)/recvfrom(2) addresses (12 + sll_halen bytes) in
// AddressAndFamily and Sentry strace.

// sockAddrLinkHeaderSize is offsetof(struct sockaddr_ll, sll_addr) on Linux.
const sockAddrLinkHeaderSize = 12

// parsePacketAddress decodes an AF_PACKET sockaddr_ll buffer of at least
// 12 + sll_halen bytes. Callers implementing sendto(2)/sendmsg(2) enforce the
// Linux sizeof(struct sockaddr_ll) minimum and per-device hardware address
// length separately.
func parsePacketAddress(addr []byte) (tcpip.FullAddress, uint16, *syserr.Error) {
	if len(addr) < sockAddrLinkHeaderSize {
		return tcpip.FullAddress{}, linux.AF_PACKET, syserr.ErrInvalidArgument
	}
	var a linux.SockAddrLink
	if len(addr) < sockAddrLinkSize {
		var padded [20]byte
		buf := padded[:]
		if len(buf) < sockAddrLinkSize {
			buf = make([]byte, sockAddrLinkSize)
		}
		copy(buf, addr)
		a.UnmarshalUnsafe(buf)
	} else {
		a.UnmarshalUnsafe(addr)
	}
	if a.Family != linux.AF_PACKET || int(a.HardwareAddrLen) > len(a.HardwareAddr) || len(addr) < sockAddrLinkHeaderSize+int(a.HardwareAddrLen) {
		return tcpip.FullAddress{}, linux.AF_PACKET, syserr.ErrInvalidArgument
	}
	return tcpip.FullAddress{
		NIC:      tcpip.NICID(a.InterfaceIndex),
		LinkAddr: tcpip.LinkAddress(a.HardwareAddr[:a.HardwareAddrLen]),
		Port:     Ntohs(a.Protocol),
	}, linux.AF_PACKET, nil
}
