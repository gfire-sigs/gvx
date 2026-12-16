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

package packetmmap

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// Lock-free PACKET_RX_RING sockaddr_ll hardware type and address encoding
// using Stack.NICARPHardwareType.

// populatePacketMMapSockAddr fills sll_hatype, sll_halen, and sll_addr on sll
// without acquiring Stack.mu or any link endpoint mutex.
func populatePacketMMapSockAddr(st *stack.Stack, pkt *stack.PacketBuffer, nicID tcpip.NICID, sll *linux.SockAddrLink) {
	sll.HardwareAddr = [8]byte{}
	sll.HardwareAddrLen = 0
	var srcAddr tcpip.LinkAddress
	if linkHdr := pkt.LinkHeader().Slice(); len(linkHdr) >= header.EthernetMinimumSize {
		srcAddr = header.Ethernet(linkHdr).SourceAddress()
	}

	arpType, ok := st.NICARPHardwareType(nicID)
	if ok {
		switch arpType {
		case header.ARPHardwareNone:
			sll.ARPHardwareType = linux.ARPHRD_NONE
			sll.HardwareAddrLen = 0
		case header.ARPHardwareLoopback:
			sll.ARPHardwareType = linux.ARPHRD_LOOPBACK
			sll.HardwareAddrLen = header.EthernetAddressSize
			copy(sll.HardwareAddr[:header.EthernetAddressSize], srcAddr)
		case header.ARPHardwareEther:
			sll.ARPHardwareType = linux.ARPHRD_ETHER
			sll.HardwareAddrLen = header.EthernetAddressSize
			copy(sll.HardwareAddr[:header.EthernetAddressSize], srcAddr)
		default:
			sll.HardwareAddrLen = byte(copy(sll.HardwareAddr[:], srcAddr))
		}
		return
	}

	if len(srcAddr) > 0 {
		n := copy(sll.HardwareAddr[:], srcAddr)
		sll.HardwareAddrLen = byte(n)
		if n == header.EthernetAddressSize {
			sll.ARPHardwareType = linux.ARPHRD_ETHER
		}
	}
}
