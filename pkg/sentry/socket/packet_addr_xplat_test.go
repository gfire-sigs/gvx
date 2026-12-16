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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

func TestAddressAndFamilyPacketLengths(t *testing.T) {
	marshalSLL := func(sll linux.SockAddrLink, n int) []byte {
		buf := make([]byte, linux.SockAddrLinkSize)
		sll.MarshalBytes(buf)
		return buf[:n]
	}

	ethMAC := [8]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x0b}

	t.Run("18_byte_ethernet_roundtrip", func(t *testing.T) {
		raw := marshalSLL(linux.SockAddrLink{
			Family:          linux.AF_PACKET,
			Protocol:        Htons(uint16(header.ARPProtocolNumber)),
			InterfaceIndex:  2,
			ARPHardwareType: linux.ARPHRD_ETHER,
			HardwareAddrLen: header.EthernetAddressSize,
			HardwareAddr:    ethMAC,
		}, 18)
		fa, fam, err := AddressAndFamily(raw)
		if err != nil {
			t.Fatalf("AddressAndFamily(18-byte) = %v, want nil", err)
		}
		if fam != linux.AF_PACKET || fa.NIC != 2 || fa.Port != uint16(header.ARPProtocolNumber) ||
			fa.LinkAddr != tcpip.LinkAddress(ethMAC[:6]) {
			t.Fatalf("got (%+v, fam=%d), unexpected", fa, fam)
		}
	})

	t.Run("12_byte_arphrd_none_roundtrip", func(t *testing.T) {
		raw := marshalSLL(linux.SockAddrLink{
			Family:          linux.AF_PACKET,
			Protocol:        Htons(uint16(header.IPv4ProtocolNumber)),
			InterfaceIndex:  3,
			ARPHardwareType: linux.ARPHRD_NONE,
			HardwareAddrLen: 0,
		}, 12)
		fa, fam, err := AddressAndFamily(raw)
		if err != nil {
			t.Fatalf("AddressAndFamily(12-byte) = %v, want nil", err)
		}
		if fam != linux.AF_PACKET || fa.NIC != 3 || fa.Port != uint16(header.IPv4ProtocolNumber) || fa.LinkAddr != "" {
			t.Fatalf("got (%+v, fam=%d), unexpected", fa, fam)
		}
	})

	t.Run("20_byte_full_struct", func(t *testing.T) {
		raw := marshalSLL(linux.SockAddrLink{
			Family:          linux.AF_PACKET,
			Protocol:        Htons(uint16(header.ARPProtocolNumber)),
			InterfaceIndex:  4,
			HardwareAddrLen: header.EthernetAddressSize,
			HardwareAddr:    ethMAC,
		}, 20)
		fa, fam, err := AddressAndFamily(raw)
		if err != nil {
			t.Fatalf("AddressAndFamily(20-byte) = %v, want nil", err)
		}
		if fam != linux.AF_PACKET || fa.NIC != 4 || fa.LinkAddr != tcpip.LinkAddress(ethMAC[:6]) {
			t.Fatalf("got (%+v, fam=%d), unexpected", fa, fam)
		}
	})

	t.Run("rejects_truncated_and_invalid_halen", func(t *testing.T) {
		cases := []struct {
			name string
			raw  []byte
		}{
			{
				name: "shorter_than_header_11",
				raw:  marshalSLL(linux.SockAddrLink{Family: linux.AF_PACKET}, 11),
			},
			{
				name: "truncated_mac_14_with_halen_6",
				raw: marshalSLL(linux.SockAddrLink{
					Family:          linux.AF_PACKET,
					HardwareAddrLen: 6,
				}, 14),
			},
			{
				name: "halen_exceeds_sll_addr_9",
				raw: marshalSLL(linux.SockAddrLink{
					Family:          linux.AF_PACKET,
					HardwareAddrLen: 9,
				}, 20),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, err := AddressAndFamily(tc.raw); err != syserr.ErrInvalidArgument {
					t.Fatalf("AddressAndFamily(%s) = %v, want EINVAL", tc.name, err)
				}
			})
		}
	})
}
