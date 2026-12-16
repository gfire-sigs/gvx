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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func TestMarshalSockAddrHardwareTypeAndLen(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Close)

	const (
		loID   tcpip.NICID = 1
		ethID  tcpip.NICID = 2
		noneID tcpip.NICID = 3
		delID  tcpip.NICID = 4
	)
	if err := st.CreateNIC(loID, loopback.New()); err != nil {
		t.Fatalf("CreateNIC(lo): %s", err)
	}
	if err := st.CreateNIC(ethID, ethernet.New(channel.New(4, 1500, "\x02\x00\x00\x00\x00\x0b"))); err != nil {
		t.Fatalf("CreateNIC(eth): %s", err)
	}
	if err := st.CreateNIC(noneID, channel.New(4, 1500, "")); err != nil {
		t.Fatalf("CreateNIC(none): %s", err)
	}

	var m Endpoint
	srcMAC := tcpip.LinkAddress("\x02\xaa\xbb\xcc\xdd\xee")
	makePkt := func(withEth bool) *stack.PacketBuffer {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: header.EthernetMinimumSize,
			Payload:            buffer.MakeWithData([]byte{1, 2, 3, 4}),
		})
		pkt.PktType = tcpip.PacketBroadcast
		if withEth {
			eth := header.Ethernet(pkt.LinkHeader().Push(header.EthernetMinimumSize))
			eth.Encode(&header.EthernetFields{
				SrcAddr: srcMAC,
				DstAddr: header.EthernetBroadcastAddress,
				Type:    header.ARPProtocolNumber,
			})
		}
		return pkt
	}
	unmarshalSLL := func(nicID tcpip.NICID, withEth bool) linux.SockAddrLink {
		pkt := makePkt(withEth)
		defer pkt.DecRef()
		hdrSize := uint32((*linux.Tpacket2Hdr)(nil).SizeBytes())
		offset := linux.TPacketAlign(hdrSize)
		view := buffer.NewViewSize(int(offset) + linux.SockAddrLinkSize)
		defer view.Release()
		m.marshalSockAddr(st, linux.TPACKET_V2, pkt, header.ARPProtocolNumber, nicID, view)
		var sll linux.SockAddrLink
		sll.UnmarshalBytes(view.AsSlice()[offset:])
		return sll
	}

	// Ethernet with link header.
	sll := unmarshalSLL(ethID, true)
	if sll.ARPHardwareType != linux.ARPHRD_ETHER || sll.HardwareAddrLen != 6 ||
		sll.HardwareAddr != ([8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}) {
		t.Fatalf("eth sll = %+v, want ARPHRD_ETHER/6/srcMAC", sll)
	}

	// Loopback without link header.
	sll = unmarshalSLL(loID, false)
	if sll.ARPHardwareType != linux.ARPHRD_LOOPBACK || sll.HardwareAddrLen != 6 || sll.HardwareAddr != ([8]byte{}) {
		t.Fatalf("lo sll = %+v, want ARPHRD_LOOPBACK/6/zero", sll)
	}

	// ARPHRD_NONE (even if packet carried no link header).
	sll = unmarshalSLL(noneID, false)
	if sll.ARPHardwareType != linux.ARPHRD_NONE || sll.HardwareAddrLen != 0 || sll.HardwareAddr != ([8]byte{}) {
		t.Fatalf("none sll = %+v, want ARPHRD_NONE/0/zero", sll)
	}

	// Deleted NIC with queued Ethernet link header falls back to ARPHRD_ETHER.
	sll = unmarshalSLL(delID, true)
	if sll.ARPHardwareType != linux.ARPHRD_ETHER || sll.HardwareAddrLen != 6 ||
		sll.HardwareAddr != ([8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}) {
		t.Fatalf("deleted NIC sll = %+v, want ARPHRD_ETHER/6/srcMAC", sll)
	}
}
