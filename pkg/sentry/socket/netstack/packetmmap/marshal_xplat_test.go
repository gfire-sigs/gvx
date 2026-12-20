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
	"net/netip"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/packetsocket"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

type stubTAPEndpoint struct {
	*channel.Endpoint
}

func (*stubTAPEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareEther
}

func makeTestPacket(linkHdr []byte) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: len(linkHdr),
		Payload:            buffer.MakeWithData([]byte{1, 2, 3, 4}),
	})
	pkt.PktType = tcpip.PacketBroadcast
	if len(linkHdr) > 0 {
		copy(pkt.LinkHeader().Push(len(linkHdr)), linkHdr)
	}
	return pkt
}

func makeEthHeader(src tcpip.LinkAddress) []byte {
	hdr := make([]byte, header.EthernetMinimumSize)
	header.Ethernet(hdr).Encode(&header.EthernetFields{
		SrcAddr: src,
		DstAddr: header.EthernetBroadcastAddress,
		Type:    header.ARPProtocolNumber,
	})
	return hdr
}

func marshalAndDecodeSLL(st *stack.Stack, version int, nicID tcpip.NICID, linkHdr []byte) linux.SockAddrLink {
	var m Endpoint
	pkt := makeTestPacket(linkHdr)
	defer pkt.DecRef()
	hdrSize := uint32((*linux.TpacketHdr)(nil).SizeBytes())
	if version == linux.TPACKET_V2 {
		hdrSize = uint32((*linux.Tpacket2Hdr)(nil).SizeBytes())
	}
	offset := linux.TPacketAlign(hdrSize)
	view := buffer.NewViewSize(int(offset) + linux.SockAddrLinkSize)
	defer view.Release()
	m.marshalSockAddr(st, version, pkt, header.ARPProtocolNumber, nicID, view)
	var sll linux.SockAddrLink
	sll.UnmarshalBytes(view.AsSlice()[offset:])
	return sll
}

func TestMarshalSockAddrHardwareTypeAndLen(t *testing.T) {
	st := stack.New(stack.Options{})
	t.Cleanup(st.Close)

	const (
		loID   tcpip.NICID = 1
		ethID  tcpip.NICID = 2
		noneID tcpip.NICID = 3
		tapID  tcpip.NICID = 4
		delID  tcpip.NICID = 5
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
	if err := st.CreateNIC(tapID, &stubTAPEndpoint{Endpoint: channel.New(4, 1500, "")}); err != nil {
		t.Fatalf("CreateNIC(tap): %s", err)
	}

	srcMAC := tcpip.LinkAddress("\x02\xaa\xbb\xcc\xdd\xee")
	wantSrc := [8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	ethHdr := makeEthHeader(srcMAC)

	cases := []struct {
		name      string
		st        *stack.Stack
		version   int
		nicID     tcpip.NICID
		linkHdr   []byte
		wantType  uint16
		wantHalen byte
		wantAddr  [8]byte
	}{
		{"v2_eth", st, linux.TPACKET_V2, ethID, ethHdr, linux.ARPHRD_ETHER, 6, wantSrc},
		{"v1_eth", st, linux.TPACKET_V1, ethID, ethHdr, linux.ARPHRD_ETHER, 6, wantSrc},
		{"v2_loopback", st, linux.TPACKET_V2, loID, nil, linux.ARPHRD_LOOPBACK, 6, [8]byte{}},
		{"v2_fresh_tap_empty_hdr", st, linux.TPACKET_V2, tapID, nil, linux.ARPHRD_ETHER, 6, [8]byte{}},
		{"v2_none_no_hdr", st, linux.TPACKET_V2, noneID, nil, linux.ARPHRD_NONE, 0, [8]byte{}},
		{"v2_none_with_eth_hdr", st, linux.TPACKET_V2, noneID, ethHdr, linux.ARPHRD_NONE, 0, [8]byte{}},
		{"v2_deleted_nic_fallback", st, linux.TPACKET_V2, delID, ethHdr, linux.ARPHRD_ETHER, 6, wantSrc},
		{"v2_nil_stack_fallback", nil, linux.TPACKET_V2, ethID, ethHdr, linux.ARPHRD_ETHER, 6, wantSrc},
		{"v2_short_link_hdr_no_panic", st, linux.TPACKET_V2, ethID, []byte{1, 2, 3, 4}, linux.ARPHRD_ETHER, 6, [8]byte{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sll := marshalAndDecodeSLL(tc.st, tc.version, tc.nicID, tc.linkHdr)
			if sll.ARPHardwareType != tc.wantType || sll.HardwareAddrLen != tc.wantHalen || sll.HardwareAddr != tc.wantAddr {
				t.Fatalf("sll = %+v, want (hatype=%d, halen=%d, addr=%x)", sll, tc.wantType, tc.wantHalen, tc.wantAddr)
			}
		})
	}
}

type lockFreePacketEP struct {
	st     *stack.Stack
	frames int
	mu     sync.Mutex
}

func (e *lockFreePacketEP) HandlePacket(nicID tcpip.NICID, _ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	var sll linux.SockAddrLink
	populatePacketMMapSockAddr(e.st, pkt, nicID, &sll)
	e.mu.Lock()
	e.frames++
	e.mu.Unlock()
}

// TestPopulatePacketMMapSockAddrNoDeadlockWithStackLock verifies that invoking
// populatePacketMMapSockAddr from DeliverLinkPacket callbacks never deadlocks
// under concurrent RegisterPacketEndpoint/UnregisterPacketEndpoint or during
// synchronous egress inside Stack.RemoveNIC (which holds Stack.mu.Lock).
func TestPopulatePacketMMapSockAddrNoDeadlockWithStackLock(t *testing.T) {
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv6.NewProtocol},
	})
	t.Cleanup(st.Close)

	const nicID tcpip.NICID = 2
	ch := channel.New(64, 1500, "\x02\x00\x00\x00\x00\x0b")
	if err := st.CreateNIC(nicID, packetsocket.New(ethernet.New(ch))); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	pa := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.MustParseAddr("fe80::1"), 64),
	}
	if err := st.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}

	const ethPAll tcpip.NetworkProtocolNumber = 0x0003
	ep := &lockFreePacketEP{st: st}
	if err := st.RegisterPacketEndpoint(nicID, ethPAll, ep); err != nil {
		t.Fatalf("RegisterPacketEndpoint: %s", err)
	}

	// 1. Stress concurrent packet delivery alongside Register/Unregister.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		hdr := makeEthHeader("\x02\x11\x22\x33\x44\x55")
		for range 200 {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(hdr),
			})
			ch.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}()
	go func() {
		defer wg.Done()
		other := &lockFreePacketEP{st: st}
		for range 100 {
			_ = st.RegisterPacketEndpoint(nicID, ethPAll, other)
			st.UnregisterPacketEndpoint(nicID, ethPAll, other)
		}
	}()
	wg.Wait()

	ep.mu.Lock()
	gotFrames := ep.frames
	ep.mu.Unlock()
	if gotFrames == 0 {
		t.Fatal("DeliverLinkPacket callback was never invoked")
	}

	// 2. RemoveNIC holds Stack.mu.Lock() while disabling IPv6 (which may emit
	// MLD packets synchronously through packetsocket -> DeliverLinkPacket).
	if err := st.RemoveNIC(nicID); err != nil {
		t.Fatalf("RemoveNIC: %s", err)
	}
}
