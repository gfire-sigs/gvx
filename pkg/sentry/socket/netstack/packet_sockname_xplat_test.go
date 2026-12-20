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

package netstack

import (
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/packetsocket"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/waiter"
)

type stubLinkEndpoint struct {
	*channel.Endpoint
	arpType header.ARPHardwareType
}

func (e *stubLinkEndpoint) ARPHardwareType() header.ARPHardwareType {
	return e.arpType
}

type pktTestEnv struct {
	nsStack   *Stack
	ns        *inet.Namespace
	ethChan   *channel.Endpoint
	rxDelChan *channel.Endpoint
}

const (
	pktLoID          tcpip.NICID = 1
	pktEthID         tcpip.NICID = 2
	pktNoneID        tcpip.NICID = 3
	pktDelID         tcpip.NICID = 4
	pktEmptyTapID    tcpip.NICID = 5
	pktNoneWithMACID tcpip.NICID = 6
	pktRxDelID       tcpip.NICID = 7
)

var pktEthMAC = tcpip.LinkAddress("\x02\x00\x00\x00\x00\x0b")

func newPacketSockTestEnv(t *testing.T) *pktTestEnv {
	t.Helper()
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			arp.NewProtocol,
		},
		RawFactory:               raw.EndpointFactory{},
		AllowPacketEndpointWrite: true,
	})
	nsStack := &Stack{Stack: st}
	ns := inet.NewRootNamespace(nsStack, nil, nil)
	t.Cleanup(st.Close)

	ethChan := channel.New(8, 1500, pktEthMAC)
	rxDelChan := channel.New(4, 1500, tcpip.LinkAddress("\x02\x66\x77\x88\x99\xaa"))
	nics := []struct {
		id tcpip.NICID
		ep stack.LinkEndpoint
	}{
		{pktLoID, loopback.New()},
		{pktEthID, packetsocket.New(ethernet.New(ethChan))},
		{pktNoneID, &stubLinkEndpoint{Endpoint: channel.New(4, 1500, ""), arpType: header.ARPHardwareNone}},
		{pktDelID, &stubLinkEndpoint{Endpoint: channel.New(4, 1500, "\x02\x11\x22\x33\x44\x55"), arpType: header.ARPHardwareEther}},
		{pktEmptyTapID, &stubLinkEndpoint{Endpoint: channel.New(4, 1500, ""), arpType: header.ARPHardwareEther}},
		{pktNoneWithMACID, &stubLinkEndpoint{Endpoint: channel.New(4, 1500, pktEthMAC), arpType: header.ARPHardwareNone}},
		{pktRxDelID, packetsocket.New(ethernet.New(rxDelChan))},
	}
	for _, n := range nics {
		if err := st.CreateNIC(n.id, n.ep); err != nil {
			t.Fatalf("CreateNIC(%d): %v", n.id, err)
		}
	}
	return &pktTestEnv{nsStack: nsStack, ns: ns, ethChan: ethChan, rxDelChan: rxDelChan}
}

func (e *pktTestEnv) newSock(t *testing.T, cooked bool, netProto tcpip.NetworkProtocolNumber) *sock {
	t.Helper()
	wq := &waiter.Queue{}
	ep, err := e.nsStack.Stack.NewPacketEndpoint(cooked, netProto, wq)
	if err != nil {
		t.Fatalf("NewPacketEndpoint(cooked=%v): %v", cooked, err)
	}
	t.Cleanup(ep.Close)
	skType := linux.SOCK_RAW
	if cooked {
		skType = linux.SOCK_DGRAM
	}
	return &sock{
		family:    linux.AF_PACKET,
		Endpoint:  ep,
		skType:    skType,
		protocol:  int(packetHtons(uint16(netProto))),
		namespace: e.ns,
	}
}

func mustGetSockName(t *testing.T, s *sock) (*linux.SockAddrLink, uint32) {
	t.Helper()
	got, gotLen, err := s.GetSockName(nil)
	if err != nil {
		t.Fatalf("GetSockName: %v", err)
	}
	return got.(*linux.SockAddrLink), gotLen
}

func mustBindPkt(t *testing.T, s *sock, nic tcpip.NICID, proto uint16) {
	t.Helper()
	if err := s.Endpoint.Bind(tcpip.FullAddress{NIC: nic, Port: proto}); err != nil {
		t.Fatalf("Bind(%d, %#x): %v", nic, proto, err)
	}
}

func assertSockAddrLink(t *testing.T, got *linux.SockAddrLink, gotLen uint32, want linux.SockAddrLink, wantLen uint32) {
	t.Helper()
	if gotLen != wantLen || *got != want {
		t.Fatalf("sockaddr_ll = (%+v, len=%d), want (%+v, len=%d)", *got, gotLen, want, wantLen)
	}
}

func TestPacketGetSockNameDevices(t *testing.T) {
	env := newPacketSockTestEnv(t)
	arpProto := uint16(header.ARPProtocolNumber)
	ipv4Proto := uint16(header.IPv4ProtocolNumber)
	wantEthAddr := [8]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x0b}

	cases := []struct {
		name    string
		cooked  bool
		proto   uint16
		bindNIC tcpip.NICID
		want    linux.SockAddrLink
		wantLen uint32
	}{
		{
			name: "raw_unbound", proto: arpProto,
			want:    linux.SockAddrLink{Family: linux.AF_PACKET, Protocol: packetHtons(arpProto)},
			wantLen: sockAddrLinkHeaderSize,
		},
		{
			name: "dgram_unbound", cooked: true, proto: arpProto,
			want:    linux.SockAddrLink{Family: linux.AF_PACKET, Protocol: packetHtons(arpProto)},
			wantLen: sockAddrLinkHeaderSize,
		},
		{
			name: "raw_ethernet", proto: arpProto, bindNIC: pktEthID,
			want: linux.SockAddrLink{
				Family: linux.AF_PACKET, Protocol: packetHtons(arpProto),
				InterfaceIndex: int32(pktEthID), ARPHardwareType: linux.ARPHRD_ETHER,
				HardwareAddrLen: 6, HardwareAddr: wantEthAddr,
			},
			wantLen: 18,
		},
		{
			name: "dgram_ethernet", cooked: true, proto: arpProto, bindNIC: pktEthID,
			want: linux.SockAddrLink{
				Family: linux.AF_PACKET, Protocol: packetHtons(arpProto),
				InterfaceIndex: int32(pktEthID), ARPHardwareType: linux.ARPHRD_ETHER,
				HardwareAddrLen: 6, HardwareAddr: wantEthAddr,
			},
			wantLen: 18,
		},
		{
			name: "loopback", proto: ipv4Proto, bindNIC: pktLoID,
			want: linux.SockAddrLink{
				Family: linux.AF_PACKET, Protocol: packetHtons(ipv4Proto),
				InterfaceIndex: int32(pktLoID), ARPHardwareType: linux.ARPHRD_LOOPBACK,
				HardwareAddrLen: 6,
			},
			wantLen: 18,
		},
		{
			name: "fresh_tap_empty_ether", proto: arpProto, bindNIC: pktEmptyTapID,
			want: linux.SockAddrLink{
				Family: linux.AF_PACKET, Protocol: packetHtons(arpProto),
				InterfaceIndex: int32(pktEmptyTapID), ARPHardwareType: linux.ARPHRD_ETHER,
				HardwareAddrLen: 6,
			},
			wantLen: 18,
		},
		{
			name: "arphrd_none", proto: ipv4Proto, bindNIC: pktNoneID,
			want: linux.SockAddrLink{
				Family: linux.AF_PACKET, Protocol: packetHtons(ipv4Proto),
				InterfaceIndex: int32(pktNoneID), ARPHardwareType: linux.ARPHRD_NONE,
			},
			wantLen: sockAddrLinkHeaderSize,
		},
		{
			name: "arphrd_none_ignores_mac", proto: ipv4Proto, bindNIC: pktNoneWithMACID,
			want: linux.SockAddrLink{
				Family: linux.AF_PACKET, Protocol: packetHtons(ipv4Proto),
				InterfaceIndex: int32(pktNoneWithMACID), ARPHardwareType: linux.ARPHRD_NONE,
			},
			wantLen: sockAddrLinkHeaderSize,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := env.newSock(t, tc.cooked, tcpip.NetworkProtocolNumber(tc.proto))
			if tc.bindNIC != 0 {
				mustBindPkt(t, s, tc.bindNIC, tc.proto)
			}
			got, gotLen := mustGetSockName(t, s)
			assertSockAddrLink(t, got, gotLen, tc.want, tc.wantLen)
		})
	}
}

func verifyProtocolTransitions(t *testing.T, env *pktTestEnv, cooked bool) {
	t.Helper()
	arpProto := uint16(header.ARPProtocolNumber)
	ipv4Proto := uint16(header.IPv4ProtocolNumber)

	s := env.newSock(t, cooked, 0)
	got, gotLen := mustGetSockName(t, s)
	assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{Family: linux.AF_PACKET}, sockAddrLinkHeaderSize)

	mustBindPkt(t, s, pktEthID, 0)
	got, gotLen = mustGetSockName(t, s)
	assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, InterfaceIndex: int32(pktEthID),
		ARPHardwareType: linux.ARPHRD_ETHER, HardwareAddrLen: 6,
		HardwareAddr: [8]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x0b},
	}, 18)

	mustBindPkt(t, s, pktEthID, arpProto)
	if got, _ := mustGetSockName(t, s); got.Protocol != packetHtons(arpProto) {
		t.Fatalf("rebind ARP protocol = %#x", got.Protocol)
	}
	// Port == 0 preserves existing protocol.
	mustBindPkt(t, s, pktEthID, 0)
	if got, _ := mustGetSockName(t, s); got.Protocol != packetHtons(arpProto) {
		t.Fatalf("preserve ARP protocol = %#x", got.Protocol)
	}
	mustBindPkt(t, s, pktEthID, ipv4Proto)
	if got, _ := mustGetSockName(t, s); got.Protocol != packetHtons(ipv4Proto) {
		t.Fatalf("rebind IPv4 protocol = %#x", got.Protocol)
	}
	mustBindPkt(t, s, 0, ipv4Proto)
	got, gotLen = mustGetSockName(t, s)
	assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: packetHtons(ipv4Proto),
	}, sockAddrLinkHeaderSize)
}

func TestPacketGetSockNameProtocolTransitions(t *testing.T) {
	env := newPacketSockTestEnv(t)
	const ethPAll uint16 = 0x0003

	for _, cooked := range []bool{false, true} {
		verifyProtocolTransitions(t, env, cooked)
	}

	sAll := env.newSock(t, false, tcpip.NetworkProtocolNumber(ethPAll))
	mustBindPkt(t, sAll, pktEthID, 0)
	got, gotLen := mustGetSockName(t, sAll)
	assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: packetHtons(ethPAll),
		InterfaceIndex: int32(pktEthID), ARPHardwareType: linux.ARPHRD_ETHER,
		HardwareAddrLen: 6, HardwareAddr: [8]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x0b},
	}, 18)
}

func TestPacketGetSockNameDeletedNICAndNilGuards(t *testing.T) {
	env := newPacketSockTestEnv(t)
	arpProto := uint16(header.ARPProtocolNumber)

	s := env.newSock(t, false, header.ARPProtocolNumber)
	mustBindPkt(t, s, pktDelID, arpProto)
	if err := env.nsStack.Stack.RemoveNIC(pktDelID); err != nil {
		t.Fatalf("RemoveNIC: %v", err)
	}
	got, gotLen := mustGetSockName(t, s)
	assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: packetHtons(arpProto), InterfaceIndex: int32(pktDelID),
	}, sockAddrLinkHeaderSize)

	sNilNS := env.newSock(t, false, header.ARPProtocolNumber)
	mustBindPkt(t, sNilNS, pktEthID, arpProto)
	sNilNS.namespace = nil
	if got, gotLen := mustGetSockName(t, sNilNS); gotLen != sockAddrLinkHeaderSize || got.ARPHardwareType != 0 {
		t.Fatalf("nil namespace: (%+v, len=%d)", got, gotLen)
	}

	sNilInner := env.newSock(t, false, header.ARPProtocolNumber)
	mustBindPkt(t, sNilInner, pktEthID, arpProto)
	sNilInner.namespace = inet.NewRootNamespace(&Stack{}, nil, nil)
	if got, gotLen := mustGetSockName(t, sNilInner); gotLen != sockAddrLinkHeaderSize || got.ARPHardwareType != 0 {
		t.Fatalf("nil inner stack: (%+v, len=%d)", got, gotLen)
	}
}

func injectEthernetARP(ch *channel.Endpoint, senderMAC tcpip.LinkAddress) {
	frame := make([]byte, header.EthernetMinimumSize+header.ARPSize)
	header.Ethernet(frame).Encode(&header.EthernetFields{
		SrcAddr: senderMAC,
		DstAddr: header.EthernetBroadcastAddress,
		Type:    header.ARPProtocolNumber,
	})
	a := header.ARP(frame[header.EthernetMinimumSize:])
	a.SetIPv4OverEthernet()
	a.SetOp(header.ARPRequest)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(frame),
	})
	ch.InjectInbound(0, pkt)
	pkt.DecRef()
}

func TestPacketRecvAddrHandlePacketAndDeletedDrain(t *testing.T) {
	env := newPacketSockTestEnv(t)
	senderMAC := tcpip.LinkAddress("\x02\xaa\xbb\xcc\xdd\xee")
	wantAddr := [8]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
	arpProto := uint16(header.ARPProtocolNumber)

	for _, cooked := range []bool{false, true} {
		s := env.newSock(t, cooked, header.ARPProtocolNumber)
		mustBindPkt(t, s, pktEthID, arpProto)
		injectEthernetARP(env.ethChan, senderMAC)

		res, err := s.Endpoint.Read(io.Discard, tcpip.ReadOptions{NeedRemoteAddr: true, NeedLinkPacketInfo: true})
		if err != nil {
			t.Fatalf("Read(cooked=%v): %v", cooked, err)
		}
		got, gotLen := s.packetRecvAddr(res.RemoteAddr, res.LinkPacketInfo)
		assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{
			Family: linux.AF_PACKET, Protocol: packetHtons(arpProto),
			InterfaceIndex: int32(pktEthID), ARPHardwareType: linux.ARPHRD_ETHER,
			PacketType: linux.PACKET_BROADCAST, HardwareAddrLen: 6, HardwareAddr: wantAddr,
		}, 18)
	}

	// Queue packet on pktRxDelID, remove NIC, drain and confirm MAC + ARPHRD_ETHER preserved.
	sDel := env.newSock(t, false, header.ARPProtocolNumber)
	mustBindPkt(t, sDel, pktRxDelID, arpProto)
	injectEthernetARP(env.rxDelChan, senderMAC)
	if err := env.nsStack.Stack.RemoveNIC(pktRxDelID); err != nil {
		t.Fatalf("RemoveNIC(rxDel): %v", err)
	}
	res, err := sDel.Endpoint.Read(io.Discard, tcpip.ReadOptions{NeedRemoteAddr: true, NeedLinkPacketInfo: true})
	if err != nil {
		t.Fatalf("Read after RemoveNIC: %v", err)
	}
	got, gotLen := sDel.packetRecvAddr(res.RemoteAddr, res.LinkPacketInfo)
	assertSockAddrLink(t, got, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: packetHtons(arpProto),
		InterfaceIndex: int32(pktRxDelID), ARPHardwareType: linux.ARPHRD_ETHER,
		PacketType: linux.PACKET_BROADCAST, HardwareAddrLen: 6, HardwareAddr: wantAddr,
	}, 18)
}

func TestPacketRecvAddrSyntheticDeviceTypes(t *testing.T) {
	env := newPacketSockTestEnv(t)
	s := env.newSock(t, false, header.ARPProtocolNumber)
	info := tcpip.LinkPacketInfo{Protocol: header.ARPProtocolNumber, PktType: tcpip.PacketHost}
	arpProto := packetHtons(uint16(header.ARPProtocolNumber))

	tapSLL, gotLen := s.packetRecvAddr(tcpip.FullAddress{NIC: pktEmptyTapID}, info)
	assertSockAddrLink(t, tapSLL, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: arpProto, InterfaceIndex: int32(pktEmptyTapID),
		ARPHardwareType: linux.ARPHRD_ETHER, PacketType: linux.PACKET_HOST, HardwareAddrLen: 6,
	}, 18)

	noneSLL, gotLen := s.packetRecvAddr(tcpip.FullAddress{NIC: pktNoneWithMACID, LinkAddr: pktEthMAC}, info)
	assertSockAddrLink(t, noneSLL, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: arpProto, InterfaceIndex: int32(pktNoneWithMACID),
		ARPHardwareType: linux.ARPHRD_NONE, PacketType: linux.PACKET_HOST,
	}, sockAddrLinkHeaderSize)

	loSLL, gotLen := s.packetRecvAddr(tcpip.FullAddress{NIC: pktLoID}, info)
	assertSockAddrLink(t, loSLL, gotLen, linux.SockAddrLink{
		Family: linux.AF_PACKET, Protocol: arpProto, InterfaceIndex: int32(pktLoID),
		ARPHardwareType: linux.ARPHRD_LOOPBACK, PacketType: linux.PACKET_HOST, HardwareAddrLen: 6,
	}, 18)
}

func TestPacketValidateSendAddrAndAddressParser(t *testing.T) {
	env := newPacketSockTestEnv(t)
	arpProto := uint16(header.ARPProtocolNumber)
	raw20 := make([]byte, linux.SockAddrLinkSize)
	raw18 := make([]byte, 18)

	cases := []struct {
		name    string
		cooked  bool
		bindNIC tcpip.NICID
		rawTo   []byte
		addr    tcpip.FullAddress
		wantErr *syserr.Error
	}{
		{"reject_18_byte_raw", false, pktEthID, raw18, tcpip.FullAddress{NIC: pktEthID, LinkAddr: pktEthMAC}, syserr.ErrInvalidArgument},
		{"reject_18_byte_dgram", true, pktEthID, raw18, tcpip.FullAddress{NIC: pktEthID, LinkAddr: pktEthMAC}, syserr.ErrInvalidArgument},
		{"dgram_eth_halen_6_ok", true, pktEthID, raw20, tcpip.FullAddress{NIC: pktEthID, LinkAddr: pktEthMAC}, nil},
		{"dgram_eth_halen_0_einval", true, pktEthID, raw20, tcpip.FullAddress{NIC: pktEthID, LinkAddr: ""}, syserr.ErrInvalidArgument},
		{"dgram_eth_halen_3_einval", true, pktEthID, raw20, tcpip.FullAddress{NIC: pktEthID, LinkAddr: "\x02\x00\x01"}, syserr.ErrInvalidArgument},
		{"dgram_eth_halen_8_einval", true, pktEthID, raw20, tcpip.FullAddress{NIC: pktEthID, LinkAddr: "\x02\x00\x00\x00\x00\x01\x02\x03"}, syserr.ErrInvalidArgument},
		{"dgram_eth_nic0_inherits_bound_einval", true, pktEthID, raw20, tcpip.FullAddress{NIC: 0, LinkAddr: ""}, syserr.ErrInvalidArgument},
		{"dgram_eth_nic0_inherits_bound_ok", true, pktEthID, raw20, tcpip.FullAddress{NIC: 0, LinkAddr: pktEthMAC}, nil},
		{"dgram_loopback_halen_0_einval", true, pktLoID, raw20, tcpip.FullAddress{NIC: pktLoID, LinkAddr: ""}, syserr.ErrInvalidArgument},
		{"dgram_none_halen_0_ok", true, pktNoneID, raw20, tcpip.FullAddress{NIC: pktNoneID, LinkAddr: ""}, nil},
		{"raw_eth_halen_0_ok", false, pktEthID, raw20, tcpip.FullAddress{NIC: pktEthID, LinkAddr: ""}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := env.newSock(t, tc.cooked, header.ARPProtocolNumber)
			mustBindPkt(t, s, tc.bindNIC, arpProto)
			if err := s.validatePacketSendAddr(tc.rawTo, tc.addr); err != tc.wantErr {
				t.Fatalf("validatePacketSendAddr = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Verify 18-byte and 12-byte GetSockName outputs parse cleanly in
	// socket.AddressAndFamily (used by Sentry strace), reaching ErrNotSupported
	// in Connect rather than EINVAL.
	for _, nicID := range []tcpip.NICID{pktEthID, pktNoneID} {
		s := env.newSock(t, false, header.ARPProtocolNumber)
		mustBindPkt(t, s, nicID, arpProto)
		got, gotLen := mustGetSockName(t, s)
		buf := make([]byte, linux.SockAddrLinkSize)
		got.MarshalBytes(buf)
		if cerr := s.Connect(nil, buf[:gotLen], false); cerr != syserr.ErrNotSupported {
			t.Fatalf("Connect(GetSockName(nic=%d)[:%d]) = %v, want ErrNotSupported", nicID, gotLen, cerr)
		}
	}
}
