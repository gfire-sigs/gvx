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

package tun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func encodeTestVnetHdr(size int, flags, gsoType uint8, hdrLen, gsoSize, csumStart, csumOffset uint16) []byte {
	b := make([]byte, size)
	header.VirtioNetHeader(b).Encode(&header.VirtioNetHeaderFields{
		Flags:      flags,
		GSOType:    gsoType,
		HdrLen:     hdrLen,
		GSOSize:    gsoSize,
		CSumStart:  csumStart,
		CSumOffset: csumOffset,
	})
	return b
}

func collectGSOSegments(frame []byte, ethLen int, hdr header.VirtioNetHeaderFields) ([][]byte, error) {
	var segs [][]byte
	err := segmentTCPGSO(frame, ethLen, hdr, func(seg []byte) {
		segs = append(segs, append([]byte(nil), seg...))
	})
	return segs, err
}

func newTestStack(t *testing.T) *stack.Stack {
	t.Helper()
	return stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
	})
}

func buildTestIPv4Packet(src, dst netip.Addr, proto tcpip.TransportProtocolNumber, l4 []byte) []byte {
	ip := make([]byte, header.IPv4MinimumSize+len(l4))
	header.IPv4(ip).Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)),
		ID:          0x2000,
		TTL:         64,
		Protocol:    uint8(proto),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	header.IPv4(ip).SetChecksum(^header.IPv4(ip).CalculateChecksum())
	copy(ip[header.IPv4MinimumSize:], l4)
	return ip
}

func buildTestIPv6Packet(src, dst netip.Addr, nextHdr uint8, payload []byte) []byte {
	ip := make([]byte, header.IPv6MinimumSize+len(payload))
	header.IPv6(ip).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(payload)),
		TransportProtocol: tcpip.TransportProtocolNumber(nextHdr),
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	copy(ip[header.IPv6MinimumSize:], payload)
	return ip
}

func buildTestTCP(srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags, csum uint16, payload []byte) []byte {
	seg := make([]byte, header.TCPMinimumSize+len(payload))
	t := header.TCP(seg)
	t.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
		Checksum:   csum,
	})
	copy(seg[header.TCPMinimumSize:], payload)
	return seg
}

func TestVnetHdrSizeBoundsAndAttachMismatch(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)
	var d Device
	defer d.Release(ctx)

	if d.Attached() {
		t.Fatal("Attached() before SetIff = true, want false")
	}
	if _, err := d.VnetHdrSize(); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("VnetHdrSize before SetIff = %v, want EBADFD", err)
	}
	if err := d.SetVnetHdrSize(12); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("SetVnetHdrSize before SetIff = %v, want EBADFD", err)
	}
	if _, err := d.ReadWithLimit(0); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("ReadWithLimit(0) before SetIff = %v, want EBADFD", err)
	}

	if err := d.SetIff(ctx, s, "tun0", Flags{TUN: true, NoPacketInfo: true, VnetHdr: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	if !d.Attached() {
		t.Fatal("Attached() after SetIff = false, want true")
	}
	if sz, err := d.VnetHdrSize(); err != nil || sz != header.VirtioNetHeaderSize {
		t.Fatalf("default VnetHdrSize = (%d, %v), want (%d, nil)", sz, err, header.VirtioNetHeaderSize)
	}
	if v, err := d.ReadWithLimit(0); err != nil || v != nil {
		t.Fatalf("ReadWithLimit(0) after SetIff = (%v, %v), want (nil, nil)", v, err)
	}
	if mw := d.MaxWriteSize(1500); mw != maxGSOIPv6Len+header.VirtioNetHeaderSize {
		t.Fatalf("MaxWriteSize(1500) = %d, want %d", mw, maxGSOIPv6Len+header.VirtioNetHeaderSize)
	}

	for _, bad := range []int32{-1, 0, 9, maxVnetHdrSize + 1} {
		if err := d.SetVnetHdrSize(bad); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("SetVnetHdrSize(%d) = %v, want EINVAL", bad, err)
		}
	}
	if err := d.SetVnetHdrSize(12); err != nil {
		t.Fatalf("SetVnetHdrSize(12): %v", err)
	}
	if sz, err := d.VnetHdrSize(); err != nil || sz != 12 {
		t.Fatalf("VnetHdrSize after SetVnetHdrSize(12) = (%d, %v), want (12, nil)", sz, err)
	}
	if mw := d.MaxWriteSize(1500); mw != maxGSOIPv6Len+12 {
		t.Fatalf("MaxWriteSize(1500) after SetVnetHdrSize(12) = %d, want %d", mw, maxGSOIPv6Len+12)
	}

	// Attaching a TAP descriptor to an existing TUN interface must return EINVAL.
	var tapDev Device
	defer tapDev.Release(ctx)
	if err := tapDev.SetIff(ctx, s, "tun0", Flags{TAP: true, NoPacketInfo: true, VnetHdr: true}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetIff(TAP on existing TUN) = %v, want EINVAL", err)
	}
}

func TestCompletePartialChecksumBoundsAndZeroMangle(t *testing.T) {
	// Reject uint16 wraparound (65530 + 10 wraps to 4) and short buffers.
	small := make([]byte, 32)
	if err := completePartialChecksum(small, 0, 65530, 10); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("overflow csumStart+csumOffset = %v, want EINVAL", err)
	}
	if err := completePartialChecksum(small, 0, 31, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("truncated csum field = %v, want EINVAL", err)
	}
	// On TAP frames, csumStart must not point into the Ethernet header.
	if err := completePartialChecksum(small, header.EthernetMinimumSize, 0, 12); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("TAP csumStart < ethLen = %v, want EINVAL", err)
	}

	// Real IPv4 UDP packet whose ones'-complement sum equals 0xffff must map
	// ^0xffff (0x0000) to 0xffff (CSUM_MANGLED_0).
	src := netip.MustParseAddr("10.0.0.1")
	dst := netip.MustParseAddr("10.0.0.2")
	udp := make([]byte, header.UDPMinimumSize+2)
	binary.BigEndian.PutUint16(udp[0:2], 1000)
	binary.BigEndian.PutUint16(udp[2:4], 2000)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(udp)))
	partial := checksum.Checksum(udp, pseudo)
	binary.BigEndian.PutUint16(udp[8:10], ^partial)
	binary.BigEndian.PutUint16(udp[6:8], pseudo)

	pkt := buildTestIPv4Packet(src, dst, header.UDPProtocolNumber, udp)
	if err := completePartialChecksum(pkt, 0, header.IPv4MinimumSize, 6); err != nil {
		t.Fatalf("completePartialChecksum(UDP zero): %v", err)
	}
	gotUDP := header.UDP(pkt[header.IPv4MinimumSize:])
	if gotUDP.Checksum() != 0xffff {
		t.Fatalf("UDP checksum = %#x, want 0xffff (CSUM_MANGLED_0)", gotUDP.Checksum())
	}
	if !gotUDP.IsChecksumValid(src, dst, checksum.Checksum(udp[header.UDPMinimumSize:], 0)) {
		t.Fatal("completed UDP checksum failed verification")
	}

	// TAP frame: csumStart includes the 14-byte Ethernet header.
	tapFrame := make([]byte, header.EthernetMinimumSize+len(pkt))
	header.Ethernet(tapFrame[:header.EthernetMinimumSize]).Encode(&header.EthernetFields{
		Type: header.IPv4ProtocolNumber,
	})
	copy(tapFrame[header.EthernetMinimumSize:], pkt)
	binary.BigEndian.PutUint16(tapFrame[header.EthernetMinimumSize+header.IPv4MinimumSize+6:], pseudo)
	if err := completePartialChecksum(tapFrame, header.EthernetMinimumSize, header.EthernetMinimumSize+header.IPv4MinimumSize, 6); err != nil {
		t.Fatalf("completePartialChecksum(TAP): %v", err)
	}
	gotTAPUDP := header.UDP(tapFrame[header.EthernetMinimumSize+header.IPv4MinimumSize:])
	if !gotTAPUDP.IsChecksumValid(src, dst, checksum.Checksum(udp[header.UDPMinimumSize:], 0)) {
		t.Fatal("completed TAP UDP checksum failed verification")
	}
}

func TestSegmentTCPGSOv4AndV6(t *testing.T) {
	t.Run("IPv4_ECN_FIN_PSH_ID_Seq", func(t *testing.T) {
		src := netip.MustParseAddr("10.1.0.2")
		dst := netip.MustParseAddr("10.1.0.1")
		payload := make([]byte, 2500)
		for i := range payload {
			payload[i] = byte(i*13 + 5)
		}
		tcp := buildTestTCP(12345, 80, 1000, 500, header.TCPFlagCwr|header.TCPFlagPsh|header.TCPFlagFin|header.TCPFlagAck, 0, payload)
		pkt := buildTestIPv4Packet(src, dst, header.TCPProtocolNumber, tcp)
		hdr := header.VirtioNetHeaderFields{
			Flags:      virtioNetHdrFNeedsCsum,
			GSOType:    virtioNetHdrGSOTCPv4 | virtioNetHdrGSOECN,
			HdrLen:     40,
			GSOSize:    1000,
			CSumStart:  20,
			CSumOffset: 16,
		}
		segs, err := collectGSOSegments(pkt, 0, hdr)
		if err != nil {
			t.Fatalf("segmentTCPGSO(v4): %v", err)
		}
		if len(segs) != 3 {
			t.Fatalf("len(segs) = %d, want 3", len(segs))
		}
		var reassembled []byte
		wantSizes := []int{1000, 1000, 500}
		for i, seg := range segs {
			ip := header.IPv4(seg)
			if !ip.IsChecksumValid() {
				t.Fatalf("seg %d invalid IPv4 checksum", i)
			}
			if gotID := ip.ID(); gotID != 0x2000+uint16(i) {
				t.Fatalf("seg %d IPv4 ID = %#x, want %#x", i, gotID, 0x2000+uint16(i))
			}
			tcpSeg := header.TCP(seg[header.IPv4MinimumSize:])
			segData := seg[header.IPv4MinimumSize+header.TCPMinimumSize:]
			if len(segData) != wantSizes[i] {
				t.Fatalf("seg %d payload len = %d, want %d", i, len(segData), wantSizes[i])
			}
			if gotSeq := tcpSeg.SequenceNumber(); gotSeq != 1000+uint32(i)*1000 {
				t.Fatalf("seg %d seq = %d, want %d", i, gotSeq, 1000+uint32(i)*1000)
			}
			flags := tcpSeg.Flags()
			if i == 0 && !flags.Contains(header.TCPFlagCwr) {
				t.Fatal("seg 0 lost CWR flag")
			}
			if i > 0 && flags.Contains(header.TCPFlagCwr) {
				t.Fatalf("seg %d kept CWR flag", i)
			}
			if i < len(segs)-1 && flags&(header.TCPFlagFin|header.TCPFlagPsh) != 0 {
				t.Fatalf("non-last seg %d kept FIN/PSH (%#x)", i, flags)
			}
			if i == len(segs)-1 && flags&(header.TCPFlagFin|header.TCPFlagPsh) != header.TCPFlagFin|header.TCPFlagPsh {
				t.Fatalf("last seg missing FIN/PSH (%#x)", flags)
			}
			if !tcpSeg.IsChecksumValid(src, dst, checksum.Checksum(segData, 0), uint16(len(segData))) {
				t.Fatalf("seg %d invalid TCP checksum", i)
			}
			reassembled = append(reassembled, segData...)
		}
		if !bytes.Equal(reassembled, payload) {
			t.Fatal("reassembled IPv4 GSO payload mismatch")
		}
	})

	t.Run("IPv4_ZeroTotalLengthAndTAP", func(t *testing.T) {
		src := netip.MustParseAddr("10.1.0.2")
		dst := netip.MustParseAddr("10.1.0.1")
		payload := make([]byte, 2048)
		tcp := buildTestTCP(1000, 2000, 10, 1, header.TCPFlagAck|header.TCPFlagPsh, 0, payload)
		pkt := buildTestIPv4Packet(src, dst, header.TCPProtocolNumber, tcp)
		header.IPv4(pkt).SetTotalLength(0)

		tapFrame := make([]byte, header.EthernetMinimumSize+len(pkt))
		header.Ethernet(tapFrame[:header.EthernetMinimumSize]).Encode(&header.EthernetFields{
			SrcAddr: "\x02\x00\x00\x00\x00\x01",
			DstAddr: "\x02\x00\x00\x00\x00\x02",
			Type:    header.IPv4ProtocolNumber,
		})
		copy(tapFrame[header.EthernetMinimumSize:], pkt)

		hdr := header.VirtioNetHeaderFields{
			GSOType: virtioNetHdrGSOTCPv4,
			GSOSize: 1024,
		}
		segs, err := collectGSOSegments(tapFrame, header.EthernetMinimumSize, hdr)
		if err != nil {
			t.Fatalf("segmentTCPGSO(TAP zero TotalLength): %v", err)
		}
		if len(segs) != 2 {
			t.Fatalf("len(segs) = %d, want 2", len(segs))
		}
		for i, seg := range segs {
			if !bytes.Equal(seg[:header.EthernetMinimumSize], tapFrame[:header.EthernetMinimumSize]) {
				t.Fatalf("seg %d Ethernet header corrupted", i)
			}
			if gotLen := int(header.IPv4(seg[header.EthernetMinimumSize:]).TotalLength()); gotLen != 40+1024 {
				t.Fatalf("seg %d IPv4 TotalLength = %d, want %d", i, gotLen, 40+1024)
			}
		}
	})

	t.Run("IPv4_FragmentedRejected", func(t *testing.T) {
		src := netip.MustParseAddr("10.1.0.2")
		dst := netip.MustParseAddr("10.1.0.1")
		tcp := buildTestTCP(1000, 2000, 1, 1, header.TCPFlagAck, 0, make([]byte, 1200))
		pkt := buildTestIPv4Packet(src, dst, header.TCPProtocolNumber, tcp)
		hdr := header.VirtioNetHeaderFields{GSOType: virtioNetHdrGSOTCPv4, GSOSize: 500}

		mfPkt := append([]byte(nil), pkt...)
		header.IPv4(mfPkt).SetFlagsFragmentOffset(header.IPv4FlagMoreFragments, 0)
		if _, err := collectGSOSegments(mfPkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("fragmented IPv4 (MF=1) = %v, want EINVAL", err)
		}
		offPkt := append([]byte(nil), pkt...)
		header.IPv4(offPkt).SetFlagsFragmentOffset(0, 64)
		if _, err := collectGSOSegments(offPkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("fragmented IPv4 (offset=64) = %v, want EINVAL", err)
		}
	})

	t.Run("IPv6_WithDestOptsExtHdrAndZeroPayloadLen", func(t *testing.T) {
		src := netip.MustParseAddr("fd00::2")
		dst := netip.MustParseAddr("fd00::1")
		payload := make([]byte, 2200)
		for i := range payload {
			payload[i] = byte(i*7 + 1)
		}
		// 8-byte IPv6 Destination Options extension header (NextHdr=TCP, Len=0 means 8 bytes).
		ext := []byte{uint8(header.TCPProtocolNumber), 0, 1, 4, 0, 0, 0, 0}
		tcp := buildTestTCP(22345, 443, 5000, 1, header.TCPFlagPsh|header.TCPFlagAck, 0, payload)
		pkt := buildTestIPv6Packet(src, dst, uint8(header.IPv6DestinationOptionsExtHdrIdentifier), append(ext, tcp...))
		header.IPv6(pkt).SetPayloadLength(0)

		hdr := header.VirtioNetHeaderFields{
			Flags:      virtioNetHdrFNeedsCsum,
			GSOType:    virtioNetHdrGSOTCPv6,
			HdrLen:     68,
			GSOSize:    1000,
			CSumStart:  48,
			CSumOffset: 16,
		}
		segs, err := collectGSOSegments(pkt, 0, hdr)
		if err != nil {
			t.Fatalf("segmentTCPGSO(v6): %v", err)
		}
		if len(segs) != 3 {
			t.Fatalf("len(segs) = %d, want 3", len(segs))
		}
		var reassembled []byte
		for i, seg := range segs {
			ip6 := header.IPv6(seg)
			if int(ip6.PayloadLength()) != len(seg)-header.IPv6MinimumSize {
				t.Fatalf("seg %d IPv6 PayloadLength = %d, want %d", i, ip6.PayloadLength(), len(seg)-header.IPv6MinimumSize)
			}
			tcpSeg := header.TCP(seg[48:])
			segData := seg[68:]
			if !tcpSeg.IsChecksumValid(src, dst, checksum.Checksum(segData, 0), uint16(len(segData))) {
				t.Fatalf("seg %d invalid IPv6 TCP checksum", i)
			}
			reassembled = append(reassembled, segData...)
		}
		if !bytes.Equal(reassembled, payload) {
			t.Fatal("reassembled IPv6 GSO payload mismatch")
		}
	})

	t.Run("IPv6_RoutingHeaderSegmentsLeftRejected", func(t *testing.T) {
		src := netip.MustParseAddr("fd00::2")
		dst := netip.MustParseAddr("fd00::1")
		// Routing header (NextHdr=TCP, Len=0 means 8 bytes, RoutingType=0, SegmentsLeft=1).
		rh := []byte{uint8(header.TCPProtocolNumber), 0, 0, 1, 0, 0, 0, 0}
		tcp := buildTestTCP(1000, 2000, 1, 1, header.TCPFlagAck, 0, make([]byte, 1200))
		pkt := buildTestIPv6Packet(src, dst, uint8(header.IPv6RoutingExtHdrIdentifier), append(rh, tcp...))
		hdr := header.VirtioNetHeaderFields{GSOType: virtioNetHdrGSOTCPv6, GSOSize: 500}
		if _, err := collectGSOSegments(pkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("IPv6 Routing header with SegmentsLeft=1 = %v, want EINVAL", err)
		}
	})

	t.Run("IPv6_HopByHopJumboPayloadAndExtHdrLimitRejected", func(t *testing.T) {
		src := netip.MustParseAddr("fd00::2")
		dst := netip.MustParseAddr("fd00::1")
		tcp := buildTestTCP(1000, 2000, 1, 1, header.TCPFlagAck, 0, make([]byte, 1200))
		hdr := header.VirtioNetHeaderFields{GSOType: virtioNetHdrGSOTCPv6, GSOSize: 500}

		// Hop-by-Hop header containing RFC 2675 Jumbo Payload option (0xC2, len 4).
		hbhJumbo := []byte{uint8(header.TCPProtocolNumber), 0, ipv6OptJumboPayload, 4, 0, 0, 0x05, 0x00}
		jumboPkt := buildTestIPv6Packet(src, dst, uint8(header.IPv6HopByHopOptionsExtHdrIdentifier), append(hbhJumbo, tcp...))
		header.IPv6(jumboPkt).SetPayloadLength(0)
		if _, err := collectGSOSegments(jumboPkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("IPv6 Hop-by-Hop Jumbo Payload = %v, want EINVAL", err)
		}

		// Hop-by-Hop header with a truncated TLV option overrunning extLen.
		hbhTrunc := []byte{uint8(header.TCPProtocolNumber), 0, 0x01, 20, 0, 0, 0, 0}
		truncPkt := buildTestIPv6Packet(src, dst, uint8(header.IPv6HopByHopOptionsExtHdrIdentifier), append(hbhTrunc, tcp...))
		if _, err := collectGSOSegments(truncPkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("IPv6 Hop-by-Hop truncated TLV = %v, want EINVAL", err)
		}

		// Extension header exceeding maxGSOIPv6ExtHdrLen (512 bytes): Len=64 gives 520 bytes.
		bigExt := make([]byte, (64+1)*8)
		bigExt[0] = uint8(header.TCPProtocolNumber)
		bigExt[1] = 64
		bigPkt := buildTestIPv6Packet(src, dst, uint8(header.IPv6DestinationOptionsExtHdrIdentifier), append(bigExt, tcp...))
		if _, err := collectGSOSegments(bigPkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("IPv6 ext hdr 520B > 512B = %v, want EINVAL", err)
		}

		// Output byte amplification: 512B ext hdr + 40B IPv6 + 20B TCP = 572B header;
		// 512 segments * 572B = 292,864B > maxGSOOutputBytes (131,150B).
		ampExt := make([]byte, maxGSOIPv6ExtHdrLen)
		ampExt[0] = uint8(header.TCPProtocolNumber)
		ampExt[1] = byte(maxGSOIPv6ExtHdrLen/8 - 1)
		ampTCP := buildTestTCP(1000, 2000, 1, 1, header.TCPFlagAck, 0, make([]byte, maxGSOSegments))
		ampPkt := buildTestIPv6Packet(src, dst, uint8(header.IPv6DestinationOptionsExtHdrIdentifier), append(ampExt, ampTCP...))
		ampHdr := header.VirtioNetHeaderFields{GSOType: virtioNetHdrGSOTCPv6, GSOSize: 1}
		if _, err := collectGSOSegments(ampPkt, 0, ampHdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("IPv6 output byte amplification = %v, want EINVAL", err)
		}
	})

	t.Run("AmplificationCapRejected", func(t *testing.T) {
		src := netip.MustParseAddr("10.1.0.2")
		dst := netip.MustParseAddr("10.1.0.1")
		payload := make([]byte, maxGSOSegments+1)
		tcp := buildTestTCP(1000, 2000, 1, 1, header.TCPFlagAck, 0, payload)
		pkt := buildTestIPv4Packet(src, dst, header.TCPProtocolNumber, tcp)
		hdr := header.VirtioNetHeaderFields{
			GSOType: virtioNetHdrGSOTCPv4,
			GSOSize: 1,
		}
		if _, err := collectGSOSegments(pkt, 0, hdr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("gsoSize=1 amplification = %v, want EINVAL", err)
		}
	})
}

func TestWriteAndReadVnetFramingAndErrors(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)
	var d Device
	defer d.Release(ctx)

	if err := d.SetIff(ctx, s, "tunpi0", Flags{TUN: true, NoPacketInfo: false, VnetHdr: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	if err := d.SetVnetHdrSize(12); err != nil {
		t.Fatalf("SetVnetHdrSize(12): %v", err)
	}
	if v, err := d.ReadWithLimit(0); err != nil || v != nil {
		t.Fatalf("ReadWithLimit(0) = (%v, %v), want (nil, nil)", v, err)
	}
	if _, err := d.ReadWithLimit(4); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Fatalf("ReadWithLimit(4) on empty queue = %v, want ErrWouldBlock", err)
	}

	writeBytes := func(b []byte) (int64, error) {
		v := buffer.NewViewWithData(b)
		defer v.Release()
		return d.Write(v)
	}

	// Reject short PI, short vnetHdr, empty frame, bad GSO/ECN, OOB hdrLen,
	// OOB GSO csumStart, and mismatched TCP GSO CSumOffset.
	validSrc := netip.MustParseAddr("10.2.0.2")
	validDst := netip.MustParseAddr("10.2.0.1")
	validPI := make([]byte, PacketInfoHeaderSize)
	PacketInfoHeader(validPI).Encode(&PacketInfoFields{Protocol: header.IPv4ProtocolNumber})
	validTCP := buildTestTCP(1000, 2000, 1, 1, header.TCPFlagAck, 0, []byte("payload"))
	validIPv4TCP := buildTestIPv4Packet(validSrc, validDst, header.TCPProtocolNumber, validTCP)

	badECN := append(append([]byte(nil), validPI...), encodeTestVnetHdr(12, 0, virtioNetHdrGSOECN, 0, 0, 0, 0)...)
	badECN = append(badECN, validIPv4TCP...)

	badHdrLen := append(append([]byte(nil), validPI...), encodeTestVnetHdr(12, 0, virtioNetHdrGSONone, 500, 0, 0, 0)...)
	badHdrLen = append(badHdrLen, validIPv4TCP...)

	badGSOCsum := append(append([]byte(nil), validPI...), encodeTestVnetHdr(12, virtioNetHdrFNeedsCsum, virtioNetHdrGSOTCPv4, 40, 1000, 65530, 10)...)
	badGSOCsum = append(badGSOCsum, validIPv4TCP...)

	badGSOCsumOff := append(append([]byte(nil), validPI...), encodeTestVnetHdr(12, virtioNetHdrFNeedsCsum, virtioNetHdrGSOTCPv4, 40, 1000, 20, 6)...)
	badGSOCsumOff = append(badGSOCsumOff, validIPv4TCP...)

	for _, bad := range [][]byte{
		{0, 0},
		make([]byte, 4+11),
		make([]byte, 4+12),
		badECN,
		badHdrLen,
		badGSOCsum,
		badGSOCsumOff,
	} {
		if _, err := writeBytes(bad); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("Write(bad len=%d) = %v, want EINVAL", len(bad), err)
		}
	}

	// Verify IFF_TUN | IFF_NO_PI rejects unknown IP version nibbles with EINVAL.
	var noPIDev Device
	defer noPIDev.Release(ctx)
	if err := noPIDev.SetIff(ctx, s, "tunnopi0", Flags{TUN: true, NoPacketInfo: true, VnetHdr: true}); err != nil {
		t.Fatalf("SetIff(tunnopi0): %v", err)
	}
	unknownIPVer := make([]byte, header.VirtioNetHeaderSize+20)
	unknownIPVer[header.VirtioNetHeaderSize] = 0x30
	vUnknown := buffer.NewViewWithData(unknownIPVer)
	defer vUnknown.Release()
	if _, err := noPIDev.Write(vUnknown); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("TUN+NO_PI Write(unknown IP version) = %v, want EINVAL", err)
	}

	// Non-GSO frame larger than MTU (1500) must return EMSGSIZE.
	oversize := make([]byte, 4+12+1501)
	oversize[4+12] = 0x45
	if _, err := writeBytes(oversize); !linuxerr.Equals(linuxerr.EMSGSIZE, err) {
		t.Fatalf("Write(oversized non-GSO) = %v, want EMSGSIZE", err)
	}

	// Verify queued short ReadWithLimit returns EINVAL, and full ReadWithLimit
	// prepends [PI 4B][12 zero vnetHdr bytes][payload].
	enqueueOut := func() {
		outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData([]byte{0x45, 0x00, 0x00, 0x14}),
		})
		outPkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		var pkts stack.PacketBufferList
		pkts.PushBack(outPkt)
		if _, err := s.GetLinkEndpointByName("tunpi0").WritePackets(pkts); err != nil {
			t.Fatalf("WritePackets: %v", err)
		}
	}
	enqueueOut()
	if _, err := d.ReadWithLimit(PacketInfoHeaderSize + 11); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("ReadWithLimit(15 < 16) with queued packet = %v, want EINVAL", err)
	}
	enqueueOut()
	v, err := d.ReadWithLimit(PacketInfoHeaderSize + 12 + 4)
	if err != nil {
		t.Fatalf("ReadWithLimit: %v", err)
	}
	defer v.Release()
	got := v.AsSlice()
	if len(got) != 4+12+4 {
		t.Fatalf("Read len = %d, want 20", len(got))
	}
	if proto := PacketInfoHeader(got[:4]).Protocol(); proto != header.IPv4ProtocolNumber {
		t.Fatalf("Read PI protocol = %#x, want IPv4 (%#x)", proto, header.IPv4ProtocolNumber)
	}
	for i := 4; i < 16; i++ {
		if got[i] != 0 {
			t.Fatalf("Read vnetHdr[%d] = %#x, want 0", i-4, got[i])
		}
	}
	if !bytes.Equal(got[16:], []byte{0x45, 0x00, 0x00, 0x14}) {
		t.Fatalf("Read payload = %x, want 45000014", got[16:])
	}

	// Verify TAP + PI + VnetHdr rejects hdrLen < ETH_HLEN and accepts a valid TAP write.
	var tapDev Device
	defer tapDev.Release(ctx)
	if err := tapDev.SetIff(ctx, s, "tappi0", Flags{TAP: true, NoPacketInfo: false, VnetHdr: true}); err != nil {
		t.Fatalf("SetIff(TAP): %v", err)
	}
	badTapHdrLen := make([]byte, 4+10+header.EthernetMinimumSize+20)
	copy(badTapHdrLen[4:14], encodeTestVnetHdr(10, 0, virtioNetHdrGSONone, 8, 0, 0, 0))
	vBad := buffer.NewViewWithData(badTapHdrLen)
	defer vBad.Release()
	if _, err := tapDev.Write(vBad); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("TAP Write(hdrLen=8 < ETH_HLEN) = %v, want EINVAL", err)
	}

	src := netip.MustParseAddr("10.2.0.2")
	dst := netip.MustParseAddr("10.2.0.1")
	payload := []byte("tap-vnet")
	udp := make([]byte, header.UDPMinimumSize+len(payload))
	header.UDP(udp).Encode(&header.UDPFields{SrcPort: 1234, DstPort: 5678, Length: uint16(len(udp))})
	copy(udp[header.UDPMinimumSize:], payload)
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(udp)))
	binary.BigEndian.PutUint16(udp[6:8], pseudo)
	ip4 := buildTestIPv4Packet(src, dst, header.UDPProtocolNumber, udp)
	validTap := make([]byte, PacketInfoHeaderSize+header.VirtioNetHeaderSize+header.EthernetMinimumSize+len(ip4))
	PacketInfoHeader(validTap[:PacketInfoHeaderSize]).Encode(&PacketInfoFields{Protocol: header.IPv4ProtocolNumber})
	copy(validTap[PacketInfoHeaderSize:], encodeTestVnetHdr(
		header.VirtioNetHeaderSize,
		virtioNetHdrFNeedsCsum,
		virtioNetHdrGSONone,
		uint16(header.EthernetMinimumSize+header.IPv4MinimumSize+header.UDPMinimumSize),
		0,
		uint16(header.EthernetMinimumSize+header.IPv4MinimumSize),
		6,
	))
	ethOff := PacketInfoHeaderSize + header.VirtioNetHeaderSize
	header.Ethernet(validTap[ethOff : ethOff+header.EthernetMinimumSize]).Encode(&header.EthernetFields{
		SrcAddr: "\x02\x00\x00\x00\x00\x01",
		DstAddr: "\x02\x00\x00\x00\x00\x02",
		Type:    header.IPv4ProtocolNumber,
	})
	copy(validTap[ethOff+header.EthernetMinimumSize:], ip4)
	// TAP + PI resolves protocol from the Ethernet header even when pi.proto is 0.
	vGood := buffer.NewViewWithData(validTap)
	defer vGood.Release()
	n, err := tapDev.Write(vGood)
	if err != nil || n != int64(len(validTap)) {
		t.Fatalf("TAP Write(valid) = (%d, %v), want (%d, nil)", n, err, len(validTap))
	}

	zeroPITap := append([]byte(nil), validTap...)
	clear(zeroPITap[:PacketInfoHeaderSize])
	vZeroPI := buffer.NewViewWithData(zeroPITap)
	defer vZeroPI.Release()
	n, err = tapDev.Write(vZeroPI)
	if err != nil || n != int64(len(zeroPITap)) {
		t.Fatalf("TAP Write(zero pi.proto) = (%d, %v), want (%d, nil)", n, err, len(zeroPITap))
	}

	// TAP + PI uses Ethernet EtherType rather than pi.proto: GSO_TCPV4 with
	// pi.proto=IPv4 but EtherType=IPv6 must fail with EINVAL.
	mismatchTap := make([]byte, PacketInfoHeaderSize+header.VirtioNetHeaderSize+header.EthernetMinimumSize+len(validIPv4TCP))
	PacketInfoHeader(mismatchTap[:PacketInfoHeaderSize]).Encode(&PacketInfoFields{Protocol: header.IPv4ProtocolNumber})
	copy(mismatchTap[PacketInfoHeaderSize:], encodeTestVnetHdr(
		header.VirtioNetHeaderSize,
		virtioNetHdrFNeedsCsum,
		virtioNetHdrGSOTCPv4,
		uint16(header.EthernetMinimumSize+header.IPv4MinimumSize+header.TCPMinimumSize),
		1000,
		uint16(header.EthernetMinimumSize+header.IPv4MinimumSize),
		header.TCPChecksumOffset,
	))
	header.Ethernet(mismatchTap[ethOff : ethOff+header.EthernetMinimumSize]).Encode(&header.EthernetFields{
		SrcAddr: "\x02\x00\x00\x00\x00\x01",
		DstAddr: "\x02\x00\x00\x00\x00\x02",
		Type:    header.IPv6ProtocolNumber,
	})
	copy(mismatchTap[ethOff+header.EthernetMinimumSize:], validIPv4TCP)
	vMismatch := buffer.NewViewWithData(mismatchTap)
	defer vMismatch.Release()
	if _, err := tapDev.Write(vMismatch); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("TAP Write(pi.proto=IPv4, EtherType=IPv6, GSO_TCPV4) = %v, want EINVAL", err)
	}
}

func TestVnetStateSaveRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newTestStack(t)
	var src Device
	defer src.Release(ctx)

	if err := src.SetIff(ctx, s, "tunsave0", Flags{TUN: true, NoPacketInfo: true, VnetHdr: true}); err != nil {
		t.Fatalf("SetIff: %v", err)
	}
	if err := src.SetVnetHdrSize(20); err != nil {
		t.Fatalf("SetVnetHdrSize(20): %v", err)
	}

	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &src); err != nil {
		t.Fatalf("state.Save: %v", err)
	}

	var dst Device
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &dst); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	defer dst.Release(ctx)

	if !dst.Flags().VnetHdr {
		t.Fatal("restored Flags.VnetHdr = false, want true")
	}
	if sz, err := dst.VnetHdrSize(); err != nil || sz != 20 {
		t.Fatalf("restored VnetHdrSize = (%d, %v), want (20, nil)", sz, err)
	}

	// Verify restored ReadWithLimit enforces 20-byte minimum and prepends 20 zero bytes.
	dst.mu.RLock()
	restoredEP := dst.endpoint
	dst.mu.RUnlock()
	enqueueRestored := func() {
		outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData([]byte{0x45, 0x00, 0x00, 0x14}),
		})
		outPkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		var pkts stack.PacketBufferList
		pkts.PushBack(outPkt)
		if _, err := restoredEP.WritePackets(pkts); err != nil {
			t.Fatalf("restored WritePackets: %v", err)
		}
	}
	enqueueRestored()
	if _, err := dst.ReadWithLimit(19); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("restored ReadWithLimit(19 < 20) = %v, want EINVAL", err)
	}
	enqueueRestored()
	v, err := dst.ReadWithLimit(24)
	if err != nil {
		t.Fatalf("restored ReadWithLimit: %v", err)
	}
	defer v.Release()
	want := append(make([]byte, 20), 0x45, 0x00, 0x00, 0x14)
	if got := v.AsSlice(); !bytes.Equal(got, want) {
		t.Fatalf("restored Read = %x (len %d), want %x", got, len(got), want)
	}
}
