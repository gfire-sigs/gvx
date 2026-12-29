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
	"encoding/binary"
	"io"
	"net/netip"
	"slices"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// This file implements virtio-net header framing, partial checksum completion,
// and TCP GSO segmentation in software for /dev/net/tun IFF_VNET_HDR.

const (
	// maxVnetHdrSize caps TUNSETVNETHDRSZ to prevent unbounded per-read
	// allocations while accommodating standard virtio_net_hdr extensions
	// (10, 12, and 20 bytes).
	maxVnetHdrSize = 4096

	// maxGSOSegments caps TCP GSO segmentation in software so a 1-byte
	// gso_size cannot amplify one 64 KiB write into 65535 packets.
	maxGSOSegments = 512

	// maxGSOIPv6Len is the maximum length of an IPv6 GSO super-packet
	// (40-byte header plus 65535-byte payload).
	maxGSOIPv6Len = maxMTU + header.IPv6MinimumSize

	// maxGSOIPv6ExtHdrLen bounds total bytes of IPv6 extension headers copied
	// into each GSO segment.
	maxGSOIPv6ExtHdrLen = 512

	// maxGSOOutputBytes caps total bytes emitted by one GSO write to limit
	// header amplification.
	maxGSOOutputBytes = 2 * maxGSOIPv6Len

	// IPv6 Hop-by-Hop option types (RFC 8200, RFC 2675).
	ipv6OptPad1         = 0x00
	ipv6OptJumboPayload = 0xc2

	// tunPktStrip matches TUN_PKT_STRIP in include/uapi/linux/if_tun.h.
	tunPktStrip = 0x0001

	// virtio_net_hdr flags and GSO types from uapi/linux/virtio_net.h.
	virtioNetHdrFNeedsCsum = 0x01
	virtioNetHdrGSONone    = 0x00
	virtioNetHdrGSOTCPv4   = 0x01
	virtioNetHdrGSOTCPv6   = 0x04
	virtioNetHdrGSOECN     = 0x80
)

// parseVirtioNetHdr decodes the 10-byte virtio_net_hdr in little-endian byte
// order. pkg/tcpip/header.VirtioNetHeader getters use BigEndian and cannot be
// used directly for wire decoding.
func parseVirtioNetHdr(b []byte) header.VirtioNetHeaderFields {
	return header.VirtioNetHeaderFields{
		Flags:      b[0],
		GSOType:    b[1],
		HdrLen:     binary.LittleEndian.Uint16(b[2:4]),
		GSOSize:    binary.LittleEndian.Uint16(b[4:6]),
		CSumStart:  binary.LittleEndian.Uint16(b[6:8]),
		CSumOffset: binary.LittleEndian.Uint16(b[8:10]),
	}
}

// Attached reports whether d is attached to an active network interface queue.
//
// +checklocksexclude:d.mu
func (d *Device) Attached() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.endpoint != nil && !d.endpoint.isClosed()
}

func (e *tunEndpoint) effectiveVnetHdrSize() int32 {
	sz := e.vnetHdrSize.Load()
	if sz < header.VirtioNetHeaderSize {
		return header.VirtioNetHeaderSize
	}
	return sz
}

// VnetHdrSize returns the configured virtio_net_hdr length in bytes.
//
// +checklocksexclude:d.mu
func (d *Device) VnetHdrSize() (int32, error) {
	d.mu.RLock()
	endpoint := d.endpoint
	d.mu.RUnlock()
	if endpoint == nil || endpoint.isClosed() {
		return 0, linuxerr.EBADFD
	}
	return endpoint.effectiveVnetHdrSize(), nil
}

// SetVnetHdrSize updates the virtio_net_hdr length for TUNSETVNETHDRSZ.
//
// +checklocksexclude:d.mu
func (d *Device) SetVnetHdrSize(sz int32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.endpoint == nil || d.endpoint.isClosed() {
		return linuxerr.EBADFD
	}
	if sz < header.VirtioNetHeaderSize || sz > maxVnetHdrSize {
		return linuxerr.EINVAL
	}
	d.endpoint.vnetHdrSize.Store(sz)
	return nil
}

// readToWriter copies one outgoing packet to dst of the given size, enforcing
// configured packet-info and virtio_net_hdr framing headers, setting
// TUN_PKT_STRIP on truncated reads with packet info, and returning EFAULT on
// partial header copies.
//
// +checklocksexclude:d.mu
func (d *Device) readToWriter(dst io.Writer, size int64) (int64, error) {
	d.mu.RLock()
	endpoint := d.endpoint
	noPacketInfo := d.flags.NoPacketInfo
	vnetHdr := d.flags.VnetHdr
	d.mu.RUnlock()
	if endpoint == nil || endpoint.isClosed() {
		return 0, linuxerr.EBADFD
	}
	if size < 0 {
		return 0, linuxerr.EINVAL
	}
	if size == 0 {
		return 0, nil
	}
	pkt := endpoint.Read()
	if pkt == nil {
		if endpoint.isClosed() {
			return 0, linuxerr.EBADFD
		}
		return 0, linuxerr.ErrWouldBlock
	}
	vnetHdrSize := 0
	if vnetHdr {
		vnetHdrSize = int(endpoint.effectiveVnetHdrSize())
	}
	var minRead int64
	if !noPacketInfo {
		minRead += PacketInfoHeaderSize
	}
	if vnetHdr {
		minRead += int64(vnetHdrSize)
	}
	if size < minRead {
		pkt.DecRef()
		return 0, linuxerr.EINVAL
	}
	var data buffer.Buffer
	if vnetHdr {
		data = encodePktVnet(pkt, noPacketInfo, vnetHdrSize, size)
	} else {
		data = encodePkt(pkt, noPacketInfo, size)
	}
	pkt.DecRef()
	defer data.Release()

	n, err := data.ReadToWriter(dst, size)
	// The framing header (packet info and/or virtio_net_hdr) must be copied in
	// full. A short copy after the header can still report bytes transferred.
	if minRead > 0 && n < minRead {
		return 0, linuxerr.EFAULT
	}
	return n, err
}

// vnetMaxWriteSize adjusts the base MaxWriteSize (mtu + optional PI + optional
// Ethernet header) for IFF_VNET_HDR, adding the virtio_net_hdr length and GSO
// super-packet headroom up to maxGSOIPv6Len.
func vnetMaxWriteSize(endpoint *tunEndpoint, mtu uint32, baseSize int64) int64 {
	size := baseSize + int64(endpoint.effectiveVnetHdrSize())
	if int64(mtu) < maxGSOIPv6Len {
		size += maxGSOIPv6Len - int64(mtu)
	}
	return size
}

// validatePartialChecksum validates VIRTIO_NET_HDR_F_NEEDS_CSUM bounds against
// frame and ethLen without uint16 wraparound.
func validatePartialChecksum(frame []byte, ethLen int, csumStart, csumOffset uint16) error {
	start := int(csumStart)
	pos := start + int(csumOffset)
	if start < ethLen || start >= len(frame) || pos+checksum.Size > len(frame) {
		return linuxerr.EINVAL
	}
	return nil
}

// completePartialChecksum completes a VIRTIO_NET_HDR_F_NEEDS_CSUM transport
// checksum in place, matching Linux skb_checksum_help().
func completePartialChecksum(frame []byte, ethLen int, csumStart, csumOffset uint16) error {
	if err := validatePartialChecksum(frame, ethLen, csumStart, csumOffset); err != nil {
		return err
	}
	start := int(csumStart)
	pos := start + int(csumOffset)
	// The checksum field already holds the uninverted pseudo-header sum;
	// summing frame[start:] matches Linux skb_checksum_help().
	csum := ^checksum.Checksum(frame[start:], 0)
	if csum == 0 {
		// Map 0 to 0xffff (CSUM_MANGLED_0), which is required for UDP and
		// equivalent in one's-complement arithmetic for TCP.
		csum = 0xffff
	}
	checksum.Put(frame[pos:], csum)
	return nil
}

// parseIPv6TCPHeader walks standard IPv6 extension headers from l3 and returns
// the TCP header offset and packet end offset within l3.
func parseIPv6TCPHeader(l3 []byte) (ipHdrLen, l3End int, err error) {
	if len(l3) < header.IPv6MinimumSize || header.IPVersion(l3) != header.IPv6Version {
		return 0, 0, linuxerr.EINVAL
	}
	ip6 := header.IPv6(l3)
	payloadLen := int(ip6.PayloadLength())
	if payloadLen == 0 {
		// GSO super-packets may leave PayloadLength zero to signal full buffer.
		l3End = len(l3)
	} else {
		l3End = header.IPv6MinimumSize + payloadLen
		if l3End > len(l3) {
			return 0, 0, linuxerr.EINVAL
		}
	}
	nextHdr := ip6.NextHeader()
	off := header.IPv6MinimumSize
	// Bound extension header hops to avoid pathological chains.
	for range 8 {
		if nextHdr == uint8(header.TCPProtocolNumber) {
			return off, l3End, nil
		}
		if off+2 > l3End {
			return 0, 0, linuxerr.EINVAL
		}
		extLen := (int(l3[off+1]) + 1) * 8
		if off+extLen > l3End || (off+extLen)-header.IPv6MinimumSize > maxGSOIPv6ExtHdrLen {
			return 0, 0, linuxerr.EINVAL
		}
		switch nextHdr {
		case uint8(header.IPv6HopByHopOptionsExtHdrIdentifier):
			if off != header.IPv6MinimumSize {
				return 0, 0, linuxerr.EINVAL
			}
			// Reject malformed TLV options and RFC 2675 Jumbo Payload (0xC2),
			// which cannot coexist with a non-zero segment PayloadLength.
			for pos := off + 2; pos < off+extLen; {
				optType := l3[pos]
				if optType == ipv6OptPad1 {
					pos++
					continue
				}
				if optType == ipv6OptJumboPayload || pos+1 >= off+extLen {
					return 0, 0, linuxerr.EINVAL
				}
				optLen := int(l3[pos+1])
				if pos+2+optLen > off+extLen {
					return 0, 0, linuxerr.EINVAL
				}
				pos += 2 + optLen
			}
		case uint8(header.IPv6RoutingExtHdrIdentifier):
			// SegmentsLeft != 0 changes the pseudo-header destination address.
			if off+4 > l3End || l3[off+3] != 0 {
				return 0, 0, linuxerr.EINVAL
			}
		case uint8(header.IPv6DestinationOptionsExtHdrIdentifier):
		default:
			return 0, 0, linuxerr.EINVAL
		}
		nextHdr = l3[off]
		off += extLen
	}
	return 0, 0, linuxerr.EINVAL
}

// segmentTCPGSO splits a GSO_TCPV4 or GSO_TCPV6 frame into TCP segments with
// updated IP and TCP headers and checksums. emit must not retain the slice.
func segmentTCPGSO(frame []byte, ethLen int, hdr header.VirtioNetHeaderFields, emit func([]byte)) error {
	isV6 := (hdr.GSOType &^ virtioNetHdrGSOECN) == virtioNetHdrGSOTCPv6
	gsoSize := int(hdr.GSOSize)
	if gsoSize == 0 {
		return linuxerr.EINVAL
	}

	l3 := frame[ethLen:]
	var (
		ipHdrLen int
		l3End    int
		srcAddr  netip.Addr
		dstAddr  netip.Addr
	)
	if !isV6 {
		if len(l3) < header.IPv4MinimumSize || header.IPVersion(l3) != header.IPv4Version {
			return linuxerr.EINVAL
		}
		ip4 := header.IPv4(l3)
		ipHdrLen = int(ip4.HeaderLength())
		if ipHdrLen < header.IPv4MinimumSize || ipHdrLen > len(l3) {
			return linuxerr.EINVAL
		}
		if ip4.More() || ip4.FragmentOffset() != 0 {
			return linuxerr.EINVAL
		}
		if ip4.Protocol() != uint8(header.TCPProtocolNumber) {
			return linuxerr.EINVAL
		}
		totalLen := int(ip4.TotalLength())
		if totalLen == 0 {
			// GSO super-packets may leave TotalLength zero to signal full buffer.
			l3End = len(l3)
		} else {
			if totalLen < ipHdrLen || totalLen > len(l3) {
				return linuxerr.EINVAL
			}
			l3End = totalLen
		}
		srcAddr = ip4.SourceAddress()
		dstAddr = ip4.DestinationAddress()
	} else {
		var err error
		ipHdrLen, l3End, err = parseIPv6TCPHeader(l3)
		if err != nil {
			return err
		}
		ip6 := header.IPv6(l3)
		srcAddr = ip6.SourceAddress()
		dstAddr = ip6.DestinationAddress()
	}

	frameEnd := ethLen + l3End
	tcpOff := ethLen + ipHdrLen
	if tcpOff+header.TCPMinimumSize > frameEnd {
		return linuxerr.EINVAL
	}
	inTCP := header.TCP(frame[tcpOff:frameEnd])
	tcpHdrLen := int(inTCP.DataOffset())
	if tcpHdrLen < header.TCPMinimumSize || tcpHdrLen > header.TCPHeaderMaximumSize || tcpOff+tcpHdrLen > frameEnd {
		return linuxerr.EINVAL
	}

	dataStart := tcpOff + tcpHdrLen
	payloadLen := frameEnd - dataStart
	numSegs := 1
	if payloadLen > 0 {
		numSegs = (payloadLen + gsoSize - 1) / gsoSize
	}
	if numSegs > maxGSOSegments {
		return linuxerr.EINVAL
	}
	if int64(numSegs)*int64(dataStart)+int64(payloadLen) > maxGSOOutputBytes {
		return linuxerr.EINVAL
	}
	maxSegPayload := min(gsoSize, payloadLen)
	if !isV6 && ipHdrLen+tcpHdrLen+maxSegPayload > maxMTU {
		return linuxerr.EMSGSIZE
	}
	if isV6 && (ipHdrLen-header.IPv6MinimumSize)+tcpHdrLen+maxSegPayload > maxMTU {
		return linuxerr.EMSGSIZE
	}

	firstSeq := inTCP.SequenceNumber()
	var firstIPv4ID uint16
	if !isV6 {
		firstIPv4ID = header.IPv4(l3).ID()
	}

	segBuf := make([]byte, dataStart+maxSegPayload)
	copy(segBuf, frame[:dataStart])
	origFlags := inTCP.Flags()
	for i := range numSegs {
		segStart := dataStart + i*gsoSize
		segEnd := min(segStart+gsoSize, frameEnd)
		segPayloadLen := segEnd - segStart
		seg := segBuf[:dataStart+segPayloadLen]
		copy(seg[dataStart:], frame[segStart:segEnd])

		if !isV6 {
			ip4 := header.IPv4(seg[ethLen:])
			ip4.SetTotalLength(uint16(ipHdrLen + tcpHdrLen + segPayloadLen))
			ip4.SetID(firstIPv4ID + uint16(i))
			ip4.SetChecksum(0)
			ip4.SetChecksum(^ip4.CalculateChecksum())
		} else {
			ip6 := header.IPv6(seg[ethLen:])
			extLen := ipHdrLen - header.IPv6MinimumSize
			ip6.SetPayloadLength(uint16(extLen + tcpHdrLen + segPayloadLen))
		}

		tcp := header.TCP(seg[tcpOff:])
		tcp.SetSequenceNumber(firstSeq + uint32(i)*uint32(gsoSize))
		flags := origFlags
		if i < numSegs-1 {
			flags &^= header.TCPFlagFin | header.TCPFlagPsh
		}
		if i > 0 {
			// Per RFC 3168 and Linux tcp_gso_segment(), keep CWR on the first
			// segment only.
			flags &^= header.TCPFlagCwr
		}
		tcp.SetFlags(uint8(flags))
		tcp.SetChecksum(0)
		tcpLen := uint16(tcpHdrLen + segPayloadLen)
		pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, srcAddr, dstAddr, tcpLen)
		tcp.SetChecksum(^checksum.Checksum(seg[tcpOff:], pseudo))

		emit(seg)
	}
	return nil
}

// checkVnetFrame validates the virtio_net_hdr of a frame and the length of the
// frame. A frame without GSO holds at most mtu bytes after ethLen.
func checkVnetFrame(hdr header.VirtioNetHeaderFields, frame []byte, ethLen, mtu int) error {
	baseGSO := hdr.GSOType &^ virtioNetHdrGSOECN
	gsoECN := hdr.GSOType&virtioNetHdrGSOECN != 0
	switch baseGSO {
	case virtioNetHdrGSONone:
		if gsoECN {
			return linuxerr.EINVAL
		}
	case virtioNetHdrGSOTCPv4, virtioNetHdrGSOTCPv6:
		if hdr.GSOSize == 0 {
			return linuxerr.EINVAL
		}
	default:
		return linuxerr.EINVAL
	}

	if int(hdr.HdrLen) > len(frame) || (ethLen > 0 && hdr.HdrLen != 0 && int(hdr.HdrLen) < ethLen) {
		return linuxerr.EINVAL
	}
	l3Len := len(frame) - ethLen
	if l3Len == 0 {
		return linuxerr.EINVAL
	}

	switch baseGSO {
	case virtioNetHdrGSONone:
		if l3Len > mtu {
			return linuxerr.EMSGSIZE
		}
	case virtioNetHdrGSOTCPv4:
		if l3Len > maxMTU {
			return linuxerr.EMSGSIZE
		}
	case virtioNetHdrGSOTCPv6:
		if l3Len > maxGSOIPv6Len {
			return linuxerr.EMSGSIZE
		}
	}

	if hdr.Flags&virtioNetHdrFNeedsCsum != 0 {
		if err := validatePartialChecksum(frame, ethLen, hdr.CSumStart, hdr.CSumOffset); err != nil {
			return err
		}
	}
	return nil
}

// emitVnetFrame calls emit for each packet that a checked frame stands for,
// with complete checksums. emit must not retain the slice.
func emitVnetFrame(hdr header.VirtioNetHeaderFields, frame []byte, ethLen int, protocol tcpip.NetworkProtocolNumber, emit func([]byte)) error {
	baseGSO := hdr.GSOType &^ virtioNetHdrGSOECN
	if baseGSO != virtioNetHdrGSONone {
		wantProto := header.IPv4ProtocolNumber
		if baseGSO == virtioNetHdrGSOTCPv6 {
			wantProto = header.IPv6ProtocolNumber
		}
		if protocol != wantProto {
			return linuxerr.EINVAL
		}
		if hdr.Flags&virtioNetHdrFNeedsCsum != 0 && hdr.CSumOffset != header.TCPChecksumOffset {
			return linuxerr.EINVAL
		}
		if err := segmentTCPGSO(frame, ethLen, hdr, emit); err != nil {
			return err
		}
		return nil
	}

	if hdr.Flags&virtioNetHdrFNeedsCsum != 0 {
		frame = slices.Clone(frame)
		if err := completePartialChecksum(frame, ethLen, hdr.CSumStart, hdr.CSumOffset); err != nil {
			return err
		}
	}
	emit(frame)
	return nil
}

// MaxVnetFrameSize is the maximum length of a virtio_net_hdr and its Ethernet
// frame.
const MaxVnetFrameSize = header.VirtioNetHeaderSize + header.EthernetMinimumSize + maxGSOIPv6Len

// SplitVnetFrame calls emit for each Ethernet frame that raw stands for. raw
// is a virtio_net_hdr of 10 bytes and an Ethernet frame, as a packet socket
// with PACKET_VNET_HDR sends it. emit must not retain the slice.
func SplitVnetFrame(raw []byte, emit func([]byte)) error {
	if len(raw) < header.VirtioNetHeaderSize+header.EthernetMinimumSize {
		return linuxerr.EINVAL
	}
	hdr := parseVirtioNetHdr(raw)
	frame := raw[header.VirtioNetHeaderSize:]
	if err := checkVnetFrame(hdr, frame, header.EthernetMinimumSize, maxMTU); err != nil {
		return err
	}
	return emitVnetFrame(hdr, frame, header.EthernetMinimumSize, header.Ethernet(frame).Type(), emit)
}

// writeVnet validates and injects an inbound write(2) payload when
// IFF_VNET_HDR is enabled.
func writeVnet(endpoint *tunEndpoint, flags Flags, data buffer.Buffer) (int64, error) {
	vnetHdrSize := int(endpoint.effectiveVnetHdrSize())
	var raw []byte
	if vl := data.AsViewList(); vl.Front() != nil && vl.Front() == vl.Back() {
		raw = vl.Front().AsSlice()
	} else {
		raw = data.Flatten()
	}
	origLen := int64(len(raw))

	var pktInfoHdr PacketInfoHeader
	if !flags.NoPacketInfo {
		if len(raw) < PacketInfoHeaderSize {
			return 0, linuxerr.EINVAL
		}
		pktInfoHdr = PacketInfoHeader(raw[:PacketInfoHeaderSize])
		raw = raw[PacketInfoHeaderSize:]
	}

	if len(raw) < vnetHdrSize {
		return 0, linuxerr.EINVAL
	}
	hdr := parseVirtioNetHdr(raw[:header.VirtioNetHeaderSize])
	frame := raw[vnetHdrSize:]

	ethLen := 0
	if flags.TAP {
		if len(frame) < header.EthernetMinimumSize {
			return 0, linuxerr.EINVAL
		}
		ethLen = header.EthernetMinimumSize
	}
	if err := checkVnetFrame(hdr, frame, ethLen, int(endpoint.MTU())); err != nil {
		return 0, err
	}

	var protocol tcpip.NetworkProtocolNumber
	switch {
	case flags.TAP:
		protocol = header.Ethernet(frame[:ethLen]).Type()
	case pktInfoHdr != nil:
		protocol = pktInfoHdr.Protocol()
	case flags.TUN:
		switch header.IPVersion(frame) {
		case header.IPv4Version:
			protocol = header.IPv4ProtocolNumber
		case header.IPv6Version:
			protocol = header.IPv6ProtocolNumber
		default:
			return 0, linuxerr.EINVAL
		}
	}

	inject := func(rawFrame []byte) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: ethLen,
			Payload:            buffer.MakeWithData(rawFrame[ethLen:]),
		})
		defer pkt.DecRef()
		if ethLen > 0 {
			copy(pkt.LinkHeader().Push(ethLen), rawFrame[:ethLen])
		}
		endpoint.InjectInbound(protocol, pkt)
	}

	if err := emitVnetFrame(hdr, frame, ethLen, protocol, inject); err != nil {
		return 0, err
	}
	return origLen, nil
}

// encodePktVnet prepends optional PacketInfoHeader and a zeroed virtio_net_hdr
// of vnetHdrSize bytes to an outbound packet, setting TUN_PKT_STRIP when size
// truncates the packet with packet info enabled.
func encodePktVnet(pkt *stack.PacketBuffer, noPacketInfo bool, vnetHdrSize int, size int64) buffer.Buffer {
	data := pkt.ToBuffer()
	piSize := 0
	if !noPacketInfo {
		piSize = PacketInfoHeaderSize
	}
	prefix := piSize + vnetHdrSize
	view := buffer.NewViewSize(prefix)
	buf := view.AsSlice()
	clear(buf)
	if !noPacketInfo {
		fields := PacketInfoFields{Protocol: pkt.NetworkProtocolNumber}
		if size < int64(prefix)+data.Size() {
			fields.Flags = tunPktStrip
		}
		PacketInfoHeader(buf[:PacketInfoHeaderSize]).Encode(&fields)
	}
	data.Prepend(view)
	return data
}

// encodePkt encodes packet for fd side, setting TUN_PKT_STRIP when size
// truncates the packet with packet info enabled.
func encodePkt(pkt *stack.PacketBuffer, noPacketInfo bool, size int64) buffer.Buffer {
	data := pkt.ToBuffer()
	if !noPacketInfo {
		fields := PacketInfoFields{Protocol: pkt.NetworkProtocolNumber}
		if size < PacketInfoHeaderSize+data.Size() {
			fields.Flags = tunPktStrip
		}
		view := buffer.NewViewSize(PacketInfoHeaderSize)
		PacketInfoHeader(view.AsSlice()).Encode(&fields)
		data.Prepend(view)
	}
	return data
}
