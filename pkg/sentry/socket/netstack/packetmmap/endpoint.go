// Copyright 2025 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package packetmmap contains the packet mmap implementation for netstack.
//
// See https://docs.kernel.org/networking/packet_mmap.html for a full
// description of the PACKET_MMAP interface.
package packetmmap

import (
	"fmt"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

var _ stack.PacketMMapEndpoint = (*Endpoint)(nil)
var _ memmap.Mappable = (*Endpoint)(nil)

// ringBufferMode is the mode of a packet ring buffer.
type ringBufferMode uint

const (
	rxRingBuffer ringBufferMode = 1 << iota
	txRingBuffer
)

// Endpoint is a memmap.Mappable implementation for stack.PacketMMapEndpoint. It
// implements the PACKET_MMAP interface as described in
// https://docs.kernel.org/networking/packet_mmap.html.
//
// +stateify savable
type Endpoint struct {
	memmap.MappableNoHugepages

	// mu protects specific fields within ringBuffer in addition to those marked
	// with checklocks annotations in Endpoint. See the ringBuffer type for more
	// details. The lock order for the ring buffers is:
	//
	//	mu
	//	  rxRingBuffer.dataMu
	//	  txRingBuffer.dataMu
	mu           sync.Mutex `state:"nosave"`
	rxRingBuffer ringBuffer
	txRingBuffer ringBuffer

	// +checklocks:mu
	mappedBytes uint64
	// +checklocks:mu
	closing bool
	// +checklocks:mu
	mode ringBufferMode
	// +checklocks:mu
	cooked bool
	// +checklocks:mu
	stack *stack.Stack

	packetEP  stack.MappablePacketEndpoint
	reserve   uint32
	version   int
	headerLen uint32

	received atomicbitops.Uint32
	dropped  atomicbitops.Uint32

	wq *waiter.Queue
}

// Init initializes the endpoint. It is called when the endpoint is created
// during setsockopt(PACKET_(RX|TX)_RING) with the options retrieved from its
// corresponding packet socket.
func (m *Endpoint) Init(ctx context.Context, opts stack.PacketMMapOpts) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.mappedBytes != 0 {
		return linuxerr.EINVAL
	}

	m.stack = opts.Stack
	m.wq = opts.Wq
	m.cooked = opts.Cooked
	m.packetEP = opts.PacketEndpoint
	m.version = opts.Version
	m.reserve = opts.Reserve

	switch m.version {
	case linux.TPACKET_V1:
		m.headerLen = linux.TPACKET_HDRLEN
	case linux.TPACKET_V2:
		m.headerLen = linux.TPACKET2_HDRLEN
	default:
		panic(fmt.Sprintf("invalid version %d supplied to InitPacketMMap", m.version))
	}

	if opts.Req.TpBlockNr != 0 {
		if opts.Req.TpBlockSize <= 0 {
			return linuxerr.EINVAL
		}
		if opts.Req.TpBlockSize%uint32(hostarch.PageSize) != 0 {
			return linuxerr.EINVAL
		}
		if opts.Req.TpFrameSize < m.headerLen+m.reserve {
			return linuxerr.EINVAL
		}
		if opts.Req.TpFrameSize&(linux.TPACKET_ALIGNMENT-1) != 0 {
			return linuxerr.EINVAL
		}
		framesPerBlock := opts.Req.TpBlockSize / opts.Req.TpFrameSize
		if framesPerBlock == 0 {
			return linuxerr.EINVAL
		}
		if framesPerBlock > ^uint32(0)/opts.Req.TpFrameSize {
			return linuxerr.EINVAL
		}
		if framesPerBlock*opts.Req.TpBlockNr != opts.Req.TpFrameNr {
			return linuxerr.EINVAL
		}
	} else if opts.Req.TpFrameNr != 0 {
		return linuxerr.EINVAL
	}

	if opts.IsRx {
		if err := m.rxRingBuffer.init(ctx, opts.Req); err != nil {
			return err
		}
		m.mode |= rxRingBuffer
	} else {
		if err := m.txRingBuffer.init(ctx, opts.Req); err != nil {
			return err
		}
		m.mode |= txRingBuffer
	}
	return nil
}

// TryMarkClosing marks the endpoint as closing if it has no active mappings.
func (m *Endpoint) TryMarkClosing() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mappedBytes != 0 {
		return false
	}
	m.closing = true
	return true
}

// Close implements stack.PacketMMapEndpoint.Close.
func (m *Endpoint) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mode&rxRingBuffer != 0 {
		m.rxRingBuffer.destroy()
	}
	if m.mode&txRingBuffer != 0 {
		m.txRingBuffer.destroy()
	}
	m.mode = 0
	m.closing = true
}

// Readiness implements stack.PacketMmapEndpoint.Readiness.
func (m *Endpoint) Readiness(mask waiter.EventMask) waiter.EventMask {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := waiter.WritableEvents & mask
	if m.mode&rxRingBuffer != 0 {
		st, err := m.rxRingBuffer.prevFrameStatus()
		if err != nil {
			return result
		}
		if st != linux.TP_STATUS_KERNEL {
			result |= waiter.ReadableEvents
		}
	}
	return result
}

// HandlePacket implements stack.PacketMMapEndpoint.HandlePacket.
func (m *Endpoint) HandlePacket(nicID tcpip.NICID, netProto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) bool {
	const minMacLen = 16
	var (
		status                           = uint32(linux.TP_STATUS_USER)
		macOffset, netOffset, dataLength uint32
		clone                            *stack.PacketBuffer
	)

	m.mu.Lock()
	// Fall back to the regular receive queue if no RX ring is attached.
	if m.mode&rxRingBuffer == 0 {
		m.mu.Unlock()
		return false
	}
	cooked := m.cooked
	stats := m.stack.Stats()
	hdrLen := m.headerLen
	reserve := m.reserve
	if !m.rxRingBuffer.hasRoom() {
		m.mu.Unlock()
		stats.DroppedPackets.Increment()
		m.dropped.Add(1)
		return true
	}
	m.mu.Unlock()

	if pkt.GSOOptions.Type != stack.GSONone && pkt.GSOOptions.NeedsCsum {
		status |= linux.TP_STATUS_CSUM_NOT_READY
	}
	if pkt.GSOOptions.Type == stack.GSOTCPv4 || pkt.GSOOptions.Type == stack.GSOTCPv6 {
		status |= linux.TP_STATUS_GSO_TCP
	}

	pktBuf := pkt.ToBuffer()
	if cooked {
		pktBuf.TrimFront(int64(len(pkt.LinkHeader().Slice()) + len(pkt.VirtioNetHeader().Slice())))
		// Cooked packet endpoints don't include the link-headers in received
		// packets.
		netOffset = linux.TPacketAlign(hdrLen+minMacLen) + reserve
		macOffset = netOffset
	} else {
		virtioNetHdrLen := uint32(len(pkt.VirtioNetHeader().Slice()))
		macLen := uint32(len(pkt.LinkHeader().Slice())) + virtioNetHdrLen
		netOffset = linux.TPacketAlign(hdrLen+macLen) + reserve
		if macLen < minMacLen {
			netOffset = linux.TPacketAlign(hdrLen+minMacLen) + reserve
		}
		if virtioNetHdrLen > 0 {
			netOffset += virtioNetHdrLen
		}
		macOffset = netOffset - macLen
	}
	if netOffset > uint32(^uint16(0)) {
		stats.DroppedPackets.Increment()
		m.dropped.Add(1)
		return true
	}
	dataLength = uint32(pktBuf.Size())

	// If the packet is too large to fit in the ring buffer, copy it to the
	// receive queue.
	if macOffset+dataLength > m.rxRingBuffer.FrameSize() {
		clone = pkt.Clone()
		defer clone.DecRef()
		dataLength = m.rxRingBuffer.FrameSize() - macOffset
		if int(dataLength) < 0 {
			dataLength = 0
		}
	}

	m.mu.Lock()
	tpStatus, err := m.rxRingBuffer.currFrameStatus()
	if err != nil || tpStatus != linux.TP_STATUS_KERNEL {
		m.mu.Unlock()
		stats.DroppedPackets.Increment()
		m.dropped.Add(1)
		return true
	}

	slot, ok := m.rxRingBuffer.testAndMarkHead()
	if !ok {
		m.mu.Unlock()
		stats.DroppedPackets.Increment()
		m.dropped.Add(1)
		return true
	}
	m.rxRingBuffer.incHead()

	if clone != nil {
		status |= linux.TP_STATUS_COPY
		m.packetEP.HandlePacketMMapCopy(nicID, netProto, clone)
	}
	t := m.stack.Clock().Now()
	st := m.stack
	version := m.version
	m.mu.Unlock()

	// Unlock around writing to the internal mappings to allow other threads to
	// write to the ring buffer.
	hdrView := buffer.NewViewSize(int(macOffset))
	m.marshalFrameHeader(version, t, pktBuf, macOffset, netOffset, dataLength, hdrView)
	pktBuf.Truncate(int64(dataLength))
	m.marshalSockAddr(st, version, pkt, netProto, nicID, hdrView)

	if err := m.rxRingBuffer.writeFrame(slot, hdrView, pktBuf); err != nil {
		stats.DroppedPackets.Increment()
		m.dropped.Add(1)
		return true
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.rxRingBuffer.writeStatus(slot, status); err != nil {
		stats.DroppedPackets.Increment()
		m.dropped.Add(1)
		return true
	}
	m.received.Add(1)
	m.wq.Notify(waiter.ReadableEvents)
	return true
}

// Translate implements memmap.Mappable.Translate.
func (m *Endpoint) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	translationSize := 0
	if m.mode&rxRingBuffer != 0 {
		translationSize++
	}
	if m.mode&txRingBuffer != 0 {
		translationSize++
	}

	ts := make([]memmap.Translation, 0, translationSize)
	var err error

	if m.mode&rxRingBuffer != 0 {
		ts, err = m.rxRingBuffer.AppendTranslation(ctx, required, optional, at, ts)
	}
	if m.mode&txRingBuffer != 0 {
		// Translate went outside the bounds of the RX ring buffer, which is valid
		// if there is also a TX ring buffer.
		if err != nil {
			if len(ts) > 0 {
				required.Start = ts[len(ts)-1].Source.End
				optional.Start = ts[len(ts)-1].Source.End
			}
		}
		ts, err = m.txRingBuffer.AppendTranslation(ctx, required, optional, at, ts)
	}
	return ts, err
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (m *Endpoint) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if opts.Offset != 0 {
		return linuxerr.EINVAL
	}
	var size uint64
	if m.mode&rxRingBuffer != 0 {
		size += m.rxRingBuffer.bufferSize()
	}
	if m.mode&txRingBuffer != 0 {
		size += m.txRingBuffer.bufferSize()
	}
	if size != opts.Length {
		return linuxerr.EINVAL
	}
	return nil
}

// AddMapping implements memmap.Mappable.AddMapping.
func (m *Endpoint) AddMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, _ uint64, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Reject mappings if tearing down.
	if m.mode == 0 || m.closing {
		return linuxerr.EINVAL
	}
	m.mappedBytes += uint64(ar.Length())
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (m *Endpoint) RemoveMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, _ uint64, _ bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mappedBytes -= uint64(ar.Length())
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (m *Endpoint) CopyMapping(ctx context.Context, ms memmap.MappingSpace, _, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return m.AddMapping(ctx, ms, dstAR, offset, writable)
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (*Endpoint) InvalidateUnsavable(context.Context) error {
	return nil
}

// Mapped returns whether the endpoint has active mappings.
func (m *Endpoint) Mapped() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mappedBytes != 0
}

// Stats implements stack.PacketMMapEndpoint.Stats.
func (m *Endpoint) Stats() tcpip.TpacketStats {
	rcv := m.received.Swap(0)
	drop := m.dropped.Swap(0)
	return tcpip.TpacketStats{
		Packets: uint32(rcv + drop),
		Dropped: uint32(drop),
	}
}

func toLinuxPacketType(pktType tcpip.PacketType) uint8 {
	switch pktType {
	case tcpip.PacketHost:
		return linux.PACKET_HOST
	case tcpip.PacketOtherHost:
		return linux.PACKET_OTHERHOST
	case tcpip.PacketOutgoing:
		return linux.PACKET_OUTGOING
	case tcpip.PacketBroadcast:
		return linux.PACKET_BROADCAST
	case tcpip.PacketMulticast:
		return linux.PACKET_MULTICAST
	default:
		panic(fmt.Sprintf("unknown packet type: %d", pktType))
	}
}

func (m *Endpoint) marshalSockAddr(st *stack.Stack, version int, pkt *stack.PacketBuffer, netProto tcpip.NetworkProtocolNumber, nicID tcpip.NICID, view *buffer.View) {
	var sll linux.SockAddrLink
	sll.Family = linux.AF_PACKET
	sll.Protocol = socket.Htons(uint16(netProto))
	sll.PacketType = toLinuxPacketType(pkt.PktType)
	sll.InterfaceIndex = int32(nicID)

	var srcAddr tcpip.LinkAddress
	if len(pkt.LinkHeader().Slice()) != 0 {
		hdr := header.Ethernet(pkt.LinkHeader().Slice())
		srcAddr = hdr.SourceAddress()
	}
	if st != nil {
		if arpType, _, ok := st.NICLinkInfo(nicID); ok {
			switch arpType {
			case header.ARPHardwareNone:
				sll.ARPHardwareType = linux.ARPHRD_NONE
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
		} else if len(srcAddr) > 0 {
			n := copy(sll.HardwareAddr[:], srcAddr)
			sll.HardwareAddrLen = byte(n)
			if n == header.EthernetAddressSize {
				sll.ARPHardwareType = linux.ARPHRD_ETHER
			}
		}
	} else if len(srcAddr) > 0 {
		n := copy(sll.HardwareAddr[:], srcAddr)
		sll.HardwareAddrLen = byte(n)
		if n == header.EthernetAddressSize {
			sll.ARPHardwareType = linux.ARPHRD_ETHER
		}
	}
	var hdrSize uint32
	if version == linux.TPACKET_V2 {
		hdrSize = uint32((*linux.Tpacket2Hdr)(nil).SizeBytes())
	} else {
		hdrSize = uint32((*linux.TpacketHdr)(nil).SizeBytes())
	}
	sll.MarshalBytes(view.AsSlice()[linux.TPacketAlign(hdrSize):])
}

func (m *Endpoint) marshalFrameHeader(version int, t time.Time, pktBuf buffer.Buffer, macOffset, netOffset, dataLength uint32, view *buffer.View) {
	switch version {
	case linux.TPACKET_V1:
		hdr := linux.TpacketHdr{
			// The status is set separately to ensure the frame is written before the
			// status is set.
			TpStatus:  linux.TP_STATUS_KERNEL,
			TpLen:     uint32(pktBuf.Size()),
			TpSnaplen: dataLength,
			TpMac:     uint16(macOffset),
			TpNet:     uint16(netOffset),
			TpSec:     uint32(t.Unix()),
			TpUsec:    uint32(t.UnixMicro() % 1e6),
		}
		hdr.MarshalBytes(view.AsSlice())
	case linux.TPACKET_V2:
		hdr := linux.Tpacket2Hdr{
			TpStatus:  linux.TP_STATUS_KERNEL,
			TpLen:     uint32(pktBuf.Size()),
			TpSnaplen: dataLength,
			TpMac:     uint16(macOffset),
			TpNet:     uint16(netOffset),
			TpSec:     uint32(t.Unix()),
			TpNSec:    uint32(t.UnixNano() % 1e9),
		}
		hdr.MarshalBytes(view.AsSlice())
	default:
		panic(fmt.Sprintf("invalid version %d supplied to HandlePacket", m.version))
	}
}
