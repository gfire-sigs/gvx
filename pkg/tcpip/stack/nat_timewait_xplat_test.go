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
	"math"
	"net/netip"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
)

type fakeReopenMeter struct {
	allow       bool
	allowsCalls int
}

func (m *fakeReopenMeter) Enabled() bool { return true }
func (m *fakeReopenMeter) Allows(*PacketBuffer) bool {
	m.allowsCalls++
	return m.allow
}
func (m *fakeReopenMeter) Run(deliver func()) bool                                 { deliver(); return true }
func (m *fakeReopenMeter) Enqueue(*PacketBuffer, int, func(*PacketBuffer), func()) {}

type fakeTimeWaitEndpoint struct {
	TransportEndpoint
	uid      uint64
	relay    *NATRelayOwner
	reopened int
}

func (e *fakeTimeWaitEndpoint) UniqueID() uint64                 { return e.uid }
func (e *fakeTimeWaitEndpoint) NATRelayOwner() *NATRelayOwner    { return e.relay }
func (e *fakeTimeWaitEndpoint) ReopenTimeWaitForForwarder() bool { e.reopened++; return true }
func (*fakeTimeWaitEndpoint) Abort()                             {}
func (*fakeTimeWaitEndpoint) Wait()                              {}

type stubLinkEndpoint struct {
	LinkEndpoint
}

func (*stubLinkEndpoint) Attach(NetworkDispatcher) {}
func (*stubLinkEndpoint) IsAttached() bool         { return false }
func (*stubLinkEndpoint) MTU() uint32              { return 1500 }
func (*stubLinkEndpoint) Capabilities() LinkEndpointCapabilities {
	return CapabilityNone
}
func (*stubLinkEndpoint) MaxHeaderLength() uint16 { return 0 }
func (*stubLinkEndpoint) LinkAddress() tcpip.LinkAddress {
	return ""
}
func (*stubLinkEndpoint) Close()                  {}
func (*stubLinkEndpoint) Wait()                   {}
func (*stubLinkEndpoint) SetOnCloseAction(func()) {}

func makeValidSYNPacket(id TransportEndpointID, payloadLen int) *PacketBuffer {
	tcpHdr := make([]byte, header.TCPMinimumSize)
	seg := header.TCP(tcpHdr)
	seg.Encode(&header.TCPFields{
		SrcPort:    id.Remote.Port(),
		DstPort:    id.Local.Port(),
		SeqNum:     1000,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
	}
	if payloadLen <= math.MaxUint16-header.TCPMinimumSize {
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, id.Remote.Addr(), id.Local.Addr(), uint16(header.TCPMinimumSize+payloadLen))
		xsum = checksum.Checksum(payload, xsum)
		seg.SetChecksum(^seg.CalculateChecksum(xsum))
	}
	pkt := NewPacketBuffer(PacketBufferOptions{
		ReserveHeaderBytes: header.TCPMinimumSize,
		Payload:            buffer.MakeWithData(payload),
	})
	pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	pkt.TransportProtocolNumber = header.TCPProtocolNumber
	pkt.NICID = 1
	copy(pkt.TransportHeader().Push(header.TCPMinimumSize), tcpHdr)
	return pkt
}

// TestReopenTimeWaitForDefaultHandlerGuards verifies broadcast, stale input,
// policy denial, non-relayed ownership, and oversized-payload checks.
func TestReopenTimeWaitForDefaultHandlerGuards(t *testing.T) {
	s := New(Options{})
	t.Cleanup(func() {
		s.Close()
		s.Wait()
	})
	if err := s.CreateNIC(1, &stubLinkEndpoint{}); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	s.demux.protocol[protocolIDs{header.IPv4ProtocolNumber, header.TCPProtocolNumber}] = &transportEndpoints{
		endpoints: make(map[TransportEndpointID]*endpointsByNIC),
	}
	s.mu.RLock()
	n := s.nics[1]
	s.mu.RUnlock()

	id := TransportEndpointID{
		Local:  netip.AddrPortFrom(tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), 8080),
		Remote: netip.AddrPortFrom(tcpip.AddrFrom4([4]byte{192, 0, 2, 2}), 40000),
	}
	relay := &NATRelayOwner{}
	ep := &fakeTimeWaitEndpoint{uid: 1, relay: relay}
	if err := s.demux.registerEndpoint([]tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber}, header.TCPProtocolNumber, id, ep, ports.Flags{}, 1); err != nil {
		t.Fatalf("registerEndpoint: %v", err)
	}

	// LocalAddressBroadcast must be ignored.
	bcast := makeValidSYNPacket(id, 0)
	bcast.NetworkPacketInfo.LocalAddressBroadcast = true
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, bcast, nil)
	bcast.DecRef()
	if ep.reopened != 0 {
		t.Fatalf("broadcast SYN reopened endpoint %d times; want 0", ep.reopened)
	}

	// Non-SYN TCP packets must exit before invoking the policy meter.
	ackMeter := &fakeReopenMeter{allow: true}
	ackInput := NewNATPacketInput(ackMeter, relay)
	ackPkt := makeValidSYNPacket(id, 0)
	header.TCP(ackPkt.TransportHeader().Slice()).SetFlags(uint8(header.TCPFlagAck))
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, ackPkt, ackInput)
	ackPkt.DecRef()
	if ackMeter.allowsCalls != 0 {
		t.Fatalf("non-SYN packet called meter.Allows %d times; want 0", ackMeter.allowsCalls)
	}
	if ep.reopened != 0 {
		t.Fatalf("non-SYN packet reopened endpoint %d times; want 0", ep.reopened)
	}

	// Unspecified remote address must be ignored even if registered in demux.
	unspecID := id
	unspecID.Remote = netip.AddrPortFrom(tcpip.AddrFrom4([4]byte{0, 0, 0, 0}), unspecID.Remote.Port())
	unspecEP := &fakeTimeWaitEndpoint{uid: 2, relay: relay}
	if err := s.demux.registerEndpoint([]tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber}, header.TCPProtocolNumber, unspecID, unspecEP, ports.Flags{}, 1); err != nil {
		t.Fatalf("registerEndpoint(unspecID): %v", err)
	}
	unspec := makeValidSYNPacket(unspecID, 0)
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, unspecID, unspec, nil)
	unspec.DecRef()
	if unspecEP.reopened != 0 {
		t.Fatalf("unspecified-source SYN reopened endpoint %d times; want 0", unspecEP.reopened)
	}

	// Oversized payload (> uint16 TCP length) must be ignored even with checksum offload.
	oversize := makeValidSYNPacket(id, math.MaxUint16)
	oversize.RXChecksumValidated = true
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, oversize, nil)
	oversize.DecRef()
	if ep.reopened != 0 {
		t.Fatalf("oversized SYN reopened endpoint %d times; want 0", ep.reopened)
	}

	// Stale NAT input must be ignored.
	stalePkt := makeValidSYNPacket(id, 0)
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, stalePkt, &natStaleReassembly)
	stalePkt.DecRef()
	if ep.reopened != 0 {
		t.Fatalf("stale NAT input reopened endpoint %d times; want 0", ep.reopened)
	}

	// Policy-denied NAT input must be ignored.
	denyInput := NewNATPacketInput(&fakeReopenMeter{allow: false}, relay)
	denyPkt := makeValidSYNPacket(id, 0)
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, denyPkt, denyInput)
	denyPkt.DecRef()
	if ep.reopened != 0 {
		t.Fatalf("policy-denied SYN reopened endpoint %d times; want 0", ep.reopened)
	}

	// Non-relayed endpoint must not be touched by NAT input.
	otherRelayInput := NewNATPacketInput(&fakeReopenMeter{allow: true}, &NATRelayOwner{})
	nonRelayedPkt := makeValidSYNPacket(id, 0)
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, nonRelayedPkt, otherRelayInput)
	nonRelayedPkt.DecRef()
	if ep.reopened != 0 {
		t.Fatalf("non-relayed NAT input reopened endpoint %d times; want 0", ep.reopened)
	}

	// Matching allowed NAT input must reopen the endpoint once.
	allowInput := NewNATPacketInput(&fakeReopenMeter{allow: true}, relay)
	okPkt := makeValidSYNPacket(id, 0)
	n.reopenTimeWaitForDefaultHandler(header.TCPProtocolNumber, id, okPkt, allowInput)
	okPkt.DecRef()
	if ep.reopened != 1 {
		t.Fatalf("valid allowed NAT SYN reopened endpoint %d times; want 1", ep.reopened)
	}
}
