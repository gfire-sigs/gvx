// Copyright 2024 The gVisor Authors.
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
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

var _ NetworkLinkEndpoint = (*BridgeEndpoint)(nil)

// +stateify savable
type bridgePort struct {
	bridge *BridgeEndpoint
	nic    *nic
	// addr is the link address of nic as counted in bridge.localAddrs.
	//
	// +checklocks:bridge.mu
	addr tcpip.LinkAddress
	// isolated blocks forwarding frames between two isolated ports (BR_ISOLATED).
	//
	// +checklocks:bridge.mu
	isolated bool
	// hairpin controls same-port reflection (BR_HAIRPIN_MODE) and RTM_GETLINK
	// IFLA_BRPORT_MODE reporting.
	//
	// +checklocks:bridge.mu
	hairpin bool
}

// BridgeFDBKey is the MAC address of a device which a bridge port is associated with.
type BridgeFDBKey tcpip.LinkAddress

// BridgeFDBEntry consists of all metadata for a FDB record.
//
// +stateify savable
type BridgeFDBEntry struct {
	port *bridgePort
}

// PortLinkAddress returns the mac address of the device that is bound to the bridge port.
func (e BridgeFDBEntry) PortLinkAddress() tcpip.LinkAddress {
	if e.port == nil {
		return ""
	}
	return e.port.nic.LinkAddress()
}

// ParseHeader implements stack.LinkEndpoint.
func (p *bridgePort) ParseHeader(pkt *PacketBuffer) bool {
	_, ok := pkt.LinkHeader().Consume(header.EthernetMinimumSize)
	return ok
}

// DeliverNetworkPacket implements stack.NetworkDispatcher.
func (p *bridgePort) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *PacketBuffer) {
	// AddNIC accepts only ports that report Ethernet hardware, but a port can
	// still deliver a packet without a complete Ethernet header.
	if len(header.Ethernet(pkt.LinkHeader().Slice())) < header.EthernetMinimumSize {
		return
	}
	if p.netfilterForward(protocol, pkt) {
		return
	}
	d, deliverUp := p.bridge.forwardFrame(p, pkt)
	// As in Linux, only group frames and frames addressed to the bridge or to
	// one of its ports are passed up, and only while the arrival port remains
	// attached. Passing up transit unicast lets IP forwarding inject a
	// duplicate back onto the bridge.
	if d != nil && deliverUp {
		// The dispatcher may acquire Stack.mu in DeliverNetworkPacket(), which is
		// ordered above bridge.mu. So call DeliverNetworkPacket() without holding
		// bridge.mu to avoid circular locking.
		d.DeliverNetworkPacket(protocol, pkt)
	}
}

func (p *bridgePort) DeliverLinkPacket(protocol tcpip.NetworkProtocolNumber, pkt *PacketBuffer) {
}

// NewBridgeEndpoint creates a new bridge endpoint.
func NewBridgeEndpoint(mtu uint32) *BridgeEndpoint {
	b := &BridgeEndpoint{
		mtu:  mtu,
		addr: tcpip.GetRandMacAddr(),
	}
	b.ports = make(map[tcpip.NICID]*bridgePort)
	b.localAddrs = make(map[tcpip.LinkAddress]int)
	b.fdbTable = make(map[BridgeFDBKey]BridgeFDBEntry)
	return b
}

// BridgeEndpoint is a bridge endpoint.
//
// +stateify savable
type BridgeEndpoint struct {
	mu bridgeRWMutex `state:"nosave"`
	// +checklocks:mu
	ports map[tcpip.NICID]*bridgePort
	// localAddrs counts the ports with each link address, like the
	// BR_FDB_LOCAL entries Linux keeps for its ports.
	//
	// +checklocks:mu
	localAddrs map[tcpip.LinkAddress]int
	// +checklocks:mu
	dispatcher NetworkDispatcher
	// +checklocks:mu
	addr tcpip.LinkAddress
	// +checklocks:mu
	attached bool
	// +checklocks:mu
	mtu uint32
	// +checklocks:mu
	fdbTable        map[BridgeFDBKey]BridgeFDBEntry
	maxHeaderLength atomicbitops.Uint32
}

// WritePackets implements stack.LinkEndpoint.WritePackets.
func (b *BridgeEndpoint) WritePackets(pkts PacketBufferList) (int, tcpip.Error) {
	pktsSlice := pkts.AsSlice()
	n := len(pktsSlice)
	for _, pkt := range pktsSlice {
		b.mu.RLock()
		targets := b.egressTargetsLocked(pkt.EgressRoute.RemoteLinkAddress)
		b.mu.RUnlock()
		for _, p := range targets {
			// In order to properly loop back to the inbound side we must create a
			// fresh packet that only contains the underlying payload with no headers
			// or struct fields set.
			newPkt := NewPacketBuffer(PacketBufferOptions{
				Payload:            pkt.ToBuffer(),
				ReserveHeaderBytes: int(p.nic.MaxHeaderLength()),
			})
			newPkt.EgressRoute = pkt.EgressRoute
			newPkt.NetworkProtocolNumber = pkt.NetworkProtocolNumber
			p.nic.writePacket(newPkt)
			newPkt.DecRef()
		}
	}

	return n, nil
}

// AddNIC adds the specified NIC to the bridge. Only Ethernet devices can be
// bridge ports. Linux also fails with EINVAL for other device types.
func (b *BridgeEndpoint) AddNIC(n *nic) tcpip.Error {
	if n.NetworkLinkEndpoint.ARPHardwareType() != header.ARPHardwareEther {
		return &tcpip.ErrInvalidOptionValue{}
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	port := &bridgePort{
		nic:    n,
		bridge: b,
	}
	n.NetworkLinkEndpoint.Attach(port)
	b.ports[n.id] = port
	b.addPortAddrLocked(port)

	if b.maxHeaderLength.Load() < uint32(n.MaxHeaderLength()) {
		b.maxHeaderLength.Store(uint32(n.MaxHeaderLength()))
	}

	return nil
}

// NICAddressChanged updates the bridge after the link address of the
// specified NIC changed, as br_fdb_changeaddr does on NETDEV_CHANGEADDR.
func (b *BridgeEndpoint) NICAddressChanged(n *nic) {
	b.mu.Lock()
	defer b.mu.Unlock()
	port, ok := b.ports[n.id]
	if !ok {
		return
	}
	b.removePortAddrLocked(port)
	b.addPortAddrLocked(port)
}

// +checklocks:b.mu
func (b *BridgeEndpoint) addPortAddrLocked(p *bridgePort) {
	addr := p.nic.LinkAddress()
	p.addr = addr // +checklocksforce: p.bridge is b.
	b.localAddrs[addr]++
}

// +checklocks:b.mu
func (b *BridgeEndpoint) removePortAddrLocked(p *bridgePort) {
	addr := p.addr // +checklocksforce: p.bridge is b.
	if b.localAddrs[addr]--; b.localAddrs[addr] == 0 {
		delete(b.localAddrs, addr)
	}
}

// DelNIC remove the specified NIC from the bridge.
func (b *BridgeEndpoint) DelNIC(nic *nic) tcpip.Error {
	b.mu.Lock()
	port, ok := b.ports[nic.id]
	if !ok {
		b.mu.Unlock()
		return nil
	}
	for k, e := range b.fdbTable {
		if e.port == port {
			delete(b.fdbTable, k)
		}
	}
	b.removePortAddrLocked(port)
	delete(b.ports, nic.id)
	b.mu.Unlock()
	nic.NetworkLinkEndpoint.Attach(nic)
	return nil
}

// MTU implements stack.LinkEndpoint.MTU.
func (b *BridgeEndpoint) MTU() uint32 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.mtu
}

// SetMTU implements stack.LinkEndpoint.SetMTU.
func (b *BridgeEndpoint) SetMTU(mtu uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mtu = mtu
}

// MaxHeaderLength implements stack.LinkEndpoint.
func (b *BridgeEndpoint) MaxHeaderLength() uint16 {
	return uint16(b.maxHeaderLength.Load())
}

// LinkAddress implements stack.LinkEndpoint.LinkAddress.
func (b *BridgeEndpoint) LinkAddress() tcpip.LinkAddress {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.addr
}

// SetLinkAddress implements stack.LinkEndpoint.SetLinkAddress.
func (b *BridgeEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.addr = addr
}

// Capabilities implements stack.LinkEndpoint.Capabilities.
func (b *BridgeEndpoint) Capabilities() LinkEndpointCapabilities {
	return CapabilityRXChecksumOffload | CapabilitySaveRestore | CapabilityResolutionRequired
}

// Attach implements stack.LinkEndpoint.Attach.
func (b *BridgeEndpoint) Attach(dispatcher NetworkDispatcher) {
	b.mu.Lock()
	b.dispatcher = dispatcher
	if dispatcher != nil {
		b.mu.Unlock()
		return
	}
	var detached []*bridgePort
	if len(b.ports) > 0 {
		detached = make([]*bridgePort, 0, len(b.ports))
		for _, p := range b.ports {
			detached = append(detached, p)
		}
	}
	b.ports = make(map[tcpip.NICID]*bridgePort)
	b.localAddrs = make(map[tcpip.LinkAddress]int)
	b.fdbTable = make(map[BridgeFDBKey]BridgeFDBEntry)
	b.mu.Unlock()
	for _, p := range detached {
		p.nic.NetworkLinkEndpoint.Attach(p.nic)
	}
}

// IsAttached implements stack.LinkEndpoint.IsAttached.
func (b *BridgeEndpoint) IsAttached() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.dispatcher != nil
}

// Wait implements stack.LinkEndpoint.Wait.
func (b *BridgeEndpoint) Wait() {
}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (b *BridgeEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareEther
}

// AddHeader implements stack.LinkEndpoint.AddHeader.
func (b *BridgeEndpoint) AddHeader(pkt *PacketBuffer) {
}

// ParseHeader implements stack.LinkEndpoint.ParseHeader.
func (b *BridgeEndpoint) ParseHeader(*PacketBuffer) bool {
	return true
}

// Close implements stack.LinkEndpoint.Close.
func (b *BridgeEndpoint) Close() {}

// SetOnCloseAction implements stack.LinkEndpoint.Close.
func (b *BridgeEndpoint) SetOnCloseAction(func()) {}

// Add a new FDBEntry by learning. The learning happens when a packet
// is received by a bridge port, the bridge will use the port for the future
// deliveries to the NIC device.
// The addr is the key when it looks for the entry.
//
// +checklocks:b.mu
func (b *BridgeEndpoint) addFDBEntryLocked(addr tcpip.LinkAddress, source *bridgePort, flags uint64) bool {
	// TODO(b/376924093): limit bridge FDB size.
	b.fdbTable[BridgeFDBKey(addr)] = BridgeFDBEntry{
		port: source,
	}
	return true
}

// isLocalAddressLocked returns whether addr is the address of the bridge or of
// one of its ports. Linux keeps BR_FDB_LOCAL entries for these addresses
// (br_fdb_change_mac_address, br_add_if, br_fdb_changeaddr).
//
// +checklocksread:b.mu
func (b *BridgeEndpoint) isLocalAddressLocked(addr tcpip.LinkAddress) bool {
	return addr == b.addr || b.localAddrs[addr] > 0
}

// shouldLearnLocked returns whether a frame from addr received on p adds an FDB
// entry. Multicast addresses are never learned and, as in br_fdb_update(),
// neither are the addresses of the bridge and its ports. Nothing is learned
// from a port that has left the bridge.
//
// +checklocksread:b.mu
func (b *BridgeEndpoint) shouldLearnLocked(p *bridgePort, addr tcpip.LinkAddress) bool {
	if header.IsMulticastEthernetAddress(addr) || b.isLocalAddressLocked(addr) || b.ports[p.nic.id] != p {
		return false
	}
	_, ok := b.fdbTable[BridgeFDBKey(addr)]
	return !ok
}

// FindFDBEntry find the FDB entry for the given address. If it doesn't exist,
// it will return an empty entry.
func (b *BridgeEndpoint) FindFDBEntry(addr tcpip.LinkAddress) BridgeFDBEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.fdbTable[BridgeFDBKey(addr)]
}
