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
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

// This file holds the forwarding decisions of a bridge. They follow
// net/bridge/br_input.c of Linux: a frame for the bridge itself never leaves
// the bridge, a known unicast address has one egress port, and only a group
// address or an unknown unicast address goes to every port.

// needsLearningLocked reports whether the FDB must record that the source
// address of a frame lives behind port from. A new address needs an entry, and
// an address that moved to another port needs a new entry, as when a MAC
// address changes its port. A group address is never a source address.
//
// +checklocksread:b.mu
func (b *BridgeEndpoint) needsLearningLocked(src tcpip.LinkAddress, from *bridgePort) bool {
	if header.IsMulticastEthernetAddress(src) || b.isLocalAddressLocked(src) || b.ports[from.nic.id] != from {
		return false
	}
	entry, ok := b.fdbTable[BridgeFDBKey(src)]
	return !ok || entry.port != from
}

// portBlockedLocked reports whether a frame arriving on from must not be
// forwarded to port to, matching Linux net/bridge/br_forward.c:should_deliver:
// isolated-to-isolated forwarding (BR_ISOLATED) is always blocked, and
// same-port reflection is blocked unless hairpin mode (BR_HAIRPIN_MODE) is set.
//
// +checklocksread:b.mu
func (b *BridgeEndpoint) portBlockedLocked(from, to *bridgePort) bool {
	fromIso := from.isolated // +checklocksforce: from.bridge is b.
	toIso := to.isolated     // +checklocksforce: to.bridge is b.
	if fromIso && toIso {
		return true
	}
	if to == from {
		return !to.hairpin // +checklocksforce: to.bridge is b.
	}
	return false
}

// forwardTargetsLocked returns the ports that receive a frame with destination
// address dst from port from. A frame for the bridge address or for the address
// of any port goes up to the IP layer only. A known unicast address has the
// port of its FDB entry unless forwarding is blocked. Any other frame goes to
// every unblocked port. A detached source port forwards nothing.
//
// +checklocksread:b.mu
func (b *BridgeEndpoint) forwardTargetsLocked(from *bridgePort, dst tcpip.LinkAddress) []*bridgePort {
	if b.ports[from.nic.id] != from || b.isLocalAddressLocked(dst) {
		return nil
	}
	if entry, ok := b.fdbTable[BridgeFDBKey(dst)]; ok && !header.IsMulticastEthernetAddress(dst) {
		if b.portBlockedLocked(from, entry.port) {
			return nil
		}
		return []*bridgePort{entry.port}
	}
	targets := make([]*bridgePort, 0, len(b.ports))
	for _, port := range b.ports {
		if !b.portBlockedLocked(from, port) {
			targets = append(targets, port)
		}
	}
	return targets
}

// egressTargetsLocked returns the ports that receive a frame that the IP layer
// of the bridge sends to the link address dst. A known unicast address has one
// port, which can be the port of the original sender of a DNAT-ed packet. Any
// other frame goes to every port.
//
// +checklocksread:b.mu
func (b *BridgeEndpoint) egressTargetsLocked(dst tcpip.LinkAddress) []*bridgePort {
	if len(dst) == header.EthernetAddressSize && !header.IsMulticastEthernetAddress(dst) {
		if entry, ok := b.fdbTable[BridgeFDBKey(dst)]; ok {
			return []*bridgePort{entry.port}
		}
	}
	targets := make([]*bridgePort, 0, len(b.ports))
	for _, port := range b.ports {
		targets = append(targets, port)
	}
	return targets
}

// IsBridgePort reports whether d is the dispatcher that a bridge gives to the
// link endpoint of one of its ports.
func IsBridgePort(d NetworkDispatcher) bool {
	_, ok := d.(*bridgePort)
	return ok
}

// setPortFlags updates isolated and hairpin settings for port id atomically.
func (b *BridgeEndpoint) setPortFlags(id tcpip.NICID, setIsolated, isolated, setHairpin, hairpin bool) (bool, tcpip.Error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.ports[id]
	if !ok {
		return false, &tcpip.ErrNotSupported{}
	}
	changed := false
	if setIsolated {
		prev := p.isolated // +checklocksforce: p.bridge is b.
		if prev != isolated {
			p.isolated = isolated // +checklocksforce: p.bridge is b.
			changed = true
		}
	}
	if setHairpin {
		prev := p.hairpin // +checklocksforce: p.bridge is b.
		if prev != hairpin {
			p.hairpin = hairpin // +checklocksforce: p.bridge is b.
			changed = true
		}
	}
	return changed, nil
}

// portFlags returns the isolated and hairpin settings for port id.
func (b *BridgeEndpoint) portFlags(id tcpip.NICID) (isolated, hairpin, ok bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	p, found := b.ports[id]
	if !found {
		return false, false, false
	}
	iso := p.isolated // +checklocksforce: p.bridge is b.
	hp := p.hairpin   // +checklocksforce: p.bridge is b.
	return iso, hp, true
}

// SetBridgePortFlags updates the bridge port flags (isolated and hairpin) on
// NIC id. It returns ErrUnknownNICID if id does not exist and ErrNotSupported
// if id is not enslaved to a bridge.
func (s *Stack) SetBridgePortFlags(id tcpip.NICID, setIsolated, isolated, setHairpin, hairpin bool) (bool, tcpip.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[id]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	if nic.Primary == nil {
		return false, &tcpip.ErrNotSupported{}
	}
	br, ok := nic.Primary.NetworkLinkEndpoint.(*BridgeEndpoint)
	if !ok {
		return false, &tcpip.ErrNotSupported{}
	}
	return br.setPortFlags(id, setIsolated, isolated, setHairpin, hairpin)
}

// BridgePortFlags returns the isolated and hairpin flags of bridge port id.
// ok is false if id does not exist or is not enslaved to a bridge.
func (s *Stack) BridgePortFlags(id tcpip.NICID) (isolated, hairpin, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, found := s.nics[id]
	if !found || nic.Primary == nil {
		return false, false, false
	}
	br, found := nic.Primary.NetworkLinkEndpoint.(*BridgeEndpoint)
	if !found {
		return false, false, false
	}
	return br.portFlags(id)
}

// IsCoordinatorNIC reports whether NIC id exists and implements CoordinatorNIC.
func (s *Stack) IsCoordinatorNIC(id tcpip.NICID) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[id]
	if !ok {
		return false
	}
	_, ok = nic.NetworkLinkEndpoint.(CoordinatorNIC)
	return ok
}

// ValidateCoordinatorTarget validates that mid exists and implements
// CoordinatorNIC, reporting whether it is a BridgeEndpoint.
func (s *Stack) ValidateCoordinatorTarget(mid tcpip.NICID) (bool, tcpip.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.nics[mid]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	if _, ok := m.NetworkLinkEndpoint.(CoordinatorNIC); !ok {
		return false, &tcpip.ErrNotSupported{}
	}
	_, isBridge := m.NetworkLinkEndpoint.(*BridgeEndpoint)
	return isBridge, nil
}

// ValidateNICCoordinator checks without mutating whether NIC id can be
// enslaved to coordinator mid, reporting whether mid is a BridgeEndpoint.
func (s *Stack) ValidateNICCoordinator(id, mid tcpip.NICID) (bool, tcpip.Error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[id]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	if id == mid {
		return false, &tcpip.ErrInvalidEndpointState{}
	}
	if _, ok := nic.NetworkLinkEndpoint.(CoordinatorNIC); ok {
		return false, &tcpip.ErrNoSuchFile{}
	}
	m, ok := s.nics[mid]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	if _, ok := m.NetworkLinkEndpoint.(CoordinatorNIC); !ok {
		return false, &tcpip.ErrNotSupported{}
	}
	if nic.Primary != nil && nic.Primary.id != mid {
		return false, &tcpip.ErrEndpointBusy{}
	}
	_, isBridge := m.NetworkLinkEndpoint.(*BridgeEndpoint)
	if isBridge && nic.NetworkLinkEndpoint.ARPHardwareType() != header.ARPHardwareEther {
		return false, &tcpip.ErrInvalidOptionValue{}
	}
	return isBridge, nil
}

// ValidateNICMTU checks without mutating whether mtu is valid for NIC id.
func (s *Stack) ValidateNICMTU(id tcpip.NICID, mtu uint32) tcpip.Error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nic, ok := s.nics[id]
	if !ok {
		return &tcpip.ErrUnknownNICID{}
	}
	if mtu < nic.minMTU || (nic.maxMTU != 0 && mtu > nic.maxMTU) {
		return &tcpip.ErrInvalidOptionValue{}
	}
	return nil
}

// EnsureNICCoordinator atomically enslaves NIC id to coordinator mid,
// returning changed=false when id is already enslaved to mid.
func (s *Stack) EnsureNICCoordinator(id, mid tcpip.NICID) (bool, tcpip.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nic, ok := s.nics[id]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	if id == mid {
		return false, &tcpip.ErrInvalidEndpointState{}
	}
	if _, ok := nic.NetworkLinkEndpoint.(CoordinatorNIC); ok {
		return false, &tcpip.ErrNoSuchFile{}
	}
	m, ok := s.nics[mid]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	b, ok := m.NetworkLinkEndpoint.(CoordinatorNIC)
	if !ok {
		return false, &tcpip.ErrNotSupported{}
	}
	if nic.Primary != nil {
		if nic.Primary.id == mid {
			return false, nil
		}
		return false, &tcpip.ErrEndpointBusy{}
	}
	if err := b.AddNIC(nic); err != nil {
		return false, err
	}
	nic.Primary = m
	return true, nil
}

// ClearNICCoordinator detaches NIC id from its coordinator (IFLA_MASTER=0).
// It returns changed=false when id has no coordinator.
func (s *Stack) ClearNICCoordinator(id tcpip.NICID) (bool, tcpip.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nic, ok := s.nics[id]
	if !ok {
		return false, &tcpip.ErrUnknownNICID{}
	}
	if nic.Primary == nil {
		return false, nil
	}
	b, ok := nic.Primary.NetworkLinkEndpoint.(CoordinatorNIC)
	if !ok {
		return false, &tcpip.ErrNotSupported{}
	}
	if err := b.DelNIC(nic); err != nil {
		return false, err
	}
	nic.Primary = nil
	return true, nil
}

// HasNICName reports whether s currently contains a live or preserved NIC named
// name, matching CreateNICWithOptions uniqueness checks.
func (s *Stack) HasNICName(name string) bool {
	if name == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, n := range s.nics {
		if n.Name() == name {
			return true
		}
	}
	for _, n := range s.preservedNICs {
		if n.Name() == name {
			return true
		}
	}
	return false
}

// SetNICStackWithName moves NIC id from s to peer, optionally renaming it to
// newName when non-empty. It checks destination name availability before
// removing id from s and restores id in s if peer creation still fails, so a
// colliding move never destroys the interface or leaks its link endpoint.
func (s *Stack) SetNICStackWithName(id tcpip.NICID, peer *Stack, newName string) (tcpip.NICID, tcpip.Error) {
	if s == peer {
		s.mu.RLock()
		_, ok := s.nics[id]
		s.mu.RUnlock()
		if !ok {
			return 0, &tcpip.ErrUnknownNICID{}
		}
		return id, nil
	}

	var targetName string
	for {
		s.mu.RLock()
		nic, ok := s.nics[id]
		if !ok {
			s.mu.RUnlock()
			return 0, &tcpip.ErrUnknownNICID{}
		}
		targetName = nic.Name()
		if newName != "" {
			targetName = newName
		}
		s.mu.RUnlock()

		if peer.HasNICName(targetName) {
			return 0, &tcpip.ErrDuplicateNICID{}
		}

		s.mu.Lock()
		nic, ok = s.nics[id]
		if !ok {
			s.mu.Unlock()
			return 0, &tcpip.ErrUnknownNICID{}
		}
		if newName == "" && nic.Name() != targetName {
			s.mu.Unlock()
			continue
		}
		linkEp := nic.NetworkLinkEndpoint.(LinkEndpoint)
		origOpts := NICOptions{
			Name:      nic.Name(),
			Kind:      nic.kind,
			Multicast: nic.multicast.Load(),
			MinMTU:    nic.minMTU,
			MaxMTU:    nic.maxMTU,
			Disabled:  !nic.Enabled(),
		}
		dstOpts := origOpts
		dstOpts.Name = targetName
		dstOpts.Disabled = false

		deferAct, err := s.removeNICLocked(id, false /* closeLinkEndpoint */)
		s.mu.Unlock()
		if deferAct != nil {
			deferAct()
		}
		if err != nil {
			return 0, err
		}

		newID := peer.NextNICID()
		if err := peer.CreateNICWithOptions(newID, linkEp, dstOpts); err != nil {
			if restoreErr := s.CreateNICWithOptions(id, linkEp, origOpts); restoreErr != nil {
				linkEp.Close()
			}
			return 0, err
		}
		return newID, nil
	}
}
