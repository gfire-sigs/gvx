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

package arp

import (
	"fmt"
	"net/netip"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// Gratuitous ARP handling and sender/target validation matching Linux
// net/ipv4/arp.c:arp_process() with arp_accept=0 and drop_gratuitous_arp.

// isValidUnicastIPv4 reports whether addr is a unicast IPv4 address usable as
// an ARP sender or reply target on this NIC. It rejects 0.0.0.0/8, 127.0.0.0/8,
// 224.0.0.0/4, 240.0.0.0/4 (including 255.255.255.255), and local subnet
// broadcast addresses using a read-only address lookup.
func (e *endpoint) isValidUnicastIPv4(addr netip.Addr) bool {
	if !addr.Is4() || header.IPv4CurrentNetworkSubnet.Contains(addr) ||
		addr.IsLoopback() || addr.IsMulticast() || addr.As4()[0] >= 240 {
		return false
	}
	return !e.protocol.stack.IsSubnetBroadcastReadOnly(e.nic.ID(), header.IPv4ProtocolNumber, addr)
}

// shouldReplyARPRequest validates an incoming ARP request, handles gratuitous
// ARP requests (senderAddr == targetAddr) without re-validating targetAddr, and
// reports whether the NIC should transmit an ARP reply.
func (e *endpoint) shouldReplyARPRequest(pkt *stack.PacketBuffer, targetAddr, senderAddr netip.Addr, senderLinkAddr tcpip.LinkAddress) bool {
	stats := e.stats.arp
	if !e.isValidUnicastIPv4(targetAddr) {
		stats.requestsReceivedUnknownTargetAddress.Increment()
		return false
	}
	if senderAddr == targetAddr {
		// Validate the sender MAC lock-free before querying policy or locks.
		if !header.IsValidUnicastEthernetAddress(senderLinkAddr) {
			stats.requestsReceivedUnknownTargetAddress.Increment()
			return false
		}
		// Match Linux arp_process(): drop_gratuitous_arp=1 drops GARP requests
		// before both local-address defense and neighbor-table updates.
		if e.protocol.stack.DropGratuitousARP(e.nic.ID()) {
			return false
		}
		if e.nic.CheckLocalAddress(header.IPv4ProtocolNumber, targetAddr) {
			return true
		}
		stats.requestsReceivedUnknownTargetAddress.Increment()
		e.handleGratuitousARPRequest(pkt, senderAddr, senderLinkAddr)
		return false
	}
	if e.nic.CheckLocalAddress(header.IPv4ProtocolNumber, targetAddr) ||
		e.protocol.stack.ProxyARPReply(e.nic.ID(), senderAddr, targetAddr) {
		return true
	}
	stats.requestsReceivedUnknownTargetAddress.Increment()
	return false
}

// handleGratuitousARPRequest updates an existing neighbor entry when a
// gratuitous ARP request (sender IP == target IP delivered as broadcast or
// unicast) announces a link address change, matching Linux
// net/ipv4/arp.c:arp_process() with arp_accept=0. Checking NeighborLookup first
// avoids inflating DroppedConfirmationForNoninitiatedNeighbor on sibling bridge
// ports, and HandleNeighborConfirmation itself never creates new entries.
func (e *endpoint) handleGratuitousARPRequest(pkt *stack.PacketBuffer, senderAddr netip.Addr, senderLinkAddr tcpip.LinkAddress) {
	if pkt.PktType != tcpip.PacketBroadcast && pkt.PktType != tcpip.PacketHost {
		return
	}
	if _, ok, err := e.protocol.stack.NeighborLookup(e.nic.ID(), header.IPv4ProtocolNumber, senderAddr); err != nil || !ok {
		return
	}
	switch err := e.nic.HandleNeighborConfirmation(header.IPv4ProtocolNumber, senderAddr, senderLinkAddr, stack.ReachabilityConfirmationFlags{
		Solicited: false,
		Override:  true,
		IsRouter:  false,
	}); err.(type) {
	case nil:
	case *tcpip.ErrNotSupported:
		// The stack may support ARP but the NIC may not need link resolution.
	default:
		panic(fmt.Sprintf("unexpected error when informing NIC of gratuitous ARP request: %s", err))
	}
}

// handleARPReply validates an incoming ARP reply, stops any conflicting IPv4
// DAD probe, and forwards reachability confirmation to the neighbor table.
// Gratuitous ARP replies (sender IP == target IP delivered as broadcast or
// unicast) override an existing entry's cached link address and move it to
// Stale (Solicited: false, Override: true), matching Linux arp_process().
// Non-gratuitous replies keep upstream RFC 4861 Override: false semantics.
func (e *endpoint) handleARPReply(pkt *stack.PacketBuffer, h header.ARP) {
	if pkt.PktType != tcpip.PacketHost && pkt.PktType != tcpip.PacketBroadcast {
		return
	}
	linkAddr := tcpip.LinkAddress(h.HardwareAddressSender())
	// Check sender MAC lock-free before querying subnet broadcast state.
	if !header.IsValidUnicastEthernetAddress(linkAddr) {
		return
	}
	addr := netip.AddrFrom4([4]byte(h.ProtocolAddressSender()))
	if !e.isValidUnicastIPv4(addr) {
		return
	}

	// Notify in-kernel IPv4 DAD before applying drop_gratuitous_arp so duplicate
	// address conflict detection remains active even when GARP neighbor cache
	// updates are suppressed.
	e.mu.Lock()
	e.dad.StopLocked(addr, &stack.DADDupAddrDetected{HolderLinkAddress: linkAddr})
	e.mu.Unlock()

	targetAddr := netip.AddrFrom4([4]byte(h.ProtocolAddressTarget()))
	isGARP := addr == targetAddr
	if isGARP {
		if e.protocol.stack.DropGratuitousARP(e.nic.ID()) ||
			e.nic.CheckLocalAddress(header.IPv4ProtocolNumber, addr) {
			return
		}
	}

	flags := stack.ReachabilityConfirmationFlags{
		// Only unicast, non-gratuitous ARP replies are considered solicited.
		// Gratuitous ARP replies must not promote neighbor entries directly to
		// Reachable.
		Solicited: !isGARP && pkt.PktType == tcpip.PacketHost,
		// Gratuitous ARP replies replace a stale cached MAC with the announced
		// link address (transitioning to Stale). Non-gratuitous replies keep
		// upstream Override: false behavior.
		Override: isGARP,
		// ARP does not distinguish between router and non-router hosts.
		IsRouter: false,
	}
	switch err := e.nic.HandleNeighborConfirmation(header.IPv4ProtocolNumber, addr, linkAddr, flags); err.(type) {
	case nil:
	case *tcpip.ErrNotSupported:
		// The stack may support ARP but the NIC may not need link resolution.
	default:
		panic(fmt.Sprintf("unexpected error when informing NIC of neighbor confirmation message: %s", err))
	}
}
