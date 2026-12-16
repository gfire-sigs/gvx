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

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// isValidGARPSender validates that a gratuitous ARP announcement carries a
// usable unicast IPv4 sender address and unicast non-zero Ethernet sender MAC.
func isValidGARPSender(addr netip.Addr, linkAddr tcpip.LinkAddress) bool {
	if !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr == ipv4LimitedBroadcast {
		return false
	}
	if len(linkAddr) != header.EthernetAddressSize {
		return false
	}
	// Reject multicast/broadcast MACs (IEEE 802.3 I/G bit) and all-zero MACs.
	if linkAddr[0]&0x01 != 0 {
		return false
	}
	for i := 0; i < len(linkAddr); i++ {
		if linkAddr[i] != 0 {
			return true
		}
	}
	return false
}

// handleGratuitousARPRequest updates an existing neighbor entry when a
// gratuitous ARP request (sender IP == target IP) announces a link address
// change, matching Linux net/ipv4/arp.c:arp_process() with arp_accept=0.
// HandleNeighborConfirmation never creates entries for unknown neighbors and
// never overwrites Static entries.
func (e *endpoint) handleGratuitousARPRequest(h header.ARP, targetAddr netip.Addr) {
	senderAddr := netip.AddrFrom4([4]byte(h.ProtocolAddressSender()))
	if senderAddr != targetAddr {
		return
	}
	senderLinkAddr := tcpip.LinkAddress(h.HardwareAddressSender())
	if !isValidGARPSender(senderAddr, senderLinkAddr) {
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

// handleARPReplyConfirmation forwards an incoming ARP reply to the neighbor
// table. Gratuitous ARP replies (sender IP == target IP or broadcast replies)
// override an existing entry's cached link address and move it to Stale
// (Solicited: false, Override: true), matching Linux arp_process(). Regular
// unicast replies keep upstream RFC 4861 Override: false semantics.
func (e *endpoint) handleARPReplyConfirmation(pkt *stack.PacketBuffer, h header.ARP, addr netip.Addr, linkAddr tcpip.LinkAddress) {
	targetAddr := netip.AddrFrom4([4]byte(h.ProtocolAddressTarget()))
	isGratuitous := addr == targetAddr || pkt.PktType == tcpip.PacketBroadcast
	if isGratuitous && !isValidGARPSender(addr, linkAddr) {
		return
	}
	flags := stack.ReachabilityConfirmationFlags{
		// Only unicast, non-gratuitous ARP replies are considered solicited.
		// Gratuitous ARP replies must not promote neighbor entries directly to
		// Reachable.
		Solicited: !isGratuitous && pkt.PktType == tcpip.PacketHost,
		// Gratuitous ARP replies replace a stale cached MAC with the announced
		// link address (transitioning to Stale). Non-gratuitous replies keep
		// upstream Override: false behavior.
		Override: isGratuitous,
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
