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
	"net/netip"
	"slices"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

// ProxyARPPolicy tells whether a NIC answers ARP requests for addresses that
// the host routes to another NIC. It models net.ipv4.conf.<link>.proxy_arp and
// net.ipv4.conf.all.proxy_arp.
type ProxyARPPolicy func(nic tcpip.NICID) bool

// SetProxyARPPolicy installs the policy of the stack. A stack without a policy
// answers only for its own addresses. Passing nil clears the policy.
func (s *Stack) SetProxyARPPolicy(p ProxyARPPolicy) {
	if p == nil {
		s.fib.proxyARP.Store(nil)
		return
	}
	s.fib.proxyARP.Store(&p)
}

// ProxyARPReply reports whether the NIC answers an ARP request from sender for
// target with its own link address, as arp_process() of Linux does for
// proxy_arp. The NIC must have the policy and forward packets. The routing
// rules and tables must send a packet for the target through another NIC, and
// the route must not be a reject route. Calico relies on this: a workload asks
// for the gateway 169.254.1.1, and the host answers because the default route
// leads out of another NIC.
func (s *Stack) ProxyARPReply(nicID tcpip.NICID, sender, target tcpip.Address) bool {
	// arp_process() answers a probe from the address 0.0.0.0 (RFC 5227
	// duplicate address detection) only for a local address, never replies
	// to a gratuitous ARP announcement (sender == target), and drops a
	// request for a broadcast, multicast, or loopback address before it
	// asks the route table. So none of them gets a proxy reply.
	if !sender.IsValid() || sender.IsUnspecified() || sender == target ||
		target == header.IPv4Broadcast || header.IsV4MulticastAddress(target) || header.IsV4LoopbackAddress(target) {
		return false
	}
	policy := s.fib.proxyARP.Load()
	if policy == nil || *policy == nil || !(*policy)(nicID) {
		return false
	}
	s.mu.RLock()
	nic, ok := s.nics[nicID]
	forwarding := ok && isNICForwarding(nic, header.IPv4ProtocolNumber)
	s.mu.RUnlock()
	if !forwarding {
		return false
	}
	rt, err := s.LookupRoute(RouteFlow{InputNIC: nicID, Source: sender}, 0, tcpip.Address{}, target, header.IPv4ProtocolNumber)
	return err == nil && rt.NIC != nicID && rt.RouteType() == tcpip.RouteTypeUnicast
}

// DropGratuitousARPPolicy reports whether a NIC drops gratuitous ARP neighbor
// updates. It models net.ipv4.conf.<link>.drop_gratuitous_arp and
// net.ipv4.conf.all.drop_gratuitous_arp.
type DropGratuitousARPPolicy func(nic tcpip.NICID) bool

// SetDropGratuitousARPPolicy installs the gratuitous ARP drop policy of the
// stack. A stack without a policy accepts gratuitous ARP updates for existing
// neighbor entries. Passing nil clears the policy.
func (s *Stack) SetDropGratuitousARPPolicy(p DropGratuitousARPPolicy) {
	if p == nil {
		s.fib.dropGARP.Store(nil)
		return
	}
	s.fib.dropGARP.Store(&p)
}

// DropGratuitousARP reports whether the NIC drops gratuitous ARP updates.
func (s *Stack) DropGratuitousARP(nicID tcpip.NICID) bool {
	policy := s.fib.dropGARP.Load()
	return policy != nil && *policy != nil && (*policy)(nicID)
}

// IsSubnetBroadcastReadOnly reports whether addr is a subnet-local IPv4
// broadcast address on nicID without taking a reference or acquiring the
// exclusive AddressableEndpointState write lock.
func (s *Stack) IsSubnetBroadcastReadOnly(nicID tcpip.NICID, protocol tcpip.NetworkProtocolNumber, addr netip.Addr) bool {
	if !addr.Is4() || nicID == 0 {
		return false
	}
	s.mu.RLock()
	nic, ok := s.nics[nicID]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	ep, ok := nic.getNetworkEndpoint(protocol).(AddressableEndpoint)
	if !ok {
		return false
	}
	addressEndpoint := ep.AcquireAssignedAddress(addr, false /* allowTemp */, NeverPrimaryEndpoint, true /* readOnly */)
	if addressEndpoint == nil {
		return false
	}
	return header.IsIPv4SubnetBroadcast(addressEndpoint.Subnet(), addr)
}

// FallbackARPSource returns the primary IPv4 address of the first NIC, other
// than exclude and the loopback NIC, that has one. An ARP request leaves a NIC
// that has no IPv4 address with this address as its sender. Linux does the
// same in inet_select_addr(): the host side of a Calico veth has no address, and
// the host still resolves the address of the pod through it.
func (s *Stack) FallbackARPSource(exclude tcpip.NICID) (tcpip.Address, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]tcpip.NICID, 0, len(s.nics))
	for id := range s.nics {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		nic := s.nics[id]
		if id == exclude || nic.IsLoopback() {
			continue
		}
		if addr, err := nic.PrimaryAddress(header.IPv4ProtocolNumber); err == nil && addr.Addr().IsValid() {
			return addr.Addr(), true
		}
	}
	return tcpip.Address{}, false
}
