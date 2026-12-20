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

func (s *Stack) neighborCacheOf(nicID tcpip.NICID, protocol tcpip.NetworkProtocolNumber) (*neighborCache, tcpip.Error) {
	s.mu.RLock()
	nic, ok := s.nics[nicID]
	s.mu.RUnlock()
	if !ok {
		return nil, &tcpip.ErrUnknownNICID{}
	}
	linkRes, ok := nic.linkAddrResolvers[protocol]
	if !ok {
		return nil, &tcpip.ErrNotSupported{}
	}
	return &linkRes.neigh, nil
}

// NeighborLookup returns the entry for addr in the neighbor table of a NIC. It
// reads one entry, where Neighbors copies the whole table.
func (s *Stack) NeighborLookup(nicID tcpip.NICID, protocol tcpip.NetworkProtocolNumber, addr tcpip.Address) (NeighborEntry, bool, tcpip.Error) {
	n, err := s.neighborCacheOf(nicID, protocol)
	if err != nil {
		return NeighborEntry{}, false, err
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	entry, ok := n.mu.cache[addr]
	if !ok {
		return NeighborEntry{}, false, nil
	}
	entry.mu.RLock()
	defer entry.mu.RUnlock()
	return entry.mu.neigh, true, nil
}

// unregisterNeighborCaches removes the neighbor caches of the NIC from the
// neighbor tables of the stack, so the entries of a removed link stop counting.
func (n *nic) unregisterNeighborCaches() {
	for protocol, l := range n.linkAddrResolvers {
		if t := n.stack.neighborTables.of(protocol); t != nil {
			t.unregister(&l.neigh)
		}
	}
}

// handleOverrideConfirmationLocked extends neighborEntry.handleConfirmationLocked
// to recover Unreachable (NUD_FAILED) entries on override confirmations (such as
// gratuitous ARP after container IP reuse) and to refresh UpdatedAt when an
// unsolicited override replaces a Stale entry's link address in place.
//
// +checklocks:e.mu.neighborEntryRWMutex
func (e *neighborEntry) handleOverrideConfirmationLocked(linkAddr tcpip.LinkAddress, flags ReachabilityConfirmationFlags) {
	if e.mu.neigh.State == Unreachable && flags.Override && len(linkAddr) != 0 {
		e.mu.neigh.LinkAddr = linkAddr
		if flags.Solicited {
			e.setStateLocked(Reachable)
		} else {
			e.setStateLocked(Stale)
		}
		e.dispatchChangeEventLocked()
		if e.mu.isRouter && !flags.IsRouter && header.IsV6UnicastAddress(e.mu.neigh.Addr) {
			if ep := e.cache.nic.getNetworkEndpoint(header.IPv6ProtocolNumber); ep != nil {
				if ndpEP, ok := ep.(NDPEndpoint); ok {
					ndpEP.InvalidateDefaultRouter(e.mu.neigh.Addr)
				}
			}
		}
		e.mu.isRouter = flags.IsRouter
		return
	}
	if e.mu.neigh.State == Stale && flags.Override && !flags.Solicited && len(linkAddr) != 0 && e.mu.neigh.LinkAddr != linkAddr {
		e.mu.neigh.LinkAddr = linkAddr
		e.mu.neigh.UpdatedAt = e.cache.nic.stack.clock.NowMonotonic()
		e.dispatchChangeEventLocked()
		return
	}
	e.handleConfirmationLocked(linkAddr, flags)
}
