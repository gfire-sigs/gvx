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

package netstack

import (
	"context"
	"fmt"
	"net/netip"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/packetsocket"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

type restoredStackCreator struct {
	root   *Stack
	nextID atomic.Uint64
}

// NewStackCreator returns a savable inet.NetworkStackCreator that constructs
// isolated child network namespace stacks configured from root.
func NewStackCreator(root *Stack) inet.NetworkStackCreator {
	return &restoredStackCreator{root: root}
}

func (c *restoredStackCreator) CreateStack() (inet.Stack, error) {
	var clock tcpip.Clock
	var baseID uint64
	if c.root != nil {
		baseID = c.root.id
		if c.root.Stack != nil {
			clock = c.root.Stack.Clock()
		}
	}
	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
		RawFactory:               &raw.EndpointFactory{},
		Clock:                    clock,
		HandleLocal:              true,
		AllowPacketEndpointWrite: true,
		DefaultIPTables:          netfilter.DefaultLinuxTables,
	})
	loEP := packetsocket.New(ethernet.New(loopback.New()))
	if err := st.CreateNICWithOptions(1, loEP, stack.NICOptions{
		Name:               "lo",
		DeliverLinkPackets: true,
	}); err != nil {
		st.Destroy()
		return nil, fmt.Errorf("create loopback NIC: %s", err)
	}
	lo4 := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 8),
	}
	if err := st.AddProtocolAddress(1, lo4, stack.AddressProperties{}); err != nil {
		st.Destroy()
		return nil, fmt.Errorf("add IPv4 loopback address: %s", err)
	}
	lo6 := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(header.IPv6Loopback, 128),
	}
	if err := st.AddProtocolAddress(1, lo6, stack.AddressProperties{}); err != nil {
		st.Destroy()
		return nil, fmt.Errorf("add IPv6 loopback address: %s", err)
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: lo4.AddressWithPrefix.Masked(), NIC: 1},
		{Destination: lo6.AddressWithPrefix.Masked(), NIC: 1},
	})
	nsStack := NewStack(st, baseID+c.nextID.Add(1))
	if c.root != nil {
		_ = nsStack.InheritForwarding(c.root)
		nsStack.InheritRPFilter(c.root)
		nsStack.InitConntrackLimit(c.root)
	}
	return nsStack, nil
}

func (*restoredStackCreator) StateTypeName() string {
	return "pkg/sentry/socket/netstack.restoredStackCreator"
}

func (*restoredStackCreator) StateFields() []string {
	return []string{"root", "nextID"}
}

func (c *restoredStackCreator) StateSave(sink state.Sink) {
	id := c.nextID.Load()
	sink.Save(0, &c.root)
	sink.SaveUint64(1, &id)
}

func (c *restoredStackCreator) StateLoad(_ context.Context, src state.Source) {
	var id uint64
	src.Load(0, &c.root)
	src.LoadUint64(1, &id)
	c.nextID.Store(id)
}

// RestoreNetworkNamespaceCreator returns a NetworkStackCreator that creates
// child network namespace stacks configured from s.
func (s *Stack) RestoreNetworkNamespaceCreator() inet.NetworkStackCreator {
	return &restoredStackCreator{root: s}
}

// EnsureInterfaceEventSubscriber sets sub as the interface event subscriber
// when none is registered yet.
func (s *Stack) EnsureInterfaceEventSubscriber(sub inet.InterfaceEventSubscriber) {
	if s.eventSubscriber == nil {
		s.eventSubscriber = sub
	}
}

// RestoreChildStack wires runtime policies and shared kernel limits on a
// restored child network namespace stack from rootStack.
func (s *Stack) RestoreChildStack(rootStack inet.Stack) {
	s.bindStackPolicies()
	if root, ok := rootStack.(*Stack); ok && root != nil {
		s.InitConntrackLimit(root)
	}
}

func (s *Stack) ensureLinuxIPTables() {
	if s.Stack != nil && s.Stack.IPTables() == nil {
		s.Stack.SetIPTables(netfilter.DefaultLinuxTables(s.Stack.Clock(), s.Stack.InsecureRNG()))
	}
}

// SetChildStackCallbacks forwards child stack lifecycle callbacks to the
// underlying tcpip.Stack.
func (s *Stack) SetChildStackCallbacks(pause, resume, restore func()) {
	if s != nil && s.Stack != nil {
		s.Stack.SetChildStackCallbacks(pause, resume, restore)
	}
}

// SetChildLinkCallbacks forwards child link-endpoint pause/resume callbacks to
// the underlying tcpip.Stack.
func (s *Stack) SetChildLinkCallbacks(pauseLinks, resumeLinks func()) {
	if s != nil && s.Stack != nil {
		s.Stack.SetChildLinkCallbacks(pauseLinks, resumeLinks)
	}
}

// PauseLinkEndpoints pauses pausable link endpoints on s.
func (s *Stack) PauseLinkEndpoints() {
	if s != nil && s.Stack != nil {
		s.Stack.PauseLinkEndpoints()
	}
}

// PauseProtocolsAndClock pauses clocks and transport protocols on s.
func (s *Stack) PauseProtocolsAndClock() {
	if s != nil && s.Stack != nil {
		s.Stack.PauseProtocolsAndClock()
	}
}

// ResumeProtocolsAndClock resumes endpoints, hooks, transport protocols, and
// clocks on s without resuming pausable link endpoints.
func (s *Stack) ResumeProtocolsAndClock() {
	if s != nil && s.Stack != nil {
		s.Stack.ResumeProtocolsAndClock()
	}
}

// ResumeLinkEndpoints resumes pausable link endpoints on s.
func (s *Stack) ResumeLinkEndpoints() {
	if s != nil && s.Stack != nil {
		s.Stack.ResumeLinkEndpoints()
	}
}

// RestoreWithoutLinks restores NICs, routes, endpoints, and transport
// protocols on s without starting pausable link endpoints.
func (s *Stack) RestoreWithoutLinks() {
	if s != nil && s.Stack != nil {
		s.Stack.RestoreWithoutLinks()
	}
}

func init() {
	state.RegisterNoHooks((*restoredStackCreator)(nil))
}
