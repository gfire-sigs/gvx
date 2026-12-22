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

package stack_test

import (
	"net/netip"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

const fibLo = tcpip.NICID(3)

// Istio ambient's in-pod policy routing (istio cni/pkg/iptables): marked
// packets use table 100, which delivers everything locally.
const (
	ambientMark  = 0x111
	ambientMask  = 0xfff
	ambientTable = 100
)

// newAmbientStack returns newFibStack with a loopback NIC and the rule and the
// local route that istio-cni adds to every ambient pod:
//
//	ip rule add fwmark 0x111/0xfff pref 32764 lookup 100
//	ip route add local 0.0.0.0/0 dev lo table 100
func newAmbientStack(t *testing.T) *stack.Stack {
	t.Helper()
	s := newFibStack(t)
	if err := s.CreateNICWithOptions(fibLo, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNIC lo: %v", err)
	}
	s.AddRoute(tcpip.Route{
		Destination: fibSubnet(t, 0, 0, 0, 0, 0),
		NIC:         fibLo,
		Table:       ambientTable,
		Type:        tcpip.RouteTypeLocal,
	})
	rule := stack.PolicyRule{Priority: 32764, Action: stack.RuleActionToTable, Table: ambientTable, Mark: ambientMark, MarkMask: ambientMask, SuppressPrefixLen: -1}
	if err := s.AddRule(ipv4.ProtocolNumber, rule, stack.RuleInsert{Excl: true}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	return s
}

// A reply from a pod to the address of a client on another host goes back to
// this stack when it carries the mark, and out of eth0 when it does not.
func TestLocalRouteLoopsMarkedReplyBack(t *testing.T) {
	s := newAmbientStack(t)
	pod, client := fibAddr(10, 0, 0, 2), fibAddr(10, 77, 0, 9)

	r, err := s.FindRouteFlow(stack.RouteFlow{Mark: ambientMark}, 0, pod, client, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("marked FindRouteFlow: %v", err)
	}
	if r.NICID() != fibLo || r.LocalAddress() != pod || r.RemoteAddress() != client {
		t.Errorf("marked route = NIC %d, %s -> %s, want NIC %d (lo), %s -> %s", r.NICID(), r.LocalAddress(), r.RemoteAddress(), fibLo, pod, client)
	}
	r.Release()

	if got, err := outgoingNIC(t, s, stack.RouteFlow{}, client); err != nil || got != fibEth0 {
		t.Errorf("unmarked lookup = (%d, %v), want NIC %d (eth0)", got, err, fibEth0)
	}
}

// Without a local address, a packet that a local route selects keeps its
// destination as its source, as Linux picks it for RTN_LOCAL.
func TestLocalRouteWithoutLocalAddressUsesTheDestination(t *testing.T) {
	s := newAmbientStack(t)
	client := fibAddr(10, 77, 0, 9)
	r, err := s.FindRouteFlow(stack.RouteFlow{Mark: ambientMark}, 0, netip.Addr{}, client, ipv4.ProtocolNumber, false)
	if err != nil {
		t.Fatalf("FindRouteFlow: %v", err)
	}
	defer r.Release()
	if r.NICID() != fibLo || r.LocalAddress() != client {
		t.Errorf("route = NIC %d from %s, want NIC %d (lo) from %s", r.NICID(), r.LocalAddress(), fibLo, client)
	}
}

// "ip route get" answers with the local route itself.
func TestLookupRouteReportsTheLocalRoute(t *testing.T) {
	s := newAmbientStack(t)
	got, err := s.LookupRoute(stack.RouteFlow{Mark: ambientMark}, 0, netip.Addr{}, fibAddr(10, 77, 0, 9), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("LookupRoute: %v", err)
	}
	if got.RouteType() != tcpip.RouteTypeLocal || got.TableID() != ambientTable {
		t.Errorf("LookupRoute = type %d table %d, want type %d (local) table %d", got.RouteType(), got.TableID(), tcpip.RouteTypeLocal, ambientTable)
	}
}

// Replacing a unicast route in place with a local route (and back again) must
// invalidate routeTableCounts.local so IsLocalRouteDestination updates at once.
func TestInsertRouteReplaceUpdatesLocalRouteCount(t *testing.T) {
	s := newFibStack(t)
	if err := s.CreateNICWithOptions(fibLo, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("CreateNIC lo: %v", err)
	}
	dst := fibAddr(10, 88, 0, 9)
	prefix := fibSubnet(t, 10, 88, 0, 0, 16)
	unicast := tcpip.Route{Destination: prefix, NIC: fibEth0}
	if _, err := s.InsertRoute(unicast, stack.RouteInsert{Create: true}); err != nil {
		t.Fatalf("InsertRoute unicast: %v", err)
	}
	// Prime the fast-path routeTableCounts cache with local == 0.
	if s.IsLocalRouteDestination(stack.RouteFlow{}, dst, ipv4.ProtocolNumber) {
		t.Fatalf("IsLocalRouteDestination(%s) = true before replace, want false", dst)
	}

	localRt := tcpip.Route{Destination: prefix, NIC: fibLo, Type: tcpip.RouteTypeLocal}
	if _, err := s.InsertRoute(localRt, stack.RouteInsert{Replace: true}); err != nil {
		t.Fatalf("InsertRoute replace->local: %v", err)
	}
	if !s.IsLocalRouteDestination(stack.RouteFlow{}, dst, ipv4.ProtocolNumber) {
		t.Fatalf("IsLocalRouteDestination(%s) = false after replace->local, want true", dst)
	}

	if _, err := s.InsertRoute(unicast, stack.RouteInsert{Replace: true}); err != nil {
		t.Fatalf("InsertRoute replace->unicast: %v", err)
	}
	if s.IsLocalRouteDestination(stack.RouteFlow{}, dst, ipv4.ProtocolNumber) {
		t.Fatalf("IsLocalRouteDestination(%s) = true after replace->unicast, want false", dst)
	}
}

// When lo is disabled, a local route on dev eth0 must never fall back to
// weakHostRouteRLocked and emit RTN_LOCAL traffic out onto eth0.
func TestLocalRouteWithDisabledLoopbackDoesNotTransmitOnWire(t *testing.T) {
	s := newFibStack(t)
	if err := s.CreateNICWithOptions(fibLo, loopback.New(), stack.NICOptions{Name: "lo", Disabled: true}); err != nil {
		t.Fatalf("CreateNIC disabled lo: %v", err)
	}
	s.AddRoute(tcpip.Route{Destination: fibSubnet(t, 10, 88, 0, 0, 16), NIC: fibEth0, Type: tcpip.RouteTypeLocal})
	r, err := s.FindRouteFlow(stack.RouteFlow{}, fibEth0, fibAddr(10, 0, 0, 2), fibAddr(10, 88, 0, 9), ipv4.ProtocolNumber, false)
	if err == nil {
		r.Release()
		t.Fatalf("FindRouteFlow with disabled lo unexpectedly routed RTN_LOCAL to NIC %d", r.NICID())
	}
}
