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

package tcp_test

import (
	"net/netip"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

const displayPort = 5901

// socketCall is one Bind or Listen call on endpoint ep. inUse is true when
// Linux fails the same call with EADDRINUSE.
type socketCall struct {
	ep     int
	listen bool
	addr   tcpip.Address
	inUse  bool
}

func bindCall(ep int, addr tcpip.Address, inUse bool) socketCall {
	return socketCall{ep: ep, addr: addr, inUse: inUse}
}

func listenCall(ep int, inUse bool) socketCall {
	return socketCall{ep: ep, listen: true, inUse: inUse}
}

// TestBindListenConflictMatchesLinux checks bind and listen conflicts between a
// loopback endpoint and a wildcard endpoint on one port. The inUse values are
// the results of the same calls on Linux 7.0. TigerVNC probes a display port
// with the first case and kills its X server when the bind succeeds.
func TestBindListenConflictMatchesLinux(t *testing.T) {
	wildcard := tcpip.Address{}
	for _, tc := range []struct {
		name      string
		reuseAddr bool
		reusePort bool
		calls     []socketCall
	}{
		{
			name:      "SO_REUSEADDR wildcard bind beside a loopback listener",
			reuseAddr: true,
			calls:     []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name:      "SO_REUSEADDR wildcard bind beside a bound loopback endpoint",
			reuseAddr: true,
			calls:     []socketCall{bindCall(0, loopbackAddr, false), bindCall(1, wildcard, false)},
		},
		{
			name:      "SO_REUSEADDR loopback bind beside a wildcard listener",
			reuseAddr: true,
			calls:     []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, loopbackAddr, true)},
		},
		{
			name:      "SO_REUSEADDR wildcard listens before loopback",
			reuseAddr: true,
			calls:     []socketCall{bindCall(0, loopbackAddr, false), bindCall(1, wildcard, false), listenCall(1, false), listenCall(0, true)},
		},
		{
			name:      "SO_REUSEADDR loopback listens before wildcard",
			reuseAddr: true,
			calls:     []socketCall{bindCall(0, loopbackAddr, false), bindCall(1, wildcard, false), listenCall(0, false), listenCall(1, true)},
		},
		{
			name:      "SO_REUSEPORT wildcard listener beside a loopback listener",
			reusePort: true,
			calls:     []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, false), listenCall(1, false)},
		},
		{
			name:      "SO_REUSEPORT loopback listener beside a loopback listener",
			reusePort: true,
			calls:     []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, loopbackAddr, false), listenCall(1, false)},
		},
		{
			name:  "wildcard bind beside a loopback listener",
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name:  "loopback bind beside a loopback listener",
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, loopbackAddr, true)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLoopbackNICStack(t)
			var eps [2]tcpip.Endpoint
			for i := range eps {
				ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
				if err != nil {
					t.Fatalf("NewEndpoint: %s", err)
				}
				t.Cleanup(ep.Close)
				ep.SocketOptions().SetReuseAddress(tc.reuseAddr)
				ep.SocketOptions().SetReusePort(tc.reusePort)
				eps[i] = ep
			}
			for i, c := range tc.calls {
				var err tcpip.Error
				if c.listen {
					err = eps[c.ep].Listen(1)
				} else {
					err = eps[c.ep].Bind(tcpip.FullAddress{Addr: c.addr, Port: displayPort})
				}
				_, inUse := err.(*tcpip.ErrPortInUse)
				if err != nil && !inUse {
					t.Fatalf("call %d on endpoint %d: %s", i+1, c.ep, err)
				}
				if inUse != c.inUse {
					t.Fatalf("call %d on endpoint %d: got error %v, want ErrPortInUse %t", i+1, c.ep, err, c.inUse)
				}
			}
		})
	}
}

// TestReuseAddrBindBesideConnectedEndpoint checks that a connected endpoint
// does not block a wildcard bind and listen on its local port. Both endpoints
// set SO_REUSEADDR, and Linux 7.0 accepts both calls.
func TestReuseAddrBindBesideConnectedEndpoint(t *testing.T) {
	s, _, _ := newLoopbackStack(t)
	var eps [2]tcpip.Endpoint
	for i := range eps {
		ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint: %s", err)
		}
		t.Cleanup(ep.Close)
		ep.SocketOptions().SetReuseAddress(true)
		eps[i] = ep
	}
	if err := eps[0].Bind(tcpip.FullAddress{Addr: loopbackAddr, Port: clientPort}); err != nil {
		t.Fatalf("Bind(client): %s", err)
	}
	if err := eps[0].Connect(tcpip.FullAddress{Addr: loopbackAddr, Port: serverPort}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("Connect: %s", err)
		}
	}
	if err := eps[1].Bind(tcpip.FullAddress{Port: clientPort}); err != nil {
		t.Fatalf("Bind(wildcard): %s", err)
	}
	if err := eps[1].Listen(1); err != nil {
		t.Fatalf("Listen(wildcard): %s", err)
	}
}

var (
	altIPv4Addr     = tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	loopbackIPv6    = tcpip.AddrFrom16([16]byte{15: 1})
	v4MappedLoopIP6 = tcpip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 127, 13: 0, 14: 0, 15: 1})
)

func newDualStackMultiNICStack(t *testing.T) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(s.Close)

	for _, nic := range []struct {
		id    tcpip.NICID
		addrs []tcpip.ProtocolAddress
	}{
		{
			id: 1,
			addrs: []tcpip.ProtocolAddress{
				{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(loopbackAddr, 32)},
				{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(loopbackIPv6, 128)},
			},
		},
		{
			id: 2,
			addrs: []tcpip.ProtocolAddress{
				{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(altIPv4Addr, 32)},
			},
		},
	} {
		if err := s.CreateNIC(nic.id, loopback.New()); err != nil {
			t.Fatalf("CreateNIC(%d): %s", nic.id, err)
		}
		for _, pa := range nic.addrs {
			if err := s.AddProtocolAddress(nic.id, pa, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%d, %s): %s", nic.id, pa.AddressWithPrefix.Addr(), err)
			}
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})
	return s
}

type epSpec struct {
	netProto     tcpip.NetworkProtocolNumber
	v6Only       bool
	reuseAddr    bool
	reusePort    bool
	bindToDevice tcpip.NICID
}

func TestBindListenConflictExtendedMatrix(t *testing.T) {
	wildcard := tcpip.Address{}
	for _, tc := range []struct {
		name  string
		specs [2]epSpec
		calls []socketCall
	}{
		{
			name: "dual-stack IPv6 wildcard listener blocks IPv4 loopback bind with SO_REUSEADDR",
			specs: [2]epSpec{
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, loopbackAddr, true)},
		},
		{
			name: "IPv4 loopback listener blocks dual-stack IPv6 wildcard bind with SO_REUSEADDR",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true},
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "V6Only IPv6 wildcard listener allows IPv4 loopback bind and listen",
			specs: [2]epSpec{
				{netProto: ipv6.ProtocolNumber, v6Only: true, reuseAddr: true},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, loopbackAddr, false), listenCall(1, false)},
		},
		{
			name: "IPv6 loopback listener blocks IPv6 wildcard bind with SO_REUSEADDR",
			specs: [2]epSpec{
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, loopbackIPv6, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "IPv4-mapped IPv6 listener blocks IPv4 wildcard bind with SO_REUSEADDR",
			specs: [2]epSpec{
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, v4MappedLoopIP6, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "IPv4-mapped IPv6 listener blocks dual-stack IPv6 wildcard bind with SO_REUSEADDR",
			specs: [2]epSpec{
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
				{netProto: ipv6.ProtocolNumber, v6Only: false, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, v4MappedLoopIP6, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "distinct specific IPv4 addresses on two NICs both listen",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true},
			},
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, altIPv4Addr, false), listenCall(1, false)},
		},
		{
			name: "SO_BINDTODEVICE nic1 specific listener blocks unbound wildcard bind",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 1},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 0},
			},
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "unbound wildcard listener blocks SO_BINDTODEVICE nic1 specific bind",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 0},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 1},
			},
			calls: []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, loopbackAddr, true)},
		},
		{
			name: "unbound wildcard listener blocks SO_BINDTODEVICE nic1 wildcard bind",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 0},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 1},
			},
			calls: []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "SO_BINDTODEVICE nic1 and nic2 wildcard listeners do not conflict",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 1},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 2},
			},
			calls: []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, wildcard, false), listenCall(1, false)},
		},
		{
			name: "SO_BINDTODEVICE same nic1 specific listener blocks nic1 wildcard bind",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 1},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, bindToDevice: 1},
			},
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "asymmetric SO_REUSEPORT on listener only rejects non-REUSEPORT bind",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, reusePort: true},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, reusePort: false},
			},
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "asymmetric SO_REUSEPORT on second socket only rejects bind",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, reusePort: false},
				{netProto: ipv4.ProtocolNumber, reuseAddr: true, reusePort: true},
			},
			calls: []socketCall{bindCall(0, loopbackAddr, false), listenCall(0, false), bindCall(1, wildcard, true)},
		},
		{
			name: "SO_REUSEPORT wildcard listener first allows loopback bind and listen",
			specs: [2]epSpec{
				{netProto: ipv4.ProtocolNumber, reusePort: true},
				{netProto: ipv4.ProtocolNumber, reusePort: true},
			},
			calls: []socketCall{bindCall(0, wildcard, false), listenCall(0, false), bindCall(1, loopbackAddr, false), listenCall(1, false)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDualStackMultiNICStack(t)
			var eps [2]tcpip.Endpoint
			for i, spec := range tc.specs {
				ep, err := s.NewEndpoint(tcp.ProtocolNumber, spec.netProto, new(waiter.Queue))
				if err != nil {
					t.Fatalf("NewEndpoint(%d): %s", i, err)
				}
				t.Cleanup(ep.Close)
				if spec.netProto == ipv6.ProtocolNumber {
					ep.SocketOptions().SetV6Only(spec.v6Only)
				}
				ep.SocketOptions().SetReuseAddress(spec.reuseAddr)
				ep.SocketOptions().SetReusePort(spec.reusePort)
				if spec.bindToDevice != 0 {
					if err := ep.SocketOptions().SetBindToDevice(int32(spec.bindToDevice)); err != nil {
						t.Fatalf("SetBindToDevice(%d): %s", spec.bindToDevice, err)
					}
				}
				eps[i] = ep
			}
			for i, c := range tc.calls {
				var err tcpip.Error
				if c.listen {
					err = eps[c.ep].Listen(1)
				} else {
					err = eps[c.ep].Bind(tcpip.FullAddress{Addr: c.addr, Port: displayPort})
				}
				_, inUse := err.(*tcpip.ErrPortInUse)
				if err != nil && !inUse {
					t.Fatalf("call %d on endpoint %d: %s", i+1, c.ep, err)
				}
				if inUse != c.inUse {
					t.Fatalf("call %d on endpoint %d: got error %v, want ErrPortInUse %t", i+1, c.ep, err, c.inUse)
				}
			}
		})
	}
}

func TestClosedListenerAllowsOverlappingBind(t *testing.T) {
	s := newLoopbackNICStack(t)
	ep0, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint(0): %s", err)
	}
	ep0.SocketOptions().SetReuseAddress(true)
	if err := ep0.Bind(tcpip.FullAddress{Addr: loopbackAddr, Port: displayPort}); err != nil {
		t.Fatalf("Bind(0): %s", err)
	}
	if err := ep0.Listen(1); err != nil {
		t.Fatalf("Listen(0): %s", err)
	}
	ep0.Close()

	ep1, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
	if err != nil {
		t.Fatalf("NewEndpoint(1): %s", err)
	}
	t.Cleanup(ep1.Close)
	ep1.SocketOptions().SetReuseAddress(true)
	if err := ep1.Bind(tcpip.FullAddress{Port: displayPort}); err != nil {
		t.Fatalf("Bind(1) after close: %s", err)
	}
	if err := ep1.Listen(1); err != nil {
		t.Fatalf("Listen(1) after close: %s", err)
	}
}

func TestConcurrentOverlappingListenAllowsExactlyOne(t *testing.T) {
	for iter := range 20 {
		s := newLoopbackNICStack(t)
		var eps [2]tcpip.Endpoint
		addrs := [2]tcpip.Address{loopbackAddr, {}}
		for i := range eps {
			ep, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
			if err != nil {
				t.Fatalf("iter %d NewEndpoint(%d): %s", iter, i, err)
			}
			ep.SocketOptions().SetReuseAddress(true)
			if err := ep.Bind(tcpip.FullAddress{Addr: addrs[i], Port: displayPort}); err != nil {
				ep.Close()
				t.Fatalf("iter %d Bind(%d): %s", iter, i, err)
			}
			eps[i] = ep
		}

		start := make(chan struct{})
		var errs [2]tcpip.Error
		var wg sync.WaitGroup
		for i := range eps {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				errs[idx] = eps[idx].Listen(1)
			}(i)
		}
		close(start)
		wg.Wait()

		for _, ep := range eps {
			ep.Close()
		}

		succeeded := 0
		inUseCount := 0
		for i, err := range errs {
			if err == nil {
				succeeded++
			} else if _, ok := err.(*tcpip.ErrPortInUse); ok {
				inUseCount++
			} else {
				t.Fatalf("iter %d Listen(%d): unexpected error %s", iter, i, err)
			}
		}
		if succeeded != 1 || inUseCount != 1 {
			t.Fatalf("iter %d: got succeeded=%d inUse=%d (errs=%v), want 1 and 1", iter, succeeded, inUseCount, errs)
		}
	}
}
