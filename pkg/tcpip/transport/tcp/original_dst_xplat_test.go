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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestOriginalDestinationOnDualStackListener(t *testing.T) {
	const (
		listenPort   = 8080
		originalPort = 8081
	)
	server4 := netip.MustParsePrefix("192.0.2.2/24")
	server6 := netip.MustParsePrefix("2001:db8::2/64")
	original4 := netip.MustParseAddr("192.0.2.3")
	original6 := netip.MustParseAddr("2001:db8::3")
	newStack := func(link stack.LinkEndpoint, addresses ...netip.Prefix) *stack.Stack {
		clock := faketime.NewManualClock()
		clock.Advance(time.Second)
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			Clock:              clock,
		})
		t.Cleanup(s.Destroy)
		if err := s.CreateNIC(1, link); err != nil {
			t.Fatalf("CreateNIC: %s", err)
		}
		for _, address := range addresses {
			proto := ipv4.ProtocolNumber
			if address.Addr().Is6() {
				proto = ipv6.ProtocolNumber
			}
			pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: address}
			if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress(%s): %s", address, err)
			}
			s.AddRoute(tcpip.Route{Destination: address.Masked(), NIC: 1})
		}
		return s
	}
	clientLink, serverLink := pipe.New("", "", 1500)
	clientStack := newStack(clientLink, netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64"))
	serverStack := newStack(serverLink, server4, server6)
	ipt := serverStack.IPTables()
	for _, dst := range []struct {
		proto            tcpip.NetworkProtocolNumber
		original, target netip.Addr
		filter           stack.IPHeaderFilter
		mask             netip.Addr
	}{
		{ipv4.ProtocolNumber, original4, server4.Addr(), stack.EmptyFilter4(), netip.MustParseAddr("255.255.255.255")},
		{ipv6.ProtocolNumber, original6, server6.Addr(), stack.EmptyFilter6(), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
	} {
		dst.filter.Dst = dst.original
		dst.filter.DstMask = dst.mask
		dst.filter.Protocol = tcp.ProtocolNumber
		dst.filter.CheckProtocol = true
		rule := stack.Rule{
			Filter: dst.filter,
			Target: &stack.DNATTarget{
				NetworkProtocol: dst.proto,
				Addr:            dst.target,
				Port:            listenPort,
				ChangeAddress:   true,
				ChangePort:      true,
			},
		}
		is6 := dst.original.Is6()
		table := ipt.GetTable(stack.NATID, is6)
		table.Rules = append([]stack.Rule{rule}, table.Rules...)
		for hook := range table.BuiltinChains {
			if hook != int(stack.Prerouting) && table.BuiltinChains[hook] != stack.HookUnset {
				table.BuiltinChains[hook]++
			}
			if table.Underflows[hook] != stack.HookUnset {
				table.Underflows[hook]++
			}
		}
		ipt.ReplaceTable(stack.NATID, table, is6)
	}

	var lwq waiter.Queue
	listener, err := serverStack.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &lwq)
	if err != nil {
		t.Fatalf("NewEndpoint(listener): %s", err)
	}
	t.Cleanup(listener.Close)
	listener.SocketOptions().SetV6Only(false)
	if err := listener.Bind(tcpip.FullAddress{Port: listenPort}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	if err := listener.Listen(1); err != nil {
		t.Fatalf("Listen: %s", err)
	}
	accept := func(t *testing.T, proto tcpip.NetworkProtocolNumber, destination netip.AddrPort) tcpip.Endpoint {
		t.Helper()
		client, err := clientStack.NewEndpoint(tcp.ProtocolNumber, proto, new(waiter.Queue))
		if err != nil {
			t.Fatalf("NewEndpoint(client): %s", err)
		}
		t.Cleanup(client.Close)
		entry, ready := waiter.NewChannelEntry(waiter.ReadableEvents)
		lwq.EventRegister(&entry)
		defer lwq.EventUnregister(&entry)
		if err := client.Connect(tcpip.FullAddress{Addr: destination.Addr(), Port: destination.Port()}); err != nil {
			if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
				t.Fatalf("Connect to %s: %s", destination, err)
			}
		}
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for {
			ep, _, err := listener.Accept(nil)
			if err == nil {
				t.Cleanup(ep.Close)
				return ep
			}
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				t.Fatalf("Accept: %s", err)
			}
			select {
			case <-ready:
			case <-timer.C:
				t.Fatalf("Accept: timed out connecting to %s", destination)
			}
		}
	}

	for _, tc := range []struct {
		name     string
		proto    tcpip.NetworkProtocolNumber
		original netip.Addr
	}{
		{"redirected IPv4", ipv4.ProtocolNumber, original4},
		{"redirected IPv6", ipv6.ProtocolNumber, original6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := netip.AddrPortFrom(tc.original, originalPort)
			ep := accept(t, tc.proto, want)
			var opt tcpip.OriginalDestinationOption
			if err := ep.GetSockOpt(&opt); err != nil {
				t.Fatalf("GetSockOpt(OriginalDestination): %s", err)
			}
			if got := netip.AddrPortFrom(opt.Addr, opt.Port); got != want {
				t.Errorf("GetSockOpt(OriginalDestination) = %s, want %s", got, want)
			}
			if tc.proto == ipv4.ProtocolNumber {
				local, err := ep.GetLocalAddress()
				if err != nil {
					t.Fatalf("GetLocalAddress: %s", err)
				}
				remote, err := ep.GetRemoteAddress()
				if err != nil {
					t.Fatalf("GetRemoteAddress: %s", err)
				}
				id := stack.TransportEndpointID{
					Local:  netip.AddrPortFrom(netip.AddrFrom16(local.Addr.As16()), local.Port),
					Remote: netip.AddrPortFrom(netip.AddrFrom16(remote.Addr.As16()), remote.Port),
				}
				addr, port, err := ipt.OriginalDst(id, ipv6.ProtocolNumber, tcp.ProtocolNumber)
				if got := netip.AddrPortFrom(addr, port); err != nil || got != want {
					t.Errorf("OriginalDst with mapped endpoints = (%s, %v), want (%s, nil)", got, err, want)
				}
			}
		})
	}
	t.Run("untracked endpoint", func(t *testing.T) {
		var opt tcpip.OriginalDestinationOption
		if err := listener.GetSockOpt(&opt); err == nil {
			t.Fatal("GetSockOpt(OriginalDestination) succeeded on the listener")
		} else if _, ok := err.(*tcpip.ErrNoSuchFile); !ok {
			t.Errorf("GetSockOpt(OriginalDestination) = %T, want ErrNoSuchFile", err)
		}
	})
}
