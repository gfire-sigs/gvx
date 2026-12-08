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
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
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
