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

package netbackend

import (
	"maps"
	"math/rand"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func nicNames(s *stack.Stack) map[tcpip.NICID]string {
	names := make(map[tcpip.NICID]string)
	for id, info := range s.NICInfo() {
		names[id] = info.Name
	}
	return names
}

// ip(8), Docker, and netlink clients find a link by its name. The loopback
// device must also have the interface index 1, as on Linux.
func TestStacksNameTheirNICs(t *testing.T) {
	nat, fwd, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer func() {
		_ = fwd.Close()
		nat.Close()
	}()
	if got, want := nicNames(nat), map[tcpip.NICID]string{1: "lo", 2: "eth0"}; !maps.Equal(got, want) {
		t.Errorf("NAT stack NICs = %v, want %v", got, want)
	}

	// A new guest network namespace gets this stack.
	ns, err := NewLoopbackStack(StackOptions{})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	defer ns.Close()
	if got, want := nicNames(ns), map[tcpip.NICID]string{1: "lo"}; !maps.Equal(got, want) {
		t.Errorf("namespace stack NICs = %v, want %v", got, want)
	}
}

func TestRawSocketsNeedTheOption(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    StackOptions
		wantRaw bool
	}{
		{name: "default", opts: StackOptions{}, wantRaw: false},
		{name: "raw", opts: StackOptions{RawSockets: true}, wantRaw: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewLoopbackStack(tc.opts)
			if err != nil {
				t.Fatalf("NewLoopbackStack: %v", err)
			}
			defer s.Close()
			var wq waiter.Queue
			ep, tcpipErr := s.NewRawEndpoint(header.ICMPv4ProtocolNumber, ipv4.ProtocolNumber, &wq, true)
			if ep != nil {
				ep.Close()
			}
			if got := tcpipErr == nil; got != tc.wantRaw {
				t.Errorf("NewRawEndpoint error = %v, want success %t", tcpipErr, tc.wantRaw)
			}
		})
	}
}

// TestLoopbackStackNonIOUringSocketDivergences documents with plain tcpip
// endpoint calls (no io_uring) why liburing connect-rep and send-zerocopy fail
// outside io_uring under NewLoopbackStack.
func TestLoopbackStackNonIOUringSocketDivergences(t *testing.T) {
	s, err := NewLoopbackStack(StackOptions{})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	defer s.Close()

	// 1. connect-rep: repeated TCP connect to a closed port returns
	//    ErrConnectionRefused first and ErrConnectionAborted on reconnect.
	var wq waiter.Queue
	we, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr)
	wq.EventRegister(&we)
	defer wq.EventUnregister(&we)

	ep, tcpipErr := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if tcpipErr != nil {
		t.Fatalf("NewEndpoint(TCP): %v", tcpipErr)
	}
	defer ep.Close()

	closedAddr := tcpip.FullAddress{
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: 1,
	}
	if err := ep.Connect(closedAddr); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("first Connect unexpected error: %v", err)
		}
		<-ch
		if got := ep.LastError(); got == nil {
			t.Fatalf("first Connect LastError = nil, want ErrConnectionRefused")
		} else if _, ok := got.(*tcpip.ErrConnectionRefused); !ok {
			t.Fatalf("first Connect LastError = %T (%v), want ErrConnectionRefused", got, got)
		}
	}
	if got := ep.Connect(closedAddr); got == nil {
		t.Fatalf("second Connect succeeded, want ErrConnectionAborted")
	} else if _, ok := got.(*tcpip.ErrConnectionAborted); !ok {
		t.Fatalf("second Connect = %T (%v), want ErrConnectionAborted", got, got)
	}

	// 2. send-zerocopy: NewLoopbackStack omits the IPv6 ::1 route, so plain
	//    AF_INET6 connect to ::1 fails before any io_uring submission.
	var wq6 waiter.Queue
	ep6, tcpipErr := s.NewEndpoint(udp.ProtocolNumber, ipv6.ProtocolNumber, &wq6)
	if tcpipErr != nil {
		t.Fatalf("NewEndpoint(UDP6): %v", tcpipErr)
	}
	defer ep6.Close()
	if got := ep6.Connect(tcpip.FullAddress{
		Addr: header.IPv6Loopback,
		Port: 12345,
	}); got == nil {
		t.Fatalf("IPv6 ::1 Connect succeeded on NewLoopbackStack, want route error")
	}
}

func TestReceiveBufferLimitFollowsMemory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mem     uint64
		wantMax int
	}{
		{name: "unlimited", mem: 0, wantMax: tcp.MaxReceiveBufferSize},
		{name: "256MiB", mem: 256 << 20, wantMax: tcp.MaxBufferSize},
		{name: "1GiB", mem: 1 << 30, wantMax: 8 << 20},
		{name: "64GiB", mem: 64 << 30, wantMax: tcp.MaxReceiveBufferSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewLoopbackStack(StackOptions{MemoryBytes: tc.mem})
			if err != nil {
				t.Fatalf("NewLoopbackStack: %v", err)
			}
			defer s.Close()
			var opt tcpip.TCPReceiveBufferSizeRangeOption
			if err := s.TransportProtocolOption(tcp.ProtocolNumber, &opt); err != nil {
				t.Fatalf("TransportProtocolOption: %s", err)
			}
			if opt.Max != tc.wantMax {
				t.Errorf("TCPReceiveBufferSizeRangeOption.Max = %d, want %d", opt.Max, tc.wantMax)
			}
		})
	}
}

func TestStackOptionsIPTablesAppliesWithoutRawSockets(t *testing.T) {
	called := false
	var want *stack.IPTables
	s, err := NewLoopbackStack(StackOptions{
		RawSockets: false,
		IPTables: func(clock tcpip.Clock, rng *rand.Rand) *stack.IPTables {
			called = true
			want = stack.DefaultTables(clock, rng)
			return want
		},
	})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	defer s.Close()
	if !called {
		t.Fatal("StackOptions.IPTables callback was not called when RawSockets=false")
	}
	if s.IPTables() != want {
		t.Fatalf("stack IPTables = %p, want %p from StackOptions.IPTables", s.IPTables(), want)
	}
}
