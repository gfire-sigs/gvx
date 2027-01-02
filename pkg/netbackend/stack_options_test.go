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
	"bytes"
	"maps"
	"math/rand"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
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

// TestLoopbackStackNonIOUringSocketDivergences pins, without io_uring, the two
// netstack differences from Linux that the liburing gate expects in its tests
// connect-rep and send-zerocopy. When a subtest fails because the difference
// is gone, remove the matching expectation and variant patch from
// e2e/testdata/liburing/<version>.
func TestLoopbackStackNonIOUringSocketDivergences(t *testing.T) {
	s, err := NewLoopbackStack(StackOptions{})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	defer s.Close()
	closedPort := tcpip.FullAddress{Addr: header.IPv4Loopback, Port: 1}

	// Linux refuses the second connect again.
	t.Run("tcp_reconnect_after_refusal", func(t *testing.T) {
		var wq waiter.Queue
		we, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr)
		wq.EventRegister(&we)
		defer wq.EventUnregister(&we)
		ep, tcpipErr := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
		if tcpipErr != nil {
			t.Fatalf("NewEndpoint: %v", tcpipErr)
		}
		defer ep.Close()
		if _, ok := ep.Connect(closedPort).(*tcpip.ErrConnectStarted); !ok {
			t.Fatal("first Connect did not start")
		}
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Fatal("the refused Connect reported no event")
		}
		first := ep.LastError()
		if _, ok := first.(*tcpip.ErrConnectionRefused); !ok {
			t.Fatalf("first Connect = %v, want ErrConnectionRefused", first)
		}
		second := ep.Connect(closedPort)
		if _, ok := second.(*tcpip.ErrConnectionAborted); !ok {
			t.Errorf("second Connect = %v, want ErrConnectionAborted", second)
		}
	})

	// Linux corks the datagram.
	t.Run("udp_msg_more", func(t *testing.T) {
		var wq waiter.Queue
		ep, tcpipErr := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
		if tcpipErr != nil {
			t.Fatalf("NewEndpoint: %v", tcpipErr)
		}
		defer ep.Close()
		send := func(more bool) tcpip.Error {
			_, err := ep.Write(bytes.NewReader([]byte("x")), tcpip.WriteOptions{To: &closedPort, More: more})
			return err
		}
		if err := send(false); err != nil {
			t.Fatalf("Write without More: %v", err)
		}
		corked := send(true)
		if _, ok := corked.(*tcpip.ErrInvalidOptionValue); !ok {
			t.Errorf("Write with More = %v, want ErrInvalidOptionValue", corked)
		}
	})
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
