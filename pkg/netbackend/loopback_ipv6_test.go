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
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
)

func hasNICAddr(s *stack.Stack, nic tcpip.NICID, proto tcpip.NetworkProtocolNumber, want netip.Prefix) bool {
	for _, a := range s.AllAddresses()[nic] {
		if a.Protocol == proto && a.AddressWithPrefix == want {
			return true
		}
	}
	return false
}

func hasRoute(s *stack.Stack, nic tcpip.NICID, dst netip.Prefix) bool {
	for _, r := range s.GetRouteTable() {
		if r.NIC == nic && r.Destination == dst {
			return true
		}
	}
	return false
}

func assertLoopbackHasIPv6(t *testing.T, s *stack.Stack) {
	t.Helper()
	wantV4 := netip.PrefixFrom(header.IPv4Loopback, 8)
	wantV6 := netip.PrefixFrom(header.IPv6Loopback, 128)
	if !hasNICAddr(s, LoopbackNICID, ipv4.ProtocolNumber, wantV4) {
		t.Errorf("lo addresses = %v, want 127.0.0.1/8", s.AllAddresses()[LoopbackNICID])
	}
	if !hasNICAddr(s, LoopbackNICID, ipv6.ProtocolNumber, wantV6) {
		t.Errorf("lo addresses = %v, want ::1/128", s.AllAddresses()[LoopbackNICID])
	}
	if !hasRoute(s, LoopbackNICID, header.IPv4LoopbackSubnet) {
		t.Errorf("route table = %v, want 127.0.0.0/8 through lo", s.GetRouteTable())
	}
	if !hasRoute(s, LoopbackNICID, wantV6) {
		t.Errorf("route table = %v, want ::1/128 through lo", s.GetRouteTable())
	}

	// Verify both bind/listen and actual IPv6 data-plane round-trip through lo.
	ln, err := gonet.ListenTCP(s, tcpip.FullAddress{Addr: header.IPv6Loopback, Port: 15000}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatalf("ListenTCP([::1]:15000): %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		defer conn.Close()
		_, cErr := io.Copy(conn, conn)
		errCh <- cErr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{Addr: header.IPv6Loopback, Port: 15000}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialContextTCP([::1]:15000): %v", err)
	}
	if _, err := cli.Write([]byte("hello-v6")); err != nil {
		cli.Close()
		t.Fatalf("Write: %v", err)
	}
	_ = cli.CloseWrite()
	got, err := io.ReadAll(cli)
	cli.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello-v6" {
		t.Fatalf("echoed %q, want %q", got, "hello-v6")
	}
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("server echo: %v", sErr)
	}
}

func saveLoadStack(t *testing.T, s *stack.Stack, quiesce, resume func()) *stack.Stack {
	t.Helper()
	if quiesce != nil {
		quiesce()
	}
	s.SetRemoveConf(true)
	s.Pause()
	var buf bytes.Buffer
	if _, err := state.Save(context.Background(), &buf, s); err != nil {
		s.Resume()
		if resume != nil {
			resume()
		}
		t.Fatalf("state.Save: %v", err)
	}
	s.Resume()
	if resume != nil {
		resume()
	}
	restored := new(stack.Stack)
	if _, err := state.Load(context.Background(), bytes.NewReader(buf.Bytes()), restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	return restored
}

// lo has ::1/128 and its route, as on Linux, in the stack of a new network
// namespace and in the root stack, and a server can listen and exchange traffic
// on it at once.
func TestLoopbackHasIPv6Loopback(t *testing.T) {
	ns, err := NewLoopbackStack(StackOptions{})
	if err != nil {
		t.Fatalf("NewLoopbackStack: %v", err)
	}
	defer ns.Close()
	nat, fwd, err := NewNATStack(NATConfig{})
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer fwd.Close()
	defer nat.Close()

	t.Run("namespace", func(t *testing.T) { assertLoopbackHasIPv6(t, ns) })
	t.Run("root", func(t *testing.T) { assertLoopbackHasIPv6(t, nat) })

	t.Run("restored loopback stack", func(t *testing.T) {
		restored := saveLoadStack(t, ns, nil, nil)
		defer restored.Destroy()
		if err := AttachRestoredLoopbackStack(restored); err != nil {
			t.Fatalf("AttachRestoredLoopbackStack: %v", err)
		}
		assertLoopbackHasIPv6(t, restored)
	})
}

// A NAT stack configured with loopback DNS stubs configures lo through
// configureNATLoopbackNIC; it must still assign ::1/128, route it, and pass
// IPv6 loopback traffic on both fresh boot and restore.
func TestLoopbackHasIPv6WithLoopbackDNSStub(t *testing.T) {
	cfg := NATConfig{
		DNSStubAddrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53")},
	}
	nat, fwd, err := NewNATStack(cfg)
	if err != nil {
		t.Fatalf("NewNATStack: %v", err)
	}
	defer fwd.Close()
	defer nat.Close()

	t.Run("fresh", func(t *testing.T) {
		assertLoopbackHasIPv6(t, nat)
	})

	t.Run("restored", func(t *testing.T) {
		restored := saveLoadStack(t, nat, fwd.QuiesceForSave, func() { _ = fwd.ResumeAfterSave() })
		defer restored.Destroy()
		tmpStack, fwd2, err := NewNATStack(cfg)
		if err != nil {
			t.Fatalf("NewNATStack restore: %v", err)
		}
		defer tmpStack.Close()
		defer fwd2.Close()
		if err := fwd2.AttachRestoredStack(restored); err != nil {
			t.Fatalf("AttachRestoredStack: %v", err)
		}
		assertLoopbackHasIPv6(t, restored)
	})
}

func TestLoopbackHasIPv6WithPacketLinkAndWireGuard(t *testing.T) {
	t.Run("packet link", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		s, pl, err := NewPacketLinkStack(PacketLinkConfig{
			Conn:        c1,
			GuestIPv4:   netip.MustParsePrefix("10.0.5.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.0.5.1"),
		})
		if err != nil {
			t.Fatalf("NewPacketLinkStack: %v", err)
		}
		defer pl.Close()
		defer s.Close()
		assertLoopbackHasIPv6(t, s)
	})

	t.Run("wireguard with GuestIPv6", func(t *testing.T) {
		wg := &WireGuardEndpoint{
			cfg: WireGuardConfig{
				GuestIPv4: netip.MustParsePrefix("10.10.0.2/24"),
				GuestIPv6: netip.MustParsePrefix("fd00:10::2/64"),
				MTU:       1420,
			},
		}
		s, err := newStack(StackOptions{})
		if err != nil {
			t.Fatalf("newStack: %v", err)
		}
		defer s.Close()
		if err := configureLoopbackNIC(s, LoopbackNICID); err != nil {
			t.Fatalf("configureLoopbackNIC: %v", err)
		}
		tn, err := wg.configureEth0Locked(s)
		if err != nil {
			t.Fatalf("configureEth0Locked: %v", err)
		}
		defer tn.Close()
		assertLoopbackHasIPv6(t, s)
		if !hasRoute(s, Eth0NICID, header.IPv6EmptySubnet) {
			t.Errorf("route table = %v, want ::/0 via eth0", s.GetRouteTable())
		}
	})
}

func TestLoopbackOmitsIPv6OnIPv4OnlyStack(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer s.Close()

	if err := configureLoopbackNIC(s, LoopbackNICID); err != nil {
		t.Fatalf("configureLoopbackNIC on IPv4-only stack: %v", err)
	}
	s.SetRouteTable(withLoopbackRoutes(s))
	if hasNICAddr(s, LoopbackNICID, ipv6.ProtocolNumber, netip.PrefixFrom(header.IPv6Loopback, 128)) {
		t.Errorf("IPv4-only stack unexpectedly has ::1/128 on lo")
	}
	if hasRoute(s, LoopbackNICID, netip.PrefixFrom(header.IPv6Loopback, 128)) {
		t.Errorf("IPv4-only stack unexpectedly has ::1/128 route")
	}
}
