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
	"math"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestPortForwarderUDPRecoversAfterSuppressedRefusal(t *testing.T) {
	const (
		guestPort     = 12442
		packetTimeout = 2 * time.Second
	)
	s := newForwardStack(t)
	s.SetICMPBurst(0)
	pf, hostAddr := preBoundUDPForward(t, guestPort)
	pf.Start(s)
	client := newClientSocket(t)
	stats := s.Stats()
	icmp := stats.ICMP.V4

	send := func(payload string) {
		t.Helper()
		if err := client.SetWriteDeadline(time.Now().Add(packetTimeout)); err != nil {
			t.Fatal(err)
		}
		if _, err := client.WriteToUDP([]byte(payload), hostAddr); err != nil {
			t.Fatalf("send %q to published UDP port: %v", payload, err)
		}
	}
	reject := func(payload string, completion *tcpip.StatCounter, wantRefusals uint64) {
		t.Helper()
		before := completion.Value()
		unknown := stats.UDP.UnknownPortErrors.Value()
		refusals := icmp.PacketsReceived.DstUnreachable.Value()
		send(payload)

		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		deadline := time.NewTimer(packetTimeout)
		defer deadline.Stop()
		for completion.Value() == before {
			select {
			case <-tick.C:
			case <-deadline.C:
				t.Fatalf("guest stack did not finish rejecting %q", payload)
			}
		}
		if got := stats.UDP.UnknownPortErrors.Value() - unknown; got != 1 {
			t.Fatalf("%q caused %d UDP unknown-port drops, want 1", payload, got)
		}
		if got := icmp.PacketsReceived.DstUnreachable.Value() - refusals; got != wantRefusals {
			t.Fatalf("%q caused %d local ICMP destination-unreachable deliveries, want %d", payload, got, wantRefusals)
		}
	}

	reject("silent probe", icmp.PacketsSent.RateLimited, 0)
	s.SetICMPLimit(math.MaxFloat64)
	// The sent counter advances after synchronous local ICMP delivery.
	reject("refused probe", icmp.PacketsSent.DstUnreachable, 1)

	addr := guestLoopbackAddr(guestPort)
	listener, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("bind guest loopback UDP port %d: %v", guestPort, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetReadDeadline(time.Now().Add(packetTimeout)); err != nil {
		t.Fatal(err)
	}
	const marker = "application ready"
	send(marker)
	var buf [64]byte
	n, _, err := listener.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("guest loopback did not receive %q from the original client: %v", marker, err)
	}
	if got := string(buf[:n]); got != marker {
		t.Fatalf("guest loopback received %q, want %q", got, marker)
	}
}

func TestPortForwarderUDPDeliversFirstDatagramAfterSameTargetBind(t *testing.T) {
	target := guestFullAddr(12443)
	for _, tc := range []struct {
		name string
		bind tcpip.FullAddress
	}{
		{"eth0", target},
		{"wildcard", tcpip.FullAddress{Port: target.Port}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newForwardStack(t)
			pf, _ := preBoundUDPForward(t, target.Port)
			pf.stack = s
			b := pf.udpList[0]
			client := netip.MustParseAddrPort("127.0.0.1:12345")

			// Install a provisional session without its reply pump so no read
			// consumes the pending socket error.
			var wq waiter.Queue
			ep, err := s.NewEndpoint(header.UDPProtocolNumber, ipv4.ProtocolNumber, &wq)
			if err != nil {
				t.Fatalf("open forwarding endpoint: %s", err)
			}
			if err := ep.Connect(target); err != nil {
				ep.Close()
				t.Fatalf("connect forwarding endpoint to %+v: %s", target, err)
			}
			sess := &udpForwardSession{
				client:     client,
				guest:      gonet.NewUDPConn(&wq, ep),
				ep:         ep,
				ctx:        pf.ctx,
				clock:      newActivityClock(),
				target:     target,
				rejections: ep.(udpLocalRejections),
			}
			sess.targetState.Store(udpTargetProvisional)
			b.sessions[client] = sess

			// Observing the synchronous ICMP notification leaves LastError intact.
			entry, refused := waiter.NewChannelEntry(waiter.EventErr)
			wq.EventRegister(&entry)
			defer wq.EventUnregister(&entry)
			pf.forwardUDPToGuest(b, sess, []byte("before bind"))
			select {
			case <-refused:
				t.Logf("local port refusal pending on the endpoint connected to %+v", target)
			default:
				t.Fatalf("pre-bind datagram to %+v did not notify the connected endpoint of a refusal", target)
			}

			var listenerWQ waiter.Queue
			listener, err := s.NewEndpoint(header.UDPProtocolNumber, ipv4.ProtocolNumber, &listenerWQ)
			if err != nil {
				t.Fatalf("open guest listener: %s", err)
			}
			defer listener.Close()
			if err := listener.Bind(tc.bind); err != nil {
				t.Fatalf("bind guest listener to %+v: %s", tc.bind, err)
			}

			selected := pf.udpSession(b, client)
			if selected == nil || selected.ep != ep {
				t.Fatalf("binding %+v must keep the endpoint connected to %+v", tc.bind, target)
			}
			const marker = "application ready"
			pf.forwardUDPToGuest(b, selected, []byte(marker))
			var buf bytes.Buffer
			if _, err := listener.Read(&buf, tcpip.ReadOptions{}); err != nil {
				t.Fatalf("guest bound to %+v did not receive the first post-bind datagram %q on the unchanged target %+v: %s", tc.bind, marker, target, err)
			}
			if got := buf.String(); got != marker {
				t.Fatalf("first datagram after binding %+v = %q, want %q", tc.bind, got, marker)
			}
		})
	}
}
