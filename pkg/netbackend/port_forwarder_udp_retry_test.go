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
	"math"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestPortForwarderUDPRecoversAfterSuppressedRefusal(t *testing.T) {
	for _, tc := range []struct {
		name              string
		reenableICMPStep  bool
		guestPort         uint16
		wantFinalICMPSeen uint64
	}{
		{name: "stays_suppressed", guestPort: 12442, wantFinalICMPSeen: 0},
		{name: "suppressed_then_icmp", reenableICMPStep: true, guestPort: 12444, wantFinalICMPSeen: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newForwardStack(t)
			s.SetICMPBurst(0)
			pf, hostAddr := preBoundUDPForward(t, tc.guestPort)
			pf.Start(s)
			client := newClientSocket(t)
			stats := s.Stats()
			icmp := stats.ICMP.V4

			send := func(payload string) {
				t.Helper()
				if err := client.SetWriteDeadline(time.Now().Add(testTimeout)); err != nil {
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

				waitUntil(t, testTimeout, payload+" refusal completion", func() bool {
					return completion.Value() != before
				})
				if got := stats.UDP.UnknownPortErrors.Value() - unknown; got != 1 {
					t.Fatalf("%q caused %d UDP unknown-port drops, want 1", payload, got)
				}
				if got := icmp.PacketsReceived.DstUnreachable.Value() - refusals; got != wantRefusals {
					t.Fatalf("%q caused %d local ICMP destination-unreachable deliveries, want %d", payload, got, wantRefusals)
				}
			}

			reject("silent probe", icmp.PacketsSent.RateLimited, 0)
			if tc.reenableICMPStep {
				s.SetICMPLimit(math.MaxFloat64)
				// The sent counter advances after synchronous local ICMP delivery.
				reject("refused probe", icmp.PacketsSent.DstUnreachable, 1)
			}

			addr := guestLoopbackAddr(tc.guestPort)
			listener, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("bind guest loopback UDP port %d: %v", tc.guestPort, err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			if err := listener.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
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
			if got := icmp.PacketsReceived.DstUnreachable.Value(); got != tc.wantFinalICMPSeen {
				t.Fatalf("total local ICMP destination-unreachable deliveries = %d, want %d", got, tc.wantFinalICMPSeen)
			}
		})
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

func TestPortForwarderUDPReprobeHandlesRevokedAndCap(t *testing.T) {
	newProvisional := func(t *testing.T, s *stack.Stack, ctx context.Context, client netip.AddrPort, target tcpip.FullAddress) *udpForwardSession {
		t.Helper()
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
			ctx:        ctx,
			clock:      newActivityClock(),
			target:     target,
			rejections: ep.(udpLocalRejections),
		}
		sess.targetState.Store(udpTargetRefused)
		return sess
	}

	t.Run("revoked_session_denied_by_policy", func(t *testing.T) {
		s := newForwardStack(t)
		target := guestFullAddr(12445)
		pf, _ := preBoundUDPForward(t, target.Port)
		policy := NewNATPolicy(compileNATPolicyForTest(t, NATPolicyConfig{
			Egress:  NATPolicyDirectionConfig{Default: "allow"},
			Ingress: NATPolicyDirectionConfig{Default: "allow"},
		}), netip.AddrPort{})
		t.Cleanup(policy.Close)
		pf.natPolicy = policy
		pf.stack = s
		b := pf.udpList[0]
		client := netip.MustParseAddrPort("127.0.0.1:22345")

		flowCtx, untrack, allowed := pf.trackPublishedFlow(header.UDPProtocolNumber, client.Addr(), target)
		if !allowed {
			t.Fatal("initial policy denied published UDP flow")
		}
		sess := newProvisional(t, s, flowCtx, client, target)
		t.Cleanup(untrack)
		t.Cleanup(sess.close)
		b.sessions[client] = sess

		denyAll := compileNATPolicyForTest(t, NATPolicyConfig{
			Egress:  NATPolicyDirectionConfig{Default: "allow"},
			Ingress: NATPolicyDirectionConfig{Default: "deny"},
		})
		if err := policy.Replace(denyAll); err != nil {
			t.Fatalf("Replace policy: %v", err)
		}
		if flowCtx.Err() == nil {
			t.Fatal("policy Replace did not revoke the tracked UDP flow context")
		}

		if got := pf.reprobeUDPSession(b, sess, s, b.rule); got != nil {
			t.Fatalf("reprobeUDPSession returned %+v after policy revocation, want nil", got)
		}
		pf.mu.Lock()
		_, stillPresent := b.sessions[client]
		pf.mu.Unlock()
		if stillPresent {
			t.Error("reprobeUDPSession left the revoked session in b.sessions")
		}
		if _, err := sess.ep.Write(bytes.NewReader([]byte("x")), tcpip.WriteOptions{}); err == nil {
			t.Error("revoked session endpoint stayed open after reprobeUDPSession")
		}
	})

	t.Run("missing_session_respects_max_sessions", func(t *testing.T) {
		s := newForwardStack(t)
		target := guestFullAddr(12446)
		pf, _ := preBoundUDPForward(t, target.Port)
		pf.udpMaxSessions = 1
		pf.stack = s
		b := pf.udpList[0]
		client := netip.MustParseAddrPort("127.0.0.1:22346")
		other := netip.MustParseAddrPort("127.0.0.1:22347")

		stale := newProvisional(t, s, pf.ctx, client, target)
		t.Cleanup(stale.close)
		occupant := newProvisional(t, s, pf.ctx, other, target)
		t.Cleanup(occupant.close)
		b.sessions[other] = occupant

		if got := pf.reprobeUDPSession(b, stale, s, b.rule); got != nil {
			t.Fatalf("reprobeUDPSession returned %+v at udpMaxSessions cap, want nil", got)
		}
		pf.mu.Lock()
		n := len(b.sessions)
		_, opened := b.sessions[client]
		pf.mu.Unlock()
		if n != 1 || opened {
			t.Errorf("b.sessions after capped reprobe = len %d (client present=%t), want len 1 (false)", n, opened)
		}
	})
}
