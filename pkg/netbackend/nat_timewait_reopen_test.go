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
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// dialSameGuestPort binds localAddr and dials remoteAddr, waiting briefly only
// for guestStack's passive StateLastAck to release localAddr.Port before
// attempting the TCP handshake (hostStack remains in StateTimeWait for 60s).
func dialSameGuestPort(t *testing.T, s *stack.Stack, localAddr, remoteAddr tcpip.FullAddress) (*gonet.TCPConn, error) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		conn, err := gonet.DialTCPWithBind(ctx, s, localAddr, remoteAddr, ipv4.ProtocolNumber)
		cancel()
		if err != nil && strings.Contains(err.Error(), "port is in use") && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
			continue
		}
		return conn, err
	}
}

// TestNATForwarderReopensTimeWaitOnSameSourcePort verifies that when a host TCP
// server closes first (leaving the NAT host stack in StateTimeWait while the
// guest immediately releases its ephemeral port), an immediate guest reconnect
// reusing the exact same 4-tuple succeeds instead of timing out for 60s.
func TestNATForwarderReopensTimeWaitOnSameSourcePort(t *testing.T) {
	runCase := func(t *testing.T, cfg NATConfig, uploadBytes int, iterations int) {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		hostPort := uint16(ln.Addr().(*net.TCPAddr).Port)

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if uploadBytes > 0 {
						if _, err := io.CopyN(io.Discard, conn, int64(uploadBytes)); err != nil {
							return
						}
					}
					// Server writes response and closes first so hostStack enters StateTimeWait.
					_, _ = conn.Write([]byte("OK\n"))
				}(c)
			}
		}()

		s, nf, err := NewNATStack(cfg)
		if err != nil {
			t.Fatalf("NewNATStack: %v", err)
		}
		t.Cleanup(func() {
			_ = nf.Close()
			s.Close()
		})

		localAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
			Port: 40123,
		}
		remoteAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}),
			Port: hostPort,
		}
		payload := bytes.Repeat([]byte("a"), uploadBytes)

		for i := range iterations {
			conn, err := dialSameGuestPort(t, s, localAddr, remoteAddr)
			if err != nil {
				t.Fatalf("iteration %d: dial reusing source port %d failed: %v", i, localAddr.Port, err)
			}
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				_ = conn.Close()
				t.Fatalf("iteration %d: SetDeadline: %v", i, err)
			}
			if len(payload) > 0 {
				if _, err := conn.Write(payload); err != nil {
					_ = conn.Close()
					t.Fatalf("iteration %d: Write(%d): %v", i, len(payload), err)
				}
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil || string(got) != "OK\n" {
				t.Fatalf("iteration %d: ReadAll = %q, %v; want %q", i, got, err, "OK\n")
			}
		}
	}

	t.Run("plain_small", func(t *testing.T) {
		runCase(t, NATConfig{}, 0, 10)
	})
	t.Run("plain_large_upload_isn_behind_rcvnxt", func(t *testing.T) {
		// 1 MiB upload advances hostStack RcvNxt past a fresh ISN for ~67ms.
		runCase(t, NATConfig{}, 1<<20, 4)
	})
	t.Run("shaped_bandwidth", func(t *testing.T) {
		shaper := NewBandwidthShaper(BandwidthRates{TXBPS: 100 << 20, RXBPS: 100 << 20})
		t.Cleanup(shaper.Close)
		runCase(t, NATConfig{Bandwidth: shaper}, 0, 6)
	})
	t.Run("policy_enforced_on_reopen", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		hostPort := uint16(ln.Addr().(*net.TCPAddr).Port)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_, _ = conn.Write([]byte("OK\n"))
				}(c)
			}
		}()

		portStr := strconv.Itoa(int(hostPort))
		policy := NewNATPolicy(compileNATPolicyForTest(t, NATPolicyConfig{
			Egress: NATPolicyDirectionConfig{
				Default: "deny",
				Rules: []NATPolicyRule{
					{Action: "allow", CIDR: "10.0.2.2/32", Protocol: "tcp", Ports: portStr},
					{Action: "allow", CIDR: "127.0.0.1/32", Protocol: "tcp", Ports: portStr},
				},
			},
			Ingress: NATPolicyDirectionConfig{Default: "deny"},
		}), netip.AddrPort{})
		t.Cleanup(policy.Close)

		s, nf, err := NewNATStack(NATConfig{Policy: policy})
		if err != nil {
			t.Fatalf("NewNATStack: %v", err)
		}
		t.Cleanup(func() {
			_ = nf.Close()
			s.Close()
		})

		localAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 15}),
			Port: 40124,
		}
		remoteAddr := tcpip.FullAddress{
			NIC:  Eth0NICID,
			Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 2}),
			Port: hostPort,
		}

		// First two dials reuse the same 4-tuple under allow policy.
		for i := range 2 {
			conn, err := dialSameGuestPort(t, s, localAddr, remoteAddr)
			if err != nil {
				t.Fatalf("allowed dial %d: %v", i, err)
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil || string(got) != "OK\n" {
				t.Fatalf("allowed dial %d ReadAll = %q, %v", i, got, err)
			}
		}

		// Deny policy must reject the third dial reusing the same 4-tuple.
		if err := policy.Replace(compileNATPolicyForTest(t, NATPolicyConfig{
			Egress:  NATPolicyDirectionConfig{Default: "deny"},
			Ingress: NATPolicyDirectionConfig{Default: "deny"},
		})); err != nil {
			t.Fatalf("policy.Replace: %v", err)
		}
		conn, err := dialSameGuestPort(t, s, localAddr, remoteAddr)
		if err == nil {
			_ = conn.Close()
			t.Fatal("dial reusing TIME_WAIT 4-tuple succeeded after policy switched to deny")
		}
	})
}
