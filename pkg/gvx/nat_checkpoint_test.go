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

package gvx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func startHTTP10CloseServer(t *testing.T) uint16 {
	t.Helper()
	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = hostLn.Close() })

	go func() {
		for {
			c, aErr := hostLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				var req [64]byte
				_, _ = conn.Read(req[:])
				_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\nhello"))
			}(c)
		}
	}()
	return uint16(hostLn.Addr().(*net.TCPAddr).Port)
}

func TestCheckpointStreamAfterNATOutboundHostClose(t *testing.T) {
	hostPort := startHTTP10CloseServer(t)
	cacheDir, regURL, imgRef := buildControlTestImage(t)

	cases := []struct {
		name         string
		interceptor  func(holdReady chan<- struct{}) netbackend.StreamInterceptor
		leaveRunning bool
		holdPeer     bool
	}{
		{
			name: "plain_nat_stop",
		},
		{
			name:         "plain_nat_leave_running",
			leaveRunning: true,
		},
		{
			name: "interceptor_refuse_deadline",
			interceptor: func(chan<- struct{}) netbackend.StreamInterceptor {
				return func(_ context.Context, _ string, guestConn, _ net.Conn) error {
					_ = guestConn.SetReadDeadline(time.Now().Add(2 * time.Second))
					var peek [64]byte
					_, _ = guestConn.Read(peek[:])
					return errors.New("refused by policy")
				}
			},
		},
		{
			name:     "interceptor_refuse_with_active_peer_deadline",
			holdPeer: true,
			interceptor: func(holdReady chan<- struct{}) netbackend.StreamInterceptor {
				return func(ctx context.Context, _ string, guestConn, _ net.Conn) error {
					_ = guestConn.SetReadDeadline(time.Now().Add(2 * time.Second))
					var peek [64]byte
					n, _ := guestConn.Read(peek[:])
					if string(peek[:n]) == "HOLD" {
						// Keep this relay blocked in guestConn.Read with a ChannelNotifier
						// until the sandbox context cancels or the peer closes.
						_ = guestConn.SetReadDeadline(time.Time{})
						stop := context.AfterFunc(ctx, func() { _ = guestConn.Close() })
						defer stop()
						close(holdReady)
						var hold [16]byte
						_, _ = guestConn.Read(hold[:])
						return nil
					}
					return errors.New("refused by policy")
				}
			},
		},
		{
			name: "interceptor_relay_deadline",
			interceptor: func(chan<- struct{}) netbackend.StreamInterceptor {
				return func(ctx context.Context, _ string, guestConn, hostConn net.Conn) error {
					_ = guestConn.SetReadDeadline(time.Now().Add(2 * time.Second))
					var peek [64]byte
					n, rErr := guestConn.Read(peek[:])
					_ = guestConn.SetReadDeadline(time.Time{})
					if n > 0 {
						_, _ = hostConn.Write(peek[:n])
					}
					if rErr != nil && !errors.Is(rErr, io.EOF) {
						return rErr
					}
					done := make(chan struct{}, 2)
					go func() {
						_, _ = io.Copy(hostConn, guestConn)
						done <- struct{}{}
					}()
					go func() {
						_, _ = io.Copy(guestConn, hostConn)
						done <- struct{}{}
					}()
					select {
					case <-done:
					case <-ctx.Done():
					}
					return nil
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			holdReady := make(chan struct{})
			var interceptor netbackend.StreamInterceptor
			if tc.interceptor != nil {
				interceptor = tc.interceptor(holdReady)
			}
			rs := startControlTestSandbox(t, Config{
				Name:              "nat-ckpt-" + tc.name,
				OCIImage:          imgRef,
				OCICacheDir:       cacheDir,
				RegistryBaseURL:   regURL,
				NetworkMode:       NetModeNAT,
				IsolateLAN:        false,
				StreamInterceptor: interceptor,
			})
			rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			st := guestStack(rs.sb)
			if tc.holdPeer {
				holdConn, hErr := gonet.DialTCP(st, tcpip.FullAddress{
					Addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}),
					Port: hostPort,
				}, ipv4.ProtocolNumber)
				if hErr != nil {
					t.Fatalf("DialTCP(hold): %v", hErr)
				}
				defer func() { _ = holdConn.Close() }()
				if _, err := holdConn.Write([]byte("HOLD")); err != nil {
					t.Fatalf("holdConn.Write: %v", err)
				}
				select {
				case <-holdReady:
				case <-ctx.Done():
					t.Fatalf("timed out waiting for hold peer interceptor")
				}
			}

			conn, err := gonet.DialTCP(st, tcpip.FullAddress{
				Addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}),
				Port: hostPort,
			}, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("DialTCP: %v", err)
			}
			_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
			_, _ = io.ReadAll(conn)
			_ = conn.Close()

			if err := rs.sb.CheckpointStream(ctx, CheckpointOptions{LeaveRunning: tc.leaveRunning}, io.Discard); err != nil {
				t.Fatalf("CheckpointStream: %v", err)
			}
		})
	}
}

func TestCheckpointStreamIsolatedFromSecondSandboxDanglingTCP(t *testing.T) {
	hostPort := startHTTP10CloseServer(t)
	cacheDir, regURL, imgRef := buildControlTestImage(t)

	sbA := startControlTestSandbox(t, Config{
		Name:            "nat-ckpt-iso-a",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
		IsolateLAN:      false,
	})
	sbA.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)

	sbB := startControlTestSandbox(t, Config{
		Name:            "nat-ckpt-iso-b",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		NetworkMode:     NetModeNAT,
		IsolateLAN:      false,
	})
	sbB.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)

	// Drive a host-closed NAT HTTP/1.0 exchange on sandbox B while sandbox A
	// checkpoints concurrently. Sandbox A must not serialize sandbox B's
	// NAT relay or guest endpoints.
	connB, err := gonet.DialTCP(guestStack(sbB.sb), tcpip.FullAddress{
		Addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}),
		Port: hostPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP(sandbox B): %v", err)
	}
	_, _ = connB.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_, _ = io.ReadAll(connB)
	_ = connB.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := sbA.sb.CheckpointStream(ctx, CheckpointOptions{LeaveRunning: true}, io.Discard); err != nil {
		t.Fatalf("CheckpointStream(sandbox A): %v", err)
	}
}
