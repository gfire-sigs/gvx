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
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func TestNATRelayEndpointsDoNotRegisterGlobalDanglingEndpoints(t *testing.T) {
	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = hostLn.Close() }()
	hostPort := uint16(hostLn.Addr().(*net.TCPAddr).Port)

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

	cases := []struct {
		name           string
		expectTimeWait bool
		cfg            func(t *testing.T) NATConfig
	}{
		{
			name:           "plain_http10",
			expectTimeWait: true,
			cfg: func(*testing.T) NATConfig {
				return NATConfig{IsolateLAN: false}
			},
		},
		{
			name:           "policy_http10",
			expectTimeWait: true,
			cfg: func(t *testing.T) NATConfig {
				policy := NewNATPolicy(nil, netip.AddrPort{})
				t.Cleanup(policy.Close)
				return NATConfig{
					IsolateLAN: false,
					Policy:     policy,
				}
			},
		},
		{
			name: "interceptor_refuse",
			cfg: func(*testing.T) NATConfig {
				return NATConfig{
					IsolateLAN: false,
					StreamInterceptor: func(_ context.Context, _ string, guestConn, _ net.Conn) error {
						_ = guestConn.SetReadDeadline(time.Now().Add(2 * time.Second))
						var peek [64]byte
						_, _ = guestConn.Read(peek[:])
						return errors.New("policy refused")
					},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(tcpip.GetDanglingEndpoints())
			guestStack, nf, err := NewNATStack(tc.cfg(t))
			if err != nil {
				t.Fatalf("NewNATStack: %v", err)
			}
			defer func() {
				_ = nf.Close()
				guestStack.Destroy()
			}()
			guestStack.SetSkipDanglingEndpoints(true)

			conn, err := gonet.DialTCP(guestStack, tcpip.FullAddress{
				Addr: netip.AddrFrom4([4]byte{10, 0, 2, 2}),
				Port: hostPort,
			}, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatalf("DialTCP: %v", err)
			}
			_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
			_, _ = io.ReadAll(conn)
			_ = conn.Close()

			if tc.expectTimeWait {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) && len(nf.stack.RegisteredEndpoints()) == 0 {
					time.Sleep(10 * time.Millisecond)
				}
				if len(nf.stack.RegisteredEndpoints()) == 0 {
					t.Fatalf("expected host NAT stack to retain a closing/TIME_WAIT relay endpoint")
				}
			}
			if got := len(tcpip.GetDanglingEndpoints()); got != before {
				t.Fatalf("global dangling endpoints grew from %d to %d after host-closed NAT TCP", before, got)
			}

			nf.QuiesceForSave()
			guestStack.SetRemoveConf(true)
			guestStack.Pause()
			var buf bytes.Buffer
			_, saveErr := state.Save(context.Background(), &buf, guestStack)
			guestStack.Resume()
			if saveErr != nil {
				t.Fatalf("state.Save(guestStack): %v", saveErr)
			}
		})
	}
}
