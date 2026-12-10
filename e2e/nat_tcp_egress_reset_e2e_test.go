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

//go:build darwin || windows || linux

package e2e

import (
	"net"
	"net/netip"
	"strconv"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

// TestE2ENATTCPEgressReset connects from a real guest to a host listener that
// TCPEgressFilter denies. By default the NAT drops the SYN, so the connect
// stays silent. With TCPEgressReset the guest sees ECONNREFUSED at once. The
// test asserts what the guest sees. A unit test of pkg/netbackend counts the
// host dials.
func TestE2ENATTCPEgressReset(t *testing.T) {
	forEachNodeBackend(t, func(t *testing.T, b gateBackend, bin string) {
		for _, tc := range []struct {
			name  string
			reset bool
			want  string
		}{
			{"drop by default", false, "dropped"},
			{"reset when asked", true, "refused"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// The kernel completes the handshake of a host dial in the
				// backlog, so the listener needs no Accept.
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen on the host: %v", err)
				}
				defer ln.Close()
				port := uint16(ln.Addr().(*net.TCPAddr).Port)
				code, out := runNodeProbe(t, b, bin, func(cfg *gvx.Config) {
					cfg.NetworkMode = gvx.NetModeNAT
					cfg.TCPEgressFilter = func(dst netip.AddrPort) bool { return dst.Port() != port }
					cfg.TCPEgressReset = tc.reset
				}, "dial", tc.want, net.JoinHostPort("10.0.2.2", strconv.Itoa(int(port))))
				requireNodeChecks(t, code, out, "dial")
			})
		}
	})
}
