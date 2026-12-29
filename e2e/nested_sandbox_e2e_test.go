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

package e2e

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

const nestScript = `set -e
apk add --no-cache iproute2 >/dev/null
ip netns add client
ip netns add gateway
ip link add v0 type veth peer name v1
ip link set v0 netns client
ip link set v1 netns gateway
ip -n client addr add 10.77.0.2/24 dev v0
ip -n client link set v0 up
ip -n client route add default via 10.77.0.1
ip -n gateway addr add 10.77.0.1/24 dev v1
ip -n gateway link set v1 up
cp /workspace/nestprobe /usr/local/bin/nestprobe
chmod 755 /usr/local/bin/nestprobe
nestprobe
`

// TestE2ENestedSandbox checks what container runtimes and runsc need: keyrings that
// are freed, attributes through an open cgroup directory, a device filter that is
// replaced, packet sockets with segments, an overlay with single lower
// directories, and nftables with the message order of
// github.com/google/nftables: a batch gets one datagram for each answer, and
// its rules apply to the namespace where the socket was opened. The redirect
// keeps SO_ORIGINAL_DST, and the refused connection ends at once.
func TestE2ENestedSandbox(t *testing.T) {
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			requireRegistry(t)
			data, err := os.ReadFile(acceptprog.BuildNestProbe(t, hostArch()))
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "nestprobe"), data, 0o755); err != nil {
				t.Fatal(err)
			}
			out := mustRunGuest(t, guestSpec{
				plat: b.plat, image: "alpine:3.20", argv: []string{"sh", "-c", nestScript}, workspace: dir,
				net: gvx.NetModeNAT, netRaw: true, packetWrite: true, nftables: true, timeout: 3 * time.Minute,
			})
			requireContains(t, "guest output", out, "PASS install\n", "PASS redirect\n", "PASS reject\n", "PASS keyrings\n", "PASS attributes\n", "PASS devices\n", "PASS packets\n", "PASS overlay\n")
		})
	}
}

// TestE2EProtectInit checks that SIGKILL from its own namespace ends the first
// process of a nested PID namespace only without Config.ProtectInit. A Go
// program with SysProcAttr.Pdeathsig sends itself that signal there, because it
// sees 0 as its parent.
func TestE2EProtectInit(t *testing.T) {
	const script = `unshare -pf sh -c 'kill -9 $$; echo SURVIVED' || true; echo END`
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			requireRegistry(t)
			for protect, want := range map[bool]string{false: "END\n", true: "SURVIVED\nEND\n"} {
				out := mustRunGuest(t, guestSpec{
					plat: b.plat, image: "alpine:3.20", argv: []string{"sh", "-c", script}, protectInit: protect,
				})
				if out != want {
					t.Errorf("ProtectInit=%t: guest printed %q, want %q", protect, out, want)
				}
			}
		})
	}
}
