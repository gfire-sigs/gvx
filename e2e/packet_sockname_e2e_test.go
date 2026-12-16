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
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

// packetSockNameScript verifies Linux AF_PACKET getsockname(2) fields on
// unbound, loopback, and veth interfaces, plus iputils arping -U using the
// socket's own MAC as both Ethernet source and ARP sender hardware address.
const packetSockNameScript = `set -e
apk add --no-cache iproute2 iputils-arping python3 >/dev/null
ip link add d0 address 02:00:00:00:00:0b type veth peer name d1
ip link set d0 up
ip link set d1 up
ip addr add 10.8.0.1/24 dev d0
python3 - <<'PY'
import socket, subprocess

u = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
print("UNBOUND:", u.getsockname())
assert u.getsockname() == ("", 0x0806, 0, 0, b""), f"unexpected unbound: {u.getsockname()}"
u.close()

lo = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
lo.bind(("lo", 0x0800))
print("LOOPBACK:", lo.getsockname())
assert lo.getsockname() == ("lo", 0x0800, 0, 772, b"\x00" * 6), f"unexpected loopback: {lo.getsockname()}"
lo.close()

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind(("d0", 0x0806))
print("VETH:", s.getsockname())
assert s.getsockname() == ("d0", 0x0806, 0, 1, b"\x02\x00\x00\x00\x00\x0b"), f"unexpected veth: {s.getsockname()}"
s.close()

r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
r.bind(("d1", 0x0806))
r.settimeout(5)
p = subprocess.Popen(["arping", "-U", "-c", "1", "-I", "d0", "10.8.0.1"], stdout=subprocess.DEVNULL)
frame, src = r.recvfrom(64)
p.wait(timeout=10)
r.close()

eth_src = frame[6:12].hex(":")
arp_sha = frame[22:28].hex(":")
print("RECVFROM:", src)
print("ARPING:", eth_src, arp_sha)
assert eth_src == "02:00:00:00:00:0b", f"bad eth src: {eth_src}"
assert arp_sha == "02:00:00:00:00:0b", f"bad arp sha: {arp_sha}"
assert src[0] == "d1" and src[1] == 0x0806 and src[3] == 1 and src[4] == b"\x02\x00\x00\x00\x00\x0b", f"unexpected recvfrom: {src}"
print("PACKET-SOCKNAME-OK")
PY
`

// TestE2EAFPktGetSockNameAndArping verifies that getsockname(2) and recvfrom(2)
// on AF_PACKET sockets return the interface MAC, protocol, and ARPHRD type, so
// arping -U announces the interface's real hardware address.
func TestE2EAFPktGetSockNameAndArping(t *testing.T) {
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			requireRegistry(t)
			out := mustRunGuest(t, guestSpec{
				plat:        b.plat,
				image:       "alpine:3.20",
				argv:        []string{"sh", "-c", packetSockNameScript},
				net:         gvx.NetModeNAT,
				netRaw:      true,
				packetWrite: true,
			})
			t.Log(out)
			requireContains(t, "packet sockname output", out,
				"ARPING: 02:00:00:00:00:0b 02:00:00:00:00:0b\n",
				"PACKET-SOCKNAME-OK\n",
			)
			if strings.Contains(out, "FAIL ") {
				t.Errorf("guest reported failures:\n%s", out)
			}
		})
	}
}
