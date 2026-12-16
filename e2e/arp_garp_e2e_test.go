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
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

// gratuitousARPScript reproduces container IP reuse with a new MAC on a bridge
// (Docker >= 28 behavior) and checks that both gratuitous ARP requests and
// gratuitous ARP replies replace the cached neighbor MAC immediately so traffic
// succeeds without waiting for NUD probing to time out.
const gratuitousARPScript = `set -e
apk add --no-cache iproute2 iputils-ping python3 >/dev/null

cat > /tmp/garp.py <<'PY'
import socket, struct, sys, time

ifc = sys.argv[1]
ip = socket.inet_aton(sys.argv[2])
kind = sys.argv[3]
mac = bytes.fromhex(sys.argv[4].replace(":", ""))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((ifc, 0x0806))
bc = b"\xff" * 6
op = 1 if kind == "request" else 2
tha = bc if op == 2 else bytes(6)
arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac + ip + tha + ip
for _ in range(2):
    s.send(bc + mac + struct.pack("!H", 0x0806) + arp)
    time.sleep(0.1)
s.close()
PY

wait_neigh() {
    want_mac="$1"
    i=0
    while [ "$i" -lt 40 ]; do
        line=$(ip neigh show 10.9.0.2 dev br0)
        case "$line" in
            *"$want_mac"*)
                printf '%s\n' "$line"
                return 0
                ;;
        esac
        sleep 0.05
        i=$((i + 1))
    done
    ip neigh show 10.9.0.2 dev br0 >&2
    return 1
}

ip link add br0 type bridge
ip link set br0 address 02:00:00:00:00:01
ip addr add 10.9.0.1/24 dev br0
ip link set br0 up

mk() {
    n="$1"; mac="$2"; ip="$3"
    ip netns add "ns$n"
    ip link add "v$n" type veth peer name "e$n"
    ip link set "v$n" master br0 up
    ip link set "e$n" netns "ns$n"
    ip -n "ns$n" link set "e$n" address "$mac" up
    ip -n "ns$n" addr add "$ip/24" dev "e$n"
    ip -n "ns$n" link set lo up
}

# Companion port keeps br0 carrier up across swaps.
mk k 02:00:00:00:00:09 10.9.0.9

# Container A at 10.9.0.2 with MAC ...:0a populates br0 neighbor cache.
mk a 02:00:00:00:00:0a 10.9.0.2
ping -c 1 -W 2 10.9.0.2 >/dev/null
neigh=$(wait_neigh 02:00:00:00:00:0a)
echo "NEIGH-INIT $neigh"

# Swap to container B at 10.9.0.2 with MAC ...:0b and announce via GARP request.
ip link del va
ip netns del nsa
mk b 02:00:00:00:00:0b 10.9.0.2
ip netns exec nsb python3 /tmp/garp.py eb 10.9.0.2 request 02:00:00:00:00:0b
neigh=$(wait_neigh 02:00:00:00:00:0b)
echo "NEIGH-AFTER-REQ $neigh"
ping -c 1 -W 2 10.9.0.2 >/dev/null
echo "GARP-REQUEST-OK"

# Swap to container C at 10.9.0.2 with MAC ...:0d and announce via GARP reply.
ip link del vb
ip netns del nsb
mk c 02:00:00:00:00:0d 10.9.0.2
ip netns exec nsc python3 /tmp/garp.py ec 10.9.0.2 reply 02:00:00:00:00:0d
neigh=$(wait_neigh 02:00:00:00:00:0d)
echo "NEIGH-AFTER-REPLY $neigh"
ping -c 1 -W 2 10.9.0.2 >/dev/null
echo "GARP-REPLY-OK"

echo "GARP-E2E-DONE"
`

// TestE2EGratuitousARPUpdatesBridgeNeighbor verifies that gratuitous ARP
// requests and replies update an existing bridge neighbor entry immediately
// when a container reuses an IP address with a new MAC address.
func TestE2EGratuitousARPUpdatesBridgeNeighbor(t *testing.T) {
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			requireRegistry(t)
			out := mustRunGuest(t, guestSpec{
				plat:        b.plat,
				image:       "alpine:3.20",
				argv:        []string{"sh", "-c", gratuitousARPScript},
				net:         gvx.NetModeNAT,
				netRaw:      true,
				packetWrite: true,
			})
			t.Log(out)
			requireContains(t, "garp output", out,
				"NEIGH-INIT 10.9.0.2 lladdr 02:00:00:00:00:0a REACHABLE",
				"NEIGH-AFTER-REQ 10.9.0.2 lladdr 02:00:00:00:00:0b STALE",
				"GARP-REQUEST-OK\n",
				"NEIGH-AFTER-REPLY 10.9.0.2 lladdr 02:00:00:00:00:0d STALE",
				"GARP-REPLY-OK\n",
				"GARP-E2E-DONE\n",
			)
		})
	}
}
