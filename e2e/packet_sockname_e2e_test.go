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

// packetSockNameScript verifies Linux AF_PACKET getsockname(2) fields and
// socklen_t values across unbound, loopback, veth, ARPHRD_NONE eth0, and
// deleted interfaces for both SOCK_RAW and SOCK_DGRAM, checks Linux sendto(2)
// sockaddr_ll length validation (rejecting 18-byte addrlen with EINVAL while
// accepting 20-byte zero-padded sockaddr_ll as arping does), and verifies
// iputils arping -U announces the socket's real MAC in Ethernet and ARP.
const packetSockNameScript = `set -e
apk add --no-cache iproute2 iputils-arping python3 >/dev/null
ip link add d0 address 02:00:00:00:00:0b type veth peer name d1
ip link set d0 up
ip link set d1 up
ip addr add 10.8.0.1/24 dev d0
ip link add tmp0 address 02:00:00:00:00:0c type veth peer name tmp1
ip link set tmp0 up
python3 - <<'PY'
import ctypes, errno, socket, subprocess, time

libc = ctypes.CDLL(None, use_errno=True)
libc.getsockname.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
libc.getsockname.restype = ctypes.c_int
libc.sendto.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
libc.sendto.restype = ctypes.c_ssize_t

def raw_getsockname(sock):
    buf = ctypes.create_string_buffer(20)
    slen = ctypes.c_uint32(20)
    rc = libc.getsockname(sock.fileno(), buf, ctypes.byref(slen))
    assert rc == 0, f"getsockname failed: errno={ctypes.get_errno()}"
    return buf.raw[:slen.value], slen.value

for sk_type_name, sk_type in [("SOCK_RAW", socket.SOCK_RAW), ("SOCK_DGRAM", socket.SOCK_DGRAM)]:
    u = socket.socket(socket.AF_PACKET, sk_type, socket.htons(0x0806))
    _, ulen = raw_getsockname(u)
    assert ulen == 12, f"{sk_type_name} unbound socklen={ulen}, want 12"
    assert u.getsockname() == ("", 0x0806, 0, 0, b""), f"{sk_type_name} unbound: {u.getsockname()}"
    u.close()

    lo = socket.socket(socket.AF_PACKET, sk_type, socket.htons(0x0800))
    lo.bind(("lo", 0x0800))
    _, lolen = raw_getsockname(lo)
    assert lolen == 18, f"{sk_type_name} lo socklen={lolen}, want 18"
    assert lo.getsockname() == ("lo", 0x0800, 0, 772, b"\x00" * 6), f"{sk_type_name} lo: {lo.getsockname()}"
    lo.close()

    e0 = socket.socket(socket.AF_PACKET, sk_type, socket.htons(0x0800))
    e0.bind(("eth0", 0x0800))
    _, e0len = raw_getsockname(e0)
    assert e0len == 12, f"{sk_type_name} eth0 socklen={e0len}, want 12"
    assert e0.getsockname() == ("eth0", 0x0800, 0, 65534, b""), f"{sk_type_name} eth0: {e0.getsockname()}"
    e0.close()

    s = socket.socket(socket.AF_PACKET, sk_type, socket.htons(0x0806))
    s.bind(("d0", 0x0806))
    _, d0len = raw_getsockname(s)
    assert d0len == 18, f"{sk_type_name} d0 socklen={d0len}, want 18"
    assert s.getsockname() == ("d0", 0x0806, 0, 1, b"\x02\x00\x00\x00\x00\x0b"), f"{sk_type_name} d0: {s.getsockname()}"
    s.close()

# Deleted interface getsockname returns hatype=0, halen=0, socklen=12.
del_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
del_sock.bind(("tmp0", 0x0806))
subprocess.run(["ip", "link", "del", "tmp0"], check=True)
_, dellen = raw_getsockname(del_sock)
assert dellen == 12, f"deleted veth socklen={dellen}, want 12"
assert del_sock.getsockname() == ("", 0x0806, 0, 0, b""), f"deleted veth: {del_sock.getsockname()}"
del_sock.close()

# Linux packet_snd() requires sizeof(struct sockaddr_ll) (20 bytes): reject
# 18-byte addrlen with EINVAL and accept 20-byte zero-padded sockaddr_ll.
rx_rt = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x88b5))
rx_rt.bind(("d1", 0x88b5))
rx_rt.settimeout(5)
tx_rt = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x88b5))
tx_rt.bind(("d0", 0x88b5))
raw_d0, d0len = raw_getsockname(tx_rt)
assert d0len == 18
payload = b"roundtrip-20"
ctypes.set_errno(0)
rc_short = libc.sendto(tx_rt.fileno(), payload, len(payload), 0, raw_d0, d0len)
assert rc_short == -1 and ctypes.get_errno() == errno.EINVAL, f"sendto(18) = ({rc_short}, errno={ctypes.get_errno()}), want (-1, EINVAL)"
padded_d0 = raw_d0 + b"\x00" * (20 - len(raw_d0))
sent = libc.sendto(tx_rt.fileno(), payload, len(payload), 0, padded_d0, 20)
assert sent == len(payload), f"sendto(20) = {sent}, errno={ctypes.get_errno()}"
data, dgram_src = rx_rt.recvfrom(256)
assert data == payload, f"bad dgram payload: {data!r}"
assert dgram_src[0] == "d1" and dgram_src[1] == 0x88b5 and dgram_src[3] == 1 and dgram_src[4] == b"\x02\x00\x00\x00\x00\x0b", f"bad dgram recvfrom: {dgram_src}"
tx_rt.close()
rx_rt.close()

# Verify arping -U uses the interface MAC as Ethernet source and ARP SHA.
r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
r.bind(("d1", 0x0806))
target_ip = socket.inet_aton("10.8.0.1")
p = subprocess.Popen(["arping", "-U", "-c", "1", "-I", "d0", "10.8.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
stderr = b""
try:
    deadline = time.monotonic() + 5.0
    frame = src = None
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        r.settimeout(min(0.5, rem))
        try:
            pkt, addr = r.recvfrom(256)
        except socket.timeout:
            if p.poll() is not None and p.returncode != 0:
                break
            continue
        if len(pkt) >= 42 and pkt[12:14] == b"\x08\x06" and pkt[28:32] == target_ip and pkt[38:42] == target_ip:
            frame, src = pkt, addr
            break
finally:
    _, stderr = p.communicate(timeout=10)
    r.close()
assert p.returncode == 0, f"arping -U exited {p.returncode}: {stderr.decode(errors='replace')}"
assert frame is not None, "did not receive matching ARP frame from arping -U"

eth_src = frame[6:12].hex(":")
arp_sha = frame[22:28].hex(":")
print("RECVFROM:", src)
print("ARPING:", eth_src, arp_sha)
assert eth_src == "02:00:00:00:00:0b", f"bad eth src: {eth_src}"
assert arp_sha == "02:00:00:00:00:0b", f"bad arp sha: {arp_sha}"
assert src[0] == "d1" and src[1] == 0x0806 and src[2] == socket.PACKET_BROADCAST and src[3] == 1 and src[4] == b"\x02\x00\x00\x00\x00\x0b", f"unexpected recvfrom: {src}"
print("PACKET-SOCKNAME-OK")
PY
`

// TestE2EAFPktGetSockNameAndArping verifies that getsockname(2) and recvfrom(2)
// on AF_PACKET sockets return the interface MAC, protocol, ARPHRD type, and
// getsockname socklen_t, enforce Linux sendto(2) sockaddr_ll validation, and
// let arping -U announce the interface's real hardware address.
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
		})
	}
}
