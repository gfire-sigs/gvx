# Driverless Networking Backend: `netbackend` and Guest Overlays

`pkg/netbackend` and the guest packages `pkg/tcpip/link/vxlan`, `pkg/tcpip/link/wgtun`, `pkg/ipset`, and `pkg/sentry/socket/netlink/genetlink` provide unprivileged networking, port forwarding, DNS relay, bandwidth shaping, host firewalling, and guest overlays.

---

## 1. Purpose and Scope

Guest containers expect full Linux networking, including raw sockets, bridges, legacy `iptables`, VXLAN, and WireGuard interfaces. Standard host virtual-network drivers require administrator rights or kernel extensions that break single-process sandboxing.

`pkg/netbackend` attaches gVisor's pure-Go `pkg/tcpip` (Netstack) directly to unprivileged host sockets, an in-memory `wireguard-go` endpoint, or a caller-supplied framed packet stream. All guest packet switching, NAT state tracking, and netfilter chains execute inside Go memory without host TUN devices.

| Attribute | Track A: NAT and Port Forwarder (`-net=nat`, default) | Track B: In-Memory WireGuard (`-net=wg`) | Track C: Embedder Packet Link (`NetModeLink`) |
| :--- | :--- | :--- | :--- |
| **Attachment layer** | L2 in-memory `pipe` link to a peer host Netstack (`tcp.NewForwarder`, `udp.NewForwarder`) | L3 `wgtun.Endpoint` directly attached to `wireguard-go` in memory | L3 `channel.Endpoint` bridged over a caller-supplied framed stream (`Config.LinkConn`) |
| **Host transport** | Unprivileged host Go `net` sockets (IOCP, `kqueue`, `epoll`) | One pre-bound unprivileged host UDP socket (`:0`) | One pre-connected stream (`net.Conn`) carrying 4-byte length-prefixed IP packets |
| **Host/LAN reachability** | Permitted by default (`10.0.2.2` maps to `127.0.0.1`; optional `-isolate-lan`, with `Config.IsolateLANAllow` for private exemptions) | Cryptographically isolated; all egress exits via WireGuard | Blocked by `hostlockdown` (`AllowOutboundNet: false`); peer controls all routing |
| **Inbound exposure** | Static `-p` (TCP, UDP, ranges up to 1,024, host and guest `unix:`), `--auto-publish`, `port add`, `port-forward` | Tunnel peers; static guest `unix:` forwards | External link peer; static guest `unix:` forwards |

---

## 2. Design and Invariants

```mermaid
flowchart LR
    subgraph inputs["Traffic Sources"]
        host_port["Host Listener<br/>(-p 8080:80 / unix:PATH:PORT)"]
        guest_app["Guest Workload<br/>(nginx, dockerd, k3s, git)"]
    end

    netstack["pkg/tcpip<br/>Pure-Go Netstack<br/>(eth0, lo, bridge, veth, iptables)"]

    subgraph track_a["Track A: Driverless L4 NAT (-net=nat)"]
        nat["nat_forwarder.go<br/>L4 TCP/UDP Forwarder &<br/>10.0.2.2 Host Gateway"]
        gonet["Go Runtime Poller<br/>Unprivileged Host Sockets<br/>(IOCP / kqueue / epoll)"]
        nat -->|"net.DialContext"| gonet
    end

    subgraph track_b["Track B: Driverless L3 WireGuard (-net=wg)"]
        wg["wireguard-go<br/>In-Memory ChaCha20-Poly1305<br/>(channel.Endpoint)"]
        udp["Encrypted WireGuard Peer<br/>(Pre-Opened Host UDP Socket)"]
        wg -->|"UDP Datagrams"| udp
    end

    host_port -->|"gonet.DialTCP"| netstack
    guest_app -->|"socket / connect"| netstack
    netstack -->|"L4 Forwarder"| nat
    netstack -->|"L3 IP Packets"| wg
```

### 2.1 Track A: L2-Bridged NAT Relay, MTU, and Error Translation

In `-net=nat` mode, guest `eth0` attaches via an in-memory `pipe` link to a promiscuous, spoofing peer Netstack representing the host network. Because raw Ethernet frames cross the pipe unchanged, guest bridges, network namespaces, and `iptables` NAT behave like Linux.

- **MTU rules**: Guest `eth0` starts at `1500` (`net.nat.mtu`; `lo` keeps `65,536`). Guests adjust MTU via netlink or `SIOCSIFMTU` (`68..65,535` NAT; `68..65,503` WireGuard Unix; `68..1,984` WireGuard Windows). Dropping MTU below `1280` strips IPv6 routes; macOS raises host UDP `SO_SNDBUF` to `128 KiB`.
- **Session ceilings**: NAT relays cap concurrent flows at `4,096` TCP connections (excess reset), `512` UDP sessions (`net.nat.udp_sessions`, oldest evicted), and `256` DNS flows.
- **TCP dial error translation**: The peer stack completes the guest TCP handshake only after the host dial succeeds (`net.nat.dial_timeout`). Host `ECONNREFUSED` sends RST; `EHOSTUNREACH`/`ENETUNREACH` emits ICMPv4 unreachable from `10.0.2.2` quoting the SYN header; dial timeouts drop silently for Linux SYN retries (~127 s).

### 2.2 Port Forwarder, `--auto-publish`, and DNS Relay

- **Inbound forwarding (`port_forwarder.go`, `dynamic_forwarder.go`)**: Static `-p` TCP, UDP, range, and `unix:` listeners bind before `hostlockdown.Apply()`. TCP rules dial `10.0.2.15:GUEST` (falling back to `127.0.0.1:GUEST` on `lo`), while guest `unix:` rules connect through `VFS.BoundEndpointAt` in any network mode. `--auto-publish` polls guest listeners and `DNAT` rules every `net.forward.dynamic_poll_interval` (`200 ms`) onto `127.0.0.1` (`64` ports max).
- **DNS relay (`dns_relay.go`, `dns_stub.go`)**: Answers UDP and TCP queries to `10.0.2.3:53` in `-net=nat` and `-net=wg`. In `-net=nat`, `--dns-stub` adds extra IPv4 stub endpoints; loopback entries divert matching ports to a NAT-side stub stack while keeping `127.0.0.1/8` intact. Before lockdown, it collects `/etc/resolv.conf` (falling back to `/run/systemd/resolve/resolv.conf`) or `--host-dns` servers. It randomizes query IDs, caps concurrency at 64, retries truncated UDP via TCP, and answers internal names. Without an IPv6 route on `eth0`, it returns empty `NOERROR` for external `AAAA` queries.

### 2.3 Bandwidth Shaping and Host NAT Policy

Each sandbox owns one transmit and one receive token bucket (`--net-tx-bps`, `--net-rx-bps`; 256 KiB burst per direction) shared across NAT, DNS, and tunnels. Stream relays throttle while full packet queues drop, and bucket state stays excluded from checkpoints.

The package `cable` sits between the peer stack and the `pipe` link, so it simulates a slow link at `eth0` and has no effect on published ports. Each direction has a speed (`eth0-tx-bps`, `eth0-rx-bps`), and each packet leaves after the packets before it. `eth0-delay` delays only the packets for the guest, so each round trip takes the delay one time. The package also writes the packets of both directions in the `pcap` format (`capture=FILE`).

`Cable.Connect` puts the waiting packets of both directions in front of the pause gate. The gate drops a packet that leaves while a checkpoint saves the guest stack, and TCP sends it again. A checkpoint records neither the link nor the capture.

An immutable host NAT firewall policy (`--nat-policy-file`, `.json`/`.yaml`/`.yml`; 64 KiB max; 1,024 rules per direction) filters IPv4 and IPv6 traffic outside the guest. `net.policy_set` replaces the active policy and drops newly denied relays. Protected checkpoints require a policy file on restore. `-isolate-lan` overrides `allow` except for prefixes in `Config.IsolateLANAllow`, and NAT dials to the sandbox's TCP control listener fail.

### 2.4 Track B: WireGuard (`-net=wg`) and In-Guest Overlay Primitives

In `-net=wg` mode, `wireguard_endpoint.go` links `pkg/tcpip/link/wgtun.Endpoint` (default MTU `1420`, 16-packet batching, `Suspend`/`Resume` hooks) directly to `wireguard-go` over one pre-bound host UDP socket.

Inside the guest kernel, `gvx` implements the full overlay stack required by `dockerd`, Flannel, and Calico:

- **In-guest `wireguard` links (`genetlink/wireguard`)**: `RTM_NEWLINK` kind `wireguard` over `NETLINK_GENERIC` shares `wgtun.Endpoint` and supports `fwmark` and netns moves. Memory charges (`64 KiB + 48 KiB/CPU` per link, `32 KiB` per peer) bill to per-sandbox accounting.
- **In-guest `vxlan` links (`pkg/tcpip/link/vxlan`)**: RFC 7348 Ethernet encapsulation with flow-hashed UDP source ports, FDB learning (300 s ageing), `IFLA_VXLAN_LIMIT` (`maxaddr`), and `AF_BRIDGE` netlink FDB control.
- **IP sets (`pkg/ipset`)**: Implements `hash:ip`, `hash:net`, `hash:ip,port`, `hash:net,port`, `hash:ip,port,ip`, `hash:ip,port,net`, `hash:net,net`, `bitmap:port`, and `list:set` over `NETLINK_NETFILTER` plus `-m set`/`-j SET`.

### 2.5 Track C: Embedder Packet Link (`NetModeLink`)

In `NetModeLink` mode, `packet_link.go` attaches guest `eth0` (`channel.Endpoint` with `stack.CapabilityNone` so transport checksums stay valid on the wire) to a pre-connected caller-supplied stream (`Config.LinkConn`). Frames carry a 4-byte big-endian length prefix followed by one raw IPv4 or IPv6 packet up to `65,535` bytes (`net.link.queue_length` defaults to `512`).

Before `hostlockdown.Apply()`, `NewPacketLinkStack` validates that the connection is not a datagram socket, probes descending socket buffers, and sets `TCP_NODELAY` when supported. `hostlockdown` runs with `AllowOutboundNet: false`, blocking arbitrary host sockets while allowing the pre-connected stream. `QuiesceForSave` stops inbound injection, stops the `channel.Endpoint` reader, and drains queued outbound packets without interrupting an active stream write. `AttachRestoredStackWithConfig` reapplies saved `eth0` settings onto a new `LinkConn` during `Restore`.

---

## 3. Component Limits

Consult [`../compatibility.md`](../compatibility.md) for host-wide limits; the invariants below apply specifically to `netbackend` and overlays:

- **No IPv6 ICMP unreachable synthesis**: Unreachable IPv6 NAT dials time out rather than emitting ICMPv6 errors.
- **Per-destination UDP mapping**: The NAT dials one connected host UDP socket for each guest UDP flow, except a flow to the virtual resolver at `10.0.2.3:53`. A guest socket that sends to two destinations leaves the host from two source ports. Each host socket accepts datagrams from its own destination only. The address that a STUN server reports belongs to the flow to that server, so a server-reflexive WebRTC candidate does not let another peer reach the guest first. A call through a media server or a TURN relay does not need that. `TestNATUDPMappingIsPerDestination` pins the mapping and the filtering.
- **Windows WireGuard MTU cap**: `eth0` in `-net=wg` mode caps at `1,984` bytes on Windows.
- **DNS stub addresses (`--dns-stub`)**: `Config.DNSStubAddrs` accepts at most 32 unique IPv4 `addr:port` endpoints (skipping redundant `10.0.2.3:53`). It rejects IPv6, port `0`, unspecified, multicast, link-local, broadcast, `0.0.0.0/8`, `127.0.0.0`, `127.255.255.255`, `10.0.2.0`, `10.0.2.255`, `10.0.2.15`, and `10.0.2.2`. Configured endpoints bypass `IsolateLAN` and egress filters and take precedence over matching guest loopback binds. `NATPolicy` matches explicit rules on the stub endpoint first, then falls back to `10.0.2.3:53` (normalizing loopback sources to `10.0.2.15`). Broad catch-all deny rules match stub endpoints before fallback, so add explicit stub allow rules or use `default: "deny"`. Checkpoints omit the list; pass it again on `Restore`.
- **Extra L3 packet-link NICs (`--link-nic`)**: `Config.ExtraLinks` attaches up to 16 framed L3 packet-link NICs alongside NAT `eth0`. Each NIC starts up with no addresses or routes, and `eth0` keeps the default route and NAT egress policy. Peer disconnect or `Close` tears down only that extra link without closing the shared NAT stack. Checkpoints save each extra NIC's `nic_id`, addresses, MTU, and routes by configured name under `extra_links`. Pass fresh connections on `Restore`; omitted saved NICs emit a warning, and runtime guest renames are not preserved.
- **Policy and custom NAT hooks**: Go SDK bandwidth limits and NAT policies cannot combine with `Config.StreamInterceptor` or `Config.LookupHost`. `Config.TCPEgressFilter` and `Config.UDPEgressFilter` admit or drop outbound NAT TCP and UDP flows by host destination before host dials; queries to `10.0.2.3:53` and configured `DNSStubAddrs` bypass both. By default a denied TCP connection drops the SYN, so the guest waits for its own timeout. Set `Config.TCPEgressReset` to fail it at once with a reset, as `IsolateLAN` does. `Config.LookupHost` resolves or refuses guest DNS queries (`netbackend.ErrDNSRefused` returns `REFUSED` without forwarding upstream).
- **LAN isolation exemptions**: `Config.IsolateLANAllow` lists private prefixes that `-isolate-lan` leaves reachable, such as the network of a NAS. Each prefix is canonical, lies inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `fc00::/7`, and avoids the guest network `10.0.2.0/24`. `New` and `Restore` reject a list that breaks these rules. The list lifts the private-range refusal for TCP, UDP, ICMP, and `Config.LookupHost` answers; the host gateway, loopback, link-local, and multicast addresses stay refused. NAT policy, the egress filters, and `StreamInterceptor` still apply to a listed address. A checkpoint records no list, so `Restore` takes it from its own `Config`; `rungvx` has no flag for it.
- **Unbounded default VXLAN FDB**: Without `maxaddr`, 200,000 FDB entries consume roughly 38 MB (~190 bytes/entry); set `maxaddr` or `-m` for untrusted guests.
- **Guest WireGuard source selection and link-local IPv6**: Replies use the route-selected source address, and IPv6 endpoints drop `sin6_scope_id`.

---

## 4. Implementation Map

| Package and Files | Role |
| :--- | :--- |
| `pkg/netbackend/` (`nat_forwarder.go`, `dns_stub.go`, `udp_sessions.go`, `tcp_dial_answer*.go`, `udp_sendbuf*.go`, `stack_options.go`) | Track A NAT relay, DNS stub listeners, UDP table, Linux dial-error synthesis, macOS send-buffer raise. |
| `pkg/netbackend/` (`port_forwarder.go`, `dynamic_forwarder.go`, `dynamic_control.go`, `guest_tcp_dialer.go`, `dns_relay.go`, `dns_servers_*.go`) | Static `-p`, `--auto-publish`, runtime `port add/rm`, guest TCP dials that a checkpoint drains, DNS relay and resolver discovery. |
| `pkg/netbackend/` (`bandwidth.go`, `nat_bandwidth_packets.go`, `nat_policy.go`, `nat_policy_packets.go`) | Per-sandbox token buckets and immutable host NAT firewall policy. |
| `pkg/netbackend/cable/` | Speed, delay, and packet capture between guest `eth0` and the NAT. |
| `pkg/netbackend/` (`wireguard_endpoint.go`, `wireguard_bind.go`, `wireguard_tun.go`) & `pkg/tcpip/link/wgtun/` | Track B `-net=wg` tunnel and shared `wireguard-go` link endpoint. |
| `pkg/netbackend/` (`packet_link.go`, `packet_link_sock_*.go`, `extra_link.go`) | Track C `NetModeLink` bridge and extra L3 packet-link NICs alongside NAT `eth0`. |
| `pkg/tcpip/link/vxlan/`, `pkg/ipset/`, `pkg/sentry/socket/netlink/genetlink/` | Guest VXLAN device, IP sets, Generic Netlink router, and in-guest WireGuard family. |
| Tests | `pkg/netbackend/*_test.go`, `pkg/ipset/*_test.go`, `e2e/nat_*`, `e2e/wireguard_*`, `e2e/vxlan_*`, `e2e/ipset_*`, `e2e/extra_link_*`. |
