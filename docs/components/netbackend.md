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
| **Host/LAN reachability** | Permitted by default (`10.0.2.2` maps to `127.0.0.1`; optional `-isolate-lan`) | Cryptographically isolated; all egress exits via WireGuard | Blocked by `hostlockdown` (`AllowOutboundNet: false`); peer controls all routing |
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
- **DNS relay (`dns_relay.go`)**: Answers UDP and TCP queries to `10.0.2.3:53` in `-net=nat` and `-net=wg`. Before lockdown, it collects `/etc/resolv.conf` (falling back to `/run/systemd/resolve/resolv.conf`) or `--host-dns` servers. It randomizes query IDs, caps concurrency at 64, retries truncated UDP via TCP, and answers internal names. Without an IPv6 route on `eth0`, it returns empty `NOERROR` for external `AAAA` queries.

### 2.3 Bandwidth Shaping and Host NAT Policy

Each sandbox owns one transmit and one receive token bucket (`--net-tx-bps`, `--net-rx-bps`; 256 KiB burst per direction) shared across NAT, DNS, and tunnels. Stream relays throttle while full packet queues drop, and bucket state stays excluded from checkpoints.

An immutable host NAT firewall policy (`--nat-policy-file`, `.json`/`.yaml`/`.yml`; 64 KiB max; 1,024 rules per direction) filters IPv4 and IPv6 traffic outside the guest. `net.policy_set` replaces the active policy and drops newly denied relays. Protected checkpoints require a policy file on restore, `-isolate-lan` overrides `allow`, and NAT dials to the sandbox's TCP control listener fail.

### 2.4 Track B: WireGuard (`-net=wg`) and In-Guest Overlay Primitives

In `-net=wg` mode, `wireguard_endpoint.go` links `pkg/tcpip/link/wgtun.Endpoint` (default MTU `1420`, 16-packet batching, `Suspend`/`Resume` hooks) directly to `wireguard-go` over one pre-bound host UDP socket.

Inside the guest kernel, `gvx` implements the full overlay stack required by `dockerd`, Flannel, and Calico:

- **In-guest `wireguard` links (`genetlink/wireguard`)**: `RTM_NEWLINK` kind `wireguard` over `NETLINK_GENERIC` shares `wgtun.Endpoint` and supports `fwmark` and netns moves. Memory charges (`64 KiB + 48 KiB/CPU` per link, `32 KiB` per peer) bill to per-sandbox accounting.
- **In-guest `vxlan` links (`pkg/tcpip/link/vxlan`)**: RFC 7348 Ethernet encapsulation with flow-hashed UDP source ports, FDB learning (300 s ageing), `IFLA_VXLAN_LIMIT` (`maxaddr`), and `AF_BRIDGE` netlink FDB control.
- **IP sets (`pkg/ipset`)**: Implements `hash:ip`, `hash:net`, `hash:ip,port`, `hash:net,port`, `hash:ip,port,ip`, `hash:ip,port,net`, `hash:net,net`, `bitmap:port`, and `list:set` over `NETLINK_NETFILTER` plus `-m set`/`-j SET`.

### 2.5 Track C: Embedder Packet Link (`NetModeLink`)

In `NetModeLink` mode, `packet_link.go` attaches guest `eth0` (`channel.Endpoint` with `stack.CapabilityNone` so transport checksums stay valid on the wire) to a pre-connected caller-supplied stream (`Config.LinkConn`). Frames carry a 4-byte big-endian length prefix followed by one raw IPv4 or IPv6 packet up to `65,535` bytes (`net.link.queue_length` defaults to `512`).

Before `hostlockdown.Apply()`, `NewPacketLinkStack` validates that the connection is not a datagram socket, probes descending socket buffers, and sets `TCP_NODELAY` when supported. `hostlockdown` runs with `AllowOutboundNet: false`, blocking arbitrary host sockets while allowing the pre-connected stream. `QuiesceForSave` stops inbound injection, stops the `channel.Endpoint` reader, and drains queued outbound packets without interrupting an active stream write. `AttachRestoredStackWithConfig` reapplies saved `eth0` settings onto a new `LinkConn` during `Restore`.

### 2.6 Output Gate of `eth0`

`StackOptions.EgressGate` puts the `eth0` link of all three tracks behind an output gate (`egress_gate.go`). A sandbox with an `ExternalSync` volume sets it ([`../moonshot-external-synchrony.md`](../moonshot-external-synchrony.md)). The gate wraps the link at the one point where the guest stack sends a packet to the outside, so it covers every protocol and every tunnel that the guest builds over `eth0`.

| Situation | Behavior |
| :--- | :--- |
| No promise of a volume waits | The packet goes to the link at once. The cost is two atomic loads. |
| A promise waits | The gate holds the packet with its own reference, and the sender continues. The gate sends the held packets in order when the promise is durable. |
| The gate holds 4 MiB of packet data | The link drops the packet, as a full transmit queue does. TCP sends it again. |
| A volume lost a change, or the sandbox closed the gate | The link drops every packet. |

The gate covers the packets from the guest to the outside. A packet from the outside to the guest needs no gate. A published port connects a host socket to a guest socket without `eth0`, so the port forwarder has its own gate (Section 2.7). A connection that an embedder opens into the guest stack has no gate for the same reason, so `Sandbox.Stack` returns nil for such a sandbox.

`FlushEgress` waits until the gate is empty. The sandbox calls it after every promise is durable and before it reports the exit status of the guest.

### 2.7 Output Gate of Published Ports

`PortForwarder.SetOutputGate` puts the outputs of the port forwarder that depend on the guest behind the same gate. A sandbox with an `ExternalSync` volume sets it. The rule covers static `-p` rules, `port add` rules, and `--auto-publish`.

| Output | Behavior while a promise waits |
| :--- | :--- |
| Bytes of a TCP or `unix:` stream from the guest | The relay holds the bytes that it read, and it reads no more. The guest continues until its socket buffer is full. |
| End of the write side, and the close of the host connection | Each waits. A close can report that the guest closed, or that the guest does not listen. |
| UDP reply | The relay of the session holds the reply that it read. The receive buffer of the session drops what does not fit. |
| Listener of `--auto-publish` | The forwarder opens or closes the host listener after the promises of the poll are durable. A poll that changes no listener does not wait. The wait is outside the lock of the dynamic rules, so `port add` and `port rm` do not wait behind it. |

The host side of a stream relay is a connection of `outputgate.NewConn`. Bytes from the host to the guest have no gate. After a lost change the relay sends no held byte and closes the host connection. `Close` of the forwarder does not wait for a promise.

A close does not wait when the peer can see nothing of it. That is the case after the host connection failed, and after both sides ended their streams.

The gate counts each stream relay until the guest ended its stream, and each UDP reply that a relay holds. `Gate.WaitRelays` waits for that count. The sandbox uses it after the guest ended, so the last bytes of the guest reach the peer before the forwarder closes.

---

## 3. Component Limits

Consult [`../compatibility.md`](../compatibility.md) for host-wide limits; the invariants below apply specifically to `netbackend` and overlays:

- **No IPv6 ICMP unreachable synthesis**: Unreachable IPv6 NAT dials time out rather than emitting ICMPv6 errors.
- **Per-destination UDP mapping**: The NAT dials one connected host UDP socket for each guest UDP flow, except a flow to the virtual resolver at `10.0.2.3:53`. A guest socket that sends to two destinations leaves the host from two source ports. Each host socket accepts datagrams from its own destination only. The address that a STUN server reports belongs to the flow to that server, so a server-reflexive WebRTC candidate does not let another peer reach the guest first. A call through a media server or a TURN relay does not need that. `TestNATUDPMappingIsPerDestination` pins the mapping and the filtering.
- **Windows WireGuard MTU cap**: `eth0` in `-net=wg` mode caps at `1,984` bytes on Windows.
- **Policy and custom NAT hooks**: Go SDK bandwidth limits and NAT policies cannot combine with `Config.StreamInterceptor` or `Config.LookupHost`. `Config.TCPEgressFilter` and `Config.UDPEgressFilter` admit or drop outbound NAT TCP and UDP flows by host destination before host dials; queries to `10.0.2.3:53` bypass both. `Config.LookupHost` resolves or refuses guest DNS queries (`netbackend.ErrDNSRefused` returns `REFUSED` without forwarding upstream).
- **Unbounded default VXLAN FDB**: Without `maxaddr`, 200,000 FDB entries consume roughly 38 MB (~190 bytes/entry); set `maxaddr` or `-m` for untrusted guests.
- **Guest WireGuard source selection and link-local IPv6**: Replies use the route-selected source address, and IPv6 endpoints drop `sin6_scope_id`.

---

## 4. Implementation Map

| Package and Files | Role |
| :--- | :--- |
| `pkg/netbackend/` (`nat_forwarder.go`, `udp_sessions.go`, `tcp_dial_answer*.go`, `udp_sendbuf*.go`, `stack_options.go`) | Track A NAT relay, UDP table, Linux dial-error synthesis, macOS send-buffer raise. |
| `pkg/netbackend/egress_gate.go` | Output gate of `eth0` for a sandbox with an `ExternalSync` volume. |
| `pkg/netbackend/` (`port_forwarder.go`, `dynamic_forwarder.go`, `dynamic_control.go`, `guest_tcp_dialer.go`, `dns_relay.go`, `dns_servers_*.go`) | Static `-p`, `--auto-publish`, runtime `port add/rm`, guest TCP dials that a checkpoint drains, DNS relay and resolver discovery. |
| `pkg/netbackend/` (`bandwidth.go`, `nat_bandwidth_packets.go`, `nat_policy.go`, `nat_policy_packets.go`) | Per-sandbox token buckets and immutable host NAT firewall policy. |
| `pkg/netbackend/` (`wireguard_endpoint.go`, `wireguard_bind.go`, `wireguard_tun.go`) & `pkg/tcpip/link/wgtun/` | Track B `-net=wg` tunnel and shared `wireguard-go` link endpoint. |
| `pkg/netbackend/` (`packet_link.go`, `packet_link_sock_*.go`) | Track C `NetModeLink` length-prefixed L3 packet stream bridge. |
| `pkg/tcpip/link/vxlan/`, `pkg/ipset/`, `pkg/sentry/socket/netlink/genetlink/` | Guest VXLAN device, IP sets, Generic Netlink router, and in-guest WireGuard family. |
| Tests | `pkg/netbackend/*_test.go`, `pkg/ipset/*_test.go`, `e2e/nat_*`, `e2e/wireguard_*`, `e2e/vxlan_*`, `e2e/ipset_*`. |
