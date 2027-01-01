# Tunables

Tunables configure host-side ceilings and timeouts for which Linux defines no guest `sysctl`. Guest kernel settings continue to use `sysctl`, `/sys/module`, and netlink. One central registry in `pkg/gvx/tuning/registry.go` drives `gvx.Config.Tuning`, `--tune`, `--tune-file`, `rungvx tune list`, and the reference table below.

Durations follow Go syntax (`250ms`, `30s`); sizes accept byte counts or binary suffixes (`64MiB`). Invalid keys, malformed values, or out-of-range settings fail immediately with the valid range.

---

## 1. Setting a Tunable

Set tunables through `--tune` flags, a `--tune-file` document, or `gvx.Config.Tuning`. `gvx` validates each setting immediately.

1. Run `rungvx tune list` to list every key, default, and range.
2. Pass `--tune net.nat.mtu=9000` (repeatable) or `--tune-file FILE` with JSON.
3. Supply `--tune` to `rungvx pull` or `rungvx load` when adjusting `oci.*` limits.

---

## 2. Reference Table

`TestDocsMatchRegistry` in `pkg/gvx/tuning` verifies that the table below matches the registry. After editing `pkg/gvx/tuning`, regenerate the table with `go test ./pkg/gvx/tuning -run TestDocsMatchRegistry -update`.

<!-- tuning:begin -->
| Key | Type | Default | Range | Unit | Description |
| :--- | :--- | ---: | :--- | :--- | :--- |
| `net.nat.mtu` | int | 1500 | 68 to 65535 | bytes | MTU of eth0 in the nat network mode at the start of the guest. |
| `net.nat.udp_sessions` | int | 512 | 1 to 1048576 | sessions | Number of guest UDP flows that the NAT relays at once; a new flow ends the oldest one. |
| `net.udp.idle_timeout` | duration | 30s | 10ms to 24h | time | Time without a datagram in either direction after which the NAT or a published UDP port ends a session. |
| `net.nat.dial_timeout` | duration | 10s | 100ms to 10m | time | Time that the NAT waits for a host TCP connection before it refuses the guest connection. |
| `net.nat.syn_backlog` | int | 1024 | 1 to 1048576 | connections | Number of guest TCP connection requests that the NAT holds while it dials the host. |
| `net.dns.timeout` | duration | 4s | 100ms to 1m | time | Time that the DNS relay at 10.0.2.3 waits for a guest query, a host lookup, and a reply. |
| `net.dns.upstream_timeout` | duration | 2s | 100ms to 1m | time | Time that one exchange of the DNS relay with one host DNS server may take. |
| `net.forward.udp_sessions` | int | 1024 | 1 to 1048576 | sessions | Number of host client sessions that one published UDP port relays at once. |
| `net.forward.guest_dial_window` | duration | 3s | 10ms to 10m | time | Time that a published TCP port waits for the guest to listen before it closes the host client. |
| `net.forward.guest_dial_interval` | duration | 15ms | 1ms to 10s | time | Pause between two attempts of a published TCP port to reach the guest listener. |
| `net.forward.max_port_range` | int | 1024 | 1 to 65535 | ports | Largest number of ports in one range of a publish specification, such as 30000-32767. |
| `net.forward.max_dynamic_ports` | int | 64 | 1 to 256 | ports | Largest number of host loopback ports that auto-publish opens at once. |
| `net.forward.dynamic_poll_interval` | duration | 200ms | 20ms to 10s | time | Pause between two scans of guest listeners and iptables NAT rules when auto-publish is on. |
| `net.wg.queue_length` | int | 512 | 1 to 1048576 | packets | Number of packets that the eth0 queue holds in the wg network mode. |
| `net.wg.resolve_timeout` | duration | 10s | 100ms to 10m | time | Time that the sandbox waits to resolve the host name of the WireGuard peer endpoint. |
| `net.link.queue_length` | int | 512 | 16 to 65536 | packets | Number of packets that the eth0 queue holds in the link network mode. |
| `memory.guard.poll_interval` | duration | 5ms | 1ms to 10s | time | Time between two readings of the guest memory use when the sandbox has a memory limit. |
| `memory.guard.host_poll_interval` | duration | 500ms | 1ms to 10s | time | Time between two readings of the guest memory use when the limit is the host RAM or when all allocated memory fits below the limit. |
| `memory.cgroup.poll_interval` | duration | 5ms | 1ms to 10s | time | Shortest time between two checks of memory.max while a cgroup uses half of its limit. |
| `memory.cgroup.idle_poll_interval` | duration | 25ms | 1ms to 10s | time | Time between two checks of memory.max while every limited cgroup uses less than half of its limit. |
| `memory.cgroup.scan_ratio` | int | 4 | 1 to 1000 | ratio | The checks of memory.max use at most one over this number of a CPU. |
| `memory.image.release_interval` | duration | 1m | 1s to 24h | time | Shortest time between two releases of the image pages that a Windows sandbox holds in its working set. |
| `kernel.log_buf_len` | size | 128KiB | 4KiB to 2GiB | bytes | Size of the guest kernel log ring that /dev/kmsg and dmesg read, rounded up to a power of two. |
| `oci.max_json_bytes` | size | 8MiB | 64KiB to 1GiB | bytes | Largest index, manifest, or config body that a pull accepts. |
| `oci.max_blob_bytes` | size | 32GiB | 1MiB to 1TiB | bytes | Largest compressed layer that a pull accepts. |
| `oci.max_layer_bytes` | size | 64GiB | 1MiB to 1TiB | bytes | Largest decompressed tar stream of one layer. |
| `oci.max_image_bytes` | size | 128GiB | 1MiB to 1TiB | bytes | Largest sum of the decompressed layers of one image. |
| `oci.max_entry_bytes` | size | 32GiB | 1KiB to 1TiB | bytes | Largest regular file in a layer. |
| `oci.max_entries` | int | 2000000 | 1 to 1099511627776 | entries | Largest number of tar entries in one layer. |
| `oci.max_archive_entries` | int | 1000000 | 1 to 1099511627776 | entries | Largest number of members in an image archive. |
| `oci.max_zstd_window_bytes` | size | 128MiB | 1MiB to 16GiB | bytes | Largest zstd window that a layer may ask for; the decoder allocates this much memory. |
| `oci.registry_idle_timeout` | duration | 1m | 1s to 24h | time | Time that a registry request may go without data before the pull fails. |
| `fs.image_volume.max_count` | int | 64 | 1 to 1024 | volumes | Largest number of Config.Volumes paths from an OCI image auto-mounted as tmpfs at boot. |
| `fs.image_volume.max_copy_bytes` | size | 512MiB | 1KiB to 64GiB | bytes | Largest total byte size copied from image layers into auto-mounted OCI volumes at boot (capped at half of --memory when smaller). |
| `fs.image_volume.max_copy_entries` | int | 100000 | 1 to 10000000 | entries | Largest total entry count copied from image layers into auto-mounted OCI volumes at boot. |
| `control.max_connections` | int | 64 | 1 to 1024 | connections | Largest number of concurrent client connections accepted on the control socket. |
| `control.max_exec_sessions` | int | 32 | 1 to 512 | sessions | Largest number of concurrent exec sessions running in one sandbox. |
| `control.handshake_timeout` | duration | 10s | 100ms to 5m | time | Time allowed for a control client to complete the initial handshake. |
| `control.max_frame_bytes` | size | 256KiB | 16KiB to 4MiB | bytes | Largest payload frame accepted on the control socket. |
<!-- tuning:end -->

---

## 3. Notes on Two Tunables

`kernel.log_buf_len` rounds up to a power of two and drops oldest records when full. Guest processes adjust log policy through `/proc/sys/kernel/printk_devkmsg` (`on`, `off`, `ratelimit`), `dmesg_restrict`, and `printk`.

`net.nat.mtu` sets the initial NAT `eth0` MTU; WireGuard mode reads `MTU` from `[Interface]` (default `1420`). Dropping a link MTU below `1280` strips its IPv6 addresses and routes until raised again. Changing MTU inside the guest requires `CAP_NET_ADMIN` (`ip link set dev eth0 mtu 1400` or `ifconfig eth0 mtu 1400`).

| Guest Link | Permitted MTU Range |
| :--- | :--- |
| `eth0` (NAT mode) | `68` to `65535` |
| `eth0` (WireGuard mode, Linux and macOS) | `68` to `65503` |
| `eth0` (WireGuard mode, Windows) | `68` to `1984` |
| Guest `veth` or `bridge` | `68` to `65535` |
| `lo` | Accepts request and retains `65536` |
