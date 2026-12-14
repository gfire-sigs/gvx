# Changelog

This file records the observable changes of each `gvx` release. The release workflow `.github/workflows/release.yml` publishes the section of a tag as its release notes. A tag with a hyphen, such as `v0.1.0-rc.1`, publishes a pre-release.

## [v0.40.10002026120704] - 2026-12-13

This minor release lowers the Android library and sample minimum to Android 11 (API 30), fixes Android host `/proc/cpuinfo` detection, reflects page presence in Sentry page-fault signal frames, and adds the Linux 6.18 `io_uring` UAPI and kernel task lifecycle hooks. Existing `v0.39.x` checkpoint archives remain compatible.

### Android Support

- **Android 11 (API 30) support (`android/`, `tools/androidprobe`, `docs/`)** (#514):
  - Lowers `minSdkVersion` from 31 to 30 across the Android AAR library and sample app, and guards `FOREGROUND_SERVICE_TYPE_SPECIAL_USE` on API 34+ with a `FOREGROUND_SERVICE_TYPE_NONE` fallback on older versions.
  - Adds the `tools/androidprobe` device capability probe for checking seccomp, `memfd`, `eventfd`, and `systrap` prerequisites on Android targets, skipping optional Linux 5.0+ and 6.3+ checks cleanly when unsupported.
- **Host `/proc/cpuinfo` parsing on Android (`pkg/cpuid`)** (#515):
  - Reads host `/proc/cpuinfo` on `GOOS=android` as on Linux so Android arm64 guests report accurate CPU implementer, architecture, variant, part, and revision fields instead of zeroed values.

### Sentry and Kernel

- **Page-presence reporting in fault error codes (`pkg/sentry/mm`, `pkg/sentry/arch`, `pkg/sentry/kernel`, `e2e/`)** (#513):
  - Reports whether a hardware-present PMA with non-empty effective permissions already covers the faulting address in `HandleUserFault`, distinguishing cold or `PROT_NONE` faults from prefaulted protection faults on both `amd64` (`PF_PROT`) and `arm64` (`ESR` fault-status class).
  - Applies recorded fault presence uniformly to `SIGSEGV` and `SIGBUS` across both architectures via shared pending-fault tracking in `pkg/sentry/arch/signal_fault_xplat.go`, with guest signal-frame probe coverage in `e2e/gate_sigframe_test.go`.
- **Task pre-exec, exec, and exit hooks (`pkg/sentry/kernel`, `pkg/gvx`, `docs/architecture.md`)** (#408):
  - Adds lock-free atomic copy-on-write task hook registries (`RegisterTaskPreExecHook`, `RegisterTaskExecHook`, and `RegisterTaskExitHook`) returning idempotent unregister handles, dispatched along the `Task.run` state machine with concurrent sandbox isolation tests.
- **Linux 6.18 `io_uring` UAPI definitions (`pkg/abi/linux`)** (#406):
  - Adds the Linux 6.18 `io_uring` setup, feature, enter, register, opcode, SQE/CQE flag constants, and register argument structs in `pkg/abi/linux/iouring_xplat.go`, verified against `testdata/iouring_uapi.json`.

## [v0.39.10012026120704] - 2026-12-12

This patch release syncs upstream gVisor from `release-20261207.1` (`16a404ab5cda`) to `release-20261207.4` (`be2bd80cce`) and keeps `v0.39.x` checkpoint compatibility.

### Upstream gVisor Sync (`release-20261207.4`)

- **Core Sentry, `pgalloc`, and `stateio` updates (`pkg/sentry/pgalloc`, `pkg/sentry/state/stateio`, `pkg/aio`)**:
  - Adopts upstream immutable `MemoryFile.chunks` slice publishing and the post-`Destroy` allocation guard (`#18382`) across all platforms.
  - Drops obsolete `pkg/aio` non-Linux shims after upstream removed `aio_linux_unsafe` (`#18351`), and adds Darwin filesystem magic constants in `internal/xsys/unix` for `stateio.FDWriter`.
- **Networking, TUN, and `netfilter` (`pkg/tcpip/link/tun`, `pkg/sentry/devices/tundev`, `pkg/sentry/socket/netfilter`)**:
  - Migrates TUN `Read`/`Write` and vnet framing paths to upstream `buffer.Buffer` ownership (`#15449`) with a single-view zero-copy fast path in `writeVnet`.
  - Updates `OwnerMatcherV1` state serialization to upstream bitmask fields (`match`/`invert`, `#18353`).
- **VFS, `tmpfs`, and Linux `hostlockdown` (`pkg/gvx`, `runsc/boot/filter/config`, `pkg/sentry/vfs`, `pkg/sentry/hostmm`)**:
  - Replaces the duplicate `vfs.UnregisterDevice` helper with upstream's 4-argument `VirtualFilesystem.UnregisterDevice` (`#18219`) and removes `tmpfs.SetTotalHostMem` (`#18047`).
  - Sets `NoMadvFree: true` for Linux seccomp filters (`#18350`), adds `SYS_NEWFSTATAT(AT_SYMLINK_NOFOLLOW)` for `hostfs`, and gates the `SYS_OPENAT` fallback on runtime `openat2` unavailability.
  - Adds `pkg/sentry/hostmm/mseal_unsafe.go` to the Linux-only build tag allowlist (`#18349`) and updates `golang.org/x/*` dependencies and third-party license notices.

## [v0.39.10002026120701] - 2026-12-12

This minor release adds structured `-net` options with an external L3 Unix socket link mode, a shared `internal/kvspec` CLI parser, and the `nvproxy` NVIDIA GPU extension over SPI v2 device grants. It also deprecates legacy per-option network flags on `run` and `restore` and hardens the `systrap` `mseal` probe.

### Breaking Changes

- **Stricter CLI spec parsing across `-mount`, `-tmpfs`, `-unix-forward`, and `-net` (`internal/kvspec`, `pkg/rungvx`)** (#509):
  - Rejects unclosed quotes, empty comma-separated fields, and empty keys instead of silently skipping them.
  - Treats quotes as delimiters only at field or value boundaries so unquoted paths containing apostrophes (such as `/Users/O'Brien/work`) stay literal.
- **Stricter flag conflict checks on `rungvx run` and `rungvx restore` (`pkg/rungvx`)** (#509):
  - Rejects `-wg-conf`, `-wg-config`, or `-isolate-lan` when combined with `-net=link`, and rejects passing both `-wg-conf` and `-wg-config` together.
  - Existing `v0.38.x` checkpoint archives remain compatible.

### Deprecation Notice

- **Legacy standalone network flags on `rungvx run` and `rungvx restore` (`pkg/rungvx`, `docs/`)** (#509):
  - `-wg-conf`, `-wg-config`, `-isolate-lan`, `--nat-policy-file`, `--net-tx-bps`, and `--net-rx-bps` are deprecated on `run` and `restore` and now print a stderr warning noting that they may be removed in a future release.
  - Use `-net=wg,conf=FILE` instead of `-wg-conf` or `-wg-config`.
  - Use `-net=nat,isolate-lan,policy=FILE,tx-bps=N,rx-bps=N` instead of `-isolate-lan`, `--nat-policy-file`, `--net-tx-bps`, and `--net-rx-bps`.
  - `rungvx update` flags (`--nat-policy-file`, `--net-tx-bps`, `--net-rx-bps`) are not deprecated and remain unchanged for live container updates.

### Networking and CLI Spec Parsing

- **External L3 Unix socket link mode and structured `-net` options (`pkg/rungvx`, `pkg/netbackend`, `docs/`)** (#509):
  - Adds `-net=link,layer=l3,socket=PATH` to attach a guest L3 interface to an external Unix domain socket with deferred dialing and clean EOF handling.
  - Consolidates WireGuard (`-net=wg,conf=FILE`) and NAT (`-net=nat,isolate-lan,policy=FILE,tx-bps=N,rx-bps=N`) configuration into `-net` and adds `link` to shell completion.
- **Shared `internal/kvspec` lexer and parser (`internal/kvspec`, `pkg/rungvx`, `tools/upstream`)** (#509):
  - Unifies comma-separated key-value parsing across `ParseMount`, `ParseTmpfs`, `ParseUnixForward`, and `parseNetworkSpec` with backslash escaping and boundary-quote support for paths containing commas or colons.

### Extensions and GPU Passthrough

- **`nvproxy` NVIDIA GPU extension and SPI v2 device grants (`ext/nvproxy`, `pkg/gvx`, `pkg/hostlockdown`, `tools/upstream`)** (#452):
  - Adds Extension SPI v2 host device grants and opt-in Landlock ABI v4 support for extension host devices, with explicit warnings when older host kernels lack device-ioctl scoping.
  - Ships the `nvproxy` extension for forwarding host NVIDIA GPUs into sandboxes alongside upstream boundary rules and core CI test coverage.

### Platform Hardening

- **`systrap` `mseal` probe hardening (`pkg/sentry/platform/systrap`)** (#510):
  - Hardens the forked `mseal(2)` probe child process and its regression tests for reliable startup on seccomp-restricted hosts.

## [v0.38.10022026120701] - 2026-12-11

This patch release fixes `systrap` startup crashes on Android before 15 QPR1 and lets `NETLINK_ROUTE` sockets join `RTNLGRP_NOTIFY`. It also clarifies unwritable `hostfs` metadata errors, replaces contiguous checkpoint stream buffers with chunks, and keeps `v0.38.x` checkpoint compatibility.

### Platform, Networking, and Filesystem Fixes

- **Android `mseal` probe in `systrap` before Android 15 QPR1 (`pkg/sentry/platform/systrap`)** (#481):
  - Probes `mseal(2)` inside a forked child process with `SIGSYS` unblocked instead of calling `mseal(2)` directly at Sentry startup.
  - Prevents fatal `SIGSYS` crashes on Android 12 through early Android 15 where Android seccomp policies block `mseal`.
- **`RTNLGRP_NOTIFY` membership on `NETLINK_ROUTE` sockets (`pkg/sentry/socket/netlink`, `pkg/abi/linux`, `internal/acceptprog/parityprobe`, `e2e/`)** (#490):
  - Accepts `RTNLGRP_NOTIFY` through `bind(2)`, `NETLINK_ADD_MEMBERSHIP`, and `NETLINK_DROP_MEMBERSHIP`, matching Linux and unblocking Chromium's address tracker (`nl_groups = 0x113`).
  - Keeps unsupported groups and non-route protocols rejected with `EOPNOTSUPP`, tests `CAP_NET_ADMIN` broadcast delivery, and checks host-kernel parity in `parityprobe`.
- **Actionable errors for unwritable `hostfs` metadata (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `docs/troubleshooting.md`)** (#496):
  - Exports `hostfs.ErrMetaDirNotWritable` on `EACCES`, `EPERM`, or `EROFS` for `.gvx_meta.lock`, while preserving Windows `STATUS_FILE_IS_A_DIRECTORY` mapping to `EISDIR`.
  - Attaches mount-specific hints in `pkg/gvx` for binds (`:ro`, `readonly`, `meta-dir=DIR`), workspaces (`-ro`, `meta-dir=DIR`), volumes, control mounts (`--ro`), and `restore --serve` (`:ro`).

### Checkpoint Performance

- **Chunked checkpoint stream files (`pkg/gvx`, `docs/components/sandbox.md`)** (#497):
  - Replaces single contiguous `bytes.Buffer` streams in `checkpoint.go` with chunked `chunkFile` buffers growing from 4 KiB to 1 MiB.
  - Avoids repeated large reallocations and copies during checkpoint save while preserving the existing checkpoint archive format.

## [v0.38.10012026120701] - 2026-12-11

This patch release adds Linux-compatible TUN `IFF_VNET_HDR` and `IFF_MULTI_QUEUE` support, `NETLINK_ROUTE` policy-rule groups, `/dev/console` (`5:1`), Landlock ABI probing, and NAT egress controls. It also fixes `inotify` short reads, control-checkpoint races, `gvxshim` setgid directory creation, and Windows `systrap` stale traps while keeping `v0.38.x` checkpoint compatibility.

### Networking, TUN, and Netlink Parity

- **TUN `IFF_VNET_HDR`, offloads, checksum, TCP GSO, and `IFF_MULTI_QUEUE` (`pkg/sentry/devices/tundev`, `pkg/tcpip/link/tun`, `pkg/abi/linux`)** (#502, #503):
  - Adds `IFF_VNET_HDR`, `TUNGETFEATURES`, `TUNGETVNETHDRSZ`, `TUNSETVNETHDRSZ`, and `TUNSETOFFLOAD` matching Linux `drivers/net/tun.c` so `wireguard-go`, `amneziawg-go`, NetBird, and Tailscale can open `/dev/net/tun` devices (#502).
  - Completes `VIRTIO_NET_HDR_F_NEEDS_CSUM` checksums, segments `GSO_TCPV4` and `GSO_TCPV6` writes in software, and prepends zeroed `virtio_net_hdr` headers on reads (#502).
  - Supports `IFF_MULTI_QUEUE` and `TUNSETQUEUE` transitions, enforces single-queue `EBUSY` and the 256-queue cap, shares `vnetHdrSize` per interface, and wakes descriptors on NIC removal (#503).
- **`NETLINK_ROUTE` policy-rule multicast groups (`pkg/sentry/socket/netlink/route`, `pkg/abi/linux`)** (#501):
  - Supports `RTNLGRP_IPV4_RULE` (group 8) and `RTNLGRP_IPV6_RULE` (group 19) subscriptions, requires `NLM_F_REQUEST` on policy-rule commands, and emits `RTM_NEWRULE` and `RTM_DELRULE` notifications.
- **NAT egress hooks, `IsolateLANAllow`, and TCP reset option (`pkg/netbackend`, `pkg/gvx`, `docs/components/netbackend.md`)** (#488, #489, #499, #500):
  - Isolates process-wide `tcpip.danglingEndpoints` on private NAT, WireGuard DNS, and multi-sandbox stacks so checkpoints exclude relay state (#488).
  - Adds `TCPEgressFilter`, `TCPEgressReset` (returning `ECONNREFUSED` via `RST`), `LookupHost` with `ErrDNSRefused`, and `IsolateLANAllow` private-prefix exemptions (#488, #489, #499).
  - Documents per-destination NAT UDP source-port mapping and pins it with a host-socket test (#500).

### Guest Devices, Filesystem, and Host Lockdown

- **`/dev/console` character device (`pkg/gvx`, `pkg/sentry/fsimpl/devtmpfs`)** (#504):
  - Registers character device `5:1` (`/dev/console`) backed by the sandbox TTY or an output-only stream so `systemd` PID 1 guests write boot logs to sandbox stdout.
  - Creates `/dev/console` and `/dev/char/5:1` without following symlinks, enforces `MS_NODEV` on stdio and overlay devices, and restricts `devtmpfs` to internal mounts.
- **`inotify` short-buffer read semantics (`pkg/sentry/vfs`)** (#492):
  - Tests queue emptiness before rejecting buffers shorter than `inotifyEventBaseSize`. Empty queues return `EAGAIN` or block so zero-byte pollers like `go-fsnotify` and Tailscale succeed.
- **Linux Landlock ABI probing and bind-attach hints (`pkg/hostlockdown`, `pkg/gvx`, `pkg/rungvx`, `docs/`)** (#505):
  - Probes and caches the host Landlock ABI before seccomp installation and reports the ABI or unavailable errno (`ENOSYS`, `EOPNOTSUPP`, `EPERM`) in `SystemInfo.HostLockdown`.
  - Clarifies `--allow-bind-attach` hints, CLI flag help, Zsh completion, and documentation for boot-time binds without Landlock.

### Concurrency, Shim, and Platform Reliability

- **Control RPC and checkpoint serialization (`pkg/gvx`, `pkg/sentry/kernel`)** (#506):
  - Bounds `Sandbox.opMu.RLock` around kernel and VFS work, releases VFS references before unlocking, and drops `opMu` across stream I/O. Isolates host `kernel.log` followers in an unsaved `KernelLog.hostQueue`.
  - Pins destination and file inode identity across chunked `fs.import` and `fs.export`, loops short `PWrite` calls, and restores read-only modes on `hostfs` and `rpcfs`. Publishes `rpcMountEntry.stream` after `MountServeResponse`.
- **Shim setgid `mkdir`, Windows `systrap`, and test stability (`internal/gvxshim`, `pkg/sentry/platform/systrap`, `internal/acceptprog/cpumaxprobe`, `pkg/gvx`, `docs/systrap-windows.md`)** (#506):
  - Creates private shim directories atomically via sibling temp directories with `O_NOFOLLOW` `S_ISGID` clearing and `RENAME_NOREPLACE` or `RENAME_EXCL` without mutating existing unsafe entries.
  - Classifies active, stale, and guest traps atomically in Windows `systrap` `lookupTrapSite` using `blk.frame()` on `amd64` with one retry per generation.
  - Adds CPU readiness waits in `cpumaxprobe` and adds `os.Args[0]` fallback with HVF marker stripping and Windows case-insensitive environment deduplication in `pkg/gvx` helper tests.

## [v0.38.10002026120701] - 2026-12-09

This release adds `noatime` for `ext4lite` volumes, outbound NAT UDP filtering for embedders, Go `1.27.5`, and upstream gVisor `release-20261207.1`. It also ships security, locking, performance, and release-gate improvements while keeping checkpoint compatibility with `v0.37.x` bundles.

### Storage, Networking, and Embedder Features

- **`noatime` option for `ext4lite` volumes (`pkg/gvx`, `pkg/gvx/control`, `pkg/rungvx`, `docs/`)** (#390):
  - Adds `--mount type=volume,...,noatime` (`gvx.Mount.NoAtime`) and `rungvx mount add --type=volume --noatime` to set `MS_NOATIME` on `ext4lite` volumes.
  - Suppresses read-triggered access-time updates on files, directories, and symlink `readlink` calls so reads mark no inode dirty while keeping `mtime`, `ctime`, and explicit `utimensat` updates.
  - Records live `noatime` state in `mount.list`, `sandbox.inspect`, and checkpoint `manifest.json`, and requires matching `noatime` options on restore.
- **Outbound NAT UDP filtering for embedders (`pkg/gvx`, `pkg/netbackend`, `docs/components/netbackend.md`)** (#433):
  - Adds `gvx.Config.UDPEgressFilter` so embedders can filter guest-initiated NAT UDP datagrams at the host forwarder boundary.

### Upstream Sync, Toolchain, and Performance

- **Upstream `release-20261207.1` sync (`UPSTREAM_COMMIT`, `runsc/boot/filter`, `pkg/sentry/pgalloc`, `pkg/rungvx/licenses`)** (#470):
  - Advances upstream gVisor to `16a404ab5cda` (`release-20261207.1` seccomp hardening) with tightened `madvise(2)`, AIO, and `fcntl(F_SETFL)` allowlists.
  - Regenerates `pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt` and adapts `save_restore_xplat_test.go` to the new `stateio.NewPagesFileFDWriterDefault` error signature.
- **Upgrade to Go `1.27.5` (`go.mod`, `ext/go.mod`, `.github/workflows/`, `scripts/`)** (#469):
  - Upgrades the Go baseline from `1.27.4` to `1.27.5` with six standard-library security fixes and verifies `slimlink` compatibility.
- **Startup, OCI, `hostfs`, DNS, and certificate collection speedups (`pkg/oci`, `pkg/sentry/fsimpl/hostfs`, `pkg/netbackend`, `pkg/gvx/hostcerts`)** (#450, #468, #471):
  - Reduces allocations and hashing overhead in OCI layer metadata, `hostfs` directory revalidation, and receive buffers for UDP DNS (#450).
  - Reuses certificate validation within a single `hostcerts.Collect` call while keeping `GODEBUG` policy-dependent certificates uncached and making `certificateBlocks` replayable (#468, #471).

### Security, Reliability, and Correctness Fixes

- **Host lockdown, networking, and storage safety (`pkg/hostlockdown`, `pkg/gvx`, `pkg/netbackend`, `pkg/sentry`)** (#458, #459, #460, #461, #462):
  - Enforces `O_NOFOLLOW` and file-type validation for Landlock mounts (#460) and serializes extension lockdown recording while re-verifying grants (#461).
  - Blocks `0.0.0.0/8`, broadcast, zoned IPv6, and port-0 outbound NAT targets (#462) and omits `SCM_CREDENTIALS` at packet `AF_UNIX` EOF (#459).
  - Preserves `hostfs` and `chunkcache` mapping handles across split VMA unmaps (#458).
- **Platform, `systrap`, and 16 KiB fixes (`pkg/sentry/platform/systrap`, `internal/acceptprog/cowprobe`)** (#466, #467):
  - Eliminates a `noteHostWrite` recency race and spare-page leaks in cross-platform `systrap` sub-blocks (#467).
  - Keeps `cowprobe` `MAP_FIXED` probes inside the reserved range and restores `PROT_NONE` on 16 KiB ARM64 kernels (#466).

### Release Gate, Tooling, and Documentation

- **HVF release gate on Apple Silicon and audit tooling (`scripts/test-darwin-hvf.sh`, `tools/upstream`, `AGENTS.md`)** (#446, #453, #463):
  - Adds `scripts/test-darwin-hvf.sh` to run root and `ext/` `hvf` tests on a physical Apple Silicon Mac before each release (#446).
  - Audits the `ext/` submodule in `VerifyBoundaries` (#463) and raises the Tier 3 diff budget to `5.0%` (#453).
- **Documentation site and Mermaid diagrams (`website/`, `.github/workflows/pages.yml`, `docs/`)** (#479):
  - Adds the VitePress documentation site and replaces static D2 SVG diagrams with Mermaid diagrams across `docs/` and `website/`.

## [v0.37.10002026120700] - 2026-12-09

This release syncs upstream gVisor to `release-20261207.0` and ships lifecycle, networking, filesystem, and `-race` lockdown fixes. Upstream `net/netip` state changes break binary checkpoint compatibility with `v0.36.x` bundles, while workspaces and `ext4lite` volumes stay compatible.

### Upstream gVisor Sync and Checkpoint Compatibility

- **Upstream `release-20261207.0` sync (`UPSTREAM_COMMIT`, `pkg/tcpip`, `pkg/netbackend`, `pkg/sentry`)** (#447):
  - Advances the upstream gVisor baseline from `release-20261130.0` to `release-20261207.0` (`477588b4b4be`) and migrates `tcpip` address and subnet types to `net/netip`.
  - Integrates `vfs.MayLink` into `overlay` `Scratch` mode and adds `CachedChild` lookup hooks across `hostfs`, `ext4lite`, and `rpcfs`.
  - Allows `initStubProcess` `arch_prctl(ARCH_SET_GS)` calls in `amd64` `systrap` seccomp filters and retains `stubInitErr` across repeated `systrap.New` calls.
  - **Breaking checkpoint schema change**: Recreate checkpoint bundles saved on `v0.36.x` before restoring on `v0.37.x` because `net/netip` changed serialized network state types.

### Execution Backends, Lockdown, and Sandbox Lifecycle

- **Race-build lockdown and KVM rejection (`pkg/gvx`, `docs/`)** (#434, #449):
  - Keeps Linux host lockdown active in `-race` builds with a race-aware seccomp allowlist (#434).
  - Rejects `PlatformKVM` in `-race` builds with `ErrPlatformUnavailable` instead of hanging (#449).
- **Platform startup and futex correctness (`pkg/sentry/platform/whpx`, `pkg/ring0/pagetables`, `pkg/sentry/kernel/futex`)** (#416, #418, #420):
  - Defers `whpx` `DisableLA57` setup until platform creation (#418).
  - Sizes ARM64 ASIDs without executing an `MRS` instruction during package initialization (#416).
  - Preserves concurrent `futex` wakeups across signal interrupts and timeouts (#420).
- **Control stream and shutdown hardening (`pkg/gvx`, `pkg/gvx/control`, `pkg/rungvx`)** (#407, #413, #430, #436, #442, #448):
  - Makes `Sandbox.Close` safe during active `Run` calls, stream stalls, and close timeouts, and closes guest TCP relays before checkpoint saves (#407, #413).
  - Keeps control streams open when `WaitResponse` ends, cancels server requests on client stream close, and covers boot-helper dial cancellation (#430, #436, #442).
  - Restricts `rungvx` `--network` to CLI modes and names `--auto-publish`, `-p`, and `host.docker.internal` when rejecting `host` (#448).

### Networking and Filesystems

- **Netstack and `netbackend` reliability (`pkg/tcpip`, `pkg/netbackend`)** (#412, #419, #425, #426, #427, #435):
  - Rejects TCP binds that overlap an existing listener address and reopens `TIME_WAIT` endpoints for TCP forwarders on incoming `SYN` packets (#412, #419).
  - Bounds DNS UDP replies to the negotiated EDNS payload size, replays saved `eth0` prefixes in primary order, and reprobes refused UDP loopback forwards (#425, #426, #427, #435).
- **Storage durability and Windows metadata (`pkg/sentry/fsimpl/ext4lite`, `pkg/sentry/fsimpl/rpcfs`, `pkg/sentry/fsimpl/hostfs`)** (#392, #405, #417):
  - Preserves the `ext4lite` data flag when a flush misses a write (#392).
  - Applies `O_TRUNC` inside `rpcfs` `Create` and preserves empty `O_APPEND` write offsets (#405).
  - Hardens Windows `.gvx_meta` persistence, lockdown cleanup, and close error reporting (#417).

### Release Tooling and Verification

- **Release versioning and test bounds (`tools/upstream`, `.github/workflows/release.yml`, `internal/gvxshim`, `ext/e2e`)** (#421, #438, #443, #445):
  - Enforces unconditional release counter increments whenever `MINOR` does not advance (#443).
  - Reads `gvxshim` `state.json` through `os.Root` in Windows-safe tests and nests browser and WebGL benchmark timeouts (#421, #438, #445).

## [v0.36.10002026113000] - 2026-12-07

This release switches Linux `--backend=auto` back to `systrap`, defers `linux/amd64` KVM `SYS_MMAP` trapping to host lockdown, and cuts `hostfs` NFS round trips. It also rejects nonzero sub-byte memory sizes, enforces real `/dev/kvm` CI coverage, and adds automated documentation reference checks.

### Execution Backends and Configuration

- **Deferred KVM `SYS_MMAP` trapping and Linux `auto` backend default (`pkg/sentry/platform/kvm`, `pkg/gvx`, `docs/cli.md`)** (#383, #388):
  - Defers `linux/amd64` (`!cgo`) KVM `SYS_MMAP` trapping until `hostlockdown.Apply` so pre-lockdown helpers avoid `SIGSYS`. Sparse 8 GiB mapping also avoids ~510 MiB `gfn_track` kernel allocations on Linux `< 6.9`.
  - Splices KVM's `SYS_MMAP` trap rule into the single Linux seccomp program and maps pre-lockdown VMAs from a pre-opened `/proc/self/maps` descriptor after `TSYNC`.
  - Switches Linux `--backend=auto` (`gvx.PlatformAuto`) back to `systrap` while retaining explicit `--backend=kvm` (`gvx.PlatformKVM`) and manifest-backed KVM `gvx.Restore`.
- **Sub-byte memory validation (`pkg/gvx`)** (#386):
  - Rejects nonzero fractional byte values (such as `0.5b`) in `ParseMemory` instead of silently rounding them down to zero.

### Filesystem Performance

- **NFS round-trip reductions in `hostfs` (`pkg/sentry/fsimpl/hostfs`)** (#376):
  - Cuts NFS round trips for file creation, unlinking, workspace startup, and first directory listings while preserving `perms=host` and `.gvx_meta` behavior.

### Documentation, Verification, and CI

- **Code-pointer documentation and CI reference gates (`docs/`, `tools/upstream`, `.github/workflows/docs.yml`)** (#381, #382, #387):
  - Adds `tools/upstream -mode=index` and `-mode=doccheck` with [`docs/tier2-index.md`](docs/tier2-index.md), [`docs/tunables.md`](docs/tunables.md), [`docs/environment.md`](docs/environment.md), component specifications, and the `docs.yml` CI workflow.
  - Cleans up `gvx`-owned code, tests, and documentation (#381), and adds a Box64 recipe for running `linux/amd64` images on ARM64 ([`docs/recipes/box64-amd64.md`](docs/recipes/box64-amd64.md), #387).
- **Linux `/dev/kvm` CI enforcement (`.github/workflows/ci.yml`, `e2e`, `pkg/gvx`)** (#384, #388):
  - Enables `/dev/kvm` on `linux/amd64` CI runners with `GVX_E2E_REQUIRE_KVM=1` across `CGO_ENABLED=0` and `CGO_ENABLED=1` builds.

## [v0.35.10002026113000] - 2026-12-07

This release adds the Linux `kvm` execution backend, `--user=host` Unix identity passthrough, Linux `hostfs` `symlinks=host` support, and `perms=host`, `symlinks=`, and `scratch` options for host-directory overlays. It also fixes the `k3s` multi-node ServiceAccount readiness race.

### Execution Backends and Identity

- **Linux `kvm` execution backend (`pkg/gvx`, `pkg/rungvx`, `pkg/sentry/platform/kvm`, `docs/cli.md`)** (#373):
  - Adds `--backend=kvm` (`gvx.PlatformKVM`) on 4 KiB Linux (`amd64` and `arm64`) with automatic selection on bare-metal hosts while keeping `systrap` inside guest VMs and on 16 KiB kernels.
  - Hardens `CGO_ENABLED=0` physical-address clamping (`amd64`), ARM64 `SIGILL` trampoline fallback (`bluepill_arm64.s`), post-lockdown probe caching, and `shm` import compatibility.
- **Unix host identity passthrough (`pkg/gvx`, `pkg/rungvx`, `docs/cli.md`)** (#375):
  - Adds `--user=host` (`gvx.Config.HostIdentity`) on Linux, macOS, and Android to run guest processes with the effective UID, GID, and deduplicated supplementary groups of the host process.
  - Supports `rungvx restore --user=host`, `rungvx exec -u host`, and `rungvx cp --user=host` for sandboxes configured with `--user=host` or `perms=host`.

### Filesystem and Overlay Mounts

- **Linux `hostfs` `symlinks=host` mode (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `pkg/rungvx`, `docs/components/hostfs.md`)** (#374):
  - Adds `--mount ...,symlinks=host` (`gvx.SymlinkHost`) on Linux to expose absolute and escaping host symbolic links through `readlink(2)` and VFS traversal while keeping host mutations pinned under `os.Root`.
  - Records `SymlinkMode` in checkpoint manifests and validates compatibility during restore.
- **Host-directory overlay options and `scratch` mode (`pkg/sentry/fsimpl/overlay`, `pkg/gvx`, `pkg/rungvx`, `docs/cli.md`)** (#377):
  - Extends host-directory `MountOverlay` lowers to accept `perms=host` and `symlinks=` while keeping lowers read-only with `.gvx_meta` ignored.
  - Adds `--mount type=overlay,...,scratch` (`gvx.Mount.Scratch`) to allow writes, truncates, `UTIME_NOW` updates, `user.*` xattrs, safe hard links, and sticky-directory removals into the upper layer while preserving read, execute, owner, setid/capability, and special-file checks.
  - Persists `Scratch` and remount-read-only backing state in `stateify` snapshots and checkpoint manifests.

### End-to-End Stability

- **K3s multi-node ServiceAccount readiness (`e2e/k3s_multinode_e2e_test.go`)** (#372, #379):
  - Waits for the `default` ServiceAccount before creating test pods in `multiNodeChecks` to eliminate startup races.

## [v0.34.10012026113000] - 2026-12-06

This patch release fixes `tools/slimlink` overlay builds when `GOTOOLCHAIN=auto` downloads Go under `GOMODCACHE`, improves parity probe failure diagnostics, and extends the JVM end-to-end gate to verify timed waits and guest clock progression.

### Tooling and End-to-End Diagnostics

- **Slim linker `GOMODCACHE` overlay isolation (`tools/slimlink`)** (#367, #371):
  - Invokes `<GOROOT>/bin/go` with `GOROOT=<goroot>`, `GOTOOLCHAIN=local`, and temporary `GOPATH` and `GOMODCACHE` directories outside `GOROOT` when building the patched `cmd/link`.
  - Adds case-insensitive environment key replacement on Windows and regression tests verifying `GOMODCACHE` overlay builds.
- **Parity probe error transcripts and `eintrprobe` watchdog (`e2e`, `internal/acceptprog/eintrprobe`)** (#369, #371):
  - Logs captured guest `stderr` and `stdout` in `runParityProbe` before failing on sandbox errors or deadlines.
  - Prints `START <name>` before each `eintrprobe` check and shortens the internal watchdog from 5 minutes to 2 minutes so it fires before the 3-minute host deadline.
- **JVM timed-wait and vDSO regression coverage (`e2e/gate_jvm_test.go`)** (#370, #371):
  - Extends `TestE2EGateJVM` to measure five `Thread.sleep(100)` intervals and four daemonized `Object.wait(50)` threads via `ThreadMXBean` so frozen guest vDSO clocks and spinning timed waits fail the gate.

## [v0.34.10002026113000] - 2026-12-06

This release adds portable CPU profiles for cross-host checkpoint/restore, adds the `snapshotimage` builder and `ghcr.io` runtime image pipeline for pre-warmed container snapshots, fixes macOS `hvf` VDSO clock calibration and guest `AT_HWCAP` reporting, removes Windows `systrap` residency contention stalling K3s Calico, and accelerates small-file workloads across `erofs`, `overlay`, `hostfs`, `hvf`, and `systrap`.

### Portable Checkpoints and Pre-Warmed Snapshot Images

- **Portable CPU profiles (`pkg/cpuid`, `pkg/gvx`, `pkg/rungvx`, `docs/cli.md`)** (#352):
  - Adds `--cpu-profile` (`host`, `portable`, `x86-64-v2`, `x86-64-v3`, `arm64-v8.0`, `arm64-v8.2`) and `gvx.Config.CPUProfile` to mask guest CPUID, XSAVE, and `AT_HWCAP`/`AT_HWCAP2` features to a portable baseline for cross-host checkpoint/restore.
  - Rejects `--cpu-profile` on `rungvx restore` because restored sandboxes inherit the CPU feature set recorded in the bundle.
- **Pre-warmed snapshot image builder and `ghcr.io` runtime image (`tools/snapshotimage`, `pkg/rungvx`, `scripts/runtime-image`, `.github/workflows/release.yml`)** (#353):
  - Adds `tools/snapshotimage` to boot a container, wait for HTTP/TCP/log readiness, capture a checkpoint, verify a warm restore, and emit a ready-to-build OCI image context.
  - Allows `rungvx restore` to open read-only checkpoint bundles without write access when `-control-socket` is unset.
  - Publishes multi-arch (`linux/amd64`, `linux/arm64`) `ghcr.io/gfire-sigs/gvx` runtime images with SLSA attestations on tagged releases.

### macOS (`hvf`) Timekeeping, Guest Features, and Scheduler Performance

- **HVF VDSO guest counter calibration (`pkg/sentry/platform/hvf`, `pkg/sentry/time`, `pkg/gvx`)** (#362):
  - Calibrates `hvf` guest `CNTVCT_EL0` against host `mach_absolute_time` via `GuestCounterDomain` so `[vvar]` `BaseCycles` matches the guest virtual counter and eliminates frozen guest vDSO clocks and HotSpot timed-wait CPU spins (#355).
  - Fixes parked-clock `muldiv64` overflow on `amd64` when computing calibrated intervals.
- **HVF guest feature alignment (`pkg/sentry/platform/hvf`, `pkg/gvx`)** (#357):
  - Implements `Platform.GuestFeatureSet` on `hvf` so guest `AT_HWCAP` and `AT_HWCAP2` match the ID registers exposed to EL0, and updates `adbd` and platform feature tests.
- **HVF hand-off and worker pool fast paths (`pkg/sentry/platform/hvf`)** (#360, #361):
  - Moves `hvf` hand-off spin loops out of Go scheduler lock contention and switches `workerPool` acquire/release to a lock-free fast path.

### Filesystem and Windows (`systrap`) Performance and Stability

- **Small-file throughput across `erofs`, `overlay`, and `hostfs` (`pkg/sentry/fsimpl/{erofs,overlay,hostfs}`)** (#356, #358, #359, #363, #365):
  - Reuses `regularFileReader`, short-circuits EOF reads, and expands the `erofs` dentry cache (#356).
  - Caches unreferenced `overlay` dentries with batched eviction (#358), switches directory and device-map lookups to `RWMutex` (#363), and caches immutable lower `stat` metadata while skipping POSIX ACL lookups (#365).
  - Reduces `hostfs` small-file open, stat, locking, and `.gvx_meta` host system-call overhead (#359).
- **Windows `systrap` residency contention and hand-off spinning (`pkg/sentry/platform/systrap`, `pkg/sentry/pgalloc`, `pkg/sentry/fsimpl/cgroup2fs`)** (#354, #364):
  - Removes Windows residency scan contention that stalled K3s Calico workloads (#354).
  - Adds CPU pause hints, 1 ms scheduler yields, and zero-spin hand-offs on single-CPU sandboxes in Windows `systrap` (#364).

## [v0.33.10002026113000] - 2026-12-06

This release exposes runtime tuning knobs for anonymous OCI image volume boot-time copies and removes a background hostfs test flake in `hostfs` call-counting tests.

### Runtime Tunables and Test Stability

- **Image volume copy tunables (`pkg/gvx`, `pkg/gvx/tuning`, `docs/cli.md`)** (#351):
  - Adds `fs.image_volume.max_count`, `fs.image_volume.max_copy_bytes`, and `fs.image_volume.max_copy_entries` to override default anonymous image volume copy limits (64 volumes, 256 MiB, and 65,536 entries) via `--tune` or `GVX_TUNE_*` while still bounding copies by available sandbox memory.
  - Reports clear `ENOSPC` errors when a copy exceeds either the configured copy limit or available memory.
- **Deterministic hostfs call-counting tests (`pkg/sentry/fsimpl/hostfs`)** (#351):
  - Configures `newCountEnv` with a one-hour metadata coalesce window and disabled orphan GC so background flushes do not perturb deterministic host-call assertions.

## [v0.32.10002026113000] - 2026-12-06

This release accelerates macOS (`hvf`) and Windows (`whpx`) execution across VDSO timekeeping, memory reclamation, and context switching, eliminates macOS idle CPU storms, enables default `overlay2` support for `docker:dind`, adds read-only host lowers for `MountOverlay`, and introduces opt-in Unix host permission passthrough (`perms=host`) with per-sandbox `--umask`.

### macOS (`hvf`) and Memory Performance

- **VDSO parameter page mapping and startup clock priming (`pkg/gvx`, `pkg/sentry/time`)** (#332, #338):
  - Maps `vdso.ParamsFileRange()` into guest `[vvar]` and primes `PrimedCalibratedClocks` at startup using `CNTFRQ_EL0` on `arm64` and boot-span sampling on `amd64`.
  - Cuts `darwin/arm64` guest `time.Now()` at boot from `3,615 ns` to `26 ns` (139x faster) and cuts cold 7-package `go build` wall time from `31.16 s` to `6.89 s`.
- **EROFS Stage-2 copy caching and VM-wide I-cache tracking (`pkg/sentry/platform/hvf`, `pkg/sentry/platform/hvcommon`, `pkg/sentry/fsimpl/erofs`)** (#333, #339):
  - Adds a bounded 64 MiB LRU idle cache for Stage-2 private read-only copies of immutable EROFS files, replaces per-switch `IC IALLUIS` with VM-wide `icGen`/`icFlushed`, enables EL1 `TTBR0_EL1` reload, and adds `lastPT` worker affinity.
- **Anonymous RAM backing for macOS `MemoryFile` and inline counter spins (`pkg/sentry/pgalloc`, `pkg/sentry/platform/hvf`, `internal/xsys/unix`)** (#334, #342):
  - Backs default macOS `MemoryFile` chunks with anonymous RAM reclaimed via `madvise(MADV_ZERO)` and `madvise(MADV_FREE_REUSABLE)` (with a `mincore`-filtered fallback for pre-macOS 15 hosts), removing APFS `fcntl(F_PUNCHHOLE)` contention.
  - Pools `darwinMincore` buffers with zero allocations, replaces closure `time.Since` spin waits with direct `CNTPCT_EL0`/`YIELD` polling, and raises `memory.guard.host_poll_interval` from `100ms` to `500ms`.
- **Idle and periodic-wakeup CPU storm elimination (`pkg/gvx`, `pkg/sentry/pgalloc`, `pkg/sentry/platform/hvf`)** (#348, #350):
  - Adds `MemoryFile.CommitScanDelay()` and defers `memoryGuard` `FlushCommitScan()` across transient idle bounces so periodic timers no longer bypass `commitScanIntervalRatio` and saturate XNU `mincore(2)`.
  - Switches `hvf` worker/caller hand-offs to streak-gated adaptive spinning (`4 us` cold probe, immediate park when waking a sleeping worker on a cold context, `40 us` hot budget for sustained bursts) and calls `runtime.Gosched()` on EL2 `WFE`/`WFI` exits.

### Windows (`whpx`) Performance, VDSO, and Stability

- **Hot-path hypercall, lock, and allocation elimination (`pkg/sentry/platform/whpx`)** (#341, #343):
  - Removes steady-state `WHvSetVirtualProcessorRegisters` calls when WHP auto-resumes past `HLT`, swaps `FS_BASE`/`GS_BASE` in the stub via `CR4.FSGSBASE`, uses direct `syscall.SyscallN` without slice allocations, moves FP eviction outside `Platform.mu`, retains probe VP 0, and tracks partition-wide `arm64` `icGen`/`icFlushed`.
  - Improves `windows-latest` WHPX microbenchmarks by 17% to 48% (`host_new` -48.3%, `open_close` -17.9%, `pipe_pingpong` -29.6%, `futex_pingpong` -30.6%, `fork_wait` -30.2%).
- **Per-partition WHPX VDSO `clock_gettime` calibration (`pkg/sentry/platform/whpx`, `pkg/sentry/time`, `pkg/gvx`)** (#340, #346):
  - Calibrates per-partition `guest - host` counter offsets (`RDTSC` on `amd64`, `CNTVCT_EL0` with `CNTKCTL_EL1` enabled on `arm64`), verifies VP synchronization at startup, translates `[vvar]` `BaseCycles` per sandbox via `GuestCounterDomain`, and fails closed on 1 Hz `CheckCounterDrift()` shifts.
- **FIFO virtual processor hand-off and teardown locking (`pkg/sentry/platform/whpx`)** (#331, #344):
  - Replaces broadcast VP wakeups with a zero-allocation intrusive FIFO waiter queue to prevent multi-thread starvation timeouts under heavy `mprotect`/`getpid` contention, and guards page-table teardown with `tablesMu`.

### Filesystem, Overlay, Permissions, and Container Runtime

- **Opt-in Unix host permission passthrough and per-sandbox umask (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `pkg/rungvx`)** (#337, #349):
  - Adds `perms=host` (`hostfs.PermHost` / `gvx.HostPermHost`) for Unix `hostfs` bind mounts and `hostfs` named volumes so guest writes obey host supplementary groups, setgid inheritance, and `chmod`/`chown` without `.gvx_meta` writes, while stripping `S_ISUID`/`S_ISGID` on regular files and preserving `0600`/`0700` virtual defaults (`perms=virtual`).
  - Exposes `meta-dir=` on `--mount` and adds `--umask <octal|host>` (`Config.Umask`) propagated per sandbox to initial and `exec` processes.
- **Host directory read-only lower for `MountOverlay` (`pkg/gvx`, `pkg/sentry/fsimpl/hostfs`)** (#336, #347):
  - Allows `--mount type=overlay,src=/host/dir,dst=/work` and `gvx.MountOverlay` (`Mount.HostPath`) to mount a host directory read-only under an ephemeral `tmpfs` or persistent `ext4lite` upper layer with `IgnoreMeta` and `ESTALE` translation.
- **Default `docker:dind` `overlay2` and Kubernetes sysfs parity (`pkg/oci`, `pkg/gvx`, `pkg/sentry/fsimpl/overlay`, `pkg/sentry/socket/netlink/netfilter`, `pkg/sentry/fsimpl/sys`)** (#331, #335, #345):
  - Extracts OCI `Config.Volumes`, auto-mounts anonymous `tmpfs` volumes at uncovered image volume paths, accepts benign `overlay2` mount options (`index=off`, `xino=off`, `redirect_dir=off`, `metacopy=off`, `volatile`, `userxattr`), and handles `NFNL_SUBSYS_CTNETLINK` probes.
  - Links `node0` `cpuN` entries in sysfs for kubelet CPU accounting and narrows Windows `arm64` non-zero `svc` patching to file-backed executable image pages for JVM JIT compatibility.

## [v0.31.10002026113000] - 2026-12-05

This release fixes netlink error framing for `vishvananda/netlink` v1.3.2+, enforces Linux bridge port isolation and hairpin forwarding with full RTNetlink reporting, and adds cgroup v2 memory, CPU, and cpuset control files required by `k3s`, `kubelet`, and CNI bridge plugins.

### Netlink ACK Framing and `SOL_NETLINK` Options

- **Uncapped error echo, `NLM_F_CAPPED`, and `SOL_NETLINK` options (`pkg/abi/linux`, `pkg/sentry/socket/netlink`)** (#327, #330):
  - Implements `SOL_NETLINK` `NETLINK_CAP_ACK`, `NETLINK_EXT_ACK`, and `NETLINK_NO_ENOBUFS` socket options with `stateify` checkpoint/restore persistence while keeping `NETLINK_DUMP_STRICT_CHK` at `ENOPROTOOPT`.
  - Echoes the full 4-byte-aligned request payload inside `NLMSG_ERROR` replies when `NETLINK_CAP_ACK` is off (matching Linux `netlink_ack`), preventing slice-bounds panics in `vishvananda/netlink` v1.3.2+ and `kube-proxy`.
  - Sets `NLM_F_CAPPED` on 16-byte header echoes for plain ACKs (`errno == 0`) and capped errors (`NETLINK_CAP_ACK=1`), clears `NLM_F_MULTI` on error replies, and replies to `NLMSG_NOOP | NLM_F_ACK`.
  - Routes `netfilter` (`rejectBatch`, batch sub-messages, and `ipset`) through the shared netlink error and ACK helpers while keeping `ipset` `IPSET_ATTR_LINENO` batch errors uncapped.

### Bridge Port Isolation, Hairpin Forwarding, and RTNetlink Parity

- **Bridge port flags and coordinator lifecycle (`pkg/tcpip/stack`, `pkg/sentry/socket/netstack`, `pkg/sentry/socket/netlink/route`)** (#328, #330):
  - Enforces `IFLA_BRPORT_ISOLATED` (`BR_ISOLATED`) and `IFLA_BRPORT_MODE` (`BR_HAIRPIN_MODE`) in bridge forwarding and `br_netfilter` (`should_deliver` before `NF_BR_FORWARD`), persisting port flags and `BridgeFDBEntry` entries across checkpoint/restore.
  - Supports `AF_BRIDGE` `RTM_GETLINK` dumps and lookups with `IFLA_PROTINFO | NLA_F_NESTED` (`IFLA_BRPORT_STATE`, `IFLA_BRPORT_MODE`, `IFLA_BRPORT_ISOLATED`) and `IFLA_MASTER` filtering, plus `AF_UNSPEC` `IFLA_INFO_SLAVE_KIND="bridge"` and unflagged `IFLA_INFO_SLAVE_DATA`.
  - Supports `IFLA_MASTER=0` (`nomaster`), rejects self-enslave (`EINVAL`) and conflicting re-enslave (`EBUSY`), protects cross-namespace moves against destination name collisions, removes bridge lock inversions in `BridgeEndpoint.WritePackets`, eliminates detached-port delivery races, and accepts `NLA_F_NESTED` across nested RTNetlink attributes (`IFLA_LINKINFO`, `IFLA_INFO_DATA`, `VETH_INFO_PEER`, `IFLA_INFO_SLAVE_DATA`, `RTA_METRICS`, `RTA_ENCAP`, `RTA_MULTIPATH`).
  - Pre-validates `RTM_SETLINK` and `RTM_NEWLINK` attributes atomically under `linkMu` before mutating links, calling `ChangeRegisteredLink`, or bringing interfaces up, cleaning up NICs cleanly on failure.

### Cgroup v2 Memory, CPU, and Cpuset Controls

- **Cgroup v2 control files and `parseMemoryLimit` hardening (`pkg/sentry/fsimpl/cgroup2fs`, `docs/`)** (#329, #330):
  - Adds non-root `memory.min`, `memory.low`, `memory.swap.max`, `memory.swap.high`, `memory.swap.current`, `memory.swap.peak`, `memory.swap.events`, non-hierarchical `memory.events.local`, `cpu.max.burst` (validated against `cpu.max`), `cpu.idle`, and root plus non-root `cpuset.cpus.effective` and `cpuset.mems.effective` via Tier 2 `xplatInterfaceFiles` with full `stateify` save/restore support.
  - Fixes `parseMemoryLimit` to reject signed values and clamp decimal, shift, and near-`MaxInt64` overflows uniformly to `"max"`, matching Linux `page_counter_memparse`.
  - Updates `docs/compatibility.md` and `docs/recipes/docker-engine.md`, and adds real guest `hvf` E2E probes in `internal/acceptprog/parityprobe/k3s_parity.go`.

## [v0.30.10042026113000] - 2026-12-03

This release fixes Linux host-lockdown `SIGSYS` termination during post-lockdown reaping and forced teardown of pre-lockdown helper processes, preserving guest exit codes for `--unix-forward` runs and extension helpers.

### Linux Host Lockdown and Unix Forwarding

- **Pre-lockdown helper reaping and forced-kill seccomp rules (`pkg/gvx`, `pkg/rungvx`, `e2e`)** (#322, #325):
  - Adds narrow Tier 1 seccomp rules (`helperChildSeccompRules` in `pkg/gvx/syscallfilter_linux.go`) when `Config.UnixForwards` or live extension `HelperProcess` workers are configured, allowing Go's `waitid(P_PIDFD, fd, ..., WEXITED)`, fallback `waitid(P_PID, pid, ..., WEXITED|WNOWAIT, 0)` plus positive-PID `wait4`, `pidfd_send_signal(fd, SIGKILL, 0, 0)`, and live-PID pinned `kill(pid, SIGKILL)` for extension helpers while keeping `pidfd_open` and `clone(CLONE_PIDFD)` blocked.
  - Prevents `rungvx run --unix-forward` and `rungvx restore --unix-forward` from exiting with `SIGSYS` (exit code `159`) when reaping or force-killing the pre-lockdown helper child after guest exit.
  - Leaves `cmd.Stderr` nil in `startBootUnixForwardHelper` (`pkg/rungvx/unix_forward.go`) so `os/exec` routes child stderr directly to `os.DevNull` without an extra pipe and copy goroutine.
  - Adds unit tests for helper seccomp rules, real Linux seccomp subprocess regression tests (`pkg/gvx/helper_lockdown_linux_test.go`), and end-to-end exit-code and stop-teardown checks (`e2e/unix_forward_e2e_test.go`, `e2e/control_e2e_test.go`).

## [v0.30.10032026113000] - 2026-12-03

This release syncs `gvx` to upstream gVisor `release-20261130.0` (`849d8c12510f`, tag commit `9ad4efe6c12e`) and updates the macOS GPU renderer `mesa-source` Homebrew toolchain pins to LLVM `23.1.7`. It supersedes tag `v0.30.10022026113000`, whose `gpu-renderer` release build failed before publication due to the upstream Homebrew LLVM bump.

### Upstream Sync and Runtime Improvements

- **gVisor `release-20261130.0` sync (`UPSTREAM_COMMIT`, `pkg/sentry/`, `pkg/tcpip/`)** (#323):
  - Advances the tracked upstream gVisor `go` branch from `32782732de2d` (`release-20261123.2`) to `849d8c12510f` (`release-20261130.0`), updating overlay `noxattr` and `noxattrInconclusive` rename handling, `pgalloc.MemoryFileOpts.DisableSeekData`, netstack `MinimumPacketSize` cleanup and ephemeral port checks, and `urpc` peer PID validation.
  - Refreshes `tools/upstream/sync_manifest.json` and regenerates `pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt` and `pkg/sentry/fsimpl/overlay/overlay_state_autogen.go`.
- **Linux `systrap` seccomp listener ownership and sysmsg stack budget (`pkg/sentry/platform/systrap`, `docs/architecture.md`)** (#323):
  - Adopts upstream `seccompNotifyFDs` ownership tracking (`ownSeccompNotifyFD`, `closeSeccompNotifyFD`) and closes listener FDs when idle stubs are destroyed in `freeSyscallThread`.
  - Preserves `installSeccompNotifyIfFree` `EBUSY` fallback to the futex loop and adds `canCreateSysmsgThread` to combine upstream `numSysmsgStacksOutOfUse` with local `sysmsgThreadLimit`.
  - Propagates `initSysmsgThread` `stackMayBeMapped` state through `runSysmsgThreadInit` so failed thread initialization never returns an in-use stack ID to `sysmsgStackPool`.
  - Documents `seccompNotifyFDs` and `seccompNotifyBusy` in `docs/architecture.md` Section 3.12 and adds regression tests across `overlay`, `pgalloc`, `pkg/gvx`, and `systrap`.

### macOS GPU Renderer Packaging

- **Homebrew `mesa-source` toolchain pins (`ext/workers/gpu-renderer/third_party.lock`)** (#324):
  - Updates `TOOLCHAIN.llvm.version` (`23.1.6` to `23.1.7`), `TOOLCHAIN.libclc.version` (`23.1.6` to `23.1.7`), and `TOOLCHAIN.spirv-llvm-translator.version` (`23.1.3` to `23.1.4`) to match current `macos-26` Homebrew formulas, verified with `--driver-source mesa-source`, `--selftest` (`venus` and `virgl`), and Gate G1 (`TestE2EGateGPUVulkan`).

## [v0.30.10022026113000] - 2026-12-03

Superseded before release publication by `v0.30.10032026113000`. This tag syncs `gvx` to upstream gVisor `release-20261130.0` (`849d8c12510f`, tag commit `9ad4efe6c12e`). It brings overlay `noxattr` probing fixes, `pgalloc` `DisableSeekData` support, Linux `systrap` seccomp listener ownership and `PTRACE_O_TRACEFORK` stub creation, and netstack ephemeral port hardening.

### Upstream Sync and Runtime Improvements

- **gVisor `release-20261130.0` sync (`UPSTREAM_COMMIT`, `pkg/sentry/`, `pkg/tcpip/`)** (#323):
  - Advances the tracked upstream gVisor `go` branch from `32782732de2d` (`release-20261123.2`) to `849d8c12510f` (`release-20261130.0`), updating overlay `noxattr` and `noxattrInconclusive` rename handling, `pgalloc.MemoryFileOpts.DisableSeekData`, netstack `MinimumPacketSize` cleanup and ephemeral port checks, and `urpc` peer PID validation.
  - Refreshes `tools/upstream/sync_manifest.json` and regenerates `pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt` and `pkg/sentry/fsimpl/overlay/overlay_state_autogen.go`.
- **Linux `systrap` seccomp listener ownership and sysmsg stack budget (`pkg/sentry/platform/systrap`, `docs/architecture.md`)** (#323):
  - Adopts upstream `seccompNotifyFDs` ownership tracking (`ownSeccompNotifyFD`, `closeSeccompNotifyFD`) and closes listener FDs when idle stubs are destroyed in `freeSyscallThread`.
  - Preserves `installSeccompNotifyIfFree` `EBUSY` fallback to the futex loop and adds `canCreateSysmsgThread` to combine upstream `numSysmsgStacksOutOfUse` with local `sysmsgThreadLimit`.
  - Propagates `initSysmsgThread` `stackMayBeMapped` state through `runSysmsgThreadInit` so failed thread initialization never returns an in-use stack ID to `sysmsgStackPool`.
  - Documents `seccompNotifyFDs` and `seccompNotifyBusy` in `docs/architecture.md` Section 3.12 and adds regression tests across `overlay`, `pgalloc`, `pkg/gvx`, and `systrap`.

## [v0.30.10012026112302] - 2026-11-29

This release syncs `gvx` to upstream gVisor `release-20261123.2` (`32782732de2d`, tag commit `de7dc4736c29`), bringing upstream VFS Landlock foundations, `SIOCSIFFLAGS` support, `systrap` seccomp notify hardening, and custom `gvx` VFS and netstack seam adaptations.

### Upstream Sync and VFS Landlock Support

- **gVisor `release-20261123.2` sync (`UPSTREAM_COMMIT`, `pkg/sentry/`, `pkg/tcpip/`)** (#321):
  - Updates the tracked upstream gVisor `go` branch from `83df8eae069e` (`release-20261123.0`) to `32782732de2d` (`release-20261123.2`), adding upstream VFS Landlock ABI v1 scaffolding, `SIOCSIFFLAGS` ioctl support, `systrap` seccomp listener verification (`SECCOMP_IOCTL_NOTIF_SEND`), and `testing/synctest`-compatible wait reasons.
  - Refreshes `tools/upstream/sync_manifest.json`, protects `pkg/sentry/fsimpl/rpcfs/**` in `tools/upstream/file_mask.txt`, and regenerates `pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`.
- **Custom VFS Landlock parity (`pkg/sentry/fsimpl/hostfs`, `pkg/sentry/fsimpl/ext4lite`, `pkg/sentry/fsimpl/rpcfs`, `pkg/sentry/fsimpl/overlay`, `pkg/gvx`)** (#321):
  - Implements `DentryImpl.LandlockSlot` and `FilesystemImpl.WalkAncestors` (under `ancestryMu.RLock`) on `hostfs`, `ext4lite`, and `rpcfs`.
  - Recognizes `ext4` (`ext4lite`) and `hostfs` in `overlay.layerIdentifiesFilesByInode` so hard links on custom overlay upper layers share one Landlock object.
  - Marks the disconnected stdio device mount `Internal: true` in `pkg/gvx/stdio_device.go` and verifies `tmpfs`, `hostfs`, `ext4lite`, `rpcfs`, and `overlay` Landlock parity.

### Linux Seccomp and Netstack Compatibility

- **Linux `hostfs` `utimensat` seccomp rule (`pkg/gvx/syscallfilter_linux.go`)** (#321):
  - Allows named `utimensat(AT_SYMLINK_NOFOLLOW)` relative to non-negative host directory descriptors under `hostDirs` after upstream narrowed `runsc` `hostFilesystemFilters` to `procSelfFD`.
- **Netlink `IFLA_OPERSTATE` and `LinkKind.Flags` parity (`pkg/sentry/socket/netlink/route`, `pkg/sentry/socket/netstack`)** (#321):
  - Aligns `writeLinkInfoWithStack` fallback `IFLA_OPERSTATE` with upstream `IFF_RUNNING` semantics.
  - Passes `linuxFlags(nicInfo)` into `combineLinkFlags` so `LinkKind.Flags` such as `IFF_NOARP` on WireGuard interfaces round-trip across `SIOCSIFFLAGS` and `RTM_SETLINK`.

## [v0.30.10002026112300] - 2026-11-29

This release adds host-to-guest Unix socket forwarding and updates the Docker Engine recipe to forward `/var/run/docker.sock` directly without plaintext TCP `2375`. It also fixes propagated-mount `EBUSY` failures in Sentry `UmountAt`, prevents `SIGSYS` on locked-down Unix socket teardown, and improves Linux host diagnostics.

### Networking and Host-to-Guest Unix Socket Forwarding

- **Host-to-guest Unix stream socket forwarding (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `docs/`)** (#314, #318, #320):
  - Adds `-p unix:HOST_SOCK:unix:GUEST_SOCK` and `-p [IP:]HOST_PORT:unix:GUEST_SOCK` forwarding across all network modes (`nat`, `none`, `wg`, `link`), dialing guest listeners through `VFS.BoundEndpointAt` with symlink traversal.
  - Updates `docs/recipes/docker-engine.md` to run `docker:dind dockerd` over `-p unix:~/.gvx/docker.sock:unix:/var/run/docker.sock`, removing guest plaintext TCP `2375` listeners and Docker 29+ deprecation notices.
  - Preserves host lockdown and checkpoint invariants with Linux seccomp rules for non-NAT stream forwards, pre-captured in-memory path resolution for `port rm`, lock-free `PortForwarder.Close()` teardown, and checkpoint draining of open dialed Unix connections.
- **Locked-down host Unix socket teardown (`pkg/netbackend`, `pkg/gvx`)** (#312, #315, #316):
  - Sets `SetUnlinkOnClose(false)` on pre-bound host Unix port-forward listeners so closing them under Linux `HostFSNone` seccomp does not trigger `SIGSYS` via `unlinkat` during `SIGTERM` shutdown.
  - Removes newly created socket files if `os.Chmod` fails before lockdown, and adds a Linux seccomp teardown regression test.

### Sentry VFS and Docker Engine Startup

- **Propagated mount busy-reference check in `UmountAt` (`pkg/sentry/vfs`, `docs/recipes/docker-engine.md`)** (#314, #319):
  - Passes caller reference count `1` for the target mount and `0` for propagated peer and follower mounts in `arePropMountsBusy`.
  - Eliminates BuildKit `userxattr-check` `overlayfs` unmount `EBUSY` retries (~5 s startup delay) and dangling mounts in `docker:dind`.

### Host Diagnostics and Documentation

- **Landlock workaround hint and Linux `PlatformAuto` selection (`pkg/gvx`, `pkg/hostlockdown`, `docs/recipes/docker-engine.md`)** (#313, #316, #317):
  - Appends a workaround hint (named `ext4lite` volume or `-lockdown=false`) when Linux host mounts fail due to missing Landlock LSM while preserving `ErrUnsupported` wrapping.
  - Selects `systrap` directly for `PlatformAuto` on Linux and Android without emitting a misleading missing-hypervisor warning.
  - Documents standalone static `docker` CLI `buildx` plugin setup in `docs/recipes/docker-engine.md`.

## [v0.29.10002026112300] - 2026-11-28

This release moves Windows default named volumes out of the layer cache and hardens unwritable-`HOME` cache paths. It also switches ARM64 EL0 ID register emulation to Linux-aligned allowlists and adds Linux `systrap` AppArmor diagnostics.

### Storage and Host Directories

- **Windows default named volumes outside cache (`pkg/gvx`, `docs/cli.md`)** (#305):
  - Moves Windows default named volumes from `%LOCALAPPDATA%\gvx\cache\volumes` to `%LOCALAPPDATA%\gvx\volumes`. This keeps persistent volumes safe from cache cleanups, backup exclusions, and `%APPDATA%` roaming profiles.
  - Migrates legacy `%LOCALAPPDATA%\gvx\cache\volumes` on first default use and stages an unprivileged NTFS directory junction via `MoveFileEx` for older releases, falling back to `os.Symlink` for UNC targets.
- **Unwritable-`HOME` and read-only cache hardening (`pkg/gvx`, `pkg/rungvx`)** (#297, #302):
  - Skips creating the default host layer cache in `loadCachedReference` when `OCICacheDir` is set and the default cache is absent or unreadable.
  - Aligns `ephemeralVolumeRoot` precedence with `volumeRoot` (`VolumeDir`, `OCICacheDir`, `GVX_VOLUME_DIR`, platform default) and stores ephemeral images under `<VolumeDir>/.ephemeral-volumes`.
  - Adds `openExisting` and `openExistingPullCache` so `rungvx images`, `inspect`, `rmi`, `tag`, `save`, and `push` do not create an empty cache directory when absent.
- **Android named control socket fallback (`pkg/gvx/control`, `docs/components/android.md`)** (#305):
  - Resolves Android named control sockets under explicit `TMPDIR` (within `sockaddr_un.sun_path` limits), `os.UserCacheDir()`, or uid-scoped `os.TempDir()` (`/data/local/tmp`) instead of non-existent `/tmp`.

### ARM64 Hypervisor Emulation

- **Allowlist sanitization and RAZ emulation for EL0 ARM64 ID registers (`pkg/sentry/platform/hvcommon`, `pkg/sentry/platform/hvf`, `pkg/cpuid`)** (#298, #303):
  - Replaces partial ID register hide masks with Linux `FTR_VISIBLE` allowlist masks and safe values (including hiding `ID_AA64MMFR0_EL1.ASIDBits`). This prevents nested `linux/arm64` `rungvx` and `runsc` `SIGILL` faults on Apple M4 Pro.
  - Emulates `MPIDR_EL1`, `ID_AA64DFR0_EL1`, and read-as-zero for untracked `Op0=3, Op1=0, CRn=0, CRm=2..7` ID registers while keeping `SIGILL` for `TCR_EL1` and writes.
  - Adds a live `hvf` guest test verifying real EL0 `MRS` reads against all 31 `cpuid.HostFeatureSet()` `AT_HWCAP` and `AT_HWCAP2` features.

### Linux Container Diagnostics and Documentation

- **Stacked AppArmor and Yama `ptrace_scope` hints (`pkg/gvx`, `docs/troubleshooting.md`)** (#299, #304):
  - Reads `/proc/self/attr/apparmor/current` and `/proc/sys/kernel/yama/ptrace_scope` before lockdown when Linux `systrap` fails. Surfaces actionable hints in backend errors and `SystemInfo.BackendWarnings`.
  - Documents stacked AppArmor profiles (`cri-containerd.apparmor.d//&unconfined` under `kernel.apparmor_restrict_unprivileged_unconfined=1`), runtime upgrades (`containerd/containerd#14487` and `moby/profiles`), `yama.ptrace_scope`, and temporary `Unconfined` container settings.

## [v0.28.10002026112300] - 2026-11-27

This release adds a prebuilt `darwin/arm64-ext` archive shipping `rungvx` with compiled `ext/` extensions (including macOS GPU support for `-gpu=venus` and `-gpu=virgl`), extends deterministic `slimlink` dead-method elimination checks to `ext/cmd/rungvx`, and adds troubleshooting links to standalone recovery Gists and community Q&A discussions.

### Packaging and Release Pipeline

- **Prebuilt `darwin/arm64-ext` release archive (`.github/workflows/release.yml`, `README.md`, `docs/cli.md`, `AGENTS.md`)**:
  - Adds `rungvx-<tag>-darwin-arm64-ext.tar.gz` built from `./ext/cmd/rungvx` with `CGO_ENABLED=0`, `GOARM64=v8.4`, `-tags ext_all`, `scripts/slim-build.sh`, and the `com.apple.security.hypervisor` entitlement.
  - Preserves the single `rungvx` binary name inside the archive and verifies `build options: cgo=0 tags=ext_all extensions=gpu` and `extension gpu: modes=venus,virgl` on the macOS release runner.
  - Pairs the archive with the existing `gvx-gpu-renderer-<tag>-darwin-arm64.tar.gz` bundle under `SHA256SUMS` and SLSA v1 Sigstore provenance attestations while keeping core `rungvx` release archives free of extensions (`extensions=none`).
  - Publishes matching `ext/<tag>` tags alongside `<tag>` so `go version -m` and `rungvx version` record `<tag>` cleanly for `z.gfire.dev/gvx/ext` builds.
- **Extension `slimlink` reproducibility and `<ReflectMethod>` CI gate (`.github/workflows/ext.yml`)**:
  - Verifies deterministic SHA-256 parity across repeated `scripts/slim-build.sh` runs of `./ext/cmd/rungvx` (`-tags ext_all`) and enforces zero `<ReflectMethod>` symbols via `-ldflags=-dumpdep`.

### Documentation

- **Troubleshooting recovery scripts and Q&A references (`docs/troubleshooting.md`, `docs/recipes/docker-engine.md`, `docs/recipes/kubernetes.md`)**:
  - Links runnable standalone recovery Gists for rootless Docker, nested `docker:dind` inside gVisor, `ext4lite` RL episode resets, `k3s`, and embedded Go sandboxes alongside GitHub Discussions Q&A.

## [v0.27.10012026112300] - 2026-11-27

This release fixes checkpoint and control-plane concurrency races, hardens island-slot allocation in Windows `systrap`, and eliminates flaky tests across the suite.

### Reliability and Runtime Fixes

- **Stdio quiesce barrier across checkpoints and serialized kernel startup state (`pkg/gvx`)** (#283):
  - Quiesces host `stdinPump` and `ttyState` readers (including `SIGWINCH` resize handlers) before `Kernel.SaveTo` in `Checkpoint` and `CheckpointStream`, avoiding concurrent `waiter.Queue` mutations during state serialization.
  - Moves `ttyState` echo writes outside `deliveryMu`, drains `deliveryMu` in `stop()`, cancels `exec` helpers before deleting sessions, and notifies restored `stdin` readers cleanly.
  - Serializes `Sandbox.kernelStartDone` and `Sandbox.kernelExited` so `sandboxStateString` reports `"starting"`, `"running"`, and `"exited"` accurately across startup and teardown.
- **Windows `systrap` island-slot scrubbing and retry budget (`pkg/sentry/platform/systrap`)** (#284):
  - Makes `slotSeamSafe` a pure predicate and makes `installSlot` the sole owner of scrubbing seam-rejected slot buffers before advancing.
  - Raises `maxInstallSlotAttempts` from 20 to 30 so trampolines tolerate up to two quarantined islands under adversarial page layouts.

### Test Stability

- **Deterministic synchronization and port isolation across test suites (`internal/testelf`, `pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `pkg/rungvx`, `pkg/netbackend`, `e2e`)** (#285):
  - Updates `BuildGuestHTTPServerELF64At` on `arm64` and `amd64` to call `SYS_shutdown(SHUT_WR)` and drain peer reads before closing sockets, avoiding response truncation during teardown.
  - Probes `hostfs` capabilities once in `TestOpenMakesNoHostCallForEachRecord`, binds ephemeral `:0` host ports in dynamic-port tests, and retries bind collisions in auto-publish tests.
  - Guards `net.Pipe` stdin writes with deadlines, drains volume CLI sandboxes before `TempDir` removal, and replaces fixed `50ms` sleeps with causal barriers.

## [v0.27.10002026112300] - 2026-11-27

This release lowers `rungvx` binary sizes across all targets while keeping standard Go stack traces and runtime metadata. It gates `nvproxy` behind a build tag, removes reflection method lookups in `pkg/state` and `pkg/rungvx`, and enables linker dead-method elimination.

### Packaging and Binary Size

- **DCE-only overlay Go linker for release builds (`tools/slimlink`, `scripts/slim-build.sh`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`)** (#282):
  - Adds `tools/slimlink`, which patches `cmd/link/internal/ld/deadcode.go` via `-overlay` so Go 1.27's `reflect.Type.Methods` iterator does not pin every exported method.
  - Preserves standard `pclntab`, stack traces, `runtime.Caller`, garbage-collection maps, and `pprof` metadata in production binaries.
  - Builds desktop, server, and Android `rungvx` archives through `scripts/slim-build.sh`, lowering compressed release archive sizes by 13% to 14%.
  - Verifies zero `<ReflectMethod>` symbols in `cmd/rungvx` during CI audits and confirms reproducible `scripts/slim-build.sh` builds inside `gvx`.
- **Opt-in `nvproxy` build tag across all platforms (`pkg/sentry/fsimpl/proc`, `pkg/sentry/devices/nvproxy`, `runsc/boot/filter/config`)** (#279):
  - Excludes proxy code for NVIDIA GPU ioctls from default builds on all platforms; pass `-tags nvproxy` on Linux to include it.
  - Fails fast when `opt.NVProxy` is enabled in a build compiled without `-tags nvproxy`.
- **Zero-`MethodByName` `--format` template evaluator (`pkg/rungvx`)** (#281):
  - Replaces `text/template` execution in `pkg/rungvx` with `template_eval.go`, a parser-backed evaluator that omits `reflect.Value.MethodByName` and `reflect.Value.Method`.
  - Preserves Go template actions, pipelines, builtins, channel iteration, and `--format` output parity, verified by differential unit and fuzz tests against `text/template`.
- **Method-reflection-free type hashing (`pkg/state`)** (#280):
  - Updates `hashTypeSig` in `pkg/state` to hash type signatures without calling `reflect.Type.Method`, unblocking linker dead-method elimination across `pkg/state` callers.

## [v0.26.10002026112300] - 2026-11-26

This release adds opt-in contained host symbolic links for `hostfs` bind mounts, enforces symlink containment across mutating directory and link operations, and adds APIs to inspect virtual symbolic links.

### Features

- **Opt-in contained host symbolic links for `hostfs` (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `pkg/rungvx`)** (#267, #278):
  - Adds `hostfs.SymlinkMode` (`SymlinkVirtual` default, `SymlinkContained` opt-in), `OpenOptions.SymlinkMode`, `Config.WorkspaceSymlinkMode`, `Mount.SymlinkMode`, and `--mount ...,symlinks=virtual|contained`.
  - Materializes eligible contained relative guest symbolic links on Linux and macOS via `symlinkat(2)` on verified parent directory handles; falls back transparently to `.gvx_meta` for non-eligible targets and on Windows.
  - Persists optional `UID`, `GID`, and extended attributes for native host symbolic links in identity-keyed `.gvx_meta` records while reading target strings from the host OS.
  - Adds `Workspace.VirtualSymlinks()` and `hostfs.VirtualSymlinksAt(metaPath, workspaceDir)` to list guest symbolic links stored in `.gvx_meta`.

### Reliability and Containment

- **Serialized containment enforcement across `rename`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`, and `link` (`pkg/sentry/fsimpl/hostfs`)** (#278):
  - Serializes non-virtual host mutations under `.gvx_meta.lock` with fresh parent pin verification and live entry checks while preserving same-parent O(1) syscall budgets.
  - Durably demotes visible host symbolic links to `.gvx_meta` before unlinking when a move or exchange would break containment, keeping open `O_PATH` descriptors and VFS dentries live.
  - Rejects directory moves and exchanges with `EACCES` when hidden or shadowed subtrees contain unsafe host symbolic links.

## [v0.25.10002026112300] - 2026-11-26

This release adds embedder-supplied L3 packet links, external `hostfs` metadata directories, image label metadata, and persistent EROFS layer verification caching. It also fixes a memory-manager closure escape under `-race` and a Windows `systrap` poisoned-island stall.

### Features

- **Image labels and config digest on resolved OCI images (`pkg/oci`, `pkg/gvx`)** (#265, #270):
  - Exposes `Labels` on `oci.RuntimeConfig` and `ConfigDigest` on `oci.ResolvedImage` across registry pulls, cache loads, OCI layouts, and Docker archives.
  - Keeps `ConfigDigest` empty and `Labels` nil for plain rootfs tarballs, unifying cached loads through `finishImage`.
- **External metadata directories for `hostfs` workspaces (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`)** (#266, #271):
  - Adds `OpenOptions.MetaDir`, `OpenWorkspaceWithOptions`, `Workspace.MetaDir`, `ReadMetaAt`, `Mount.MetaDir`, and `Config.WorkspaceMetaDir` to relocate `.gvx_meta` journals and locks outside workspaces.
  - Isolates journal operations on a dedicated pinned directory handle, enforces physical and lexical disjointness checks, and authorizes external directories under `hostlockdown`.
- **Embedder-supplied L3 packet stream networking (`pkg/netbackend`, `pkg/gvx`, `pkg/hostlockdown`)** (#269, #272):
  - Adds `NetModeLink` (`"link"`), `Config.LinkConn`, `Config.LinkMTU`, `netbackend.PacketLink`, and the `net.link.queue_length` tunable for length-prefixed L3 IPv4 and IPv6 streams.
  - Validates stream sockets on Unix and Windows, keeps outbound host networking disabled under `hostlockdown`, and preserves `Eth0Config` across checkpoint and restore.

### Performance

- **Persistent EROFS layer verification cache and shared `LayerCache` (`pkg/oci`, `pkg/gvx`)** (#268, #273):
  - Stores platform file identity in sibling `.erofs.id` sidecars while keeping `.sum` integrity files compatible with `v0.24` binaries, skipping redundant layer re-hashing across starts.
  - Adds `AlwaysVerify`, `Limits`, and `DNSServers` to `oci.CacheOptions`, plus `gvx.NewLayerCacheWithOptions` and `Config.LayerCache` for shared caches across `New` and `Restore`.

### Reliability and Bug Fixes

- **Non-escaping `MemoryManager` internal-mapping callbacks (`pkg/sentry/mm`)** (#274):
  - Replaces `hostWriteWrap` and `hostWriteWrapVec` with direct `noteHostWrite` and `noteHostWriteVec` calls inside `withInternalMappings` and `withVecInternalMappings`.
  - Prevents `-race` instrumentation from escaping callbacks holding `gohacks.Noescape` stack slices to the heap across goroutine stack growth on Linux and Windows.
- **Windows `systrap` poisoned jump-offset islands (`pkg/sentry/platform/systrap`)** (#275):
  - Rejects `windows/amd64` trampoline island candidates whose forward or reverse `rel32` upper 16 bits form raw kernel-exit byte pairs (`0F 05`, `CD 2E`, or `0F 34`).
  - Filters poisoned existing islands in `allocNearLocked` and excludes repeatedly rejected islands in `installSlot` so quarantine reclaim and new island allocation do not stall.
- **Checkpoint, extension, and CLI test hardening (`pkg/gvx`, `pkg/rungvx`)** (#276):
  - Raises Windows `-race` timeout budgets, replaces unsynchronized `bytes.Buffer` streams with `syncBuffer`, guarantees sandbox teardown on early failure, and reports guest exit codes and `stderr`.

## [v0.24.10012026112300] - 2026-11-25

This release adds Tier 2 allocation statistics and releaser synchronization helpers to `pgalloc`. It also fixes external `shmem` scan interference in the Linux `systrap` idle-stub leak test.

### Testing and Memory Accounting

- **Deterministic `pgalloc` releaser status and `systrap` leak verification (`pkg/sentry/pgalloc`, `pkg/sentry/platform/systrap`)** (#263, #264):
  - Adds `MemoryFile.AllocationStats()`, `MemoryFile.WaitReleaserIdle(ctx)`, and `ErrMemoryFileDestroyed` in `pkg/sentry/pgalloc/usage_stats_xplat.go` to query logical allocations and wait for releaser quiescence.
  - Updates `TestDestroyingEveryReleasedStubLeaksNothing` to wait for releaser quiescence, assert exact allocated bytes and file size, and check `SEEK_DATA`/`SEEK_HOLE` residency on owned stub ranges.
  - Accounts for shared host pages on 16 KiB Linux kernels and isolates leak checks from external scanners that read-fault free `memfd` offsets.

## [v0.24.10002026112300] - 2026-11-25

This release moves default named volumes out of host cache directories into user data directories with automatic legacy migration. It also adds `-volume-dir` and `GVX_VOLUME_DIR` controls across the CLI and Go SDK, and resolves relative guest executables against the working directory.

### Storage and Volume Management

- **Named volume storage outside cache directories (`pkg/gvx`, `pkg/rungvx`, `docs/cli.md`)** (#261):
  - Moves default named volume storage to `~/Library/Application Support/gvx/volumes` on macOS and `$XDG_DATA_HOME/gvx/volumes` or `~/.local/share/gvx/volumes` on Linux and Android. This protects persistent volumes from host cache purges; Windows keeps `%LOCALAPPDATA%\gvx\cache\volumes`.
  - Migrates any legacy cache-adjacent `volumes` directory on first default use and leaves a symbolic link at the legacy path for older binaries. Configuration normalization and restore pre-flight checks stay read-only.
  - Adds `Config.VolumeDir`, `VolumeDirEnv` (`GVX_VOLUME_DIR`), `gvx.VolumeStore`, and `gvx.SystemInfoOptions` / `ProbeSystemInfoWithOptions` in `pkg/gvx`.
  - Adds `-volume-dir` to `rungvx run`, `restore`, `volume`, `info`, `system`, `mount add`, and shell completions. Precedence is `-volume-dir`, then `-cache-dir` (`<dir>/volumes`), then `GVX_VOLUME_DIR`, then the platform default.

### Runtime and Guest Execution

- **Working-directory resolution for relative executables (`pkg/gvx`)** (#262):
  - Resolves relative guest executables (`./app`, `bin/run`) and relative or empty `PATH` entries through VFS from the active working directory instead of `/`. Honors `-w`, image `WORKDIR`, and `control.ExecRequest.WorkDir`.
  - Preserves symlink names (`AT_EXECFN`, shebang `$0`, task `comm`), rejects non-directory working directories and deleted targets, and normalizes relative initial working directories.

## [v0.23.10022026112300] - 2026-11-25

This release reduces the Tier 3 upstream diff footprint from 4.25% to 4.01% by moving six upstream seams into Tier 2 siblings with unchanged runtime behavior, adds automated VFS security parity guards across custom filesystems, shards CI jobs for faster feedback, removes a stray tracked root binary, and streamlines user-facing documentation.

### Internal Architecture and Upstream Isolation

- **Tier 3 diff reduction (`pkg/tcpip`, `pkg/tcpip/transport/tcp`, `pkg/tcpip/network/ipv4`, `pkg/sentry/socket/netfilter`)**:
  - Moves the high-resolution Windows host clock into Tier 2 `hostClock` (`pkg/tcpip/stdclock_xplat.go`), restoring `pkg/tcpip/stdclock.go` and `pkg/tcpip/stdclock_state.go` to pristine upstream while preserving cross-OS checkpoint and restore compatibility.
  - Moves TCP keepalive defaults and per-NIC IPv4 `route_localnet` state into per-stack extension state (`pkg/tcpip/stack/ext_state_xplat.go`), restoring `pkg/tcpip/transport/tcp/tcp_state_autogen.go` and `pkg/tcpip/network/ipv4/ipv4_state_autogen.go` to pristine upstream and clearing `route_localnet` on NIC recreation and `ResetConfig`.
  - Replaces `JumpTarget.Goto` with Tier 2 `GotoTarget` (`pkg/sentry/socket/netfilter/goto_xplat.go`), restoring `pkg/sentry/socket/netfilter/targets.go` and `pkg/sentry/socket/netfilter/netfilter_state_autogen.go` to pristine upstream.
- **VFS security parity guards (`pkg/sentry/fsimpl/fsutilx`, `pkg/sentry/fsimpl/erofs`, `pkg/gvx`, `tools/upstream`)**:
  - Adds a reflection test over 18 exported `pkg/sentry/vfs` option structs (`vfs_parity_test.go`), shares `fsutilx.FinishGetXattr` from `erofs/xattr_xplat.go`, adds a `tmpfs`-oracle security conformance matrix across `hostfs` and `ext4lite`, and reports changed `vfs`, `auth`, `tmpfs`, and `memxattr` files during `tools/upstream -mode=sync`.

### CI, Packaging, and Documentation

- **Sharded CI pipeline (`.github/workflows/ci.yml`, `scripts/check-ci-owned.sh`)**: Splits the monolithic build, vet, and analyzer job into parallel per-target shards, shards Linux, macOS, and Windows test jobs into disjoint `OWNED_STORAGE`, `OWNED_RUNTIME`, and `OWNED_CORE` groups, and eliminates duplicate non-race runs on `windows/arm64`.
- **Repository hygiene and documentation (`README.md`, `docs/`, `.gitignore`)**: Removes the accidentally tracked root `licenses` binary, ignores `/licenses` and `/licenses.exe`, trims redundant horizontal rules across user guides, and links the community GVX Desktop app under `Install` in `README.md`.

## [v0.23.10012026112300] - 2026-11-25

This release syncs the embedded gVisor Sentry kernel and netstack to upstream `release-20261123.0` (`83df8eae069e`) and aligns `hostfs`, `ext4lite`, and `erofs` extended attribute capability reads with upstream user-namespace security rules.

### Upstream Sync

- **gVisor `release-20261123.0` (`UPSTREAM_COMMIT`, `tools/upstream/sync_manifest.json`, `pkg/gvx`, `pkg/sentry`, `pkg/tcpip`)**:
  - Advances `UPSTREAM_COMMIT` from `83282de1f21f` (`release-20261116.0`) to `83df8eae069e` (`release-20261123.0`, release tag commit `6abe42f82cb9`) and refreshes `pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`.
  - Brings in EROFS tail-packed inline data mapping (gVisor #17772) with block I/O accounting preserved, overlay stacking depth limit of two and hidden `trusted.*` xattrs for unprivileged callers (gVisor #17440), unconditional NUMA `sysfs` topology (gVisor #15766), TCP Delayed ACKs (gVisor #17082), `seccomp` filter cache reuse (gVisor #17852), and `epoll_ctl` `EPOLLEXCLUSIVE` validation (gVisor #16222).
  - Updates `pkg/gvx` Linux seccomp callers from `config.Options.HostFilesystem` to `config.Options.HostFS` (`HostFSNone` and `HostFSReadWrite`, gVisor #17737).

### Security

- **Raw v3 file capability reads during `execve` (`pkg/sentry/fsimpl/fsutilx`, `pkg/sentry/fsimpl/erofs`)**:
  - Honors `vfs.GetXattrOptions.RawCapability` (gVisor #17771) in `fsutilx.FinishGetXattr` (used by `hostfs` and `ext4lite`) and `erofs` `getXattr`, skipping user-namespace `RootID` translation during `GetFilePrivileges` lookups to match `memxattr`.

## [v0.23.10002026111600] - 2026-11-25

This release renames the CLI binary and build artifacts from `rungv` to `rungvx`, extends `rungvx version` with nginx-style compile-time build options, adds the Sandbox Extension SPI with a nested `ext/` Go submodule and separated extension CI, ships the optional macOS GPU extension (`-tags ext_gpu`), and overhauls user-facing documentation.

### Breaking Changes

- **CLI binary, Go package, release archive, and Android library rename (`cmd/rungvx`, `pkg/rungvx`, `android/`)** (#250):
  - The standalone CLI executable is now `rungvx` (`rungvx.exe` on Windows) instead of `rungv` (`rungv.exe`).
  - The Go CLI entrypoint package moved from `./cmd/rungv` to `./cmd/rungvx`, with shared CLI internals extracted into `pkg/rungvx`.
  - Release archives use the `rungvx-<tag>-<os>-<arch>` prefix instead of `rungv-<tag>-<os>-<arch>`, and the embedded third-party license notice file moved to `pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`.
  - The Android native library inside `gvx-android.aar` (`dev.gfire.gvx.Gvx.EXECUTABLE`) is now `librungvx.so` instead of `librungv.so`. Update scripts, shell completions, containerd configs, and Android launch commands accordingly.
- **`rungvx version` output format (`pkg/rungvx`)** (#250):
  - `rungvx version` (and `rungvx --version`) now prints `rungvx <version>` on the first line and appends a fourth line: `build options: cgo=<0|1> tags=<list|none> extensions=<list|none>`.
  - `rungvx version -V` (and top-level `rungvx -V`) appends deterministic `compiler:`, `buildmode:`, `trimpath:`, `spi:`, and per-extension `extension <name>:` metadata lines. Update scripts or parsers that expect the previous three-line `rungv version` format.

### Features

- **Sandbox Extension SPI, shared-memory importer, and declarative `sysfs` topology (`pkg/gvx`, `pkg/gvx/shm`, `pkg/sentry/fsimpl/sys`)** (#250):
  - Adds `gvx.SPIVersion`, `gvx.Extension`, `gvx.BoundExtension`, `gvx.PreLockdownEnv`, `gvx.KernelEnv`, and `Config.Extensions` with process-wide lockdown grant enforcement (`ErrLockdownActive`), three-outcome teardown, `PreLockdownEnv.SpawnHelper` supervision, FD-pinned receive-only `SYS_RECVMSG` Linux seccomp rules, and `gvx-ctrl/2` `Inspect`/`Stats` extension telemetry.
  - Adds `pkg/gvx/shm` zero-copy shared-memory importer enforcing alignment, `PROT_EXEC` refusal, per-sandbox byte quotas, and reference-counted unmapping with a verified `hvf` backend.
  - Adds declarative `sysfs` topology additions (`pkg/sentry/fsimpl/sys/ext_xplat.go`) with binary PCI config space payloads, directory merge rules, collision validation in `gvx.New`, and dynamic PCI/virtio slot allocation.
- **Nested extension Go submodule (`ext/go.mod`), CLI plugin registry, and separated CI pipelines (`pkg/rungvx`, `pkg/gvx/exttest`, `ext/`, `.github/workflows/ext.yml`)** (#250):
  - Keeps root `z.gfire.dev/gvx` builds pure Go (`CGO_ENABLED=0`) with zero extension dependencies in root `go.mod`.
  - Adds `pkg/rungvx.CLIPlugin`, `MainWithPlugins`, `pkg/gvx/exttest`, and `ext/cmd/rungvx` supporting compile-time Go build tags (`-tags ext_gpu`, `-tags ext_all`) with `GVX_BUILD_TAGS` support in `scripts/repro-build.sh`.
  - Separates extension CI into path-filtered `.github/workflows/ext.yml` and adds `ext/**` to `paths-ignore` in `.github/workflows/ci.yml`.
- **Optional macOS GPU extension (`-tags ext_gpu`, `ext/extensions/gpu`, `ext/workers/gpu-renderer`)** (#252, #253, #254, #255):
  - Adds the confined C11 host renderer `gvx-gpu-renderer` (`ext/workers/gpu-renderer/`, `scripts/gpu/`) supporting `--mode=venus` (KosmicKrisp on Metal) and `--mode=virgl` (`vrend` on Apple OpenGL 4.1), with Seatbelt self-confinement and pinned third-party inputs.
  - Adds the virtio-gpu render node (`/dev/dri/renderD128`) under `ext/extensions/gpu/virtgpu`, backed by `pkg/gvx/shm.Importer` (non-executable shared-memory views) and declarative `sysfs` discovery (`sys.VirtioPCIDeviceTopology`), wired into `rungvx` (`-gpu=venus`, `-gpu=virgl`, `-gpu-renderer`, `-gpu-memory-limit`) via `gvx.Extension` and `rungvx.CLIPlugin`.
  - Adds opt-in browser SwiftShader gates (`ext/e2e/gate_browser_test.go`, `internal/acceptprog`), GPU gates (`GVX_E2E_GPU=1`), and Khronos WebGL conformance gates (`ext/e2e/`, `GVX_E2E_WEBGL_CTS=subset|full|full-deqp`).
  - Adds the `gpu-renderer` build job to `.github/workflows/ext.yml` and `.github/workflows/release.yml`, and checks renderer license manifests in `tools/licenses`.

### Documentation

- **User-facing README and guide overhaul (`README.md`, `docs/`)** (#257, #258):
  - Reorganizes `README.md` around quickstart install and first-run flows, adds [`docs/compatibility.md`](docs/compatibility.md), [`docs/troubleshooting.md`](docs/troubleshooting.md), [`docs/glossary.md`](docs/glossary.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and `docs/components/*`, and trims inline prose across subsystem docs.

## [v0.22.10002026111600] - 2026-11-24

This release adds `size` and `ephemeral` options to `--mount type=volume` for `ext4lite` volumes (#247, #256). It also aligns Windows regular file modes in `hostfs` and `rungv mount serve` with Docker Desktop (#249, #251).

### Features

- **Per-mount `size` limits and `ephemeral` scratch volumes (`pkg/sentry/fsimpl/ext4lite`, `pkg/gvx`, `cmd/rungv`)** (#247, #256):
  - `--mount type=volume` now accepts `size=SIZE` (`16m` to `64t` in `16 MiB` multiples) to cap `ext4lite` block, inode, `fallocate`, mapped write-back, and `statfs` capacity. `OpenVolume` refuses oversized host files, superblocks, and committed journal records before recovery writes.
  - `--mount type=volume` now accepts bare `ephemeral` without `src` or `readonly` to create a private scratch image in `ephemeral-volumes/` before host lockdown. Linux uses `O_TMPFILE` with a locked staging fallback, macOS uses locked create-and-unlink, and Windows uses `FILE_FLAG_DELETE_ON_CLOSE`. Named volume commands ignore `ephemeral-volumes/`, and ephemeral sandboxes reject `-checkpoint-dir`, `Checkpoint`, and `CheckpointStream` with `ErrCheckpointEphemeralVolume` (`UNSUPPORTED`).
  - Checkpoints with capped persistent `ext4lite` volumes now emit manifest version `3` with `volume_limit`, `backing_read_only`, and explicit `nat_policy_required`. `gvx.Restore` and `rungv restore` inherit omitted `size` limits from the bundle and reject detached live capped mounts before truncating output.

### Bug Fixes

- **Executable default mode for unrecorded Windows host files (`pkg/sentry/fsimpl/hostfs`, `cmd/rungv`)** (#249, #251): Unrecorded regular files on Windows `hostfs` mounts and `rungv mount serve` now report mode `0755` (`0555` when `FILE_ATTRIBUTE_READONLY` is set) instead of `0644`. Read-only single-file and directory bind mounts on Windows can now execute guest binaries directly, matching Docker Desktop while keeping `.gvx_meta` modes authoritative.

## [v0.21.10012026111600] - 2026-11-24

This release fixes a `systrap` stub initialization panic on Linux and Android hosts with 16 KB pages and kernel-sealed mappings (`EPERM` on `munmap` or `mseal`), and hardens stub region placement and `seccomp` notification probing during startup.

### Bug Fixes

- **16 KB sealed-page `systrap` stub initialization (`pkg/sentry/platform/systrap`)**:
  - `unmapSegment` now aligns recursive binary-split midpoints to `hostPageSize` instead of a fixed `4096` bytes when `SYS_MUNMAP` returns `EPERM` on sealed host regions such as `[vdso]` or `[vvar]`. On 16 KB Android devices, splitting at 4 KB boundaries produced non-page-aligned `munmap` arguments, failed with `EINVAL`, and panicked inside `openPlatform` (`gvx.New`).
  - `forkStub` now ignores `EPERM` from the early upper-address `munmap` sweep so `unmapRange` isolates sealed holes page by page.
  - `stubInit` rounds the fallback `parseMaps` start address down to a host page boundary, guards `avail > 0` before computing the randomized VA gap, and ignores `EPERM` from optional `SYS_MSEAL`.
  - `initSeccompNotify` treats `ENOSYS`, `EPERM`, and `EACCES` identically to `EINVAL` when probing `SECCOMP_GET_ACTION_AVAIL` so restricted host `seccomp` sandboxes do not panic at startup.

## [v0.21.10002026111600] - 2026-11-23

This release adds kept OCI image blobs, offline `rungv save`, and `rungv push` (#243). It also adds reverse Unix forwarding, live `hostfs` mounts, checkpoint and restore for live mounts, and cgroup v2 block I/O accounting (#232, #233, #235, #237). It includes opt-in non-loopback ports, `--auto-publish` events, host NAT firewall policies, and `rpcfs` fixes (#228, #231, #234, #236).

### Breaking Changes

- **OCI registry HTTP `User-Agent` header format (`pkg/oci`)** (#243, #246): Registry requests now send `User-Agent: gvx-oci/v1.0 (gvisor-everywhere; not-a-whale; <os>/<arch>; +https://z.gfire.dev/gvx; plz-no-429)` instead of `gvx-oci`. Update any registry proxy, firewall rule, allowlist, or log filter that matches the exact `gvx-oci` string. OAuth2 `refresh_token` requests keep `client_id=gvx-oci`.
  - `gvx-oci/v1.0`: Product name and OCI wire-client version. It stays independent of `rungv` release tags and commits to limit fingerprinting.
  - `gvisor-everywhere`: Identifies the cross-platform gVisor runtime across macOS, Windows, Linux, and Android.
  - `not-a-whale`: Signals direct OCI registry traffic without a Docker daemon, while avoiding `docker` substring matches in registry rules.
  - `<os>/<arch>`: Coarse host platform bucket (`runtime.GOOS`/`runtime.GOARCH`) with no OS version, kernel build, or Go patch number.
  - `+https://z.gfire.dev/gvx`: Project URL for registry operators reviewing traffic logs.
  - `plz-no-429`: Polite note to registry rate limiters.

### Features

- **Kept original OCI blobs, offline `rungv save`, and `rungv push` (`pkg/oci`, `pkg/gvx`, `cmd/rungv`)** (#243, #246): Opt-in `-keep-blobs` (or `GVX_KEEP_BLOBS=1`) retains verified layer blobs under `blobs/sha256/` during `pull`, `load`, and `run`. `rungv save` reads kept blobs offline first and preserves exact platform manifest digests for pulled and loaded images. `rungv push` uploads images over OCI Distribution Spec v1.1 with `HEAD` deduplication, cross-repository mounts, bearer scope upgrades, and per-request credentials. `rmi`, `image prune`, and `system df` account for and reclaim kept blobs across formats.
- **Reverse Unix socket forwarding under host lockdown (`pkg/gvx`, `pkg/gvx/control`, `cmd/rungv`)** (#233, #242): Adds `--unix-forward` on `rungv run` and `rungv restore` plus live `rungv unix-forward` (alias `uf`) over `gvx-ctrl/2`. Guests connect to a guest Unix socket that relays traffic to a host Unix socket without weakening host lockdown.
- **Checkpoint and restore with live mounts (`pkg/gvx`, `pkg/sentry/fsimpl/rpcfs`, `cmd/rungv`)** (#237, #245): Checkpoints now record runtime `tmpfs`, `ext4lite`, `hostfs`, and `rpcfs` mounts, chained read-only overlays, and lazy unmounts in the bundle manifest. `gvx.Restore` and `rungv restore` reattach backing handles and live `rpcfs` mount sessions across checkpoint and restore cycles.
- **Live `hostfs` bind attachment under host lockdown (`pkg/gvx`, `pkg/hostlockdown`, `pkg/sentry/fsimpl/hostfs`, `cmd/rungv`)** (#232, #241): Adds `--allow-bind-attach` and `rungv mount add --type bind` to attach host directories or files as `hostfs` mounts via POSIX `SCM_RIGHTS`.
- **Cgroup v2 block I/O accounting (`pkg/sentry/fsimpl/cgroupfs`, `pkg/sentry/blockdev`, `pkg/gvx`, `cmd/rungv`)** (#235, #244): Adds the Sentry cgroup v2 `io` controller (`io.stat`) with per-device byte and I/O counters for `ext4lite` volumes. Exposes live block I/O metrics in `rungv stats`.
- **Opt-in non-loopback dynamic ports and `--auto-publish` events (`pkg/gvx`, `pkg/hostlockdown`, `pkg/netbackend`, `cmd/rungv`)** (#234, #236, #240): Adds `--auto-publish-addr` and repeatable `--dynamic-ports-addr` for explicit non-loopback host IP binds under lockdown while blocking unlisted addresses. `--auto-publish` emits `port.added` and `port.removed` events on `rungv events`.
- **Host NAT firewall policy and per-sandbox bandwidth limits (`pkg/netbackend`, `pkg/gvx`, `cmd/rungv`)** (#228): Adds `--net-tx-bps` and `--net-rx-bps` on `rungv run`, `rungv restore`, and `rungv update`. Adds `--nat-policy-file` and `rungv net-policy get|replace` to install and replace JSON or YAML NAT firewall rules at runtime.

### Bug Fixes

- **`rpcfs` reads, large `readdir`, host `inotify`, and single-file serving (`pkg/sentry/fsimpl/rpcfs`, `pkg/gvx/control`, `cmd/rungv`)** (#231, #238): Fixes read stalls at EOF in `rpcfs` by returning `io.EOF` on zero-byte reads after the offset reaches file size. Paginates `readdir` responses so large directories stay within frame limits. Streams host filesystem watch events to guest `inotify` and serves single regular files with `rungv mount serve`.

## [v0.20.10012026111600] - 2026-11-23

This release enables live `SCM_RIGHTS` volume attachment and `XDG_RUNTIME_DIR` socket resolution on `GOOS=android` (#230).

### Bug Fixes

- **Android `SCM_RIGHTS` volume attachment (`pkg/gvx`, `pkg/gvx/control`)** (#230): Control servers now treat `runtime.GOOS == "android"` identically to `"linux"` for `mount.volume_attach`, `scm_rights` negotiation, and lockdown errors. Control endpoints also resolve socket directories under `XDG_RUNTIME_DIR` identically on Android.

## [v0.20.10002026111600] - 2026-11-22

This release adds the `gvx-ctrl/2` control protocol, runtime sandbox CLI commands, and the `rpcfs` virtual file system (#227). It also expands test coverage for control commands and fixes ten runtime defects (#229).

### Features

- **Multiplexed `gvx-ctrl/2` control protocol (`pkg/gvx/control`, `pkg/gvx`)** (#227): The control endpoint negotiates `gvx-ctrl/2` over Unix sockets or loopback TCP while keeping legacy `v1` compatibility. Framed streams multiplex unary calls, binary I/O channels, structured events, zstd compression, and `SCM_RIGHTS` descriptor passing. Connections enforce bearer tokens, policy profiles (`full`, `readonly`, `checkpoint-only`), method denylists, and protected owner-only token permissions on Unix and Windows.
- **Docker-style `exec`, inspection, and lifecycle commands (`cmd/rungv`, `pkg/gvx`)** (#227): `rungv exec` starts guest processes with `-i`, `-t`, `-d`, `-u`, `-w`, `-e`, `--privileged=false`, `--pid-file`, resize, and signal forwarding. New commands add `pause`, `unpause`, `status`, `stats`, `top`, `kill`, `stop`, `dmesg`, `events`, `ping`, `debug`, and streaming `checkpoint -o`.
- **Host-to-guest file transfer and live resource updates (`cmd/rungv`, `pkg/gvx`, `pkg/sentry`)** (#227): `rungv cp` and `rungv export` stream tar archives between host and guest with `-L` symlink following, `-z` compression, and `os.Root` path confinement. `rungv update` applies live memory, CPU bandwidth, `pids.max`, LAN isolation, and mutable host tunables without restarting the sandbox.
- **Dynamic ports, client tunneling, and runtime mounts (`cmd/rungv`, `pkg/gvx`, `pkg/netbackend`, `pkg/sentry/fsimpl/rpcfs`)** (#227): `rungv port` adds, replaces, lists, and removes dynamic port rules under lockdown when `--dynamic-ports` or `--auto-publish` is active. `rungv port-forward` tunnels client-side TCP traffic into the guest without binding ports inside the locked-down sandbox. `rungv mount` mounts and removes `tmpfs`, `ext4lite` volumes via `SCM_RIGHTS`, and client-served host directories over the new `rpcfs` VFS driver.

### Bug Fixes

- **Privilege dropping, log clearing, and event filtering (`pkg/gvx`)** (#229): `exec --privileged=false` passes zero `TaskCapabilities` to `auth.NewUserCredentials` so UID 0 drops `CapPrm`, `CapEff`, and `CapBnd`. `dmesg` starts initial and follow cursors from `max(FirstSeq, ClearSeq)` so `--clear` hides cleared records. `sandbox.events` applies OR across repeated keys, applies AND across distinct keys, and rejects empty keys.
- **Atomic port replacement, batch rollback, and restore workers (`pkg/netbackend`, `pkg/gvx`)** (#229): `AddDynamicRule` updates matching dynamic and auto-published bindings in place under `PortForwarder.mu` without closing live sockets. `AddDynamicRules` rolls back failed multi-spec batches in reverse order and restores replaced TCP and UDP rules without dropping sockets. `AttachRestoredStack` starts pre-existing manual TCP and UDP workers when restoring a stopped forwarder.
- **Exec limits, TTY signals, volume close, and `rpcfs` errnos (`pkg/gvx`, `pkg/gvx/control`)** (#229): `exec.start` maps `EAGAIN` from `CreateProcess` to `LIMIT_EXCEEDED`, and `exec.signal` falls back to direct thread-group signals when no foreground group exists. `mount.add` omits a redundant file close after an `ext4lite.OpenVolume` failure. `HostErrorToLinuxErrno` matches `EPERM` and `ERROR_DIR_NOT_EMPTY` before `os.ErrPermission` and `os.ErrExist` on Windows and Unix.

## [v0.19.10002026111600] - 2026-11-21

This release serializes virtual processor creation and partition teardown in `pkg/sentry/platform/whpx` to prevent `HYPERVISOR_ERROR` (`0x00020001`) crashes on Windows `arm64` hosts.

### Bug Fixes

- **Serialized virtual processor creation in WHPX (`pkg/sentry/platform/whpx`)**: `Platform.acquire` now guards `newVP` with `Platform.creating` under `Platform.mu`, so at most one thread calls `WHvCreateVirtualProcessor` on a partition at a time. Virtual processor indices now start in monotonic order (`0`, `1`, `2`, and so on). `Platform.Close` broadcasts and waits for `Platform.creating` to clear before deleting the partition. When `Close` starts during creation, `acquire` releases `Platform.mu` while it destroys the new processor. This prevents `0x00020001` (`HYPERVISOR_ERROR`) host bugchecks on Windows `arm64` during concurrent guest startup and repeated checkpoint restores.

## [v0.18.10022026111600] - 2026-11-21

This release fixes 14 security findings reported in `GHSA-424c-p5c6-jhhm` across mounts, host lockdown, checkpoint restore, `hostfs`, `oci`, `vxlan`, `ext4lite`, and `klauspost/compress`.

### Security

- **Guest-initiated `hostfs` and `erofs` mounts (`pkg/gvx`, `pkg/sentry/fsimpl/hostfs`)** (`GHSA-424c-p5c6-jhhm` H1, H2): `hostfs` and `erofs` no longer allow guest-initiated `mount(2)` calls (`AllowUserMount: false`). Internal boot mounts now set `InternalMount: true`, and `hostfs.FilesystemType.GetFilesystem` refuses mounts that do not supply a pre-opened `Workspace`.
- **macOS Seatbelt NAT Unix socket restriction (`pkg/hostlockdown`)** (`GHSA-424c-p5c6-jhhm` H3): The macOS NAT Seatbelt profile now restricts outbound network access with `(allow network-outbound (remote ip))`. Locked-down processes can reach IPv4 and IPv6 endpoints, while `connect(2)` calls to host Unix domain sockets fail with `EPERM`.
- **Checkpoint restore Windows `systrap` opt-in (`pkg/gvx`)** (`GHSA-424c-p5c6-jhhm` H4): `Restore` now rejects a Windows `systrap` platform from `manifest.json` with `ErrPlatformUnavailable` unless the caller sets `-platform=systrap` or `-allow-unconfined-systrap`.
- **Checkpoint bundle symlink containment (`pkg/gvx`)** (`GHSA-424c-p5c6-jhhm` M2): `Checkpoint` and `Restore` now open `manifest.json`, `state.img`, `pages.meta`, and `pages.img` through `os.Root` after checking that each entry is a regular file. Symbolic links and FIFOs in a bundle directory can no longer redirect reads or writes.
- **`hostfs` read-only opens and `.gvx_meta` path containment (`pkg/sentry/fsimpl/hostfs`)** (`GHSA-424c-p5c6-jhhm` M1, M4): `openRegularWithAttrLocked` now rejects write, append, and truncate opens on read-only workspaces even after a guest `remount,rw`. The `.gvx_meta` decoder rejects paths outside the workspace, and Unix `walkParent` rejects `..` components with `ErrPathTraversal`.
- **OCI tar path length, implicit directories, and sparse entries (`pkg/oci`)** (`GHSA-424c-p5c6-jhhm` M8, M9): `tar2erofs` now rejects tar entry paths of `PATH_MAX` bytes or more and counts implicit parent directories against `MaxEntries`. Sparse tar holes now draw from `MaxLayerBytes` and `MaxImageBytes`.
- **VXLAN transmit nesting limit (`pkg/tcpip/link/vxlan`)** (`GHSA-424c-p5c6-jhhm` M6): `WritePackets` now tracks per-goroutine recursion depth and drops frames beyond 8 nested calls. A guest bridge loop over a VXLAN link can no longer overflow the Go stack.
- **`ext4lite` aliased block validation (`pkg/sentry/fsimpl/ext4lite`)** (`GHSA-424c-p5c6-jhhm` M10 to M13): Extent tree walks now reject already visited tree blocks, and xattr parsing rejects sets whose total encoded size exceeds one block. Journal parsing rejects overlapping extents, and mounts reload the journal mapping after replay.
- **Zstd dependency update (`go.mod`, `cmd/rungv/licenses`)** (`GHSA-424c-p5c6-jhhm` M14): Updates `github.com/klauspost/compress` from `v1.18.0` to `v1.20.5` to fix the reachable zstd decoder panic (`GO-2026-6865`) and refreshes third-party license notices.

## [v0.18.10012026111600] - 2026-11-21

This release fixes `amd64` 32-bit ModRM displacement sign-extension in Windows `systrap` (#222). It also hardens `amd64` and `arm64` decoding, patching, and emulation across `systrap`, `hvcommon`, and `whpx` (#224), and removes throttled forks from the `k3s` B9 CPU sample (#223).

### Bug Fixes

- **Windows `amd64` `systrap` 32-bit ModRM displacement sign-extension (`pkg/sentry/platform/systrap`)** (#222): `decodeX86` now sign-extends negative 32-bit ModRM displacements while keeping direct `moffs` operands unsigned. This fixes `dockerd` startup crashes on Windows `amd64` `systrap`, where guarded instructions with negative RIP-relative displacements computed addresses `0x100000000` too high.
- **Hardened `amd64` decode, patching, and emulation (`pkg/sentry/platform/systrap`)** (#224): `decodeX86` preserves legal leading segment and address-size prefixes before VEX, EVEX, and `VZEROUPPER`/`VZEROALL`, so `gs:`-prefixed VEX and EVEX instructions patch as `amd64SiteGSMem`. Guarded emulation raises `SIGILL` on invalid `LOCK` prefixes, reads 2 bytes for 16-bit `MOVSXD`, and emulates non-atomic memory `BT`/`BTS`/`BTR`/`BTC`. Scratch planning promotes 2-byte VEX to 3-byte VEX when `RSI` and `RDI` are busy, blocks control transfers and memory `BT*` register forms, and validates x87 operand spans. `inGuestRange` now prevents `uint64` wraparound, and `emulateGSMemSite` probes cross-page read faults and falls back to guarded emulation.
- **Hardened `arm64` patching, sysreg decode, 16 KB store emulation, and WHPX Pstate (`pkg/sentry/platform/{systrap,hvcommon,whpx}`)** (#224): `scanARM64` patches every `SVC #imm16` encoding so Windows `arm64` guests cannot invoke raw NT syscalls, and `isStoreExclusive` excludes `CASP`/`CASPL`. `DecodeMRSSysRegISS` decodes `Op0` from bit 19 so `op0=2` privileged debug reads raise `SIGILL`. Linux 16 KB `DC ZVA` emulation reads host `DCZID_EL0`, `CASP` accepts `X30`/`XZR`, and `decodeStore` rejects unallocated vector `STTR`. `whpx` `arm64` now sanitizes `Pstate` with an NZCV allowlist (`0xF0000000`) and a 5-bit mode mask (`0x1F`).
- **`k3s` B9 CPU measurement stability (`e2e`)** (#223): `TestE2EK3sSingleNode` now samples `burn`'s `cpu.stat` from the unthrottled node shell with pure shell `read` built-ins and midpoint uptime bracketing.

## [v0.18.10002026111600] - 2026-11-20

This release adds opt-in `--auto-publish` (`Config.AutoPublishPorts`) to publish guest TCP listeners and `iptables` NAT `DNAT` ports onto host `127.0.0.1` under host lockdown (#218, #220). It also adds guest loopback fallback for inbound `-p` port forwarders (#219).

### Features

- **Dynamic loopback port auto-publishing (`--auto-publish`, `pkg/hostlockdown`, `pkg/netbackend`, `pkg/gvx`, `cmd/rungv`)** (#218): Opt-in `--auto-publish` (`Config.AutoPublishPorts`) reconciles guest TCP listeners and `iptables` NAT `DNAT` ports onto host `127.0.0.1` while host lockdown stays active. Host lockdown allows only loopback binds (`127.0.0.1` or `::1`), static `-p` rules keep precedence, and new tunables bound dynamic ports and polling.

### Bug Fixes

- **Published port fallback to guest loopback (`pkg/netbackend`, `pkg/tcpip/stack`)** (#218): Inbound `-p` port forwarders now fall back to guest `127.0.0.1:<port>` on `lo` when a service binds only loopback. This lets host clients reach nested containers published with `docker run -p 127.0.0.1:...` and local development servers bound to `localhost`.

## [v0.17.10032026111600] - 2026-11-20

This release fixes a lock-order deadlock between mount propagation and renames on `ext4lite` and `hostfs` (#209). Both file systems now protect dentry ancestry with a leaf `ancestryMu` lock instead of `fs.mu`.

### Bug Fixes

- **Deadlock between mounts and renames on `ext4lite` and `hostfs` (`pkg/sentry/fsimpl/ext4lite`, `pkg/sentry/fsimpl/hostfs`)** (#209): `IsDescendant` and `PrependPath` took the file system lock `fs.mu`, but the VFS lock order puts their locks last. The VFS calls `IsDescendant` with its mount lock held, and a rename, an unlink, or an rmdir holds `fs.mu` while it waits for that lock. A mount with propagation during a rename stopped every file system call of the guest, for example in a `docker build` with parallel RUN steps. Both file systems now protect the parent and the name of each dentry with a file-system-wide `ancestryMu`. It is the last lock in the order, as in the upstream `fstree`.

## [v0.17.10022026111600] - 2026-11-20

This release fixes memory accounting in Windows `systrap` for pages touched only by stub processes (#213, #217). It also separates held-space reuse and volume growth in `ext4lite` so mapped write-backs succeed without unnecessary sequential growth (#214, #216).

### Bug Fixes

- **Windows `systrap` stub memory accounting (`internal/xsys/unix`, `pkg/sentry/pgalloc`, `pkg/sentry/platform/systrap`)** (#213, #217): Scans, unmaps, remaps, and address-space exits now query `K32QueryWorkingSetEx` in stub processes for guest pages. Both `/proc/meminfo` `MemFree` and `--memory` guards count stub-faulted pages, and Windows `systrap` enables `memory.max` enforcement.
- **`ext4lite` held-space allocation (`pkg/sentry/fsimpl/ext4lite`)** (#214, #216): Mapped write-backs and post-flush retries grow the volume when held blocks wait for a flush. Initial allocations flush and reuse held space first. Allocations wait for active hole punches before appending groups.

## [v0.17.10012026111600] - 2026-11-20

This release syncs upstream gVisor to `release-20261116.0` (`83282de1f21f`) and aligns the DNS relay with Docker Engine (#208, #215). It also reclaims freed Windows guest memory without disk backing (#211) and classifies failed host dials for NAT TCP (#206).

### Bug Fixes

- **Windows `pgalloc.MemoryFile` memory reclaim and zero-disk backing (`pkg/sentry/pgalloc`, `pkg/sentry/platform/systrap`, `pkg/gvx`)** (#211): Windows `MemoryFile` chunks no longer grow temporary files under `%TEMP%` on disk. WHPX sandboxes back each 1 GiB chunk with anonymous `VirtualAlloc(MEM_RESERVE)` memory and commit ranges on allocation and restore. Freed WHPX ranges release with `VirtualFree(MEM_DECOMMIT)` so working set and commit charge return to Windows, and `Decommit` resets live ranges with `DiscardVirtualMemory`. Windows `systrap` sandboxes back each chunk with a pagefile-backed `SEC_RESERVE` section mapped via `MapViewOfFile3` and reclaim freed ranges with `VirtualAlloc(MEM_RESET)` and `VirtualUnlock`.
- **Docker-aligned DNS relay (`pkg/netbackend`, `pkg/gvx`)**: TCP DNS queries from the guest now forward directly over upstream TCP. Guest `/etc/resolv.conf` inherits sanitized host `search` domains and `options` captured before lockdown. The relay answers all `IN` query types for internal names (`localhost`, `host.docker.internal`, `gateway.docker.internal`, `gvx`) authoritatively without leaking them upstream. External `AAAA` queries return empty `NOERROR` when the guest has no IPv6 route, and Linux hosts using only `127.0.0.53` fall back to `/run/systemd/resolve/resolv.conf`.
- **NAT TCP answer to a failed host dial (`pkg/netbackend`)** (#206): Outbound NAT TCP connections now classify host dial errors instead of sending a RST for every failure. Refusals and unknown errors still send a RST (`ECONNREFUSED`), while timeouts send no answer so retransmitted SYNs redial and end with `ETIMEDOUT`. Host or network unreachable and down errors (including Windows `WSAE` codes) send an ICMPv4 destination unreachable from `10.0.2.2`, returning `EHOSTUNREACH` or `ENETUNREACH`. Quoted 20-byte TCP headers let guest conntrack deliver the same errno to containers behind iptables NAT.

### Upstream Sync

- **Upstream gVisor `release-20261116.0` (`83282de1f21f`)** (#215): Advances `UPSTREAM_COMMIT` and `tools/upstream/sync_manifest.json` from `10548a45b7ba` (`release-20261109.0`) to `83282de1f21f` across 157 upstream files. Adopts runtime `hostarch.PageSize` on `arm64` via `hostarch_arm64_xplat.go` and keeps 4 KB guest pages on 16 KB `darwin`, `linux`, and `android` hosts. Adds `DrainDentryCache` on `hostfs` and `ext4lite`, and adds `PrepareForPtrace` on `hvf`, `whpx`, and address spaces for Windows `systrap`. Merges `usertrap` unpatch validation into `rewrite_xplat_amd64.go`, and permits `SYS_FALLOCATE` with `FALLOC_FL_KEEP_SIZE` for `hostfs` mounts. Evaluates `cgo` tags in `tools/upstream`, and regenerates stateify files and third-party license notices.

## [v0.17.10002026110900] - 2026-11-17

This release adds online `ext4lite` hole punching and `FITRIM` support, `LOCK_SH` shared read-only volume mounts, and `type=overlay` copy-on-write volume mounts. It also adds multi-sandbox `hostfs` `.gvx_meta.lock` synchronization under `hostlockdown`.

### Features

- **Online `ext4lite` hole punching, `FITRIM`, and `rungv volume compact` (`pkg/sentry/fsimpl/ext4lite`, `pkg/gvx`, `cmd/rungv`)**: `ext4lite` reclaims interior free runs after JBD2 commit and home-block flush while keeping `heldBlocks` untouched prior to commit. Reallocation of punched blocks verifies host physical backing and returns `ENOSPC` when full. Guest `FITRIM` ioctls call `Volume.Trim`, unclean mounts compact after replay, `VolumeInfo.AllocatedBytes` reports physical disk usage, and `rungv volume compact` trims unlocked volumes.
- **Shared read-only volume locks and `type=overlay` copy-on-write mounts (`pkg/sentry/fsimpl/ext4lite`, `pkg/gvx`, `cmd/rungv`)**: `OpenVolume` with `ReadOnly: true` acquires `LOCK_SH` so concurrent sandboxes can share read-only and overlay lower volumes. `ProbeVolumeLock` and `VolumeInfo.LockMode` report `none`, `shared`, or `exclusive`. `--mount type=overlay,src=...,dst=...[,upper=...]` mounts persistent `ext4lite` or ephemeral `tmpfs` upper branches with full checkpoint and restore rebinding.
- **Multi-sandbox `hostfs` `.gvx_meta.lock` synchronization (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`)**: `OpenWorkspace` pre-opens `.gvx_meta.lock` before `hostlockdown.Apply()`, hides `.gvx_meta.lock` and `.gvx_meta.tmp.*` from guests, and allows `flock` under `hostlockdown`. Flushes take an exclusive lock, merge peer appends or snapshots, and write via per-workspace `.gvx_meta.tmp.<hex>` files. Lookups and directory revalidation refresh external updates under a shared lock.

## [v0.16.10022026110900] - 2026-11-17

This release fixes 16 KB `arm64` `systrap` composite sub-block store emulation (`TBI0` tags and `STLUR`) and per-sub-page VIPT I-cache cleaning (#203). It also fixes `devpts` master hangup notifications, `TCSETS` wakeups, and job-control routing (#205). In addition, it moves pending fault-access state into a weak-keyed side table (#204).

### Bug Fixes

- **16 KB `arm64` `systrap` composite stores and I-cache (`pkg/sentry/platform/systrap`)** (#203): `handleStoreFault` strips AArch64 `TBI0` tags before sub-block lookup and preserves register tags on writeback. `decodeStore` adds ARMv8.4 `STLURB`, `STLURH`, and `STLUR` unscaled store-release decoding. `hostBlock` tracks `compExec` and `compDirty` sub-page masks so `mapCompLocked` cleans the stub VIPT I-cache when a dirty sub-page gains `PROT_EXEC`.
- **Master hangup wakeups and job-control routing (`pkg/sentry/fsimpl/devpts`)** (#205): `masterClose` wakes `replicaWaiter`, replica `Readiness` reports `EventHUp|EventIn|EventOut|EventErr` after hangup, and replica `Write` returns `EIO`. Master `TCSETS` ioctls wake blocked non-canonical replica readers when `VMIN` or line-discipline flags change. Master `TIOCSCTTY`, `TIOCNOTTY`, `TIOCGPGRP`, and `TIOCSPGRP` ioctls target `replicaKTTY` so master `TIOCSWINSZ` delivers `SIGWINCH` and master `TIOCGPGRP` queries the replica session.

### Refactoring

- **Weak-keyed pending `faultAccess` side table (`pkg/sentry/arch`)** (#204): `SetPendingFaultAccess` stores transient fault access in `weakmap.Map` inside `signal_arm64_fpsimd_xplat.go` and `signal_amd64_fault_xplat.go`. This restores `arch_aarch64.go` and `arch_x86_impl.go` to upstream bytes.

## [v0.16.10012026110900] - 2026-11-17

This release fixes `devpts` non-canonical `VMIN` and `VTIME` reads (#198) and 16 KB `systrap` sub-block repopulation after `unmap` (#201). It also fixes backing-memory teardown order, Windows `arm64` WHPX floating-point layout, and checkpoint state-capture error handling (#202).

### Bug Fixes

- **Non-canonical `devpts` reads (`pkg/sentry/fsimpl/devpts`)** (#198): `replicaFileDescription.Read` and replica `TCSETS` ioctls delegate to `vmin_xplat.go` for POSIX Cases A, B, C, and D. Polling reads (`VMIN == 0`, `VTIME == 0`) return `0, nil` on empty input so `btop` exits cleanly. Timed reads validate `preadv2` flags, check `RWF_NOWAIT` before `O_NONBLOCK`, wake on `TCSETS`, and preserve `ErrInterrupted` and `EFAULT`.
- **16 KB `systrap` sub-block repopulation (`pkg/sentry/platform/systrap`, `e2e`)** (#201): `subBlockLayer.unmap` increments `releaseGen` under `mu` so `populatePartial` retries blocks cleared during `PopulateSubBlock`. This prevents zero-filled reads at split ELF `MAP_FIXED` `.relr.dyn` relocation boundaries when a sibling COW break unmaps a merged PMA.
- **Memory lifetime, WHPX FP layout, and checkpoint capture (`pkg/gvx`)** (#202): `Sandbox.Run` retains `MemoryFile` instances, and `Sandbox.Close` closes `s.plat` before mounts, layers, and memory files. `whpx` aligns `arm64` floating-point marshaling with `arch.FPSIMDOffFPSR`, `arch.FPSIMDOffFPCR`, `arch.FPSIMDOffV`, and `arch.FPSIMDBodySize` (`520` bytes) and zero-extends `FPSR` and `FPCR`. `Sandbox.Checkpoint` calls `ReceiveTaskStatesChecked` before `QuiesceForSave`, and `whpx` wraps `PullFullState` and `evict` failures in `*platform.ContextError`.

### Build

- **CI coverage and `macos-26` runners (`.github/workflows`)** (#198, #201): `ci.yml` adds `./pkg/sentry/fsimpl/devpts/...` to `OWNED`, and `ci.yml` and `release.yml` move `darwin/arm64` jobs to `macos-26`.

## [v0.16.10002026110900] - 2026-11-16

This release adds `ext4lite`-backed persistent container root filesystems with `-rootfs-volume` and `Config.RootVolume` (#197).

### Features

- **Persistent root filesystem (`pkg/gvx`, `cmd/rungv`, `docs/`)** (#197): `gvx.Config` adds `RootVolume`, and `rungv run` and `rungv restore` add `-rootfs-volume` to store the root overlay upper layer in an `ext4lite` image. Callers pass either a managed volume name or a host `.ext4` path, and fresh boots preserve `upper` while clearing stale `work` entries. The runtime opens the root volume before host lockdown, rejects `ReadOnlyRoot`, rejects layerless runs, and rejects duplicate `-v` mounts.
- **Checkpoint and restore support for `RootVolume` (`pkg/gvx`)** (#197): `CheckpointManifest` records `root_volume`, and `gvx.Restore` requires `-rootfs-volume` or `Config.RootVolume` to match the saved bundle. `Kernel.LoadFrom` rebinds the root volume under its internal `"/"` key and preserves open and unlinked files across restore.

## [v0.15.10002026110900] - 2026-11-14

This release adds Docker-style CLI flag parsing, Go template output, shell completion, and image, volume, and system commands to `rungv` (#196). It also adds OCI cache pruning, local `ext4lite` volume operations, host capability probes, and Go 1.27.4 documentation updates (#196).

### Features

- **Docker-style CLI flag parsing, Go template output, and shell completion (`cmd/rungv`, `docs/cli.md`)** (#196): `rungv` normalizes `--flag`, `-it`, and post-positional flags across commands while keeping single-dash Go flags working. `rungv run` unifies `-w` and `--workdir`, and separates `--backend` (`auto|whpx|hvf|kvm|systrap`) from `--platform` (`linux/amd64|linux/arm64`). List and inspect commands support `--format` (`json` or Go `text/template`), `--no-trunc`, and `-q` or `--quiet`. `rungv completion` writes `bash`, `zsh`, `fish`, and `powershell` completion scripts.
- **Image, volume, and system commands (`cmd/rungv`, `pkg/oci`, `pkg/gvx`)** (#196): `rungv image` adds `ls`, `pull`, `inspect`, `rm` (`rungv rmi`), and `prune` subcommands backed by `LayerCache.Prune` and `LayerCache.DiskUsage` in `pkg/oci`. `rungv volume` adds `create`, `ls`, `inspect`, `rm`, and `prune` subcommands backed by `CreateVolume`, `ListVolumes`, `InspectVolume`, `RemoveVolume`, and `PruneVolumes` in `pkg/gvx`. `rungv info` (`rungv system info`), `rungv system df`, and `rungv system prune` report host capabilities from `ProbeSystemInfo` and reclaim unused storage.

### Bug Fixes

- **Shared volume lock probes and locked volume removal (`pkg/sentry/fsimpl/ext4lite`, `pkg/gvx`)** (#196): `ext4lite.ProbeVolumeInUse` acquires a non-blocking shared file lock (`LOCK_SH|LOCK_NB` on Unix; shared `LockFileEx` on Windows) so concurrent readers do not block exclusive `Open` calls. `ext4lite` `Open` retries shared-lock contention up to five times, and `RemoveVolumeFile` holds an exclusive lock while deleting the volume file.

### Build

- **Go 1.27.4 toolchain baseline (`README.md`, `docs/architecture.md`)** (#196): `README.md` and `docs/architecture.md` now specify the Go 1.27.4+ toolchain baseline pinned in `go.mod` and CI workflows.

## [v0.14.10022026110900] - 2026-11-13

This release updates the bundled gVisor core to upstream commit `10548a45b7ba` (`release-20261109.0`, #194). It also stabilizes loaded test deadlines on `windows/arm64` (#195).

### Upstream Sync

- **Upstream gVisor `release-20261109.0` (`10548a45b7ba`)** (#194): Advances `UPSTREAM_COMMIT` and `tools/upstream/sync_manifest.json` from `1cea747efe8d` (`release-20261102.0`) to `10548a45b7ba` across 325 upstream files. Adopts upstream `boundAddr` and `boundNetProtos` on `tcp.Endpoint`, and removes the superseded `bindaddr_xplat.go` file. Locks `Endpoint.mu` in `pkg/tcpip/transport/tcp/state_xplat_test.go` and updates `netfilter` xplat matchers for the new `Stack` parameter. Adds `Eventfd` `ENOSYS` stubs in `internal/xsys/unix`, and regenerates stateify files and third-party license notices.
- **Linux seccomp filter parameters (`pkg/gvx/syscallfilter_linux.go`)** (#194): Sets `ProcSelfFD` to `math.MaxUint32` in `config.Options` so seccomp never treats descriptor 0 as `/proc/self/fd`. Allows `SYS_LINKAT` with `flags = 0` beneath pinned directory descriptors for `hostfs`.

### Bug Fixes

- **Bridge port MAC packet typing and overlay cache locking (`pkg/tcpip/stack`, `pkg/sentry/fsimpl/overlay`)** (#194): Updates `forwardFrame` in `bridge_netfilter_xplat.go` to mark frames addressed to any local port MAC as `PacketHost`. This prevents IPv4, IPv6, and ARP handlers from dropping intra-bridge traffic as `PacketOtherHost`. Updates `drainUnusedDentries` in `dentry_cache_xplat.go` to lock `fs.renameMu` through `NestedLock` and `NestedUnlock` with `fs.renameLockIndex()`.

### Tests

- **Sibling bridge port MAC regression test and loaded `windows/arm64` timeouts (`pkg/tcpip/stack`, `internal/gvxshim`, `internal/acceptprog/cpumaxprobe`)** (#194, #195): Adds `TestBridgeDeliversIPv4ToOtherPortMAC` to verify delivery across sibling bridge ports. Widens the blocked bootstrap and exit wait deadlines in `process_test.go` to 10 s and 25 s. Brackets `cpu.stat` reads in `cpumaxprobe` with `time.Now()` to reject host preemption skew above 20 ms.

## [v0.14.10012026110200] - 2026-11-12

### Bug Fixes

- **State registration of the standard `iptables` matchers and the `DNAT` and `SNAT` targets (`pkg/sentry/socket/netfilter`, `tools/gostateify`)**: The matchers `tcp`, `udp`, `conntrack`, `mark`, `comment`, `owner` (revisions 0 and 1), and `multiport` (revisions 0 and 1), and the targets `DNAT` and `SNAT`, had no `pkg/state` registration. `state.Save` of a `stack.IPTables` object that held them failed with a nil pointer fault. `savable_xplat.go` registers them without a change to the upstream files, and a test keeps its field lists equal to the structs. The stack still does not save its tables (`Stack.tables` is `nosave` upstream), so a restored stack takes the tables of its new configuration.
- **Netlink dump in progress at checkpoint (`pkg/sentry/socket/netlink`, `tools/gostateify`)**: A restored socket lost the `Dumper` of a dump that was in progress, so a reader that waited for the next chunk never woke. The socket now records the dump before save. After restore it queues `NLMSG_DONE` with `NLM_F_DUMP_INTR`, as Linux does for an interrupted dump. `tools/gostateify/packages.txt` lists the package.
- **`list:set` limits and timeout handling (`pkg/ipset`)**: An add to a full `list:set` set now fails with `IPSET_ERR_LIST_FULL`, and `forceadd` pushes out the last member. The create size stays in the range 4 to 65536. A position test (`before` or `after`) now skips members that timed out.
- **Platform engine and host handle correctness (`pkg/sentry/platform/systrap`, `pkg/sentry/platform/hvf`, `pkg/fd`, `pkg/fdnotifier`, `pkg/memutil`)**: The Windows `amd64` `systrap` engine runs a trapped `%gs:` store through `writeGuestSpanWritable`, so a read-only or copy-on-write page raises a write fault instead of changing the shared frame, and `WRFSBASE` of zero clears a non-zero hardware FS base. A thread that stops inside a post-window island slot keeps the slot as its pin. Windows `sectionCache` keys cached sections by file identity rather than handle number. It assigns each file a unique ID for host-write watches and alias tracking, so a closed and reused handle never returns a stale section. The 16 KB `systrap` engine reports a store that ends in an unmapped or read-only guest page as a write fault at that page, so the memory manager maps or copies the page. `hvf` skips a trapped `WFI` or `WFE` instead of reporting a system call, returns the error of a failed exit that leaves the guest live, and releases the Stage-2 region and the private read-only copy of a file when the last mapping goes. `fd.HostHandle` waits for in-flight `ReadAt`, `WriteAt`, and `Dup` calls before it closes or releases the handle. `fdnotifier` on macOS translates the Linux poll bits to the `poll(2)` bits of macOS, and `memutil` on macOS reads the Mach task port once.
- **Per-Kernel CPU bandwidth counters (`pkg/sentry/kernel`, `pkg/sentry/fsimpl/cgroup2fs`)**: The counters of `cpu.max` and the billing generation belong to each `Kernel`. A limit in one sandbox no longer resets the billing of another sandbox in the same host process. The refill timer holds its node weakly, so a node that a failed restore drops does not leak a timer.
- **Storage restore and repair (`pkg/sentry/fsimpl/hostfs`, `pkg/sentry/fsimpl/ext4lite`, `pkg/oci`, `pkg/erofs`)**: `hostfs` `CompleteRestore` returns `vfs.ErrCorruption` when the host replaces an entry with an entry of another kind. `ext4lite` `fsckLite` sets the reference count of each shared xattr block to the number of live inodes that name it. `pkg/oci` rejects a file whose inline xattrs exceed the 16-bit `i_xattr_icount` limit.
- **Tooling and CI (`tools/upstream`, `tools/gostateify`, `tools/licenses`, `scripts`, `.github/workflows`, `android/sample`, `e2e`)**: The upstream audit compares `.c`, `.h`, `.S`, and `.proto` files with upstream. `GitSync` keeps `release_tag` in `sync_manifest.json`, and release tags sort by number. `emulator-smoke.sh` fails when the remote command exits with an error. `ci.yml` builds `tools/shiminterop` when it changes and no longer skips `LICENSE` changes. `tools/licenses` covers `android/arm64`. `seccomp-audit.sh` and `guest-run.sh` fail on error. `release.yml` keeps in-page anchors. `RunService` runs commands one at a time. The multi-node k3s test skips when the host holds UDP port 51820, and the microbenchmark reads its output tap under the lock.
- **Checkpoint rollback, bounded restore, and control-socket hardening (`pkg/gvx`, `cmd/rungv`, `pkg/sentry/pgalloc`, `pkg/sentry/fsimpl/erofs`, `pkg/netbackend`)**: `Sandbox.Checkpoint` resumes the guest, the watchdog, and the quiesced network components when any step after the pause fails, so a failed bundle write no longer leaves the kernel paused. A failed `LeaveRunning: false` checkpoint that already removed the guest NICs stops the guest instead. `Sandbox.Checkpoint` reads the WireGuard endpoint under the sandbox lock and quiesces the NAT relay and the published-port forwarder. `gvx.Restore` limits `manifest.json` to 1 MiB, rejects a `pages.meta` length above 256 MiB, validates chunk counts and segment ranges, and bounds the allocation for `pages.meta` by the bytes in the stream. A restored EROFS filesystem deletes its descriptor from the restore map, and `gvx.Restore` closes the unclaimed ones. `gvx.Restore` in NAT mode closes the initial guest Netstack and applies the `eth0` addresses, MTU, and routes of the checkpoint again. `rungv run -control-socket` sets read and write deadlines, closes idle connections when the guest exits, and requires a per-run token on TCP and Windows Unix sockets. The NAT relay bounds guest TCP relays at 4,096 and DNS flows at 256. `gvx.New` and `gvx.Restore` close the checkpoint listener and detach the debug log sink when they fail early.

## [v0.14.10002026110200] - 2026-11-12

This release adds lockdown-safe sandbox checkpoint and restore across the Go SDK and the CLI (#157, #158, #160, #162, #163, #164, #167, #168, #170, #171, #174, #176, #178, #180, #181, #184, #186, #187). It also hardens host lockdown on Linux, macOS, and Windows, unifies Stage-2 hypervisor mappings, and trims Tier 3 upstream seams (#140-#156, #159, #161, #165, #166, #172, #173, #175, #177, #179, #182, #183, #185).

### Features

- **Lockdown-safe `Sandbox.Checkpoint` and `gvx.Restore` SDK (`pkg/gvx`, `pkg/sentry/pgalloc`, `pkg/netbackend`, `pkg/tcpip`)** (#160, #170, #174, #180, #181, #187): `Sandbox.Checkpoint` pauses the guest kernel and writes `manifest.json`, `state.img`, `pages.meta`, and `pages.img` to a pre-opened bundle directory. `gvx.Restore` validates CPU features, address holes, and mounts, opens host handles, applies `hostlockdown.Apply()`, and loads the saved state. `pgalloc.MemoryFile` saves and loads sparse multi-chunk memory files across Windows, macOS, Linux, and 16 KB page hosts. `pkg/netbackend` and `pkg/tcpip` quiesce non-savable TCP endpoints before demuxer serialization and rebind NAT, port-forwarding, and WireGuard endpoints across restore while preserving child network namespaces.
- **`rungv checkpoint` and `rungv restore` CLI commands (`cmd/rungv`, `docs/cli.md`)** (#176, #180, #184, #186, #187): `rungv run` and `rungv restore` accept `-checkpoint-dir` and `-control-socket` to bind an owner-only (`0600`) Unix socket or loopback TCP control socket before lockdown. `rungv checkpoint` (alias `rungv snapshot`) triggers a live or stopping checkpoint over that socket with `-control-socket`, `-checkpoint-dir`, and `-leave-running`. `rungv restore` (alias `rungv resume`) resumes a saved bundle from `-checkpoint-dir` and reopens cached EROFS layers recorded in `manifest.json`.
- **Native `tools/gostateify` generator and full stateify graph (`tools/gostateify`, `pkg/sentry`, `pkg/tcpip`, `pkg/ipset`)** (#157, #158, #162, #163, #164, #167, #168, #171): `tools/gostateify` generates `*_state_autogen.go` files without Bazel, and `scripts/gostateify.sh -check` verifies zero drift across 43 packages in CI. State serialization covers `hostfs`, `ext4lite` (with deferred orphan cleanup), `chunkcache`, `blockdev`, `erofs`, `ipset`, `vxlan`, `genetlink/wireguard`, `cgroup2fs`, `proc`, `sys`, `conntrack`, `overlay`, and `netstack`.
- **Three-way upstream sync and fail-closed import boundaries (`tools/upstream`)** (#141, #152): `tools/upstream -mode=sync` performs a 3-way merge via `git merge-file` to preserve Tier 3 seams across upstream updates. `tools/upstream -mode=audit` enforces a fail-closed import allowlist across all Tier 1 and Tier 2 packages and reports `_xplat` symbol coupling.

### Security

- **Linux Landlock path containment before seccomp (`pkg/hostlockdown`, `pkg/gvx`)** (#150): `hostlockdown.Apply()` on Linux installs a Landlock ruleset (`LANDLOCK_ACCESS_FS_*`) that restricts file access to mounted workspace descriptors before activating seccomp. When Landlock is unavailable and a workspace is mounted, `UnboundFileOpenBlocked` reports `false` unless `RequireWorkspaceContainment` rejects the start.
- **Windows pre-lockdown handle broker without host ACL mutation (`pkg/hostlockdown`, `pkg/sentry/fsimpl/hostfs`)** (#154, #181): `hostlockdown` on Windows removes recursive `SetNamedSecurityInfo` DACL and Low-Integrity SACL edits on user directories and drops shared logon-SID workspace grants. A pre-lockdown broker opens workspace paths relative to `os.Root` with `FILE_OPEN_REPARSE_POINT`, accepts checkpoint connections on pre-bound listeners, and blocks unbound thread escapes.
- **Windows `winsystrap` opt-in gate and stub hardening (`pkg/gvx`, `cmd/rungv`, `pkg/sentry/platform/systrap`)** (#159): `PlatformAuto` on Windows no longer falls back silently from `whpx` to `winsystrap` unless `Config.AllowUnconfinedSystrap` or `-allow-unconfined-systrap` is set. `SecurityPosture` reports `HardwareOrKernelSyscallIsolation`, `winSysmsg` copies shared fields once before validation, and the `amd64` patcher traps sub-quorum `0F 05` candidates with `INT3`.

### Bug Fixes

- **Darwin `Msghdr` ABI marshalling, BSD syscall dispatch, and `ParseDirents` bounds (`internal/xsys/unix`, `pkg/rawfile`, `pkg/fsutil`)** (#143): `recvmsg` and `sendmsg` now marshal 56-byte `unix.Msghdr` values through the 48-byte XNU `darwinMsghdr` layout so `msg_flags` never corrupts `Controllen`. `Syscall6` separates `SYS_PPOLL` from `SYS_POLL` and dispatches `SYS_READV`, `SYS_WRITEV`, `SYS_RECVMSG`, and `SYS_SENDMSG`. `rawfile` guards empty slices and Windows errno wrapping, and `fsutil.ParseDirents` decodes fixed header fields within record bounds.
- **Complete registration of Linux errnos on macOS and Windows (`pkg/syserr`)** (#140): `host_darwin.go` and `host_windows.go` omitted 45 Linux-only error numbers. `Error.ToError` panicked on macOS and Windows for values such as `EBADFD`, `EDEADLK`, `ENOMEDIUM`, and `ENOKEY`. `linux_errno_xplat.go` now registers every Linux errno in `[1, 134)` at initialization. `rpfilter_xplat_test.go` matches `ENODEV` across Linux and non-Linux hosts with `linuxerr.Equals`.
- **Shared `hvcommon` Stage-2 GPA mapping with `memmap.File` ownership (`pkg/sentry/platform/hvcommon`, `whpx`, `hvf`)** (#149, #180): `whpx` and `hvf` share `hvcommon.RegionMap`, which keys Stage-2 mappings by `(memmap.File, offset, writable)` with per-`AddressSpace` reference counts. `whpx` unmaps non-`MemoryFile` ranges when their reference count reaches zero so reused host virtual addresses never expose stale physical pages. `whpx` also serializes `pagetables.DisableLA57()` behind `sync.Once`.
- **DNS relay concurrency, bridge FDB learning, Windows shim I/O, `stdinPump` stop, concurrent EROFS cache publishing, and per-sandbox state (`pkg/netbackend`, `pkg/tcpip/stack`, `internal/gvxshim`, `pkg/gvx`, `pkg/oci`, `pkg/tcpip/link/vxlan`)** (#148, #172, #179, #187): `dns_relay` bounds concurrent queries to 64, randomizes upstream transaction IDs with `crypto/rand`, and serializes shared UDP writes. `bridgePort.DeliverNetworkPacket` delegates to `forwardFrame` so the bridge learns source MAC addresses before forwarding frames. `gvxshim` uses per-call `Overlapped` structures on seekable handles only and runs `defer` cleanup before exit. `LayerCache.CompileAndStore` links new `.erofs` files without replacing an already-valid cached file so concurrent `gvx.New` calls keep the same file identity. `stdinPump`, `vxlan`, and reusable `time.NewTimer` loops release goroutines, sockets, and timers on shutdown.

### Refactoring

- **Tier 3 seam extraction into `_xplat.go` siblings (`pkg/sentry`, `pkg/tcpip`, `pkg/syserr`, `pkg/safecopy`)** (#142, #144, #145, #146, #147, #151, #153, #155, #156): inline patches in `erofs`, `loader`, `kernel/syslog`, `conntrack`, `neighbor_cache`, `netstack`, `platform`, `systrap`, `pgalloc`, and `netlink/route` now live in Tier 2 `*_xplat.go` files.
- **Standard OCI specs, shared `wgtun`, and unified VFS2 helpers (`pkg/oci`, `pkg/tcpip/link/wgtun`, `pkg/sentry/fsimpl`, `cmd/rungv`, `pkg/gvx`)** (#161, #165, #166, #177): `pkg/oci` uses `github.com/distribution/reference`, `go-digest`, `image-spec`, and multi-header RFC 9110 `WWW-Authenticate` parsing. `pkg/netbackend` and `genetlink/wireguard` share `pkg/tcpip/link/wgtun` and `golang.org/x/net/dns/dnsmessage`. `chunkcache` unifies VFS2 xattr, statx, seek, and fallocate helpers, while `cmd/rungv`, `pkg/gvx`, and `hostfs` split complex functions and large files by responsibility.

### Tests

- **CI coverage for all owned test packages, real-producer fixtures, external `_test` packages, and checkpoint E2E (`e2e`, `pkg/sentry`, `pkg/hostlockdown`)** (#140, #173, #175, #178, #181, #182): `ci.yml` adds 29 omitted test packages to `OWNED` and `scripts/check-ci-owned.sh` fails the build job when a repository package with `*_test.go` files is absent from `OWNED`. Signal frame and NTFS reparse-point tests use real kernel and OS producers, and microbenchmarks use `testing.B`. White-box tests in `hostlockdown`, `ext4lite`, `gvx`, `hostfs`, and `whpx` run in external `_test` packages with deterministic waiters. `waitPool` inspects `len(p.pool.ready)` without draining and refilling the active pool channel. `e2e/checkpoint_e2e_test.go` verifies end-to-end checkpoint and restore across memory, `hostfs`, `ext4lite`, child `netns`/`ipset`, port forwarding, lockdown, and the `rungv` CLI.

## [v0.13.10002026110200] - 2026-11-11

This release raises default Go microarchitecture baselines per target OS and adds an ARMv8.2 LSE release archive for Linux (#138). It also prints the compiled architecture level in `rungv version` and eliminates timing-sensitive and varint-width flaky tests (#137, #138, #139).

### Build

- **Per-target microarchitecture baselines and `linux/arm64v8.2` LSE archive** (#138): `scripts/repro-build.sh` defaults to `GOARM64=v8.4` on `darwin/arm64`, `GOARM64=v8.1` on `windows/arm64`, and `GOAMD64=v2` on `linux/amd64` and `windows/amd64`. `linux/arm64` and `android/arm64` remain at `GOARM64=v8.0`, and explicit `GOAMD64` or `GOARM64` variables override those defaults. `.github/workflows/release.yml` also publishes `rungv-<tag>-linux-arm64v8.2.tar.gz` (`GOARM64=v8.2`), and `rungv version` prints the architecture level.

### Tests

- **Flaky timing, port-reuse, varint, and VMA assertions** (#137, #139): tests now use deterministic clocks, bound UDP sockets, exact journal op counts, and barriers. `idle_stubs_xplat_test.go` also verifies exact `memfd:` VMA line and byte counts.

## [v0.12.10032026110200] - 2026-11-11

This release updates the Go toolchain to `1.27.4` across all modules and CI workflows (#135). It also enforces deterministic stripped Go builds and verifies SHA-256 parity inside a `gvx` container (#135, #136).

### Build

- **Go 1.27.4 and stripped release binaries (`.github/workflows/release.yml`, `scripts/android/lib.sh`)** (#135): `go.mod`, `tools/shiminterop/go.mod`, all GitHub Actions workflows, and embedded third-party license notices now use Go `1.27.4`. Every `rungv`, `rungv.exe`, and `librungv.so` release binary passes `-trimpath` and `-ldflags="-s -w"` to omit OS symbol tables and DWARF sections.
- **Deterministic Go builds and `gvx` hash verification (`scripts/repro-build.sh`, `scripts/verify-repro-gvx.sh`, `.github/workflows/ci.yml`)** (#136): `scripts/repro-build.sh` scrubs ambient environment variables and pins `GOTOOLCHAIN`, `GO111MODULE`, `GOPROXY`, `GOSUMDB`, `GOENV=off`, `GOWORK=off`, `GOFIPS140=off`, `GOAMD64=v1`, `GOARM64=v8.0`, `-pgo=off`, `-trimpath`, `-buildvcs`, and `-ldflags="-s -w -buildid="`. The `release` workflow and `scripts/android/lib.sh` invoke `scripts/repro-build.sh` for all release binaries. The `repro` job of `ci.yml` builds `rungv` on the host and inside `golang:1.27.4-bookworm` on `gvx`, then verifies matching SHA-256 digests.

## [v0.12.10022026110200] - 2026-11-10

This release fixes shared file mappings on Android, composite sub-block coherence on 16 KB page hosts, and `systrap` wakeup and `ptrace` races (#134). It also expands the 16 KB Linux kernel and Android 16 CI workflows to run the `systrap`, `hostfs`, `ext4lite`, and offline `e2e` suites.

### Bug Fixes

- **Shared file mappings on Android (`GOOS=android`)** (#134): `pkg/gvx` enabled shared chunk memory only when `runtime.GOOS` was `"linux"` or `"windows"`. On Android (`runtime.GOOS == "android"`), `hostfs` and `ext4lite` kept mapped file chunks on the Go heap, which the `systrap` stub subprocess cannot map. `sharedChunkMemory`, `canSkipUsageScan`, `pageFits`, `backwardsError`, and the architecture validation of `Config.Validate` now treat `"android"` like `"linux"`.
- **Android auxiliary vector hardware capabilities (`pkg/cpuid`)** (#134): `platformHWCap` now reads `AT_HWCAP` and `AT_HWCAP2` from `/proc/self/auxv` when `runtime.GOOS` is `"android"`.
- **Cross-address-space composite block refresh on 16 KB page hosts (`pkg/sentry/platform/systrap`)** (#134): when an emulated store in one `subBlockLayer` modified a shared `pgalloc.MemoryFile` page, a read-only subpage in a second address space kept stale bytes. `writeLocked` now calls `NoteHostWrite` on the backing file so all observing address spaces refresh their composite copies, and `stubMap` records the mapped file descriptor.
- **`ptrace` detach `SIGSTOP` races and shared Linux `systrap` instance (`pkg/sentry/platform/systrap`, `pkg/gvx`)** (#134): `syscallThread.detach` sent `SIGCONT` after `PTRACE_DETACH`, which raced with the `SIGSTOP` from `thread.detach` under QEMU TCG and left the stub in `TASK_STOPPED`. `syscallThread.detach` now queues `SIGCONT` while `TASK_TRACED` holds the thread and detaches with signal `0`, and `createSysmsgThreadLocked` accepts `SIGSTOP` or `SIGTRAP`. `openSystrap` now shares one `*systrap.Systrap` instance across `gvx.New` calls so repeated sandboxes do not leak `systrap-memory` descriptors or `findEvictable` goroutines.
- **Dekker store-before-load barriers under `arm64` emulation (`pkg/syncevent`, `pkg/sleep`, `pkg/sentry/platform/systrap`)** (#134): on `arm64`, `atomic.Store` compiles to `STLR` and `atomic.Load` compiles to `LDAR`, which can reorder across two addresses without an intervening `DMB ISH`. Under QEMU TCG, that reordering lost wakeups between `Waiter.WaitFor`, `Sleeper.nextWaker`, `fastPathState`, and `sharedContext.interruptStub`. Those sites now use `atomic.Swap` (`SWPAL`) before the paired load.
- **Neighbor netlink NIC lookup (`pkg/sentry/socket/netlink/route`)** (#134): `parseNeighKey` and `parseFDB` now call `Stack.HasNIC` instead of copying all NIC addresses and routes through `Stack.SingleNICInfo` on every neighbor request.
- **Android host facility probe (`tools/androidprobe`)** (#134): when SELinux denies the read of `/proc/sys/vm/mmap_min_addr`, `androidprobe report` measures the lowest mappable page up to `0x10000` with `MAP_FIXED_NOREPLACE`. In an initramfs without `/bin/sh`, the `ptrace_singlestep` probe traces the `androidprobe` executable itself.

### Tests

- **16 KB Linux and Android `systrap`, `hostfs`, `ext4lite`, and `e2e` CI suites (`linux16k.yml` and `android.yml`)** (#134): both workflows now compile and run the `pkg/sentry/platform/systrap`, `pkg/sentry/fsimpl/hostfs`, and `pkg/sentry/fsimpl/ext4lite` unit tests and the offline `e2e` test suite (`GVX_E2E_OFFLINE=1`, `GVX_PREBUILT_DIR`) inside the 16 KB Linux kernel VM and the Android 16 emulator. `linux16k.yml` also runs `androidprobe report`, the synthetic ELF guests (`guest-pie`, `guest-fixed-0x10000`, `guest-fixed-0x400000`, and `guest-shared-page`), and two-sandbox `voltree` persistence on `hostfs`. `scripts/android/emulator-smoke.sh` runs `androidprobe report`, `systrap.test`, `ext4lite.test`, and `e2e.test` as `shell`, runs `voltree` on `hostfs`, `hostfs.test`, and the `hostfs-bind` overlay upper-layer tests under `adb root`, and runs `probe.apk` (`dev.gfire.gvx.probe`) and `gvx-sample.apk` (`dev.gfire.gvx.sample/.RunService`) as `untrusted_app`. `idle_stubs_xplat_test.go` falls back to `/proc/[pid]/stat` when `/proc/self/task/*/children` is absent on Android GKI kernels.

## [v0.12.10012026110200] - 2026-11-10

This release fixes a packet race in the network stack and a gap in the thread binding of the Windows lockdown. It also makes a fork and an exec under the Windows `systrap` engine faster again. Version `v0.12.10002026110200` ended each stub with its address space, so a stub no longer serves a second address space. That change made a fork and an exec slower.

### Performance

- **Fork and exec under the Windows `systrap` engine**: the stub host now prepares up to 12 suspended stubs before the Sentry asks for them, and it returns a stub and its event pair in one pipe reply. The Sentry maps the engine pages and the first fast slot while the loader of a new stub runs. It also parks one guest thread in each ready stub. The platform pool keeps up to 12 ready stubs and fills them on four goroutines. A reaper goroutine closes the handles of a destroyed stub after `AddressSpace.Release` returns. A stub still serves one address space only. On the hosted `windows/amd64` runner, `fork_exec_true` takes 7.12 ms and `fork_wait` 8.64 ms, down from 9.61 ms and 10.87 ms in `v0.12.10002026110200`. On `windows/arm64`, `fork_wait` takes 12.41 ms, down from 16.44 ms, and `fork_exec_true` stays at about 16 ms. Both are still slower than before `v0.12.10002026110200`, when a stub served more than one address space. Each sandbox now keeps up to about 28 idle stub processes (`docs/systrap-windows.md`, section 6.1).

### Bug Fixes

- **Packet chunk race in forwarding** (#130): `PacketBuffer.DeepCopyForForwarding` read the header lengths through `Slice`. That call can pull up the source buffer and free its first chunk while the caller holds a header view. The IPv4 and IPv6 forwarding paths then read the TTL or the hop limit from a chunk that another packet reused. The copy now reads the header lengths from the packet metadata and releases its payload clone at once. The forwarding paths read the TTL and the hop limit after the copy. `TestForwardPacketPreservesTTLUnderConcurrentChunkReuse` runs the race.
- **Thread binding of the Windows lockdown** (#129): `hostlockdown.BindThread` kept the IDs of bound threads in a cache that it never cleared. Windows gives the ID of an ended thread to a new thread, so a new locked thread could run without the restricted token. `BindThread` now keeps its marker in a thread local storage slot, which each new OS thread starts without.
- **FS base of a recycled Windows `amd64` guest thread**: a recycled thread that had a non-zero FS base kept it when the next guest started with an FS base of 0. The engine now clears the FS base in that case.
- **Forced stop of a recycled or closed Windows `systrap` thread**: a forced stop now checks under the thread lock that the context still owns the thread and that the thread handle is still open.
- **Usage scan before an idle wait**: `MemoryFile.FlushCommitScan` now waits for a running scan and then completes one full scan before the memory guard waits for the next task.

## [v0.12.10002026110200] - 2026-11-10

This release lowers the host CPU use of Windows sandboxes. An idle sandbox no longer scans its memory usage, and the Windows `systrap` engine spins less and keeps exited guest threads for the next clone. A new workflow records benchmark results of the five targets on the `bench-results` branch.

### Features

- **Benchmark workflow**: `.github/workflows/benchmark.yml` runs `TestE2EMicroBench` on `linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64`. It runs once a week, by hand, and on a push to `main` that changes platform, memory, kernel, or benchmark code. Each benchmark reports the wall time of one operation and the host CPU time of the test process (`host_user_ms`, `host_sys_ms`, and `cpu_pct`). The new benchmark `shm_sparse_idle` maps 256 MiB of shared anonymous memory, writes one byte in each 64 KiB, and sleeps for 2 seconds under a 1 GiB memory limit. `internal/benchreport` adds each run to `history.ndjson` and writes the tables of `README.md` on the `bench-results` branch.

### Performance

- **Idle memory guard**: the memory guard of `gvx.Resources` scanned the committed pages of the memory file at each interval, also when no task ran. On Windows, each scan called `K32QueryWorkingSetEx` for each uncommitted range. An idle sandbox with sparse shared memory or `tmpfs` pages used 8% to 19% of one core. The guard now completes one scan after the last task stops, and then waits until a task runs again (`Kernel.IdleTaskActivityChan`). The scan joins uncommitted ranges across committed gaps of up to 64 KiB, to at most 16 MiB for each call. The Windows scan uses a stack buffer or a pooled buffer for its query. On the hosted `windows/amd64` runner, `shm_sparse_idle` uses 0.0% of one core with `whpx` and 2.5% with `systrap`.
- **Spin of the Windows `systrap` engine**: the Sentry and the stub each spin on the `winSysmsg` page before they sleep on an event. A stub kept its spin while the Sentry blocked in a long system call, a sleep, or a stop. The Sentry now sets the `SleepHint` word of the page before it blocks, and the stub then ends its spin and sleeps on its event. The word is a hint only; the wake protocol is unchanged.
- **Guest threads of the Windows `systrap` engine**: a guest thread that exits or leaves for an exec now goes to a list of up to four free threads of its stub. The next clone in the same address space takes it, without a thread start and its first debug stop. A stub now serves one address space only, and `AddressSpace.Release` terminates it. Earlier releases gave a released stub to the next address space.
- **Thread binding of the Windows lockdown**: `hostlockdown.BindThread` runs on each `Switch`. It now reads the restricted token atomically and looks up the thread in a cache without a lock.
- **Debug pump of the Windows `systrap` engine**: the pump waits up to 1 second for a debug event, not 50 ms, when `Close` can alert it. An idle engine wakes once a second, not 20 times.

### Bug Fixes

- **Lost interrupt at the start of a Windows `systrap` switch**: `Context.Switch` cleared its interrupt flag after it enabled interrupt forwarding. An interrupt between the two steps was lost, and a guest that ran a tight loop did not stop until the next interrupt. `Switch` now clears the flag before it enables forwarding, and again after it disables forwarding.
- **Vector registers after an interrupted Windows `systrap` switch**: `Context.Switch` marked the vector state as read before the thread ran. An interrupt or an error between the start and the run returned without the run. A signal frame then saved an old copy of the XMM or V registers, and the guest got that copy back after the handler. `Switch` now keeps the vector state where it is until the thread runs. When the start had to load the vector state of the Sentry, the next start loads it again.

## [v0.11.10012026110200] - 2026-11-09

This release lets a Go program that embeds `gvx` and builds with cgo use the Linux `systrap` engine. The release archives still build without cgo, so `rungv` behaves as before.

### Bug Fixes

- **Linux `systrap` in a cgo build**: the engine did not start in a build with cgo, and `gvx.New` refused such a build with `ErrPlatformUnavailable`. The C library registers an rseq area for each thread, and the first stub inherited that of the Sentry thread that forked it. The stub unmapped that memory, so the kernel sent it `SIGSEGV` on each return to user mode, and the engine waited forever. The forking thread now unregisters its area for the fork and registers it again after the fork. `gvx.New` accepts a cgo build, and the Linux race tests now start the engine. Release archives still build without cgo.

## [v0.11.10002026110200] - 2026-11-09

This release adds Android hosts. `rungv` runs inside an Android app on `arm64` devices with 4 KB or 16 KB pages, and the release publishes an Android library with a sample app. The Linux `systrap` engine keeps fewer idle stubs, and a caller can name the DNS servers of the host.

### Features

- **Android hosts**: `rungv` builds for `android/arm64` and runs the Linux `systrap` engine inside an app, as `untrusted_app` (GVXIP-006). Android denies the read of `/proc/sys/vm/mmap_min_addr`, so the Android build measures the lowest guest address with `MAP_FIXED_NOREPLACE`; before, the package `init` panicked. A stub has at most 2 sysmsg threads on Android, because Android kills the processes of an app above 32 (the phantom process limit) and each sysmsg thread is a process. A stub that dies by a `SIGKILL` that the Sentry did not send now ends in an engine fault that names that limit and the switch for each Android version (`docs/cli.md` section 12). `tools/androidprobe` and its test app report the host facts that the engine needs, from inside an app. CI builds `android/arm64`.
- **Early error for a host that denies executable memory**: the Linux `systrap` engine maps guest code from the memory file of the kernel with `PROT_EXEC`. On Linux and Android, `gvx.New` now maps one page of that file with `PROT_EXEC` before the first guest starts. A host whose seccomp or SELinux rules deny it gets an error that names the cause, not a guest crash. `vm.memfd_noexec` does not deny such a mapping: it controls only `execve` of a memfd, and the smoke guest passes with each of its values.
- **`--host-dns`**: `rungv run`, `rungv pull`, and `rungv save` take `--host-dns IP[:PORT]`, and `gvx.Config` has the field `HostDNSServers`. A host without `/etc/resolv.conf`, such as an Android app, could not resolve a registry name. `rungv run` failed with `lookup registry-1.docker.io on [::1]:53: connection refused`. The DNS relay of the guest answered `SERVFAIL`. The servers now replace the discovery of the host resolver for the relay in `-net=nat` and `-net=wg` modes. They do the same for the registry requests of an image pull. The registry client uses its own resolver, so no process-wide resolver changes. An embedder with its own layer cache calls `oci.LayerCache.SetDNSServers`. `docs/cli.md` section 5.2 states the rules.
- **Android library and sample app**: `android/library` adds the Java class `dev.gfire.gvx.Gvx`. It starts `rungv` as `librungv.so` from the native library directory of the app, so the start resolves no path that the app can write. It passes the files and cache directories of the app, and the DNS servers of the active network with `--host-dns`. `android/sample` runs one `rungv` command in a foreground service. `scripts/android/build-sdk.sh` builds `gvx-android.aar` and the sample APK. The release workflow publishes both in `rungv-<tag>-android-arm64.tar.gz`; the sample APK has a debug signature.
- **Linux `systrap` on a host with 16 KB pages**: the engine runs 4 KB guest pages on an `arm64` kernel with 16 KB pages, such as an Android 15 or 16 device. The regions of the engine start and end on host pages. A sub-block layer maps each 16 KB block directly when its four guest pages are contiguous and aligned in one file, and through a composite copy otherwise; the Sentry runs a guest store into a copy. A block of private pages next to unmapped pages or a guard page maps directly, and the guest can access the unused pages of that block without a fault, as on a Linux kernel with 16 KB pages. Sentry writes reach the copies through the write reports of the memory file, which now work on Linux as on Windows. On the 16 KB Android 16 emulator, `alpine:3` with network access, a static Go program, and the guest probes `regprobe`, `sigframeprobe`, `forkprobe`, `cowprobe`, `brkgrow`, `codewrite`, and `spareprobe` pass. `python3 -I -c 'print(2)'` runs in 0.5 s. `GVX_SYSTRAP_SUBBLOCKS=1` runs the layer on a host with 4 KB pages, and CI uses it on `linux/arm64`.

### Changes

- **Bounded idle stub pool on Linux**: the `systrap` engine kept every released stub process for reuse, and nothing limited the pool. After a burst of guest processes, the host process kept up to one stub and one sysmsg process for each address space that the burst had used. The pool now keeps at most 4 to 32 idle stubs (`GOMAXPROCS` clamped to that range), and 2 on `android` builds. On a 4-CPU `linux/arm64` host, 2000 short guest processes and 400 more in 4 parallel jobs took 1.89 s with 4 idle stubs, 1.91 s with no bound, 1.99 s with 2, and 9.77 s with none. A release that finds the pool full kills the stub, reaps it with `wait4`, closes its seccomp listener, and releases its memory file ranges. A workload with more live guest processes than the bound still has one stub for each live address space. A build with many short guest processes can start more stubs than before, because it reuses fewer of them. `TestReleasedStubsStayWithinTheIdleBound`, `TestDestroyingEveryReleasedStubLeaksNothing`, `TestIdleBoundHoldsUnderConcurrentReleaseAndMapFile`, and `TestDefaultIdleBoundLimitsStubsToLivePlusBound` count the child processes, descriptors, mappings, and memory file usage of the host process.

## [v0.10.10032026110200] - 2026-11-08

This release fixes two failures of a Chromium build in `rungv`. Compilers on an `ext4lite` volume no longer die with `SIGBUS` or fail a `write` with `EFAULT`. A guest can unpack about 1,000,000 files into a `hostfs` bind mount.

### Bug Fixes

- **`SIGBUS` and `EFAULT` on mapped files of a volume or a bind mount on Linux and Windows**: a compiler that ran from an `ext4lite` volume sometimes died with `SIGBUS`, and a `write` from a mapped file sometimes failed with `EFAULT`. A Chromium build on a Linux `systrap` host hit both. The cache of mapped files keeps each 64 KiB chunk in the kernel memory file, which the Sentry maps in slices of 1 GiB. When the lowest free range crossed the end of a slice, the chunk mapped to two blocks, and the cache refused it. Every process that loaded a chunk then failed until another allocation filled that range. The cache now skips such a range and allocates again. `TestTranslateAcrossAMemoryFileMappingBoundary` places the free range across the end of a slice.
- **`ENOSPC` while a guest unpacks a large tree into a bind mount**: `tar -xJf` of the Chromium source tarball, about 500,000 files, into a `hostfs` bind mount failed with `No space left on device` after about 300,000 entries. Every file and directory that the guest creates gets a `.gvx_meta` record, and the table of one workspace had a cap of 128 MiB of estimated memory. The cap is now 512 MiB, about 1,100,000 plain records. A guest that creates 400,000 files with Chromium-length paths got `ENOSPC` at file 280,000 before this release. A create beyond the new cap still fails with `ENOSPC`.

## [v0.10.10022026110200] - 2026-11-07

This release hardens the engines and the CI process. CI now runs the gVisor analyzers `checklocks`, `checkconst`, and `checklinkname`, and guest probes that check registers, signal frames, `fork`, `exec`, and code rewrites on every backend. The probes and an audit of process-wide state found and fixed per-sandbox memory accounting, trampoline slot races of the Windows `systrap` engine, a half-patched system call site of the Linux `amd64` engine, TCP stalls after packet loss, and signal frame fields that differed from Linux.

### Tests

- **System call functions of the guest while their pages change**: the guest program `codewrite` has the new check `code-text-toggle`. One thread makes the pages of `syscall.Syscall`, `syscall.RawSyscall`, and `syscall.Getpid` writable and executable, writes one byte back to itself, and makes them executable only. Four more threads call those functions and verify the result. Linux leaves the code unchanged, so every call must return the process ID.
- **CPU state of a new process and a new thread**: the guest program `forkprobe` calls `clone` with every general purpose register, the vector registers, and the FP control state loaded, and the child stores its registers before it runs other code. A forked process and a thread (`CLONE_VM` and `CLONE_THREAD`) must start with all of them, and the parent must keep them. After `fork` and `execve`, the new program must start with the Linux defaults of the FP control state (`amd64`: `MXCSR` `0x1f80` and x87 control word `0x37f`; `arm64`: `FPCR` 0). `TestE2ESystrapForkState` runs it on every backend.
- **Signal frame contents**: the guest program `sigframeprobe` verifies the frame that the kernel builds for a signal handler. The handler copies the `ucontext` and the `siginfo` and then overwrites every register. The checks compare the copy with the registers of the interrupted thread: the general purpose registers, the program counter, the stack pointer, the signal stack and mask, and the vector and FP record (`amd64`: the `xsave` area with its software bytes, magic words, and `XSTATE_BV`; `arm64`: `fpsimd_context`, `esr_context`, and the end marker). They cover a signal in user code, a store to a read-only page and to an unmapped page (`si_code`, `si_addr`, trap number, error code, `CR2`, `fault_address`, and `ESR`), a system call that restarts, and a system call that returns `EINTR`. A handler that edits the frame must change the general purpose, vector, and FP control registers after `sigreturn` (X0 stays on arm64), and an edited program counter must skip a faulting instruction. `TestE2ESystrapSignalFrame` runs it on every backend.
- **Register state across events**: the guest program `regprobe` fills every general purpose register, the vector registers, and the FP control registers with distinct values, then lets a system call, a page fault, or a signal happen. The signal arrives in user code, in a blocking call that returns `EINTR`, in a blocking call that restarts, and in a fault that a `SIGSEGV` handler resolves. The handler overwrites every register, so only a correct `sigreturn` restores them. `TestE2ESystrapRegisterState` runs it on every backend. The package `internal/acceptprog/guestcpu` holds the assembly for `linux/amd64` (RAX to R15, XMM0 to XMM15 and YMM0 to YMM15 when the CPU has AVX, MXCSR, and the x87 control word) and `linux/arm64` (X0 to X30, V0 to V31, FPSR, and FPCR).
- **Code rewrites from several threads**: the guest program `codewrite` has the new check `code-churn-threads`. Four threads rewrite a code page between `mprotect` calls, run it, and replace it by a new mapping at the same address. Two more threads change the permissions and the mapping of the pages beside the code pages. A swapper replaces the page that a runner thread executes by a mapping of one of two memory files with the same code. The code calls `getpid`, so an engine that patches system call instructions must patch and unpatch them under this load. Each run must return the result of the latest version. `TestE2ESystrapCodeWrites` runs the check on every backend.
- **Flaky `cpu.max` test**: `TestE2ECPUMaxEnforcement` failed on a hosted `windows/arm64` runner and on a loaded `hvf` host. The Sentry bills the wall time of each run of a thread. The old checks read a busy Go program, and each wake-up of its runtime monitor billed the time that the host needed to run it. One busy loop read 1.06 to 1.17 CPU on the runner and 1.5 CPU on a loaded macOS host. The checks "max gives one CPU", "above demand never throttles", and the loop without system calls now run a static loop with one thread. It reads 1.000 CPU in 30 runs on the runner. The check "small quota" compared the loop counts of a loop at a tenth of a CPU and of a loop that never sleeps. On an Apple CPU, a native loop that runs 10 ms and sleeps 90 ms makes 0.02 of those iterations. A second version compared with a loop of the same duty cycle. On two `windows/amd64` runs that loop made about half of the expected progress, and the check failed with shares of 1.9 and 1.833. The cause is probably a change in the speed of the host CPU between two windows. The check now runs a clock loop, which measures its running time with the clock of the guest. It asserts four values. The billed time is 0.07 to 0.13 CPU. At least 0.8 of the periods throttle. The time held back is 0.80 to 0.97 of the wall time. The running time is 0.75 to 1.2 of the billed time. The share is 0.86 to 0.98 on `hvf`, on `windows/amd64`, and on `windows/arm64`. The Sentry code did not change.
- **gVisor analyzers in CI**: the job `build, vet, and audit` now runs `checklocks`, `checkconst`, and `checklinkname` on every package for the five targets. A lock annotation violation, a changed assembly offset, or a mismatched `//go:linkname` fails CI. `scripts/gvisorlint.sh` runs the same check locally, and `docs/gvisorlint.md` states how to fix a finding. The first run reported annotation gaps and lock calls that tests skip. It led to the annotations `+checklocksacquire`, `+checklocksrelease`, and `+checklocksforce` on lock helpers, closures, and `TryLock` calls, and it split the atomic policies of `Stack.fib` from the rules that `routeMu` guards.

### Bug Fixes

- **Close of a Windows named pipe listener of the shim**: `go-winio` `0.6.2` can block `win32PipeListener.Close` forever. Its listener routine takes the close request while a pending connect ends with an error other than "closed". The routine does not record the close. It waits for a second request, and `Accept` can return a raw `ERROR_OPERATION_ABORTED`. `TestWindowsLogPipeRejectsCrossInstanceCollision` hung for 10 minutes on `windows/amd64` in CI. Every pipe listener of the shim (task, stop, and log) now repeats `Close` until the routine exits. `Accept` returns `net.ErrClosed` after `Close`. `Close` gives up after 5 seconds and returns an error. The log sink then does not wait for its accept goroutine. The stop server and the shutdown of the shim wait at most 5 seconds after the drain deadline for an accept loop that does not return. `TestWindowsPipeListenerCloseRacesPendingConnect` uses the real listener.
- **Half patch of a system call after a mapping swap on Linux `amd64`**: the `systrap` engine of Linux patches a `mov $nr,%eax; syscall` site in three writes. It looked up the frame of the site again for each write. A guest thread could replace the mapping of the page between two writes, for example with `mmap` and `MAP_FIXED` of a memory file. The first writes then went into the old frame and the last writes went into the new frame. The old frame kept the invalid byte `0x06` in place of `syscall`, and the guest died with SIGILL when it ran that frame again. `code-churn-threads` failed in 15 of 300 runs on a hosted `linux/amd64` runner with debug logging. The three writes of a patch and of an unpatch now run in one call of the new method `MemoryManager.WithPinnedMappings`. A thread that replaces the range waits for the call. The patch also compares the site with the `mov` and `syscall` that trapped, and it skips the patch when another thread changed the code.
- **Lost reply of `Shutdown` and `ShutdownSandbox`**: the shim closed the connection right after it wrote the reply. The ttRPC `1.2.7` client cancels its context when it reads end-of-file. If the goroutine of the call did not yet take the queued reply from its stream, the call returned `ttrpc: closed` for a successful shutdown. The shim waited 20 ms to hide this, and `TestShutdownReplyDrainsBeforeServerShutdown` failed on loaded `linux/arm64` and `windows/arm64` runners. A connection that wrote a response now stays open until the peer closes it or one second passes, and the drain waits for it. A client that keeps its connection open after a reply delays the exit of the shim by up to one second. `TestShutdownReplySurvivesClientCallLag` delays the call goroutine of a real ttRPC client and failed in 7 of 20 runs before the fix.
- **`uc_stack.ss_flags` of a signal frame**: the kernel set `SS_ONSTACK` whenever the handler ran on the alternate signal stack. Linux sets it only when the interrupted code ran on that stack, so a program that checks the flag to detect a nested signal saw a wrong value. The flag now follows Linux in both directions: a handler without `SA_ONSTACK` that interrupts code on the alternate stack also sees `SS_ONSTACK`. The guest program `sigframeprobe` checks it on every backend.
- **Threads that continue inside a patched system call on Windows `amd64`**: a thread could start at the return address of a patched `syscall`, or return from a slot, while another thread patched the page. The patch covered that address with a `jmp`, and the guest died with SIGILL in `syscall.rawSyscallNoError`. A guest that changed the protection of its own text caused this, and so did a signal handler that returned to an interrupted call. The engine now keeps every patch away from the addresses where threads continue. A site keeps its older form or its trap until the next patch of the page.
- **Trampoline slots of the Windows `systrap` engine**: a thread could run a trampoline slot, or trap in it, after another thread freed the slot and a new patch reused its bytes. A guest drops its patched pages with `munmap`, `mprotect`, a write to a writable and executable page, the copy-up of a running binary in an overlay, or `exec`. The guest then died with SIGSEGV or SIGILL, or the engine reported "the stub trapped from unknown slot". The engine now keeps a freed slot until every thread of the process passed a trap or a park after the free. When such slots hold 4096 allocation units, a new patch keeps its trap sites. The guest stays correct and runs slower for a while.
- **`XSTATE_BV` of the amd64 signal frame on Windows `systrap`**: the xsave header of a signal frame had `XSTATE_BV = 0x4` while the legacy area held live x87 and SSE registers. A consumer that honors `XSTATE_BV`, such as `XRSTOR` in user code or a debugger, treated x87 and SSE as the initial state. The engine now sets the x87 and SSE bits every time it copies the vector state of a thread. `sigframeprobe` requires these bits.
- **Memory accounting of each sandbox**: a process that runs two sandboxes gave one memory accounting to both. The memory cgroups of two sandboxes have the same IDs, so `memory.current`, `memory.stat`, the root `memory.stat`, and `AnonPages` of `/proc/meminfo` showed the memory of both sandboxes. The `memory.max` enforcer of a sandbox ended a process that used less than its limit when another sandbox held memory in a cgroup with the same ID. Each sandbox now has an accounting that belongs to its memory file. The readers, the enforcer, the memory guard, and the WireGuard memory charge use it. `TestE2EMemoryAccountingIsPerSandbox` runs the case on every backend.
- **Engine fault of the right sandbox**: the SDK kept the cause of the last engine fault in one variable for the whole process. A process that runs two sandboxes could return `ErrEngineFault` with the cause of the other sandbox. It could also return the exit code 137 without the error, because the other sandbox started and cleared the cause. The kernel of each sandbox now keeps its own cause (`kernel.Kernel.TakeEngineFault`), and the SDK reads it from the kernel of the sandbox that ended.
- **Shared budget of watched host objects**: the cap of watched objects of a `hostfs` workspace follows the descriptor limit of the whole process. A process with two sandboxes allowed twice that many pinned descriptors, so a guest that watched many directories could make every open of the other sandbox fail with `EMFILE`. All workspaces of a process now share one budget. A watch beyond the budget fails with `ENOSPC`, and a closed workspace gives its slots back.
- **TCP loss detection on Windows**: the default clock of a network stack changed once for each timer interrupt of the host. The period is 2 ms on a hosted `windows/arm64` runner and 15.6 ms at most. Events of one burst had equal timestamps, so RACK marked segments as lost again for each acknowledgement. Each segment was sent about 25 times within 4 ms, the receive buffer of a UDP socket overflowed, and the connection ended with a timeout. The default clock now reads `QueryPerformanceCounter` on Windows, which changes every 100 ns. A WireGuard transfer through `-net=wg` stalled on a loaded `windows/arm64` host because of this.
- **TCP transfer that stops for ever after packet loss**: a loss recovery could leave the count of packets in flight below the real count. The last segments of the stream were then lost, and the connection waited without a limit. The sender started the retransmit timer only when that count was above zero. It now keeps the timer while data is unacked, as RFC 6298 section 5.1 requires. The stall showed in WireGuard transfers on a loaded host, where a UDP socket drops datagrams. It affected the `-net=wg` backend and the WireGuard link of the guest kernel.

## [v0.10.10012026110200] - 2026-11-07

This release fixes a regression of `v0.10.10002026110200`: a signal corrupted the floating point registers of an arm64 guest on Linux and macOS hosts. It also stops the `TaskSize` search after one probe on a host with a hardware address space size.

### Bug Fixes

- **arm64 floating point state after a signal**: in `v0.10.10002026110200` a signal and its `sigreturn` corrupted the floating point registers of an arm64 guest. On a Linux host, FPSR and FPCR became `0x46508001` and `0x210`, so the divide-by-zero trap was on and `1.0/0.0` raised `SIGFPE` on a CPU that traps. On macOS, the low 64 bits of V0 changed. The signal frame code read the floating point state as a whole `fpsimd_context` record, but the platforms keep only its body, and `hvf` kept V0 to V31 first. Every arm64 platform now keeps FPSR, FPCR, and V0 to V31 in this order, and the signal frame code converts the fields one by one. `rungv` with `systrap` inside a `gvx` guest on arm64 also gets the right floating point state in its stub.

## [v0.10.10002026110200] - 2026-11-07

This release runs `rungv` with the `systrap` engine inside a `gvx` guest on Linux amd64 and arm64, and inside upstream `runsc` on Linux amd64. The guest kernel now gives the signal frames, the fault information, the mmap errors, and the ptrace behavior that an inner Sentry needs, as Linux does.

### Features

- **`rungv` inside a `gvx` guest and in upstream `runsc`**: `rungv run -platform=systrap` runs inside a `gvx` guest on Linux amd64 and arm64, and on macOS arm64 with `-platform=hvf`. It also runs inside Docker with `runsc-kvm` and `runsc-systrap` on Linux amd64. The arm64 case in `runsc` does not run, because the arm64 signal frame of `runsc` has no `fpsimd_context` record. `docs/cli.md` section 11 lists the flags, the results, and the limits. The guest kernel now meets what the stub of an inner Sentry needs:
  - An unaligned `MAP_FIXED` mmap above the task size fails with `ENOMEM`, as in Linux. The size probe of the inner Sentry depends on it.
  - The arm64 signal frame holds the `fpsimd_context` record, the `esr_context` record of a fault, and the end marker. `sigreturn` loads the floating point registers from the frame. Before this release the stub stopped with a wrong magic number, or looped for ever on the missing end marker.
  - The amd64 signal frame of a `SIGSEGV` or `SIGBUS` from a page fault holds the trap number 14 and the page fault error code, as in Linux.
  - `PTRACE_SETREGS`, `PTRACE_SETREGSET`, and `PTRACE_POKEUSER` tell the address space when they change the `GS` base on amd64, as `arch_prctl` does. The `systrap` engine then removes its syscall patches that use `GS`. Before this release a thread that a tracer attached to died in a patched syscall.
  - The host address space size is a search, not a list. It works below the hardware size and on a host that is a Sentry.
  - The stub filter allows any `val3` in the futex wake of the sysmsg code.
  - A stub unmaps its address space around a sealed mapping of the host kernel.
  - The syscall thread of a stub on amd64 calls `arch_prctl(ARCH_SET_GS)` once, so that an upstream `runsc` host removes its syscall patches from the stub.
  - A fault that a host reports with the error code 0 (amd64) or the ESR value 0 (arm64) gets an inferred access: an instruction fetch when the fault address equals the instruction pointer, a read first, and a write for the second fault at the same instruction and address. Linux never reports 0 for a page fault, so no other host takes this path.
- **`TestE2ENestedRungvInRungv`**: runs `rungv` with `systrap` in a `rungv` guest.
- **`TestE2EPtraceGSBaseKeepsPatchedThreadAlive`**: attaches to a running thread, sets its `GS` base with each ptrace request, and verifies that the thread keeps running its patched syscalls.

## [v0.9.10012026110200] - 2026-11-07

This release fixes the memory limit of a sandbox in a process with several sandboxes and a race of the Windows `systrap` engine. CI now runs the same tests on `windows/arm64` as on `windows/amd64`, with the race detector on `windows/amd64`.

### Bug Fixes

- **Memory limit of a sandbox**: `Resources.MemoryBytes` now counts only the memory of its own sandbox. The limit counted the memory of every sandbox in the process, so an SDK user that ran several sandboxes in one process saw `ErrMemoryLimit` in a sandbox that stayed far below its limit.
- **Registry tests on a host without a hypervisor**: `TestE2EGateM2BusyboxIsStatic`, `TestE2EGateM2BusyboxAshInteractive`, `TestE2EGateM3ArchitectureSelection`, `TestE2EGateM4TortureUnderDefaultLockdown`, and `TestE2ERealLinuxBusyboxPythonNodeAcrossBackends` named the `whpx` backend and failed on the `windows-11-arm` runner, which has no hypervisor. They now skip there when `GVX_ALLOW_NO_HYPERVISOR=1`.
- **Windows `systrap`**: a guest no longer stops with "the stub trapped from unknown slot" when one thread makes a system call while another thread changes the memory of the same code page. The Sentry kept no record of a freed trampoline slot, so it could not decode a trap that a thread published just before the free. A freed slot now keeps its record until a new slot reuses its bytes. The thread of such a trap resumes through the Sentry and not through the freed slot, because a new slot can overwrite the slot bytes at any time.

### Tests

- **Weekly Windows scope**: the Windows jobs of `e2e-images.yml` run every registry gate, as the Linux jobs do: one step for `go test ./e2e` without `TestE2EK3s*`, and one step for the k3s tests. `windows-latest` runs each gate on `systrap` and `whpx`. `TestE2EK3sMultiNodeMixedKernels` and `TestE2EK3sConformance*` stay Linux-only: the first needs a native k3s server, and the second runs on `linux/amd64` only because of its cost. `TestE2EK3sMultiNodeControlPlaneFailover` does not run on `windows-11-arm`: it failed in every run there, because three k3s servers saturate the four cores and the first server loses its leader election when the second joins. It passes on `windows-latest`.

## [v0.9.10002026110200] - 2026-11-06

This release makes a `gvx` node a fuller Linux node for Kubernetes. NetworkPolicy works with `kube-router` and Calico through IP sets. The `wireguard` link, the connection tracker, the kernel log, `/proc/diskstats`, and policy routing follow Linux. Limits without a Linux knob are gone, and host-side values are tunable with `--tune`. It also adds `--host-ca-certs` and fixes several bugs of nested and overlay use.

### Features

- **`--host-ca-certs`**: `rungv run --host-ca-certs` and `Config.HostCACerts` make the guest trust the root certificates of the host, for a host behind a proxy that inspects TLS or a host with a private registry. The flag is off by default. `rungv` reads the roots before the host lockdown: from `SSL_CERT_FILE`, `SSL_CERT_DIR`, or the system bundle on Linux; from the System, SystemRootCertificates, and login keychains with the SSL trust settings of the user, admin, and system domains on macOS; and from the `ROOT` store on Windows. `SSL_CERT_FILE` and `SSL_CERT_DIR` add roots on every host OS.
  - At the start, the sandbox appends the roots that an image bundle lacks to each bundle that exists (`/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`, and the RHEL and SUSE paths). An image without a bundle gets `/etc/ssl/certs/ca-certificates.crt`. The roots that no image bundle holds also become `gvx-host-*.crt` files in `/usr/local/share/ca-certificates` and `/etc/pki/ca-trust/source/anchors`, so `update-ca-certificates` and `update-ca-trust` keep them. The writes go to the layer above the image. A path below a mount stays as the mount shows it.
  - Only guest processes trust the roots. A container that `dockerd` starts does not. `docs/docker-engine.md` section 6 shows how to give a container or a build the root, and `docs/cli.md` section 4.10 lists the rules. The sections 6.x of `docs/docker-engine.md` move to 7.x.
- **Calico on k3s**: Calico 3.28 in the VXLAN mode with the legacy iptables back end runs on a k3s node (`TestE2EK3sCalico`). `docs/kubernetes.md` has the procedure and the limits.
- **Policy routing**: `ip rule` (RTM_NEWRULE, RTM_DELRULE, RTM_GETRULE), several routing tables, route metrics, protocols, scopes, and the route types blackhole, unreachable, prohibit, and throw. The guest follows the lookup order of Linux, including `fwmark`, `suppress_prefixlength`, and `goto`. `wg-quick` with AllowedIPs 0.0.0.0/0 works.
- **`SO_MARK` in the route lookup**: The mark of TCP, UDP, raw, and ICMP sockets and of the WireGuard link (`fwmark`) selects the route.
- **iptables for Calico and `wg-quick`**: The match `rpfilter`, the goto flag of a rule (`-g chain`), a rule without a target, the target `CONNMARK` (revisions 1 and 2), and the match `connmark`. A tracked connection has a mark that `conntrack -L` and ctnetlink show.
- **`rp_filter` on IPv4 input**: The sysctl `net.ipv4.conf.*.rp_filter` takes effect on IPv4 input (strict and loose), with `src_valid_mark`.
- **Proxy ARP and conf sysctls**: A link answers proxy ARP requests. New sysctl files are `conf/*/proxy_arp`, `src_valid_mark`, `conf/<link>/forwarding`, and `neigh/*/proxy_delay`.
- **Queue counts of a new link**: `RTM_NEWLINK` accepts `IFLA_NUM_TX_QUEUES` and `IFLA_NUM_RX_QUEUES`.
- **`net/ipv4/conf/{all,default,<link>}/rp_filter`**: Calico reads `conf/default/rp_filter` at start. Before this release the file did not exist, and Calico failed with `could not determine default rp_filter setting`. The files store any integer and start at 0. A link follows `conf/default` until a write to its file, and a write to `conf/all` reaches no link, as in Linux. A new network namespace copies `all` and `default` from the root namespace, and later writes stay in each namespace. `netstack.Stack.EffectiveRPFilter` returns the larger of `all` and the link value.
- **`ioctl(SIOCETHTOOL)` for offload features**: Calico Felix, the `ethtool` tool, `github.com/safchain/ethtool`, and `vishvananda/ethtool` read and change the offload features of a link. Before this release the ioctl returned `EOPNOTSUPP`, and Felix logged `failed to disable checksum offload: operation not supported` for `vxlan.calico`.
  - The commands are `ETHTOOL_GFEATURES`, `ETHTOOL_SFEATURES`, `ETHTOOL_GSSET_INFO` and `ETHTOOL_GSTRINGS` for `ETH_SS_FEATURES`, the get and set commands for checksum, scatter-gather, TSO, GSO, and GRO, `ETHTOOL_GFLAGS`, `ETHTOOL_SFLAGS`, `ETHTOOL_GDRVINFO`, `ETHTOOL_GLINK`, `ETHTOOL_GSET`, `ETHTOOL_GLINKSETTINGS`, `ETHTOOL_GPERMADDR`, and `ETHTOOL_GET_TS_INFO`. Other commands return `EOPNOTSUPP`, and a set command without `CAP_NET_ADMIN` returns `EPERM`.
  - Each link starts with the features of its Linux driver (loopback, veth, bridge, vxlan, wireguard, and `eth0`). A set then a get returns the new value. The dependency rules of Linux apply: switching `tx-checksum-ip-generic` off also turns scatter-gather, TSO, and GSO off, and switching it on brings them back. A feature that the driver fixes returns `ETHTOOL_F_UNSUPPORTED` or `EOPNOTSUPP`. The state follows a link into another network namespace and ends with the link. The features do not change how the guest sends packets.
- **`/sys/fs/bpf` and the file system type `bpf`**: the directory `/sys/fs/bpf` exists in every sysfs mount, as in Linux, and `mount -t bpf bpffs /sys/fs/bpf` works. Before this release `runc` failed with `mkdirat .../sys/fs/bpf: operation not permitted`, a hostPath of type `Directory` for `/sys/fs/bpf` failed, and the Calico init container `mount-bpffs` could not mount. `/proc/filesystems` lists `nodev bpf`, and `statfs` returns `BPF_FS_MAGIC`. The file system holds directories only, because the guest has no BPF objects to pin. `mkdir` of an existing name in sysfs now returns `EEXIST`, not `EPERM`.
- **IP sets, the match `set`, and the target `SET`**: the `ipset` tool, `kube-router`, and Calico create and use IP sets in the guest, and `k3s` now enforces a NetworkPolicy. Before this release `k3s` logged `Skipping network policy controller start, ipset save failed`, and a NetworkPolicy had no effect.
  - The subsystem `NFNL_SUBSYS_IPSET` of `NETLINK_NETFILTER` serves the protocol versions 6 and 7: `PROTOCOL`, `CREATE`, `DESTROY`, `FLUSH`, `RENAME`, `SWAP`, `LIST`, `SAVE`, `ADD`, `DEL`, `TEST`, `HEADER`, `TYPE`, `GET_BYNAME`, and `GET_BYINDEX`. `ipset restore`, batches of elements, and `-exist` work. An error message carries the request, as in Linux, so the tool decodes it. A listing has no size limit, because the socket sends one message for each read.
  - The set types are `hash:ip`, `hash:net`, `hash:ip,port`, `hash:net,port`, `hash:ip,port,ip`, `hash:ip,port,net`, `hash:net,net`, `bitmap:port`, and `list:set`, with the revisions of Linux 7.0. The options are `family inet` and `inet6`, `timeout`, `counters`, `comment`, `skbinfo`, `forceadd`, `maxelem`, `hashsize`, `bucketsize`, `netmask`, `bitmask`, and `nomatch` for the net types. A net set tests the longest prefix first, so a `nomatch` element of a longer prefix wins over a covering net. An element with a timeout expires. The sets belong to the network namespace.
  - Linux limits follow the Linux knobs. The default `maxelem` is 65536. The file `/sys/module/ip_set/parameters/max_sets` (default 256) sets the first size of the table of sets of each network namespace that starts after a write, and the table grows by 64 sets, as in Linux.
  - `-m set --match-set NAME src,dst` (revisions 1 to 4, with `!`, `--return-nomatch`, and the counter conditions of the revisions 3 and 4) and `-j SET` with `--add-set`, `--del-set`, `--exist`, `--timeout`, and `--map-set` (revisions 1 to 3) work for IPv4 and IPv6. `iptables-save` prints the rules back unchanged. A rule keeps a reference to its set, so `ipset destroy` fails with `Set cannot be destroyed: it is in use by a kernel component` until the rule ends. `iptables` finds a set by name through `getsockopt(SO_IP_SET)`.
  - `ipset swap` exchanges the data behind two names. A rule that names a set sees the new data at once, as in Linux.
- **Block statistics from real I/O in `/proc/diskstats`, `/proc/partitions`, and `/sys/block`**: the root image and each `ext4lite` volume are disks of the guest, and their counters count the I/O of the Sentry on the host file. Before this release `/proc/diskstats` had one disk, `vda`, that counted the read and write system calls of the processes. A socket, a pipe, or a terminal changed it, a volume had no disk, and cAdvisor in the `kubelet` could not map the file system of a volume to a disk.
  - The root image is `vda` (254:0) and it is read-only. Each mounted volume takes the lowest free name: `vdb` (254:16), `vdc` (254:32), and so on. A guest without an image has no `vda`, and its first volume is `vda`. The disk ends when the mount ends.
  - The files of a volume report the device number of the disk as `st_dev`. `/proc/<pid>/mountinfo` and `/proc/<pid>/mounts` show `/dev/vdb` as the mount source, and the directories of the root overlay report 254:0. `/proc/diskstats`, `/proc/partitions`, `/sys/block/<disk>/{dev,size,stat,ro}`, `/sys/class/block/<disk>`, and `/sys/dev/block/<major>:<minor>` name the same numbers.
  - The counters have the 17 fields of Linux 5.5 and later, in sectors of 512 bytes. One `ReadAt` or `WriteAt` call of the volume engine on the image file is one request. One `Sync` call is a flush, and a `Truncate` call that shrinks the file is a discard. The times come from the monotonic clock, with the in-flight, I/O, and weighted times of Linux. The merged counts stay 0, because the Sentry has no request queue.
  - The root disk counts the file data that the EROFS driver takes from the image layers. A page of 4 KiB counts once, at its first read or its first guest mapping, as a page cache fill does on Linux, so a second read or a second `exec` of a file counts nothing. The writes of the guest to its root go to memory, so the sectors written of the root disk stay 0. The metadata of an image is not counted.
  - `/proc/<pid>/io` is unchanged and still counts the calls and bytes of each task.
- **A kernel log with `/dev/kmsg`, `dmesg`, and the OOM report**: the guest has a ring buffer of records, as the `printk` buffer of Linux. Each record has a sequence number, a facility, a level, a time in microseconds since boot, and one line of text. The oldest records leave when the ring is full. Before this release a read of `/dev/kmsg` never returned a record, `syslog(2)` returned fixed boot messages, and the OOM parser of `cAdvisor` in the `kubelet` had nothing to read.
  - `/dev/kmsg` follows `Documentation/ABI/testing/dev-kmsg`. Each open file has its own position, which starts at the oldest record. One read returns one record in the form `prio,seq,usec,-;text`. A read returns at most 2,048 bytes, and an escape is never cut. A buffer that is too small gives `EINVAL`, and the descriptor skips that record, as in Linux. While `kernel.printk_devkmsg` is `off`, every open fails with `EPERM`. A read after the ring dropped the record at the position gives `EPIPE` once and then continues at the oldest record. A read at the end gives `EAGAIN` on a non-blocking file, and it waits on a blocking file. `poll` reports `POLLIN` for a record, and `POLLERR` and `POLLPRI` after a drop. `lseek` moves to the oldest record (`SEEK_SET`), after the newest record (`SEEK_END`), or after the last record that `syslog(SYSLOG_ACTION_CLEAR)` cleared (`SEEK_DATA`).
  - A write may start with `<N>`, where N is the facility shifted by three bits, ORed with the level. A write without the prefix has the facility user and the level 4. A write splits at each newline into one record for each line. A write of more than 1,024 bytes fails with `EINVAL`. The sysctl `kernel.printk_devkmsg` (`on`, `off`, or `ratelimit`, default `ratelimit`) selects the mode. In the mode `ratelimit`, each open file may write 10 times in 5 seconds. A write that passes the limit succeeds and adds no record. When the file closes, the kernel records `comm: N output lines suppressed due to ratelimiting` (level 4) for the N writes that it dropped. A write needs no capability beyond the mode 0644 of the device. A read needs `CAP_SYSLOG` when `kernel.dmesg_restrict` is 1. That sysctl is 0 by default.
  - `syslog(2)` serves `READ`, `READ_ALL`, `READ_CLEAR`, `CLEAR`, `CONSOLE_OFF`, `CONSOLE_ON`, `CONSOLE_LEVEL`, `SIZE_UNREAD`, and `SIZE_BUFFER` from the same ring, in the text form `<prio>[ sec.usec] text`. `CONSOLE_OFF` saves the console level, `CONSOLE_ON` restores it, and `CONSOLE_LEVEL` drops the saved level. A call walks back from the newest record and formats only the records that fit in its buffer. The busybox `dmesg` and `dmesg -c` work. The files `/proc/sys/kernel/printk`, `printk_devkmsg`, and `dmesg_restrict` show and set the values.
  - The tunable `kernel.log_buf_len` (default 128 KiB, range 4 KiB to 2 GiB) sets the ring size. The guest rounds it up to a power of two, and `SYSLOG_ACTION_SIZE_BUFFER` returns the result. The ring holds one record for each 32 bytes of its size at most, as the ring of Linux does. The boot messages of gVisor are the first records of the ring in `rungv`. The `runsc` loader does not write them, so the log of `runsc` starts empty.
  - A kill by `memory.max` writes the three lines of the Linux OOM killer, so the OOM parser of `cAdvisor` finds them: `<comm> invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=N` (level 4), `oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=NAME,mems_allowed=0,oom_memcg=PATH,task_memcg=PATH,task=COMM,pid=PID,uid=UID` (level 6), and `Memory cgroup out of memory: Killed process PID (COMM) total-vm:N kB, anon-rss:N kB, file-rss:0kB, shmem-rss:0kB, UID:N pgtables:0kB oom_score_adj:N` (level 3). A cgroup with `memory.oom.group` also gets `Tasks in PATH are going to be killed due to memory.oom.group set` and one `Killed process` line for each other process. The Sentry cannot split the resident set, so `anon-rss` holds all of it.
- **`-j LOG`**: the target takes `--log-level` and `--log-prefix`, keeps the rule for `iptables-save`, and lets the packet go on. A rule in the root network namespace writes one line to the kernel log of the guest (`dmesg`, `/dev/kmsg`) at the level of the rule. The line has the format of `nf_log_syslog`: the prefix, `IN=` and `OUT=` with the interface names, `MAC=` for a packet that came in, the fields of the IP header, and the fields of the TCP, UDP, or ICMP header. An IPv6 line prints the addresses as eight groups of four digits, the traffic class in decimal, and the protocol of the transport header after the extension headers. Linux logs only from the initial network namespace unless `nf_log_all_netns` is set, so a rule in a namespace that the guest creates writes nothing to `/dev/kmsg`. It writes only to the debug log of the Sentry. A rule that nobody reads formats no line.
- **`iptables` matches `icmp`, `icmp6`, `limit`, and `physdev`, and the target `NFLOG`**: `kube-router` and Calico Felix program these rules, and each one made `iptables-restore` fail with `Invalid argument` or `No chain/target/match by that name`. The whole network policy sync then failed.
  - `-p icmp --icmp-type` and `-p icmpv6 --icmpv6-type` select ICMP packets by type and code range, with `!` inversion. A fragment with an offset never matches, and a packet with a truncated ICMP header is dropped, as in Linux. The type `any` matches every IPv4 ICMP type. The IPv6 match has no wildcard, as in Linux.
  - `-m limit --limit N/unit --limit-burst B` is a token bucket for each rule. It uses the monotonic clock of the network stack. `iptables-save` prints `--limit` and `--limit-burst` again.
  - `-m physdev` matches a frame that a bridge switches between two of its ports, with `--physdev-in`, `--physdev-out`, `--physdev-is-in`, `--physdev-is-out`, `--physdev-is-bridged`, and `!`. A packet that the IP layer routes through the bridge is not bridged. Linux rejects `--physdev-out` and `--physdev-is-out` in a chain that the OUTPUT hook reaches, unless `--physdev-is-bridged` is also set. The stack rejects them as well.
  - `-j NFLOG --nflog-group N` accepts the rule, checks the size, flags, and prefix as Linux does, and keeps the rule for `iptables-save`. The stack has no NFLOG listener, so no group receives a packet, and the target never drops or changes one.
- **One registry of host-side tunables**: every limit and time value of the host process that Linux has no knob for now has a dotted name, a type, a default, a range, and a unit in `pkg/gvx/tuning`. The SDK field `gvx.Config.Tuning`, the flags `--tune KEY=VALUE` (repeatable) and `--tune-file FILE` of `rungv run`, `pull`, `load`, `save`, `images`, `inspect`, `rmi`, and `tag`, the command `rungv tune list`, and the table in [`docs/cli.md`](docs/cli.md), section 3.3, come from the registry. An unknown key, a bad value, and a value outside the range are errors that name the key and the range. The test `TestDocsMatchRegistry` keeps the table equal to the registry.
  - Inventory: `net.nat.mtu`, `net.nat.udp_sessions`, `net.udp.idle_timeout`, `net.nat.dial_timeout`, `net.nat.syn_backlog`, `net.dns.timeout`, `net.dns.upstream_timeout`, `net.forward.udp_sessions`, `net.forward.guest_dial_window`, `net.forward.guest_dial_interval`, `net.forward.max_port_range`, `net.wg.queue_length`, `net.wg.resolve_timeout`, `memory.guard.poll_interval`, `memory.guard.host_poll_interval`, `memory.cgroup.poll_interval`, `memory.cgroup.idle_poll_interval`, `memory.cgroup.scan_ratio`, and eight `oci.max_*` size budgets with `oci.registry_idle_timeout`.
  - No package keeps a global setting: each sandbox holds its own `Values`. `Config.Tuning` reaches `netbackend`, the memory guard, the `memory.max` enforcer of the Sentry, and the layer cache through the sandbox. The enforcer state belongs to the cgroup2 filesystem of the kernel, so it ends with the sandbox.
- **The guest can change the MTU of a link**: `ip link set dev eth0 mtu N` (`RTM_SETLINK` with `IFLA_MTU`) and the busybox `ip` and `ifconfig` (`SIOCSIFMTU`) work on `eth0`, on veth links, and on bridges. `eth0` accepts 68 to 65535, or 68 to 65503 in the `wg` network mode (68 to 1984 on Windows), and a veth link or a bridge accepts 68 to 65535. A value outside the range fails with `EINVAL`, as on Linux. Each end of a veth pair has its own MTU. A link with an MTU below 1280 loses its IPv6 addresses and routes, and it accepts no IPv6 address until the MTU is 1280 again, as on Linux. `eth0` starts with 1500 or with `net.nat.mtu`. In the `wg` network mode it starts with the `MTU` key of the WireGuard file and tells `wireguard-go` about each change. `/sys/class/net/eth0/mtu` and `ip link` show the new value. A change of `lo` succeeds and keeps 65536.

- **`wireguard` link state**: a new link is down and owns no UDP socket, as on Linux. `ip link set wg0 up` opens the two UDP endpoints on the listen port, starts the peers, and sends the keepalives. `ip link set wg0 down` closes the endpoints, stops the peers, and keeps the configuration. No packet crosses the tunnel, and the port is free. `wg-quick up` and `wg-quick down` work as before.
  - A listen port of 0 becomes a free port at the first up. The port stays after a down, and the next up binds it again. `wg show` prints it while the link is down, as on Linux.
  - A busy port fails `ip link set up` with `EADDRINUSE` and leaves the link down. A change of the port on a link that is down only stores it. On a link that is up, the device binds the new port before it closes the old one. A busy port then leaves the device as it was.
  - The link reports `<POINTOPOINT,NOARP>` while down and `<POINTOPOINT,NOARP,UP,LOWER_UP>` while up. The state is `DOWN` or `UNKNOWN`, as Linux reports for a device without a carrier. The link has no link-layer address, so `ip link` prints `link/none`.
  - `ip link add wg0 up type wireguard` and a request with `IFF_UP` work. A move of the link to another network namespace brings it down, as Linux does.
  - A request applies the namespace, the name, the address, and the MTU first and the flags last, as `do_setlink` does. `ip link set wg0 mtu 10 up` fails and leaves the link down. The MTU of a `wireguard` link stays between 68 and 2,147,483,536. `/sys/class/net/wg0/operstate` prints `unknown` while the link is up, and `address` is empty.
  - `ip route add ... dev wg0` on a link that is down fails with `ENETDOWN`, as `fib_check_nh` does. The same holds for every link that is down.
  - A device that the guest deleted answers `ENODEV` to a late request and charges no memory.
  - The UDP endpoints belong to the namespace that created the link, also after `ip link set wg0 netns X`. The end of that namespace closes them. The device keeps its configuration, and a later up fails with `ENONET`.
- **`wireguard` fwmark**: the mark of the link marks every encrypted packet of the device. An iptables rule with `-m mark --mark 0x51` in the OUTPUT chain matches the packets of `wg0`. `wg set wg0 fwmark off` removes the mark. The sockets of the device get the mark with `SO_MARK`. Only a rule matches the mark: the stack has no policy routing, so `ip rule fwmark` is not available.
- **`wireguard` links and peers without a fixed limit**: a sandbox can have any count of `wireguard` links. A device can have up to 1,048,576 peers, which is `MAX_PEERS_PER_DEVICE` of Linux. A peer beyond that limit fails with `ENOMEM`, as in Linux. The 256 links and the 4,096 peers that v0.8.10002026110200 allowed are gone.
  - A device and each of its peers charge an estimate of their memory to the memory accounting of the sandbox. A device charges 64 KiB and 48 KiB for each CPU. A peer charges 32 KiB. A sandbox with `-m` reaches its memory limit when it creates too many links, as it does with any other memory. A device or a peer that does not fit in the memory of the host fails with `ENOMEM`.
- **Generic netlink dumps of any size**: a dump now sends one chunk each time that the reader consumes a datagram. The dump never fills the receive queue and never fails with `ENOBUFS`. `wg show`, `wg show dump`, `wg showconf`, and `Device()` of `wgctrl` list a device with 10,000 peers. The first chunk has at most 3,776 bytes, so a reader with a 4,096-byte buffer reads it whole. A later chunk fills the largest buffer that the reader offered. The first message holds the port, the mark, the interface, and the keys, as in Linux. A peer whose allowed IP addresses exceed one message continues in the next message with its public key only. The peers come in the order of their creation.
- **Neighbor table thresholds**: `/proc/sys/net/ipv4/neigh/default` and `/proc/sys/net/ipv6/neigh/default` have `gc_thresh1`, `gc_thresh2`, and `gc_thresh3`. They start at 128, 512, and 1024, as in Linux. A write takes 0 to 2147483647, and the three values are not compared. `sysctl net.ipv4.neigh.default.gc_thresh3=4096` works.
  - The thresholds bound the dynamic entries of the ARP table and the ND table, counted over all links of a network namespace. A new dynamic entry starts a forced collection at `gc_thresh3` entries, or at `gc_thresh2` entries when no collection ran for five seconds. The collection removes failed entries, multicast entries, and stale entries that did not change for five seconds. A table that frees nothing at `gc_thresh3` refuses the entry and drops the packet, as `neighbor table overflow!` does in Linux. Static entries do not count.
  - This replaces the fixed limit of 512 dynamic entries for each link. Each network namespace has its own thresholds, where Linux has one table for the kernel. `gc_thresh1` is stored and has no other effect, because gvx has no periodic collection. [`docs/architecture.md`](docs/architecture.md) lists the other differences.
- **`xt_recent` module parameters**: `/sys/module/xt_recent/parameters/ip_list_tot` (100) and `ip_pkt_list_tot` (0) exist with mode 0400, as in Linux. `ip_list_tot` is the largest count of addresses in one `recent` list. `ip_pkt_list_tot` sets the time stamps of each address, as `recent_mt_check` does. The kernel owns the values, and every network namespace shares them.
  - gvx has no module load, so root can write the files while no `recent` list exists. A write while a list exists fails with `EINVAL`. The value 0 for `ip_list_tot` and 65536 or more for `ip_pkt_list_tot` fail with `EINVAL`, as `recent_mt_init` refuses them. Write the files before `kube-proxy` starts.
- **Connection tracker timeouts and limit follow Linux**: the `nf_conntrack` files of `/proc/sys/net/netfilter` now set the connection tracker. Before, they stored a value that the tracker never read. Every TCP connection had one of two fixed timeouts: five days when established, 120 seconds otherwise.
  - The timeout of each state is a file of its own. Each file has the Linux default and the range 0 to 8589934 seconds. The files are `nf_conntrack_tcp_timeout_{syn_sent,syn_recv,established,fin_wait,close_wait,last_ack,time_wait,close,max_retrans,unacknowledged}`, `nf_conntrack_udp_timeout`, `nf_conntrack_udp_timeout_stream`, `nf_conntrack_icmp_timeout`, `nf_conntrack_icmpv6_timeout`, and `nf_conntrack_generic_timeout`. Each network namespace has its own values. A connection keeps the timeout of its last packet, so a write changes a connection at its next packet. `conntrack -L` shows the time that is left.
  - A TCP connection follows the state table of Linux: `SYN_SENT`, `SYN_RECV`, `ESTABLISHED`, `FIN_WAIT`, `CLOSE_WAIT`, `LAST_ACK`, `TIME_WAIT`, and `CLOSE`. The new file `nf_conntrack_tcp_max_retrans` (3) and the timeouts `max_retrans` and `unacknowledged` shorten the timeout in two cases. One case is a repeated ACK. The other case is data that nobody acknowledged. A repeated SYN does not renew the timeout. A RST in answer to the first SYN deletes the connection. A UDP flow with a reply for two seconds uses `nf_conntrack_udp_timeout_stream` and becomes assured.
  - `nf_conntrack_max` is one value for the kernel, 262144 at the start, as on Linux. Every network namespace shows it, and only the root network namespace writes it. The value 0 means no limit. The same file exists as `/proc/sys/net/nf_conntrack_max`. When the table of a namespace is full, a new flow removes a connection that timed out or is not assured. Linux does this in `early_drop`. If none exists, the stack drops the packet and logs `nf_conntrack: table full, dropping packet`.
  - `nf_conntrack_count` counts the connections of the namespace, and `nf_conntrack_buckets` shows the bucket count 16384. Both are read-only.

### Bug Fixes

- **A packet through a link without an address could take the loopback address as its source**: the source address came from any link in random order, so a ping from the host to a pod could leave with the source 127.0.0.1 and the pod dropped it. The stack now takes the first address in the order of the link index and the loopback link last, as `inet_select_addr()` of Linux does.
- **A packet from the address of one link left through the default route of that link**: a socket bound to the address of `eth0` sent to a pod through the default route of `eth0`, although a host route to the pod through another link was more specific. The host could not reach a pod with a ping from the address of `eth0`. The first route now wins for a bound source address, as in Linux.
- **A reply to a pod failed beside the blackhole route of its block**: a node address could not answer a pod, because the lookup for the reply returned the error of the blackhole route that Calico adds for the pod block, and not the host route to the pod that comes before it. A pod could not reach the node address, the service of the API server, or `coredns`. The reply now uses the host route, as in Linux.
- **A route without a device failed with `ENODEV`**: `github.com/vishvananda/netlink`, and so Calico Felix, sends `RTA_OIF` 0 for a route that names no device, and the guest took 0 as an unknown link. Felix logged `Failed to add route` for the blackhole route of its own pod block. The value 0 now means no device. An IPv6 route of a type without a device belongs to `lo`, as in Linux.
- **Owner of a new file in an overlay upper layer on a volume**: a file, directory, socket, or link that a user created through an overlay whose upper layer lives on an `ext4lite` or `hostfs` volume belonged to root. The volume took the effective IDs of the creator. Overlayfs creates with the credentials of the mounter, which are root, and gives only the filesystem IDs of the caller, as Linux does. The user then could not change the mode of its own file, so `postgres:16-alpine` failed at `chmod` of its socket inside `docker:dind` on a volume. A new node now takes the filesystem IDs of the caller, as `inode_init_owner` does, on both volume drivers.
- **`systrap` failed to start in a sandbox that has a seccomp listener**: on Linux, a nested sandbox ended the start with `failed to install seccomp notify rules: device or resource busy`. The kernel allows one seccomp listener in the filter chain of a task, and an ancestor of the host process already had one. The engine now sees `EBUSY`, writes one warning, and runs the stub threads with the futex loop. The futex loop is slower than the listener. Other errors from the kernel still stop the start.
- **The MTU of a veth link read 14 bytes too small**: a new veth link reported 1486 and not 1500, because the MTU of the pair counted the Ethernet header. A change of the MTU also read 14 bytes less than the value set. A veth link now reports and keeps the value that the guest sets, as Linux does.
- **A guest with an MTU above 9216 lost UDP datagrams on macOS**: the host UDP sockets of the NAT relay, of the published UDP ports, and of the WireGuard socket refused a datagram above the default send buffer of 9216 bytes. The sockets now have a send buffer of 128 KiB on macOS.
- **IP set fixes**: adding an element to a set that is full of expired elements crashed the Sentry. A range on a `hash:ip` set with `netmask` made one element for each address and not for each network. A range operation held the lock of the set until it ended, so a packet test of that set waited for seconds. `-j SET --exist` removed the comment of the element. `--map-set` lost the packet information of a `list:set` member. `ipset create -exist` failed when only `hashsize` differed.
- **`iptables` could not read back the matches `mark` and `multiport`**: `iptables -S` printed `[unsupported revision]` for these matches, and an `iptables -I` on a table with a `multiport` rule broke the table. The later commands failed with `can't initialize iptables table 'filter': Incompatible with this kernel`. The table now reports the revision of each match, as in Linux. `kube-router` hit this fault at its first sync.
- **A packet for an address of another link is local**: a packet that arrived on one link for an address of another link passed the `FORWARD` chain, and the output link of that check was `lo` or `eth0` at random. It also needed IP forwarding, a TTL above 1, and it changed the IP options as a forwarded packet. Linux uses the weak host model: such a packet is local, so it passes `PREROUTING` and `INPUT` only, also with `ip_forward` at 0. The stack now does the same for IPv4 and IPv6, except for an IPv6 link-local address, which belongs to its own link. The reply follows the route table also without forwarding.
- **Dump of a large neighbor table or FDB**: `ip neigh show` and `bridge fdb show` failed with `EMSGSIZE` for a table of tens of thousands of entries. The dump now sends one chunk for each read, as the conntrack dump does.
- **IPv6 replies of a node that forwards packets**: an IPv6 packet for a local address of another NIC went to a random owner of the address, as IPv4 packets did before v0.8.10012026110200. A SYN-ACK to a pod could then leave through the default route instead of the bridge, and the pod got no answer. The stack now delivers such a packet on the NIC where it arrived, and the reply follows the route table, as in Linux.
- **`wg show` of a device with many peers failed with `ENOBUFS`**: a dump of more than 192 KiB, about 1,100 peers, failed. `wg show`, `wg showconf`, and `wgctrl` could not read a large device. A dump now has no size limit (see Features).
- **A guest on an `ext4lite` volume stopped when it read a symbolic link while another mount started**: `readlink` read the mount options while it held the lock of the file system. A mount operation held the mount lock of the VFS and waited for the lock of the file system, so each call on the volume waited for ever, including the background flush. The Sentry watchdog reported over 100 stuck tasks in `syncMapped`, and `TestE2EK3sCalico` on Windows reached its timeout. `readlink` now reads the mount options before it takes the lock.
- **`wg set` of a large configuration did work for the whole device in each request**: each request read and parsed the configuration of every peer. The work for N peers grew with N squared. A request now touches only the peers that it names.

### Behavior Changes

- **The connection table obeys `nf_conntrack_max`**: when the table is full, the stack now drops the packets of new flows. The tracker had no limit before. Each connection takes about 500 bytes, so the default of 262144 allows about 128 MiB of table. The tracker of `nftables` keeps the Linux defaults and has no limit.
- **A TCP connection starts at a SYN or an ACK**: a first packet with other flags, such as a FIN or a SYN-ACK, no longer creates a connection. This is the Linux rule with `nf_conntrack_tcp_loose` at 1. An ICMP error no longer renews the connection that it names.
- **`/sys/module/nf_conntrack/parameters/hashsize` starts at 16384**: it was 65536. The value is the real bucket count of the table, and `nf_conntrack_buckets` shows it. A write still only stores the value.
- **VXLAN FDB limit**: a `vxlan` link has no limit on its FDB by default, as in Linux. The cap of 65,536 entries and the cap of 1,024 remotes for each entry are gone. `IFLA_VXLAN_LIMIT` (`maxaddr` of `ip link`) is the only limit. It counts static and learned entries, and the value 0 means no limit. `ip -d link show` prints `maxaddr N` for a limit above 0. A new entry beyond it fails with `ENOSPC`. A request that changes the limit of an existing link fails with `EOPNOTSUPP`.
  - The FDB grows with the guest. An entry with one remote takes about 190 bytes. Set `maxaddr` on a link that an untrusted process controls.
- **Static neighbors have no limit**: a link had at most 65,536 static neighbors for each IP family, and one more failed with `ENOBUFS`. Linux has no such limit, so `ip -batch` can add 70,000 permanent entries.
- **A new `wireguard` link is down**: before, the link was up at creation and held its UDP port. A script that creates a link and uses it without `ip link set wg0 up` now sends nothing. `wg-quick`, `flannel`, and Calico bring the link up, so they need no change.
- **The policy of the `wireguard` family is as strict as in Linux**: an unknown attribute, an unknown flag bit, and an integer of the wrong size fail with `EINVAL`. So does a nested attribute without `NLA_F_NESTED`. A key, a preshared key, or an address of the wrong size fails with `ERANGE`. An unknown flag bit failed with `EOPNOTSUPP` before. An endpoint whose length does not fit its family is ignored without an error, as in `set_peer`.
- **A `WG_CMD_SET_DEVICE` request keeps the changes before an error**: Linux applies the mark, the port, and the peers one after the other. A failure in the third peer keeps the first two. The Sentry validated the whole request first and changed nothing on an error.
- **`ip link set wg0 type wireguard`** keeps working. A request that changes an existing `wireguard` link with `IFLA_INFO_DATA` fails with `EOPNOTSUPP`. That is the answer of Linux, because the driver has no `changelink` operation.

### Known limitations

- **`wireguard` source address of a reply**: Linux answers from the local address that the peer used. The device here binds the wildcard address, and the stack picks the source address from the route. The two differ on a host with several addresses on the interface of the route.
- **`wireguard` endpoints with a scope identifier**: an IPv6 endpoint with `sin6_scope_id`, as a link-local address needs, loses the scope. Global addresses and IPv4 work.
- **Capability of the opener of a netlink socket**: Linux checks `CAP_NET_ADMIN` for the process that opened the socket and for the process that sends. The Sentry checks the sender only, for every generic netlink command.
- **Dump consistency**: a dump of a device is a snapshot from the start of the dump. It never sets `NLM_F_DUMP_INTR`, because the content cannot change in the middle of a dump.
- **Memory of a device**: the charge for a device and for a peer is an estimate, and not a measurement of each allocation.

## [v0.8.10012026110200] - 2026-11-05

### Bug Fixes

- **New connections from a pod to an address of the node timed out at random**: on a node that forwards packets, a pod that connected to an address of `eth0` (the API server at `10.0.2.15:6443`, or the cluster IP `10.43.0.1:443` that `kube-proxy` rewrites to it) got no answer to its SYN for up to 127 seconds. Established connections and connections from the host were not affected. In a `k3s` node about 1 run in 4 had this fault, and 1 to 4 tests of the `[sig-network] Services` conformance group failed, with a `dial tcp 10.43.0.1:443: i/o timeout` or a `service is not reachable` message.
  - The stack gave a packet for a local address of another NIC to the first NIC that owned the address. Several NICs own such an address, because the loopback NIC holds a temporary copy of every local address that a local route uses, and the stack lists the NICs in random order. The TCP listener then built the SYN-ACK route for that NIC. The route table of a NIC that owns the source address chose the default route through `eth0`, and the SYN-ACK left the sandbox instead of the bridge. The share of lost SYN-ACKs depended on the number of NICs and on the local connections of the node, so a run had a high or a low rate for its whole time.
  - The stack now delivers such a packet on the NIC where it arrived, as Linux does. It still marks a packet to a broadcast address of the owner as a broadcast, and it still drops a packet from a broadcast source address of the owner.
  - A reply with a local address of another NIC now uses the route table, as in Linux. A route through the NIC of the packet wins. Without such a route, the first matching route decides, so a host with two NICs still answers through the other NIC.

### Known limitations

- **IPv6 pods**: IPv6 has the same random choice of the NIC for a packet to a local address of another NIC, so a SYN-ACK can leave through the wrong NIC. `k3s` uses IPv4 by default, and the C5 tests use IPv4 only. [`docs/kubernetes.md`](docs/kubernetes.md), section 4.3, lists the limit.

## [v0.8.10002026110200] - 2026-11-05

This release lets an unmodified `k3s` node run in a sandbox (GVXIP-005). It adds the Linux kernel interfaces that the `kubelet`, `containerd`, `runc`, and `k3s` read and write (phase P1). It adds the service data path of `kube-proxy` in the iptables mode (phase P2), the `wireguard` and `vxlan` links between nodes (phase P3), and the enforcement of `cpu.max` (phase P4). It adds no flag and no SDK field. [`docs/kubernetes.md`](docs/kubernetes.md) shows how to start a single node and a cluster with two nodes.

### Features

- **`memory.stat` at the root cgroup**: `/sys/fs/cgroup/memory.stat` exists and reports all memory of the sandbox, as in Linux. The cAdvisor of the `kubelet` reads it for the memory of the node, so `kubectl top node` shows memory. The root still has no `memory.current` and no `memory.max`.
- **`cpu.stat` usage of a removed cgroup stays in its parent**: `usage_usec` of a parent counts its live children and the children that it removed. It fell to 0 when a child was removed. Pod cgroups of the `kubelet` lost the CPU time of finished containers, so `kubectl top pod` showed 0.
- **`/dev/kmsg`**: the character device 1:11 opens for read and write. A non-blocking read returns `EAGAIN`, and a blocking read waits. `lseek` with offset 0 returns 0 for `SEEK_SET`, `SEEK_DATA`, and `SEEK_END`. A write goes to the Sentry log and returns its length. The `kubelet` no longer exits with `open /dev/kmsg: no such file or directory`. The Sentry has no kernel ring buffer, so a reader never gets a record.
- **Sysctls of the `kubelet` and the container runtime**: `vm/overcommit_memory` accepts 0, 1, and 2 and returns `EINVAL` for other values. `vm/panic_on_oom`, `kernel/panic`, `kernel/panic_on_oops`, `kernel/keys/root_maxkeys`, and `kernel/keys/root_maxbytes` store a value in the range of Linux. `net/netfilter/nf_conntrack_max`, `nf_conntrack_tcp_timeout_established`, `nf_conntrack_tcp_timeout_close_wait`, and `/sys/module/nf_conntrack/parameters/hashsize` store their values. The files change no behavior of the Sentry.
- **`ip_unprivileged_port_start`**: each network namespace has the sysctl. The root namespace of the sandbox is the namespace of the container. It starts at 0, as in a Docker container, and no bind changes there. A namespace that the guest creates starts at 1024, as on Linux. A `bind` of a TCP or UDP socket of IPv4 or IPv6 to a lower port fails with `EACCES` unless the caller has `CAP_NET_BIND_SERVICE`. `runc` no longer fails every pod sandbox with `open /proc/sys/net/ipv4/ip_unprivileged_port_start: no such file or directory`.
- **Safe sysctls of Kubernetes**: `net/ipv4/ip_local_port_range`, `tcp_syncookies`, `ping_group_range`, `ip_local_reserved_ports`, `tcp_keepalive_time`, `tcp_keepalive_intvl`, `tcp_keepalive_probes`, `tcp_fin_timeout`, and `kernel/shm_rmid_forced` are writable. The files take the range of Linux, so `ping_group_range` goes up to 4,294,967,294 and the keepalive and FIN-WAIT-2 times accept 0. The network values belong to the network namespace of the process, so a write in a pod namespace leaves the value of the node. The port range, the keepalive values of new sockets, the FIN-WAIT-2 time, and `tcp_syncookies=2` reach the network stack. The stack gets each time as at least one second and the probe count from 1 to 127. `ping_group_range` and `ip_local_reserved_ports` only store their values, and `tcp_syncookies=0` still sends cookies when the accept queue is full.
- **Capacity of the node**: with `-m`, `MemTotal` in `/proc/meminfo` and `totalram` of `sysinfo(2)` equal the memory limit when it is below the host RAM. The value belongs to each sandbox, so several sandboxes in one process, such as in the SDK, each see their own limit. A tmpfs mount without a size and `size=N%` still follow the host RAM. With `--cpus`, the online CPUs, `sched_getaffinity`, `/sys/devices/system/cpu/online`, and `nproc` already showed the whole CPUs of the quota. Without the options nothing changes.
- **Generic netlink**: `socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC)` works. The controller family `nlctrl` answers `CTRL_CMD_GETFAMILY` by name, by ID, and as a dump. It sends the attributes that `libnl`, `libmnl`, and `github.com/mdlayher/genetlink` read. An unknown family returns `ENOENT`, and an unknown command returns `EOPNOTSUPP`. A dump is at most 192 KiB. A larger dump fails with `ENOBUFS` and never ends with a partial list.
- **`wireguard` link** (GVXIP-005, phase P3): `ip link add wg0 type wireguard`, `wg set`, `wg show`, and `wg-quick` work. The link has the MTU 1420. The family `wireguard` of `include/uapi/linux/wireguard.h` sets and reads the private key, the listen port (0 picks a free port), the mark, and the peers. A peer has a key, a preshared key, an endpoint, a keepalive, and allowed IP addresses. A read also returns the last handshake time and the byte counters.
  - Both commands need `CAP_NET_ADMIN`, and the answer holds the private key and the preshared keys, as on Linux. A request that sets the listen port or the mark needs `CAP_NET_ADMIN` in the user namespace of the namespace that created the link.
  - A set request applies the mark, the port, the removal of every peer, the private key, and the peers in the order of Linux. A listen port that another socket uses fails with `EADDRINUSE`, and the device keeps its port and its peers. A peer protocol version other than 1 fails with `EPFNOSUPPORT`.
  - A sandbox has at most 256 `wireguard` links, and a device has at most 4,096 peers. Both limits fail with `ENOMEM`.
  - The device is `wireguard-go`. It sends and receives UDP through the network stack of the namespace where the link was created. The encrypted packets leave through the routes of the guest. A published UDP port (`-p 51820:51820/udp`) or a keepalive admits the peers.
  - `ip link del` and the end of the namespace close the device. A netstack link has no down state, so the device owns its UDP port at creation. The mark is stored and reported, but it marks no socket.
- **`vxlan` link** (GVXIP-005, phase P3): `ip link add vxlan1 type vxlan id 42 dstport 4789 local 10.0.0.1 dev eth0 nolearning` works, and so does the call of `github.com/vishvananda/netlink` that `flannel` makes. The link is an Ethernet device. Its MTU is the MTU of the underlay link minus 50 (70 for IPv6). That is 1450 on `eth0`. The MTU stays between 68 and 65,485. `ip -d link show` and `RTM_GETLINK` report the kind and the attributes in `IFLA_INFO_DATA`, so `flannel` can compare its configuration with the link.
  - A request reads the VNI, the destination port (8472 when absent), `local` and `group` (IPv4 or IPv6), and the underlay link. It also reads learning (on when absent), TTL, TOS, DF, ageing, limit, the source port range, GBP, and the UDP checksum flags. The link reports each of them.
  - A VNI above 16,777,215 fails with `ERANGE`. A second link with the same VNI, address family, and port fails with `EEXIST`. Links with the same family and port and different VNIs share one UDP endpoint on the wildcard address.
  - A multicast group, `external` (flow-based), and GPE fail with `EOPNOTSUPP`. So does a request that changes an existing link with `IFLA_INFO_DATA`, such as `ip link set vxlan1 type vxlan`. The same holds for a `wireguard` link.
  - The link sends each frame as a VXLAN datagram (RFC 7348) through the routes of the network stack that created it. The outer packets leave through `eth0` and its NAT, or through `wg0`. An outer route that leaves through a `vxlan` link drops the packet.
  - The link receives the datagrams on a UDP endpoint of that stack. It gives each frame to the link with the VNI of the datagram. The outer source port comes from a hash of the flow, inside the source port range, as in Linux. The UDP checksum of an IPv4 outer packet is off unless `udpcsum` is set.
  - A frame goes to the remotes of the FDB entry for its destination address, or to the all-zeros entry. With learning on, the link learns the source address of each received frame. A learned entry ends after the ageing time, and a frame that would move a static entry is dropped.
  - One FDB holds at most 65,536 entries, or the link limit when that is smaller. A new entry beyond the limit fails with `ENOSPC`. An entry has at most 1,024 remotes.
  - The link binds its port at creation, because a netstack link has no down state. The link stores and reports `ttl inherit`, `df inherit`, `label`, `udp6zerocsumrx`, `remcsumtx`, `remcsumrx`, `remcsum_nopartial`, `proxy`, `l2miss`, `l3miss`, and `rsc` without enforcing them. It does not send to a multicast group.
- **Neighbor and FDB netlink** (GVXIP-005, phase P3): `RTM_NEWNEIGH`, `RTM_DELNEIGH`, and `RTM_GETNEIGH` work for IPv4 and IPv6 and for the family `AF_BRIDGE`. `ip neigh replace 10.244.2.0 lladdr 02:42:ac:11:00:02 dev flannel.1 nud permanent` and `bridge fdb append 00:00:00:00:00:00 dst 10.0.0.2 dev vxlan1` work, and so do `NeighSet`, `NeighAppend`, `NeighDel`, and `NeighList` of `github.com/vishvananda/netlink`.
  - A permanent or noarp entry becomes a static neighbor of the stack. A dump lists the entries of every link, with the states of the neighbor cache as `NUD_*` values. A dynamic state in a request fails with `EOPNOTSUPP`, and so does a link without address resolution, such as `lo` and `wg0`. `NLM_F_EXCL`, `NLM_F_REPLACE`, and `NLM_F_CREATE` follow Linux.
  - A link has at most 65,536 static neighbors for each IP family. One more fails with `ENOBUFS`, and a change of an existing entry still works.
  - An FDB request needs a `vxlan` link and the state `NUD_PERMANENT` or `NUD_REACHABLE`. It reads `NDA_LLADDR`, `NDA_DST`, `NDA_PORT`, `NDA_VNI`, and `NDA_IFINDEX`. `NLM_F_APPEND` adds a remote to the all-zeros address and to a multicast address, and `NLM_F_REPLACE` changes the remote of a unicast address, as `vxlan_fdb_update` does.
  - A delete with a remote removes that remote, and the last remote removes the entry. A delete without a remote removes the entry. A dump lists one message for each remote.
  - A dump accepts both request forms, because `bridge fdb show` sends `struct ifinfomsg` and the Go library sends `struct ndmsg`. It honors the interface index and the master.
  - A route with `onlink` is accepted. The route dump does not report that flag.
- **Statistics**: `/sys/class/net/<link>` lists the links of the network namespace of the reader. Each link has `address`, `mtu`, `operstate`, `ifindex`, and the counters `statistics/{rx,tx}_{bytes,packets,errors,dropped}`. `/proc/diskstats` has one line for the disk `vda`. Its counters come from the read and write system calls of the processes of the sandbox, so they include sockets and pipes. A sandbox does not count the calls of another sandbox.
- **`iptables -m statistic`**: the match has two modes. `--mode random --probability P` picks flows at random, and `--mode nth --every N --packet K` picks every Nth flow. Both accept `!` inversion. The probability is a 31-bit fraction, as in `xt_statistic`. Each rule has its own `nth` counter, and `iptables-restore` resets it. `iptables-save` and `iptables -C` print and find the rule unchanged. `kube-proxy` uses the match to spread a service over its endpoints.
- **`iptables -m recent`**: the match records the source or destination address of a packet in a named list, and a later rule matches the addresses that the list saw recently. It takes `--set`, `--rcheck`, `--update`, `--remove`, `--seconds`, `--hitcount`, `--reap`, `--rttl`, and `--mask`. A list keeps 100 addresses, as on Linux. `kube-proxy` uses the match for the session affinity of a Service, so the session affinity tests of the Kubernetes conformance suite can pass.
- **Bridge netfilter**: with `/proc/sys/net/bridge/bridge-nf-call-iptables` at 1, an IPv4 frame that a bridge forwards between two ports passes the iptables hooks PREROUTING, FORWARD, and POSTROUTING. `bridge-nf-call-ip6tables` does the same for IPv6. A DNAT rule can move the destination to another host of the bridge, and the frame then leaves through the port of that host. A destination at the bridge itself or behind another route reaches the IP layer as the frame arrived, so the IP layer reuses the connection of the bridge. Conntrack undoes the NAT of each reply, and a SNAT rule changes the source address. With 0, the bridge forwards the frames as before. Each network namespace has its own switches.
- **`ctnetlink`**: `conntrack -L`, `conntrack -G`, and `conntrack -D` work, and so do `ConntrackTableList` and `ConntrackDeleteFilters` of the Go library `github.com/vishvananda/netlink`. An entry has both tuples, the status, the timeout, the mark, the ID, the use count, and the TCP state. A delete expires the entry, so the next packet of the flow runs the NAT rules again. A dump has no size limit: the socket sends one chunk at a time, as Linux does, so `ConntrackDeleteFilters` of `kube-proxy` removes every matching flow on a busy node. The table keeps no counters, timestamps, labels, zones, or mark, and `conntrack -I` and `conntrack -U` fail with `EOPNOTSUPP`.

- **`cpu.max` of cgroup v2**: the tasks of a cgroup subtree use at most the quota in each period, on all CPUs together. `docker run --cpus 0.5` becomes `cpu.max` at `50000 100000`. A busy loop in that cgroup used 0.50 CPU over 5 seconds on every backend. `max` removes the limit, and a child obeys the limit of every ancestor.
  - A task that spent the quota stops at its next return to guest code. It runs again at the next period. System calls count toward the quota, as in Linux.
  - `cpu.stat` reports `nr_periods`, `nr_throttled`, and `throttled_usec`. The first two follow the period ends of Linux. `throttled_usec` is one wall-clock interval for the cgroup. Linux sums the time of each CPU.
  - A write follows the Linux limits. A period must be 1 ms to 1 s, and a quota must be 1 ms or more. Any other value fails with `EINVAL`. A new value releases a throttled task at once. A task that moves to another cgroup stops waiting for the old period end.
  - `usage_usec` is now the measured time that the tasks ran. A busy Go program read 1.1 to 1.3 CPU before. The ticker billed a whole tick to each sampled thread. It reads 1.01 to 1.03 now.
  - A sandbox without a finite `cpu.max` pays one atomic load for each return to guest code. `cpu.weight` stays unenforced. The burst fields of Linux stay unenforced too.
  - A stall of the Sentry can delay the charge of a task by many periods. The charge now counts for each period that it covers, and each period gives the quota again. Before, the whole charge counted against the current period. A task in a cgroup with enough quota then lost many periods to a debt that it never made. The test A14 on Windows `systrap` saw such a loop throttled for 8 periods.

### Bug Fixes

- **`EINTR` from a blocked socket call on Windows and macOS**: a signal ended a blocked `recvfrom`, `recvmsg`, `accept`, or `connect` with `EINTR`, also when the handler had `SA_RESTART`. Linux restarts the call. A signal that the Go runtime sends, such as `SIGURG` or `SIGCHLD`, is enough. `kubectl exec` then failed at random with `unable to start container process: reading from parent failed: fetch packet length from socket: interrupted system call`, because `runc` reads its sync socket with `recvfrom`.
  - `Error.ToError` returned `linuxerr.EINTR` on those hosts, and `linuxerr.ConvertIntr` does not match that value. It now returns `linuxerr.ErrInterrupted`. A handler without `SA_RESTART` still gives `EINTR`.
  - The error came with the fix for the host panic on `ENOTCONN`. It showed on `windows/arm64` in 6 of 40 `kubectl exec` runs. `darwin` had the same fault.
- **Busy loops that cannot stop on the Windows `systrap` engine**: `Interrupt` stops a running thread with the single-step flag. The step exception clears that flag. When the step landed in engine code, the engine continued the thread without the flag. The thread then ran on, and every later `Interrupt` returned without a stop.
  - A guest loop without system calls then ignored `SIGKILL`, and the sandbox did not exit. The engine now sets the flag again before it continues the thread.
  - The code is shared by `windows/amd64` and `windows/arm64`. The hang showed on `windows/amd64`.
- **A write to a private mapping of a file on a volume or bind mount stopped the Sentry on Windows**: the first write to a private file mapping on a `hostfs` or `ext4lite` file ended with `panic: invalid allocation length: 0x0`. The Windows `systrap` engine keeps each 64 KiB chunk of such a file in its own range of the memory file, so the file returns one translation for each chunk. A translation can end before the faulting page. The Sentry then broke copy-on-write for that translation and asked for a copy of 0 bytes.
  - A `k3s` server on `windows/arm64` ended with this panic. The Sentry now breaks copy-on-write only for the translation that holds the faulting page. Other platforms keep a chunk in one range and never showed the panic.
- **`oom_kill` in the cgroup of the victim**: an OOM kill counted only in `memory.events` of the cgroup that passed its limit and of its ancestors. The `kubelet` gives a pod cgroup and its container cgroup the same limit, and the pod cgroup also holds the pause container, so the pod cgroup often passed the limit first. The container cgroup then showed no kill. containerd watches that cgroup, so the `kubelet` reported the reason `Error` or `Completed` instead of `OOMKilled`. A kill now counts in the cgroup of the victim and its ancestors, as in Linux. The OOM event stays in the cgroup that passed its limit.
- **`memory.oom.group` of a child cgroup**: the enforcer obeyed `memory.oom.group` only in the cgroup that passed its limit. The `kubelet` sets it in each container cgroup, below the pod cgroup. When the pod cgroup passed its limit, only the largest process of the container ended. Now the highest cgroup with `memory.oom.group` between the victim and the limited cgroup loses all its processes, as `mem_cgroup_get_oom_group` selects it. The enforcer also checks a child before its parent and ends a process once in one pass, so nested limits count one kill.
- **Pod traffic of a Kubernetes node**: a ping or a connection from a pod to the bridge gateway, to another pod, or to a ClusterIP service failed at random on a node with several pods. A bridge flooded each frame for its own address to every port. It also sent each IP packet of its own stack to every port. A veth end passed a frame with another destination address to its IP layer, so each pod with IP forwarding forwarded the frames of its neighbors. The copies looped between the pods, and one ping got hundreds of replies. The bridge now keeps a frame for its own address on the bridge. It sends an IP packet only to the port of the destination address. It learns an address again when the address moves to another port. A veth end drops a unicast frame for another address before the IP layer, as `ip_rcv` does for `PACKET_OTHERHOST`. Packet sockets still see the frame.
- **A SYN reopens a closed TCP connection in the connection table**: the table kept the entry of a closed connection for 120 seconds. A new connection with the same addresses and ports then kept the NAT target of the old connection, and the NAT rules did not run again. A SYN on a connection in TIME_WAIT or CLOSE now removes the old entry and starts a new one, as `nf_conntrack_proto_tcp` does. A client that reuses its source port now reaches the current endpoint of a Kubernetes service.
- **`connect` to a service without endpoints**: `kube-proxy` rejects such a connection with `-j REJECT --reject-with icmp-port-unreachable` in the OUTPUT chain. The ICMP error came back over the loopback link while `connect` still held the lock of the endpoint, and `connect` never returned. A read of `/proc/net/tcp` then waited for that lock without end. `connect` now fails with `ECONNREFUSED` at once. A `k3s` server hung in this way when a process of the node connected to a ClusterIP address whose pod was not ready.
- **`fsync` and `fdatasync` on an `ext4lite` volume**: a sync of a file could wait for a write to the same file without end, and the write waited for the sync. The sync held the write lock of the file while the flush of the volume waited for every running write to finish. A write that had entered the volume but not yet taken the lock then never finished, and every later write to the volume waited. The sync now takes the lock only for the write-back of mapped pages. A `k3s` server on a volume hung in this way on `windows/amd64`.
- **`SIGKILL` of a guest that reads its standard input**: a guest process that waited in a `read` of a pipe on its standard input ignored `SIGKILL`, so the cancel of `Run` did not end the sandbox. The host read ran in the task, and a host read cannot be interrupted. A helper goroutine now reads the host stream, and the guest `read` waits until data arrives or a signal ends it, as on Linux. `poll` and `epoll` report the input of such a stream.
- **`wireguard` devices after the end of their network stack**: a device kept its goroutines and its UDP socket after its sandbox or network namespace ended, and it logged handshake errors for the rest of the host process. The end of a network stack now removes the links that the guest created.
- **Failure reason of the control shim after its deadline**: when the lifecycle deadline of `containerd-shim-gvx-v2` passed, a failed action exited with status 1 and wrote nothing to standard error. The shim now writes the reason within one second.
- **A client port that `bind` took on the wildcard address**: after `bind(0.0.0.0:P)` and `connect`, the port stayed in use for the life of the sandbox, even after the connection closed. A second `bind` to `P` failed with `EADDRINUSE`. The endpoint now releases the port under the address that `bind` used. A client such as `curl --local-port` or `nc -p` can reuse its source port, as on Linux.

### Behavior Changes

- **MTU of `eth0` with `-net=nat`**: `eth0` has the MTU 1500, as on a Linux node or in a Docker container. It had 65,536. The loopback device keeps 65,536. Software that derives tunnel MTUs from `eth0` now gets the Linux values: `flannel` uses 1450 for `vxlan` and 1420 for WireGuard.
  - With 65,536, tunnel datagrams exceeded the 9,216 bytes that macOS sends through a UDP socket, and the NAT relay lost them.
  - A guest TCP transfer through the NAT link is slower with the smaller MTU. The table lists the measured rates in MiB/s, as download and upload.

    | Backend | MTU 65,536 | MTU 9,000 | MTU 1,500 |
    | :--- | :--- | :--- | :--- |
    | `hvf` | 1,307 / 2,086 | 844 / 1,339 | 341 / 355 |
    | Linux `systrap` (`ubuntu-24.04`) | 653 / 2,258 | 378 / 551 | 181 / 190 |
    | Windows `whpx` | 363 / 1,213 | 147 / 463 | 175 / 224 |
    | Windows `systrap` | 686 / 1,300 | 633 / 759 | 217 / 232 |
- **UDP sessions of the NAT relay**: the relay keeps at most 512 UDP sessions. A new session beyond the limit ends the session with the oldest datagram. Before, the count had no limit, and each session held two 64 KiB buffers from its start. The buffers now come from a pool.
- **Bridged IP frames pass the iptables hooks**: `bridge-nf-call-iptables` and `bridge-nf-call-ip6tables` started at 1 and stored their values. They now switch the hooks, so the rules of the guest apply to the traffic between two ports of a bridge. Before, `docker run --icc=false` did not separate two containers of one bridge. It now does, because the `FORWARD` rule of `dockerd` applies. The switches only take effect after the guest writes an iptables table.
- **`NETLINK_NETFILTER` sockets open without `nftables`**: `socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)` failed with `EPROTONOSUPPORT`. It now succeeds. A message of a subsystem that the guest lacks, such as `nfacct` or `nftables`, fails with `EINVAL`, and a batch of such a subsystem fails with `EOPNOTSUPP`, as on Linux. `conntrack` no longer prints `mnl_socket_open: Protocol not supported`.
- **Forwarding sysctls belong to the network namespace**: `/proc/sys/net/ipv4/ip_forward`, `conf/all/forwarding`, `conf/default/forwarding`, and the IPv6 `forwarding` files show the values of the network namespace of the reader. Before, `ip_forward` showed the root namespace to every reader. For each IP family, `ip_forward` and `conf/all/forwarding` are one switch, and a write to it also sets `conf/default/forwarding` and every link that exists. A write to `conf/default/forwarding` changes only the links that the guest creates later. A new network namespace gets the IPv4 switches of the root namespace, and its IPv6 switches start at 0. `/proc/sys/net/ipv4/ip_local_port_range` also follows the namespace of the reader.
- **A guest network namespace enforces `ip_unprivileged_port_start`**: a namespace that the guest creates, such as one that `unshare -n` makes, now needs `CAP_NET_BIND_SERVICE` to bind a TCP or UDP port below 1024. Before, it needed nothing. The root namespace of the sandbox keeps 0.
- **`tcp_keepalive_*` and `ip_local_reserved_ports` are writable**: the files were read-only stubs that showed 0 for `tcp_keepalive_intvl` and `tcp_keepalive_probes`. They now show the defaults of Linux (75 and 9).

### Known limitations

- Sometimes new connections that a pod starts time out for 30 to 120 seconds, while established connections and connections from the host work. One or two `[sig-network] Services` conformance tests then fail at random. The cause is under investigation. Section 4.3 of [`docs/kubernetes.md`](docs/kubernetes.md) lists the other limits of a node.

## [v0.7.10002026110200] - 2026-11-04

This release adds Docker and `ext4lite` features and fixes HotSpot 21, `membarrier`, and `brk` on the Windows `systrap` engine. It also changes the format of `.gvx_meta`, so an older release cannot open a workspace that this release wrote. Read the upgrade note under Behavior Changes before the upgrade.

### Features

- **`dockerd --userland-proxy=false`**: `docker:dind` now starts with the option. The guest has `/proc/sys/net/ipv4/conf/<link>/route_localnet`, which changes the martian filter of that link only, and `/proc/sys/net/ipv6/conf/<link>/accept_ra` for each link, `/proc/sys/net/bridge/bridge-nf-call-*`, and the hairpin mode of a bridge port. A connection to `127.0.0.1` and a published port reaches the container in the guest, and the host port still works. The bridge does not pass frames through `iptables`, so `--icc=false` does not separate containers of one bridge.
- **`docker stats`**: the command shows the memory, the CPU time, and the network counters of a container. The guest now reports `IFLA_STATS64` for each link, and `memory.stat` exists in each memory cgroup. A container that wrote 64 MiB shows 64 MiB on `hvf` and 101 MiB on Linux systrap, because `memory.current` counts page cache and mapped pages. `BLOCK I/O` stays at `0B`.
- **`iptables-legacy-save`**: the command prints the rules of the tables `filter`, `nat`, `mangle`, and `raw`. The guest has `/proc/net/ip_tables_names` and `/proc/net/ip6_tables_names`.
- **`memory.max` of nested cgroups**: `docker run -m 32m` ends the process with the highest score when the container passes the limit. The exit code is 137, `docker inspect` shows `OOMKilled: true`, and `memory.events` counts `oom` and `oom_kill`. The Sentry compares anonymous memory plus tmpfs data with the limit, never ends the init process or a process with `oom_score_adj` of -1000, and checks every 5 ms or more while a container uses half of its limit, otherwise every 25 ms. `memory.oom.group` ends every process. A container can pass the limit by what it allocates between two checks. The enforcer stays off under the Windows `systrap` engine. `memory.high`, `cpu.max`, and `cpu.weight` stay unenforced. See `docs/docker-engine.md`, section 6.4.
- **`O_TMPFILE` on `ext4lite` volumes**: `open` with `O_TMPFILE` creates an unnamed file instead of failing with `EOPNOTSUPP`. The volume frees the file at the last close, and a crash cannot leak it, because the orphan list of ext4 holds the inode. `O_TMPFILE` without `O_EXCL` files accept `linkat` with `AT_EMPTY_PATH` and through `/proc/self/fd`. The link moves the inode out of the orphan list in one transaction. A file with no link from `O_TMPFILE|O_EXCL` or from `unlink` still refuses `linkat` with `ENOENT`.
- **`fallocate` modes on `ext4lite` volumes**: `FALLOC_FL_ZERO_RANGE` (with and without `FALLOC_FL_KEEP_SIZE`), `FALLOC_FL_COLLAPSE_RANGE`, and `FALLOC_FL_INSERT_RANGE` work. The checks and the error codes follow Linux: block alignment gives `EINVAL`, a collapse that reaches the end of the file gives `EINVAL`, and a size above the limit gives `EFBIG`. Each call is one journal transaction, and `e2fsck -fn` accepts the image after it.
- **`RWF_*` flags on `ext4lite` volumes**: `preadv2` and `pwritev2` accept `RWF_NOWAIT`, `RWF_APPEND`, and `RWF_NOAPPEND`, as well as `RWF_HIPRI`, `RWF_DSYNC`, and `RWF_SYNC` for both calls. `RWF_APPEND` with `RWF_NOAPPEND` gives `EINVAL`, and an unknown flag gives `EOPNOTSUPP`. `RWF_NOWAIT` never returns `EAGAIN`, because the volume has no page cache between a call and the engine.
- **Hole punching on Windows `hostfs`**: `fallocate` with `FALLOC_FL_PUNCH_HOLE` marks the file sparse and calls `FSCTL_SET_ZERO_DATA`, so NTFS frees the clusters of the range. Before, the call wrote zeros and freed nothing. A volume without sparse files, such as FAT or exFAT, and a file whose NTFS attribute list is full keep the zero-fill. The guest `st_blocks` still shows the logical size on Windows.

### Bug Fixes

- **HotSpot 21 on the Windows `arm64` `systrap` engine**: `java` exited with `Could not allocate compressed class space: 1073741824 bytes`. HotSpot on `arm64` asks for the class space at 38 fixed addresses between 4 GiB and 1 TiB, and the guest had no address there. Guests now get all 38 addresses on `windows/arm64` and `windows/amd64`. A middle window from `0x7fff0000` to 66 GiB holds 9 of them, and a window of 2 GiB holds each of the other 29. The high window now starts at 4 TiB instead of 16 TiB. The memory manager supports several address holes, so the platform reports the ranges between the windows. The kernel places the initial stack and the PEB of every stub between 4 GiB and 1 TiB, and it refuses to move the PEB. About 12% of the new stubs therefore hold part of a window. The engine ends such a stub and starts another one, up to 12 times. A platform that drops a window writes a warning to the log. AddressSanitizer and Wine 64-bit still need `whpx`. `TestE2EGateJVM` runs Temurin 21 on every backend: C2, eight threads, the garbage collector, a parallel stream, and `membarrier`. Temurin 25 started on `windows/arm64` without the window. See `docs/systrap-windows.md`, sections 3.10 and 6.2.
- **`membarrier` on `hvf`, `whpx`, and Windows `systrap`**: the global and private expedited commands of `membarrier(2)` returned `EINVAL`, and `MEMBARRIER_CMD_QUERY` reported none of them. The commands now succeed, and the query reports them. A call returns after every guest thread that ran guest code at the call has left the guest or stopped once. Idle threads cost nothing. On Windows (`whpx` and `systrap`), the call also orders the Sentry threads with `FlushProcessWriteBuffers`. On macOS, the call orders guest code only and does not order a Sentry thread that copies data for a system call in progress. On `whpx`, a running guest task returns from `Switch` once for each call and the kernel runs it again. `hvf` and Windows `systrap` resume the guest without a return. Linux platforms keep the host `membarrier`.
- **`fsckLite` repair of an unlinked inode that a directory names**: a power loss between the write of a directory entry and the write of its inode could leave an entry that names an inode with link count zero. The repair kept the count, and the next lookup failed with `EUCLEAN`. The repair now gives the inode the rebuilt count. Only a mount that runs `fsckLite` makes this repair, which a volume without a journal needs after a crash.
- **Directory link count on Windows `hostfs`**: `stat` of a directory reported 2 links on NTFS for every directory. It now reports 2 plus the number of subdirectories, as Linux does. Tools such as `find` use that count.
- **Large `truncate` on Windows `hostfs`**: a growth above the free disk space failed with `ENOSPC`, and a size above the NTFS file limit failed with `EIO`. The growth now leaves a hole, as on Linux, and the size above the limit fails with `EFBIG`.
- **brk heap on the Windows `systrap` engine** (`windows/amd64` and `windows/arm64`): `brk` stopped after 0 MiB to 111 MiB, at a random place in each process. The engine placed a trampoline island at a random address up to 120 MiB above the code, where the heap grows. The engine now looks below the code first. `TestE2EGateETExecBrkGrowth` moves the break of an `ET_EXEC` program by 1 GiB on every backend. An `arm64` Go program at `0x10000` has no address below its code and keeps the old limit; the Go runtime never calls `brk`.
- **Windows `systrap` engine errata** (`windows/amd64` and `windows/arm64`): three defects of the engine are fixed.
  - A guest that wrote code through one view of a memory file and ran it through another view kept running the old code. A write through a second view of a frame now drops the patched copies of that frame in every address space. A frame without a patched copy costs no extra fault.
  - On `windows/arm64`, a fast `svc` overwrote a live `x18` of the guest with a stale value, unless the guest set `x18` with `mov x18, xN`. The `svc` slot now saves `x18` first, so every `svc` keeps it. A guest whose stack pointer is invalid still gets its system call through the debug path. The patcher no longer rewrites `mov x18, xN`, which leaves 289 rewritten encodings instead of 320.
  - On `windows/arm64`, every `ic ivau` of a guest cost one debug stop. The engine now replaces the instruction with `nop`, and `CTR_EL0` reports `DIC` and `IDC` for the guest. Guests that obey these bits, such as V8, skip the instruction.
- **Windows `systrap` engine, writes into running code** (`windows/amd64` and `windows/arm64`): two kinds of write into code now have the Linux result.
  - A store into the page of the storing instruction, or into the frame that the thread executes through a second view, ended with SIGSEGV. The engine now completes the store with a single step, and the page runs the new bytes. Self-modifying code and data in a writable and executable code page work. On `windows/arm64`, a store exclusive (`stxr`, `stlxr`, `stxp`, `stlxp`) into its own page still ends with SIGSEGV.
  - A write of the Sentry into guest memory left a stale patched copy of the page: the copy-out of `read`, `pread`, and `recv` into a mapped page, `write` to a file that a guest maps, and `process_vm_writev`. The memory manager and the memory file now report each such write, and the engine drops the copies of the written frames. The report costs one atomic operation for a write into a frame without a copy, and the other platforms keep an empty hook.

### Behavior Changes

- **`fallocate` modes other than 0 reach `ext4lite` and `hostfs`**: the system call returned `ENOTSUP` for every mode other than 0 on every file system, so `FALLOC_FL_KEEP_SIZE` and `FALLOC_FL_PUNCH_HOLE` never reached a driver from a guest. The call now forwards the mode to a file description that serves modes, which `ext4lite` and `hostfs` do. Other file systems keep `ENOTSUP`. A mode other than 0 skips the `RLIMIT_FSIZE` check of the system call, because only a call that grows the file reaches the limit, and the drivers check it there. The change adds a seam to `pkg/sentry/syscalls/linux/sys_file.go`.
- **Host `inotify` cap of `hostfs`**: the cap of watched objects for one workspace was 8,192 on every host. It now follows the host. On Linux and macOS it is the soft `RLIMIT_NOFILE` minus the descriptors that the sandbox keeps, between 2,048 and 65,536. A limit of 1,048,576 gives 65,536, and the stock macOS limit of 10,240 gives 5,120. On Windows it is 32,768, and the buffer of each watch shrinks from 64 KiB to 4 KiB. A watch above the cap still fails with `ENOSPC`. The poll backend of Linux, and the fallback timer of macOS, now wait three times as long as a pass takes when a pass takes longer than 200 ms, so a large watch set uses at most a quarter of one core.
- **`.gvx_meta` keys its records on file identity** (`hostfs`, journal version 4): a record belongs to a file and not to a path. The identity is the volume serial number and the 128-bit file id on Windows, the device, the inode number, and the birth time on Linux, and the device and the inode number on macOS. The birth time tells a new file from an old one with the same inode number, which ext4 reuses at the next create. APFS never reuses an inode number, and it lowers the birth time when a process sets an earlier modification time, so the macOS key holds no birth time. Measured on an Apple M1 with APFS, with the benchmarks of `HOSTFS_BENCH=1`:

  | Operation | Table size | Before | After |
  | :--- | ---: | ---: | ---: |
  | Listing of a directory with 100 files | 10,000 records | 216 us | 165 us |
  | Listing of a directory with 100 files | 100,000 records | 789 us | 140 us |
  | Rename of a directory with 2,000 children | 10,000 records | 527 us | 87 us |
  | Rename of a directory with 2,000 children | 100,000 records | 1.8 ms | 73 us |
  | `chmod` through one name of a file with 4 names | 10,000 records | 276 ms | 4 us |
  | `chmod` through one name of a file with 4 names | 100,000 records | 2.5 s | 3 us |
  | Flush of one change | 10,000 records | 4.9 ms | 4.0 ms |
  | Flush of one change | 100,000 records | 5.0 ms | 4.0 ms |
  | Open of a workspace | 10,000 records | 59 ms | 25 ms |
  | Open of a workspace | 100,000 records | 450 ms | 165 ms |

  - A host process that renames a file or a directory keeps the mode, the owner, and the extended attributes of the guest. A guest symbolic link follows its directory. Before, the record stayed behind at the old path.
  - A host process that creates a file at the path of a file that still exists no longer gives it the record of that file. A host editor that saves by writing a temporary file and renaming it over the document keeps the record: a file with no record adopts the record that the guest last saw under the same directory and name, when the recorded file is gone, and it loses the set-user-ID and set-group-ID bits. On Linux and macOS, a host process that deletes a file and creates another one under the same name, or that moves a file to another directory and creates a new one in its place, gives the record to the new file, because only Windows can ask the host whether the recorded file still exists.
  - On macOS, `utimensat` to a time before the creation of a file lowers its APFS birth time, as `tar`, `cp -a`, and `rsync -a` cause. The key holds no birth time, so the record of the file and the guest links of a directory keep their key. The loader reads the birth time of a key that an earlier build stored as zero.
  - The names of a hard-linked file share one record. A `chmod`, `chown`, or `setxattr` makes no scan of the table, and a `link` needs no new record. A listing scans no table either, and a rename of a directory scans one only when the table holds path records, which path-key volumes and entries without an identity have.
  - The open of a workspace no longer checks each record against the host. A background collector removes the records whose file is gone. It starts 30 s after the open and works in small steps. A record dies when two complete passes in a row miss it and a lookup by its hint path confirms the loss. When that lookup finds a new file of the same kind, such as the result of a host editor save between the passes, the record moves to the new file instead. A directory that the host denies access to is skipped, and a skipped directory keeps its records. A record that a conversion could not resolve because of a host error stays as a path record until the next open. A path record whose path is absent at the open stays too. When the collector moves a record to a replaced file, it lists no directory, and a guest stat of many files that a host process replaced lists their directory at most once each second.
  - The cap of the table is now 128 MiB of estimated memory, about 300,000 plain records. The old cap was 262,144 records. A record with large extended attributes counts more than a plain record.
  - A volume without trustworthy file identities keeps its records by guest path, as before. The probe at the open needs a real birth time on Linux, a nonzero inode number on macOS, or `FILE_ID_INFO` on Windows. On macOS the volume must be APFS, because HFS+ can reuse an inode number. On Linux, 64 rounds of create and unlink of a hidden `~gvx~tmp.probe.*` file must give 64 different keys. The rounds run once at each open of a writable workspace and cost 256 system calls. The identity must stay the same across a write. `WorkspaceCaps.StableIDs` reports the result. A bind mount of one file keeps its records in memory only, as before.
  - An entry of a file system that the guest mounts inside the workspace, and that reports no usable identity, keeps its records by guest path in the same table. A create, `chmod`, `chown`, `setxattr`, `utimensat`, and guest symbolic link work there. A directory rename and `RENAME_EXCHANGE` move those records, and the collector meets them in its walk. On macOS, an entry on another device than the workspace root counts as an entry without an identity, unless that device is APFS.
  - A host directory that lies inside another mounted host directory keeps its own `.gvx_meta` table. When a non-aligned layout lets the guest reach one file through both mounts, the two views can show different metadata for it.
  - `hostfs.ReadMeta` names each record by the path where it finds the file in the host tree, and it leaves out the record of a file that no longer exists.
  - **Upgrade note**: the first write to a workspace or a volume that has an older `.gvx_meta` converts the file to version 4. The conversion reads the host once for each recorded path, drops the records of paths that name nothing, and merges the records of hard links. A release before this one cannot open a converted workspace: it fails with an error for the unsupported version. Keep a copy of `.gvx_meta` before you convert a workspace that an older release must open again. A session that changes nothing leaves the older file as it is.

- **Faster `hostfs` and a journal for `.gvx_meta`**: `hostfs` serves `-workspace`, bind mounts, and `driver=hostfs` volumes. Measured on an Apple M1 with `hvf`, the guest creates 10,000 files in 1.2 s to 2.0 s (was 2.4 s to 2.6 s), runs `ls -lR` over them in 0.4 s (was 1.0 s), extracts a tree of 2,000 files with `tar x` in 0.7 s (was 1.6 s), and runs 300 rounds of `dd conv=fsync` plus `mv` in 3.8 s (was 10.4 s). A `docker pull nginx:alpine` on `hostfs` went from 44 s to 41 s, because the host file system dominates that workload.
  - Every lookup, mutation, and directory listing now goes through the pinned handle of the directory. A `create`, `rename`, `chmod`, `utimensat`, or `link` at depth 5 made 7 to 34 host system calls and now makes 2 to 8.
  - A directory listing reads the entry type and the inode number from the directory record, and no longer stats each entry. A `stat` of each entry after an `ls` makes no host call. Metadata that a host process changes for an existing entry shows up after 1 s, as for every other host change.
  - A write no longer drops the cached identity of a file, so an `fstat` of an open file makes no path lookup.
  - `.gvx_meta` is an append-only journal with checksummed frames and periodic compaction. A flush of one change with 100,000 records took 83 ms and now takes 7.9 ms (13.4 ms and 6.8 ms with 10,000 records). `fsync`, `fdatasync`, `sync`, and writes with `O_SYNC` keep their durability, and a table without changes costs no host call. A crash can leave a torn last frame, which the next start ignores.
  - **Upgrade note**: the first write to a workspace or a volume that has a JSON `.gvx_meta` converts the file to the journal form. A release before this one cannot open a converted workspace: it fails with a parse error for `.gvx_meta`. Keep a copy of `.gvx_meta` before you convert a workspace that an older release must open again. A session that changes nothing leaves the JSON file as it is.

## [v0.6.10002026110200] - 2026-11-03

This release updates the Sentry to gVisor `release-20261102.0` and introduces a new version format. `AGENTS.md`, section 5.2, defines the format.

### Behavior Changes

- **Upstream gVisor `release-20261102.0`**: the Sentry now comes from the `go` branch commit `1cea747e`. That commit is the first merge that contains the release commit `7a675ac6`. The guest vDSO reads a new `CLOCK_BOOTTIME` offset from the parameter page.
- **Upstream diff budget**: `tools/upstream -mode=audit` accepts a charged share of up to 2.0% of upstream files. The old limit was 1.0%.
- **Version format**: the PATCH field of a release tag joins the digit `1`, a three-digit release counter, the upstream release date, and the two-digit upstream release suffix. `v0.6.10002026110200` is the first release in `0.6` and contains gVisor `release-20261102.0`.

## [v0.5.2] - 2026-11-03

This release lets Node.js build TypeScript and JavaScript projects on the Windows `amd64` `systrap` engine. The engine runs when the host has no Windows Hypervisor Platform, or with `-platform=systrap`.

### Bug Fixes

- **Node.js on the Windows `amd64` `systrap` engine** (issue #24): `npm install`, `tsc`, `transpileModule()`, esbuild, and `vite build` ended with SIGSEGV (exit code 139), SIGTRAP (exit code 133), or SIGILL (exit code 132) in Node.js 20, 22, and 24. Three engine defects caused this:
  - The repair of a lost FS base ran the faulting `%fs` instruction again, and Windows could reset the base again first. After eight repairs, the engine reported SIGSEGV. The Sentry now runs the instruction and moves past it, so each repair makes progress.
  - The engine patched false system call and GS sites in the data that V8 keeps beside its code in writable and executable anonymous memory. V8 then read changed pointers. On `amd64`, such pages now run unpatched. A writable segment of an ELF file stays patched.
  - The scan saw only 15 bytes before a page, and it found a GS instruction inside a `lea` of Node.js 20. The scan now starts 64 bytes before the page.

## [v0.5.1] - 2026-11-02

This release lets the unmodified `docker:dind` image run as a persistent Docker Engine that the `docker` command of the host controls. `docs/docker-engine.md` describes the setup on macOS and Windows.

### Features

- **Guest overlay upper layer on `ext4lite` and `hostfs`**: a guest `mount -t overlay` with `upperdir` on a named volume, a volume image, or a bind mount no longer fails with `EINVAL`. The overlay storage driver of `dockerd` therefore works with `-v NAME:/var/lib/docker` and with `-v /host/dir:/var/lib/docker`, with the containerd snapshotter and with `overlay2`. Whiteouts, opaque directories, and copy-up data survive a restart and a SIGKILL. `ext4lite` is the faster choice. `hostfs` is slower. See `docs/cli.md`, section 4.4.
- **`iptables -m addrtype`**: the guest has the `addrtype` match in revisions 0 and 1, for IPv4 and IPv6. It knows the types `UNICAST`, `LOCAL`, `BROADCAST`, `MULTICAST`, and `UNSPEC`, and the options `--limit-iface-in` and `--limit-iface-out`. An unmodified `docker:dind` image now starts with the default `--iptables=true`. It failed with `Extension addrtype revision 0 not supported`. `docker run -p`, the default `bridge` network, user-defined networks, `docker build`, and `docker compose up` work in the guest.
- **Port ranges in `-p`**: `-p 8000-8009:8000-8009` and `-p 8000-8009` publish one port for each number, up to 1024 ports. Two ranges must have the same length.
- **Unix socket publishing**: `-p unix:PATH:GUEST` forwards a host Unix socket to a guest TCP port, for example `-p unix:~/.gvx/docker.sock:2375` for the Docker API. The SDK field is `PortForward.HostSocket`.

### Behavior Changes

- **`--privileged` on by default**: `rungv run` turns on `--net-raw`, `--allow-packet-socket-write`, and `--allow-suid` unless `--privileged=false` is given. A flag of the three that you set wins over `--privileged`. These privileges stay inside the sandbox. The SDK fields keep their zero values off.

### Bug Fixes

- **`hostfs` and `ext4lite` as overlay layers**: both drivers returned `EOPNOTSUPP` for the POSIX ACL query of the overlay, so a mount with one of them as a layer failed. They now report no ACL.
- **Failed overlay mount**: an error after the root dentry of the overlay existed made the Sentry panic. The mount now fails with the error.
- **Program starts from a `hostfs` layer of an overlay**: the second start of an executable on a `hostfs` lower or upper layer ended with SIGBUS or `Bad address`, for example `nginx` in a container on a `hostfs` Docker root. `hostfs` now opens a handle when a new mapping finds none.
- **Inverted input interface in `iptables`**: a rule such as `! -i docker0 -j DNAT` came back from the guest as `-i docker0`. `iptables -C` and `iptables -D` did not find the rule. The guest now reports the `!` of `-i`, for IPv4 and IPv6.
- **`DNAT` rule deletion**: the `DNAT` target of revision 2 reported a size of 72 bytes, but it has 80 bytes. `iptables -C` and `iptables -D` did not find a `DNAT` rule, so `dockerd` left the rule of a removed container behind. The size is now correct.

## [v0.4.1] - 2026-11-02

This release makes `docker exec` work in a guest.

### Bug Fixes

- **`docker exec` in a guest**: runc refused `docker exec`, healthchecks, and `docker compose exec` with `namespace NEWNS is not supported`. The root mount namespace of the guest had no nsfs inode, so `/proc/[pid]/ns/mnt` could not be read. The kernel now gives the namespace its inode, as in runsc. `setns(2)` into a mount namespace also works.
- **Linux `FutexWait` with a timeout**: a signal handler that ran during the wait, such as the SIGURG of Go preemption, made the wait return as if a wake had come. The Sentry synchronization code on Linux hosts now parks again for the time that is left.

## [v0.4.0] - 2026-11-02

This release closes the gaps to runsc that systemd, Docker in the guest, and desktop workloads hit. It also fixes a guest-triggered host panic and a slowdown of every system call on macOS.

### Features

- **`rungv run --pull=always|missing|never`**: the flag selects when an image comes from its registry, as in Docker. The default is `missing`, as in Docker. The SDK has `Config.PullPolicy` with `PullAlways`, `PullMissing`, and `PullNever`, and `Config.Warnings` for the warning line. `missing` uses the cache first. `never` uses only the cache.
- **ext4lite volume at any host path**: `--mount type=volume,src=/disk/vols/pg.ext4,dst=/data` stores the volume in that image file instead of the `volumes` directory of the cache. A source with a path separator names the file. The sandbox creates a missing file but not its directory. The SDK field is `Mount.ImagePath`.
- **`--net-raw` and `--allow-packet-socket-write`**: the guest can open raw sockets and use `iptables-legacy`, as with the runsc flags of the same names. `dockerd` needs them. The SDK fields are `Config.NetRaw` and `Config.AllowPacketSocketWrite`. Both are off by default.
- **`--allow-suid`**: the guest obeys the set-user-ID and set-group-ID bits, as with the runsc flag. `sudo` then works for a user that is not root. The SDK field is `Config.AllowSUID`. It is off by default.
- **Container runtimes in the guest**: the guest root file system is now a mount on a hidden read-only root, as in runsc, so `pivot_root(2)` works. A new network namespace gets a stack with `lo`; `unshare -n` hung before. The kernel has `mqueue` at `/dev/mqueue`, `cgroup2` at `/sys/fs/cgroup`, `/dev/fuse`, `/dev/net/tun`, and `NETLINK_KOBJECT_UEVENT` and netfilter netlink sockets.
- **`reboot(2)`**: a power off or a halt by root in the guest ends the run with exit code 0, and a restart ends it with 129. `systemctl poweroff` stopped no run before.
- **Task watchdog**: the kernel logs the stacks of a task that stays in the Sentry for 3 minutes. `GVX_DEBUG_LOG=1` shows the log.

### Behavior Changes

- **`rungv run` uses the cached image first**: the default pull policy is now `missing`, as in Docker. A run of a cached reference sends no registry request, so a tag that moved in the registry keeps the cached image. Use `--pull=always` or `rungv pull` to get the new image. The SDK default of `Config.PullPolicy` is `PullMissing`.
- **Host RAM as the guest memory size**: `MemTotal` and `sysinfo(2)` report the physical RAM of the host, as in runsc. Before, they reported 2 GiB. A tmpfs mount without a size option gets half of that RAM, and `size=N%` now resolves. systemd failed at boot on `size=20%` before. Without `--memory`, the memory guard stops a guest that passes the host RAM.
- **Network links**: the guest links have the names `lo` and `eth0`, so `ip addr` lists them and Docker host networking finds them. Every guest stack has ARP, local delivery, SACK, receive buffer tuning, and a default TTL of 64, as the runsc stack has.
- **NAT mode routing**: `eth0` is now a link to a second in-memory stack that stands for the host network, and not a loopback device of the guest stack. The guest stack therefore forwards and translates packets as a Linux router does. `dockerd --net-raw` with its default `bridge` network now reaches the internet, and `docker build` works. A connection from a bridge container to `10.0.2.15` still fails, because the guest stack sends the reply through `eth0`, the link of that address.

### Performance

- **Root file system lookups**: the overlay of the root file system keeps up to 4096 unused dentries. Before, it destroyed a dentry at its last reference and looked up each path component in each layer again. On `hvf` (Apple M1), `stat(2)` of a file two directories below the root fell from 8.6 us to 2.3 us, a path with 8 more components from 20.8 us to 2.4 us, and a file in the merged `/tmp` from 13.4 us to 2.0 us. A plain tmpfs takes 2.0 us.
- **`darwin` system calls**: see the `GOMAXPROCS` fix below. A 1-byte `pread` stays at about 1.9 us after the first second, where it rose to 42 us.

### Bug Fixes

- **Guest-triggered host panic on `darwin` and `windows`**: a failed `sendmsg` on a Unix socket (for example `su` or `logger` in an Alpine guest) stopped the host with `unknown host errno "errno 107"`. `syserr.Error.ToError` returned a Linux number as a host `unix.Errno`, and `syserr.FromError` then looked it up in the host table. `ToError` now returns the `linuxerr` error on those hosts, and `FromError` keeps the Linux number.
- **`darwin` host performance after lockdown**: `GOMAXPROCS` fell from the CPU count to 1 about one second after `hostlockdown.Apply`, and every guest system call became about 20 times slower. The Go runtime re-read `hw.ncpu` with `sysctl`, and Seatbelt rejected the call. `Apply` now pins `GOMAXPROCS` before it applies the profile.
- **`/proc/cpuinfo` on `darwin/arm64` and `windows/arm64`**: `CPU architecture`, `CPU implementer`, `CPU part`, and `BogoMIPS` were 0. containerd then chose the platform `linux/arm64/unknown`. The fields now show architecture 8, the fields of the `MIDR_EL1` value that the guest reads, and `BogoMIPS` of twice the `CNTFRQ_EL0` frequency in MHz (48.00 for a 24 MHz counter). `hvf` guests show implementer 0x61 (Apple). The `hvf` backend writes that `MIDR_EL1` value to every vCPU, so the guest value does not depend on the Apple chip of the host.
- **`rungv run` of a loaded image**: after `rungv load -i img.tar`, `rungv run mylocal/app:1` failed with a registry 401, because the run always asked the registry first. The default policy `missing` now uses the cached image without a registry request. With `--pull=always`, the run uses the cached image when the registry answers 401, 403, or 404, and it prints one warning line. `oci.ErrAuthRequired` names a registry that demands credentials that the Docker configuration does not hold.
- **systemd mount units**: `run-lock.mount` and other units with `KeyringMode=shared` failed with status 237/KEYRING, because `keyctl(KEYCTL_LINK)` of the user keyring returned ENOSYS. That link now succeeds. The Sentry has no user keyring, so the link adds no key.
- **Host crash when a guest init exits**: `rungv` stopped with a nil pointer panic when the guest init exited with a netlink socket open, as systemd does at power off. The sandbox held the last reference of the init file table and released it without a task.
- **Docker schema 1 images**: `rungv pull` and `rungv run` now report `image uses Docker manifest schema 1, which is not supported; rebuild or re-push it with a current Docker`. Before, a signed schema 1 manifest such as `sshipway/xclock` failed with `content digest mismatch`, because the registry reports the digest of the unsigned payload. `oci.ErrSchema1Unsupported` names the error.

## [v0.3.0] - 2026-11-02

This release makes the CPU features that a guest sees agree with the features that it can use.

### Bug Fixes

- **`whpx` on `windows/amd64`**: guests can use AVX, AVX2, FMA, F16C, and AVX-512. XCR0 was 3 (x87 and SSE), while CPUID and `/proc/cpuinfo` reported the AVX family. A program that checked only CPUID or `/proc/cpuinfo` got `SIGILL`, and x86-64-v3 images (RHEL 10 family) did not start. The backend now selects the `ProcessorXsaveFeatures` property and XCR0 together. It moves the compacted XSAVE state through `WHvGetVirtualProcessorState` and `WHvSetVirtualProcessorState`.
- **`whpx` feature set on `windows/amd64`**: `/proc/cpuinfo`, signal frames, and sigreturn checks list only the features of the partition. MPX, AMX, and protection keys no longer appear.
- **`AT_HWCAP` on `darwin/arm64` and `windows/arm64`**: the value was 0, and the `Features` line of `/proc/cpuinfo` was empty. `hvf` guests now get the bits of the `hw.optional` sysctl keys. `whpx` guests on `windows/arm64` get the host bits that `hvcommon.DefaultIDRegisters` also reports. glibc and OpenSSL then use LSE atomics, AES, SHA, and CRC32.

### Performance

Each value is the median of 3 runs. The baseline is `v0.2.0`.

| Workload | Host | Before | After |
| :--- | :--- | ---: | ---: |
| AES-128-GCM, `openssl speed` 16 KiB blocks in `alpine/openssl` on `hvf` | Apple M1 | 0.22 GB/s | 7.45 GB/s |
| SHA-256, same method | Apple M1 | 0.45 GB/s | 2.84 GB/s |
| ChaCha20-Poly1305, same method | Apple M1 | 0.68 GB/s | 2.12 GB/s |
| Vector state pull and push with one system call on `whpx` | `windows-latest` (AMD, AVX2, nested Hyper-V) | 68.9 us | 63.4 us |
| Vector state push on `whpx` | same | 16.1 us | 13.6 us |
| System call round trip on `whpx` | same | 18.4 us | 15.9 us |

The `hvf` microbenchmarks of `e2e/microbench_e2e_test.go` (`getpid`, `open_close`, `pipe_pingpong`, `futex_pingpong`, `fork_wait`, `fork_exec_true`) show no change outside the variation between runs.

### Not verified

- `TestRealZMMSurvivesTheSentryAndProcessorSharing` skips on a CI runner without AVX-512.
- The `windows/arm64` `AT_HWCAP` path has no run on a Windows host.

## [v0.2.0] - 2026-11-01

This release makes the `whpx` backend run guests on `windows/arm64`. The other backends and targets have no behavior change.

### Bug Fixes

- **`whpx` on `windows/arm64`**: the partition now starts guests. The backend configures GICv3 before partition setup, assigns one redistributor to each virtual processor, and starts every virtual processor active. With v0.1.0 on Windows 11 build 28000, partition setup failed without the GICv3 parameters, and secondary processors stayed suspended.
- **`whpx` stub exit on `windows/arm64`**: WHP consumes `HVC #0` without an exit to the host. The EL1 stub now returns to the host through a load from an unbacked guest physical page that only EL1 can read.

### Performance

- **`whpx` on `windows/arm64`**: each system call and fault stop costs one extra `WHvSetVirtualProcessorRegisters` call. The memory exit leaves the program counter at the load, so the host writes the program counter before it resumes the processor.

### Not verified

- The contributor ran the native `whpx` suites and the image gates on Windows 11 build 28000 only. The project has no native result on Windows 11 24H2 (build 26100), the documented minimum.
- CI cannot run `whpx` on `windows/arm64`, because the `windows-11-arm` runner has no Windows Hypervisor Platform.
- The extra program counter write has no latency measurement.

## [v0.1.0] - 2026-11-01

This section describes the first release. The API of `pkg/gvx`, the flags of `rungv`, and the on-disk formats of the image store and of `ext4lite` volumes can change before `v1.0.0`.

### Features

- **`rungv` CLI**: runs OCI images and Linux ELF64 binaries in the foreground with Docker-style flags. The commands are `run`, `pull`, `images`, `inspect`, `tag`, `rmi`, `save`, `load`, `login`, `logout`, `stub`, `license`, and `version`. [`docs/cli.md`](docs/cli.md) is the reference.
- **`pkg/gvx` SDK**: embeds one sandbox in a Go host program.
- **Execution backends**: `hvf` on `darwin/arm64`, `whpx` on `windows/amd64` and `windows/arm64`, the `gvx` `systrap` engine on `windows/amd64` and `windows/arm64`, and the upstream `systrap` platform on Linux.
- **OCI images**: pulls multi-arch images and compiles each layer in memory into a cached `.erofs` file. The guest architecture must equal the host architecture.
- **Storage**: `-workspace` and `-v` bind mounts through `hostfs`, and named volumes in one journaled `.ext4` file through `ext4lite`.
- **Network**: `-net=nat` with `-p` port forwarding, and `-net=wg` with an in-memory WireGuard tunnel.
- **Host lockdown**: Windows Restricted Token and Job Object, macOS Seatbelt, and Linux `seccomp`. The lockdown starts before the guest entrypoint runs.
- **Control shim**: the optional `containerd-shim-gvx-v2` command implements the control endpoints of runtime `io.containerd.gvx.v2`.
- **Release identity**: `rungv version` and `rungv --version` print the module version, the source commit, and the Go toolchain of the binary.
- **Release provenance**: each release archive has a SLSA v1 build provenance attestation (SLSA Build Level 2). `gh attestation verify` checks it. Section 2.4 of [`README.md`](README.md) gives the procedure.

### Known limitations

- The control shim rejects sandbox and workload creation with `Unimplemented`. It does not implement CRI.
- macOS has no `systrap` engine. `rungv` on macOS needs `Hypervisor.framework` and a binary signed with `entitlements.plist`.
- `darwin/amd64` is not supported.
- On Linux, a workspace, a bind mount, or a `hostfs` volume leaves `Status.UnboundFileOpenBlocked` false. Section 3.9 of [`docs/architecture.md`](docs/architecture.md) gives the reason.
- The release archive for macOS has an ad-hoc signature, not a Developer ID signature or notarization. Section 2.4 of [`README.md`](README.md) gives the install procedure.
- `whpx` on `windows/arm64` does not start a guest in this release. Use `-platform=systrap` on `windows/arm64`. v0.2.0 fixes `whpx`.

### Not verified

- CI cannot run `hvf`, because the hosted macOS runner has no hypervisor. The project verifies `hvf` on an Apple Silicon development host only.
- CI runs `whpx` on `windows/amd64` only. The `windows-11-arm` runner has no Windows Hypervisor Platform, so `whpx` on `windows/arm64` has no CI run.
- The control shim has no successful native sandbox creation and no guest workload on any platform.
