# Changelog

This file records the observable changes of each `gvx` release. The release workflow `.github/workflows/release.yml` publishes the section of a tag as its release notes. A tag with a hyphen, such as `v0.1.0-rc.1`, publishes a pre-release.

## [Unreleased]

- `-net=nat,eth0-tx-bps=N,eth0-rx-bps=N,eth0-delay=DURATION` (and `Config.Eth0Link`) simulates a slow link at guest `eth0`, such as a mobile network. The delay adds up to `10s` to each round trip. Published ports keep their speed, which is the difference from `tx-bps` and `rx-bps`.
- `rungvx update` changes the link on a running sandbox with `--eth0-tx-bps`, `--eth0-rx-bps`, and `--eth0-delay`. The control protocol has the new feature `eth0_link` with the fields `eth0_tx_bps`, `eth0_rx_bps`, and `eth0_delay_usec`.
- `-net=nat,capture=FILE` (and `Config.Eth0Capture`) records the packets of guest `eth0` in the `pcap` format, up to `1 GiB`. The record has no packets of published ports, and `rungvx` prints a warning when it ends early.

## [v0.46.10042026123100] - 2027-01-02

**Resume saved containers and back up important volumes before upgrading.** Older full checkpoints won't load, even without `io_uring`. The named-volume format is unchanged.

Earlier versions could lose files or fail to mount a volume after a crash during a large allocation or deletion. This could happen with a single file larger than about 8 GiB. The fix prevents new damage but cannot recover files already overwritten.

- `ext4lite` keeps the journal until the corresponding metadata reaches disk. Large commits update the allocation bitmaps in stages so a crash cannot leave the filesystem pointing to blocks marked free. If a repair is interrupted, the next writable mount can retry it.
- After a guest truncates a file on a named volume or host share, accessing a private mapping beyond the last page raises `SIGBUS` instead of returning stale data. Inserting or collapsing a file range on a volume also invalidates private copies of the moved pages.

## [v0.46.10032026123100] - 2027-01-01

This release tracks gVisor `release-20261231.0`.

- Mounting proc, sysfs, cgroup or mqueue now requires `CAP_SYS_ADMIN` in the user namespace that owns the backing namespace. When one process opens the filesystem and another creates it, both must have permission.
- Creating a veth pair with an unsupported peer attribute now returns `EOPNOTSUPP` instead of silently ignoring the attribute.

## [v0.46.10022026122900] - 2027-01-01

**Resume saved containers and finish your work before upgrading.** This release changes the checkpoint format. Older full checkpoints won't load, even if `io_uring` was off.

- With `-io-uring`, worker requests can open `/proc/self`, `/proc/thread-self` and paths such as `/dev/stdin` on behalf of the submitting process. Restoring a checkpoint no longer lets a queued request install a descriptor after its owner has called `execve`.
- On named volumes, gvx writes adjacent changes to memory-mapped files together in file order. When space runs out, a synchronous write flushes the complete blocks it reports as written.
- With `--memory` set, gvx skips frequent residency scans while all allocated memory fits under the limit. The guard checks the refreshed total before it goes idle.
- If a Binder reader exits after being woken for shared work, the next waiting reader can pick it up.

## [v0.46.10012026122900] - 2027-01-01

**Save your work and stop running containers before upgrading.** This release records reserved tmpfs pages in checkpoints. It cannot restore checkpoints from previous versions.

On Linux amd64 and arm64, `--backend=kvm -gpu=virgl` enables OpenGL with a separately built EGL/GBM renderer. The worker uses `/dev/dri/renderD128` unless you set `GVX_GPU_RENDER_NODE`. You need access to `/dev/kvm`; `auto` and `systrap` don't support this mode. Extension authors should check the [GPU extension options](docs/cli.md#415-gpu-extension--tags-ext_gpu) and update to SPI version 3.

- `rungvx image append IMAGE LAYER NEW_IMAGE` adds a local folder or tar archive to a cached image without changing the base. Use `-keep-blobs` on both pull and append if you plan to save or push the result.
- `rungvx mount serve` accepts `-uid`, `-gid` and `-umask` to set the ownership and permissions the guest sees. `--exit-on-stdin-close` stops the mount when its input closes. Repeated writes on Windows reuse file identity checks.
- On macOS, guest programs waiting on an imported pipe or terminal now wake up when input arrives. Signals can interrupt a guest read while it waits.
- Guests can release pages from tmpfs files and memfds without shrinking the file. `fallocate` supports `KEEP_SIZE` alone or with `PUNCH_HOLE`. `MADV_REMOVE` also releases pages through shared, write-capable mappings.

- The macOS GPU renderer now builds with `spirv-llvm-translator` 23.1.5.

## [v0.46.10002026122900] - 2027-01-01

Source tag only. The GPU renderer build stopped before publication. Use `v0.46.10012026122900` for the complete release.

## [v0.45.10042026122900] - 2026-12-31

**Finish or restart workloads before upgrading.** This security update changes the checkpoint format. Older checkpoints won't load, even if the guest didn't use `io_uring`.

- Asynchronous file operations retain the submitting process's credentials and namespaces until completion. Pending Linux AIO requests can finish after the submitting task exits.
- Reads across adjacent file mappings now return the complete requested range in file order.
- On macOS, `hvf` can map read-only EROFS image pages directly from the host file cache. If the hypervisor requires a copy, the copy stays read-only.

## [v0.45.10032026122900] - 2026-12-30

- Programs such as `cat` can inspect redirected standard output on macOS without getting “Remote address changed”. Nonblocking reads on an empty pipe now report that the operation would block.
- Starting containers or running commands in them no longer exhausts the session keyring quota when old keyrings have no users. Keyrings still in use count toward the configured limit.
- Guests with many network interfaces can read complete link, address and route listings. This fixes `net.Interfaces()` failures that stopped Tailscale from starting.
- `ipset` listings now return addresses that Istio can read when removing a pod. Netfilter clients receive each batch acknowledgement in its own datagram.
- A synchronous fault such as a seccomp `SIGSYS` reaches its handler before an unrelated pending `SIGCHLD`.
- Programs can read and update extended attributes through an open cgroup v2 directory, just as they can by path.
- `SO_ORIGINAL_DST` finds the original destination of IPv4 connections accepted on a dual-stack TCP socket.

You can restore checkpoints from `v0.45.10022026122900`.

## [v0.45.10022026122900] - 2026-12-29

- On arm64, KVM no longer repeats a system call when a guest reads a CPU ID register or executes a trapped `WFI` or `WFE`. Unsupported system register accesses raise `SIGILL` at the faulting instruction.
- A signal during KVM startup on arm64 no longer causes a spurious "out of slots" crash.
- If platform shutdown fails, `Sandbox.Close` still stops and waits for extension helpers. On Windows, concurrent calls to `HelperProcess.Close` now all wait for the job and process handles to close.

You can restore checkpoints from `v0.45.10012026122900`.

## [v0.45.10012026122900] - 2026-12-29

Finish or restart workloads before upgrading. Changes to the cgroup registry's saved layout prevent this build from restoring older checkpoints, even if the workload didn't use cgroup v1.

Updated gVisor to `release-20261229.0` (`bd9b8da28e`). Removing an empty `kernfs` directory from a context without a mount namespace no longer panics. A mount point in the caller's namespace still blocks removal with `EBUSY`.

For embedders that register cgroup v1, children inherit named hierarchies even when no controller is attached. If a hierarchy retires during task creation, a child that doesn't join it no longer counts toward its PID limit.

## [v0.45.10002026122600] - 2026-12-28

Checkpoints from earlier builds won't load in this release. The saved state of `io_uring` rings and poll requests changed. Finish or restart those workloads before upgrading.

- `gvx-viewer` displays a guest VNC screen and supports Windows multi-touch through the sandbox control socket. With `-android`, you can start the viewer during boot, follow display rotation, open a browser control panel and drop files or APKs into the guest.
- `IORING_REGISTER_CLONE_BUFFERS` accepts destination offsets and replacement ranges as in Linux 6.18.14. A ready multishot poll posts its first completion through task work unless it runs directly on the SQPOLL thread. Worker `OPENAT` requests can open `/dev/pts/N` without acquiring a controlling terminal.
- The engine and guest benchmarks can measure `io_uring` separately or compare it with ordinary system calls. The comparison is opt-in.
- Windows `systrap` on amd64 preserves AVX and AVX-512 registers across interrupts and signal returns. Forced stops no longer carry the single-step flag into a syscall trampoline's register save.
- The viewer has its own third-party notices, including the B612 fonts under the SIL Open Font License 1.1. `rungvx license` continues to list runtime dependencies only.

## [v0.44.10022026122600] - 2026-12-27

- Linux backing memfds are now created with `MFD_CLOEXEC`. SDK helpers and other children no longer inherit them across `exec`.

## [v0.44.10012026122600] - 2026-12-26

- Updated gVisor to `release-20261226.0` (`07529b78c8`). `clone(2)` and `fork(2)` inherit non-real-time scheduling policy, I/O priority, and NUMA memory policy from the parent task, and switching an Android task to `SCHED_FIFO` or `SCHED_RR` clears any prior non-real-time policy so children start in `SCHED_NORMAL`. Checkpoints from `v0.44.10002026122500` stay load-compatible.

## [v0.44.10002026122500] - 2026-12-26

An unmodified Android 16 image (`redroid/redroid:16.0.0_64only-latest`) boots to `sys.boot_completed=1` with `-android-devices` on Windows `whpx`. Windows also gets a Direct3D 11 `virgl` GPU worker, and opt-in `io_uring` covers the remaining planned opcodes.

Checkpoints from earlier builds won't load on this release because `io_uring` ring and request state changed.

### Features

- `-android-devices` (and `Config.AndroidDevices`) registers the built-in `android` extension so Android 16 guests can boot on `whpx`. That brings in `binderfs` (`binder`, `hwbinder`, `vndbinder`), `/dev/ashmem`, `/dev/loop-control` with `/dev/loop0` through `/dev/loop7` on a read-only `ext4ro` reader, `/dev/dma_heap/system`, `/dev/hw_random`, `/dev/uinput`, and `/dev/input/eventN` with Protocol B multi-touch and the `input.touch` control-protocol capability. It also exposes `/proc/pressure/{cpu,io,memory}` (up to 64 PSI triggers, skipping memory scans while committed memory stays at or below 80%), `/proc/vmstat`, `/proc/zoneinfo`, Android `bpf(2)` map and inert program commands with `bpffs` pins, and the route/uevent netlink and IPv6 sysctl knobs Android expects. Boot timings, opt-in E2E gates (`GVX_E2E_ANDROID=1`), and Linux differences are in `docs/android-guest.md`.
- `-gpu virgl` works on `windows/amd64` and `windows/arm64` under `whpx` using `gvx-gpu-renderer.exe`, spawned in a low-integrity Job Object with explicit handle inheritance (`GVX_HELPER_HANDLES`). The worker runs `ggfx`'s `virgl` decoder on Direct3D 11 with a WARP fallback, handles PRIME dma-buf export and import, and compiles shaders in an untrusted `--compiler` child process (1 GiB limit, 5s per try, 15s per submit). If the host GPU resets or drops out, the worker exits with code 8 (`gpuproto.ExitDeviceLost`) instead of reopening a device. Until the `virgl` decoder lands upstream, `ext/workers/gpu-renderer-windows` uses a `replace` fork of `ggfx` and builds with `GOWORK=off`.
- Opt-in `io_uring` (`-io-uring` / `gvx.Config.IOUring`) registers opcodes 0 through 62 except `URING_CMD` and `RECV_ZC`, which return `EINVAL`. This completes the read/write, fixed-buffer, provided-buffer, path, xattr, descriptor, file, `epoll`, futex, `WAITID`, `MSG_RING`, and socket opcode groups. See `docs/components/io-uring.md` for the full opcode table and documented divergences.
- `ext4lite` volumes support POSIX ACLs (`system.posix_acl_access` and `system.posix_acl_default`), including permission checks, directory inheritance, and `chmod` mask updates.
- Lower idle CPU overhead under Windows host lockdown: the thread sweeper checks new threads every 2ms and scans all threads every 20ms instead of snapshotting every host thread every 2ms. Idle guest usage drops from roughly 0.6 of a core to about 0.04, and threads spawned while lockdown is being applied also receive the restricted token.

### Behavior Changes

- In-memory `tmpfs` mounts (imageless roots, overlay upper layers, and image volumes) size themselves to the larger of host RAM or `-memory` and return `ENOSPC` past that limit. Previously `statfs` reported 8.0 EiB, which broke Android `dumpsys diskstats` and `android.ext.services`.
- Sandboxes using `Config.AndroidDevices` refuse checkpoint and restore with `ErrCheckpointExtensionUnsupported`. They also reserve the extension name `android` and skip creating `/dev/console` when no terminal is attached.
- `GVX_STRACE` accepts a comma-separated list of syscall names to trace selectively. Values that aren't syscall names (like `1` or `true`) still trace every syscall.
- Debug logs emit a memory usage line every 30s, including Windows memory-file commit and host process working-set numbers.
- Extension `sysfs` topologies show up in every `sysfs` mount inside a sandbox rather than only the initial `/sys` mount. `sys.ValidateTopologyAdditions` rejects topologies that overlap `/sys/devices/system` or `/sys/devices/virtual/{block,input,dmi}`.
- Render-node sync files handle `SYNC_IOC_FILE_INFO`, `SYNC_IOC_MERGE` (up to 4096 fences, close-on-exec), and `VIRTGPU_EXECBUF_FENCE_FD_IN` on `EXECBUFFER` in both `-gpu` modes.
- `amd64` vsyscalls keep the vsyscall number in `orig_rax` and `-ENOSYS` in `rax` at `PTRACE_EVENT_SECCOMP` stops, re-run seccomp filters on tracer-modified arguments, and return directly to the caller when denied or skipped instead of re-faulting.
- Reaping the last non-leader thread of a ptraced thread group leader repeats exit notifications and stops leaving a zombie when the parent ignores `SIGCHLD` or sets `SA_NOCLDWAIT`.
- `PtraceSetRegs` ignores synthetic TLS selectors (`0x6b` and `0x63`) even when the real selector is 0. 64-bit signal delivery preserves `ds` and `es` when they are 0 or `0x2b` and clears other values.
- `unlink`, `rmdir`, and `rename` on `overlay`, `hostfs`, and `ext4lite` return `ENOENT` for missing names before write-permission checks, while `EROFS` still takes precedence on read-only mounts. `overlay` checks `.` and `..` before read-only checks. On `ext4lite`, `unlink` checks trailing slashes before write permissions, `listxattr` skips empty xattr names, umask applies before VFS ACL inheritance, and file owners skip ACL reads.
- Connected `SOCK_SEQPACKET` Unix sockets populate `SO_PEERCRED`. Field 28 (`startstack`) of `/proc/[pid]/stat` reports a main-stack address when the reader can trace the task, and file owners may set `security.selinux`.
- `sched_get_priority_min` and `sched_get_priority_max` return 1 and 99 for `SCHED_FIFO` and `SCHED_RR` (0 for other policies). `timerfd_create` accepts `CLOCK_REALTIME_ALARM` and `CLOCK_BOOTTIME_ALARM` when the caller holds `CAP_WAKE_ALARM`.
- Route netlink `RTM_NEWADDR` and `RTM_DELADDR` messages include `IFA_F_PERMANENT`, `IFA_FLAGS`, and `IFA_CACHEINFO`, and `RTM_NEWRULE` reads attributes in ascending type order.

### Fixes and Tooling

- Per-link `/proc/sys/net/{ipv4,ipv6}/conf/<link>` sysctls resolve in the opener's network namespace and keep that namespace and link binding on open files, closing the per-link gap noted in `v0.43.10032026122400`.
- `hostfs` distinguishes files that reuse a host inode number after rapid host replacements (such as `git checkout`) instead of returning stale attributes from the earlier file.
- `io_uring` `IORING_REGISTER_SYNC_CANCEL` matches Linux argument checks and result counts. Both file registration and normal SQEs reject `O_PATH` descriptors with `EBADF`, and waking an exited submitter no longer locks the kernel task set.
- `tools/licenses` scans `ext/cmd/rungvx` alongside `./cmd/rungvx`, and `golang.org/x/sys` is aligned to `v0.51.0` across the root, `ext`, and Windows GPU worker modules.
- `tools/upstream` adds seam-reachability and triage checks for upstream gVisor tracking.

### Known Limitations

- On the Windows GPU path, `allocator@2.0-service` in the `redroid` image hits a one-time `SIGFPE` in `gralloc.gbm.so` during boot and recovers on restart. Boot, rendering, and touch input continue normally, and the GPU worker does not restart automatically after a host device loss.
- Without `-gpu`, the image's VNC server outputs 2-color frames and logs `EGLImage` errors (`0x300c`), though input still works. The Windows GPU path renders normally without those errors.

## [v0.43.10042026122500] - 2026-12-25

- Updated gVisor to `release-20261225.0` (`b1507870c4`). Only unlinked `runsc/cmd` files changed, so checkpoints from `v0.43.10032026122400` stay load-compatible.
- Added upstream release resolution (`-mode=resolve`) and reachability triage (`-mode=triage`) in `tools/upstream`, along with the scheduled `.github/workflows/upstream-sync.yml` workflow.

## [v0.43.10032026122400] - 2026-12-24

- Updated gVisor to `release-20261224.0` (`06fa0e486e`). Checkpoints from earlier `v0.43.x` releases won't load because the saved state of procfs, mounts, and TCP connections changed.
- Added `mount_setattr(2)` on `amd64` and `arm64`. Switching a mount to read-only now returns `EBUSY` during active mutations in `rpcfs`, `hostfs`, and `ext4lite`.
- `rpcfs` now returns `EAGAIN` at 64 pending mutations per filesystem. Interrupted writes count until the peer replies or disconnects. Checkpointing returns `EBUSY` if the attached mounts don't drain within five seconds.
- Open files for forwarding, `rp_filter` under `all` and `default`, bridge netfilter switches, and other per-namespace network settings now keep using the opener's network namespace. Per-link `conf/<link>` entries still use the root namespace.
- Updated TCP listener locking and D-SACK tracking. The Linux event loop no longer rearms unchanged epoll interests.

## [v0.43.10022026122300] - 2026-12-23

- Synced upstream gVisor from `release-20261214.0` to `release-20261223.0` (`2f1afbf170ab`, 246 commits). Checkpoints saved by earlier `v0.43.x` releases are not load-compatible because upstream state schemas changed across netstack, filesystems, and VFIO.
- Enforced read permission checks and `IN_MASK_CREATE` / `IN_MASK_ADD` validation in `inotify_add_watch(2)` across `hostfs`, `ext4lite`, `rpcfs`, and upstream filesystems, and wired Landlock `LANDLOCK_ACCESS_FS_TRUNCATE` checks on `truncate(2)` and `ftruncate(2)`.
- Retired the temporary `NoMadvFree` Linux Sentry seccomp option after upstream reverted `madvdontneed=0` and restored unconditional `MADV_DONTNEED` alongside `MADV_FREE`, and updated `systrap` stub filter lookups for upstream stub process filtering.
- Adopted two-phase `veth` and netstack pause, resume, and restore across root and child network namespaces, streaming `tun` reads (`TUN_PKT_STRIP` on truncation, `EFAULT` on partial header copies) with `MaxWriteSize()` validation, `NETLINK_NETFILTER` batch ack and error delivery, and `seqcount`-based clock calibration.

## [v0.43.10012026121400] - 2026-12-23

- Fixed a Sentry panic when guests query `iptables` or `ip6tables` after checkpoint restore, in child network namespaces, or when running with `NetRaw` disabled.

## [v0.43.10002026121400] - 2026-12-22

- Windows sandboxes release resident image pages from the working set periodically. Use `memory.image.release_interval` (default `1m`) to tune the minimum interval.
- On WHPX, copy-on-write after `fork` copies 16 KiB instead of up to 2 MiB, lowering host memory use in forked guests at the cost of slower random writes over large forked regions.
- `fs.import` preserves literal backslashes in tar entry paths on Linux-backed mounts and returns `EINVAL` on `rpcfs` (including overlays backed by `rpcfs`).
- Guest `lo` now has `::1/128` configured alongside `127.0.0.1/8`, including after restore.
- Fixed a deadlock when restoring checkpoints with active TCP connections in child network namespaces, and fixed cross-sandbox interference during concurrent TCP restores.
- Netstack supports `RTN_LOCAL` routes in netlink and policy routing, keeping packet marks intact on loopback delivery. Route lookups also respect `SO_BINDTODEVICE`.

## [v0.42.10042026121400] - 2026-12-22

- Guest monotonic clocks guard against timestamp jumps when Linux resumes from suspend-to-idle.
- Checkpoints pause network timers across child stacks and drain pending DNS and WireGuard operations before saving state.
- The macOS GPU renderer builds with LLVM 23.1.8.

## [v0.42.10012026121400] - 2026-12-20

This release wires the pure-Go `io_uring` guest syscalls behind an opt-in switch (`-io-uring` / `Config.IOUring`), refuses `io_uring` descriptors in `SCM_RIGHTS` with `EINVAL`, adds extra in-guest NAT DNS stub listeners and lowercase `/etc/hosts` aliases, adds extra L3 packet-link NICs alongside NAT `eth0`, adds a `hostfs` `fstatat` fallback for pre-4.11 Linux kernels, and updates the macOS GPU renderer `mesa-source` Homebrew `spirv-tools` pin to `1.4.370.0`. It supersedes tag `v0.42.10002026121400`, whose `gpu-renderer` release build failed before publication due to the upstream Homebrew `spirv-tools` bump. Existing `v0.41.10052026121400` checkpoint archives remain load-compatible when `io_uring` is disabled; sandboxes with `io_uring` enabled write manifest version 4 (`io_uring: true`) and require matching `Config.IOUring.Enabled` on restore.

### Sentry and `io_uring`

- **Opt-in `io_uring` syscall wiring (`pkg/sentry/syscalls/linux`, `pkg/sentry/iouring`, `pkg/gvx`, `pkg/rungvx`, `docs/components/io-uring.md`, `e2e/`)** (#548):
  - Routes `io_uring_setup` (425), `io_uring_enter` (426), and `io_uring_register` (427) on `amd64` and `arm64` to `pkg/sentry/iouring` behind `Config.IOUring.Enabled` and `rungvx run -io-uring` (disabled by default, returning `ENOSYS`).
  - Exposes `Config.IOUring.Limits` (defaulting zero fields and rejecting negative values with `ErrInvalidConfig`) and registers the core engine opcodes (`NOP`, `POLL_ADD`, `POLL_REMOVE`, `TIMEOUT`, `TIMEOUT_REMOVE`, `ASYNC_CANCEL`, and `LINK_TIMEOUT`) along with register opcodes.
  - Adds two-phase `io_uring` quiesce for `Pause` and `Checkpoint` (`ErrPauseIOUringBusy`, `ErrCheckpointIOUringBusy`, manifest version 4 with `io_uring`), resumes checkpoint teardown in strict reverse quiesce order, and parks restored tasks across `Kernel.Start` before `StartAfterRestore`.
  - Adds 41 syscall tests, 15 sandbox pause/checkpoint/restore tests, and 10 guest `iouringprobe` E2E tests across backends and 16 KiB / Android suites.
- **`SCM_RIGHTS` refusal errno parity (`pkg/sentry/socket/control`, `internal/acceptprog/iouringprobe`, `e2e/`)** (#561):
  - Returns `EINVAL` instead of `EBADF` in `NewSCMRights` when a file reports `DenySCMRights()`, matching Linux v6.18 `net/core/scm.c:scm_fp_copy` while preserving fd-by-fd `EBADF` ordering for invalid descriptors.
  - Adds the `scm-rights-einval` guest subtest to `iouringprobe` and `TestE2EIOUringCore`.

### Netstack and Networking

- **Extra in-guest DNS stub addresses and lowercase `/etc/hosts` aliases (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `pkg/tcpip/stack`, `e2e/`)** (#559, fixes #554):
  - Adds `Config.DNSStubAddrs` and repeatable `--dns-stub` (`run` and `restore`) in NAT mode so guests can query extra stub listeners (such as `127.0.0.11:53` and `10.0.2.53:53`) over UDP and TCP through the virtual DNS relay alongside `10.0.2.3:53`.
  - Aligns `NATPolicy` explicit stub matching before the `10.0.2.3:53` fallback across admission, replies, upstream tracking, TX bandwidth shaping, and live replacement revocation.
  - Keeps `dnsStubLoopbackEndpoint` unsavable across checkpoint/restore (`preserve_restore_xplat.go` checks `NetworkLinkEndpoint` before `IsLoopback`) and emits a lowercase `/etc/hosts` alias for mixed-case hostnames.
- **Extra L3 packet-link NICs alongside NAT `eth0` (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `e2e/`)** (#560, fixes #558):
  - Adds `Config.ExtraLinks` and repeatable `--link-nic name=NAME,socket=PATH[,mtu=N]` (`run` and `restore`) in NAT mode, reusing `packet_link` framing and socket handling without owning or closing the shared NAT stack.
  - Snapshots and reapplies per-NIC `nic_id`, addresses, MTU, and routes by configured name under `CheckpointManifest.ExtraLinks` across checkpoint and restore, preserving stable NIC IDs regardless of slice order.

### Filesystems and Host Compatibility

- **Pre-4.11 Linux `hostfs` `fstatat` fallback (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`)** (#541):
  - Falls back from `statx` to `fstatat` (and `fstat` for open descriptors) after the first `ENOSYS` on Linux kernels before 4.11 (such as 4.9 kernels on upgraded Android 11/12 devices).
  - Keeps `.gvx_meta` records keyed by path when birth time is unavailable and allows `fstatat` in the Sentry seccomp filter only when the host kernel lacks `statx`.

### macOS GPU Renderer Packaging

- **Homebrew `mesa-source` `spirv-tools` toolchain pin (`ext/workers/gpu-renderer/third_party.lock`)** (#563):
  - Updates `TOOLCHAIN.spirv-tools.version` (`1.4.363.0` to `1.4.370.0`) to match current `macos-26` Homebrew formulas, verified with `--driver-source mesa-source`, `--selftest` (`venus` and `virgl`), GPU extension tests, and Gate G1 (`TestE2EGateGPUVulkan`).

## [v0.42.10002026121400] - 2026-12-20

Superseded before release publication by `v0.42.10012026121400`. This tag wires the pure-Go `io_uring` guest syscalls behind an opt-in switch (`-io-uring` / `Config.IOUring`), refuses `io_uring` descriptors in `SCM_RIGHTS` with `EINVAL`, adds extra in-guest NAT DNS stub listeners and lowercase `/etc/hosts` aliases, adds extra L3 packet-link NICs alongside NAT `eth0`, and adds a `hostfs` `fstatat` fallback for pre-4.11 Linux kernels. Existing `v0.41.10052026121400` checkpoint archives remain load-compatible when `io_uring` is disabled; sandboxes with `io_uring` enabled write manifest version 4 (`io_uring: true`) and require matching `Config.IOUring.Enabled` on restore.

### Sentry and `io_uring`

- **Opt-in `io_uring` syscall wiring (`pkg/sentry/syscalls/linux`, `pkg/sentry/iouring`, `pkg/gvx`, `pkg/rungvx`, `docs/components/io-uring.md`, `e2e/`)** (#548):
  - Routes `io_uring_setup` (425), `io_uring_enter` (426), and `io_uring_register` (427) on `amd64` and `arm64` to `pkg/sentry/iouring` behind `Config.IOUring.Enabled` and `rungvx run -io-uring` (disabled by default, returning `ENOSYS`).
  - Exposes `Config.IOUring.Limits` (defaulting zero fields and rejecting negative values with `ErrInvalidConfig`) and registers the core engine opcodes (`NOP`, `POLL_ADD`, `POLL_REMOVE`, `TIMEOUT`, `TIMEOUT_REMOVE`, `ASYNC_CANCEL`, and `LINK_TIMEOUT`) along with register opcodes.
  - Adds two-phase `io_uring` quiesce for `Pause` and `Checkpoint` (`ErrPauseIOUringBusy`, `ErrCheckpointIOUringBusy`, manifest version 4 with `io_uring`), resumes checkpoint teardown in strict reverse quiesce order, and parks restored tasks across `Kernel.Start` before `StartAfterRestore`.
  - Adds 41 syscall tests, 15 sandbox pause/checkpoint/restore tests, and 10 guest `iouringprobe` E2E tests across backends and 16 KiB / Android suites.
- **`SCM_RIGHTS` refusal errno parity (`pkg/sentry/socket/control`, `internal/acceptprog/iouringprobe`, `e2e/`)** (#561):
  - Returns `EINVAL` instead of `EBADF` in `NewSCMRights` when a file reports `DenySCMRights()`, matching Linux v6.18 `net/core/scm.c:scm_fp_copy` while preserving fd-by-fd `EBADF` ordering for invalid descriptors.
  - Adds the `scm-rights-einval` guest subtest to `iouringprobe` and `TestE2EIOUringCore`.

### Netstack and Networking

- **Extra in-guest DNS stub addresses and lowercase `/etc/hosts` aliases (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `pkg/tcpip/stack`, `e2e/`)** (#559, fixes #554):
  - Adds `Config.DNSStubAddrs` and repeatable `--dns-stub` (`run` and `restore`) in NAT mode so guests can query extra stub listeners (such as `127.0.0.11:53` and `10.0.2.53:53`) over UDP and TCP through the virtual DNS relay alongside `10.0.2.3:53`.
  - Aligns `NATPolicy` explicit stub matching before the `10.0.2.3:53` fallback across admission, replies, upstream tracking, TX bandwidth shaping, and live replacement revocation.
  - Keeps `dnsStubLoopbackEndpoint` unsavable across checkpoint/restore (`preserve_restore_xplat.go` checks `NetworkLinkEndpoint` before `IsLoopback`) and emits a lowercase `/etc/hosts` alias for mixed-case hostnames.
- **Extra L3 packet-link NICs alongside NAT `eth0` (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `e2e/`)** (#560, fixes #558):
  - Adds `Config.ExtraLinks` and repeatable `--link-nic name=NAME,socket=PATH[,mtu=N]` (`run` and `restore`) in NAT mode, reusing `packet_link` framing and socket handling without owning or closing the shared NAT stack.
  - Snapshots and reapplies per-NIC `nic_id`, addresses, MTU, and routes by configured name under `CheckpointManifest.ExtraLinks` across checkpoint and restore, preserving stable NIC IDs regardless of slice order.

### Filesystems and Host Compatibility

- **Pre-4.11 Linux `hostfs` `fstatat` fallback (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`)** (#541):
  - Falls back from `statx` to `fstatat` (and `fstat` for open descriptors) after the first `ENOSYS` on Linux kernels before 4.11 (such as 4.9 kernels on upgraded Android 11/12 devices).
  - Keeps `.gvx_meta` records keyed by path when birth time is unavailable and allows `fstatat` in the Sentry seccomp filter only when the host kernel lacks `statx`.

## [v0.41.10052026121400] - 2026-12-17

This patch release syncs upstream gVisor from `release-20261207.4` (`be2bd80cce`) to `release-20261214.0` (`6ef94a75066d`, 27 upstream commits) and ports memory-proportional TCP receive buffer clamping to `gvx` netstack initialization. Because upstream `gofer`/`nvproxy` state schemas and `guestNetnsCreator` gained saved fields, checkpoints from earlier `v0.41.x` releases are not load-compatible with this release.

### Upstream gVisor Sync (`release-20261214.0`) (#555)

- **Networking and `tcpip` (`pkg/tcpip/transport/tcp`, `pkg/sentry/socket/netstack`, `pkg/sentry/fsimpl/proc`)**:
  - Adopts upstream TCP receive buffer tuning updates (`tcp.MaxReceiveBufferSize` raised to 32 MiB) and upstream `inet.Stack.Forwarding(protocol)`.
  - Renames Tier 2 `netstack.Stack.Forwarding(protocol, isDefault)` to `ForwardingSwitch` in `pkg/sentry/socket/netstack/sysctl_store_xplat.go` and its callers to avoid colliding with upstream `inet.Stack.Forwarding`.
- **Filesystems and Devices (`pkg/erofs`, `pkg/sentry/fsimpl/erofs`, `pkg/sentry/fsimpl/gofer`, `pkg/sentry/fsimpl/tmpfs`, `pkg/sentry/fsimpl/iouringfs`, `pkg/lisafs`, `pkg/sentry/devices/nvproxy`)**:
  - Adopts upstream EROFS device table support (`#18118`) and updates `pkg/sentry/fsimpl/erofs/blockstats_xplat.go` to use `erofs.Image.TotalBlocks()`.
  - Pulls in upstream `gofer` save/restore updates, `tmpfs` and `iouringfs` fixes, `lisafs` handler fixes, and `nvproxy` DMA-buf `mmap` support.
- **Platform and Packaging (`pkg/sentry/platform`, `pkg/pinring`, `pkg/rungvx/licenses`)**:
  - Drops deleted upstream `pkg/pinring` (replaced upstream by `fdparking` in `runsc`), resolves the import conflict in `pkg/sentry/platform/platform.go`, and refreshes `UPSTREAM_COMMIT`, `tools/upstream/sync_manifest.json`, `gostateify` outputs, and `THIRD_PARTY_LICENSES.txt` while keeping the Tier 3 diff budget at `124/2556` (`4.85%`).

### Netstack and Runtime (#555)

- **Memory-proportional TCP receive buffer clamping (`pkg/netbackend`, `pkg/gvx`)**:
  - Ports upstream `runsc` TCP receive buffer clamping (`96aef9170c`) into `netbackend.StackOptions.MemoryBytes`, capping `TCPReceiveBufferSizeRangeOption.Max` to `min(max(mem/128, 4 MiB), 32 MiB)` so small-memory sandboxes do not allocate 32 MiB receive buffers per connection.
  - Wires `Sandbox.stackOptions()` to `reportedMemory` and persists `memoryBytes` in `guestNetnsCreator` so guest-created network namespaces inherit the same limit across checkpoint/restore.

## [v0.41.10042026120704] - 2026-12-16

This patch release fixes `AF_PACKET` `getsockname(2)`, `recvfrom(2)`, and `PACKET_RX_RING` `sockaddr_ll` metadata, enables gratuitous ARP neighbor cache updates for container IP reuse on Linux bridges, wires `net.ipv4.conf.*.drop_gratuitous_arp`, and removes a startup timeout flake in `pkg/oci`. Existing `v0.41.x` checkpoint archives remain compatible.

### Netstack and Networking

- **Linux `AF_PACKET` `sockaddr_ll` encoding and validation (`pkg/sentry/socket`, `pkg/sentry/socket/netstack`, `pkg/tcpip/stack`, `e2e/`)** (#551, fixes #545):
  - Populates `sll_protocol`, `sll_ifindex`, `sll_hatype`, `sll_halen`, `sll_addr`, and exact Linux `socklen_t` (`12 + sll_halen`) on `AF_PACKET` `getsockname(2)` and `recvfrom(2)`/`recvmsg(2)` across Ethernet, loopback, fresh `IFF_TAP`, `ARPHRD_NONE`, unbound, and deleted interfaces so tools such as `iputils arping -U` announce the interface hardware address.
  - Adds a lock-free `Stack.NICARPHardwareType` atomic snapshot and populates `sll_hatype` and `sll_halen` in `PACKET_RX_RING` (`packetmmap`) without acquiring `Stack.mu` inside `DeliverLinkPacket`.
  - Updates `socket.AddressAndFamily` to decode `12 + sll_halen` buffers cleanly for Sentry `strace` while enforcing Linux `packet_snd()` length and `SOCK_DGRAM` Ethernet/loopback destination MAC checks in `SendMsg`.
  - Adds unit tests, deadlock regression tests, and `TestE2EAFPktGetSockNameAndArping`.
- **Gratuitous ARP neighbor updates and `drop_gratuitous_arp` enforcement (`pkg/tcpip/network/arp`, `pkg/tcpip/stack`, `pkg/sentry/socket/netstack`, `e2e/`)** (#552, fixes #546):
  - Updates existing neighbor entries to `Stale` with the announced MAC on gratuitous ARP requests and replies (`SPA == TPA`) across `Incomplete`, `Reachable`, `Stale` (refreshing `UpdatedAt`), `Delay`, `Probe`, and `Unreachable` (`NUD_FAILED`) while preserving `arp_accept=0` and `Static` entries.
  - Prevents `ProxyARPReply` from answering gratuitous ARP or `255.255.255.255` targets, validates ARP request targets and reply senders before DAD or neighbor updates via read-only subnet broadcast lookup (`IsSubnetBroadcastReadOnly`), and prevents local-IP conflict GARP requests from inserting local neighbor entries.
  - Wires `net.ipv4.conf.<link|default|all>.drop_gratuitous_arp` across runtime and checkpoint/restore via `DropGratuitousARPPolicy`.
  - Adds deterministic `ManualClock` NUD state-machine unit tests, an offline bridge plus `veth` plus ARP test (`TestBridgeGratuitousARPUpdatesNeighborAndFDB`), and `TestE2EGratuitousARPUpdatesBridgeNeighbor`.

### Testing and CI

- **Deterministic stall trigger in `TestRegistryClientFailsWhenTheBodyStalls` (`pkg/oci/registry_test.go`)** (#553):
  - Opens the fake registry blob and reads the initial chunk under the default idle timeout before lowering `idleBody.idle` to `100ms` and triggering `idleBody.Read` timer reset, eliminating false dial and header timeouts on loaded CI runners.

## [v0.41.10032026120704] - 2026-12-16

This patch release disables `amd64` `usertrap` syscall patching automatically under detected gVisor host kernels (including outer KVM hosts), adds `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING`, restores 13 Linux 6.18 `io_uring` engine parity behaviors, fixes a control-API startup race on `liveMemoryLimit`, adds `android/arm64` runtime CI coverage, hardens `k3s` service readiness checks, and updates the macOS GPU renderer `mesa-source` Homebrew `libclc` pin to `23.1.8`. It supersedes tag `v0.41.10022026120704`, whose `gpu-renderer` release build failed before publication due to the upstream Homebrew `libclc` bump. Existing `v0.41.x` checkpoint archives remain compatible.

### Systrap and Nested Execution

- **Automatic `usertrap` disablement under gVisor host kernels (`pkg/sentry/platform/systrap`, `e2e/`, `docs/`)** (#542, #538):
  - Caches host `uname(2)` release and version strings pre-lockdown on `amd64` to detect `-gvisor` and legacy `4.4.0` gVisor host kernels without false positives on custom Linux host localversions.
  - Routes host-kernel detection and the tri-state `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING` override (`auto`, `1`/`true`/`on`, `0`/`false`/`off`) through `ensureNestedUsertrapDisabled`, preserving `vsyscall` emulation and unpatching restored bare-metal checkpoints before the first guest switch.
  - Adds unit tests for policy evaluation, concurrent disablement, and `vsyscall` preservation, plus a nested outer-KVM E2E test (`TestE2ENestedRungvxInKVMPatchableSyscall`), and updates nested execution and environment documentation.

### Sentry, `io_uring`, and Control API

- **Linux 6.18 `io_uring` engine parity fixes (`pkg/sentry/kernel`, `pkg/sentry/iouring`)** (#534, #539):
  - Stops treating pending `io_uring` task work as a real interrupt in `ClearSpuriousInterrupt` so `io_uring_enter` waits do not return spurious `EINTR`.
  - Returns `EINVAL` for NULL arguments across `io_uring_register` opcodes (`PROBE`, `IOWQ_AFF`, `IOWQ_MAX_WORKERS`, `PBUF_RING`, `UNREGISTER_PBUF_RING`, `SYNC_CANCEL`, `FILE_ALLOC_RANGE`, `PBUF_STATUS`, `CLOCK`, `CLONE_BUFFERS`, and `SEND_MSG_RING`).
  - Bounds ring and provided-buffer ring mappings (`AddMapping`, `CopyMapping`, `Translate`, `ConfigureMMap`) to `guestLen` so 16 KiB host padding is never exposed.
  - Aligns timeout and cancellation semantics with Linux 6.18: preserves the target clock and clears count/multishot limits on timeout updates, cancels regular timeouts on `IORING_LINK_TIMEOUT_UPDATE` without `IORING_TIMEOUT_UPDATE`, arms default timeouts on `CLOCK_MONOTONIC` regardless of `IORING_REGISTER_CLOCK`, applies all `FILES_UPDATE` entries despite pending signals, keeps deferred drain/link requests uncancellable, and returns `0` for unmatched `ASYNC_CANCEL_ALL`/`ANY`.
- **Control-API startup memory-guard ordering (`pkg/gvx`)** (#550):
  - Moves `startKernelMemoryGuard` inside the startup `opMu.Lock()` section before closing `kernelStartDone` and releasing `opMu`, so early `sandbox.stats` RPCs never observe `LimitBytes == 0` and early `resource.update` calls are never overwritten by startup initialization.

### macOS GPU Renderer Packaging

- **Homebrew `mesa-source` `libclc` toolchain pin (`ext/workers/gpu-renderer/third_party.lock`)** (#547):
  - Updates `TOOLCHAIN.libclc.version` (`23.1.7` to `23.1.8`) to match current `macos-26` Homebrew formulas, verified with `--driver-source mesa-source`, `--selftest` (`venus` and `virgl`), GPU extension race tests, and Gate G1 (`TestE2EGateGPUVulkan`).

### Testing and CI

- **Linux ARM64 `android/arm64` CI test job (`.github/workflows/ci.yml`, `AGENTS.md`, `docs/`)** (#543):
  - Adds `test android/arm64 on linux/arm64` on `ubuntu-24.04-arm`, running `tools/androidprobe`, Android-path package and `ext4lite` unit tests, and offline `e2e/` through a `/system/bin/linker64` symlink to the glibc loader with `GLIBC_TUNABLES=glibc.pthread.rseq=0`.
- **Single-node `k3s` service endpoint convergence (`e2e/k3s_e2e_test.go`)** (#549):
  - Adds HTTP `/hostname` `readinessProbe` checks to `deploy/web` and `deploy/solo` and waits for both Kubernetes `Endpoints` and `kube-proxy` legacy NAT `KUBE-SEP-*` rules before running `B3`, `B4`, and `B5`.

## [v0.41.10022026120704] - 2026-12-16

Superseded before release publication by `v0.41.10032026120704`. This tag disables `amd64` `usertrap` syscall patching automatically under detected gVisor host kernels (including outer KVM hosts), adds `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING`, restores five Linux 6.18 `io_uring` engine parity behaviors, and adds `android/arm64` runtime CI coverage on Linux ARM64 runners. Existing `v0.41.x` checkpoint archives remain compatible.

### Systrap and Nested Execution

- **Automatic `usertrap` disablement under gVisor host kernels (`pkg/sentry/platform/systrap`, `e2e/`, `docs/`)** (#542, #538):
  - Caches host `uname(2)` release and version strings pre-lockdown on `amd64` to detect `-gvisor` and legacy `4.4.0` gVisor host kernels without false positives on custom Linux host localversions.
  - Routes host-kernel detection and the tri-state `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING` override (`auto`, `1`/`true`/`on`, `0`/`false`/`off`) through `ensureNestedUsertrapDisabled`, preserving `vsyscall` emulation and unpatching restored bare-metal checkpoints before the first guest switch.
  - Adds unit tests for policy evaluation, concurrent disablement, and `vsyscall` preservation, plus a nested outer-KVM E2E test (`TestE2ENestedRungvxInKVMPatchableSyscall`), and updates nested execution and environment documentation.

### Sentry and `io_uring`

- **Linux 6.18 `io_uring` engine parity fixes (`pkg/sentry/kernel`, `pkg/sentry/iouring`)** (#534):
  - Stops treating pending `io_uring` task work as a real interrupt in `ClearSpuriousInterrupt` so `io_uring_enter` waits do not return spurious `EINTR`.
  - Returns `EINVAL` for NULL register arguments on `IORING_REGISTER_PROBE`, `IORING_REGISTER_IOWQ_AFF`, and `IORING_REGISTER_IOWQ_MAX_WORKERS`.
  - Bounds ring and provided-buffer ring mappings (`AddMapping`, `CopyMapping`, `Translate`, `ConfigureMMap`) to `guestLen` so 16 KiB host padding is never exposed.
  - Accepts `IORING_TIMEOUT_UPDATE | IORING_LINK_TIMEOUT_UPDATE` in `TIMEOUT_REMOVE`, and leaves drained request files unresolved until execution so `IORING_ASYNC_CANCEL_FD` matches Linux 6.18.

### Testing and CI

- **Linux ARM64 `android/arm64` CI test job (`.github/workflows/ci.yml`, `AGENTS.md`, `docs/`)** (#543):
  - Adds `test android/arm64 on linux/arm64` on `ubuntu-24.04-arm`, running `tools/androidprobe`, Android-path package and `ext4lite` unit tests, and offline `e2e/` through a `/system/bin/linker64` symlink to the glibc loader with `GLIBC_TUNABLES=glibc.pthread.rseq=0`.

## [v0.41.10012026120704] - 2026-12-15

This patch release fixes nested `systrap` crashes and hangs on `linux/amd64` when an outer gVisor or `rungvx` Sentry seals pages in the `[usertrap]` address window, hardens `usertrap` mapping failure handling, and improves fatal-signal exit diagnostics. Existing `v0.41.x` checkpoint archives remain compatible.

### Systrap and Nested Execution

- **Host-sealed `[usertrap]` handling in nested `systrap` (`pkg/sentry/platform/systrap`, `pkg/sentry/platform/systrap/usertrap`)** (#537):
  - Tracks discovered host-sealed pages via a lock-free copy-on-write snapshot (`sealedHolesSnapshot`) so non-nested hosts and nested unmaps outside sealed spans incur zero mutex or heap overhead.
  - Routes `subprocess.Unmap` and `subprocessBlockHost.unmapRange` through `unmapRange`/`unmapRangeErr` (with a lazy `EPERM` fallback) so lowest-PMA `munmap` sweeps and `MMap` rollbacks skip host-sealed pages instead of panicking.
  - Disables `usertrap` syscall patching before the first guest switch on `amd64` when the host seals pages overlapping `[0x60000, 0x70000)`, running `UnpatchSyscalls` via Sentry internal mappings so bare-metal checkpoints restored into nested `systrap` cleanly revert patched `.text` sites without touching stub `MapFile`.
  - Rejects `subBlockLayer.mapFile` ranges overlapping host-sealed blocks with `EPERM` before mutating block state or allocating composite pages.
  - Makes `loadUsertrap` fail closed with `PlatformEffectPopulate` and `RequirePlatformEffect: true`, disabling patching on failure to prevent retry spam and guest code corruption.
- **Diagnostics and regression tests (`pkg/gvx`, `internal/testelf`, `e2e/`)** (#537):
  - Logs fatal PID 1 signal exits in `collectKernelExitStatus` (`Warningf` for crash signals, `Infof` for normal termination signals).
  - Adds unit tests for sealed-hole snapshots, concurrent nested disable, sub-block overlap rejection, fail-closed `loadUsertrap`, and restored table unpatching, plus a deterministic nested patchable-syscall and low-`munmap` E2E test (`TestE2ENestedRungvxPatchableSyscall`).

## [v0.41.10002026120704] - 2026-12-14

This minor release adds Linux read-only direct file mapping in `hostfs`, host transparent huge pages for the Sentry memory file, and the pure-Go `io_uring` engine. It also hardens `hostfs`, `pgalloc`, checkpoint restore, and resource bounds. Existing `v0.40.x` checkpoint archives remain compatible.

### Performance and Memory

- **Linux read-only direct host file mapping in `hostfs` (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `docs/`)** (#517, #535):
  - Maps read-only and private `hostfs` mappings directly through `fsutil.MmapPreciseFile` on 4 KiB Linux `systrap` mounts without `MS_NOEXEC`.
  - Adds `GVX_DIRECT_MMAP` (`off`, `0`, or `false` to disable). Falls back to the chunk cache on writable shared mappings, `noexec` mounts, 16 KiB hosts, Android, KVM, and non-Linux hosts.
  - Caps optional direct-mmap readahead at 4 MiB, requires `O_RDONLY` host handles, and clears pending mmap handles on FD release.
- **Host transparent huge pages for the Sentry memory file (`pkg/gvx`, `pkg/sentry/pgalloc`, `docs/`)** (#518):
  - Adds `GVX_HUGEPAGES` (`auto` default, `on`, or `off`) on 4 KiB Linux hosts with 2 MiB huge pages, matching `runsc` pre-lockdown THP probing.
  - Fixes a multi-hugepage partial-edge release leak in `pgalloc.MemoryFile.releaseLocked` that dropped sub-release counts.
  - Hardens THP sysfs probing with `O_NOFOLLOW`, regular-file checks, a 4 KiB cap, and strict token validation. Sets `MADV_NOHUGEPAGE` when `off` on forced-shmem hosts.

### Sentry, `io_uring`, and Filesystems

- **Pure-Go `io_uring` engine package (`pkg/sentry/iouring`, `pkg/gvx`)** (#409, #520):
  - Adds the `pkg/sentry/iouring` engine package implementing ring state, worker lanes, polling, timeouts, linked requests, and save/restore quiesce, not yet wired to guest syscalls.
  - Drops teardown references before signaling actor exit during ring shutdown.
- **Side-effect tracking across soft interruptions in `rpcfs` (`pkg/sentry/fsimpl/rpcfs`)** (#533):
  - Implements `SideEffectTracker` and `ReportsSideEffects()` so sent mutating RPCs wait through soft interruptions while refusing new RPCs after abandonment.
  - Preserves `ctx.Block` in `acquireClient` during save quiesce to prevent deadlocks with `rpcfs.QuiesceForSave`.
- **Restore, kernel log, and resource boundary hardening (`pkg/gvx`, `pkg/sentry/kernel`, `pkg/sentry/pgalloc`, `pkg/sentry/fsimpl/chunkcache`)** (#518, #535):
  - Uses saturating arithmetic in `restoreFileLimit`, adds `MaxCommittedBytes`, and validates `MemAcct.Kind`, `Unfree*.Refs`, void-tail coverage, and `Subreleased` bounds in `pgalloc` metadata loading.
  - Re-applies `AllowSUID`, `SetReportedMemory`, and `ResizeKernelLogBufLen` after `Kernel.LoadFrom`, clamps restored `KernelLog` state in `afterLoad`, and caps manifest layer counts at 256.
  - Fixes `ParseCPUs` overflow and negative-zero edge cases, guards `PageRoundUp` overflow in `chunkcache`, and locks `s.cfg.Tuning` in `Checkpoint`.

### Testing, CI, and Documentation

- **CI, Android, and release workflow hardening (`.github/workflows/`, `pkg/cpuid`, `scripts/`)** (#519, #529, #535):
  - Compiles all Android-divergent package tests in CI, uses exported `cpuid` accessors, and adds isolated diff-lint and 16 KiB `io_uring` CI coverage.
  - Hardens `scripts/test-darwin-hvf.sh` and `.github/workflows/release.yml` with `ext/<tag>` commit parity and changelog validation before build and attestation.
- **Documentation and website updates (`README.md`, `docs/`, `website/`)** (#522, #523, #524, #525, #526, #527, #530, #531):
  - Adds the Blink ARM64 recipe, runtime comparison guide, community ecosystem showcase, and platform-specific README commands.
  - Enforces HTTPS in `normalizeSiteUrl` and improves website landing page metadata.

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

## Archived Releases

Older release notes are split by version range in `changelogs/`:

- [`changelogs/v0.30-v0.39.md`](changelogs/v0.30-v0.39.md) (`v0.30.10002026112300` through `v0.39.10012026120704`)
- [`changelogs/v0.20-v0.29.md`](changelogs/v0.20-v0.29.md) (`v0.20.10002026111600` through `v0.29.10002026112300`)
- [`changelogs/v0.10-v0.19.md`](changelogs/v0.10-v0.19.md) (`v0.10.10002026110200` through `v0.19.10002026111600`)
- [`changelogs/v0.1-v0.9.md`](changelogs/v0.1-v0.9.md) (`v0.1.0` through `v0.9.10012026110200`)
