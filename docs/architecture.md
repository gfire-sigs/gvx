# System Architecture of `gvx`

`gvx` ports Google's `gvisor` user-space Linux kernel (`Sentry` and `Netstack`) to Windows, macOS, Linux, and Android while tracking upstream continuously. Without booting a Linux VM, `rungvx` and `pkg/gvx` run unmodified ELF64 binaries and OCI containers inside one unprivileged process.

Host-specific code sits in isolated packages and OS-suffixed sibling files rather than inside core gVisor trees. Hardware virtualization (`whpx`, `hvf`), `systrap` stubs, EROFS layer compilation, pinned host mounts, and OS lockdown keep upstream overlap below 5.0%.

This document defines the supported targets, package import boundaries, cross-cutting kernel contracts, and verification tooling across `main`.

## Contents

<!-- toc:begin -->
- [1. Executive Summary and System Scope](#1-executive-summary-and-system-scope)
  - [1.1 Supported Host Targets](#11-supported-host-targets)
  - [1.2 Deliverables and Feature Map](#12-deliverables-and-feature-map)
- [2. Repository Layout and Upstream Synchronization](#2-repository-layout-and-upstream-synchronization)
  - [2.1 Layered Subsystem Map and Import Directionality](#21-layered-subsystem-map-and-import-directionality)
  - [2.2 Three-Tier Upstream Isolation Model](#22-three-tier-upstream-isolation-model)
  - [2.3 Upstream Diff and Synchronization Procedure](#23-upstream-diff-and-synchronization-procedure)
- [3. Subsystems and Cross-Cutting Contracts](#3-subsystems-and-cross-cutting-contracts)
  - [3.1 Host OS Primitives and Build-Tag Decoupling](#31-host-os-primitives-and-build-tag-decoupling)
  - [3.2 Hardware Hypervisor Backends: `whpx` and `hvf`](#32-hardware-hypervisor-backends-whpx-and-hvf)
  - [3.3 Stub-Process Execution Engine: `platform/systrap`](#33-stub-process-execution-engine-platformsystrap)
  - [3.4 Register Preservation and Two-Tier Synchronization](#34-register-preservation-and-two-tier-synchronization)
  - [3.5 Dual-Track Networking Backend: `pkg/netbackend`](#35-dual-track-networking-backend-pkgnetbackend)
  - [3.6 OCI Image Compilation and Host CA Injection](#36-oci-image-compilation-and-host-ca-injection)
  - [3.7 Host Filesystem Driver: `pkg/sentry/fsimpl/hostfs`](#37-host-filesystem-driver-pkgsentryfsimplhostfs)
  - [3.8 Volume Filesystem Driver: `pkg/sentry/fsimpl/ext4lite`](#38-volume-filesystem-driver-pkgsentryfsimplext4lite)
  - [3.9 Host Self-Lockdown and Security Model](#39-host-self-lockdown-and-security-model)
  - [3.10 Optional Containerd Control Adapter](#310-optional-containerd-control-adapter)
  - [3.11 Guest Kernel Interfaces for Docker Engine and Kubernetes](#311-guest-kernel-interfaces-for-docker-engine-and-kubernetes)
  - [3.12 State Shared Across Sandboxes in One Process](#312-state-shared-across-sandboxes-in-one-process)
  - [3.13 Pre-Lockdown Checkpoint and Restore](#313-pre-lockdown-checkpoint-and-restore)
  - [3.14 Android Host Runtime and Packaging](#314-android-host-runtime-and-packaging)
  - [3.15 Sandbox Lifecycle](#315-sandbox-lifecycle)
  - [3.16 Android Guest Devices: `binder`, `binderfs`, and `ashmem`](#316-android-guest-devices-binder-binderfs-and-ashmem)
  - [3.17 Guest Screen Viewer (`cmd/gvx-viewer`)](#317-guest-screen-viewer-cmdgvx-viewer)
- [4. Verification and Tooling](#4-verification-and-tooling)
  - [4.1 Test Architecture and Native-First Verification](#41-test-architecture-and-native-first-verification)
  - [4.2 Continuous Integration Matrix](#42-continuous-integration-matrix)
  - [4.3 Containerd Shim Verification](#43-containerd-shim-verification)
  - [4.4 Embedded `internal/xsys/unix` Package](#44-embedded-internalxsysunix-package)
  - [4.5 The gVisor Static Analyzers (`tools/gvisorlint`)](#45-the-gvisor-static-analyzers-toolsgvisorlint)
  - [4.6 Native State Code Generator (`tools/gostateify`)](#46-native-state-code-generator-toolsgostateify)
  - [4.7 Third-Party License Collector (`tools/licenses`)](#47-third-party-license-collector-toolslicenses)
  - [4.8 Reproducible Builds](#48-reproducible-builds)
<!-- toc:end -->

---

## 1. Executive Summary and System Scope

| Architectural Property | Design Contract | Verification Boundary |
| :--- | :--- | :--- |
| **Multi-OS, Multi-Arch Hosts** | Supports `windows/{amd64,arm64}`, `darwin/arm64`, `linux/{amd64,arm64}`, and `android/arm64`. | Executes matching-architecture `linux/amd64` and `linux/arm64` ELF64 workloads across hosts. |
| **Zero Runtime Elevation** | Runs under a standard user account and confines its host process before guest entry. | Needs no `sudo`, no UAC prompt, no kernel driver, and no daemon. |
| **Hardware 4 KiB Paging** | Runs guest code via `WinHvPlatform.dll` and `Hypervisor.framework` with 4 KiB guest pages. | Bypasses Windows 64 KiB `VirtualAlloc` alignment and Apple Silicon 16 KiB host pages. |
| **Stub Execution (`systrap`)** | Runs `seccomp`-trapped `systrap` on Linux/Android, and opt-in binary rewriting (`winsystrap`) on Windows. | Executes ELF64 binaries and JIT runtimes (V8, HotSpot) without hypervisor APIs. |
| **Driverless Networking** | Connects Netstack to Go `net` NAT (`-net=nat`) or an in-memory `wireguard-go` tunnel (`-net=wg`). | Runs `docker:dind`, single-node and multi-node `k3s`, Flannel, and Calico VXLAN. |
| **Direct OCI Compilation** | Compiles `.tar.gz`/`.tar.zst` layers into cached read-only EROFS files under `tmpfs` or `ext4lite`. | Runs unmodified images without unpacking Linux metadata onto NTFS or APFS. |
| **Lockdown-Safe C/R** | Pre-opens bundles and `gvx-ctrl/2` listeners before `hostlockdown.Apply()`, validating untrusted manifests. | Restores tasks, memory, `hostfs`, `ext4lite`, and netns under containment. |
| **Upstream Isolation** | Separates host logic into Tier 1 packages, Tier 2 siblings, and isolated `ext/`. | Enforces a `< 5.0%` CI diff gate; builds pure Go with Go 1.27.5+ without Bazel. |

```mermaid
flowchart TD
    hostapp["1. Host Caller (cmd/rungvx, pkg/gvx, or android/library)<br/>Run, Checkpoint, and Restore Lifecycle + Per-Sandbox Tuning"]
    oci["2. pkg/oci & pkg/gvx/hostcerts<br/>Multi-Arch OCI Pull, In-Memory Tar-to-EROFS Cache, and Host CA Bundle"]
    lockdown["3. pkg/hostlockdown<br/>Windows RestrictedToken/JobObject, macOS Seatbelt, Linux Landlock+seccomp"]
    sentry["4. pkg/sentry/kernel (Pure-Go Linux Syscall, Task, Cgroup v2, & State Engine: amd64 & arm64)"]

    hostapp -->|"Pull & compile layers"| oci
    oci -->|"Pre-open handles & lock down"| lockdown
    lockdown -->|"Enter guest execution"| sentry

    subgraph vfs["pkg/sentry/vfs (VFS2 Layer)"]
        overlay["fsimpl/overlay<br/>tmpfs Upper + Multi-Layer EROFS Lower"]
        ext4lite["fsimpl/ext4lite<br/>Single host .ext4 file with jbd2 journal"]
        hostfs["fsimpl/hostfs<br/>os.Root + NtCreateFile / openat + .gvx_meta"]
    end

    subgraph net["pkg/tcpip, pkg/netbackend, & pkg/ipset (Pure-Go Netstack)"]
        nat["Track A (-net=nat)<br/>L4 Go net NAT, -p Port Forwarder, & DNS Relay"]
        wg["Track B (-net=wg) & Overlay Links<br/>L3 wgtun + wireguard-go, VXLAN, Bridge, Conntrack, & IPSet"]
    end

    subgraph platform["pkg/sentry/platform (Execution Backend)"]
        whpx["platform/whpx<br/>Windows WinHvPlatform.dll 4KB EPT/Stage-2 (amd64 & arm64)"]
        hvf["platform/hvf<br/>macOS Hypervisor.framework 4KB Stage-1 / 16KB Stage-2 (arm64)"]
        systrap["platform/systrap<br/>Linux upstream (4KB & 16KB sub-blocks) + Windows winsystrap"]
    end

    sentry -->|"VFS2 Calls"| vfs
    sentry -->|"Socket I/O"| net
    sentry -->|"Context.Switch & Memory Map"| platform
```

### 1.1 Supported Host Targets

Hardware virtualization (`whpx` and `hvf`) is the default backend on Windows and macOS. On Windows, `--backend=auto` fails closed without `whpx` unless `-allow-unconfined-systrap` opts into `systrap`. Untrusted Windows guests require `whpx`, and guest architectures must match the host CPU. On Linux and Android, `--backend=auto` selects `systrap`; pass `--backend=kvm` on 4 KiB Linux with usable `/dev/kvm` to select `kvm`. A `-race` build rejects `kvm` with `ErrPlatformUnavailable`, because the race detector instruments guest ring-0 code.

`darwinsystrap` was removed because macOS forces 16 KiB user mappings and reserves a 4 GiB `PAGEZERO`, blocking 4 KiB segments and non-PIE binaries. Intel Macs (`darwin/amd64`) and Rosetta 2 are unsupported.

| Host Target | Primary Backend | Fallback / Opt-In Backend | Host Page Granularity | Platform Requirements |
| :--- | :--- | :--- | :--- | :--- |
| `windows/amd64` | `whpx` (`WinHvPlatform.dll`, 4 KiB EPT) | `systrap` (opt-in; trusted only) | 4 KiB page / 64 KiB reserve | Windows 10 (2004+) or Windows 11 with WHP enabled. |
| `windows/arm64` | `whpx` (`Arm64Support`, 4 KiB Stage-2) | `systrap` (opt-in; trusted only) | 4 KiB page / 64 KiB reserve | Windows 11 24H2 (`Build 26100.3915+`) for `whpx`. |
| `darwin/arm64` | `hvf` (`Hypervisor.framework`, Stage-1 4 KiB) | None (`ErrUnavailable`) | 16 KiB page | Apple Silicon with `com.apple.security.hypervisor`. |
| `darwin/amd64` | None | None | None | Unsupported. |
| `linux/amd64` | Upstream `systrap` | Opt-in `kvm` (4 KiB, `--backend=kvm`) | 4 KiB page | Official target; full CI `e2e/`, KVM, and POSIX suites. |
| `linux/arm64` | Upstream `systrap` (4 KiB or 16 KiB sub-blocks) | Opt-in `kvm` (4 KiB, `--backend=kvm`) | 4 KiB or 16 KiB page | Official target; 4 KiB native and 16 KiB QEMU CI. |
| `android/arm64` | Upstream `systrap` | None (lacks `/dev/kvm`) | 4 KiB or 16 KiB page | Packaged as `librungvx.so` in `gvx-android.aar` (`minSdkVersion 30`). |

### 1.2 Deliverables and Feature Map

The repository builds standalone, embeddable, extension, shim, and Android deliverables backed by core subsystems.

| Deliverable or Subsystem | Owning Packages | Component Specification |
| :--- | :--- | :--- |
| Standalone CLI (`rungvx`) | `cmd/rungvx`, `pkg/rungvx` | [`cli.md`](cli.md); [`components/rungvx.md`](components/rungvx.md) |
| Embeddable Go SDK & Control | `pkg/gvx`, `pkg/gvx/{control,shm,tuning,exttest}` | [Section 3.15](#315-sandbox-lifecycle); [`components/sandbox.md`](components/sandbox.md); [`control-protocol.md`](control-protocol.md) |
| Extension Submodule (`ext/`) | `ext/cmd/rungvx`, `ext/extensions/gpu`, `ext/extensions/nvproxy` | [`components/gpu-extension.md`](components/gpu-extension.md); [`components/nvproxy-extension.md`](components/nvproxy-extension.md); [`extensions-plan.md`](extensions-plan.md) |
| Optional Containerd Control Shim | `cmd/containerd-shim-gvx-v2`, `internal/gvxshim` | [Section 3.10](#310-optional-containerd-control-adapter); [`components/containerd-shim.md`](components/containerd-shim.md) |
| Android Library (`gvx-android.aar`) | `android/`, `tools/androidprobe` | [`components/android.md`](components/android.md) |
| Hardware Hypervisor Backends | `pkg/sentry/platform/{whpx,hvf,hvcommon}` | [`components/hypervisors.md`](components/hypervisors.md) |
| Windows and Linux `systrap` | `pkg/sentry/platform/systrap` | Section 3.3; [`systrap-windows.md`](systrap-windows.md) |
| Single-File Ext4 Volumes | `pkg/sentry/fsimpl/ext4lite`, `pkg/sentry/blockdev` | [`components/ext4lite.md`](components/ext4lite.md) |
| Pinned Host Filesystem & Proxy VFS | `pkg/sentry/fsimpl/{hostfs,rpcfs,chunkcache,fsutilx}` | [`components/hostfs.md`](components/hostfs.md) |
| Driverless Networking & Overlays | `pkg/netbackend`, `pkg/ipset`, `pkg/tcpip/link/{vxlan,wgtun}`, `genetlink` | [`components/netbackend.md`](components/netbackend.md) |
| Pure-Go `io_uring` Engine | `pkg/sentry/iouring` | [`components/io-uring.md`](components/io-uring.md) |
| OCI Image Compiler & Host CAs | `pkg/oci`, `pkg/gvx/hostcerts` | [`components/oci.md`](components/oci.md) |
| Pre-Execution Host Self-Lockdown | `pkg/hostlockdown` | [`components/hostlockdown.md`](components/hostlockdown.md) |

---

## 2. Repository Layout and Upstream Synchronization

`gvx` tracks the pre-generated `go` branch of `https://github.com/google/gvisor.git` (`upstream/go`), where upstream publishes `go_stateify` and `go_marshal` output for `amd64` and `arm64`. Consequently, `gvx` compiles with `go build` without Bazel, while `tools/gostateify` generates `*_state_autogen.go` for `gvx`-owned and Tier 2 packages.

```text
gvx/ (Tracks google/gvisor@go)
 ├── AGENTS.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md, README.md, SECURITY.md, CHANGELOG.md
 ├── UPSTREAM_COMMIT                        # Pinned google/gvisor go-branch commit SHA
 ├── entitlements.plist                     # com.apple.security.hypervisor entitlement for macOS
 ├── LICENSE, go.mod, go.sum, skills-lock.json  # License, module definition, and locked skill versions
 ├── .github/                              # Workflows and the pull request template
 ├── .agents/                              # Engineering skills referenced by AGENTS.md
 ├── android/                               # Android AAR library (dev.gfire.gvx.Gvx) and sample service
 ├── cmd/
 │   ├── rungvx/                            # Pure-Go CLI entrypoint (imports only pkg/rungvx)
 │   ├── gvx-viewer/                        # Isolated RFB viewer for guest screens (own go.mod)
 │   └── containerd-shim-gvx-v2/            # Optional containerd v3 control shim
 ├── ext/                                   # Nested Go submodule (z.gfire.dev/gvx/ext)
 │   ├── cmd/rungvx/                        # Extended CLI selected via -tags ext_gpu or ext_all
 │   └── extensions/gpu/                    # Optional GPU Extension SPI plugin
 ├── docs/
 │   ├── architecture.md, cli.md, compatibility.md, control-protocol.md, glossary.md, troubleshooting.md
 │   ├── environment.md, tunables.md, tier2-index.md
 │   ├── extensions-plan.md, systrap-windows.md, moonshots.md, moonshot-external-synchrony.md
 │   ├── components/                        # Standalone specifications per major subsystem
 │   └── recipes/                           # Docker Engine and Kubernetes user recipes
 ├── internal/                              # gvxshim, acceptprog probes, weakmap, embedded xsys/unix
 ├── pkg/
 │   ├── rungvx/                            # Standalone CLI implementation and CLIPlugin interface
 │   ├── gvx/                               # Embeddable SDK, control/, hostcerts/, tuning/, shm/, exttest/
 │   ├── oci/                               # Multi-arch OCI client, cache, Tar-to-EROFS compiler
 │   ├── netbackend/                        # NAT forwarder, DNS relay, bandwidth/policy, WireGuard
 │   ├── ipset/, tcpip/link/{vxlan,wgtun}/  # Guest IP sets, VXLAN, and shared WireGuard TUN endpoint
 │   ├── hostlockdown/                      # Windows, macOS, Linux, and Android host self-confinement
 │   ├── sync/, memutil/, fd/, fdnotifier/  # Cross-platform host OS primitives (Tier 2 siblings)
 │   └── sentry/
 │       ├── blockdev/                      # Lock-free 17-field disk statistics
 │       ├── iouring/                       # Pure-Go Linux io_uring engine (opt-in -io-uring)
 │       ├── socket/netlink/genetlink/      # Generic Netlink router and in-guest WireGuard family
 │       ├── platform/{whpx,hvf,hvcommon,kvm,systrap}/
 │       └── fsimpl/{chunkcache,fsutilx,hostfs,ext4lite,rpcfs}/
 ├── e2e/                                   # OS-agnostic black-box end-to-end suite
 ├── runsc/, shim/, sandboxexec/, webhook/  # Upstream gVisor runtime sources, synced; rungvx links only runsc/boot/filter/config
 ├── scripts/                               # Build, signing, sync, lint, repro, pjdfstest, android, linux16k
 └── tools/                                 # upstream, gostateify, gvisorlint, checklocks, slimlink, licenses, androidprobe, shiminterop, snapshotimage, xdp
```

### 2.1 Layered Subsystem Map and Import Directionality

Strict top-down import directionality keeps host OS bindings out of the pure-Go Sentry kernel. `tools/upstream` (`boundaries.go`, `VerifyBoundaries`) verifies these package imports in CI against the allowlists summarized below. Foundational types (`pkg/context`, `pkg/hostarch`, `pkg/usermem`, `pkg/sentry/memmap`) are permitted across platform and VFS interfaces; exceptions require registration in `boundaries.go`.

| Package | Single Responsibility | Permitted Internal Imports | Forbidden Imports |
| :--- | :--- | :--- | :--- |
| `cmd/containerd-shim-gvx-v2` | Entrypoint for the optional containerd shim. | `internal/gvxshim` | `pkg/*`, `runsc/*`, `shim/*` |
| `cmd/gvx-viewer` | RFB viewer for guest screens in an isolated Go module. | None | Root runtime, `cmd/*`, `internal/*` |
| `internal/gvxshim` | Shim bootstrap, ttRPC serving, leases, and teardown. | Containerd types, ttRPC, protobuf, OS APIs | `pkg/*`, `runsc/*`, `shim/*`, `cmd/*` |
| `tools/shiminterop` | Isolated containerd `2.1.5` SDK interoperability tests. | None | Root runtime, `cmd/*`, `internal/*` |
| `tools/gostateify` | Reflection-free `pkg/state` generator and drift checker. | `golang.org/x/tools/*` | Production `pkg/*`, `cmd/*`, `internal/*` |
| `cmd/rungvx` | Thin pure-Go CLI entrypoint. | `pkg/rungvx` | `pkg/gvx/*`, `pkg/sentry/*`, `ext/*`, `WinHvPlatform.dll` |
| `pkg/rungvx` | CLI subcommands and `CLIPlugin` runner. | `pkg/gvx`, `pkg/gvx/control`, `pkg/gvx/tuning`, `pkg/oci`, `gopkg.in/yaml.v3` | `pkg/sentry/*`, `pkg/gvx/exttest`, `pkg/hostlockdown/*`, `cmd/*`, `ext/*` |
| `ext/` | Optional compile-time extension submodule. | `ext/*`, `pkg/gvx`, `pkg/gvx/shm`, `pkg/rungvx`, `pkg/fd`, `golang.org/x/sys/{unix,windows}`, VFS/sysfs SPI | `internal/*`, `pkg/hostlockdown/*`, `pkg/netbackend/*`, `pkg/sentry/kernel`, `pkg/sentry/platform/*`, `cmd/*` |
| `ext/extensions/gpu/virtgpu` | DRM render-node driver for virtio-gpu in the Sentry. | `gpuproto`, `pkg/gvx/shm`, `pkg/sentry/{vfs,memmap,fsutil,arch,fsimpl/sys}`, `kernel.FDTable`, `ktime.Clock` | `internal/*`, `pkg/gvx`, `pkg/rungvx/*`, `pkg/hostlockdown/*`, `pkg/netbackend/*`, prod `pkg/sentry/platform/*` |
| `ext/workers/gpu-renderer-windows` | GPU renderer worker for Windows, a separate Go module and host process. | `gpuproto`, `pkg/gvx/helperhandles`, `github.com/ironpark/ggfx/virgl/*`, `golang.org/x/sys/windows` | `internal/*`, `pkg/hostlockdown/*`, `pkg/netbackend/*`, `pkg/sentry/kernel`, `pkg/sentry/platform/*`, `cmd/*` |
| `pkg/gvx` | Orchestrates OCI, mounts, networking, lockdown, Sentry, and C/R. | `pkg/gvx/{control,shm,tuning,hostcerts}`, `pkg/oci`, `pkg/netbackend`, `pkg/hostlockdown`, `pkg/sentry/*`, `pkg/fd`, `pkg/state`, `pkg/tcpip/*` | `cmd/*`, `ext/*`, `pkg/rungvx/*`, `pkg/gvx/exttest`, `internal/gvxshim/*` |
| `pkg/gvx/shm` | Cross-OS imported shared-memory regions and byte quotas. | `pkg/context`, `pkg/errors/linuxerr`, `pkg/hostarch`, `pkg/safemem`, `pkg/sentry/memmap`, OS syscalls | `pkg/gvx`, `pkg/sentry/{kernel,vfs,platform}/*`, `cmd/*`, `ext/*` |
| `pkg/gvx/exttest` | Narrow shared test helpers for `ext/e2e`. | `pkg/gvx`, `internal/{hvtest,systraptest,testimage}` | Production packages (`cmd/*`, `pkg/gvx`, `ext/*` production files) |
| `pkg/gvx/control` | `gvx-ctrl/2` wire framing, auth, and capability policy. | `pkg/gvx/tuning`, `internal/xsys/unix`, `windows`, `zstd` | `pkg/gvx`, `pkg/sentry/*`, `cmd/*`, `pkg/hostlockdown` |
| `pkg/oci` | Multi-arch OCI registry client, cache, and Tar-to-EROFS compiler. | `pkg/abi/linux`, `pkg/erofs` | `pkg/sentry/*`, `pkg/gvx/*`, `pkg/hostlockdown` |
| `pkg/netbackend` | Bridges Netstack to NAT forwarders or `wireguard-go`. | `pkg/state`, `pkg/tcpip/*`, `pkg/gvx/tuning` | `pkg/sentry/*`, `pkg/hostlockdown`, `WinHvPlatform.dll` |
| `pkg/hostlockdown` | Host self-lockdown across Windows, macOS, Linux, and Android. | `golang.org/x/sys/windows`, `internal/xsys/unix` | `pkg/sentry/*`, `pkg/tcpip/*`, `pkg/gvx/*` |
| `pkg/sentry/kernel` | OS-agnostic Linux tasks, signals, and syscalls (`amd64`, `arm64`). | `pkg/abi/linux`, `pkg/sentry/platform`, `pkg/sentry/vfs`, `pkg/sync`, `internal/weakmap` | `golang.org/x/sys/windows`, `pkg/hostlockdown` |
| `pkg/sentry/iouring` | Pure-Go Linux `io_uring` rings, queues, workers, and SQPOLL. | `pkg/abi/linux`, `pkg/sentry/{kernel,vfs,mm,pgalloc,ktime,limits}`, `pkg/state`, `pkg/sync`, `pkg/waiter` | `pkg/sentry/syscalls/*`, `pkg/sentry/socket/*`, `pkg/sentry/platform/*`, `pkg/sentry/fsimpl/iouringfs` |
| `pkg/sentry/platform/hvcommon` | Shared Stage-2 GPA mapper, `CommHeader`, Stage-1 pool, encoders. | `pkg/hostarch`, `pkg/sentry/memmap` | `pkg/sentry/kernel`, `pkg/sentry/vfs` |
| `pkg/sentry/platform/whpx` | Windows Hypervisor Platform backend (`amd64`, `arm64`). | `pkg/sentry/platform`, `hvcommon`, `pkg/memutil`, `pkg/abi/linux`, `windows` | `pkg/sentry/kernel`, `pkg/sentry/vfs` |
| `pkg/sentry/platform/hvf` | macOS `Hypervisor.framework` backend (`arm64`). | `pkg/sentry/platform`, `hvcommon`, `pkg/memutil`, `pkg/abi/linux`, `internal/xsys/unix` | `pkg/sentry/kernel`, `pkg/sentry/vfs` |
| `pkg/sentry/platform/kvm` | Linux 4 KiB KVM hypervisor backend (`amd64`, `arm64`). | `pkg/cpuid`, `pkg/fd`, `pkg/hostarch`, `pkg/ring0`, `pkg/ring0/pagetables`, `pkg/seccomp`, `pkg/sighandling`, `internal/xsys/unix` | `pkg/sentry/kernel`, `pkg/sentry/vfs`, `whpx`, `hvf`, `systrap` |
| `pkg/sentry/platform/systrap` | Linux (4 KiB/16 KiB) and Windows stub execution engine. | `pkg/sentry/platform`, `hvcommon`, `pkg/memutil`, `pkg/abi/linux`, `golang.org/x/arch/*` | `pkg/sentry/kernel`, `whpx`, `hvf` |
| `pkg/sentry/fsimpl/hostfs` | Pinned host directory/file VFS2 driver and `.gvx_meta` journal. | `pkg/sentry/vfs`, `chunkcache`, `fsutilx`, `pkg/abi/linux`, `pkg/fd`, `pkg/hostlockdown` | `pkg/sentry/platform/*` |
| `pkg/sentry/devices/binder` | Binder file operations for Android guests; copies bytes between guest memory and `bcore`. | `binder/bcore`, `pkg/abi/linux`, `pkg/sync`, `pkg/waiter`, `pkg/sentry/{arch,kernel,kernel/auth,pgalloc,usage,vfs}` | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/devices/binder/bcore` | Binder protocol state: nodes, references, transactions, buffers. No Sentry import. | `pkg/abi/linux`, `pkg/errors/linuxerr`, `pkg/sync` | `pkg/sentry/*`, `pkg/gvx/*` |
| `pkg/sentry/devices/ashmem` | `/dev/ashmem`, the Android shared memory device, on `tmpfs` files. | `pkg/sentry/fsimpl/tmpfs`, `pkg/sentry/{arch,kernel,kernel/auth,vfs}`, `pkg/abi/linux`, `pkg/sync` | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/fsimpl/binderfs` | `binderfs`: each mount holds its own binder devices (`BINDER_CTL_ADD`). | `pkg/sentry/devices/binder`, `pkg/sentry/fsimpl/kernfs`, `pkg/sentry/{arch,kernel,kernel/auth,vfs}`, `pkg/refs` | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/devices/dmaheap` | DMA heap `/dev/dma_heap/system`; its buffers are tmpfs files, and their pages are guest memory. | `pkg/abi/linux`, `pkg/context`, `pkg/errors/linuxerr`, `pkg/hostarch`, `pkg/sentry/{arch,fsimpl/tmpfs,kernel,kernel/auth,memmap,usage,vfs}`, `pkg/sync`, `pkg/usermem` | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/devices/loopdev` | Loop control device, the loop devices `/dev/loop0` to `/dev/loop7`, and the named loop disks. | `pkg/abi/linux`, `pkg/context`, `pkg/errors/linuxerr`, `pkg/hostarch`, `pkg/usermem`, `pkg/sync`, `pkg/sentry/{arch,blockdev,kernel,kernel/auth,memmap,vfs}` | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/bpfmap` | BPF map types, the size limits of maps, and map data in Go memory. | `pkg/errors/linuxerr`, standard library only | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/fsimpl/ext4lite` | Single-file JBD2-journaled ext4 volume driver. | `pkg/sentry/vfs`, `pkg/sentry/blockdev`, `chunkcache`, `fsutilx`, `pkg/abi/linux`, `pkg/fd` | `pkg/sentry/platform/*`, `cmd/*` |
| `pkg/sentry/blockdev` | Disk registry (`Registry`) and atomic I/O counters for each disk. | `pkg/context`, `pkg/errors/linuxerr`, `pkg/state`, `pkg/sync`, `pkg/sentry/vfs` | `pkg/sentry/platform/*`, `pkg/sentry/kernel/*`, `pkg/gvx/*` |
| `pkg/sentry/fsimpl/ext4ro` | Read-only `ext4` file system type for loop-device images. Its `image` subpackage parses the image and uses the standard library only. | `pkg/abi/linux`, `pkg/atomicbitops`, `pkg/context`, `pkg/errors/linuxerr`, `pkg/fspath`, `pkg/log`, `pkg/sync`, `pkg/usermem`, `pkg/sentry/{devices/loopdev,fsimpl/ext4ro/image,fsimpl/kernfs,fsimpl/tmpfs,kernel,kernel/auth,memmap,vfs}` | `pkg/gvx/*`, `pkg/sentry/platform/*` |
| `pkg/sentry/fsimpl/rpcfs` | Client-served proxy VFS2 driver for `rungvx mount serve`. | `pkg/sentry/vfs`, `pkg/abi/linux`, `pkg/errors/linuxerr`, `pkg/usermem` | `pkg/gvx/*`, `pkg/sentry/platform/*`, `pkg/hostlockdown` |
| `pkg/sync`, `pkg/memutil`, `pkg/fd` | Host futexes, shared memory views, and handle wrappers. | `golang.org/x/sys/windows`, `internal/xsys/unix` | `pkg/sentry/*` |

### 2.2 Three-Tier Upstream Isolation Model

Repository files fall into three isolation tiers so upstream synchronization remains mechanical:

| Isolation Tier | File Paths | Upstream Overlap | Maintenance Rule |
| :--- | :--- | ---: | :--- |
| **Tier 1: Additive Packages** | `cmd/{rungvx,containerd-shim-gvx-v2,gvx-viewer}/`, `pkg/rungvx/`, `pkg/gvx/`, `pkg/oci/`, `pkg/netbackend/`, `pkg/ipset/`, `pkg/tcpip/link/{vxlan,wgtun}/`, `pkg/hostlockdown/`, `pkg/sentry/iouring/`, `pkg/sentry/devices/{binder,ashmem,dmaheap,input,loopdev}/`, `pkg/sentry/bpfmap/`, `pkg/sentry/fsimpl/binderfs/`, `pkg/sentry/socket/netlink/genetlink/`, `pkg/sentry/platform/{whpx,hvf,hvcommon}/`, `pkg/sentry/blockdev/`, `pkg/sentry/fsimpl/{chunkcache,ext4ro,fsutilx,hostfs,ext4lite,rpcfs}/`, `ext/`, `e2e/`, `internal/`, `scripts/`, `.github/`, `tools/`, `android/`, `docs/` | `0.0%` | Owned wholly by `gvx`; protected by `tools/upstream/file_mask.txt`. |
| **Tier 2: Sibling Files** | `*_windows*`, `*_darwin*`, and `*_xplat*` files placed inside upstream packages | `0.0%` | Selected by Go build tags beside unmodified `*_linux.go` files; zero diff budget. |
| **Tier 3: Build-Tag and Seam Patches** | Allowlisted pure-Go upstream files (`tools/upstream/buildtag_allowlist.txt`) | `< 5.0%` | Re-applied by `tools/upstream -mode=retag`; `runsc`/`shim`/`gofer` fences stay separate. |

The `< 5.0%` Tier 3 ceiling measures modified code lines against the upstream Go and assembly line baseline, charging `max(added, deleted)` lines per hunk.

[`tier2-index.md`](tier2-index.md) lists every non-test Tier 2 source file with its leading doc sentence. Run `go run ./tools/upstream -mode=index` after adding, removing, or renaming a Tier 2 file. Re-run it after editing a file's leading doc comment. The `docs` workflow runs `-mode=index -check` and fails when the index is stale.

`go run ./tools/upstream -mode=doccheck` verifies documentation references against the repository. The `docs` workflow runs it on every change and fails on each defect below:

- A relative link, heading anchor, or inline repository path that does not resolve.
- A bare Go or assembly filename matching no file in the repository.
- Under a header such as ``Files in `directory` ``, a Go or assembly filename in that column missing from that directory. The header can also read `File in`, `File(s) in`, or `Registered in`.
- Under the same header, a path entry in that column missing from that directory.
- A `toc:begin` block omitting any level-2 or level-3 heading, or left unclosed at end of file.
- An [`environment.md`](environment.md) row listing a file that omits its variable, or omitting a repository Go or script file that reads the variable.
- An unlisted `GVX_*` variable read outside test code.
- A code fence or HTML comment left unclosed at end of file.

```mermaid
flowchart LR
    upstream["1. google/gvisor<br/>(upstream/go branch)"]
    merge["2. git merge --no-commit<br/>upstream/go + gostateify"]
    retag["3. tools/upstream -mode=retag<br/>Rewrite //go:build linux || windows || darwin"]
    audit["4. tools/upstream -mode=audit<br/>Verify modified upstream code &lt; 5.0%"]
    verify["5. Update UPSTREAM_COMMIT<br/>Build for five host targets and Android arm64"]

    upstream -->|"git fetch"| merge
    merge -->|"retag"| retag
    retag -->|"audit"| audit
    audit -->|"&lt; 5.0%"| verify
```

### 2.3 Upstream Diff and Synchronization Procedure

Run `scripts/sync-upstream.sh` from a clean checkout to synchronize with `google/gvisor`.

> [!WARNING]
> Do not hand-edit `*_linux.go` or unrecorded Tier 3 files. Unregistered edits cause merge conflicts and fail the CI audit gate. Register every Tier 3 rule in `tools/upstream/buildtag_allowlist.txt`.

```bash
./scripts/sync-upstream.sh -release=latest
```

The script updates `UPSTREAM_COMMIT` and `tools/upstream/sync_manifest.json`, regenerates state files, notices and the Tier 2 index, then checks the audit budget and builds the five host targets and Android arm64. To pin a release, replace `latest` with its tag, for example `release-20261226.0`.

`tools/upstream` provides these modes:

| Mode | Role |
| :--- | :--- |
| `-mode=resolve` | Resolves `-release=latest` or `-release=release-YYYYMMDD.N` to its matching commit on `refs/heads/go`. Lists newer unmerged tags as pending and supports `-json`. |
| `-mode=triage` | Runs a read-only merge against `UPSTREAM_COMMIT` and classifies the delta into `ring-0` through `ring-3`. Checks reachable packages, seams, watchlists, stale allowlist and `gostateify` rules, and advisory checkpoint, `runsc`, and `e2e-images` signals; supports `-json`. |
| `-mode=sync` | Merges `upstream/go` in a Git fork, or runs an incremental three-way archive overlay onto a non-Git working tree. Accepts `-release`, `-resolved`, or `-ref`. |
| `-mode=retag` | Re-applies allowlisted build tags. |
| `-mode=restore` | Reverts unallowlisted upstream edits, then re-applies allowlisted changes. |
| `-mode=audit` | Compares the working tree against `UPSTREAM_COMMIT` and fails above the diff ceiling. |
| `-mode=index` | Regenerates [`tier2-index.md`](tier2-index.md), or verifies it without writing when passed `-check`. |
| `-mode=doccheck` | Verifies documentation links, anchors, repository paths, table entries, TOCs, and [`environment.md`](environment.md) rows. |
| `-mode=versioncheck` | Verifies SemVer release tags against existing Git tags, monotonic counter rules, and `tools/upstream/sync_manifest.json`. |

---

## 3. Subsystems and Cross-Cutting Contracts

Each major subsystem has a dedicated specification under [`components/`](components/hypervisors.md) or [`systrap-windows.md`](systrap-windows.md).

### 3.1 Host OS Primitives and Build-Tag Decoupling

`tools/upstream` widens build tags on allowlisted files to `linux || windows || darwin`, while Tier 2 siblings implement host primitives:

| Package | Linux Primitive | Windows Sibling (`*_windows.go`) | macOS Sibling (`*_darwin.go`) |
| :--- | :--- | :--- | :--- |
| `pkg/sync` | `SYS_FUTEX` | 64-shard table over `WaitOnAddress` / `WakeByAddress*` | `__ulock_wait` / `__ulock_wake` via `syscall6` |
| `pkg/memutil` & `pgalloc` | `memfd_create`, `mmap`, `MADV_DONTNEED`, `FALLOC_FL_PUNCH_HOLE`, `mincore` | `VirtualAlloc` (`whpx`); `CreateFileMappingW`, `MEM_RESET`, `DiscardVirtualMemory`, `K32QueryWorkingSetEx` (`systrap`) | `mmap(MAP_ANON)`, `mach_vm_remap`, `MADV_ZERO` + `MADV_FREE_REUSABLE` (default) or 16 KiB `F_PUNCHHOLE` (`DiskBackedFile`), 4 KiB `darwinMincore` |
| `pkg/sentry/time` & `hostcpu` | `CLOCK_MONOTONIC`, `getcpu` | `QueryPerformanceCounter`, `GetCurrentProcessorNumberEx` | `mach_continuous_time`, `pthread_cpu_number_np` |
| `pkg/fd` | Raw FD, `dup3`, `SCM_RIGHTS` | `HostHandle` wrapping `syscall.Handle` | `HostHandle` wrapping FD (`F_DUPFD_CLOEXEC`) |
| `pkg/fdnotifier` | Edge-triggered `epoll` | Passive descriptor table | `kqueue` notifications for imported pipes and terminals, with non-blocking `poll` for immediate readiness |
| `internal/xsys/unix` | Linux syscalls and structs | Translates `SYS_MMAP`/`PREAD64` to Win32 | Bridges 48-byte `darwinMsghdr`, `Stat_t`, `Dirent`, `Fallocate` |
| `pkg/sentry/iouring` | Pure-Go Sentry engine (opt-in `-io-uring`; default `-ENOSYS`) | Pure-Go Sentry engine (opt-in `-io-uring`; default `-ENOSYS`) | Pure-Go Sentry engine (opt-in `-io-uring`; default `-ENOSYS`) |

On Darwin, an imported anonymous pipe reports `EPOLLERR` without `EPOLLOUT` when its last reader closes. Darwin discards the buffer on disconnect, so gvx cannot tell whether it had space for another write. Linux can report both flags in that case.

On 16 KiB hosts (macOS, Android 16, Debian `arm64-16k`), `pgalloc` aligns allocations `>= 16 KiB` to 16 KiB boundaries. It punches whole 16 KiB host holes, zeroes reclaimed 4 KiB sub-pages, and expands `mincore(2)` four-to-one (`mincoreExpandHostPages`). Each `MemoryFile` owns a per-sandbox `usage.Memory` ledger (`MemoryFileOpts.Accounting`) and notifies registered write observers (`ObserveHostWrites`).

### 3.2 Hardware Hypervisor Backends: `whpx` and `hvf`

`platform/whpx` (`windows/{amd64,arm64}`) and `platform/hvf` (`darwin/arm64`) share `platform/hvcommon` (`RegionTable`, `PageTablePool`, 304-byte `CommHeader`, and encoders). Both map `pgalloc.MemoryFile` chunks into Stage-2 once and resolve subsequent faults in 4 KiB guest page tables without hypervisor calls. Consult [`components/hypervisors.md`](components/hypervisors.md) for paging invariants, CPUID masking, `membarrier`, measurements, and files.

```mermaid
sequenceDiagram
    participant guest as Guest Ring-3 / EL0 ELF<br/>(amd64 or arm64)
    participant stub as In-Partition Ring-0 / EL1 Stub<br/>(bluepill & stubgen)
    participant comm as Shared 4 KB CommPage<br/>(Host & Guest Mapped)
    participant hv as WHPX (WinHvPlatform.dll)<br/>or HVF (Hypervisor.framework)
    participant sentry as Go Sentry Kernel<br/>(Task Goroutine)

    guest->>stub: 1. SYSCALL / SVC #0 or Page Fault
    stub->>comm: 2. Spill GPRs, PC, and SP
    stub->>hv: 3. HLT / GPA-0 load / HVC #0
    hv->>sentry: 4. Return from vCPU run
    sentry->>comm: 5. Read spilled registers
    sentry->>sentry: 6. Dispatch syscall or VMA fault
    sentry->>comm: 7. Write return regs and PC/SP
    sentry->>hv: 8. Resume vCPU
    hv->>stub: 9. Resume reload routine
    stub->>comm: 10. Reload registers
    stub->>guest: 11. Return via SYSRETQ / ERET
```

### 3.3 Stub-Process Execution Engine: `platform/systrap`

`platform/systrap` runs guest instructions natively inside isolated stub processes on Linux (4 KiB and 16 KiB pages), Android, and opt-in Windows (`winsystrap`). Consult [`systrap-windows.md`](systrap-windows.md) for Windows binary patching, fast paths, measurements, island reclamation, and security limits.

```mermaid
sequenceDiagram
    participant guest as Guest Thread<br/>(Stub Process)
    participant island as Trampoline Island &<br/>Spill Routine
    participant sysmsg as Shared winSysmsg Page<br/>& Event Pair
    participant debug as NT Debug Object<br/>(Faults & Signals)
    participant sentry as Go Sentry Kernel<br/>Process

    rect rgba(225, 29, 72, 0.08)
        Note over guest,sentry: First Execution of a Code Page (Lazy Page-Trap)
        guest->>debug: 1. Execute fault on non-RX view
        debug->>sentry: 2. Exception event
        sentry->>guest: 3. Patch private copy, map RX, resume
    end

    rect rgba(22, 163, 74, 0.08)
        Note over guest,sentry: Fast-Path Syscall (Default)
        guest->>island: 4. Branch to island slot
        island->>sysmsg: 5. Spill state, set Trapped
        island->>sentry: 6. Spin (64 us) or signal event
        sentry->>sysmsg: 7. Run syscall, write return state
        sentry->>island: 8. Set RunHot / RunCold
        island->>guest: 9. Reload state & return
    end
```

#### 4 KiB Guest Pages on 16 KiB Linux and Android Hosts (`subblock_xplat.go`)

When the host enforces 16 KiB mappings, `subblock_xplat.go` groups 4 KiB guest pages into 16 KiB host blocks (`hostpage_xplat.go` aligns internal regions):

| 16 KiB Host Block State | Stub Mapping Strategy |
| :--- | :--- |
| Four contiguous 4 KiB pages in one file, 16 KiB aligned, uniform write permission | Direct host file mapping. |
| Heterogeneous four-page block | Non-writable composite page; guest stores trap to `substore_xplat_arm64.go`. |
| Private writable pages beside unmapped or `PROT_NONE` pages | Single block releasing spare pages via `HostBlockOwner` on `mmap`/`mprotect`. |
| Partially unpopulated block | Populated on switch; missing pages zero-fill, raising `SEGV_MAPERR` on store or `SIGILL`. |

Sentry write notifications refresh composite copies selectively. Executable composite pages flush via `pwrite(2)` and remap to clean stub instruction caches; set `GVX_SYSTRAP_SUBBLOCKS=1` on 4 KiB hosts to test this path.

#### Linux Stub Wake-Up, Idle Pool, and `membarrier`

- **Seccomp listener fallback**: Linux permits one `seccomp` user-notify listener per filter chain. On `EBUSY`, `systrap` logs one warning and switches new stubs to the futex wake loop.
- The process-wide `globalPool` keeps up to two idle stubs on Android. Elsewhere its limit is `GOMAXPROCS` clamped to 4 through 32. When the pool is full, the engine kills and reaps the extra stub, stops its readers, closes its listeners and frees its memory.
- **Windows `systrap` `membarrier`**: `GlobalMemoryBarrier` suspends running stub threads under per-thread locks and calls `GetThreadContext`. After resuming them, it calls `FlushProcessWriteBuffers` for Sentry threads.

### 3.4 Register Preservation and Two-Tier Synchronization

Linux `syscall` and `svc #0` traps preserve all general-purpose registers (except return values and `RCX`/`R11` on `amd64` `syscall`) and vector state. Because Go clobbers SIMD registers (`XMM`/`YMM`, `V0..V31`), each backend isolates guest register state across transitions:

| Architecture and Class | Registers | Preservation Requirement |
| :--- | :--- | :--- |
| `amd64` GPRs | `RAX`, `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9`, `RBX`, `RBP`, `R12..R15`, `RIP`, `RSP`, `RFLAGS` | Sync syscall args/return; preserve callee-saved registers across transitions. |
| `amd64` trap-clobbered | `RCX`, `R11` | Preserve intact across `#PF`, async signals, and `int 0x80` (Wine/WoW64). |
| `amd64` TLS and segments | `FSBase`, `GSBase`, `CS`, `SS`, `DS`, `ES`, `FS`, `GS` | Preserve Linux TLS (`FSBase`), TEB (`GSBase`), and WoW64 `CS=0x23`/`0x33`. |
| `amd64` vector and debug | `XMM/YMM0..15`, AVX-512, `x87`, `MXCSR`, `FCW`, `FSW`, `DR0..DR7` | Shield from Go runtime; expose `DR0..DR7` for `ptrace` and thread contexts. |
| `arm64` GPRs and `X18` | `X0..X30`, `SP_EL0`, `PC`, `PSTATE`, `OrigR0` | Preserve `X1..X30` across traps; isolate guest `X18` from host TEB. |
| `arm64` TLS, vector, debug | `TPIDR_EL0`, `TPIDRRO_EL0`, `V0..V31`, `FPCR`, `FPSR`, debug regs | Preserve NEON state; mask `HWCAP_PACA`/`PACG` when keys are unvirtualized. |

> [!CAUTION]
> Always execute hypervisor run loops and `systrap` trampolines on OS-locked threads (`runtime.LockOSThread`). Entering Go with guest `FSBase`, `GSBase`, `X18`, or `MXCSR` corrupts the Go runtime.

`whpx` syncs syscall GPRs on fast paths and full XSAVE/segment/debug state via `PullFullState` and `FullStateChanged`. `hvf` loads and stores GPR and FP state from `arch.Context64` on every `Switch`. `systrap` trampolines spill all GPRs, TLS pointers, and vector state into `sysmsg` before waking Sentry.

### 3.5 Dual-Track Networking Backend: `pkg/netbackend`

`pkg/netbackend` bridges Netstack to Track A (`-net=nat`: L2 pipe, Go dialers, `-p`, `--auto-publish`, DNS relay, token buckets, NAT policy). Track B (`-net=wg`) attaches `wireguard-go` over `wgtun.Endpoint`. Consult [`components/netbackend.md`](components/netbackend.md) for session caps, MTU bounds, TCP error synthesis, and files.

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

### 3.6 OCI Image Compilation and Host CA Injection

`pkg/oci` resolves multi-arch manifests, verifies digests, and compiles `.tar.gz`/`.tar.zst` streams directly into cached 4 KiB EROFS images under `tmpfs` or `ext4lite`. `pkg/gvx/hostcerts` optionally collects host root CAs before lockdown and merges them into guest upper layers. Consult [`components/oci.md`](components/oci.md) for details.

```mermaid
flowchart LR
    source["1. OCI Registry or Archive<br/>(linux/amd64 or linux/arm64<br/>.tar.gz / .tar.zst layers)"]
    compiler["2. pkg/oci/tar2erofs.go<br/>In-Memory Stream Compiler<br/>(Case, uid/gid, xattrs, whiteouts)"]
    cache["3. Host Layer Cache<br/>&lt;sha256&gt;.gvx-erofs-v3-b4096.erofs<br/>(Immutable binary file per layer)"]
    overlay["4. Sentry VFS2 fsimpl/overlay<br/>tmpfs Writable Upper +<br/>Ordered EROFS Lower Layers"]

    source -->|"Host GOARCH"| compiler
    compiler -->|"Write .erofs"| cache
    cache -->|"Pre-open FD"| overlay
```

### 3.7 Host Filesystem Driver: `pkg/sentry/fsimpl/hostfs`

`hostfs` mounts host directories and regular files through pinned `os.Root` handles (`NtCreateFile`, `openat`, `openat2`) and uses `chunkcache` for 64 KiB `mmap` chunks. It encodes incompatible names with `NameCodec`, forwards host events to `inotify`, and stores POSIX metadata in a CRC-32C-framed `.gvx_meta` v4 journal. Consult [`components/hostfs.md`](components/hostfs.md) for full invariants.

### 3.8 Volume Filesystem Driver: `pkg/sentry/fsimpl/ext4lite`

`ext4lite` stores volumes, overlays, and `-rootfs-volume` mounts inside single pre-opened `.ext4` files with 16 MiB `meta_bg` groups up to 64 TiB. Each image supports extent trees, ordered JBD2 journaling, hole punching, tail compaction, file locks, untrusted-image checks, and `blockdev` counters. Consult [`components/ext4lite.md`](components/ext4lite.md) for layout and recovery rules.

### 3.9 Host Self-Lockdown and Security Model

`pkg/hostlockdown` seals the host process before guest entry across three concentric rings. Ring 1 isolates code in hardware page tables or Linux `seccomp` stubs, while Ring 2 confines syscalls and VFS I/O in Go. Ring 3 strips OS tokens, forks, unbound paths, and sockets. Consult [`components/hostlockdown.md`](components/hostlockdown.md) for OS-specific steps.

```mermaid
flowchart TD
    pre_init["1. Pre-Initialization<br/>Launch rungvx or pkg/gvx under unprivileged user account"]
    handles_open["2. Pre-Open All Host Resources<br/>Open WHPX/HVF partition (or pre-spawn systrap stub host),<br/>cached .erofs layers, .ext4 volumes, -p listeners, and pinned os.Root handles"]

    subgraph lockdown["3. Apply Irreversible Host OS Containment (hostlockdown.Apply)"]
        win["Windows Lockdown<br/>Pinned Handle Broker + SE_PRIVILEGE_REMOVED +<br/>NULL_SID Restricted Token + JobObject (ActiveProcess=1) + NoWin32k"]
        mac["macOS Lockdown<br/>sandbox_init Seatbelt Profile<br/>(deny process-fork, process-exec, unbound file-*) + RLIMIT_NPROC=0"]
        linux["Linux Lockdown<br/>Landlock FS Ruleset (mounted paths only) +<br/>PR_SET_NO_NEW_PRIVS + seccomp-bpf Allowlist on all threads"]
    end

    guest_running["4. Guest Execution Loop<br/>Enter Linux ELF64 Entrypoint (amd64 or arm64) inside Locked-Down Process"]

    pre_init -->|"Resolve image & mounts"| handles_open
    handles_open -->|"Windows"| win
    handles_open -->|"macOS"| mac
    handles_open -->|"Linux"| linux
    win -->|"Locked"| guest_running
    mac -->|"Locked"| guest_running
    linux -->|"Locked"| guest_running
```

### 3.10 Optional Containerd Control Adapter

`cmd/containerd-shim-gvx-v2` (`internal/gvxshim`) implements runtime identity `io.containerd.gvx.v2` for containerd Task v3 bootstrap and shutdown without importing `pkg/gvx` or launching guest workloads. It spawns a detached provisional child, emits JSON bootstrap version `3`, and bounds startup, handoff, drain, and cleanup to 5 seconds. Consult [`components/containerd-shim.md`](components/containerd-shim.md) for lifecycle details and the implementation map.

| RPC | Response | State Transition |
| :--- | :--- | :--- |
| Task v3 `Connect` | Shim PID, task PID `0`, version `gvx-control-v1` | Attaches external caller. |
| Task v3 `Shutdown` / `ShutdownSandbox` | Empty success after response barrier | Drains gracefully (retaining sockets up to `1 s` for ttRPC `1.2.7`). |
| Sandbox `CreateSandbox` | Wire `Unimplemented` after namespace/ID check | Attaches caller; creates no sandbox. |
| Other Task/Sandbox RPCs | Wire `Unimplemented` | None. |

Endpoint paths hash owner, normalized containerd address, namespace, ID, and bundle (`/tmp/gvx-shim-<euid>/<digest>/{task,stop}` on Unix; `\\.\pipe\gvx-shim-<digest>-{task,stop}` on Windows). `.gvx-shim` metadata coordinates locks and leases; `delete` emits Task v2 `DeleteResponse` without signaling stored PIDs. Root dependencies use containerd `2.1.5`, API `1.10.0`, and ttRPC `1.2.7`, tested in `tools/shiminterop`.

### 3.11 Guest Kernel Interfaces for Docker Engine and Kubernetes

`dockerd`, `containerd`, `runc`, `kubelet`, Flannel, and Calico rely on Linux kernel interfaces omitted by upstream gVisor. Each addition resides in Tier 1 packages or Tier 2 `*_xplat.go` siblings:

| Kernel Interface | Owning Package(s) | Core Contract |
| :--- | :--- | :--- |
| `/proc/sys/net/ipv4/conf/<link>/route_localnet`, `ipv6/conf/<link>/accept_ra`, `rp_filter` | `fsimpl/proc/*_xplat.go`, `tcpip/network/ipv4/martian_xplat.go`, `socket/netstack/rpfilter_xplat.go` | Per-link dynamic `/proc/sys` directories keyed by link index; per-endpoint `route_localnet` and `EffectiveRPFilter`. |
| `bridge-nf-call-iptables` / `ip6tables`, bridge forwarding, hairpin | `socket/netstack/{bridge_netfilter,bridgeport,hostfilter}_xplat.go`, `tcpip/stack/bridge_*_xplat.go` | Per-netns default `1`; routes bridged frames through netfilter chains and drops `PACKET_OTHERHOST`. |
| Netfilter matches/targets (`statistic`, `recent`, `set`/`SET`, `limit`, `physdev`, `CONNMARK`, `rpfilter`, `LOG`) | `socket/netfilter/*_xplat.go`, `pkg/ipset`, `socket/netlink/netfilter/ipset_xplat.go` | Legacy `iptables` (`filter`, `nat`, `mangle`, `raw`); full `ipset` types and chunked dumps. |
| `CTNETLINK` & `nf_conntrack_*` sysctls | `socket/netlink/netfilter/ctnetlink_xplat.go`, `tcpip/stack/conntrack*_xplat.go` | Resumable conntrack dumps/deletes; per-netns timeouts; `nf_conntrack_max` (default `262,144`). |
| Policy routing, proxy ARP, `SIOCETHTOOL`, `IFLA_STATS64`, `/sys/class/net/<link>` | `tcpip/stack/{fib,rpfilter,proxyarp}_xplat.go`, `socket/netlink/route/*_xplat.go`, `ethtool_xplat.go` | Priority-ordered FIB rule walks, special route types, ethtool flags, and link counters. |
| `NETLINK_GENERIC`, in-guest `wireguard`, `vxlan`, neighbor/FDB netlink | `genetlink` (Tier 1), `tcpip/link/vxlan` (Tier 1), `neigh_xplat.go`, `neighbor_gc_xplat.go` | Chunked `genetlink.Dumper`; `wireguard` link lifecycle; RFC 7348 `vxlan`; per-netns `gc_thresh1..3`. |
| `cgroup2` `memory.max`, `cpu.max`, `io.stat`, `pids.max` | `fsimpl/cgroup2fs/{memory,cpu,io}_xplat.go`, `kernel/*cpu_bandwidth*_xplat.go` | Polling OOM guard; CFS quota enforcement; `io.stat` accounting for `ext4lite`/overlay (`io.max`/`io.weight` store without throttling). |
| `/dev/kmsg`, `syslog(2)`, node sysctls, `MemTotal`, online CPUs | `devices/memdev/kmsg_xplat.go`, `kernel/{kmsg,total_memory}_xplat.go`, `fsimpl/proc/tasks_sys*_xplat.go` | Power-of-two log ring (`kernel.log_buf_len`); per-netns port/keepalive sysctls; per-sandbox RAM/CPUs. |
| Block statistics & `/sys/fs/bpf` | `pkg/sentry/blockdev`, `fsimpl/{proc/diskstats,sys/blockclass,sys/bpffs}_xplat.go` | 17-field atomic counters exposed via `/proc/diskstats`, `/sys/block/vd*`, and `rungvx stats`; other guests get a stub `bpf` mount with the magic number `0xcafe4a11`. In an Android guest, `bpffs` stores each pinned BPF object as a regular file. |

### 3.12 State Shared Across Sandboxes in One Process

An embedder can run several sandboxes in one process, so each sandbox needs its own guest-visible limits and counters. `internal/weakmap.Map` attaches per-sandbox state (`kernelExtState`, `stackExtState`) to upstream structs via a 16-shard `weak.Pointer` table evicted by `runtime.AddCleanup` and serialized via `saveExt`/`loadExt`.

| Intentional Process-Wide State | Owner | Justification |
| :--- | :--- | :--- |
| Host RAM bounds (`usage.Minimum/MaximumTotalMemoryBytes`, `tmpfs.totalHostMem`) | `usage`, `tmpfs`, `pkg/gvx` | Physical host RAM is constant; sandboxes override reported RAM via `SetReportedMemory`. |
| Global `usage.MemoryAccounting` / `DirtyMemoryAccounting` | `usage` | `gvx` charges per-sandbox `MemoryFile.Accounting`; globals cover unused `gofer` paths only. |
| `systrap` `sealedHoles`, `sealedHolesSnapshot`, `usertrapRangeSealed`, `hostKernelRelease`/`hostKernelVersion`, `nestedUsertrapPolicy*`, `nestedUsertrapHost*`, `nestedUsertrapLogOnce`, dispatcher, thread budgets, `globalPool`, `seccompNotifyFDs`, `seccompNotifyBusy`, `sharedSystrap` | `platform/systrap`, `pkg/gvx` | Host address holes (lock-free COW snapshot, `amd64` `[usertrap]` overlap latch) and pre-lockdown host `uname` or env usertrap policy. Also FD ownership, listener fallback latch, and compile-time stub pool cap (`2` Android; `4..32` Linux). |
| `kvm` `sharedKVMState`, `globalOnce`, `machinePool`, `deferredMmapEntries`, `sigsysHandlerOnce` | `platform/kvm`, `pkg/gvx` | Upstream Linux KVM keeps process-wide physical-map and machine-pool state; `gvx` tracks deferred `SYS_MMAP` trapping across sandboxes. |
| `hvf` shared VM (`vmGlobal`) | `platform/hvf` | XNU permits one VM per process; platforms reference-count it with separate page tables. |
| Atomic copy-on-write task hook registries (`RegisterTaskExitHook`, `RegisterTaskExecHook`, `RegisterTaskPreExecHook`) | `pkg/sentry/kernel` | Lock-free snapshot dispatch (`atomic.Pointer`) with mutex-serialized registration and idempotent unregister handles; callbacks carry no guest-visible global state and dispatch against the exiting or execing `*kernel.Task`. |
| `hostfs` watch budget (`processWatches`) | `fsimpl/hostfs` | Host descriptor limits are process-wide; all workspaces share one cap. |
| Capability probes, `cachedHostTHP`, `memutil` arena index, `lastPIDNSID`, `hostlockdown` state, `procLockdownMu`, `lockdownOwnership`, `extLockdownRecvMsgFD`, `extLockdownDevices`, `hostDevDirFD`, `nvproxy.hostDevDirFDPlusOne`, `nvproxy.cachedHostProbe`, `liveHelpers`, `tuning` registry, `log.SetLevel` | Respective packages | Host facts, monotonic counters, one-way lockdown serialization (`ErrLockdownActive` on incompatible spawns), exclusive process lockdown ownership reservation for helper-dependent extensions (competing `applyHostLockdown` fails immediately; raw `hostlockdown.Apply` outside `pkg/gvx` is not serialized), pinned `/dev` descriptor for extension device grants, or `CapDebug` logging. |
| `io_uring` test hooks (`test*Hook` `atomic.Pointer` variables) and `quiesceMaxPasses` (`atomic.Int32`) | `pkg/sentry/iouring` | Only package tests set them; production code leaves each hook nil and the pass bound at 16. They hold no guest-visible state. |
| `GVX_STRACE` trace bits (`traceOnce`) | `pkg/gvx`, `pkg/sentry/strace` | The syscall tables are process-wide. The variable is read once, at the first kernel start, and applies to every later sandbox. A value that is not a list of known call names traces every call. It never fails a sandbox. |
| Identity map of ext4lite ACL IDs (`initialUserNS`) | `fsimpl/ext4lite` | Maps each ID to itself and never changes, so no sandbox needs its own copy. |
| Unused `runsc`-only globals (`seccheck.Global`, `nftables`, `gofer.globalDentryCache`, `time.tscOffset`) | Upstream Sentry | Never initialized by `gvx`. |

| Per-Sandbox Owned State | Owning Key |
| :--- | :--- |
| Memory usage accounting, `/proc/meminfo`, `memory.current`/`memory.stat`, OOM enforcer, WireGuard memory charge | `pgalloc.MemoryFile.Accounting` |
| Engine fault cause, reported total memory, `/dev/kmsg` ring (`kernelExtState`), node sysctls, `shm_rmid_forced`, cgroup registry, `io_uring` `Registry` (limits, rings, inflight accounting) | `kernel.Kernel` or namespace |
| Policy-routing FIB, `rp_filter`, proxy ARP, bridge netfilter switches, `xt_recent`, `ipset`, `vxlan`, WireGuard links, `stackExtState`, disk registry | Network stack or VFS |
| BPF object table: at most 4096 live objects and 256 MiB of object bytes. Maps and inert programs count toward both limits | `kernel.Kernel` (weak map `bpfTables`) |
| BPF attach tables: one slot for each of the 35 attach type values, and gvx stores 16 of them. Attachments end when the garbage collector frees the cgroup value, and removing the cgroup alone does not release them | `*kernel.Cgroup2BPF` of each cgroup (weak map `attachTables`) |
| PSI pressure state: at most 64 triggers for each sandbox | `kernel.Kernel` (weak map `pressureStates`) |

> [!IMPORTANT]
> Never add a package variable for guest-visible state. Any change to accounting, limits, or IDs requires a concurrent two-sandbox test (modeled on `TestE2EMemoryAccountingIsPerSandbox`).

### 3.13 Pre-Lockdown Checkpoint and Restore

`Sandbox.Checkpoint` (`pkg/gvx/checkpoint.go`) and `gvx.Restore` (`pkg/gvx/restore.go`) save and resume sandboxes on identical host OS, architecture, and backend without relaxing `hostlockdown`.

```mermaid
flowchart TD
    save_init["1. Pre-Lockdown Sandbox Boot (gvx.New / rungvx run)<br/>Pre-open CheckpointDir descriptors and bind -control-socket (Unix 0600 or loopback TCP)"]
    save_lock["2. Host Self-Lockdown Applied (hostlockdown.Apply)<br/>No new host path opens or child processes permitted during save"]
    save_exec["3. Sandbox.Checkpoint(ctx, opts)<br/>Pause kernel, freeze TCP queues, flush hostfs/ext4lite chunks, quiesce WireGuard, stream state & pages"]

    subgraph bundle["4. Checkpoint Bundle Directory (-checkpoint-dir)"]
        manifest["manifest.json<br/>GOOS, GOARCH, Platform, Arch,<br/>AddressHoles, LayerDigests, Mounts, NetMode"]
        state["state.img<br/>gostateify object graph<br/>(tasks, VFS2, Netstack, cgroups, ipset)"]
        pmeta["pages.meta<br/>Sparse MemoryFile metadata<br/>& multi-chunk offsets"]
        pimg["pages.img<br/>Committed guest 4KB pages<br/>(256 KiB async writer / 4 MiB async reader)"]
    end

    restore_open["5. Pre-Lockdown Restore Setup (gvx.Restore / rungvx restore)<br/>Validate manifest.json, pre-open bundle FDs, engine, verified EROFS layers, os.Root, ext4lite, and sockets"]
    restore_lock["6. Host Self-Lockdown Before Untrusted Decode (hostlockdown.Apply)<br/>Lock down restore process before Kernel.LoadFrom parses state.img or pages.img"]
    restore_run["7. Kernel.LoadFrom & AsyncMFLoader<br/>Rebind EROFS FDs, hostfs inodes, ext4lite deferred orphans, Netstack NAT/WG/ports, and resume tasks"]

    save_init -->|"Pin descriptors"| save_lock
    save_lock -->|"Control RPC or SDK call"| save_exec
    save_exec -->|"Write & fsync"| bundle
    bundle -->|"Read manifest.json"| restore_open
    restore_open -->|"All handles pinned"| restore_lock
    restore_lock -->|"Decode under lockdown"| restore_run
```

| Bundle File | Producer / Consumer | Wire Format and Bounds |
| :--- | :--- | :--- |
| `manifest.json` | `pkg/gvx` (`CheckpointManifest` v1..v4) | JSON recording version (`1`..`4`), targets, `layer_digests`, `mounts`, `net_mode`, `io_uring`, `eth0`, `memory_limit_bytes` (`1 MiB` max). |
| `state.img` | `pkg/state/statefile`, `pkg/sentry/state` | 8-byte `"gVisorSF"` magic, `uint64` metadata length, and `compressio` stream holding `cpuid.FeatureSet` and `kernel.Kernel`. |
| `pages.meta` | `pkg/sentry/pgalloc` | `uint64` length + `MemoryFileMetadataProto` + private metadata keyed by `ResourceID` (`256 MiB` or `131,072` chunks max). |
| `pages.img` | `pkg/sentry/pgalloc`, `stateio` | Non-zero 4 KiB ranges scanned with `SEEK_DATA`/`SEEK_HOLE` via `AsyncMFLoader`, bounded by `restoreFileLimit` (see [`components/sandbox.md` Section 2.5](components/sandbox.md#25-restore-path)). |

During save, `Sandbox.Checkpoint` runs phase-1 `io_uring` pre-quiesce (`iouring.PreQuiesceForSave`) before pausing guest tasks. After pausing, it runs phase-2 `iouring.QuiesceForSave`, then quiesces NAT relays, WireGuard workers, and `rpcfs` mounts. It captures `stackExtState`, stages unlinked `hostfs` files (`.gvx_tmp_*`), and commits `ext4lite` JBD2 journals. Post-pause failures resume the guest (except post-NIC-teardown `LeaveRunning: false`, exiting `137`).

During restore, `gvx.Restore` validates `IOUring.Enabled` equality across manifest versions 1 through 4 and opens backing handles before `hostlockdown.Apply()`. It rebinds mounts, stdio, and Netstack inside lockdown. It then runs split `io_uring` restore: `PrepareAfterRestore` before `Kernel.Start`, `StartAfterRestore` while paused after `Kernel.Start`, and `Kernel.Unpause`. On exit and `Sandbox.Close`, `iouring.Shutdown` drains all rings before `MemoryFile.Destroy()`.

### 3.14 Android Host Runtime and Packaging

`scripts/android/build-sdk.sh` compiles `cmd/rungvx` (`GOOS=android`; pure Go for `arm64-v8a`, NDK cgo for `x86_64`) into `jni/arm64-v8a/librungvx.so` inside `gvx-android.aar` (`minSdkVersion 30`). PackageManager extracts that library under `apk_data_file`. `dev.gfire.gvx.Gvx` passes app-private `HOME`/`TMPDIR` and active `--host-dns` servers, while `android/sample` runs inside a foreground service (`specialUse` on Android 14+). Consult [`components/android.md`](components/android.md) for executable `memfd` mappings, 16 KiB sub-blocks, and the 32-process ceiling.

### 3.15 Sandbox Lifecycle

`pkg/gvx` initializes these subsystems so every host handle opens before `hostlockdown.Apply()` seals the process. This table summarizes the resource-opening stages defined in [`components/sandbox.md` Section 2](components/sandbox.md#2-design-and-invariants). Steps that open no host resource (such as host-identity capture and CPU-profile selection) appear only there.

> [!IMPORTANT]
> Open any new host resource in `New` or `Restore` before the lockdown stage. Resources opened afterward fail under active lockdown. See [`components/sandbox.md` Section 2.1](components/sandbox.md#21-lifecycle-of-a-fresh-sandbox-new) for `New` steps and [Section 2.5](components/sandbox.md#25-restore-path) for `Restore` differences.

A `Sandbox` whose extension implements `gvx.HelperSpawnExtension` reserves process lockdown ownership in `New` before any other host setup. A competing `Sandbox` that tries to apply process lockdown gets `ErrLockdownActive` immediately instead of waiting. The reservation lasts until the owner applies lockdown successfully or finishes extension and helper teardown in `Close`. Raw `hostlockdown.Apply` calls outside `pkg/gvx` do not take this reservation and are outside that serialization boundary.

| Stage | Owner | Host Resources Opened or Bound |
| :--- | :--- | :--- |
| Configuration | `Config.normalize` | None. An invalid configuration fails before any handle opens. |
| Host certificates | `hostcerts.Collect` | Host trust stores, when `Config.HostCACerts` is set. |
| Platform | `openPlatform` | Hypervisor partition or `systrap` stub host. |
| Extensions | `openExtensions` | Helper processes and shared-memory importer. A helper-dependent extension is refused before its callback under active lockdown or another owner reservation. |
| Image | `initOCILayers` | One read-only handle per EROFS layer. |
| Mounts | `openMounts` | `hostfs` workspaces and `ext4lite` images. |
| Network | `initNetstack` | Published port listeners and the WireGuard UDP socket. |
| Memory and checkpoints | `createKernelMemoryFile`, `openCheckpointBundleFiles` | Backing memory file and checkpoint bundle files. |
| Lockdown | `hostlockdown.Apply` | None. The host OS rejects every later handle. |
| Guest | `Sandbox.Run` | None. The kernel mounts the handles above and starts PID 1. |
| Teardown | `Sandbox.Close` | Releases the handles in dependency order; the platform closes before the memory files and the mounts. |

### 3.16 Android Guest Devices: `binder`, `binderfs`, and `ashmem`

The binder driver and the ashmem device let an unmodified Android guest run `servicemanager` and binder clients. The option `-android-devices` (`Config.AndroidDevices`) registers the Android devices in two places. The core registers the loop control device, `/dev/loop0` to `/dev/loop7`, the `/dev/dma_heap/system` DMA heap, and the `ext4` type for loop-device images. The core also sets the Android guest flag, which the kernel reads for its Android behavior. The built-in Android extension registers `binderfs`, `/dev/ashmem`, and `/dev/hw_random`, and it sets the uevent sender of the disks. The option is off by default.

#### Registration

The core registers the loop devices and the DMA heap before the mounts of `/proc` and `/sys`. It registers them in `registerKernelVFS`. The core also sets the guest flag with `SetAndroidGuest` in `initFreshKernel`, before those mounts.

The order matters for these items. The mount of `/sys` builds `/sys/devices/virtual/block` only from the named disks that exist at that time, so the loop devices must exist first. The mount of `/proc` takes the first dynamic character major for `/proc/gvisor/checkpoint`, so a DMA heap that registers later gets another major number. The `/proc` mount reads the flag at mount time, and it adds the pressure files. Other subsystems read the flag at run time.

The core registers one `ext4` type, chosen by the option. The VFS refuses a second registration of a file system name, so the option decides the type once, in the core.

The Android extension (`androidExtension` in `pkg/gvx/android_extension.go`) registers the rest in `AttachKernel`. The attach runs after the mounts of `/proc` and `/sys` and before the mount of `/dev`. It registers `binderfs`, `/dev/ashmem`, and `/dev/hw_random`, and it sets the uevent sender of the disks.

#### Layers

The driver has two layers. The core in `pkg/sentry/devices/binder/bcore` holds all protocol state and has no Sentry import. The glue in `pkg/sentry/devices/binder` moves bytes between guest memory and the core, and it calls the Sentry. The `binderfs` package (`pkg/sentry/fsimpl/binderfs`) creates binder devices for each mount. The `ashmem` package (`pkg/sentry/devices/ashmem`) implements `/dev/ashmem` on `tmpfs` files.

#### Lock Rule

One mutex protects all state of one `Domain`. A `Domain` is one binder device of one mount. The core calls no Sentry function under this lock, except `Memory.WriteAt` and `Memory.ReadAt`. The table lists the other rules.

| Rule | Detail |
| :--- | :--- |
| Entry | Each exported core function takes the lock first and releases it last. |
| Suffix | A function with the suffix `Locked` expects the lock and never takes it. |
| Copy | The glue copies guest memory only when it does not hold the lock. |
| Release | `unlock` releases the mutex first. Then it runs the collected notifications and file releases. |
| Wake | A send on `Thread.wake` never blocks. The channel has capacity 1, and the send uses `select` with `default`. |

#### Instance Scope

Each mount and each device has its own state. No binder or ashmem state is process-wide. The gate `TestE2EBinderTwoSandboxes` runs two sandboxes in one process. It skips on the `whpx` backend, which cannot hold two running sandboxes in one process.

#### Checkpoint Refusal

An Android sandbox (`Config.AndroidDevices`) refuses checkpoint and restore. The built-in Android extension reports `CheckpointUnsupported`. `Sandbox.Checkpoint` and `Sandbox.CheckpointStream` return `ErrCheckpointExtensionUnsupported`. A control request for a checkpoint stream fails with the same message. `gvx.Restore` returns the same error before it reads `manifest.json`, when `RestoreOptions.Dir` is not empty. A checkpoint error names the first extension that refuses checkpoints, or `Config.AndroidDevices`. A restore error names each extension of the sandbox in order, with `Config.AndroidDevices` last.

#### Fork Difference

Linux does not copy the buffer map on `fork`. The Sentry copies the map. Only the first address space that maps the buffer keeps a user address for it. The other differences from Linux are listed in [`android-guest.md`](android-guest.md).

### 3.17 Guest Screen Viewer (`cmd/gvx-viewer`)

`gvx-viewer` connects to the guest's VNC server on a published port. RFB carries pixels, mouse events and keystrokes. Touch and Android controls use a separate Unix socket (`-control PATH`). The viewer is a standalone Go module. It doesn't import the Sentry or link the root control client.

| Package | Responsibility |
| --- | --- |
| `cmd/gvx-viewer/rfb` | Decode RFB updates, bound rectangle sizes and send input. |
| `cmd/gvx-viewer/screen` | Track damaged pixels and map between window and framebuffer coordinates. |
| `cmd/gvx-viewer/ctrl` | Negotiate `gvx-ctrl/2` capabilities and enforce frame sizes and stream credit. |
| `cmd/gvx-viewer/android` | Build guest commands and parse Android responses. |
| `cmd/gvx-viewer/request` | Bound command output, deadlines and time without progress. |
| `cmd/gvx-viewer/panel` | Serve the browser controls and run each action on its own connection. |
| `cmd/gvx-viewer/helper` | Run small programs in Android for sound, clipboard text, the microphone and Bluetooth, and exchange messages with them. |
| `cmd/gvx-viewer/sound` | Play the sound of Android with `oto`, and keep a short reserve for late parts. |
| `cmd/gvx-viewer/device` | Keep device definitions and start and stop their sandboxes with `rungvx`. |
| `cmd/gvx-viewer/route` | Read the places and times of a GPX or KML file, up to 32 MB and 200,000 places. |
| `cmd/gvx-viewer/drop` | Validate dropped files and transfer them one at a time. |
| `cmd/gvx-viewer` | Draw the frame with `ggfx` in a `ggwd` window via `ggui/wdfx`. Handle input and save snapshots. |

The viewer accepts loopback addresses unless the user sets `-allow-remote`. Clipboard sharing requires `-clipboard`. Guest text goes through a filter for control and formatting characters before it appears in a window title or the panel.

#### Rotation and startup

Android rotates the image inside a fixed-size framebuffer. `-android` applies the reverse rotation when drawing. Input uses the inverse of the transform from the last drawn frame, even if another rotation has arrived since then. Touches that begin in the black border don't reach the guest.

Ctrl+Alt sends the wheel and the left button to the viewer instead of the guest. They scale the picture up to 8 times and move it. Drawing and input share one matrix, so clicks and touches still reach the displayed point. A rotation resets the scale.

`gvx-viewer device` runs `rungvx` as a separate process in its own session, so the sandbox survives a viewer crash and the module doesn't import the runtime. The viewer reads the published ports from the first lines of the log, before the guest can write there. It validates each value of a definition before passing it to `rungvx`. The image defines one device state, so a foldable device gets a file with three states at each start.

The viewer waits up to 180 seconds for the screen server during boot. It polls `sys.boot_completed` once a second and holds back the first touch list until boot completes. Sending it earlier can change the order in which Android registers input devices. Once Android is ready, the viewer starts `logcat` before querying `dumpsys window displays` so it can't miss a rotation between the query and subscription. An event that arrives during the query takes precedence. Closing the command's standard input stops `logcat`; killing the shell alone would leave its child running.

The window can report a size change and a state change separately. The viewer waits for 300 ms of quiet before swapping width and height, and defers the swap while the window is minimized, maximized or full screen. See [the viewer's platform limits](../cmd/gvx-viewer/doc.go) for states the window system doesn't report.

A snapshot doesn't start `logcat`. The viewer queries the rotation after `-snapshot-after` and saves a complete framebuffer update in that orientation. It reads pixels from the session, not the GPU.

#### Browser controls

The viewer starts `gvx-viewer panel` once, after the window settles. It waits up to five seconds for an initial rotation if Android is ready. The browser may refuse to move the panel beside the viewer. The panel doesn't follow later window moves.

The panel serves static files on `127.0.0.1` and checks the HTTP `Host`. The browser opens a private local file containing a one-use ticket, keeping the ticket out of the command line. The first view request exchanges it for a bearer key. The panel then removes the file. View updates stream as newline-delimited JSON. Button presses select predefined actions, never arbitrary shell commands. A route file arrives in its own request. The host parses it, and only its numbers reach a guest command. Programs running as the same user and browser extensions with page access are still inside this trust boundary.

A page reload has three seconds to reconnect. Closing the viewer closes the panel's standard input. The panel runs in its own process so it can finish saving a recording and resume a sandbox it paused, even if the viewer exits first. If the panel itself crashes, use `rungvx unpause`. Failed recording transfers leave the guest copy available for another attempt. The panel cleans up recordings older than a day at startup.

#### Sound, clipboard and microphone

Android has no commands for these functions, so the viewer embeds a small program, [`Helper.java`](../cmd/gvx-viewer/helper/src/dev/gfire/gvx/viewer/Helper.java). The file `helper.dex` holds it together with the program for Bluetooth. The viewer passes the program in the arguments of `exec.start`, and `app_process` runs it as the user `shell`. That user's package already holds the permissions for the output, the microphone and the clipboard. The shell removes the program's file before the program runs, and the program ends with its input, so nothing stays in the guest. It also ends with the system server of Android, because its listeners don't survive a restart. The viewer then starts it again. The wait before a start doubles from 2 seconds up to a minute, until a program works for a minute. A program with the microphone doesn't start again.

The program records the remote submix, which is Android's own device for its output. While it records, Android plays no sound itself. It sends nothing during silence. For the microphone, it registers an audio policy that connects each recorder with a track of the program. A change of the audio devices breaks such a policy, so the program registers a new one after each gap in the voice.

The browser captures the microphone and sends parts of at most 200 ms to the panel with the bearer key. The panel turns the microphone off when no part arrives for 2 seconds, and the page closes the user's microphone when the audio stops for the same time. The clipboard shares texts of up to 500 KB. Android itself takes about 1 MB, but such a text fills the message buffer of its system server, and other programs of Android then fail.

The viewer treats messages from the guest as untrusted: it limits their size and the number of its errors in the terminal, and a wrong message ends the program.

#### Bluetooth

The Bluetooth service of the image simulates a radio. It also has a TCP port in the guest, where each connection gets a further radio near the first one. `-bluetooth` uses that port to join two sandboxes. In one Android, the program [`Bluetooth.java`](../cmd/gvx-viewer/helper/src/dev/gfire/gvx/viewer/Bluetooth.java) takes the place of the service and gives the packets of Android to the viewer. The viewer carries them to the port of the other Android through `net.dial`. No port is published on the host, and the two sandboxes have no network between them.

The program runs as root, because only root can stop the service of the image and register another one. A shell script starts it and restores the service at each end, also after a kill of the viewer. Android reports a crash when its radio disappears during use, so the script turns Bluetooth off before each change. It cannot do this when the program itself fails.

The sandbox can end at each time, for example with the window of a saved device. So the script stores the Bluetooth setting of the user again directly after it turned Bluetooth off. The script holds a lock on `/data/local` until the service runs again, because the next viewer can come earlier. Only root can open this folder, so the program file is also there. The shell removes the file before the program starts.

The service opens its port only at its own start. After Android turned its Bluetooth off and on, the port is closed. The viewer then turns Bluetooth off, restarts the service, and turns Bluetooth on again. It does this at most once a minute without a success. A port that accepts a connection can still have no radio behind it. So the viewer first sends a reset command and waits 2 seconds for the answer.

#### File drops

The viewer accepts up to 100 files per drop and queues one additional drop. APKs stream to the package installer. Other files go through `fs.import` into `/data/local/tmp` before a guest command moves them into `/sdcard/Download`. The command receives the file name as an argument, not shell source. The final rename publishes a complete file without overwriting an existing download.

Import can continue while the sandbox is paused, but installation and placement need a running guest. After five seconds without progress the viewer checks for a pause, then repeats the check every five seconds. The inactivity limit is five minutes. Placement gets another second per 4 MiB because its copy step reports no progress. A pause at the deadline restarts the timer.

A failed file doesn't stop the rest of the drop unless the connection breaks. Closing the window cancels the transfer and allows up to 4.5 seconds for cleanup. Android can still complete an install if it already received the data. A later drop removes stale temporary files older than a day.

The [viewer gates](../cmd/gvx-viewer/gate/README.md) cover the VNC display, control protocol, rotation, early startup, panel actions, sound, clipboard text, Bluetooth and file transfers.

---

## 4. Verification and Tooling

Verification runs native guest workloads under host lockdown and audits every host-specific edit against the upstream isolation boundary.

### 4.1 Test Architecture and Native-First Verification

Verification spans three test layers from single-package invariants to full OS-agnostic guest workloads:

| Layer | Scope | Purpose |
| :--- | :--- | :--- |
| Host primitive & contract unit tests | `pkg/sync`, `memutil`, `fd`, `hostlockdown`, `platform/*`, `fsimpl/*`, `oci`, `ipset` | Verifies OS syscalls, binary patchers, crash recovery, and layout invariants. |
| Zero-dependency guest probes | `internal/acceptprog` (`acceptprog`, `lockdownprobe`, `checkpointprobe`, `cpumaxprobe`, `nodeprobe`, `binderprobe`, `binderboot`, `microbench`, `warmhttp`, `iouringprobe`) | Static `GOOS=linux` probes exercising syscalls, signals, `io_uring`, cgroups, and C/R offline. |
| Black-box E2E & POSIX suites | `e2e/` (`TestE2E*`), `scripts/pjdfstest` | Identical assertions across Windows, macOS, Linux (4/16 KiB), and Android, plus POSIX conformance. |

### 4.2 Continuous Integration Matrix

These workflows verify pure-Go builds, nested extensions, cross-OS unit and E2E suites, reproducible builds, and releases.

Core and extension builds still cross-compile all targets. `platforms.yml` selects native tests for `ci.yml`, `ext.yml`, `android.yml`, `linux16k.yml`, and `pjdfstest.yml` within their path filters. A Go filename with a host suffix selects that host. Linux files also select Android. Changes to shared code, including guest Linux APIs, select all hosts on `main` pushes and ordinary PRs. For shared code, PRs targeting `android/*` select Linux and Android, while PRs targeting `viewer/*` select Linux only. Submit the cumulative changes against `main` before merging a stack. Manual runs retain the workflow's target choices.

The Darwin core job runs storage and runtime tests on one runner after audit and build pass. The fast io_uring suite runs on Linux amd64. The full suite retains Darwin. Darwin benchmarks run weekly and on manual requests.

| Workflow / Job | Runner | Verified Scope |
| :--- | :--- | :--- |
| `ci.yml` (`audit`, `build, vet, and lint`) | `ubuntu-24.04` | `gofmt`, 5-target + `android/arm64` builds, `android/arm64` test compilation, `go vet`, `gostateify -check`, `tools/licenses -check`, `gvisorlint`, `tools/upstream -max-ratio=0.05`, consumer module check. |
| `docs.yml` (`docs`) | `ubuntu-24.04` | Tier 2 index check, documentation reference check, third-party license check, and documentation tests. Runs on every change because `ci.yml` skips documentation-only changes. |
| `ci.yml` (`test linux/*`, `repro`, `dind-build`, `snapshot-image`) | `ubuntu-24.04`, `ubuntu-24.04-arm` | `-race` owned tests, `GVX_SYSTRAP_SUBBLOCKS=1`, offline `e2e/`, required `linux/amd64` KVM `e2e/`, SHA-256 reproducible build, local-registry `docker:dind` build, snapshot image restore in Docker. |
| `ci.yml` (`test android/arm64 on linux/arm64`) | `ubuntu-24.04-arm` | `tools/androidprobe`, Android-path package and `ext4lite` tests (4 skipped), and offline `e2e/` through the glibc loader. |
| `ci.yml` (`test darwin/arm64`, `windows/*`) | `macos-26`, `windows-latest`, `windows-11-arm` | Signed owned tests (`codesign-exec.sh`), real `whpx` + `winsystrap` (`windows/amd64`), `winsystrap` + shim (`windows/arm64`). |
| `ext.yml` (`build`, `test-*`, `gpu-renderer*`) | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `windows-latest` | Cross-compiles, vets, tests (`-race` and `CGO_ENABLED=0`), and repro-verifies `ext/` with `-tags ext_gpu` and `-tags ext_all`, including the `spi: 3` assertion. Linux runners build the VirGL worker with Meson from the pinned `virglrenderer` commit and run the GPU-free Meson confinement, EGL/GBM callback, and watchdog tests. `macos-26` builds the macOS worker, with Metal self-test gated on `GVX_CI_METAL=1`. |
| `android.yml`, `linux16k.yml` | `ubuntu-24.04` (KVM), `ubuntu-24.04-arm` (QEMU) | Android 16 emulator smoke + APK launch; Debian trixie `arm64-16k` QEMU suite. |
| `pjdfstest.yml`, `e2e-images.yml` | Linux & Windows runners | POSIX `pjdfstest` against `known-failures.txt`; weekly real-registry Docker and K3s gates. |
| `benchmark.yml`, `release.yml` | Multi-OS runners | Longitudinal `TestE2EMicroBench` (`bench-results` branch); 9-archive SLSA-attested releases and the `ghcr.io` runtime image. |
| `upstream-sync.yml` | `ubuntu-24.04` | Twice-daily release resolution, `ring-0` through `ring-3` triage, clean sync, `ext/` build, and contract-test verification via `scripts/sync-upstream.sh`, and automated PR or Ring 3 tracking issue publication. |

Dispatch `release.yml` on `main` to release the next patch or specify a full version. `dry_run` checks the candidate without publishing. The tag run requires full core, extension, and documentation checks regardless of the changed paths. Hosted macOS runners cannot execute nested VMs (`GVX_ALLOW_NO_HYPERVISOR=1`). Physical `hvf` verification with `scripts/test-darwin-hvf.sh` is optional and separate from the release gate ([`AGENTS.md` Section 5.3](../AGENTS.md#53-release-procedure)).

### 4.3 Containerd Shim Verification

Integration evidence covers commit `f3b7ef4` (post-upstream `90a2f3f7`) across focused native runs (`internal/gvxshim`, `cmd/containerd-shim-gvx-v2`, `tools/upstream`, `hvcommon`, `fdnotifier`) without claiming guest execution or CRI support:

| Boundary | Observed Result | Scope Limit |
| :--- | :--- | :--- |
| Linux command & real SDK `2.1.5` | JSON v3/ttRPC bootstrap, repeated `delete`, lease cleanup, and `ShimManager` disconnect passed. | Control-plane lifecycle only; no guest workload. |
| External containerd `2.2.4` (`193637f7`, Linux `amd64`) | Native creation returned expected `Unimplemented`; teardown removed owned state. | No created sandbox. |
| Five targets (build + focused native tests) | Passed across `linux/{amd64,arm64}`, `darwin/arm64`, `windows/{amd64,arm64}`. | Reproduce via `tools/shiminterop` with `GVX_SHIM_BINARY` and `GVX_CONTAINERD_BINARY`. |

### 4.4 Embedded `internal/xsys/unix` Package

`gvx` embeds a tailored copy of `golang.org/x/sys/unix` inside `internal/xsys/unix` so pure-Go Sentry builds on Windows and macOS need no `replace` directive (`scripts/check-consumer.sh`). When upgrading `golang.org/x/sys`, preserve every `gvx_*` file and the Darwin `Stat_t`, `Dirent`, `darwinMsghdr`, and `SYS_POLL`/`SYS_PPOLL` adaptations.

### 4.5 The gVisor Static Analyzers (`tools/gvisorlint`)

`scripts/gvisorlint.sh` runs `checklocks`, `checkconst`, `checklinkname`, and the `gvx` analyzer `checkquiesce` via `go vet` across all five targets. `checkquiesce` rejects untracked goroutines, timers, and foreign callback registrations in the `io_uring` engine and opcode files. It also rejects a `blocker` value minted outside `Shutdown`, so only `Shutdown` joins engine goroutines without a deadline. Fix real lock-order or field-guard bugs first. Add `// +checklocksforce:` or `// +checklocksignore:` only with justification when SSA cannot prove a valid lock path. `tools/gvisorlint/baseline.txt` records accepted upstream findings only.

### 4.6 Native State Code Generator (`tools/gostateify`)

`tools/gostateify` generates reflection-free `pkg/state` methods from `// +stateify savable` annotations without Bazel for packages listed in `tools/gostateify/packages.txt`. `tier2` entries emit `*_xplat_state_autogen.go` siblings so upstream autogen files remain untouched; run `./scripts/gostateify.sh` after editing savable structs and verify with `./scripts/gostateify.sh -check`.

### 4.7 Third-Party License Collector (`tools/licenses`)

`go run ./tools/licenses -check` verifies the separate notices and README tables for `rungvx` and `gvx-viewer`. The runtime inventory includes extension builds. The viewer inventory covers the five desktop targets and the B612 fonts embedded in the control panel. Use `-viewer` with `-o` or `-markdown` to regenerate just the viewer notice or table.

### 4.8 Reproducible Builds

`scripts/repro-build.sh` compiles deterministic binaries using `-trimpath`, stripped build IDs, a scrubbed environment, `CGO_ENABLED=0`, and pinned `GOAMD64`/`GOARM64` baselines. `scripts/verify-repro-gvx.sh` builds `rungvx` on the host and inside a `golang` container running on `gvx`, asserting identical SHA-256 hashes.
