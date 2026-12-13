<div align="center">

# gvx

**Linux containers without a Linux VM.**

Run unmodified Linux containers and ELF64 binaries inside one unprivileged process on macOS, Windows, Linux, and Android.

[![CI](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml/badge.svg)](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gfire-sigs/gvx?style=flat)](https://github.com/gfire-sigs/gvx/releases)
[![Go Reference](https://pkg.go.dev/badge/z.gfire.dev/gvx/pkg/gvx.svg)](https://pkg.go.dev/z.gfire.dev/gvx/pkg/gvx)
[![Docs](https://img.shields.io/badge/docs-gvx.gfire.dev-blue?style=flat)](https://gvx.gfire.dev/)
[![License](https://img.shields.io/github/license/gfire-sigs/gvx?style=flat)](LICENSE)

[What is gvx](#what-is-gvx) · [Install](#install) · [Use Cases](#use-cases) · [Docs](https://gvx.gfire.dev/)

</div>

---

```sh
# macOS (no Docker Desktop, no VM)
$ uname -a
Darwin Mac.local 25.0.0 Darwin Kernel Version 25.0.0: ... arm64
$ rungvx run alpine:3.20 uname -a
Linux gvx 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 aarch64 Linux

# Windows (no WSL2, no VM)
PS C:\> .\rungvx.exe run alpine:3.20 uname -a
Linux gvx 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 x86_64 Linux
```

## What is `gvx`?

`gvx` executes guest code directly on the host CPU while a memory-safe Go kernel derived from [gVisor](https://github.com/google/gvisor) serves Linux system calls. Unlike Docker Desktop, Lima, or WSL2, it boots no persistent Linux virtual machine, installs no kernel driver, and runs no background daemon.

- **Standalone CLI (`rungvx`)**: Run OCI containers, unmodified `docker:dind`, and local `k3s` clusters on Apple Silicon macOS, Windows, Linux, and Android.
- **Embeddable Go SDK (`pkg/gvx`)**: Execute untrusted Linux code in process with pure Go (`CGO_ENABLED=0`) and zero C dependencies in the root module.
- **Pre-execution host lockdown**: Confines each sandbox process before guest entry via macOS Seatbelt, Windows Restricted Tokens and Job Objects, or Linux Landlock and `seccomp`.
- **Continuous upstream tracking**: Syncs with weekly gVisor releases (`< 5.0%` audited diff) so Linux compatibility and security fixes arrive without a hard fork.

### How It Works

Running Linux containers on macOS or Windows usually requires booting a full Linux virtual machine in the background. `gvx` skips the VM: it runs a Go-based Linux kernel ([gVisor Sentry](https://github.com/google/gvisor)) inside one standard user process, intercepts Linux system calls in Go, and executes guest code directly on your CPU.

| | `gvx` | Docker Desktop / Lima / WSL2 |
| :--- | :--- | :--- |
| **Linux VM** | None (single process) | Persistent guest VM |
| **Background Daemon** | None (exits with workload) | Required |
| **Privileges** | Standard user account | Initial VM or driver setup |

<details>
<summary>Architecture details: execution backends, diagram, and runsc comparison</summary>

Four execution backends run guest code directly on the host CPU: `hvf` (Apple Silicon), `whpx` (Windows), `kvm` (4 KiB Linux, `--backend=kvm`), and `systrap` (default on Linux and Android; opt-in on Windows). Pass `--backend` to select an engine and `--platform linux/ARCH` to select image architecture.

```mermaid
flowchart TD
    caller["Caller (rungvx CLI or pkg/gvx Go SDK)"]
    subgraph sandbox["Unprivileged Host Process (Restricted Token + Job Object / Seatbelt / Landlock + seccomp)"]
        guest["Linux ELF64 Workload (Docker / k3s / App)"]
        engine["Execution Engine (WHPX / HVF / systrap)"]
        sentry["gVisor Sentry Kernel (Pure Go)"]
        subgraph vfs["VFS2 Filesystem Layer"]
            erofs["OCI Rootfs<br/>(Cached .erofs + tmpfs Overlay)"]
            ext4["Named Volumes<br/>(ext4lite Single-File .ext4 + jbd2)"]
            hostfs["Host Bind Mounts<br/>(-workspace & -v via Pinned os.Root)"]
        end
        subgraph net["User-Space Netstack (TCP/IP)"]
            nat["L4 NAT & Port Forwarder<br/>(-net=nat, -p, host.docker.internal)"]
            wg["L3 WireGuard Tunnel<br/>(-net=wg, User-Space UDP)"]
        end
        guest -->|"Syscalls & 4 KB Page Faults"| engine
        engine -->|"Fast-Path CommPage / sysmsg"| sentry
        sentry -->|"File & Mount Operations"| vfs
        sentry -->|"Socket & Packet Operations"| net
    end
    caller -->|"Pre-open handles, lock down host process, enter guest"| guest
```

| Property | `gvx` (`hvf` / `whpx` / `kvm`) | `gvx` (`systrap`) | WSL2 / Lima / Docker Desktop |
| :--- | :--- | :--- | :--- |
| **Host OS** | macOS (`arm64`), Windows (`amd64`, `arm64`), Linux (`amd64`, `arm64`, 4 KiB) | Linux (`amd64`, `arm64`), Android (`arm64`), Windows (opt-in) | Windows, macOS |
| **Background VM / Daemon** | None (one process per sandbox) | None (one process plus stub processes) | Persistent Linux VM and daemon |
| **Runtime Privileges** | Standard user account | Standard user account | Initial VM or driver setup |
| **Guest Architecture** | Matches host CPU only | Matches host CPU only | Cross-arch via QEMU or Rosetta |
| **Untrusted Code Isolation** | Hardware page tables + lockdown | Linux/Android: `seccomp` + lockdown; Windows: trusted only | Hardware VM boundary |

`gvx` derives from upstream gVisor and tracks it weekly. This table summarizes the practical differences between `gvx` and upstream `runsc`, drawing `runsc` behavior from the gVisor [platform guide](https://gvisor.dev/docs/architecture_guide/platforms/), [installation guide](https://gvisor.dev/docs/user_guide/install), and [compatibility page](https://gvisor.dev/docs/user_guide/compatibility).

| Property | `gvx` | Upstream gVisor (`runsc`) |
| :--- | :--- | :--- |
| **Host OS** | macOS (`arm64`), Windows (`amd64`, `arm64`), Linux (`amd64`, `arm64`), Android (`arm64`) | Linux (`amd64`, `arm64`) |
| **Invocation** | One `rungvx run` command or `gvx.New` from Go, with no container daemon | An OCI runtime that Docker or containerd starts |
| **Nested containers** | Runs `docker:dind` and `k3s` with legacy `iptables`, bridges, and enforced `cgroup2` limits ([`architecture.md` Section 3.11](docs/architecture.md#311-guest-kernel-interfaces-for-docker-engine-and-kubernetes)) | Supports `iptables` only in part and enforces no resource limits between processes within one sandbox |
| **Upstream relationship** | Tracks `google/gvisor` with a diff below 5.0% | The origin of the Sentry kernel and Netstack |

See [`docs/architecture.md`](docs/architecture.md) for subsystem internals and [`docs/comparison.md`](docs/comparison.md) for full runtime tradeoffs.

</details>

Consult [`docs/compatibility.md`](docs/compatibility.md) for the complete workload matrix and [`bench-results`](https://github.com/gfire-sigs/gvx/tree/bench-results) for continuously measured micro-benchmarks across all CI targets.

## Install

Install `rungvx` using the installer scripts (which verify `SHA256SUMS` automatically) or download prebuilt binaries from [GitHub Releases](https://github.com/gfire-sigs/gvx/releases):

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/gfire-sigs/gvx/main/scripts/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/gfire-sigs/gvx/main/scripts/install.ps1 | iex
```

### Platform Requirements

| Host OS | Requirements |
| :--- | :--- |
| **macOS** (`darwin/arm64`) | Apple Silicon required (Intel Macs unsupported). Clear quarantine with `xattr -d com.apple.quarantine ./rungvx` on manual downloads. |
| **Windows** (`windows/amd64`, `windows/arm64`) | Windows 10 2004+ (`amd64`) or Windows 11 24H2 Build `26100.3915+` (`arm64`). Enable WHP (`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`), restart, then run `Unblock-File` on manual downloads. |
| **Linux** (`linux/amd64`, `linux/arm64`) | No root privileges, kernel modules, or hypervisor devices required. Supports 4 KiB and 16 KiB host pages. |

See [`docs/install.md`](docs/install.md) for manual archive steps, `go install` (with macOS code signing), and Cosign or attestation verification.

## Use Cases

- **Docker Engine and Kubernetes without a VM**: Run `docker:dind` or `k3s` on macOS, Windows, or Linux with no Docker Desktop, WSL2, or root ([Docker](docs/recipes/docker-engine.md), [Kubernetes](docs/recipes/kubernetes.md)).
- **CI on runners without a hypervisor**: Pass `--backend=systrap` for trusted builds on hosts such as GitHub's `windows-11-arm` runner ([`systrap-windows.md`](docs/systrap-windows.md)).
- **Untrusted Linux code in a Go service**: Embed `pkg/gvx` and confine each sandbox before guest entry ([`components/sandbox.md`](docs/components/sandbox.md)).
- **Linux toolchains inside an Android app**: Ship `gvx-android.aar` and start `rungvx` from a foreground service ([`components/android.md`](docs/components/android.md)).
- **Headless GPU-accelerated browsers**: Run Chromium with `-gpu=venus` or `-gpu=virgl` on Apple Silicon ([`cli.md` Section 4.15](docs/cli.md#415-gpu-extension--tags-ext_gpu)).

### Built with `gvx`

Looking for a Docker Desktop replacement or GUI? Start with an independent open-source project built on `gvx`, or see [`docs/ecosystem.md`](docs/ecosystem.md) to add your own:

| Project | Category | Summary |
| :--- | :--- | :--- |
| [GVX Desktop](https://github.com/ironpark/gvx-desktop) | Desktop GUI | Graphical container and `k3s` manager for macOS and Windows without a VM |
| [ashore](https://github.com/iwanhae/ashore) | Docker Engine | Drop-in Docker Engine replacement on macOS running `dockerd` in `gvx` |
| [dalimbot](https://github.com/gosuda/dalimbot) | AI Agent Sandbox | Self-hosted Go platform running isolated Linux desktop workers per agent |
| [go-exiftool-wasm](https://github.com/lbe/go-exiftool-wasm) | Build Tooling | Isolated sandbox runner for `zeroperl-update` asset builds |

## Documentation

Read the hosted guides at [gvx.gfire.dev](https://gvx.gfire.dev/) or browse the repository documents below.

| User Guides | Architecture and Internals |
| :--- | :--- |
| [`docs/install.md`](docs/install.md): Scripted installs, platform requirements, release verification | [`docs/architecture.md`](docs/architecture.md): Subsystems, upstream tiers, CI matrix |
| [`docs/cli.md`](docs/cli.md): CLI flags, mounts, checkpointing, Android | [`docs/components/sandbox.md`](docs/components/sandbox.md): Sandbox lifecycle and `pkg/gvx` Go SDK |
| [`docs/compatibility.md`](docs/compatibility.md): Verified workloads and platform limits | [`docs/components/hypervisors.md`](docs/components/hypervisors.md): `hvf` and `whpx` execution backends |
| [`docs/comparison.md`](docs/comparison.md): Tradeoffs vs. VM runtimes and `runsc` | [`docs/components/hostlockdown.md`](docs/components/hostlockdown.md): Host confinement (`Seatbelt`, `Job Object`, `Landlock`) |
| [`docs/troubleshooting.md`](docs/troubleshooting.md): Symptom-to-remedy runtime fixes | [`docs/components/oci.md`](docs/components/oci.md), [`ext4lite.md`](docs/components/ext4lite.md): EROFS layer cache and `.ext4` volumes |
| [`docs/recipes/docker-engine.md`](docs/recipes/docker-engine.md): Run `docker:dind` inside `gvx` | [`docs/components/netbackend.md`](docs/components/netbackend.md): Driverless NAT and WireGuard networking |
| [`docs/recipes/kubernetes.md`](docs/recipes/kubernetes.md): Single- and multi-node `k3s` clusters | [`docs/control-protocol.md`](docs/control-protocol.md): `gvx-ctrl/2` wire framing and RPCs |
| [`docs/ecosystem.md`](docs/ecosystem.md): Community projects built on `gvx` | [`docs/systrap-windows.md`](docs/systrap-windows.md): Windows `systrap` patching design |

## Contributing

Contributions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for build, cross-compilation, static analyzer, and pull request guidelines. Maintainer rules live in [`AGENTS.md`](AGENTS.md), community standards in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and vulnerability reporting in [`SECURITY.md`](SECURITY.md).

## License

`gvx` is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)). It tracks the `go` branch of [google/gvisor](https://github.com/google/gvisor) pinned in [`UPSTREAM_COMMIT`](UPSTREAM_COMMIT). See [`pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`](pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt) for third-party notices.

<details>
<summary>Third-party licenses</summary>

| SPDX identifier | Third-party modules |
| :--- | :--- |
| `Apache-2.0` | `github.com/distribution/reference` v0.6.0, `github.com/google/btree` v1.1.2, `github.com/opencontainers/image-spec` v1.1.1 |
| `Apache-2.0 AND BSD-3-Clause AND MIT` | `github.com/klauspost/compress` v1.20.5 |
| `BSD-3-Clause` | `golang.org/x/arch` v0.32.0, `golang.org/x/crypto` v0.59.0, `golang.org/x/exp` v0.0.0-20250711185948-6ae5c78190dc, `golang.org/x/mod` v0.43.0, `golang.org/x/net` v0.63.0, `golang.org/x/sync` v0.25.0, `golang.org/x/sys` v0.50.0, `golang.org/x/text` v0.44.0, `golang.org/x/time` v0.15.0, `google.golang.org/protobuf` v1.36.11 |
| `MIT` | `golang.zx2c4.com/wintun` v0.0.0-20230126152724-0fa3db229ce2, `golang.zx2c4.com/wireguard` v0.0.0-20261006164505-2631ce99a06f, `gopkg.in/yaml.v3` v3.0.1 |
| `NOASSERTION` | `github.com/opencontainers/go-digest` v1.0.0 |

</details>
