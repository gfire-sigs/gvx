# gvx

Run unmodified Linux containers and ELF64 binaries without administrator privileges on macOS, Windows, Linux and Android.

[![CI](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml/badge.svg)](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gfire-sigs/gvx?style=flat)](https://github.com/gfire-sigs/gvx/releases)
[![Go Reference](https://pkg.go.dev/badge/z.gfire.dev/gvx/pkg/gvx.svg)](https://pkg.go.dev/z.gfire.dev/gvx/pkg/gvx)
[![Docs](https://img.shields.io/badge/docs-gvx.gfire.dev-blue?style=flat)](https://gvx.gfire.dev/)
[![License](https://img.shields.io/github/license/gfire-sigs/gvx?style=flat)](LICENSE)

`gvx` executes guest code directly on the host CPU while a memory-safe Go kernel derived from [gVisor](https://github.com/google/gvisor) serves Linux system calls. Unlike Docker Desktop, Lima, or WSL2, it boots no persistent Linux virtual machine, installs no kernel driver, and runs no background daemon.

- **Standalone CLI (`rungvx`)**: Run OCI containers, unmodified `docker:dind`, and local `k3s` clusters on Apple Silicon macOS, Windows, Linux, and Android.
- **Embeddable Go SDK (`pkg/gvx`)**: Run a sandbox from Go with `CGO_ENABLED=0`. For untrusted workloads on Windows, use `whpx` rather than `systrap`.
- **Pre-execution host lockdown**: Confines each sandbox process before guest entry via macOS Seatbelt, Windows Restricted Tokens and Job Objects, or Linux Landlock and `seccomp`.
- **Continuous upstream tracking**: Syncs with weekly gVisor releases (`< 5.0%` audited diff) so Linux compatibility and security fixes arrive without a hard fork.

```sh
# macOS
$ uname
Darwin
$ rungvx run alpine:3.20 uname -a
Linux gvx 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 aarch64 Linux

# Windows
PS C:\> .\rungvx.exe run alpine:3.20 uname -a
Linux gvx 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 x86_64 Linux
```

## Use Cases

- **Docker Engine and Kubernetes without a VM**: Run `docker:dind` or `k3s` on macOS, Windows, or Linux with no Docker Desktop, WSL2, or root ([Docker](docs/recipes/docker-engine.md), [Kubernetes](docs/recipes/kubernetes.md)).
- **CI on runners without a hypervisor**: Pass `--backend=systrap` for trusted builds on hosts such as GitHub's `windows-11-arm` runner ([`systrap-windows.md`](docs/systrap-windows.md)).
- **Untrusted Linux code in a Go service**: Embed `pkg/gvx` and confine each sandbox before guest entry ([Usage: Embed in Go](#usage-embed-in-go)).
- **Linux toolchains inside an Android app**: Ship `gvx-android.aar` and start `rungvx` from a foreground service ([`components/android.md`](docs/components/android.md)).
- **Headless GPU-accelerated browsers**: Run Chromium with `-gpu=venus` or `-gpu=virgl` on Apple Silicon ([`cli.md` Section 4.15](docs/cli.md#415-gpu-extension--tags-ext_gpu)).

## Install

### Prebuilt Binary (macOS and Linux)

Download the latest release from [GitHub Releases](https://github.com/gfire-sigs/gvx/releases). Replace `darwin-arm64` with `darwin-arm64-ext` (for compiled extensions such as macOS GPU support), `linux-amd64`, `linux-arm64`, or `linux-arm64v8.2`.

```sh
VERSION=$(curl -fsSL https://api.github.com/repos/gfire-sigs/gvx/releases/latest | sed -n 's/.*"tag_name": "\([^"]*\)".*/\1/p')
TARGET=darwin-arm64
ARCHIVE="rungvx-${VERSION}-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/gfire-sigs/gvx/releases/download/${VERSION}/${ARCHIVE}"
tar -xzf "${ARCHIVE}"
mv "rungvx-${VERSION}-${TARGET}/rungvx" ./rungvx
xattr -d com.apple.quarantine ./rungvx 2>/dev/null || true
./rungvx version
```

### Prebuilt Binary (Windows PowerShell)

Replace `windows-amd64` with `windows-arm64` on ARM64 Windows.

```powershell
$Version = (Invoke-RestMethod https://api.github.com/repos/gfire-sigs/gvx/releases/latest).tag_name
$Target = "windows-amd64"
$Archive = "rungvx-$Version-$Target.zip"
Invoke-WebRequest "https://github.com/gfire-sigs/gvx/releases/download/$Version/$Archive" -OutFile $Archive
Expand-Archive -Path $Archive -DestinationPath . -Force
Unblock-File ".\rungvx-$Version-$Target\rungvx.exe"
.\rungvx-$Version-$Target\rungvx.exe version
```

### Install with Go

Requires Go 1.27.5 or newer.

```sh
CGO_ENABLED=0 go install z.gfire.dev/gvx/cmd/rungvx@latest
```

> [!IMPORTANT]
> On macOS, sign any binary built with `go install` or `go build` using `entitlements.plist` so `Hypervisor.framework` can create a VM:
> `curl -fsSLO https://raw.githubusercontent.com/gfire-sigs/gvx/main/entitlements.plist && codesign --sign - --entitlements entitlements.plist --force "$(go env GOPATH)/bin/rungvx"`

### Platform Requirements

| Host OS | Requirements |
| :--- | :--- |
| **macOS** (`darwin/arm64`) | Apple Silicon required (Intel Macs unsupported). Clear quarantine with `xattr -d com.apple.quarantine ./rungvx` on downloads. |
| **Windows** (`windows/amd64`, `windows/arm64`) | Windows 10 2004+ (`amd64`) or Windows 11 24H2 Build `26100.3915+` (`arm64`). Enable WHP (`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`), restart, then run `Unblock-File`. |
| **Linux** (`linux/amd64`, `linux/arm64`) | No root privileges, kernel modules, or hypervisor devices required. Supports 4 KiB and 16 KiB host pages. |

<details>
<summary>Verify checksums and SLSA provenance</summary>

Each release publishes nine archives, `SHA256SUMS`, and a Sigstore attestation bundle (`rungvx-<VERSION>.sigstore.json`). Six archives hold `rungvx` without extensions: one for each of the five host targets and one for the `linux/arm64v8.2` variant. The remaining three are the `rungvx-<VERSION>-darwin-arm64-ext.tar.gz` build with compiled extensions, the `rungvx-<VERSION>-android-arm64.tar.gz` build with `gvx-android.aar`, and `gvx-gpu-renderer` for macOS.

```sh
BASE="https://github.com/gfire-sigs/gvx/releases/download/${VERSION}"
curl -fsSLO "${BASE}/SHA256SUMS" "${BASE}/rungvx-${VERSION}.sigstore.json"
grep " ${ARCHIVE}\$" SHA256SUMS | shasum -a 256 -c -   # use sha256sum -c on Linux

gh attestation verify "${ARCHIVE}" \
  --bundle "rungvx-${VERSION}.sigstore.json" \
  --repo gfire-sigs/gvx \
  --signer-workflow gfire-sigs/gvx/.github/workflows/release.yml \
  --source-ref "refs/tags/${VERSION}" --deny-self-hosted-runners
```

</details>

### Community Ecosystem

Independent open-source projects build desktop apps, CLI wrappers, AI agent sandboxes, and build tools on `gvx` (see [`docs/ecosystem.md`](docs/ecosystem.md) for details and submission steps):

| Project | Category | Summary |
| :--- | :--- | :--- |
| [GVX Desktop](https://github.com/ironpark/gvx-desktop) | Desktop GUI | Graphical container manager for macOS and Windows without a VM |
| [ashore](https://github.com/iwanhae/ashore) | Docker Engine | Drop-in Docker Engine replacement on macOS running `dockerd` in `gvx` |
| [dalimbot](https://github.com/gosuda/dalimbot) | AI Agent Sandbox | Self-hosted Go platform running isolated Linux desktop workers per agent |
| [go-exiftool-wasm](https://github.com/lbe/go-exiftool-wasm) | Build Tooling | Isolated sandbox runner for `zeroperl-update` asset builds |

## Quick Start

Run any example below from an empty directory (`-v SRC:DST` creates missing host directories before lockdown; `-workspace DIR` requires `DIR` to exist beforehand).

```sh
# 1. Run an unmodified Alpine Linux container
rungvx run alpine:3.20 uname -a

# 2. Serve a local directory with nginx, a persistent ext4lite volume, and port forwarding
mkdir -p ./my-site && printf '<h1>Served from gvx</h1>\n' > ./my-site/index.html
rungvx run -p 8080:80 -v appdata:/var/lib/nginx -v "$PWD/my-site:/usr/share/nginx/html:ro" nginx:alpine
# In a second terminal: curl http://127.0.0.1:8080/

# 3. Checkpoint a running sandbox and restore it in a new process
mkdir -p ./snap
rungvx run -S ./ctrl.sock -checkpoint-dir ./snap alpine:3.20 sh -c "sleep 300"
# In a second terminal:
# rungvx checkpoint -S ./ctrl.sock -checkpoint-dir ./snap
# rungvx restore -checkpoint-dir ./snap
```

For full container orchestration workflows, see the [Docker Engine (`docker:dind`)](docs/recipes/docker-engine.md) and [Kubernetes (`k3s`)](docs/recipes/kubernetes.md) recipes.

## Features

- **In-memory OCI layer compiler**: Streams `.tar.gz` and `.tar.zst` layers into cached EROFS images without extracting Linux metadata onto host APFS or NTFS.
- **Single-file volumes and safe bind mounts**: Persists container state in journaled `.ext4` files (`ext4lite`) and anchors bind mounts (`hostfs`) to a pinned `os.Root` handle that blocks symlink escape.
- **Driverless networking**: Provides outbound NAT (`-net=nat`), static and dynamic loopback port forwarding (`-p`, `--auto-publish`), NAT firewall policies, and an in-memory WireGuard tunnel (`-net=wg`) without TUN drivers.
- **Live control and checkpointing**: Supports `exec`, `cp`, `export`, `stats`, live resource updates, and stop/live checkpoint and restore over `gvx-ctrl/2`.
- **Verified workloads**: Automated CI gates verify Alpine, `nginx`, Python 3.12, Node.js 22 (V8), OpenJDK 21 (HotSpot), Git, and `docker:dind`. They also test single- and multi-node `k3s` with Flannel or Calico.
- **Mobile and optional extensions**: Ships `gvx-android.aar` for `android/arm64` apps and isolates optional extensions such as macOS headless GPU rendering (`-tags ext_gpu`, `-gpu=venus` and `-gpu=virgl`) in the nested `ext/` submodule.

### How It Works

Four execution backends run guest code directly on the host CPU: `hvf`, `whpx`, `kvm`, and `systrap`. `hvf` targets Apple Silicon, `whpx` targets Windows, `kvm` targets 4 KiB Linux (`--backend=kvm`), and `systrap` is the default on Linux and Android (opt-in on Windows). Pass `--backend` to select an engine and `--platform linux/ARCH` to select image architecture.

```mermaid
flowchart TD
    caller["Caller (rungvx CLI or pkg/gvx Go SDK)"]
    subgraph sandbox["Unprivileged Host Process (Restricted Token + Job Object / Seatbelt / Landlock + seccomp)"]
        guest["Linux ELF64 Workload (Docker / k3s / App)"]
        engine["Execution Engine (WHPX / HVF / KVM / systrap)"]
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

### Known Limits and Benchmarks

- **Same-architecture only**: Guest binaries must match the host CPU (`linux/arm64` or `linux/amd64`); Intel Macs (`darwin/amd64`) are unsupported.
- **Omitted kernel interfaces**: Loadable kernel modules (`insmod`), eBPF, and `nftables` are unsupported (use `IPTABLES_MODE=legacy`).
- **Opt-in `io_uring`**: Enable `io_uring` with `-io-uring` or `gvx.Config.IOUring` (default returns `ENOSYS`). Opcodes 0 through 62 are registered except `URING_CMD` and `RECV_ZC`. Open rings, armed requests, timers, futex waits, and `SQPOLL` rings save and restore across checkpoints. `IOPOLL`, `SQE128`, `CQE32`, `NO_MMAP`, `URING_CMD`, and `RECV_ZC` return `EINVAL`.
- **Windows `systrap` scope**: `--backend=systrap` serves trusted workloads only; AddressSanitizer and 64-bit Wine require `whpx`.
- CI doesn't cover PostgreSQL or SQLite.
- Default builds omit GPU acceleration. On macOS, `-gpu=venus` and `-gpu=virgl` require `-tags ext_gpu` and `gvx-gpu-renderer`.

Consult [`docs/compatibility.md`](docs/compatibility.md) for the complete workload matrix and [`bench-results`](https://github.com/gfire-sigs/gvx/tree/bench-results) for continuously measured micro-benchmarks across all CI targets.

## Usage: Embed in Go

Initialize a module in an empty directory to run Linux containers directly from Go:

```sh
mkdir gvx-demo && cd gvx-demo
go mod init example.com/gvx-demo
go get z.gfire.dev/gvx
mkdir -p repo
```

> [!CAUTION]
> Always call `defer sb.Close()` immediately after `gvx.New` or `gvx.Restore` succeeds. Omitting `Close` leaks hypervisor partitions, memory mappings, and host file descriptors.

Save as `main.go`:

```go
package main

import (
	"context"
	"fmt"
	"os"

	"z.gfire.dev/gvx/pkg/gvx"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx := context.Background()
	sb, err := gvx.New(ctx, gvx.Config{
		Platform:      gvx.PlatformAuto,
		NetworkMode:   gvx.NetModeNAT,
		OCIImage:      "alpine/git:latest",
		WorkspacePath: "./repo",
		Argv:          []string{"sh", "-c", "git init /workspace && git -C /workspace status"},
		Stdout:        os.Stdout,
		Stderr:        os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "init sandbox: %v\n", err)
		return 1
	}
	defer sb.Close()

	exitCode, err := sb.Run(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run sandbox: %v\n", err)
		return 1
	}
	return exitCode
}
```

Build and run:

```sh
go build -o gvx-demo .
# macOS only: sign with Hypervisor.framework entitlement
curl -fsSLO https://raw.githubusercontent.com/gfire-sigs/gvx/main/entitlements.plist
codesign --sign - --entitlements entitlements.plist --force ./gvx-demo
./gvx-demo
```

## Documentation

Read the hosted guides at [gvx.gfire.dev](https://gvx.gfire.dev/) or browse the repository files below.

| User Guides | Architecture and Internals |
| :--- | :--- |
| [`docs/cli.md`](docs/cli.md): CLI flags, mounts, checkpointing, Android | [`docs/architecture.md`](docs/architecture.md): Subsystems, upstream tiers, CI matrix |
| [`docs/tunables.md`](docs/tunables.md): Host-side tunables with defaults and ranges | [`docs/tier2-index.md`](docs/tier2-index.md): Tier 2 sibling files inside upstream packages |
| [`docs/environment.md`](docs/environment.md): `GVX_*` environment variables and source readers | [`docs/components/sandbox.md`](docs/components/sandbox.md): Sandbox lifecycle and `pkg/gvx` file map |
| [`docs/compatibility.md`](docs/compatibility.md): Verified workloads and platform limits | [`docs/control-protocol.md`](docs/control-protocol.md): `gvx-ctrl/2` wire framing and RPCs |
| [`docs/troubleshooting.md`](docs/troubleshooting.md): Symptom-to-remedy runtime fixes | [`docs/systrap-windows.md`](docs/systrap-windows.md): Windows `systrap` patching design |
| [`docs/glossary.md`](docs/glossary.md): Terms, backends, and deliverables | [`docs/extensions-plan.md`](docs/extensions-plan.md): Extension SPI and `ext/` submodule |
| [`docs/recipes/docker-engine.md`](docs/recipes/docker-engine.md): Run `docker:dind` inside `gvx` | [`docs/moonshots.md`](docs/moonshots.md): Host GPU acceleration architecture |
| [`docs/recipes/kubernetes.md`](docs/recipes/kubernetes.md): Single- and multi-node `k3s` clusters | Component specs: [`rungvx`](docs/components/rungvx.md), [`hypervisors`](docs/components/hypervisors.md), [`netbackend`](docs/components/netbackend.md), [`oci`](docs/components/oci.md), [`hostfs`](docs/components/hostfs.md), [`ext4lite`](docs/components/ext4lite.md), [`hostlockdown`](docs/components/hostlockdown.md), [`containerd-shim`](docs/components/containerd-shim.md), [`gpu-extension`](docs/components/gpu-extension.md), [`android`](docs/components/android.md) |
| [`docs/recipes/snapshot-image.md`](docs/recipes/snapshot-image.md): Pre-warmed snapshot container images | [`CHANGELOG.md`](CHANGELOG.md): Release notes and breaking changes |
| [`docs/recipes/box64-amd64.md`](docs/recipes/box64-amd64.md), [`blink-amd64.md`](docs/recipes/blink-amd64.md): Run `linux/amd64` programs on ARM64 | [`ext/workers/gpu-renderer/README.md`](ext/workers/gpu-renderer/README.md): Build modes, toolchain pins, verification, and patches for the macOS GPU renderer |
| [`SECURITY.md`](SECURITY.md): Security boundaries and disclosure | |

## Development and Contributing

Build deterministically with Go 1.27.5 or newer. Run tests through the macOS codesign wrapper (omit `-exec` on Linux and Windows):

```sh
./scripts/repro-build.sh ./rungvx ./cmd/rungvx
go test -race -exec "$PWD/scripts/codesign-exec.sh" ./pkg/gvx/...
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for deliverables, cross-compilation, static analyzers, and pull request guidelines. Maintainer procedures live in [`AGENTS.md`](AGENTS.md), and community standards live in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

`gvx` is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)) and tracks the `go` branch of [google/gvisor](https://github.com/google/gvisor) pinned in [`UPSTREAM_COMMIT`](UPSTREAM_COMMIT). Run `rungvx license` or inspect [`pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`](pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt) for complete third-party notices.

<details>
<summary>Third-party licenses for rungvx</summary>

| SPDX identifier | Third-party modules |
| :--- | :--- |
| `Apache-2.0` | `github.com/distribution/reference` v0.6.0, `github.com/google/btree` v1.1.2, `github.com/opencontainers/image-spec` v1.1.1 |
| `Apache-2.0 AND BSD-3-Clause AND MIT` | `github.com/klauspost/compress` v1.20.5 |
| `BSD-3-Clause` | `golang.org/x/arch` v0.32.0, `golang.org/x/crypto` v0.59.0, `golang.org/x/exp` v0.0.0-20250711185948-6ae5c78190dc, `golang.org/x/mod` v0.43.0, `golang.org/x/net` v0.63.0, `golang.org/x/sync` v0.25.0, `golang.org/x/sys` v0.51.0, `golang.org/x/text` v0.44.0, `golang.org/x/time` v0.15.0, `google.golang.org/protobuf` v1.36.11 |
| `MIT` | `golang.zx2c4.com/wintun` v0.0.0-20230126152724-0fa3db229ce2, `golang.zx2c4.com/wireguard` v0.0.0-20261006164505-2631ce99a06f, `gopkg.in/yaml.v3` v3.0.1 |
| `NOASSERTION` | `github.com/opencontainers/go-digest` v1.0.0 |

</details>

The standalone viewer has [separate notices](cmd/gvx-viewer/THIRD_PARTY_LICENSES.txt). Its Android control panel embeds B612 and B612 Mono under the SIL Open Font License 1.1. Include the viewer notices when distributing the viewer.

<details>
<summary>Third-party licenses for gvx-viewer</summary>

| SPDX identifier | Viewer dependencies |
| :--- | :--- |
| `Apache-2.0` | `github.com/ebitengine/hideconsole` v1.0.0, `github.com/ebitengine/oto/v3` v3.5.1, `github.com/ebitengine/purego` v0.11.3, `github.com/ironpark/ggui` v0.35.3 |
| `Apache-2.0 AND BSD-3-Clause AND MIT AND Zlib` | `github.com/ironpark/ggfx` v0.15.1, `github.com/ironpark/ggwd` v0.11.1 |
| `BSD-3-Clause` | `golang.org/x/sync` v0.25.0, `golang.org/x/sys` v0.51.0 |
| `MIT` | `github.com/gogpu/naga` v0.22.8, `github.com/jfreymuth/pulse` v0.1.3 |
| `OFL-1.1` | `B612` bundled |

</details>
