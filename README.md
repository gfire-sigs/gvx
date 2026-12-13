<div align="center">

# gvx

**Linux containers without a Linux VM.**

Run unmodified Linux containers and ELF64 binaries inside one unprivileged process on macOS, Windows, Linux, and Android.

[![CI](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml/badge.svg)](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gfire-sigs/gvx?style=flat)](https://github.com/gfire-sigs/gvx/releases)
[![Go Reference](https://pkg.go.dev/badge/z.gfire.dev/gvx/pkg/gvx.svg)](https://pkg.go.dev/z.gfire.dev/gvx/pkg/gvx)
[![Docs](https://img.shields.io/badge/docs-gvx.gfire.dev-blue?style=flat)](https://gvx.gfire.dev/)
[![License](https://img.shields.io/github/license/gfire-sigs/gvx?style=flat)](LICENSE)

[Quick Start](#quick-start) · [Why gvx](#why-gvx) · [Ecosystem](#community-ecosystem) · [Install](#install) · [Embed in Go](#embed-in-go) · [Docs](https://gvx.gfire.dev/)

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

## Why `gvx`?

`gvx` runs guest instructions directly on the host CPU while a memory-safe Go kernel derived from [gVisor](https://github.com/google/gvisor) serves Linux system calls.

| | `gvx` | Docker Desktop / Lima / WSL2 |
| :--- | :--- | :--- |
| **Linux VM** | None (one sandbox process) | Persistent guest VM |
| **Background Daemon** | None (exits when workload finishes) | Required |
| **Root / Kernel Driver** | None (standard user account) | Initial VM or helper setup |
| **Host Targets** | macOS (`arm64`), Windows (`amd64`, `arm64`), Linux, Android | Desktop and server hosts |

```mermaid
flowchart LR
    caller["CLI (rungvx) / Go SDK (pkg/gvx)"] -->|"Pre-open handles & lock down process"| engine["Host Engine (HVF / WHPX / KVM / systrap)"]
    engine <-->|"Syscalls & 4 KiB page faults"| sentry["Pure-Go gVisor Sentry"]
    sentry -->|"EROFS, ext4lite, os.Root, Netstack"| workload["Linux ELF64 / OCI / dind / k3s"]
```

- **Driverless storage and networking**: Streams OCI layers into cached EROFS images, persists volumes in `.ext4` files, and routes traffic via L4 NAT or user-space WireGuard (`-net=wg`).
- **Continuous upstream tracking**: Syncs weekly with `google/gvisor` under an audited `< 5.0%` diff budget.

> **Known limits**: Guest binaries must match the host CPU architecture (`darwin/amd64` Intel Macs are unsupported). Loadable kernel modules, eBPF, `io_uring`, and `nftables` are unsupported. See [`docs/comparison.md`](docs/comparison.md) and [`docs/compatibility.md`](docs/compatibility.md).

## Community Ecosystem

Looking for a Docker Desktop replacement or GUI? Start with an independent open-source app built on `gvx`, or see [`docs/ecosystem.md`](docs/ecosystem.md) to add your project:

| Project | Category | Summary |
| :--- | :--- | :--- |
| [GVX Desktop](https://github.com/ironpark/gvx-desktop) | Desktop GUI | Graphical container and `k3s` manager for macOS and Windows without a VM |
| [ashore](https://github.com/iwanhae/ashore) | Docker Engine | Drop-in Docker Engine replacement on macOS running `dockerd` in `gvx` |
| [dalimbot](https://github.com/gosuda/dalimbot) | AI Agent Sandbox | Self-hosted Go platform running isolated Linux desktop workers per agent |
| [go-exiftool-wasm](https://github.com/lbe/go-exiftool-wasm) | Build Tooling | Isolated sandbox runner for `zeroperl-update` asset builds |

## Quick Start

Run any example below from an empty directory (`-v SRC:DST` creates missing host directories before lockdown; `-workspace DIR` requires `DIR` to exist beforehand).

```sh
# 1. Serve a local directory with nginx, a persistent volume, and port forwarding
mkdir -p ./my-site && printf '<h1>Served from gvx</h1>\n' > ./my-site/index.html
rungvx run -p 8080:80 -v appdata:/var/lib/nginx -v "$PWD/my-site:/usr/share/nginx/html:ro" nginx:alpine

# 2. Checkpoint a running sandbox and restore it in a new process
mkdir -p ./snap
rungvx run -S ./ctrl.sock -checkpoint-dir ./snap alpine:3.20 sh -c "sleep 300"
# rungvx checkpoint -S ./ctrl.sock -checkpoint-dir ./snap
# rungvx restore -checkpoint-dir ./snap
```

For full cluster workflows, see the [Docker Engine (`docker:dind`)](docs/recipes/docker-engine.md) and [Kubernetes (`k3s`)](docs/recipes/kubernetes.md) recipes.

## Install

Download a prebuilt binary from [GitHub Releases](https://github.com/gfire-sigs/gvx/releases) (clear macOS quarantine with `xattr -d com.apple.quarantine ./rungvx`), or install with Go 1.27.5+:

> [!IMPORTANT]
> On macOS, sign binaries built with `go install` or `go build` using [`entitlements.plist`](entitlements.plist) so `Hypervisor.framework` can create a VM:
> `curl -fsSLO https://raw.githubusercontent.com/gfire-sigs/gvx/main/entitlements.plist && codesign --sign - --entitlements entitlements.plist --force "$(go env GOPATH)/bin/rungvx"`

```sh
CGO_ENABLED=0 go install z.gfire.dev/gvx/cmd/rungvx@latest
```

See [`docs/install.md`](docs/install.md) for OS download scripts, platform requirements, and checksum or attestation verification.

## Embed in Go

Add `z.gfire.dev/gvx` (`CGO_ENABLED=0`, zero C dependencies in the root module) to run Linux containers directly from Go.

> [!CAUTION]
> Always call `defer sb.Close()` immediately after `gvx.New` or `gvx.Restore` succeeds. Omitting `Close` leaks hypervisor partitions, memory mappings, and host file descriptors.

```go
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
	return err
}
defer sb.Close()
exitCode, err := sb.Run(ctx)
```

See [`docs/components/sandbox.md`](docs/components/sandbox.md) for the full lifecycle API.

## Documentation

Read the hosted guides at [gvx.gfire.dev](https://gvx.gfire.dev/) or browse the core documents below.

| Guide | Scope |
| :--- | :--- |
| [`docs/install.md`](docs/install.md) | Scripted installs, platform requirements, and release verification |
| [`docs/cli.md`](docs/cli.md) | `rungvx` flags, mounts, checkpointing, and Android usage |
| [`docs/comparison.md`](docs/comparison.md) | Tradeoffs vs. Docker Desktop, Lima, OrbStack, and `runsc` |
| [`docs/compatibility.md`](docs/compatibility.md) | Verified workloads, kernel limits, and benchmark links |
| [`docs/architecture.md`](docs/architecture.md) | Subsystems, component specs, upstream tiers, and CI matrix |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | Symptom-to-remedy runtime fixes |

## Contributing and License

Build deterministically with Go 1.27.5+ (`./scripts/repro-build.sh ./rungvx ./cmd/rungvx`) and run tests via `go test -race -exec "$PWD/scripts/codesign-exec.sh" ./pkg/gvx/...` (omit `-exec` on Linux and Windows). See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md), and [`SECURITY.md`](SECURITY.md) for contributor workflows and security boundaries.

`gvx` is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)) and tracks `google/gvisor` pinned in [`UPSTREAM_COMMIT`](UPSTREAM_COMMIT). Inspect [`pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`](pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt) for third-party notices.
