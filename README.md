<div align="center">

# gvx

**Linux containers without a Linux VM.**

Run unmodified Linux containers and ELF64 binaries inside one unprivileged process on macOS, Windows, Linux, and Android.

[![CI](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml/badge.svg)](https://github.com/gfire-sigs/gvx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gfire-sigs/gvx?style=flat)](https://github.com/gfire-sigs/gvx/releases)
[![Go Reference](https://pkg.go.dev/badge/z.gfire.dev/gvx/pkg/gvx.svg)](https://pkg.go.dev/z.gfire.dev/gvx/pkg/gvx)
[![Docs](https://img.shields.io/badge/docs-gvx.gfire.dev-blue?style=flat)](https://gvx.gfire.dev/)
[![License](https://img.shields.io/github/license/gfire-sigs/gvx?style=flat)](LICENSE)

[What is gvx](#what-is-gvx) · [Use Cases](#use-cases) · [Ecosystem](#community-ecosystem) · [Install](#install) · [Embed in Go](#embed-in-go) · [Docs](https://gvx.gfire.dev/)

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

## Use Cases

- **Docker Engine and Kubernetes without a VM**: Run `docker:dind` or `k3s` on macOS, Windows, or Linux with no Docker Desktop, WSL2, or root ([Docker](docs/recipes/docker-engine.md), [Kubernetes](docs/recipes/kubernetes.md)).
- **CI on runners without a hypervisor**: Pass `--backend=systrap` for trusted builds on hosts such as GitHub's `windows-11-arm` runner ([`systrap-windows.md`](docs/systrap-windows.md)).
- **Untrusted Linux code in a Go service**: Embed `pkg/gvx` and confine each sandbox before guest entry ([Embed in Go](#embed-in-go)).
- **Linux toolchains inside an Android app**: Ship `gvx-android.aar` and start `rungvx` from a foreground service ([`components/android.md`](docs/components/android.md)).
- **Headless GPU-accelerated browsers**: Run Chromium with `-gpu=venus` or `-gpu=virgl` on Apple Silicon ([`cli.md` Section 4.15](docs/cli.md#415-gpu-extension--tags-ext_gpu)).

## Community Ecosystem

Looking for a Docker Desktop replacement or GUI? Start with an independent open-source app built on `gvx`, or see [`docs/ecosystem.md`](docs/ecosystem.md) to add your project:

| Project | Category | Summary |
| :--- | :--- | :--- |
| [GVX Desktop](https://github.com/ironpark/gvx-desktop) | Desktop GUI | Graphical container and `k3s` manager for macOS and Windows without a VM |
| [ashore](https://github.com/iwanhae/ashore) | Docker Engine | Drop-in Docker Engine replacement on macOS running `dockerd` in `gvx` |
| [dalimbot](https://github.com/gosuda/dalimbot) | AI Agent Sandbox | Self-hosted Go platform running isolated Linux desktop workers per agent |
| [go-exiftool-wasm](https://github.com/lbe/go-exiftool-wasm) | Build Tooling | Isolated sandbox runner for `zeroperl-update` asset builds |

## Install

Download prebuilt binaries for macOS, Windows, and Linux from [GitHub Releases](https://github.com/gfire-sigs/gvx/releases).

### Platform Requirements

| Host OS | Requirements |
| :--- | :--- |
| **macOS** (`darwin/arm64`) | Apple Silicon required (Intel Macs unsupported). Clear quarantine with `xattr -d com.apple.quarantine ./rungvx` on downloads. |
| **Windows** (`windows/amd64`, `windows/arm64`) | Windows 10 2004+ (`amd64`) or Windows 11 24H2 Build `26100.3915+` (`arm64`). Enable WHP (`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`), restart, then run `Unblock-File`. |
| **Linux** (`linux/amd64`, `linux/arm64`) | No root privileges, kernel modules, or hypervisor devices required. Supports 4 KiB and 16 KiB host pages. |

See [`docs/install.md`](docs/install.md) for OS download scripts, `go install` (with macOS code signing), and checksum or attestation verification.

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
