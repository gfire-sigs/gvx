---
layout: home

hero:
  name: gvx
  text: Linux containers in one unprivileged process
  tagline: Run unmodified Linux containers and ELF64 binaries on macOS, Windows, Linux, and Android without a VM, kernel driver, or daemon.
  actions:
    - theme: brand
      text: Get Started
      link: /getting-started
    - theme: alt
      text: CLI Reference
      link: /docs/cli
    - theme: alt
      text: Architecture
      link: /docs/architecture

features:
  - title: Standalone CLI (rungvx)
    details: Run OCI containers, docker:dind, and local k3s clusters with Docker-compatible flags and zero background daemons.
    link: /docs/cli
    linkText: Read CLI reference
  - title: Embeddable Go SDK
    details: Execute untrusted Linux code in process via pkg/gvx with pure Go (CGO_ENABLED=0) and zero C dependencies in the root module.
    link: /docs/components/sandbox
    linkText: Explore pkg/gvx
  - title: Pre-Execution Host Lockdown
    details: Confine each sandbox before guest entry using macOS Seatbelt, Windows Restricted Tokens and Job Objects, or Linux Landlock and seccomp.
    link: /docs/components/hostlockdown
    linkText: View security model
  - title: Hypervisors & Systrap
    details: Execute guest instructions with Hypervisor.framework on Apple Silicon, WinHvPlatform.dll on Windows, or seccomp and binary-rewriting systrap.
    link: /docs/components/hypervisors
    linkText: Compare backends
  - title: In-Memory OCI & ext4lite
    details: Compile OCI image layers directly into cached read-only EROFS files and back persistent volumes with single-file ext4 images.
    link: /docs/components/oci
    linkText: Inspect storage pipeline
  - title: Continuous gVisor Tracking
    details: Sync with weekly upstream google/gvisor releases under an audited < 5.0% diff budget so compatibility and security fixes stay current.
    link: /docs/architecture
    linkText: Read system architecture
---

## Quick Start

```sh
rungvx run alpine:3.20 uname -a
# Linux gvx 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 aarch64 Linux
```

Run `docker:dind` or `k3s` locally with no Docker Desktop, WSL2, or root privileges:

- [Run Docker Engine (`docker:dind`)](/docs/recipes/docker-engine)
- [Run a Kubernetes (`k3s`) cluster](/docs/recipes/kubernetes)
- [Create pre-warmed snapshot container images](/docs/recipes/snapshot-image)
- [Run `linux/amd64` images on ARM64 with Box64](/docs/recipes/box64-amd64)
- [Install `rungvx` and verify release checksums](/docs/install)
- [Compare `gvx` with Docker Desktop, Lima, OrbStack, and `runsc`](/docs/comparison)
- [Explore community projects built with `gvx`](/docs/ecosystem)

## Supported Hosts

| Host Target | Execution Backends | Requirements |
| :--- | :--- | :--- |
| **macOS** (`darwin/arm64`) | `hvf` | Apple Silicon; sign custom builds with `entitlements.plist` |
| **Windows** (`windows/amd64`, `windows/arm64`) | `whpx`, `systrap` (opt-in) | Windows 10 2004+ (`amd64`) or Windows 11 24H2+ (`arm64`) with WHP enabled |
| **Linux** (`linux/amd64`, `linux/arm64`) | `systrap`, `kvm` | Unprivileged user; supports 4 KiB and 16 KiB host pages |
| **Android** (`android/arm64`) | `systrap` | Packaged as `gvx-android.aar` for foreground services |

## Architecture Overview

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
