# Comparing `gvx` with VM Runtimes and `runsc`

`gvx` runs unmodified Linux containers and ELF64 binaries inside one unprivileged host process. It differs from virtual machine runtimes such as Docker Desktop, Lima, and OrbStack, and from upstream gVisor (`runsc`). This guide compares execution models, isolation boundaries, host requirements, and workload tradeoffs across these runtimes.

## 1. `gvx` vs. VM Runtimes (Docker Desktop, Lima, OrbStack)

VM runtimes boot a persistent Linux kernel inside a guest virtual machine and run a background daemon. `gvx` boots no Linux virtual machine; it runs the pure-Go gVisor Sentry kernel inside the sandbox process and exits when the workload finishes.

| Property | `gvx` (`hvf` / `whpx` / `kvm`) | `gvx` (`systrap`) | VM Runtimes (Docker Desktop / Lima / OrbStack) |
| :--- | :--- | :--- | :--- |
| **Host OS** | macOS (`arm64`), Windows (`amd64`, `arm64`), Linux (`amd64`, `arm64`, 4 KiB) | Linux (`amd64`, `arm64`), Android (`arm64`), Windows (opt-in) | macOS and Windows via a Linux VM; native daemon on Linux |
| **Background VM or Daemon** | None (one process per sandbox) | None (one sandbox process plus stub processes) | Persistent Linux VM and background daemon |
| **Guest Kernel** | Pure-Go gVisor Sentry | Pure-Go gVisor Sentry | Full Linux kernel inside the VM |
| **Runtime Privileges** | Standard user account | Standard user account | Initial VM setup or background helper service |
| **Guest Architecture** | Matches host CPU only | Matches host CPU only | Cross-architecture via Rosetta or QEMU |
| **Rootfs and Volumes** | Cached EROFS layers, `tmpfs` overlay, and `ext4lite` `.ext4` files | Cached EROFS layers, `tmpfs` overlay, and `ext4lite` `.ext4` files | VM disk images and VirtioFS or 9p file sharing |
| **Networking** | User-space Netstack (`-net=nat` L4 NAT, `-p`, `--auto-publish`, `-net=wg`) | User-space Netstack (`-net=nat` L4 NAT, `-p`, `--auto-publish`, `-net=wg`) | Virtual NICs, `gvproxy`, or host-to-VM bridges |
| **Untrusted Code Isolation** | Hardware page tables plus `hostlockdown` | Linux/Android: `seccomp` plus `hostlockdown`; Windows: trusted only | Hardware VM boundary |
| **Embeddable Go SDK** | `pkg/gvx` (`CGO_ENABLED=0`) | `pkg/gvx` (`CGO_ENABLED=0`) | CLI or Docker socket API only |

### When to Choose `gvx` Over VM Runtimes

Choose `gvx` when you need per-process container isolation without a background virtual machine or daemon.

- **Daemonless CLI and CI**: Run containers in `rungvx` without installing a kernel driver, starting a VM service, or requesting administrator privileges.
- **Hypervisor-free CI runners**: Pass `--backend=systrap` for trusted builds on runners without nested virtualization, such as `windows-11-arm` ([`systrap-windows.md`](systrap-windows.md)).
- **In-process Go sandboxing**: Embed `pkg/gvx` directly in a Go service with `CGO_ENABLED=0` and zero C dependencies in the root module.
- **Mobile Linux workloads**: Package `gvx-android.aar` to run Linux toolchains inside an `android/arm64` foreground service ([`components/android.md`](components/android.md)).

### When to Choose a VM Runtime

Choose Docker Desktop, Lima, or OrbStack when your workload requires a full Linux kernel or foreign CPU emulation.

- **Cross-architecture containers**: `gvx` requires the guest CPU architecture to match the host CPU; VM runtimes run `linux/amd64` images on Apple Silicon via Rosetta or QEMU. (On ARM64 hosts, Box64 or Blink can run `linux/amd64` user-space programs inside `gvx`; see [`recipes/box64-amd64.md`](recipes/box64-amd64.md) and [`recipes/blink-amd64.md`](recipes/blink-amd64.md).)
- **Omitted Linux kernel interfaces**: `gvx` omits loadable kernel modules (`insmod`), eBPF, `io_uring`, and IPVS, and serves `nftables` only with `-nftables`; see [`compatibility.md`](compatibility.md).
- **Native Docker CLI parity**: `rungvx` omits `-d`, `ps`, `compose`, and `docker build` directly; running those workflows in `gvx` requires `docker:dind` ([`recipes/docker-engine.md`](recipes/docker-engine.md)).

## 2. `gvx` vs. Upstream gVisor (`runsc`)

`gvx` derives its Sentry kernel and Netstack from `google/gvisor` (`upstream/go`) and tracks weekly upstream releases. CI enforces a ratio of modified upstream code lines below 5.0% against `UPSTREAM_COMMIT`. Host bindings stay isolated in Tier 1 packages and OS-suffixed Tier 2 siblings ([`architecture.md` Section 2.2](architecture.md#22-three-tier-upstream-isolation-model)).

| Property | `gvx` (`rungvx` / `pkg/gvx`) | Upstream gVisor (`runsc`) |
| :--- | :--- | :--- |
| **Host OS Support** | macOS (`arm64`), Windows (`amd64`, `arm64`), Linux (`amd64`, `arm64`), Android (`arm64`) | Linux (`amd64`, `arm64`) |
| **Execution Backends** | `hvf` (macOS), `whpx` (Windows), `systrap` (Linux, Android, opt-in Windows), `kvm` (4 KiB Linux) | `systrap` and `kvm` on Linux |
| **Invocation Model** | Standalone `rungvx` CLI or in-process `pkg/gvx` Go SDK with no container daemon | OCI runtime invoked by Docker or `containerd` |
| **Host Lockdown** | Applies Seatbelt, Windows Restricted Tokens and Job Objects, or Linux Landlock and `seccomp` | Applies Linux `seccomp`, namespaces, and optional rootless mode |
| **Image and Filesystem Stack** | Built-in `pkg/oci` EROFS compiler, `ext4lite` `.ext4` volumes, and pinned `os.Root` (`hostfs`) | `gofer` filesystem proxy over Linux host mounts |
| **Networking** | Built-in `-net=nat` L4 Go `net` NAT and `-net=wg` in-memory `wireguard-go` tunnel | Host `veth` pairs, `AF_PACKET`, or `netstack` wired by the container runtime |
| **Nested Containers (`dind` / `k3s`)** | Runs `docker:dind` and `k3s` with legacy `iptables`, bridges, and enforced `cgroup2` limits | Supports `iptables` in part and enforces no intra-sandbox cgroup limits |
| **Build System** | Standard `go build` (`CGO_ENABLED=0`, Go 1.27.5+) without Bazel | Bazel build and release pipeline |
| **Containerd Shim** | `cmd/containerd-shim-gvx-v2` handles Task v3 bootstrap and shutdown only (`CreateSandbox` returns `Unimplemented`) | Full `containerd-shim-runsc-v1` production integration |

### Architectural Tradeoffs

`gvx` trades `runsc` integration with Linux `containerd` for single-process portability across desktop and mobile hosts. Instead of relying on a Linux `gofer` process or host `overlayfs`, `gvx` compiles `.tar.gz` and `.tar.zst` layers in memory into cached EROFS files ([`components/oci.md`](components/oci.md)) and opens all host handles before calling `hostlockdown.Apply()` ([`components/hostlockdown.md`](components/hostlockdown.md)).

For Linux servers that already run `containerd` or Docker Engine and require production `containerd` shim lifecycle support, upstream `runsc` remains the standard choice. For single-process sandboxing on macOS, Windows, Android, or unprivileged Linux without a daemon, `gvx` provides the same Sentry kernel model with cross-platform backends.

## 3. Related Documentation

Use these references to inspect workload coverage, CLI differences, and subsystem internals.

| Topic | Document |
| :--- | :--- |
| **Verified workloads and limits** | [`compatibility.md`](compatibility.md) |
| **CLI flags and Docker differences** | [`cli.md`](cli.md#7-summary-of-differences-from-docker) |
| **System architecture and backends** | [`architecture.md`](architecture.md) |
| **Running Docker Engine (`docker:dind`)** | [`recipes/docker-engine.md`](recipes/docker-engine.md) |
| **Running Kubernetes (`k3s`)** | [`recipes/kubernetes.md`](recipes/kubernetes.md) |
