# The `rungvx` Command Line

`rungvx` executes an OCI container image or a Linux ELF64 binary in the foreground inside one self-confined sandbox. Its subcommands, flags, and output follow Docker CLI conventions wherever the single-process model applies.

The CLI compiles image layers into read-only EROFS files, opens all host mounts and sockets, and locks down the host process before entering the guest. This single-process design requires no root privileges, no kernel driver, and no background daemon.

Consult [`architecture.md`](architecture.md) for system internals, [`compatibility.md`](compatibility.md) for workload status, and [`troubleshooting.md`](troubleshooting.md) for failure diagnosis.

## Contents

<!-- toc:begin -->
- [1. Execution Model](#1-execution-model)
- [2. Subcommand Overview](#2-subcommand-overview)
  - [2.1 Sandbox Lifecycle](#21-sandbox-lifecycle)
  - [2.2 Live Control, Inspection, and Checkpointing](#22-live-control-inspection-and-checkpointing)
  - [2.3 Images and Registries](#23-images-and-registries)
  - [2.4 Filesystems, Volumes, and Networking](#24-filesystems-volumes-and-networking)
  - [2.5 System, Diagnostics, and Licensing](#25-system-diagnostics-and-licensing)
- [3. `rungvx run`](#3-rungvx-run)
  - [Recommended Flag Spellings for Engine vs. Architecture](#recommended-flag-spellings-for-engine-vs-architecture)
  - [3.1 Docker-Compatible Flags](#31-docker-compatible-flags)
  - [3.2 `gvx`-Specific Flags](#32-gvx-specific-flags)
  - [3.3 Tunables](#33-tunables)
- [4. Operational Semantics of `run`](#4-operational-semantics-of-run)
  - [4.1 Command and Environment](#41-command-and-environment)
  - [4.2 User and Permissions](#42-user-and-permissions)
  - [4.3 Hostname](#43-hostname)
  - [4.4 Mounts and Volumes](#44-mounts-and-volumes)
  - [4.5 Resource Limits](#45-resource-limits)
  - [4.6 Guest Kernel Environment](#46-guest-kernel-environment)
  - [4.7 Published Ports](#47-published-ports)
  - [4.8 Raw Sockets, Netfilter, and `conntrack`](#48-raw-sockets-netfilter-and-conntrack)
  - [4.9 Failures and Diagnostics](#49-failures-and-diagnostics)
  - [4.10 Host Root Certificates](#410-host-root-certificates)
  - [4.11 Checkpoint and Restore](#411-checkpoint-and-restore)
  - [4.12 Control Socket Subcommands](#412-control-socket-subcommands)
  - [4.13 NAT Bandwidth, Slow Links, and Packet Capture](#413-nat-bandwidth-slow-links-and-packet-capture)
  - [4.14 Host NAT Policy](#414-host-nat-policy)
  - [4.15 GPU Extension (`-tags ext_gpu`)](#415-gpu-extension--tags-ext_gpu)
  - [4.16 CPU Profiles (`--cpu-profile`)](#416-cpu-profiles---cpu-profile)
  - [4.17 NVIDIA GPU Extension (`-tags ext_nvproxy,nvproxy`)](#417-nvidia-gpu-extension--tags-ext_nvproxynvproxy)
- [5. Images, Registries, and Host DNS](#5-images-registries-and-host-dns)
  - [5.1 Pull Policy](#51-pull-policy)
  - [5.2 Host DNS Servers](#52-host-dns-servers)
- [6. Storage, System, and Shell Completion Commands](#6-storage-system-and-shell-completion-commands)
  - [6.1 Image Store (`rungvx image`)](#61-image-store-rungvx-image)
  - [6.2 Named Volumes (`rungvx volume`)](#62-named-volumes-rungvx-volume)
  - [6.3 System Diagnostics (`rungvx system`) and Templates](#63-system-diagnostics-rungvx-system-and-templates)
  - [6.4 Shell Completion](#64-shell-completion)
- [7. Summary of Differences from Docker](#7-summary-of-differences-from-docker)
- [8. Compact Command Examples](#8-compact-command-examples)
- [9. `rungvx license`](#9-rungvx-license)
- [10. `rungvx version`](#10-rungvx-version)
- [11. Nested Execution](#11-nested-execution)
  - [11.1 `rungvx` Inside `rungvx`](#111-rungvx-inside-rungvx)
  - [11.2 `rungvx` Inside Docker with Upstream `runsc`](#112-rungvx-inside-docker-with-upstream-runsc)
  - [11.3 Nested Limits](#113-nested-limits)
- [12. Android Operation](#12-android-operation)
<!-- toc:end -->

---

## 1. Execution Model

`rungvx` operates without a background daemon. Each `rungvx run` invocation starts a sandbox, executes the guest command, and tears down all resources upon exit.

By default, guest writes land in an ephemeral memory-backed `tmpfs` upper layer above read-only EROFS image layers. Data persists across runs only through a bind mount, a named volume, a `-rootfs-volume` image, or the host image cache.

Before entering the guest, `rungvx` applies OS self-lockdown (`hostlockdown.Apply()`), blocking forks, unbound opens, and sockets unless `--auto-publish`, `--dynamic-ports`, or `-S` authorizes them ([`control-protocol.md`](control-protocol.md)).

---

## 2. Subcommand Overview

Run `rungvx help` to print the CLI summary. Every flag accepts single-dash (`-e`) and double-dash (`--env`) forms. On `run`, place flags before the image name; short clusters expand (`-itP`, `-itp 8080:80`, `-eKEY=VAL`, `-w/app`, `-m512m`). Arguments after `--` or the image name pass verbatim to the guest, while non-execution commands accept flags anywhere.

### 2.1 Sandbox Lifecycle

Use these subcommands to launch, pause, signal, and stop sandboxes.

| Command | Purpose |
| :--- | :--- |
| `run` | Execute a command inside an OCI image or a local Linux ELF64 binary. |
| `exec` | Spawn a command inside a running sandbox over its control socket (stdin closed unless `-i`). |
| `pause` | Suspend all guest tasks in a running sandbox (`--quiesce-net=true` by default). |
| `unpause` | Resume guest tasks in a paused sandbox. |
| `kill` | Deliver a POSIX signal to PID 1, a specific guest PID, or all guest processes. |
| `stop` | Stop a sandbox with a grace timeout before escalating to `SIGKILL`. |

### 2.2 Live Control, Inspection, and Checkpointing

Use these subcommands over a control socket (`-S` or `--control`) to inspect, update, and checkpoint live sandboxes.

| Command | Purpose |
| :--- | :--- |
| `status` | Inspect a running sandbox over its control socket (also `rungvx sandbox inspect`). |
| `stats` | Display live CPU, memory, network, block I/O, and PID counters. |
| `top` | List running processes inside a sandbox. |
| `dmesg` | Read or follow records from the guest kernel log ring. |
| `events` | Stream filtered lifecycle events from a running sandbox. |
| `ping` | Verify control socket readiness and advertised capabilities. |
| `debug` | Adjust the active Sentry log level (`warning`, `info`, or `debug`). |
| `update` | Modify live memory, CPU quota, PID limit, LAN isolation, NAT bandwidth, the link of `eth0`, or mutable tunables. |
| `checkpoint` | Capture a checkpoint bundle for a running sandbox (alias: `snapshot`). |
| `restore` | Resume a sandbox from a checkpoint bundle directory (alias: `resume`). |

### 2.3 Images and Registries

Use these subcommands to pull, push, inspect, tag, archive, and remove local OCI images.

| Command | Purpose |
| :--- | :--- |
| `pull` | Fetch an OCI image into the local layer cache (`--platform linux/ARCH`; `-keep-blobs`). |
| `push` | Push a cached image to a registry using OCI Distribution v1.1 (`rungvx push [flags] IMAGE [TARGET]`). |
| `images` | List cached images. |
| `inspect` | Print cached image metadata as JSON or through a Go template. |
| `tag` | Add a repository or tag alias to a cached image. |
| `rmi` | Remove an image tag or delete an unreferenced image. |
| `save` | Export cached images to an OCI and `docker save` tar archive. |
| `load` | Import images from a tar archive (`-keep-blobs` retains original compressed blobs). |
| `image` | Group command for `ls`, `pull`, `push`, `rm`, `inspect`, `tag`, `append`, `save`, `load`, and `prune`. |
| `login` | Authenticate and store registry credentials in Docker config. |
| `logout` | Remove stored registry credentials. |

### 2.4 Filesystems, Volumes, and Networking

Use these subcommands to copy files, attach runtime mounts, administer volumes, publish ports, and update NAT rules.

| Command | Purpose |
| :--- | :--- |
| `cp` | Copy files or directories between the host and a running sandbox via tar streams. |
| `export` | Export a sandbox filesystem or overlay upper layer (`--upper-only`) as a tar archive. |
| `mount` | Group command for `ls`, `add`, `remount`, `rm`, and `serve` on runtime mounts. |
| `volume` | Group command for `create`, `ls`, `inspect`, `compact`, `rm`, and `prune` on local volumes. |
| `net-policy` | Read (`get`) or replace (`replace`) the active host NAT policy over the control socket. |
| `port` | Group command for `ls`, `add`, and `rm` on published sandbox ports. |
| `port-forward` | Tunnel host TCP or Unix connections into a running sandbox via the control socket (alias: `pf`). |
| `unix-forward` | Forward guest Unix socket connections to a host Unix socket via the control socket (alias: `uf`). |

### 2.5 System, Diagnostics, and Licensing

Use these subcommands to inspect host capabilities, reclaim disk space, generate completions, and view build or license metadata.

| Command | Purpose |
| :--- | :--- |
| `system` | Group command for `info`, `df`, and `prune` on host backends and local storage. |
| `info` | Report host OS, available backends, lockdown profile, and storage paths. |
| `completion` | Emit shell completion scripts for `bash`, `zsh`, `fish`, or `powershell`. |
| `stub` | Probe `systrap` readiness on the active host. |
| `tune` | List host-side tunables (`rungvx tune list`; Section 3.3). |
| `license` | Print embedded open-source license notices (Section 9). |
| `version` | Print binary version, commit SHA, Go build metadata, and build options (Section 10). |

Inspect flags for any subcommand with `rungvx COMMAND --help`.

---

## 3. `rungvx run`

The synopsis is `rungvx run [flags] IMAGE [COMMAND [ARG...]]`. The first positional argument names the OCI image; trailing arguments replace `Cmd` while keeping `Entrypoint`. To run a Linux ELF64 binary directly, invoke `rungvx run [flags] -bin=ELF [ARG...]`, where trailing arguments form its `argv`. [`components/rungvx.md`](components/rungvx.md) maps each flag to its target `gvx.Config` fields.

### Recommended Flag Spellings for Engine vs. Architecture

Adopt these two canonical flags across scripts and automation to separate the host engine from the image architecture:

- **`--backend ENGINE`** (`auto`, `whpx`, `hvf`, `kvm`, or `systrap`): Selects the execution engine on the host.
- **`--platform linux/ARCH`** (`linux/amd64` or `linux/arm64`): Selects the OCI image architecture.

Legacy aliases (`-platform ENGINE` without a slash, and `-arch ARCH`) still work. Conflicting `--backend` and `-platform ENGINE` values fail with a usage error.

### 3.1 Docker-Compatible Flags

These flags match standard Docker CLI options where `rungvx`'s single-process model applies.

| Flag | Meaning |
| :--- | :--- |
| `-e`, `--env KEY=VALUE` | Set a guest environment variable; `KEY` alone inherits the host variable if set. |
| `--env-file FILE` | Load `KEY=VALUE` and `KEY` entries, ignoring blank lines and `#` comments. |
| `--entrypoint PROGRAM` | Override image `Entrypoint` (empty string clears it) and discard image `Cmd`. |
| `-u`, `--user USER[:GROUP]\|host` | Run as a guest user by name or numeric UID/GID, or pass `host` on Unix to match host UID, GID, and groups. |
| `-h`, `--hostname NAME` | Set guest hostname (default: `gvx`). |
| `-w`, `--workdir DIR` | Set guest working directory (also accepted on `restore`). |
| `--name NAME` | Set kernel container ID and derive the default socket path under `--control`. |
| `--rm` | Accepted for compatibility; every sandbox cleans up upon exit. |
| `-i` | Accepted for compatibility; `rungvx` stdin always feeds guest stdin. |
| `-t` | Allocate a guest pseudo-terminal. |
| `-p`, `--publish SPEC` | Publish a guest port (`[IP:][HOST:]GUEST[/PROTO]`, ranges, `unix:PATH:GUEST`) or guest Unix socket (`unix:HOST:unix:GUEST`, `[IP:]PORT:unix:GUEST`; Section 4.7). |
| `-P` | Publish every port declared by image `EXPOSE` to free `127.0.0.1` ports. |
| `--auto-publish` | Publish guest TCP listeners and NAT `DNAT` ports on `127.0.0.1` (or `--auto-publish-addr`). Static `-p` keeps precedence. |
| `--auto-publish-addr IP` | Override the host bind IP literal for `--auto-publish` (requires NAT mode). |
| `-v`, `--volume SRC:DST[:ro\|rw]` | Mount a host directory, single regular file, or named volume. Creates missing host directories before lockdown. |
| `--mount type=bind\|volume\|tmpfs\|overlay,...` | Docker mount syntax (`src`, `dst`, `readonly`, `symlinks`, `perms`, `meta-dir`, `driver`, `size`, `ephemeral`, `noatime`, `upper`, `tmpfs-size`, `scratch`). For `type=volume`, a path separator selects a `.ext4` image file, and `noatime` applies to `ext4lite` volumes only. For `type=overlay`, `driver=hostfs`, a trailing separator, or an existing directory selects a read-only host lower. `perms=host` and `symlinks=` apply to Unix binds, `hostfs` volumes, and host-directory overlay lowers. Setting `meta-dir=DIR` stores `.gvx_meta` outside the mount. |
| `--tmpfs PATH[:size=64m,ro]` | Mount an in-memory `tmpfs` directory. |
| `--read-only` | Mount the guest root filesystem read-only (incompatible with `-rootfs-volume`). |
| `-m`, `--memory SIZE` | Cap guest memory (`b`, `k`, `m`, `g`, `t`; minimum `6m`). |
| `--cpus N` | Set rounded-up online guest CPUs and Sentry CFS quota (decimal, such as `1.5`). |
| `--pids-limit N` | Cap total guest tasks via root `cgroup2` `pids.max` (`0` means unlimited). |
| `--network SPEC` | Alias for `-net`: `nat` (`bridge`, `default`), `wg`, `none`, or `link,layer=l3,socket=PATH`, with optional backend key-value pairs. Other names, such as `host` and `container:NAME`, are refused (Section 7). |
| `--platform linux/ARCH` | Recommended flag for OCI image architecture (`linux/amd64` or `linux/arm64`). |
| `--pull POLICY` | Registry resolution policy: `missing` (default), `always`, or `never` (Section 5.1). |

`rungvx` rejects `-d` with `-d is not supported` because it runs strictly in the foreground with no background daemon.

### 3.2 `gvx`-Specific Flags

These flags configure execution backends, volumes, host lockdown, networking limits, DNS, and the control socket.

| Flag | Meaning |
| :--- | :--- |
| `-image REF`, `-bin ELF` | Specify an OCI image or local ELF64 binary by flag rather than positionally. |
| `--backend BACKEND` | Recommended flag for the execution backend: `auto`, `whpx`, `hvf`, `kvm`, or `systrap`. |
| `-platform BACKEND` | Legacy alias for `--backend` without a slash; values with a slash select image platform. |
| `-allow-unconfined-systrap` | Allow Windows `--backend=auto` fallback to `systrap` when `whpx` is unavailable (trusted workloads only). |
| `-io-uring` | Enable the experimental in-Sentry `io_uring` engine (default off). |
| `-gpu MODE` | Enable optional virtio-gpu (`off`, `venus`, or `virgl`; requires a `-tags ext_gpu` build). macOS 26+ `arm64` with `hvf` supports `venus` and `virgl`. Windows (`amd64`/`arm64`) with `whpx` and Linux (`amd64`/`arm64`) with explicit `kvm` support `virgl` only. Section 4.15. |
| `-gpu-renderer PATH` | Select the `gvx-gpu-renderer` binary for `-gpu=venus` or `-gpu=virgl` (overrides `GVX_GPU_RENDERER`). |
| `-gpu-memory-limit SIZE` | Cap imported GPU shared memory per sandbox (for example `512m` or `2g`; requires `-gpu`). |
| `--gpus all` | Pass the host NVIDIA GPUs to the guest through nvproxy (requires a Linux build with `-tags ext_nvproxy,nvproxy` or `-tags ext_all,nvproxy`, Section 4.17). |
| `--gpu-driver-version VERSION` | Use this supported nvproxy driver version when the host driver is unsupported (overrides `GVX_GPU_DRIVER_VERSION`; requires `--gpus`). |
| `--gpu-caps LIST` | NVIDIA driver capabilities exposed to the guest, as in `NVIDIA_DRIVER_CAPABILITIES` (default `compute,utility`; requires `--gpus`). |
| `-android-devices` | Register the Android devices for Android guests: `binderfs`, `/dev/ashmem`, `/dev/hw_random`, `/dev/dma_heap/system`, `/dev/loop-control`, and `/dev/loop0` to `/dev/loop7`. It also adds the `ext4` type for loop-device images, the uevent sender of the loop disks, and the `/proc/pressure`, `/proc/vmstat`, and `/proc/zoneinfo` files. It also changes guest kernel behavior. With this option, the guest kernel accepts BPF commands but runs no program that `bpf(2)` loads, and it reports release `5.4.289-gvisor`. It stores real-time policies without effect, and it clears two `PR_SET_SECUREBITS` lock bits. The kernel does not enforce those lock bits. Off by default. The sandbox refuses checkpoint and restore. See [`android-guest.md`](android-guest.md) for the full list. |
| `-arch ARCH` | Legacy alias for selecting guest architecture (defaults to host CPU architecture). |
| `--cpu-profile PROFILE` | Limit the CPU features that the guest sees: `host` (default), `portable`, `x86-64-v2`, `x86-64-v3`, `armv8.0`, `armv8.1`, or `armv8.2` (Section 4.16). |
| `-workspace DIR`, `-ro` | Mount an existing host directory at `/workspace` (optionally read-only). Unlike `-v`, `DIR` must exist. |
| `--umask MASK\|host` | Set the initial guest `umask` in octal (such as `0002` or `0022`), or pass `host` to inherit the host process `umask`. |
| `-rootfs-volume NAME\|PATH` | Mount a named `.ext4` volume or host `.ext4` file as the persistent root overlay. |
| `-net SPEC` | Select network backend and options: `nat[,isolate-lan,policy=FILE,tx-bps=N,rx-bps=N,eth0-tx-bps=N,eth0-rx-bps=N,eth0-delay=DURATION,capture=FILE]`, `wg[,conf=FILE]`, `none`, or `link,layer=l3,socket=PATH`. |
| `--link-nic SPEC` | Attach an extra L3 packet-link NIC alongside NAT `eth0`: `name=NAME,socket=PATH[,mtu=N]` (repeatable; NAT mode on `run` and `restore`). |
| `-wg-conf FILE`, `-wg-config FILE`, `-isolate-lan`, `--nat-policy-file FILE`, `--net-tx-bps N`, `--net-rx-bps N` | Deprecated on `run` and `restore` (may be removed in a future release); use the corresponding `-net` options instead. |
| `--privileged` | Enabled by default; turns on `--net-raw`, `--allow-packet-socket-write`, and `--allow-suid` (`=false` clears them). |
| `--net-raw` | Permit guest raw sockets and legacy `iptables` (required by `dockerd` and `k3s`). |
| `--allow-packet-socket-write` | Permit guest writes on `AF_PACKET` sockets (requires `--net-raw`). |
| `--allow-suid` | Honor `setuid`/`setgid` bits on guest executables (`sudo`, `su`, `passwd`). |
| `--host-ca-certs` | Inject host root CA certificates into the guest upper layer (Section 4.10). |
| `-registry-url URL` | Override the registry base URL for an image reference. |
| `--host-dns IP[:PORT]` | Explicit host DNS server (repeatable; accepted by `run`, `pull`, `push`, and `save`). |
| `--dns-stub IP[:PORT]` | Extra in-guest IPv4 DNS stub listener (default port 53, UDP and TCP, repeatable or comma-separated; NAT mode on `run` and `restore`; pass again on `restore`). |
| `-cache-dir DIR` | Override the layer cache directory. Named volumes then live in `DIR/volumes` unless `-volume-dir` is set. |
| `-volume-dir DIR` | Override the named volume directory (takes precedence over `-cache-dir` and `GVX_VOLUME_DIR`). |
| `-keep-blobs` | Retain compressed layer blobs in cache (`GVX_KEEP_BLOBS`) for offline `save` and `push`. |
| `-checkpoint-dir DIR` | Pre-open a host directory before lockdown to hold local checkpoint bundle files. |
| `-S`, `--control-socket SPEC` | Bind an owner-only Unix socket or loopback TCP listener before lockdown for `gvx-ctrl/2`. |
| `--control` | Automatically bind an owner-only Unix control socket derived from `--name NAME`. |
| `--control-policy POLICY` | Baseline control capability profile: `default`, `readonly`, or `checkpoint-only`. |
| `--control-disable CAPS` | Comma-separated control capabilities or groups to disable (for example, `exec,net.dial`). |
| `--control-token-file PATH` | Write the 256-bit token to `PATH` and require token auth on POSIX Unix sockets. |
| `--dynamic-ports` | Allow runtime `rungvx port add` loopback (`127.0.0.1`, `[::1]`) binds under host lockdown. |
| `--dynamic-ports-addr IP` | Allow runtime `rungvx port add` binds on the given host IP literal (repeatable). |
| `--unix-forward SPEC` | Forward a guest Unix socket (`GUEST_PATH=HOST_SOCKET[,uid=N,gid=N,mode=0600]`, repeatable) via pre-lockdown helper. |
| `--allow-volume-attach` | Enable Linux seccomp rules permitting runtime `ext4lite` volume attach over `SCM_RIGHTS`. |
| `--allow-bind-attach` | Enable runtime attachment of `hostfs` bind mounts over `SCM_RIGHTS`. On Linux, it skips Landlock for boot-time `-v`/`--mount` and runtime binds while keeping `seccomp`; Windows uses `mount serve`. |
| `-lockdown=false` | Disable host self-lockdown (debugging only). |
| `--tune KEY=VALUE` | Set a host-side tunable (repeatable; Section 3.3). Accepted by `run`, `restore`, image, `system`, and `info`. |
| `--tune-file FILE` | Load host-side tunables from a JSON object (`--tune` flags take precedence). |

### 3.3 Tunables

Tunables configure host-side ceilings and timeouts for which Linux defines no guest `sysctl`. [`tunables.md`](tunables.md) lists every key, type, default, and range, and documents `--tune`, `--tune-file`, and `rungvx tune list`.

---

## 4. Operational Semantics of `run`

`rungvx run` opens configured host handles and listeners before lockdown; `rungvx restore` validates the saved mounts, backend, and network mode before reapplying lockdown.

### 4.1 Command and Environment

Guest `argv` concatenates `Entrypoint` and `Cmd`, with CLI flags overriding image defaults. Passing `--entrypoint` discards image `Cmd`, matching Docker. Environment variables apply in order: image `Env`, `--env-file`, then `-e`. Default `PATH`, `HOME`, and `HOSTNAME` populate when absent, and `-t` adds `TERM=xterm`.

### 4.2 User and Permissions

Guest identity resolves from `--user`, then image `User`, else `root`. Named accounts resolve against guest `/etc/passwd` and `/etc/group`; unlisted numeric UIDs receive GID `0` and home `/`. Passing `name` alone loads supplementary groups, whereas `name:group` sets none. Non-root users start without Linux capabilities, and `/` carries mode `0755`.

On Unix (Linux, macOS, and Android), `--user=host` (`Config.HostIdentity`) runs the guest as the effective UID, GID, and deduplicated supplementary groups of the host process. It overrides image `User`, conflicts with `Config.User`, and is unsupported on Windows. On macOS, XNU caps `getgroups(2)` at 16 supplementary groups. Passing `--user=host` to `rungvx restore` keeps PID 1 credentials from the checkpoint and sets the default identity for subsequent `exec` calls. `rungvx exec -u host` and `rungvx cp --user=host` require a Unix sandbox started or restored with `--user=host` or a `perms=host` mount.

### 4.3 Hostname

The runtime writes the guest hostname to `/etc/hostname`. In `/etc/hosts`, it maps the hostname to the guest address `10.0.2.15` and `host.docker.internal` to `10.0.2.2`.

### 4.4 Mounts and Volumes

`rungvx` supports four mount classes:

- **Named `ext4lite` volumes (`-v NAME:DST[:ro]`, default driver)**: Stored as `<NAME>.ext4` in the volume directory of [Section 6.2](#62-named-volumes-rungvx-volume) (`[a-zA-Z0-9][a-zA-Z0-9_.-]*`). Images grow in 16 MiB steps up to 64 TiB and keep an ordered JBD2 journal. Mounts hold `LOCK_EX` (read-write) or `LOCK_SH` (read-only), compact trailing blocks on clean exit, and need no post-lockdown path rules. In `--mount type=volume`, a `src` with a path separator targets a host `.ext4` file directly. `size=SIZE` caps growth, while `ephemeral` creates a scratch image under the cache directory (`ephemeral-volumes/`) and disables checkpointing. `noatime` sets `MS_NOATIME` on the mount, leaving access times unchanged on file, directory, and `readlink` reads and marking no inode dirty.
- **Copy-on-write overlays (`--mount type=overlay,src=BASE,dst=PATH[,driver=hostfs][,upper=BRANCH][,tmpfs-size=SIZE][,symlinks=MODE][,perms=MODE][,scratch]`)**: Branches a read-only `ext4lite` base volume or host directory into a persistent `ext4lite` upper volume or ephemeral `tmpfs` upper layer. Host directory lowers open read-only and ignore `.gvx_meta`, leaving the host tree unmodified. Host directory lowers also accept `symlinks=` and `perms=host`, exposing host modes, owners, and (on Linux) escaping links like bind mounts. `scratch` grants write, truncate, `UTIME_NOW`, `user.*` xattr, safe hard-link, and sticky-removal rights in writable overlays because writes stay upper-only. Reads, executes, owner checks (`chmod`, `chown`, explicit times), privileged xattrs, and special files keep normal permissions; new files belong to the caller.
- **Host bind mounts (`-v HOST:DST[:ro]`, `--mount type=bind`, `-workspace DIR`)**: Backed by `hostfs` (see [`components/hostfs.md`](components/hostfs.md)). `-v` creates missing directories (never missing single files), whereas `--mount type=bind` and `-workspace` require existing paths. Single-file mounts expose only that regular file without writing `.gvx_meta`; Windows defaults unrecorded host files to `0755` (`0555` read-only). `-rootfs-volume NAME|PATH` mounts an `ext4lite` image as the persistent root overlay.
- **Memory mounts (`--tmpfs PATH[:size=64m,ro]`)**: Pure in-memory directories.

Guest destinations must be clean absolute paths and cannot overwrite `/`, `/proc`, `/sys`, `/dev`, or subpaths other than `/dev/shm`.

| Host OS | Lockdown Enforcement for Host Bind Mounts |
| :--- | :--- |
| macOS | Seatbelt read rules (and write rules when writable) scoped to the mount path and its resolved target. |
| Windows | Pre-lockdown `winMountBroker` pins directory and single-file parent handles without altering NTFS ACLs. |
| Linux | Landlock confines path opens to mounted paths before `seccomp` restricts syscalls. `--allow-bind-attach` skips Landlock, removes kernel path confinement, keeps `seccomp` active, and relies on `hostfs` via `openat2` or `openat`. |

### 4.5 Resource Limits

- **`--memory`**: A polling guard (`memory.guard.poll_interval`, default `5 ms`, or `memory.guard.host_poll_interval`, default `500 ms`, against host RAM when unset) sends `SIGKILL` (`137`) upon overrun. While all allocated guest memory fits below the limit, the guard omits the host residency scan. It then aims to refresh the accounting of an active guest every `memory.guard.host_poll_interval`, retries a deferred refresh, and parks after a successful refresh of an idle guest. The free memory that `sysinfo(2)` reports can lag by that interval, or longer while a refresh is deferred. When a guest has very many allocations, the guard waits up to `100 ms` between polls. On Linux and Windows, a scan counts only resident pages, so memory that the host evicts between two scans can stay uncounted. `/proc/meminfo` and `sysinfo(2)` report the lesser of `--memory` and host RAM. Nested cgroups enforce `memory.max` similarly (see [`recipes/docker-engine.md`](recipes/docker-engine.md#74-memory-limits-of-containers)).
- **`--cpus`**: Sets online guest CPUs (rounded up) and enforces a Sentry CFS quota on every platform. Windows also applies a Job Object CPU rate cap under lockdown; nested cgroups enforce `cpu.max`.
- **`--pids-limit`**: Sets root `cgroup2` `pids.max` so guest root cannot raise its task limit.

### 4.6 Guest Kernel Environment

Guests receive `/proc`, `/sys`, `/sys/fs/cgroup` (`cgroup2`), `/dev`, `/dev/pts`, `/dev/shm`, `/dev/mqueue`, `/dev/fuse`, `/dev/net/tun`, `lo`, and `eth0`. Because the root filesystem mounts over a hidden read-only root, `pivot_root(2)` works for nested `runc` containers. Calling `reboot(2)` as guest root terminates `rungvx` with exit code `0` (halt) or `129` (restart).

### 4.7 Published Ports

Static `-p` rules bind before lockdown and print one stderr line each (`rungvx: publishing 127.0.0.1:49493 -> 8080/tcp`). Equal-length port ranges support up to `net.forward.max_port_range` (default `1,024`) ports. `-p unix:PATH:GUEST` binds an owner-only (`0600`) host Unix socket, expands leading `~/`, replaces stale socket files, preserves the file on locked-down exit, and refuses commas in `PATH`.

Use `-p unix:HOST_SOCK:unix:GUEST_SOCK` or `-p [IP:]HOST_PORT:unix:GUEST_SOCK` to forward host connections directly to a Unix stream socket inside the guest VFS. Guest socket paths must be clean, absolute, and at most 107 bytes; they also work with `-net=none` and `-net=wg`.

With `--auto-publish`, `rungvx` polls guest TCP listeners and `iptables` NAT `DNAT` rules every `net.forward.dynamic_poll_interval` (default `200 ms`). It binds matching host `127.0.0.1` ports up to `net.forward.max_dynamic_ports` (default `64`), while static `-p` bindings keep precedence.

### 4.8 Raw Sockets, Netfilter, and `conntrack`

`--privileged` is enabled by default because its capabilities remain strictly inside the sandbox. The guest stack implements legacy `iptables` (`filter`, `nat`, `mangle`, `raw`; `nftables` is unavailable) plus `conntrack` netlink and `ipset` (`hash:*`, `bitmap:port`, `list:set`).

Supported matches include `addrtype`, `comment`, `conntrack`, `icmp`, `icmp6`, `limit`, `mark`, `multiport`, `owner`, `physdev`, `recent`, `set`, `statistic`, `tcp`, and `udp`. Targets include `DNAT`, `LOG` (to `/dev/kmsg`), `NFLOG` (no-op), and `SET`; `conntrack` obeys `/proc/sys/net/netfilter/*` timeouts and `nf_conntrack_max` (default `262,144`).

### 4.9 Failures and Diagnostics

`--backend=auto` selects `hvf` on macOS, `whpx` on Windows, and `systrap` on Linux and Android. Pass `--backend=kvm` on 4 KiB Linux hosts with usable `/dev/kvm` to select `kvm`. `systrap` runs on 4 KiB or 16 KiB hosts and inside VMs without `/dev/kvm`; `kvm` targets bare-metal 4 KiB Linux hosts. On Windows, `auto` fails closed when WHP is absent unless `-allow-unconfined-systrap` opts into `systrap`, emitting a warning and setting `Sandbox.FallbackReason`.

`rungvx` distinguishes two exit code `137` causes: exceeding `--memory` prints a memory-limit message, while engine failures print `the execution engine stopped the guest` (`ErrEngineFault`). Set `GVX_DEBUG_LOG=1` (or `2`), `GVX_STRACE=1`, or `GVX_SYSTRAP_TRACE=1..4` for traces (see [`troubleshooting.md`](troubleshooting.md)). [`environment.md`](environment.md) lists each variable with the files that read it.

### 4.10 Host Root Certificates

Pass `--host-ca-certs` (`Config.HostCACerts`) behind a TLS-inspecting proxy or private CA. Before lockdown, `rungvx` reads `SSL_CERT_FILE`, `SSL_CERT_DIR`, and OS trust stores: `/etc/ssl/certs` and `/etc/pki/tls/certs` on Linux, macOS keychains (honoring denials), and the Windows `ROOT` store.

At startup, missing roots append to existing PEM bundles in the writable upper layer (or create `/etc/ssl/certs/ca-certificates.crt`). The injector also writes anchor files in `/usr/local/share/ca-certificates` and `/etc/pki/ca-trust/source/anchors`.

> [!WARNING]
> `--host-ca-certs` affects direct sandbox processes only. Nested containers run by `dockerd` have separate root filesystems; see [`recipes/docker-engine.md`](recipes/docker-engine.md#6-operating-behind-a-tls-inspecting-proxy).

```sh
rungvx run --host-ca-certs alpine:3.20 wget -qO- https://example.com/
SSL_CERT_FILE=$PWD/corp-root.pem rungvx run --host-ca-certs alpine:3.20 wget -qO- https://registry.corp.example/
```

### 4.11 Checkpoint and Restore

A checkpoint directory holds four files (`manifest.json`, `state.img`, `pages.meta`, `pages.img`). Pre-open `-checkpoint-dir` and `-control-socket` at startup (or stream with `rungvx checkpoint -o`), because lockdown blocks new host opens. `rungvx restore` validates host OS, architecture, backend, address holes, layer digests, mounts, `root_volume`, and network mode before re-applying lockdown. Restore requires each `ext4lite` volume mount to match the `noatime` flag saved in `manifest.json`.

Bundles omit NAT bandwidth caps, the link of `eth0`, the packet capture, and NAT firewall rules. Pass these `-net=nat` options again on `restore`. Restoring a link-mode bundle requires `-net=link,layer=l3,socket=PATH` to attach a new Unix stream socket. Checkpointing a sandbox with an active NAT policy requires supplying a policy file on restore. A checkpoint fails while a published UDP port has an open session. The refused checkpoint restores the prior pause state of the sandbox. The session ends after `net.udp.idle_timeout` passes without a datagram.

> [!IMPORTANT]
> Supply matching workspace, bind mounts, named volumes, and `-rootfs-volume` on `restore`. Pass `--serve HOST:GUEST[:ro|rw]` to reattach `rpcfs` mounts. A checkpoint closes open `port-forward` tunnels and published TCP connections.

To restore a bundle on an older CPU of the same architecture, start the sandbox with `--cpu-profile` (Section 4.16).

1. Start a sandbox in Terminal 1 with pre-opened `-checkpoint-dir` and `-S`.
2. Trigger a checkpoint from Terminal 2.
3. Restore the bundle in a new process with matching mounts.

```sh
# Terminal 1
mkdir -p ./work ./ckpt
rungvx run -checkpoint-dir=./ckpt -S ./ckpt.sock -workspace=./work alpine:3.20 sh -c "sleep 300"

# Terminal 2
rungvx checkpoint -S ./ckpt.sock -checkpoint-dir=./ckpt
rungvx restore -checkpoint-dir=./ckpt -workspace=./work
```

Without `-S`, `rungvx restore` opens the bundle read-only. To package a warmed workload as a container image that restores on start, see [`recipes/snapshot-image.md`](recipes/snapshot-image.md).

### 4.12 Control Socket Subcommands

Control commands accept `-S`/`--control-socket SPEC` (`GVX_CONTROL_SOCKET`), `-n`/`--name NAME` (for `--control`), `--token` (`GVX_CONTROL_TOKEN`), `--token-file`, and `--timeout`. See [`control-protocol.md`](control-protocol.md) for wire framing and capabilities.

| Command | Synopsis and Notes |
| :--- | :--- |
| `exec` | `rungvx exec [-i] [-t] [-d] [-e K=V] [--env-file F] [-w DIR] [-u USER] [--privileged=BOOL] [--detach-keys K] [--pid-file F] [--] CMD [ARG...]` |
| `pause` / `unpause` | `rungvx pause [--quiesce-net=true\|false]` and `rungvx unpause`. |
| `cp` / `export` | `rungvx cp [-a] [-L] [-q] [-z] [--no-overwrite-dir] [--user USER] SRC DST` and `rungvx export [--upper-only] [-z] [-o FILE\|-] [PATH]`. Host I/O runs in the client. |
| `update` | `rungvx update [-m SIZE] [--force-memory] [--cpus N] [--cpu-quota US] [--cpu-period US] [--pids-limit N] [--isolate-lan=BOOL] [--net-tx-bps N] [--net-rx-bps N] [--eth0-tx-bps N] [--eth0-rx-bps N] [--eth0-delay DURATION] [--tune K=V]...` |
| `net-policy` | `rungvx net-policy get` and `rungvx net-policy replace --file FILE`. |
| `port` / `port-forward` | `rungvx port <ls\|add\|rm>` (needs `--dynamic-ports` or `--auto-publish`) and `rungvx port-forward` (`pf`, tunnels over `net.dial`). |
| `unix-forward` | `rungvx unix-forward [--replace] GUEST_PATH=HOST_SOCKET[,uid=N,gid=N,mode=0600]` (`uf`). |
| `mount` | `rungvx mount <ls\|add\|remount\|rm\|serve>`. `mount serve HOST:GUEST` serves a pinned path via `rpcfs` with `inotify`. Its flags `-uid N`, `-gid N`, and `-umask OCTAL` set the owner and the permission bits that the guest sees. They change no host file, but a `chmod` in the guest does. With `--exit-on-stdin-close`, the server stops serving this mount when standard input closes. Give `HOST` and `GUEST` as two arguments when a path has a colon. |
| `status`, `stats`, `top`, `dmesg`, `events`, `kill`, `stop`, `ping`, `debug` | Inspect state, stream counters or logs, send signals, stop PID 1, or set verbosity. |

### 4.13 NAT Bandwidth, Slow Links, and Packet Capture

`-net=nat,tx-bps=N` (egress) and `-net=nat,rx-bps=N` (ingress) share one token bucket per direction (`256 KiB` burst; `0` unlimited; NAT only). The cap covers NAT relays, DNS, published ports, and `port-forward` tunnels. Stream relays throttle while full packet queues drop; Go callers cannot combine bandwidth caps with `Config.StreamInterceptor`.

```sh
rungvx run --net=nat,tx-bps=2000000,rx-bps=8000000 --name app --control alpine:3.20 sleep 600
rungvx update -n app --net-tx-bps 4000000
rungvx update -n app --net-rx-bps 0
```

The next options simulate a slow link at `eth0`, such as a mobile network. They do not apply to published ports, `port-forward` tunnels, `--link-nic` interfaces, and a `--dns-stub` on a loopback address, because these do not use `eth0`.

| Option | `update` Flag | Effect |
| :--- | :--- | :--- |
| `eth0-tx-bps=N` | `--eth0-tx-bps N` | Sets the speed from the guest in bits per second. The value `0` is no limit. |
| `eth0-rx-bps=N` | `--eth0-rx-bps N` | Sets the speed to the guest in bits per second. The value `0` is no limit. |
| `eth0-delay=DURATION` | `--eth0-delay DURATION` | Adds a time between `0` and `10s` to each round trip. |

A packet waits until the packets before it left. The link drops a new packet when 8 or more packets wait and the queue is longer than `500 ms`. It also drops a packet when `16 MiB` of packets wait in one direction. After a change to a lower speed, it drops the last packets of a queue that is too long now.

`-net=nat,capture=FILE` records the packets of both directions in the `pcap` format. `rungvx` replaces the contents of an existing file at the start of the sandbox, and the file keeps its permissions. Each packet has the time at which the guest sends or receives it. The record ends at `1 GiB` or at a write error. Then `rungvx` prints a warning, and the network continues. After a write error, the last packet of the file can be incomplete.

A capture has no packets of the connections that do not use `eth0`. It shows some transport checksums as wrong, because the two network stacks do not compute them. Turn off the checksum validation of the capture viewer.

> [!WARNING]
> A capture holds the unencrypted data of the guest, such as passwords in `http` requests. Delete the file when you do not need it.

```sh
rungvx run --net=nat,eth0-rx-bps=384000,eth0-delay=120ms,capture=./app.pcap --name app --control alpine:3.20 sleep 600
rungvx update -n app --eth0-rx-bps 0 --eth0-delay 0
```

### 4.14 Host NAT Policy

`-net=nat,policy=FILE` (legacy `--nat-policy-file`) enforces an IPv4/IPv6 firewall at the host NAT boundary, outside guest `iptables`. Policy files (`.json`, `.yaml`, or `.yml`; `64 KiB` max; no YAML aliases or merge keys) define `egress` and `ingress` chains with `default` (`allow` or `deny`). Each chain supports up to 1,024 ordered rules matching `cidr`, `guest_cidr`, `protocol` (`tcp`, `udp`, `icmp`, `icmpv6`, or `1`..`255`), and `ports` (quote strings like `ports: "443"`).

Rules evaluate first-match, unreadable fields fail closed, and `-net=nat,isolate-lan` overrides `allow`. NAT dials to the sandbox's TCP control listener fail, and active policies refuse Unix socket publications. `rungvx net-policy replace` cancels active relays denied by the updated policy without changing bandwidth caps.

```json
{
  "egress": {
    "default": "deny",
    "rules": [{"action": "allow", "protocol": "tcp", "ports": "443"}]
  },
  "ingress": {"default": "deny"}
}
```

### 4.15 GPU Extension (`-tags ext_gpu`)

Download the prebuilt `rungvx-<VERSION>-darwin-arm64-ext.tar.gz` archive (alongside `gvx-gpu-renderer-<VERSION>-darwin-arm64.tar.gz`) from GitHub Releases, or build `ext/cmd/rungvx` with `-tags ext_gpu` (or `-tags ext_all`), to include `-gpu=venus` and `-gpu=virgl`. On macOS, both active modes require Apple Silicon (`darwin/arm64`), macOS 26 or later, the `hvf` backend, and `gvx-gpu-renderer`. On Windows (`windows/amd64` and `windows/arm64`), only `-gpu=virgl` runs, on the `whpx` backend, and it needs `gvx-gpu-renderer` too. On Windows, `-gpu=venus` and the `systrap` backend fail with a platform error. `--backend=auto` works when it resolves to `whpx`. On Linux (`linux/amd64` and `linux/arm64`), only `-gpu=virgl` runs, on `kvm` with usable `/dev/kvm`. Pass `--backend=kvm` explicitly; `--backend=auto` resolves to `systrap` on Linux and is rejected for GPU, and `-gpu=venus` or any other backend fails with a platform error. The separate `gvx-gpu-renderer` worker is located by `-gpu-renderer` or `GVX_GPU_RENDERER`, and it is the only process that opens the host render node (`/dev/dri/renderD128` by default; see `GVX_GPU_RENDER_NODE`). The Sentry receives no host render-node or device grant. Confirm support with `rungvx version -V`, which prints `extension gpu: modes=venus,virgl`. That line lists the modes of the build, not the modes that the host accepts.

| Rule | Behavior |
| :--- | :--- |
| **Renderer search** | Tries `-gpu-renderer`, `GVX_GPU_RENDERER`, `gvx-gpu-renderer/bin/gvx-gpu-renderer` beside `rungvx`, then `../libexec/gvx-gpu-renderer/bin/gvx-gpu-renderer`. On Windows, the file name of both bundle paths ends with `.exe`. |
| **Missing renderer** | Exits with an error listing searched paths or stderr output. Never falls back silently to software rendering. |
| **Guest drivers** | `venus` requires guest `mesa-vulkan-drivers`; `virgl` requires guest `libgl1-mesa-dri` and `libegl-mesa0`. |
| **Checkpointing** | Refuses `-checkpoint-dir`, `rungvx restore`, and control-socket checkpoints. Other control subcommands stay active. |
| **Memory cap** | Defaults to the smaller of 4 GiB and 25% of host RAM; override with `-gpu-memory-limit`. |
| **Renderer exit** | Returns I/O errors to guest GPU calls without restarting the worker. |
| **Windows worker module** | `ext/workers/gpu-renderer-windows` is its own module, outside `ext/go.work`. Its `replace` line names a fork of `ggfx` carrying the `virgl` decoder until upstreamed. Run its `go` commands with `GOWORK=off`. CI builds, vets, and tests the module on Windows WARP in `ext.yml`. |
| **Windows worker build** | In the module folder, `GOWORK=off go build -trimpath -buildvcs=false -ldflags="-buildid=" -o <dir of rungvx>/gvx-gpu-renderer/bin/gvx-gpu-renderer.exe .` writes the worker where the renderer search finds it. |
| **Windows confinement** | The sandbox starts the worker before the host lockdown, in a Job Object (`ActiveProcessLimit=2`, optional `JOB_OBJECT_LIMIT_JOB_MEMORY`) with a restricted Low-IL token and a protected restrictive process/thread DACL. The worker compiles each shader in a child process at Untrusted IL with its own protected restrictive DACL and nested job. |
| **Windows compiler limits** | The nested job holds one process with 1 GiB of committed memory. One compile try gets 5 s with a 15 s cumulative budget per `SUBMIT`. Timed-out compiles are not retried; unexpected compiler crashes retry once in a new process, and then the device records the failure. |
| **Windows device loss** | The worker ends with exit code 8 when the host removes or resets the GPU device, and the error names `device lost`. The worker never opens a second device. |
| **Windows memory cap** | Enforced by the Windows Job Object (`JOB_OBJECT_LIMIT_JOB_MEMORY`), Go's soft memory limit (`debug.SetMemoryLimit`), and render-node resource accounting. |
| **Linux render node** | The worker opens one host DRM render node, `/dev/dri/renderD128` unless `GVX_GPU_RENDER_NODE` selects another. The client passes that variable through the scrubbed environment and otherwise inherits no host variable. The worker requires a real render node and rejects card nodes. See [component limits](components/gpu-extension.md#3-component-limits) for EGL/GBM admission. The Sentry never opens the node; its Linux grants allow renderer-socket descriptor receive and read-only memfd seal queries. |
| **Linux confinement** | The worker disables core dumps and restricts DRM ioctls to descriptors for the selected render node. It exits if it cannot apply confinement before reading guest requests. See [GPU extension limits](components/gpu-extension.md#3-component-limits). |
| **Linux worker build** | Build the C EGL/GBM VirGL worker with Meson and Ninja on `linux/amd64` or `linux/arm64`. See [`ext/workers/gpu-renderer/README.md`](../ext/workers/gpu-renderer/README.md) for dependencies, the pinned `virglrenderer` fetch, `meson test` verification, and `-gpu-renderer` wiring. |

[GPU Path on Windows](android-guest.md#gpu-path-on-windows) gives the procedure for an Android guest, the limits of the Windows worker, and the measured runs.

[`components/gpu-extension.md`](components/gpu-extension.md) maps the extension to its files.

### 4.16 CPU Profiles (`--cpu-profile`)

A checkpoint stores the CPU features of the guest. `rungvx restore` refuses a host that lacks one of these features. `--cpu-profile` limits the guest to a fixed baseline, so a bundle from a newer CPU restores on an older CPU of the same architecture.

| Profile | Architecture | Guest Features |
| :--- | :--- | :--- |
| `host` | Both | Every feature that the backend supports on the host (default). |
| `portable` | Both | `x86-64-v2` on `amd64` and `armv8.0` on `arm64`. |
| `x86-64-v2` | `amd64` | Intel Westmere (2010) and AMD Bulldozer (2011): x86-64 psABI level 2 (SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B) plus AES, PCLMULQDQ, and RDTSCP. XSAVE and AVX stay hidden. |
| `x86-64-v3` | `amd64` | Intel Haswell (2013) and AMD Zen (2017): `x86-64-v2` plus AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE, XSAVE, and RDRAND. XCR0 reports x87, SSE, and AVX state only. |
| `armv8.0` | `arm64` | The first `arm64` phones (Cortex-A53 and Cortex-A57, 2014): `fp`, `asimd`, `aes`, `pmull`, `sha1`, `sha2`, and `crc32`. |
| `armv8.1` | `arm64` | `armv8.0` plus `atomics` and `asimdrdm`. |
| `armv8.2` | `arm64` | The first Armv8.2 phones (Cortex-A55 and Cortex-A75, 2018): `armv8.1` plus `fphp`, `asimdhp`, `lrcpc`, `dcpop`, and `asimddp`. |

| Rule | Behavior |
| :--- | :--- |
| **Allowlist** | A profile hides every feature outside its baseline. Hidden features include AVX-512, SHA-NI, FSGSBASE, XSAVEOPT, ERMS, the hypervisor bit, and SVE. |
| **Generation features** | A profile keeps the instruction set extensions that the CPUs of its generation share. The psABI levels and the Arm versions leave several of them optional. On `arm64`, the generation is the first phones of the Arm version. |
| **Unsupported hosts** | A host without the generation features does not satisfy the profile. Intel CPUs before Westmere and the Raspberry Pi 4 satisfy no profile. AMD Excavator on Linux lacks `rdrand` (`x86-64-v2` only), and `windows/arm64` `whpx` lacks `asimdrdm` (`armv8.0` or `portable` only). |
| **Host below the profile** | `rungvx run` exits with status `2` and names the absent features. |
| **Other architecture** | `rungvx run` exits with status `2` for an `arm64` profile on `amd64`, and the reverse. |
| **Restore** | `rungvx restore` has no `--cpu-profile` flag. The restored guest keeps the features of its bundle. |
| **SDK** | `gvx.Config.CPUProfile` takes the same names. `gvx.Restore` rejects a profile other than `host`. |

The profile changes what the Sentry reports. It does not disable instructions on the CPU. The Sentry applies the profile to these interfaces:

- The feature list of `/proc/cpuinfo`.
- `AT_HWCAP` and `AT_HWCAP2` in the auxiliary vector.
- The XSAVE `xfeatures` mask and `sigreturn` validation on `amd64`.
- The compatibility check that `rungvx restore` runs against the restore host.

Under `systrap` on `amd64`, the Sentry answers `CPUID` from the profile only when the host supports CPUID faulting; otherwise `CPUID` executes on the host CPU. Under `whpx`, the partition answers `CPUID`. On `arm64`, the backend ID registers answer `MRS` reads.

The bundle also keeps the guest CPU count, and the count cannot change on restore. Without `--cpus`, the guest sees every CPU of the capture host, which sizes runtime thread pools such as Go `GOMAXPROCS`. Set `--cpus` to the CPU count of the smallest restore host.

> [!IMPORTANT]
> Direct `CPUID` or ID-register reads can still report host features that the profile hides. Programs that probe those instructions directly, or execute hidden instructions, can fail after restoring on an older CPU.

```sh
rungvx run --cpu-profile portable --cpus 2 -checkpoint-dir=./ckpt -S ./ckpt.sock alpine:3.20 sh -c "sleep 300"
```

### 4.17 NVIDIA GPU Extension (`-tags ext_nvproxy,nvproxy`)

Build `ext/cmd/rungvx` on Linux with `-tags ext_nvproxy,nvproxy` (or `-tags ext_all,nvproxy`) to include `--gpus`, `--gpu-driver-version`, and `--gpu-caps`. The extension passes host NVIDIA GPUs to the guest through the gVisor nvproxy device proxy. The guest needs the user-space NVIDIA libraries that match the host driver version, from the image or a bind mount. Confirm support with `rungvx version -V`, which prints `extension nvproxy: devices=nvidia`. Builds without `-tags nvproxy` or for other host OSes leave the extension out.

```sh
go -C ext build -tags ext_nvproxy,nvproxy -o rungvx ./cmd/rungvx
rungvx run --gpus all IMAGE nvidia-smi   # IMAGE carries the user-space libraries of the host driver
```

| Rule | Behavior |
| :--- | :--- |
| **Opt-in per run** | Without `--gpus`, the extension probes no driver, opens no device, adds no lockdown grant, and creates no guest device file. `--gpu-driver-version` and `--gpu-caps` without `--gpus` fail. |
| **Devices** | `--gpus all` exposes `/dev/nvidiactl`, `/dev/nvidia-uvm`, and each host `/dev/nvidia<N>`; `profiling` adds `/dev/nvidia-uvm-tools`. |
| **Driver version** | A supported host driver needs no setting. An unsupported one fails and names the closest supported release on the same branch. `--gpu-driver-version` or `GVX_GPU_DRIVER_VERSION` selects a supported version explicitly; nothing is substituted silently, because nvproxy matches the ioctl structures of the driver exactly. |
| **Capabilities** | `--gpu-caps` takes `compute`, `utility`, `graphics`, `video`, `ngx`, `profiling`, `rdma`, or `all`. The default is `compute,utility`. |
| **Host lockdown** | Needs Landlock ABI v5 or later (Linux 6.10) for `IOCTL_DEV`. Under lockdown, `rungvx` refuses `--gpus` on older kernels and with `--allow-bind-attach`. `GVX_GPU_ALLOW_LANDLOCK_V4=1` (or `true`) accepts ABI v4 (Linux 6.7 to 6.9) with a warning: opens stay limited to the device paths and host mounts, and ioctl commands to the nvproxy set, but those commands can also reach device nodes that already exist inside a mounted host directory. The Sentry opens the devices relative to one pinned `/dev` descriptor; seccomp allows the nvproxy ioctls for the selected capabilities only. |
| **Checkpointing** | Refuses `-checkpoint-dir`, `rungvx restore`, and control-socket checkpoints. |

[`components/nvproxy-extension.md`](components/nvproxy-extension.md) maps the extension to its files.

---

## 5. Images, Registries, and Host DNS

Image references obey Docker grammar with an explicit registry host (`.` or `:` or `localhost`) or Docker Hub (`library/` for single-segment names). Repositories must be lowercase, defaulting to tag `latest` or `@sha256:` digests. Registries use HTTPS except loopback (`localhost`, `127.0.0.0/8`, `[::1]`). Credentials resolve from `$DOCKER_CONFIG/config.json` (`credHelpers`, `credsStore`, `auths`) within 30 s and 1 MiB bounds; `rungvx login` verifies credentials before saving.

### 5.1 Pull Policy

| Policy | Resolution Order |
| :--- | :--- |
| `missing` | Use local cache; query the registry only when absent (default). |
| `always` | Query registry first; falls back to cache on unreachable registry or HTTP 401/403/404 for locally loaded images. |
| `never` | Use local cache strictly; fail if absent. |

### 5.2 Host DNS Servers

Hosts lacking `/etc/resolv.conf` (such as Android apps) fail default Go lookups against `[::1]:53`. Pass `--host-dns IP[:PORT]` (repeatable or comma-separated) to `run`, `pull`, `push`, or `save`. Those explicit resolvers configure the guest DNS relay (`10.0.2.3`) and registry pulls without mutating process DNS settings.

```sh
rungvx run --host-dns 1.1.1.1 alpine:3.20 nslookup example.com
```

---

## 6. Storage, System, and Shell Completion Commands

Docker-style noun-verb groups administer local images, named volumes, diagnostics, and completions. Top-level aliases (`images`, `pull`, `push`, `rmi`, `inspect`, `tag`, `save`, `load`, `info`) remain available.

### 6.1 Image Store (`rungvx image`)

The layer cache lives under `%LOCALAPPDATA%\gvx\cache\layers` (Windows), `~/Library/Caches/gvx/layers` (macOS), or `~/.cache/gvx/layers` (Linux). Passing `-keep-blobs` (or `GVX_KEEP_BLOBS=1`) retains compressed blobs under `blobs/sha256/<hex>`.

| Command | Behavior |
| :--- | :--- |
| `rungvx image ls` (`images`) | List cached images (`-a`, `-q`, `--no-trunc`, `--digests`, `--format`). |
| `rungvx image pull` (`pull`) | Download an image (`--platform linux/ARCH`, `-registry-url`, `-keep-blobs`, `--host-dns`). |
| `rungvx image push` (`push`) | Upload a cached image (`IMAGE [TARGET]`) with `HEAD` checks, cross-repo mounts, and auth flags. |
| `rungvx image inspect` (`inspect`) | Print JSON metadata array or evaluate `-f`/`--format`. |
| `rungvx image rm` (`rmi`) | Untag or delete unreferenced layers and kept blobs (`-f` for multi-tagged IDs). |
| `rungvx image tag` (`tag`) | Add a second reference to a cached image. |
| `rungvx image append IMAGE LAYER NEW_IMAGE` | Create an image from a cached image and one more layer. `LAYER` is a tar archive or a folder (`-keep-blobs` supported). |
| `rungvx image save` (`save`) | Write an OCI and `docker save` tar archive (offline when `-keep-blobs` retained all layers). |
| `rungvx image load` (`load`) | Import images for the target architecture from a tar archive (`-keep-blobs` supported). |
| `rungvx image prune [-a] [-f]` | Remove dangling (or all `-a`) images and orphan layers; report reclaimed bytes. |

For `rungvx image append`, pass a regular tar file (plain, gzip or zstd) or a folder as `LAYER`. Keep the folder and the layer cache separate. Neither may contain the other, even through a path alias. The command stores symlinks inside the folder as links.

| `LAYER` | Owner and mode in the new image |
| :--- | :--- |
| Folder: new files and new folders | Root owns them. Each one keeps its permission bits and its sticky bit, but not its setuid and setgid bits. On Windows, the mode is `0755`. |
| Folder: folders that `IMAGE` also has | Each one keeps the owner, the mode, and the time from `IMAGE`. The command refuses a folder in place of a link or a file of `IMAGE`. |
| Tar archive: each entry | It has the owner and the mode of the archive. A folder without an own entry belongs to root with the mode `0755`, also when `IMAGE` has that folder. |

`rungvx save` and `rungvx push` need the original blobs of all layers of the new image. Use `-keep-blobs` for the pull of `IMAGE` and for `rungvx image append`.

### 6.2 Named Volumes (`rungvx volume`)

`rungvx volume` inspects `ext4lite` host file locks (`ProbeVolumeLock`) and refuses to compact or delete any mounted volume.

On every host, named volumes live outside the layer cache directory so cache cleanups and backup exclusions do not delete persistent data. macOS deletes the content of `~/Library/Caches` when the disk runs low. `rungvx system info` prints the active directory as `Volume Dir`.

| Source | Volume directory |
| :--- | :--- |
| `-volume-dir DIR` (`Config.VolumeDir`) | The given directory. It takes precedence over `-cache-dir` and `GVX_VOLUME_DIR`. |
| `-cache-dir DIR` (`Config.OCICacheDir`) | `DIR/volumes`. It takes precedence over `GVX_VOLUME_DIR`. |
| `GVX_VOLUME_DIR` | The given directory when neither `-volume-dir` nor `-cache-dir` is set. |
| Default on macOS | `~/Library/Application Support/gvx/volumes`. |
| Default on Linux and Android | `$XDG_DATA_HOME/gvx/volumes`, or `~/.local/share/gvx/volumes` when `XDG_DATA_HOME` is unset or relative. |
| Default on Windows | `%LOCALAPPDATA%\gvx\volumes`. It stays outside `%LOCALAPPDATA%\gvx\cache` and out of `%APPDATA%` roaming profiles. |

Earlier releases kept the default volume directory beside the layer cache (such as `~/Library/Caches/gvx/volumes` or `%LOCALAPPDATA%\gvx\cache\volumes`). The first command using the default directory renames it to the new location. It then leaves a symbolic link on Unix or an NTFS directory junction on Windows at the earlier path. When the rename fails, `gvx` keeps the volumes at the earlier location.

| Command | Behavior |
| :--- | :--- |
| `rungvx volume create [-d ext4lite\|hostfs] [NAME]` | Format an `ext4lite` volume (default) or `hostfs` directory (random 64-hex name if omitted). |
| `rungvx volume ls [-q] [--format SPEC]` | List local volumes sorted by name. |
| `rungvx volume inspect [-f SPEC] NAME...` | Print volume metadata (`SizeBytes`, `AllocatedBytes`, `InUse`, `LockMode`, etc.). |
| `rungvx volume compact NAME...` | Replay pending journals, punch freed blocks, and shrink tail groups on unlocked `ext4lite` volumes. |
| `rungvx volume rm [-f] NAME...` | Delete unlocked volumes (`-f` ignores missing names; mounted volumes still fail). |
| `rungvx volume prune [-f]` | Remove all unlocked local volumes and print reclaimed bytes. |

### 6.3 System Diagnostics (`rungvx system`) and Templates

These commands probe host backends, inspect storage usage, reclaim unused data, and format JSON or Go template output.

| Command or Format | Behavior |
| :--- | :--- |
| `rungvx system info` (`info`) | Probe `whpx`, `hvf`, and `systrap`, report lockdown profile, and list cache/volume counts. |
| `rungvx system df [-v] [--format SPEC]` | Report total, active, and reclaimable space for images and volumes (`-v` adds detail tables). |
| `rungvx system prune [-a] [--volumes] [-f]` | Prune unused images and optionally unlocked volumes. |
| `--format json` / `'{{.Field}}'` / `'table ...'` | Emit NDJSON or evaluate Go `text/template` with `json`, `lower`, `upper`, `join`, `split`, `truncate`. |

### 6.4 Shell Completion

Activate shell completions with one of the commands below.

| Shell | Activation Command |
| :--- | :--- |
| Bash | `source <(rungvx completion bash)` |
| Zsh | `source <(rungvx completion zsh)` (after `compinit`) |
| Fish | `rungvx completion fish \| source` |
| PowerShell | `rungvx completion powershell \| Out-String \| Invoke-Expression` |

---

## 7. Summary of Differences from Docker

| Docker Feature | `rungvx` Behavior |
| :--- | :--- |
| `-d`, `ps`, `logs`, `rm`, `restart` | Unavailable (no daemon); live commands require `-S`/`--control-socket` or `--control`. |
| `docker build`, `compose`, `network` | Unavailable directly; run `docker:dind` inside `gvx` (see [`recipes/docker-engine.md`](recipes/docker-engine.md)). |
| Image `VOLUME`, `HEALTHCHECK`, `STOPSIGNAL`, labels | Ignored. |
| `--network host` | Refused; the guest owns its network stack, so guest `localhost` is the guest loopback. Publish guest TCP listeners on the same host port with `--auto-publish`, or use `-p` for UDP and fixed ports. Reach host loopback services at `host.docker.internal` (`10.0.2.2`, NAT mode); `-net=nat,isolate-lan` blocks it. |
| `--network container:NAME` | Refused; each guest owns its network stack, so two guests cannot share one. |
| `-p HOST-RANGE:PORT` | Refused; port ranges must share equal length. |
| `--privileged` | On by default; privileges remain strictly inside the sandbox. |
| Docker manifest schema 1 | Rejected with an error. |
| Cgroup v1 | Unavailable; `/sys/fs/cgroup` mounts `cgroup2`. |
| Foreign guest architecture | Unsupported; guest architecture must match host CPU. |
| Root filesystem writes | Ephemeral unless `-rootfs-volume` is supplied. |

---

## 8. Compact Command Examples

Copy and run these examples to exercise user mapping, port publishing, persistent volumes, and image archives.

```sh
# Run as UID 1000 with an environment variable and read-only bind mount
rungvx run -u 1000 -e MODE=test -v "$PWD":/src:ro -w /src alpine:3.20 sh -c 'ls; id'

# Publish all EXPOSE ports to ephemeral host loopback ports
rungvx run -P nginx:alpine

# Create an ext4lite volume, run with memory limit, and inspect disk usage
rungvx volume create appdata
rungvx run -m512m -v appdata:/var/lib/app alpine:3.20 sh -c "date > /var/lib/app/stamp"
rungvx run -rootfs-volume rootstate alpine:3.20 sh -c "echo saved > /etc/custom"
rungvx system df -v

# Export and re-import an image archive
rungvx save -o alpine.tar alpine:3.20
rungvx load -i alpine.tar

# Put the files of a folder above an image, without a Dockerfile
rungvx image append alpine:3.20 ./rootfs my/alpine:tools
rungvx run my/alpine:tools sh
```

---

## 9. `rungvx license`

`rungvx license [-list]` prints the embedded notice file (`pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt`) covering `gvx`, upstream gVisor, Go, and third-party modules. Passing `-list` prints one summary line per module with version and SPDX identifier. Regenerate notices with `go run ./tools/licenses -o pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt` and verify both files with `go run ./tools/licenses -check`.

---

## 10. `rungvx version`

`rungvx version` (`--version`) prints the module version, Git commit SHA, Go toolchain, and architecture baseline (`GOAMD64` or `GOARM64`). It also prints nginx-style `build options:` (`cgo`, tags, and compiled extensions). Pass `-V` (`rungvx version -V` or `rungvx -V`) to append compiler, build mode, `trimpath`, `SPIVersion`, and per-extension summaries. Include the full `rungvx version -V` output in every bug or security report.

---

## 11. Nested Execution

Running `rungvx` inside an outer sandbox exercises `ptrace`, `seccomp`, shared memory, futexes, and architecture signal frames provided by the outer kernel.

> [!IMPORTANT]
> Place a statically linked Linux `rungvx` binary inside the outer guest (`CGO_ENABLED=0 go build -o rungvx-static ./cmd/rungvx`). Minimal container images lack the host dynamic linker required by cgo binaries.

### 11.1 `rungvx` Inside `rungvx`

An inner `rungvx --backend=systrap` runs inside an outer `rungvx` on Linux `systrap` (`amd64` and `arm64`, including KVM-less cloud VMs) or macOS `hvf` (slower). The inner sandbox prints one warning (`seccomp user-space notification mechanism isn't supported`) and falls back to its futex wake loop.

1. Compile a static Linux binary: `CGO_ENABLED=0 go build -o rungvx-static ./cmd/rungvx`.
2. Build the smoke ELF binary: `go run ./internal/testelf/cmd/mkelf -o smoke`.
3. Run nested execution: `rungvx run --backend=systrap -v "$PWD/smoke:/smoke:ro" -bin ./rungvx-static -- run --backend=systrap -bin /smoke`.
4. Confirm the output prints `gvx-smoke-ok`.

### 11.2 `rungvx` Inside Docker with Upstream `runsc`

Under upstream `runsc` (`release-20261102.0` through `release-20261207.4`, `--platform=kvm` and `--platform=systrap`), `linux/amd64` nested runs succeed with `--backend=systrap`. Pass `--allow-bind-attach` when inner `-v` bind mounts run inside an outer Sentry without Landlock, or `-lockdown=false` to relax host lockdown. Inner `amd64` `systrap` disables `usertrap` patching before the first guest switch when host-sealed pages overlap `[0x60000, 0x70000)` or pre-lockdown `uname(2)` detects gVisor. It unpatches restored bare-metal checkpoint sites through Sentry internal mappings, skips host-sealed pages during runtime `Unmap`, and rejects overlapping sub-block mappings with `EPERM`. On `linux/arm64`, upstream `runsc` omits `fpsimd_context` from signal frames, causing stub exit code `137`.

### 11.3 Nested Limits

On `amd64`, inner stubs inherit an outer `systrap` Sentry's 5-page sealed `[usertrap]` table at a random offset in `[0x60000, 0x70000)`. Outer `kvm` Sentries leave that range unsealed, yet can still lose the trampoline `GS` base on patched syscall entry. Inner `amd64` `rungvx` disables `usertrap` patching for both host-sealed ranges and detected gVisor kernels, dispatching syscalls through `SIGSYS`. This preserves `vsyscall` emulation and bare-metal-to-nested checkpoint restore; `GVX_DEBUG_LOG=1` logs a one-time notice, and `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING` overrides host detection. Hardware hypervisor backends remain unavailable inside an outer guest, and inner bind mounts (`-v`) without Landlock require `--allow-bind-attach` (or `-lockdown=false`).

---

## 12. Android Operation

On `android/arm64`, `--backend=auto` selects `systrap` (unprivileged Android apps also lack `/dev/kvm`). Android launches `librungvx.so` via `dev.gfire.gvx.Gvx` with app-private `HOME`/`TMPDIR` and active `--host-dns` resolvers; see [`components/android.md`](components/android.md) for packaging and kernel adaptations.

Because Android SELinux denies `linkat` hard links on app-data files (`EACCES`), use `ext4lite` volumes for workloads needing hard links. Android 12+ also terminates child processes when system-wide app children exceed 32 (`the execution engine stopped the guest`) and throttles CPU-heavy background children.

| Android Version | Disable 32-Process Ceiling | Disable Background CPU Limit |
| :--- | :--- | :--- |
| 12 | `adb shell device_config put activity_manager max_phantom_processes 2147483647` | None |
| 12L and 13 | `adb shell settings put global settings_enable_monitor_phantom_procs false` | Same setting |
| 14 and later | Developer Options: "Disable child process restrictions" | Same setting |

1. Launch `librungvx.so` from an Android foreground service (as `android/sample` does).
2. Keep concurrent guest processes below 10 under default system limits.
3. Disable child-process restrictions using the table above when builds require higher concurrency.
