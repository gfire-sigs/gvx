# Embeddable SDK and Sandbox Orchestration: `pkg/gvx`

This specification describes `pkg/gvx`, the Go SDK that turns one `Config` into a running sandbox. `gvx.New`, `gvx.Restore`, `Sandbox.Run`, and `Sandbox.Close` own the order in which every other subsystem opens, starts, and releases its host resources.

---

## 1. Purpose and Scope

`rungvx` and Go embedders need one call that resolves an image, opens every host handle, builds a Sentry kernel, and confines the process. `pkg/gvx` runs that sequence and holds the resulting `Sandbox` value.

Each `Sandbox` coordinates six resource groups: execution platform, EROFS layers, mounts and volumes, network stack, control socket, and checkpoint files. [`architecture.md`](../architecture.md#315-sandbox-lifecycle) states the ordering contract; this specification maps it to source files.

The sections below cover fresh sandbox startup, embedder duties, the restore path, lock order, and the file map.

---

## 2. Design and Invariants

The lifecycle has three phases: open every host handle, execute the guest, and release the handles in dependency order. The subsections below trace one sandbox through these phases and identify the owning file for each step.

### 2.1 Lifecycle of a Fresh Sandbox: `New`

`gvx.New` and `Sandbox.Run` split the lifecycle into two phases. `New` returns when every host handle exists and the host process is locked down. `Run` then builds the kernel and executes the guest.

> [!IMPORTANT]
> Open every host resource inside `New`, before `hostlockdown.Apply()` runs. The lockdown is process-wide and irreversible, so any later resource open fails with a lockdown error.

`New` in `pkg/gvx/sandbox.go` performs these steps in order. From step 2 onward, any failure invokes `Sandbox.Close` through a shared `cleanup` helper.

1. `Config.normalize` validates the configuration. When an extension implements `gvx.HelperSpawnExtension` and reports `NeedsHelperSpawn`, `New` reserves exclusive process lockdown ownership before any other host setup (`pkg/gvx/lockdown_ownership.go`). A competing sandbox's `applyHostLockdown` gets `ErrLockdownActive` immediately instead of waiting. Helper reservations and helper spawns also reject with `ErrLockdownActive` while an apply or another reservation is in progress. The owner keeps the reservation until its apply succeeds or `Close` completes extension and helper teardown. `applyHostMemoryDefaults` then reads the host RAM (`pkg/gvx/config.go`, `pkg/gvx/hostmem.go`).
2. `captureHostIdentity` reads the host user and groups when `Config.HostIdentity` or a `perms=host` mount requires them (`pkg/gvx/identity.go`).
3. `hostcerts.Collect` collects the host certificates when `Config.HostCACerts` is set (`pkg/gvx/sandbox.go`, `pkg/gvx/hostcerts`).
4. `openPlatform` opens the execution backend (`pkg/gvx/sandbox.go`).
5. `guestFeatureSet` reads platform CPU features, `restrictToCPUProfile` limits them to `Config.CPUProfile`, and `newBootClocks` primes guest clocks (`pkg/gvx/kernel_runner.go`, `pkg/gvx/cpu_profile.go`).
6. `openExtensions` validates and binds each entry in `Config.Extensions` (`pkg/gvx/extension_runner.go`). Under active lockdown or another owner reservation, a helper-dependent extension is rejected with `ErrLockdownActive` before `OpenPreLockdown` runs.
7. `initOCILayers` compiles the image layers and opens one read-only handle per layer (`pkg/gvx/image.go`).
8. `openMounts` opens each mount's `hostfs` workspace or `ext4lite` image (`pkg/gvx/mounts.go`).
9. `initNetstack` builds the Netstack and binds every host socket (`pkg/gvx/netstack.go`, `pkg/gvx/boot_net.go`).
10. `createKernelMemoryFile` allocates the backing memory, and `attachChunkMemory` routes file chunks into it (`pkg/gvx/kernel_runner.go`, `pkg/gvx/chunkmemory.go`).
11. `openCheckpointBundleFiles` runs when `Config.CheckpointDir` is set (`pkg/gvx/checkpoint.go`).
12. `applyHostLockdown` runs `hostlockdown.Apply` (splicing deferred KVM `SYS_MMAP` traps on Linux), and `SetThreadInit` binds platform threads (`pkg/gvx/syscallfilter_linux.go`, `pkg/gvx/syscallfilter_other.go`, `pkg/hostlockdown`).

### 2.2 Lifecycle of a Fresh Sandbox: `Run`

`Sandbox.Run` in `pkg/gvx/sandbox.go` consumes the sandbox once and returns the guest's Linux exit code. It delegates execution to `runWithKernel` in `pkg/gvx/kernel_runner.go`.

1. `portForwarder.Start` accepts the published host ports.
2. `runWithKernel` takes the memory file; a second `Run` returns `errRunConsumed`.
3. `initFreshKernel` prepares the VDSO, the timekeeper, and the root network namespace (`pkg/gvx/kernel_runner.go`).
4. The same function calls `kernel.Kernel.Init` and `registerKernelVFS` to start the kernel and to register each filesystem type (`pkg/gvx/boot_vfs.go`).
5. `buildKernelRootMountNamespace` mounts the guest root below a read-only tmpfs root (`pkg/gvx/boot_vfs.go`).
6. `setupKernelSubmountsAndFiles` mounts `/proc`, `/sys`, `/dev`, and every configured mount (`pkg/gvx/boot_vfs.go`).
7. `startBootUnixForwards` binds the boot-time guest Unix sockets (`pkg/gvx/unix_forward.go`).
8. `createInitialGuestProcess` resolves the executable, the user, stdio, `/dev/console`, and limits, then calls `kernel.Kernel.CreateProcess` (`pkg/gvx/kernel_runner.go`, `pkg/gvx/boot_vfs.go`, `pkg/gvx/identity.go`, `pkg/gvx/user.go`, `pkg/gvx/boot_stdio.go`, `pkg/gvx/console.go`).
9. `executeActiveKernel` starts the kernel, the watchdog, and the memory guard (`pkg/gvx/kernel_runner.go`, `pkg/gvx/resources.go`). It waits for the guest and then collects the exit status.

On Windows, step 9 also starts `startImagePageRelease` (`pkg/gvx/image_pages_windows.go`). The Sentry maps each EROFS layer, and Windows counts every page that the guest read as memory of the process. The loop looks at these pages once in each `memory.image.release_interval` and removes them from the working set. The pages stay in the Windows file cache as available memory. A later read needs no disk access until another program uses that memory.

A page that comes back costs a `whpx` guest a page fault of about 14 us. After the first release, the loop waits at least 100 times the cost of the pages that the next release removes. A guest that uses its image all the time then loses at most 1% of its time. One look at the pages takes about 50 ms of processor time for each GiB of image. The loop does nothing below 16 MiB, and it skips a round while a checkpoint holds `ckptMu`. On `systrap`, the pages that the guest maps also belong to the stub process, and the loop does not remove them there.

### 2.3 Teardown Order: `Close`

`Sandbox.Close` in `pkg/gvx/sandbox.go` releases the resource groups below in dependency order. The platform closes before the memory files and the mounts, because a live platform still references their pages.

1. The checkpoint files, the control server, the `rpcfs` mounts, the Unix forwards, and the control listeners.
2. The NAT policy, the bandwidth shaper, the port forwarder, any extra packet-link NICs, and the NAT forwarder.
3. The WireGuard endpoint, the packet link, and the Netstack.
4. The execution platform. If closing the platform fails, `Close` flushes dirty `hostfs` metadata and joins extension helpers. It releases any process lockdown reservation, retains memory and mounts, and returns the error.
5. The shared-memory importer, the extension helpers, the workspaces, the volumes, and the EROFS layer handles.
6. The image, the kernel memory files, and the debug log sink.

A sandbox with bound extensions uses `closeWithExtensions` in `pkg/gvx/extension_runner.go` instead. [`extensions-plan.md`](../extensions-plan.md#41-seam-1-lifecycle-process-wide-lockdown-and-deterministic-teardown) specifies its three teardown outcomes. A helper-dependent owner releases its lockdown reservation only after the full extension and helper teardown completes and its joined resources are inert; a retryable outcome that retains resources keeps the reservation for the retry. Failed extension startup can leave helpers without bound extensions and take the legacy `Close` path. That path still joins those helpers and releases the reservation when platform teardown fails.

### 2.4 Duties of the Embedder

The SDK leaves four tasks to its caller. `rungvx run` performs all of them in `pkg/rungvx/run.go`.

- **Call `Close`**: Call `Sandbox.Close` after `Run` returns. `New` and `Restore` call `Close` themselves when they fail.
- **Serve the control socket**: `Run` never serves `Config.ControlListener`. Start `ServeControl` in a goroutine and call `ShutdownControl` at exit; see [`control-protocol.md`](../control-protocol.md).
- **Pass owned listeners**: `New` and `Restore` take ownership of `Config.ControlListener`, `Config.CheckpointListener`, `Config.LinkConn`, and every `Config.ExtraLinks[i].Conn` on every call.
- **Run once**: `Run` executes once per `Sandbox`, and `Wait` is an alias for `Run`.

### 2.5 Restore Path

`gvx.Restore` in `pkg/gvx/restore.go` mirrors the `New` sequence in [Section 2.1](#21-lifecycle-of-a-fresh-sandbox-new), with the following differences:

1. **Configuration**: `Restore` rejects a `Config` with extensions, an ephemeral mount, or a `CPUProfile` other than `host` before any handle opens. Restores inherit the saved guest's CPU features from the bundle.
2. **Manifest**: `Restore` reads and validates `manifest.json` next. When `Config.NetworkMode` or `Config.Architecture` is empty, `Restore` inherits the manifest value. `restorePlatform` derives the platform, and `inheritRestoreMountLimits` derives the mount limits.
3. **Checkpoint bundle**: `Restore` opens `state.img`, `pages.meta`, and `pages.img` read-only before lockdown. It loads the pages and kernel state after lockdown.
4. **Image**: When `Config` specifies no layer tar, image, ELF bytes, or binary path (`hasLayerSource` is false), `openManifestLayers` opens the manifest's layers. Otherwise, `Restore` calls `initOCILayers` as in `New`.
5. **Mounts and network**: `openMountsForRestore` and `openServeMountsForRestore` reopen the saved mounts. `validateCheckpointManifest` compares them with the manifest. `initNetstackForRestore` rebuilds the Netstack in place of `initNetstack`.
6. **Memory**: `createKernelMemoryFile` receives `restoreFileLimit`, equal to twice the larger of the effective and saved memory limits plus 2 GiB.

`Run` then calls `runRestoredKernel` in `pkg/gvx/kernel_runner.go` instead of `runWithKernel`. [`architecture.md` Section 3.13](../architecture.md#313-pre-lockdown-checkpoint-and-restore) lists the bundle files and their bounds.

### 2.6 Lock Order and Failure Diagnostics

The `Sandbox` struct comment in `pkg/gvx/sandbox.go` defines the lock order: `opMu`, then `mountOpMu` or `ckptMu`, then `resourceMu`, then `mu`, then `execMu` or `rpcMountsMu`. Per-sandbox state stays in `Sandbox`; [`architecture.md`](../architecture.md#312-state-shared-across-sandboxes-in-one-process) lists the intentional process-wide state.

Three helpers turn a startup failure into a remedy. `platformFailureHint` and `linuxSystrapFailureHint` in `pkg/gvx/sandbox.go` explain a missing hypervisor or a denied `systrap` start. `nonPIEHintForGuestFile` in `pkg/gvx/nonpie.go` explains why a non-PIE `ET_EXEC` binary links below `systrap`'s minimum guest address and recommends a hardware engine when available.

---

## 3. Component Limits

Consult [`../compatibility.md`](../compatibility.md) for host-wide limits; the invariants below apply specifically to `pkg/gvx`:

- **Irreversible lockdown**: `hostlockdown.Apply` runs once per process. A later `New` or `Restore` in the same process fails when it needs a resource that the active lockdown denies. While a sandbox has a helper-dependent extension, it reserves process lockdown ownership and a competing sandbox applying lockdown fails immediately with `ErrLockdownActive`. Raw `hostlockdown.Apply` calls outside `pkg/gvx` bypass this reservation and are outside the supported boundary.
- **One-shot execution**: A `Sandbox` runs one guest. Start a new `Sandbox` to run the image again.
- **Save barriers**: Host terminal input and stdin reads park during a checkpoint save. `QuiesceForSave` and `ResumeAfterSave` in `pkg/gvx/boot_stdio.go` and `pkg/gvx/stdin_pump.go` pause host input reads until the save completes.
- **Guest TCP drain**: A checkpoint closes the guest end of every open `net.dial` tunnel and published TCP connection before the save. `GuestTCPDialer.Drain` in `pkg/netbackend/guest_tcp_dialer.go` then waits until no relay of these connections has a call in flight on the guest Netstack. The state encoder cannot save the channel waiter of such a call. When a Go caller's context ends first, such as at a deadline, `Checkpoint` fails with `ErrCheckpointNATTunnelActive` and restores the guest's prior pause state. A control checkpoint request carries no timeout, so only a client cancel or a control server stop ends its drain early.
- **Published UDP sessions**: The drain skips published UDP ports. A checkpoint fails with `ErrCheckpointPublishedUDPActive` while a session is open, and restores the prior pause state of the guest. The session ends after `net.udp.idle_timeout` passes without a datagram. `TestCheckpointFailsWithIdlePublishedUDPSession` in `pkg/gvx/portforward_test.go` records this limit.

---

## 4. Implementation Map

This table maps each file in `pkg/gvx` to its role.

| Files in `pkg/gvx/` | Role |
| :--- | :--- |
| `sandbox.go` | `Sandbox`, `New`, `openPlatform` and its `auto` selection, failure hints, `Run`, `Wait`, `Close`, security posture, published ports. |
| `kernel_runner.go` | Log and strace setup, kernel memory file, `runWithKernel`, `initFreshKernel`, initial guest process, `executeActiveKernel`, `runRestoredKernel`. |
| `config.go` | `Config` and its normalization, `PlatformType`, `NetworkMode`, the parsers for port and Unix forwards. |
| `command.go` | Guest `argv` from image `Entrypoint` and `Cmd`, environment merge, default `PATH`, `HOME`, and `HOSTNAME`. |
| `resources.go` | `ParseMemory`, `ParseCPUs`, `guestCPUs`, and `memoryGuard`, which polls guest memory use and kills the guest above the limit. |
| `image_pages_windows.go`, `image_pages_other.go` | `startImagePageRelease`, which removes the EROFS layer pages from the Windows working set, and its empty form for other hosts. |
| `hostmem.go`, `hostmem_darwin.go`, `hostmem_linux.go`, `hostmem_windows.go`, `hugepages.go` | Host RAM size, reported memory total, effective memory limit, restore file limit, and Linux transparent huge page policy. |
| `boot_vfs.go` | Filesystem registration, the root mount namespace of the kernel, guest root overlay, `/proc`, `/sys`, `/dev`, and configured mounts. |
| `boot_net.go` | Root network namespace, default `/etc` files, NAT and WireGuard stacks, port forwarder pre-binding, and `--auto-publish`. |
| `state_bridge.go` | Declarations of `ttyState`, `stdinPump`, `stdioDevice`, `stdioFD`, `guestNetnsCreator`, and `memoryFileChunks` with restore hooks. Context keys carry restore stdio, its collector, and the network-namespace hook. |
| `boot_stdio.go` | `ttyState` methods: input translation, terminal ioctls, window size, kernel stdio setup, and checkpoint save barriers. Also defines `stdioFD` methods for guest standard-stream reads, writes, and ioctls. |
| `console.go` | Registers the `/dev/console` (`5:1`) character device and creates its `/dev` nodes without following symlinks. A sandbox with `Config.AndroidDevices` and without a terminal gets no console. |
| `stdio_device.go` | Guest stdio device `Open`, creating file descriptions for standard streams. |
| `stdin_pump.go` | `stdinPump` methods: host reads backing guest stdin and checkpoint save barriers. |
| `tty_export.go`, `tty_darwin.go`, `tty_linux.go`, `tty_windows.go` | Host terminal detection, size, raw mode, and resize events. |
| `identity.go`, `user.go`, `guestfile.go` | Hostname and `/etc/hosts`, guest user resolution from `/etc/passwd` and `/etc/group`, guest file reader, and `captureHostIdentity` for `Config.HostIdentity` and `perms=host` mounts. |
| `reboot.go`, `keyctl.go` | Syscall table entries for `reboot(2)` and `keyctl(2)`. |
| `elfheader.go`, `nonpie.go` | ELF64 header parsing for `-bin`, lowest load address, and the non-PIE failure hint. |
| `image.go`, `image_pull.go` | Layer cache constructors, `initOCILayers`, `ResolveImage`, pull policy, and registry resolution order. |
| `image_volumes.go` | Anonymous `tmpfs` volumes for OCI `Config.Volumes` paths and their copy budget. |
| `erofs_restore.go` | `EROFSLayerMount` and EROFS layer restore descriptor maps. |
| `hostcacerts.go` | Installs the collected host root certificates into the guest upper layer. |
| `mounts.go` | `Mount` kinds and options, `ParseVolume`, `ParseMount`, `ParseTmpfs`, `openMounts` with its restore variant, `closeMounts`. |
| `volumes.go`, `volumes_unix.go`, `volumes_windows.go`, `volumes_other.go` | `VolumeStore`: create, list, inspect, compact, remove, prune, and disk usage of named volumes. |
| `volume_dir.go`, `volume_dir_link_other.go`, `volume_dir_link_windows.go` | Volume directory precedence and migration from earlier-release directories. |
| `ephemeral_volume.go`, `ephemeral_volume_unix.go`, `ephemeral_volume_darwin.go`, `ephemeral_volume_linux.go`, `ephemeral_volume_windows.go` | Ephemeral `ext4lite` scratch images: root directory, staging files, and per-host file creation. |
| `chunkmemory.go` | Backs `hostfs` and `ext4lite` file chunks with the kernel memory file. |
| `netstack.go` | `stackOptions`, `initNetstack` (and restore variant), and WireGuard peer-port parsing. |
| `nat_policy.go` | `NATPolicyConfig` parsing and `net.policy_get` / `net.policy_set` handlers. |
| `unix_forward.go` | Guest Unix socket adapters, `dialGuestUnix`, boot-time forwards, and save-time drain. |
| `rpcfs_local.go` | Restore `ServeMount` for `rungvx mount serve`, and local `rpcfs` client over a pre-opened `hostfs.Workspace`. |
| `platform_systrap_linux.go`, `platform_systrap_native.go`, `platform_systrap_other.go` | `openSystrap` and `probeStub` for each host OS. |
| `platform_kvm_linux.go`, `platform_kvm_other.go` | `openKVM` (deferred `SYS_MMAP` mode and unconfined full-mapping upgrade), `probeKVMInfo`, and stubs for other hosts. |
| `cpu_profile.go` | `CPUProfile`, `ParseCPUProfile`, and `restrictToCPUProfile`, limiting CPU features reported to the guest. |
| `syscallfilter_linux.go`, `syscallfilter_other.go` | `applyHostLockdown`, Linux `seccomp` program for Sentry with deferred `SYS_MMAP` trap handoff for KVM, and non-Linux lockdown dispatch. |
| `seccomp_enforce_linux.go`, `seccomp_log_linux.go`, `cgo_linux.go`, `nocgo_linux.go` | Build constants: `seccompLogOnly` behind the `gvx_seccomp_log` tag and `cgoBuild` for the C runtime. |
| `lockdown_bridge_other.go`, `lockdown_bridge_windows.go` | Post-lockdown file broker and thread binder. |
| `stub_probe.go` | `ProbeStub`, which starts one `systrap` stub for `rungvx stub`. |
| `enginefault.go`, `enginefault_android.go`, `enginefault_other.go` | `ErrEngineFault` and the Android note that explains a killed stub. |
| `control_server.go`, `control_ops.go` | `ServeControl`, `ShutdownControl`, capability list, event hub, and the ping, inspect, stats, process, event, and log handlers. |
| `control_exec.go`, `control_fs.go`, `control_lifecycle.go`, `control_mount.go`, `control_net.go` | Control RPC handlers by group: `exec`, filesystem, lifecycle, mounts, and networking. |
| `extension.go`, `extension_runner.go` | Extension SPI types, validation, `openExtensions`, `attachKernelExtensions`, and `closeWithExtensions`. |
| `lockdown_ownership.go` | Process lockdown ownership reservation for helper-dependent extensions, immediate `ErrLockdownActive` admission, and helper-spawn admission. |
| `helper_proc_unix.go`, `helper_proc_windows.go` | `HelperProcess` for pre-lockdown extension host workers. |
| `checkpoint.go`, `checkpoint_bundle_file.go`, `chunkfile.go` | `CheckpointOptions`, `CheckpointManifest` (versions 1 to 3), bundle file handles, chunked in-memory stream buffers, `Checkpoint`, and `CheckpointStream`. |
| `restore.go` | `Restore`, manifest reading and validation, and restore platform selection. |
| `system_info.go` | `ProbeSystemInfo`, the probe behind `rungvx system info`. |
| `gvx_state_autogen.go` | Generated `pkg/state` methods for savable `gvx` types; regenerate with `./scripts/gostateify.sh`. |
| `control/`, `hostcerts/`, `shm/`, `tuning/`, `exttest/` | Subpackage specifications: `control` ([`control-protocol.md`](../control-protocol.md)), `hostcerts` ([`components/oci.md`](oci.md)), `shm` ([`extensions-plan.md` Section 4.2](../extensions-plan.md#42-seam-2-zero-copy-shared-memory-importer-pkggvxshm)), `tuning` ([`tunables.md`](../tunables.md)), and `exttest` ([`architecture.md` Section 2.1](../architecture.md#21-layered-subsystem-map-and-import-directionality)). |
| Tests | `pkg/gvx/*_test.go`, `e2e/sandbox_e2e_test.go`, `e2e/checkpoint_e2e_test.go`, `e2e/control_e2e_test.go`. |
