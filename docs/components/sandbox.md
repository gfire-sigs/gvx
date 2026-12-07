# Embeddable SDK and Sandbox Orchestration: `pkg/gvx`

This specification describes `pkg/gvx`, the Go SDK that turns one `Config` into a running sandbox. `gvx.New`, `gvx.Restore`, `Sandbox.Run`, and `Sandbox.Close` own the order in which every other subsystem opens, starts, and releases its host resources.

---

## 1. Purpose and Scope

`rungvx` and Go embedders need one call that resolves an image, opens every host handle, builds a Sentry kernel, and confines the process. `pkg/gvx` runs that sequence and holds the resulting `Sandbox` value.

One `Sandbox` coordinates six resource groups. They are the execution platform, the EROFS layers, the mounts and volumes, the network stack, the control socket, and the checkpoint files. [`architecture.md`](../architecture.md#315-sandbox-lifecycle) states the ordering contract between the groups. This specification maps that contract to files.

The sections below define the lifecycle of a fresh sandbox, the duties of the embedder, the restore path, the lock order, and the file map.

---

## 2. Design and Invariants

The lifecycle has three phases: open every host handle, execute the guest, and release the handles in dependency order. The subsections below follow one sandbox through the phases and name the file of each step.

### 2.1 Lifecycle of a Fresh Sandbox: `New`

`gvx.New` and `Sandbox.Run` split the lifecycle into two phases. `New` returns when every host handle exists and the host process is locked down. `Run` then builds the kernel and executes the guest.

> [!IMPORTANT]
> Open every host resource inside `New`, before `hostlockdown.Apply()` runs. The lockdown is process-wide and irreversible, so a resource that opens later fails with a lockdown error.

`New` in `pkg/gvx/sandbox.go` performs these steps in order. From step 2 on, each failed step calls `Sandbox.Close` through one `cleanup` function.

1. `Config.normalize` validates the configuration, and `applyHostMemoryDefaults` reads the host RAM (`pkg/gvx/config.go`, `pkg/gvx/hostmem.go`).
2. `captureHostIdentity` reads the host user and groups when `Config.HostIdentity` or a `perms=host` mount needs them (`pkg/gvx/identity.go`).
3. `hostcerts.Collect` collects the host certificates when `Config.HostCACerts` is set (`pkg/gvx/sandbox.go`, `pkg/gvx/hostcerts`).
4. `openPlatform` opens the execution backend (`pkg/gvx/sandbox.go`).
5. `guestFeatureSet` reads the CPU features of the platform, `restrictToCPUProfile` limits them to `Config.CPUProfile`, and `newBootClocks` primes the guest clocks (`pkg/gvx/kernel_runner.go`, `pkg/gvx/cpu_profile.go`).
6. `openExtensions` validates and binds each entry of `Config.Extensions` (`pkg/gvx/extension_runner.go`).
7. `initOCILayers` compiles the image layers and opens one read-only handle per layer (`pkg/gvx/image.go`).
8. `openMounts` opens the `hostfs` workspace or the `ext4lite` image of every mount (`pkg/gvx/mounts.go`).
9. `initNetstack` builds the Netstack and binds every host socket (`pkg/gvx/netstack.go`, `pkg/gvx/boot_net.go`).
10. `createKernelMemoryFile` allocates the backing memory, and `attachChunkMemory` routes file chunks into it (`pkg/gvx/kernel_runner.go`, `pkg/gvx/chunkmemory.go`).
11. `openCheckpointBundleFiles` runs when `Config.CheckpointDir` is set (`pkg/gvx/checkpoint.go`).
12. `hostlockdown.Apply` seals the host process, and `SetThreadInit` binds new platform threads (`pkg/gvx/sandbox.go`, `pkg/hostlockdown`).

### 2.2 Lifecycle of a Fresh Sandbox: `Run`

`Sandbox.Run` in `pkg/gvx/sandbox.go` consumes the sandbox once and returns the Linux exit code of the guest. It hands the guest to `runWithKernel` in `pkg/gvx/kernel_runner.go`.

1. `portForwarder.Start` accepts the published host ports.
2. `runWithKernel` takes the memory file; a second `Run` returns `errRunConsumed`.
3. `initFreshKernel` prepares the VDSO, the timekeeper, and the root network namespace (`pkg/gvx/kernel_runner.go`).
4. The same function calls `kernel.Kernel.Init` and `registerKernelVFS` to start the kernel and to register each filesystem type (`pkg/gvx/boot_vfs.go`).
5. `buildKernelRootMountNamespace` mounts the guest root below a read-only tmpfs root (`pkg/gvx/boot_vfs.go`).
6. `setupKernelSubmountsAndFiles` mounts `/proc`, `/sys`, `/dev`, and every configured mount (`pkg/gvx/boot_vfs.go`).
7. `startBootUnixForwards` binds the boot-time guest Unix sockets (`pkg/gvx/unix_forward.go`).
8. `createInitialGuestProcess` resolves the executable, the user, stdio, and limits, then calls `kernel.Kernel.CreateProcess` (`pkg/gvx/kernel_runner.go`, `pkg/gvx/boot_vfs.go`, `pkg/gvx/identity.go`, `pkg/gvx/user.go`, `pkg/gvx/boot_stdio.go`).
9. `executeActiveKernel` starts the kernel, the watchdog, and the memory guard (`pkg/gvx/kernel_runner.go`, `pkg/gvx/resources.go`). It waits for the guest and then collects the exit status.

### 2.3 Teardown Order: `Close`

`Sandbox.Close` in `pkg/gvx/sandbox.go` releases the resource groups below in dependency order. The platform closes before the memory files and the mounts, because a live platform still references their pages.

1. The checkpoint files, the control server, the `rpcfs` mounts, the Unix forwards, and the control listeners.
2. The NAT policy, the bandwidth shaper, the port forwarder, and the NAT forwarder.
3. The WireGuard endpoint, the packet link, and the Netstack.
4. The execution platform. A failed platform close keeps the memory and the mounts and returns the error.
5. The shared-memory importer, the extension helpers, the workspaces, the volumes, and the EROFS layer handles.
6. The image, the kernel memory files, and the debug log sink.

A sandbox with bound extensions takes `closeWithExtensions` in `pkg/gvx/extension_runner.go` instead. [`extensions-plan.md`](../extensions-plan.md#41-seam-1-lifecycle-process-wide-lockdown-and-deterministic-teardown) specifies its three teardown outcomes.

### 2.4 Duties of the Embedder

The SDK leaves four tasks to its caller. `rungvx run` performs all of them in `pkg/rungvx/run.go`.

- **Call `Close`**: Call `Sandbox.Close` after `Run` returns. `New` and `Restore` call `Close` themselves when they fail.
- **Serve the control socket**: `Run` never serves `Config.ControlListener`. Start `ServeControl` in a goroutine and call `ShutdownControl` at exit; see [`control-protocol.md`](../control-protocol.md).
- **Pass owned listeners**: `New` and `Restore` take ownership of `Config.ControlListener`, `Config.CheckpointListener`, and `Config.LinkConn` on every call.
- **Run once**: `Run` executes once per `Sandbox`, and `Wait` is an alias of `Run`.

### 2.5 Restore Path

`gvx.Restore` in `pkg/gvx/restore.go` follows the steps of `New` in [Section 2.1](#21-lifecycle-of-a-fresh-sandbox-new). It differs in the host resources below.

1. **Configuration**: `Restore` rejects a `Config` with extensions or with an ephemeral mount before any handle opens. A restore supports neither. It rejects a `CPUProfile` other than `host` as well, because the bundle holds the CPU features of the saved guest.
2. **Manifest**: `Restore` reads and validates `manifest.json` next. An empty `NetworkMode` or `Architecture` field of the `Config` takes the value of the manifest. `restorePlatform` derives the platform, and `inheritRestoreMountLimits` derives the mount limits.
3. **Checkpoint bundle**: `Restore` opens `state.img`, `pages.meta`, and `pages.img` read-only before the lockdown. It loads the pages and the kernel state after the lockdown.
4. **Image**: `openManifestLayers` opens the layers that the manifest names when `hasLayerSource` is false. It is false when the `Config` names no layer tar, no image, no ELF bytes, and no binary path. Otherwise `Restore` runs `initOCILayers` as `New` does.
5. **Mounts and network**: `openMountsForRestore` and `openServeMountsForRestore` reopen the saved mounts. `validateCheckpointManifest` compares them with the manifest. `initNetstackForRestore` rebuilds the Netstack in place of `initNetstack`.
6. **Memory**: `createKernelMemoryFile` receives `restoreFileLimit`, which covers twice the larger of the effective and the saved memory limit plus 1 GiB.

`Run` then calls `runRestoredKernel` in `pkg/gvx/kernel_runner.go` instead of `runWithKernel`. [`architecture.md` Section 3.13](../architecture.md#313-pre-lockdown-checkpoint-and-restore) lists the bundle files and their bounds.

### 2.6 Lock Order and Failure Diagnostics

The field comment of `Sandbox` in `pkg/gvx/sandbox.go` fixes one lock order: `opMu`, then `mountOpMu` or `ckptMu`, then `resourceMu`, then `mu`, then `execMu` or `rpcMountsMu`. Per-sandbox state stays in `Sandbox`; [`architecture.md`](../architecture.md#312-state-shared-across-sandboxes-in-one-process) lists the intentional process-wide state.

Two helpers turn a startup failure into a remedy. `platformFailureHint` and `linuxSystrapFailureHint` in `pkg/gvx/sandbox.go` explain a missing hypervisor or a denied `systrap` start. `nonPIEHintForGuestFile` in `pkg/gvx/nonpie.go` explains why an `ET_EXEC` binary does not fit the address holes of a hardware engine.

---

## 3. Component Limits

Consult [`../compatibility.md`](../compatibility.md) for host-wide limits; the invariants below apply specifically to `pkg/gvx`:

- **Irreversible lockdown**: `hostlockdown.Apply` runs once per process. A later `New` or `Restore` in the same process fails when it needs a resource that the active lockdown denies.
- **One-shot execution**: A `Sandbox` runs one guest. Start a new `Sandbox` to run the image again.
- **Save barriers**: Host terminal input and stdin reads park during a checkpoint save. `QuiesceForSave` and `ResumeAfterSave` in `pkg/gvx/boot_stdio.go` and `pkg/gvx/stdin_pump.go` hold that host input still until the save ends.

---

## 4. Implementation Map

This table maps the files of `pkg/gvx` to their role.

| Files in `pkg/gvx/` | Role |
| :--- | :--- |
| `sandbox.go` | `Sandbox`, `New`, `openPlatform` and its `auto` selection, failure hints, `Run`, `Wait`, `Close`, security posture, published ports. |
| `kernel_runner.go` | Log and strace setup, kernel memory file, `runWithKernel`, `initFreshKernel`, initial guest process, `executeActiveKernel`, `runRestoredKernel`. |
| `config.go` | `Config` and its normalization, `PlatformType`, `NetworkMode`, the parsers for port and Unix forwards. |
| `command.go` | Guest `argv` from image `Entrypoint` and `Cmd`, environment merge, default `PATH`, `HOME`, and `HOSTNAME`. |
| `resources.go` | `ParseMemory`, `ParseCPUs`, `guestCPUs`, and `memoryGuard`, which polls guest memory use and kills the guest above the limit. |
| `hostmem.go`, `hostmem_darwin.go`, `hostmem_linux.go`, `hostmem_windows.go` | Host RAM size, reported memory total, effective memory limit, and restore file limit. |
| `boot_vfs.go` | Filesystem registration, the root mount namespace of the kernel, guest root overlay, `/proc`, `/sys`, `/dev`, and configured mounts. |
| `boot_net.go` | Root network namespace, default `/etc` files, NAT and WireGuard stacks, port forwarder pre-binding, and `--auto-publish`. |
| `state_bridge.go` | Declarations of `ttyState`, `stdinPump`, `stdioDevice`, `stdioFD`, `guestNetnsCreator`, and `memoryFileChunks` with their restore hooks. The context keys carry the restore stdio, its collector, and the hook of a network namespace. |
| `boot_stdio.go` | `ttyState` and its methods: input translation, terminal ioctls, the window size, the kernel stdio setup, and the checkpoint save barriers. It also holds the methods of `stdioFD`, which serve the reads, writes, and ioctls of a guest standard stream. |
| `stdio_device.go` | `Open` of the guest stdio devices, which creates their file descriptions. |
| `stdin_pump.go` | Methods of `stdinPump`: the host reads behind guest stdin and the checkpoint save barriers. |
| `tty_export.go`, `tty_darwin.go`, `tty_linux.go`, `tty_windows.go` | Host terminal detection, size, raw mode, and resize events. |
| `identity.go`, `user.go`, `guestfile.go` | Hostname and `/etc/hosts`, guest user resolution from `/etc/passwd` and `/etc/group`, guest file reader, and `captureHostIdentity` for `Config.HostIdentity` and `perms=host` mounts. |
| `reboot.go`, `keyctl.go` | Syscall table entries for `reboot(2)` and `keyctl(2)`. |
| `elfheader.go`, `nonpie.go` | ELF64 header parsing for `-bin`, lowest load address, and the non-PIE failure hint. |
| `image.go`, `image_pull.go` | Layer cache constructors, `initOCILayers`, `ResolveImage`, pull policy, and registry resolution order. |
| `image_volumes.go` | Anonymous `tmpfs` volumes for OCI `Config.Volumes` paths and their copy budget. |
| `erofs_restore.go` | `EROFSLayerMount` and the restore descriptor maps of EROFS layers. |
| `hostcacerts.go` | Installs the collected host root certificates into the guest upper layer. |
| `mounts.go` | `Mount` kinds and options, `ParseVolume`, `ParseMount`, `ParseTmpfs`, `openMounts` with its restore variant, `closeMounts`. |
| `volumes.go`, `volumes_unix.go`, `volumes_windows.go`, `volumes_other.go` | `VolumeStore`: create, list, inspect, compact, remove, prune, and disk usage of named volumes. |
| `volume_dir.go`, `volume_dir_link_other.go`, `volume_dir_link_windows.go` | Volume directory precedence and the migration of the directory of earlier releases. |
| `ephemeral_volume.go`, `ephemeral_volume_unix.go`, `ephemeral_volume_darwin.go`, `ephemeral_volume_linux.go`, `ephemeral_volume_windows.go` | Ephemeral `ext4lite` scratch images: root directory, staging files, and per-host file creation. |
| `chunkmemory.go` | Backs the file chunks of `hostfs` and `ext4lite` with the kernel memory file. |
| `netstack.go` | `stackOptions`, `initNetstack` with its restore variant, and the parsing of WireGuard peer ports. |
| `nat_policy.go` | `NATPolicyConfig` parsing and the handlers of `net.policy_get` and `net.policy_set`. |
| `unix_forward.go` | Guest Unix socket adapters, `dialGuestUnix`, boot-time forwards, and the save-time drain. |
| `rpcfs_local.go` | `ServeMount` of a restore with `rungvx mount serve`, and the local `rpcfs` client over a pre-opened `hostfs.Workspace`. |
| `platform_systrap_linux.go`, `platform_systrap_native.go`, `platform_systrap_other.go` | `openSystrap` and `probeStub` for each host OS. |
| `platform_kvm_linux.go`, `platform_kvm_other.go` | `openKVM`, `openKVMAuto`, `probeKVMInfo`, and the detection of a guest VM that decides whether `auto` may pick KVM; the stubs for other hosts. |
| `cpu_profile.go` | `CPUProfile`, `ParseCPUProfile`, and `restrictToCPUProfile`, which limit the CPU features that the Sentry reports to the guest. |
| `syscallfilter_linux.go`, `syscallfilter_other.go` | Linux `seccomp` program of the Sentry and the nil variant for other hosts. |
| `seccomp_enforce_linux.go`, `seccomp_log_linux.go`, `cgo_linux.go`, `nocgo_linux.go` | Build constants: `seccompLogOnly` behind the `gvx_seccomp_log` tag and `cgoBuild` for the C runtime. |
| `lockdown_bridge_other.go`, `lockdown_bridge_windows.go` | Post-lockdown file broker and thread binder. |
| `stub_probe.go` | `ProbeStub`, which starts one `systrap` stub for `rungvx stub`. |
| `enginefault.go`, `enginefault_android.go`, `enginefault_other.go` | `ErrEngineFault` and the Android note that explains a killed stub. |
| `control_server.go`, `control_ops.go` | `ServeControl`, `ShutdownControl`, capability list, event hub, and the ping, inspect, stats, process, event, and log handlers. |
| `control_exec.go`, `control_fs.go`, `control_lifecycle.go`, `control_mount.go`, `control_net.go` | Handlers of one control RPC group each: `exec`, filesystem, lifecycle, mounts, and networking. |
| `extension.go`, `extension_runner.go` | Extension SPI types, validation, `openExtensions`, `attachKernelExtensions`, and `closeWithExtensions`. |
| `helper_proc_unix.go`, `helper_proc_windows.go` | `HelperProcess`, the pre-lockdown host worker of an extension. |
| `checkpoint.go`, `checkpoint_bundle_file.go` | `CheckpointOptions`, `CheckpointManifest` (versions 1 to 3), bundle file handles, `Checkpoint`, and `CheckpointStream`. |
| `restore.go` | `Restore`, manifest reading and validation, and restore platform selection. |
| `system_info.go` | `ProbeSystemInfo`, the probe behind `rungvx system info`. |
| `gvx_state_autogen.go` | Generated `pkg/state` methods of the savable `gvx` types. Regenerate it with `./scripts/gostateify.sh`. |
| `control/`, `hostcerts/`, `shm/`, `tuning/`, `exttest/` | The subpackages with their owning pages: [`control-protocol.md`](../control-protocol.md) specifies `control`, and [`components/oci.md`](oci.md) the host certificates of `hostcerts`. [`extensions-plan.md` Section 4.2](../extensions-plan.md#42-seam-2-zero-copy-shared-memory-importer-pkggvxshm) specifies the importer `shm`, and [`tunables.md`](../tunables.md) the registry `tuning`. [`architecture.md` Section 2.1](../architecture.md#21-layered-subsystem-map-and-import-directionality) specifies the test helpers of `exttest`. |
| Tests | `pkg/gvx/*_test.go`, `e2e/sandbox_e2e_test.go`, `e2e/checkpoint_e2e_test.go`, `e2e/control_e2e_test.go`. |
