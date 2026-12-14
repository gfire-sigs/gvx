# NVIDIA GPU Extension: `ext/extensions/nvproxy`

This specification describes the optional NVIDIA GPU extension. It passes host NVIDIA GPUs to a Linux guest through the vendored gVisor nvproxy device proxy (`pkg/sentry/devices/nvproxy`). A Linux build selects it with `-tags ext_nvproxy,nvproxy` or `-tags ext_all,nvproxy`.

---

## 1. Purpose and Scope

CUDA and other NVIDIA user-space drivers talk to the kernel driver through ioctls on `/dev/nvidiactl`, `/dev/nvidia-uvm`, and `/dev/nvidia<N>`. nvproxy serves those device files inside the Sentry and forwards each checked ioctl to the matching host device. The root module keeps nvproxy behind the `linux && nvproxy` build tag so default builds stay small; the extension supplies the CLI flags, the host driver probe, and the device registration.

[`cli.md` Section 4.17](../cli.md#417-nvidia-gpu-extension--tags-ext_nvproxynvproxy) defines the flags and host requirements. [`extensions-plan.md` Section 4.4](../extensions-plan.md#44-seam-4-pre-lockdown-grants-helper-supervision-and-trust-boundary) defines the lockdown fields that the extension declares.

---

## 2. Design and Invariants

### 2.1 Lifecycle

1. `CLIPlugin.ApplyConfig` parses `--gpus`, `--gpu-driver-version`, and `--gpu-caps`. Without `--gpus` it adds nothing (`ext/extensions/nvproxy/plugin.go`).
2. `Extension.Validate` rejects checkpoint directories, restore, and builds other than Linux with `-tags nvproxy`.
3. `Extension.OpenPreLockdown` reads the host driver version, resolves the nvproxy driver version, parses the capabilities, and lists `/dev/nvidia<N>` (`ext/extensions/nvproxy/host_linux.go`). It opens no host descriptor.
4. `LockdownRequirements` returns the device paths in `HostDevices` and `nvproxy:<caps>` in `DeviceFilters` (`ext/extensions/nvproxy/lockdown.go`). Core validates both, pins `/dev`, and adds the Landlock device grants and seccomp rules (`pkg/gvx/extension_devices.go`).
5. `AttachKernel` calls `nvproxy.SetHostDevDirFD(kenv.HostDevDirFD)` and `nvproxy.Register` with `DeviceFileMinors`, so `devtmpfs` creates guest device files for the host GPUs only.

The extension spawns no helper and reports `CheckpointUnsupported`.

### 2.2 Driver Versions

`ResolveDriverVersion` (`ext/extensions/nvproxy/driver.go`) accepts a host driver that nvproxy supports. For an unsupported host driver it returns `ErrUnsupportedDriver` with the closest supported release on the same branch as a hint. `--gpu-driver-version` or `GVX_GPU_DRIVER_VERSION` must name a supported version and then wins. The extension never substitutes a version on its own, because nvproxy matches the ioctl structures of one driver release exactly.

### 2.3 Host Lockdown

Under host lockdown, the Sentry opens the host devices with `openat(2)` relative to the core-pinned `/dev` descriptor. Landlock grants read, write, and `IOCTL_DEV` on the listed device paths only, and seccomp allows the nvproxy ioctls of the selected capabilities. Core refuses the sandbox when Landlock ABI v5 or later would not be enforced, unless `GVX_GPU_ALLOW_LANDLOCK_V4` is set to `1` or `true` and the kernel has ABI v4. Then Landlock still limits opens to the device paths and host mounts, and seccomp still limits the ioctl commands. `IOCTL_DEV` only covers devices opened after the ruleset is enforced, and host mounts never receive it, so the one check v4 gives up is the denial of ioctls on device nodes that already exist inside a mounted host directory (a rootless Sentry cannot create new ones). gvx names that gap in a warning on every such run. With `-lockdown=false`, no confinement applies and the extension still uses the pinned descriptor.

---

## 3. Component Limits

- Only `--gpus all` is supported; per-GPU selection is not.
- `fabric-imex-mgmt`, `display`, and `compat32` capabilities are refused.
- The guest must provide user-space NVIDIA libraries that match the host driver version.
- No GPU end-to-end gate runs in CI, because hosted runners have no NVIDIA GPU.

---

## 4. Implementation Map

| File | Role |
| :--- | :--- |
| `ext/extensions/nvproxy/plugin.go` | `Extension`, `CLIPlugin`, and flag parsing. |
| `ext/extensions/nvproxy/driver.go` | Driver version resolution and `GVX_GPU_DRIVER_VERSION`. |
| `ext/extensions/nvproxy/lockdown.go` | Capability parsing and the declared `ExtensionLockdown`. |
| `ext/extensions/nvproxy/host_linux.go` | Host probe and `BoundExtension` on Linux with `-tags nvproxy`. |
| `ext/extensions/nvproxy/host_other.go` | Stub for every other build. |
| `ext/cmd/rungvx/register_nvproxy.go` | Registers the plugin in Linux builds with `-tags nvproxy` and `ext_nvproxy` or `ext_all`. |
| `pkg/gvx/extension_devices.go`, `pkg/gvx/extension_devices_linux.go` | Core validation of `HostDevices` and `DeviceFilters`, the pinned `/dev` descriptor, and the seccomp rules. |
| `pkg/sentry/devices/nvproxy/nvproxy.go` | `SetHostDevDirFD`, `HostDevDirFD`, and `Options.DeviceFileMinors`. |
