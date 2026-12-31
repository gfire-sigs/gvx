# GPU Extension: `ext/extensions/gpu` and `gvx-gpu-renderer`

This specification describes the optional GPU extension. It covers the CLI plugin in `ext/extensions/gpu`, the render node in the Sentry kernel, the protocol to the host renderer, and the renderer worker. A build selects the extension with `-tags ext_gpu` or `-tags ext_all`.

---

## 1. Purpose and Scope

Browser and GUI guests need a DRM render node and a host GPU behind it. The extension gives the guest `/dev/dri/renderD128` and serves its DRM and `virtio-gpu` ioctls inside the Sentry. It forwards each command to `gvx-gpu-renderer`, a separate confined host process.

[`cli.md`](../cli.md#415-gpu-extension--tags-ext_gpu) defines the flags and host requirements. [`SECURITY.md`](../../SECURITY.md) defines the renderer trust boundary. [`extensions-plan.md`](../extensions-plan.md) and [`moonshots.md`](../moonshots.md) record the plan. This specification maps each component to its source files.

---

## 2. Design and Invariants

Three components share one protocol and lifecycle: the plugin and client, the render node, and the host renderer. The subsections below cover process topology, renderer lookup, memory budgets, and renderer exit.

### 2.1 Process Topology and Lifecycle

The renderer is a separate host process. On macOS and Linux it is the C11 `gvx-gpu-renderer` worker; on Windows it is the Go worker module `ext/workers/gpu-renderer-windows`. `Start` runs on `darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64`; on every other host, including Android, it returns `ErrUnsupported` (`ext/extensions/gpu/client/doc.go`, `ext/extensions/gpu/client/client_other.go`).

> [!IMPORTANT]
> Open a GPU sandbox before host lockdown. The GPU extension implements `gvx.HelperSpawnExtension`, so `gvx.New` reserves lockdown ownership before renderer lookup or transport creation. A competing lockdown attempt returns `ErrLockdownActive` immediately. The owner keeps the reservation until lockdown applies or teardown completes; an unconfined owner keeps it until `Close` completes teardown. Direct `hostlockdown.Apply` calls outside `pkg/gvx` bypass this reservation.

A GPU sandbox progresses through five runtime stages:

1. `CLIPlugin.ApplyConfig` parses `-gpu` and appends an `Extension` to `gvx.Config.Extensions` (`ext/extensions/gpu/plugin.go`).
2. `Extension.Validate` rejects restore and checkpoint directories and applies per-host rules (`ext/extensions/gpu/plugin.go`). `darwin/arm64` requires macOS 26+ and `hvf` (`auto` resolves to `hvf`) and accepts `venus` and `virgl`. Windows (`amd64`/`arm64`) accepts only `virgl` with `whpx` or `auto`. Linux (`amd64`/`arm64`) accepts only `virgl` with explicit `kvm`, rejecting `auto` and `systrap` with an error asking for `--backend=kvm`. Other hosts, modes, or backends fail with `ErrPlatformUnavailable`; `OpenPreLockdown` rechecks the resolved backend.
3. Before `hostlockdown.Apply()`, `Extension.OpenPreLockdown` locates the renderer and starts it. The POSIX client (macOS and Linux) uses a socketpair and `PreLockdownEnv.SpawnHelper`, or direct `exec` when no helper spawner is set (`ext/extensions/gpu/client/process_posix.go`); the Windows client uses pipes and requires `SpawnHelper` (`ext/extensions/gpu/client/process_windows.go`).
4. During kernel boot, `pkg/gvx/boot_vfs.go` adds the `sysfs` topology under `/sys` and attaches the render node before `devtmpfs` mounts.
5. During teardown, `closeWithExtensions` calls `AbortPending` and stops the renderer alongside other helper processes (`pkg/gvx/extension_runner.go`).

The worker uses Seatbelt on macOS, a Job Object and restricted token on Windows, and default-deny seccomp on Linux. Only Linux needs an extra Sentry grant: `RecvMsgFDs` allows `recvmsg` on the renderer socket. The client pins the socket before reporting its fd and shuts it down on loss, discarding queued descriptors. After lockdown, seccomp protects that slot from close or replacement until exit. Core also allows read-only seal queries on received memfds. The extension adds no Sentry host render-node or `sendmsg` grant and reports `CheckpointUnsupported`, so checkpointing rejects GPU sandboxes (`ext/extensions/gpu/plugin.go`).

### 2.2 Flags and Renderer Lookup

The plugin registers three flags on `run` and `restore` (`ext/extensions/gpu/plugin.go`). [`cli.md` Section 4.15](../cli.md#415-gpu-extension--tags-ext_gpu) states their defaults, the renderer lookup order, and the host requirements.

| Flag | Effect |
| :--- | :--- |
| `-gpu` | Selects `off`, `venus`, or `virgl`. An empty value equals `off` and adds no extension. |
| `-gpu-renderer` | Explicit path to the renderer binary; restricts lookup to that path. |
| `-gpu-memory-limit` | Device byte budget for blobs, accepting suffixes such as `512m` and `2g`. |

`ApplyConfig` returns `gvx.ErrInvalidConfig` when a caller sets `-gpu-renderer` or `-gpu-memory-limit` without `-gpu`. `Locate` in `ext/extensions/gpu/client/locate.go` implements the lookup order.

### 2.3 Shared Memory and Budgets

On macOS and Linux, a blob reply carries one POSIX shared-memory descriptor via `SCM_RIGHTS` (`ext/extensions/gpu/client/wire_posix.go`, `ext/extensions/gpu/client/doc.go`); the Windows pipe transport passes no descriptor. Two budgets bound this memory. `Limits` (`ext/extensions/gpu/virtgpu/limits.go`) reserves each blob size against the device byte budget before issuing the request. `pkg/gvx`'s `shm.Importer` charges each imported region against its own quota (see [`extensions-plan.md` Section 4.2](../extensions-plan.md#42-seam-2-zero-copy-shared-memory-importer-pkggvxshm) and [`components/sandbox.md`](sandbox.md) for `Close` teardown ordering).

### 2.4 Renderer Exit

The renderer is untrusted. A protocol violation, unexpected EOF, process exit, or reply timeout marks the renderer as lost. The client kills the process, fails every pending and later call with `gpuproto.ErrRendererLost`, and reports the loss once (`ext/extensions/gpu/client/doc.go`). The client never starts a second process.

The render node marks every context as lost and fails its fences (`ext/extensions/gpu/virtgpu/events.go`). `rendererErrno` maps `ErrRendererLost` to `EIO` for the guest (`ext/extensions/gpu/virtgpu/renderer.go`).

---

## 3. Component Limits

Consult [`../cli.md`](../cli.md#415-gpu-extension--tags-ext_gpu) for the host requirements; the invariants below apply specifically to the extension:

- **No checkpoint**: `CheckpointUnsupported` refuses `checkpoint` and `restore` for a GPU sandbox.
- **One process per sandbox**: Each GPU sandbox starts its own renderer before lockdown.
- **Protocol caps**: One blob is at most 1 GiB and one command buffer at most 16 MiB (`ext/extensions/gpu/gpuproto/proto.go`). One context has at most 64 rings (`gpuproto.MaxRings`). The device allows 64 contexts, 65,536 live blobs, and 4,096 pending fences (`ext/extensions/gpu/virtgpu/limits.go`).
- **`sync_file`**: The descriptor becomes readable when its fence signals. It answers no ioctl and cannot be read or written (`ext/extensions/gpu/virtgpu/syncfile.go`).
- **Renderer confinement residue**: POSIX shared-memory names exist in the global namespace between `shm_open` and `shm_unlink`. Broad `file-read-metadata` stays enabled (`ext/workers/gpu-renderer/src/confine_darwin.c`).
- **Linux render node and scope**: Linux VirGL requires KVM and usable `/dev/kvm`. The worker opens one host DRM render node, `/dev/dri/renderD128` or `GVX_GPU_RENDER_NODE` (`ext/workers/gpu-renderer/src/egl_gbm_linux.c`). It requires a real render node (DRM major 226, render minor 128+), rejecting card or generic devices. Linux `virgl` mediates the guest `virtio-gpu` node through the worker. It adds no raw host DRM pass-through, Venus, video acceleration, modesetting, or checkpoint. The Sentry gets no host device or render-node grant.
- **Linux EGL/GBM stack and renderer admission**: Linux (`linux/amd64`, `linux/arm64`) uses host Mesa EGL/GBM with `libegl`, `libgbm`, `libepoxy`, and a system OpenGL driver (`ext/workers/gpu-renderer/README.md`). Initialization requires `EGL_EXT_platform_base`, `EGL_KHR_platform_gbm` or `EGL_MESA_platform_gbm`, and `EGL_KHR_surfaceless_context`; it disables the Mesa shader cache. A probe context rejects empty `GL_RENDERER` or `GL_VERSION` and renderer strings containing `llvmpipe`, `softpipe`, `swrast`, `Software`, or `Generic`. The case-sensitive match runs on a truncated 128-byte `GL_RENDERER` buffer and rejects known Mesa software names only. It does not verify hardware acceleration for other EGL implementations; an unlisted software renderer name passes. A failed startup context creation returns NULL so vrend can try a lower GL version. A required renderer context that fails to create or bind after initialization exits the worker with `GVX_GPU_EXIT_INIT` instead of reporting success.
- **Linux worker confinement**: Before reading guest requests, the worker sets `PR_SET_DUMPABLE=0` and installs default-deny TSYNC seccomp across all threads. DRM ioctls reach only descriptors for the selected render node. The filter pins render-node slots, the inherited control socket, the descriptor-scan directory, and `/proc/self/status` for watchdog samples. The Linux watchdog measures `VmHWM` since worker exec, so the launcher peak does not count. On limit or repeated sample failure, the watchdog exits without stderr diagnostics so a full blocking stderr pipe cannot delay termination. Pre- and post-filter snapshots must match by slot, role, and identity and retain only permitted descriptors and standard streams. The filter denies new file opens, socket creation, execution, and forks, and permits threads. Builds require glibc. An unexpected DRM or accelerator descriptor after EGL initialization exits with `GVX_GPU_EXIT_INIT`; filter or verification failure exits with `GVX_GPU_EXIT_CONFINE`.

---

## 4. Implementation Map

The tables below map the six extension components to their files; `ext/e2e/` holds the test gates and `scripts/gpu/` holds the renderer build scripts.

### 4.1 CLI and Plugin

| Files | Role |
| :--- | :--- |
| `ext/cmd/rungvx/main.go`, `ext/cmd/rungvx/plugins.go`, `ext/cmd/rungvx/register_gpu.go` | Entry point of the extended CLI, the build-time plugin list, and the GPU registration behind `ext_gpu` or `ext_all`. |
| `ext/extensions/gpu/plugin.go` | `Extension`, `boundGPU`, and `CLIPlugin` with the three flags; validation, pre-lockdown open, and kernel attachment. |
| `ext/extensions/gpu/plugin_darwin.go`, `ext/extensions/gpu/plugin_other.go` | Host macOS version through `sysctl`, and the stub for other hosts. |
| `ext/extensions/gpu/lockdown_linux.go`, `ext/extensions/gpu/lockdown_other.go` | `gpuLockdownRequirements`: on non-Android Linux, pins `SYS_RECVMSG` to the renderer socket fd through `ExtensionLockdown.RecvMsgFDs`; returns a zero grant on other hosts. |
| `ext/go.mod` | Module `z.gfire.dev/gvx/ext` with `golang.org/x/sys` as its only requirement. |

### 4.2 Renderer Client (`ext/extensions/gpu/client`)

| Files in `ext/extensions/gpu/client/` | Role |
| :--- | :--- |
| `doc.go` | Package contract: start before lockdown, descriptor 3, untrusted renderer, and the loss rules. |
| `options.go` | `EnvRenderer`, `EnvRenderNode`, `DefaultRenderNode`, timeouts, `Options`, and the error values. |
| `locate.go` | `Locate`, the renderer binary lookup. |
| `client_posix.go`, `client_windows.go`, `client_other.go` | `Client` with handshake, RPC calls, reply matching, deadlines, and loss on POSIX (macOS/Linux) and Windows; `client_other.go` is the `ErrUnsupported` stub for Android and other hosts. |
| `process_posix.go`, `process_windows.go` | Renderer arguments, scrubbed environment, socketpair (POSIX) or pipes (Windows), process start, wait, and kill. |
| `driverenv_linux.go`, `driverenv_darwin.go` | Platform child environment: Linux passes `GVX_GPU_RENDER_NODE` (operator value or `/dev/dri/renderD128`) through the scrubbed environment; macOS adds none. |
| `wire_posix.go` | POSIX frame reads with `SCM_RIGHTS`, the write lock, and frame writes; Windows framing is in `client_windows.go`. |
| `stderr.go` | Sanitized, truncated, and rate-limited renderer stderr. |
| `gpurendertest/` | `Path`, which locates the renderer for a live GPU test and skips the test without a bundle. |

### 4.3 Render Node (`ext/extensions/gpu/virtgpu`)

| Files in `ext/extensions/gpu/virtgpu/` | Role |
| :--- | :--- |
| `virtgpu.go`, `sysfs.go` | The device at `226:128` and the sysfs topology of `/dev/dri/renderD128`. |
| `ioctl.go`, `drm_core.go`, `params.go`, `wait.go` | ioctl dispatch and the DRM core, parameter, and wait requests. |
| `context.go`, `gem.go`, `resource.go`, `blob.go`, `mmap.go` | Contexts, GEM handles, virgl resources, blobs over imported memory, and mmap slots. |
| `execbuffer.go`, `fence.go`, `syncfile.go`, `events.go` | Command submission, fences, `sync_file` descriptors, and renderer events. |
| `renderer.go`, `limits.go`, `abi.go` | The renderer interface with errno mapping, limits and budgets, and uAPI constants. |
| `testdata/` | The ABI values that clang computes for `arm64` and `amd64`; a test compares them with `abi.go`. |

### 4.4 Protocol (`ext/extensions/gpu/gpuproto`)

| Files in `ext/extensions/gpu/gpuproto/` | Role |
| :--- | :--- |
| `proto.go`, `payload.go`, `api.go` | One definition of the wire format: header, limits, payloads, codecs, and the request and result types. |
| `cheader.go`, `gen/main.go`, `doc.go` | The C header generator, the command that writes `gvx_gpu_protocol.h`, and the protocol overview. |

### 4.5 Renderer Worker (`ext/workers/gpu-renderer`)

| Files in `ext/workers/gpu-renderer/` | Role |
| :--- | :--- |
| `src/main.c`, `src/server.c`, `src/wire.c`, `src/renderer.h` | Entry point, protocol server, the wire functions with `SCM_RIGHTS`, and the shared declarations. |
| `src/confine_darwin.c`, `src/confine_linux.c`, `src/confine.h`, `src/confine_checks.c` | Seatbelt profile (macOS), the default-deny TSYNC seccomp allowlist (Linux), the shared confinement interface, and the confinement checks. |
| `src/bundle_darwin.c`, `src/watchdog_darwin.c`, `src/watchdog_linux.c` | macOS bundle and Vulkan driver loading, and the per-host memory watchdog. Linux uses system EGL/GBM without a bundle. |
| `src/vk_probe.c`, `src/gl_cgl_darwin.c`, `src/egl_gbm_linux.c`, `src/virgl_res.c`, `src/vulkan_shim.c` | Vulkan probe and self-test, the OpenGL context (CGL on macOS; EGL/GBM on Linux), virgl resources, and the `libvulkan` shim. |
| `src/selftest.c` | The stages of `--selftest`. |
| `meson.build`, `meson.options`, `third_party.lock`, `patches/`, `licenses/` | Build and its options, pinned inputs, Mesa and virglrenderer patches, and the license manifest. |
| `selftest/` | The compute shader `probe.comp` and its SPIR-V header `probe_spv.h`, which the Vulkan probe submits. |

### 4.6 Gates, Probe, and Scripts

| Files | Role |
| :--- | :--- |
| `ext/e2e/gate_gpu_test.go`, `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_gl_test.go` | GPU gates G1 to G3: Vulkan, Chromium, and OpenGL. |
| `ext/e2e/gate_gpu_guard_test.go`, `ext/e2e/gate_gpu_kill_test.go`, `ext/e2e/gate_gpu_webglcts_test.go`, `ext/e2e/webglcts_test.go` | Venus guard, renderer kill, and WebGL CTS runner and helpers. |
| `ext/e2e/gate_browser_test.go`, `ext/e2e/bench_browser_e2e_test.go` | Software-rendering browser gates and browser benchmark. |
| `ext/e2e/harness_test.go`, `ext/e2e/testdata/` | Shared gate test helpers and embedded guest assets. |
| `ext/extensions/gpu/gpuprobe/` | Linux guest probe that exercises the render node and its sysfs tree. |
| `scripts/gpu/build-renderer.sh`, `scripts/gpu/stage_driver.py`, `scripts/gpu/package-renderer.sh` | Renderer build, driver staging, and bundle packaging. |
| `scripts/gpu/gen_vkr_format_table.py`, `scripts/gpu/ci-metal-probe.sh` | A generated table for one virglrenderer patch, and a host GPU diagnostic. |
| Tests | `ext/extensions/gpu/`, `ext/e2e/`. |

### 4.7 Hardware gate G3: opt-in OpenGL e2e run

`TestE2EGateGPUOpenGL` in `ext/e2e/gate_gpu_gl_test.go` is gate G3. A Debian trixie guest on `-gpu=virgl` must find `/dev/dri/renderD128`, report the host GPU through eglinfo and `GL_RENDERER`, and pass surfaceless GLES 3.0 framebuffer, shader, scissor, texture, and readback checks. A `-gpu=off` llvmpipe control run isolates the guest, probe, and packages from the GPU path. G3 is opt-in on `darwin/arm64`, `linux/amd64`, and `linux/arm64`; other hosts skip. macOS uses default `auto` (`hvf`). Linux uses explicit `--backend=kvm` and requires `/dev/kvm`, a host DRM render node, and the built `gvx-gpu-renderer` worker; it skips without `/dev/kvm`. Gates G1, G2, guard, renderer-kill, and WebGL CTS keep `requireGPUGate` and remain `darwin/arm64`-only; G3 uses `requireG3Gate` and also runs on Linux.

From the nested `ext/` module (its `go.work` links the parent module), with a built `gvx-gpu-renderer` worker and a reachable registry:

```sh
cd ext
GVX_E2E_GPU=1 \
GVX_E2E_GPU_MODES=virgl \
GVX_E2E_REQUIRE_NETWORK=1 \
GVX_GPU_RENDERER=/path/to/gvx-gpu-renderer/bin/gvx-gpu-renderer \
mise exec -- go test -count=1 -tags ext_gpu ./e2e/ -run '^TestE2EGateGPUOpenGL$' -v -timeout 60m
```

Without `GVX_E2E_GPU=1`, G3 skips. `GVX_E2E_GPU_MODES=virgl` limits it to virgl; unset enables every known mode. With the opt-in set, a missing or non-regular `GVX_GPU_RENDERER` path fails instead of skipping. Renderer lookup and Linux render-node selection (`GVX_GPU_RENDER_NODE`, default `/dev/dri/renderD128`) follow [`../cli.md`](../cli.md#415-gpu-extension--tags-ext_gpu) and [`../environment.md`](../environment.md). The rungvx child keeps host and Sentry lockdown on by default; G3 passes no lockdown-disabling flag. Records (`stdout.txt`, `sentry.log`, `sentry-gpu.log`, `eglinfo.txt`, `refused-ioctls.json`, `kd1.json`, `result.json`) go to `GVX_E2E_ARTIFACT_DIR/g3`, or to a temporary test directory when unset.

The final direct Linux GLES probe on a Framework laptop running Debian 13 `linux/amd64` with an AMD Radeon 780M and Mesa 25.0.7 passed all six probe checks with exit 0, default host lockdown, and no lockdown-disabling flag.

The automated Linux `amd64` G3 run passed with explicit `kvm` on Debian 13 with an AMD Radeon 780M. A Linux G3 pass verifies `kvm`; no Linux `arm64` hardware run has been reported.
