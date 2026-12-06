# GPU Extension: `ext/extensions/gpu` and `gvx-gpu-renderer`

This specification describes the optional GPU extension. It covers the CLI plugin in `ext/extensions/gpu`, the render node in the Sentry kernel, the protocol to the host renderer, and the renderer worker. A build selects the extension with `-tags ext_gpu` or `-tags ext_all`.

---

## 1. Purpose and Scope

Browser and GUI guests need a DRM render node and a host GPU behind it. The extension gives the guest `/dev/dri/renderD128` and serves its DRM and `virtio-gpu` ioctls inside the Sentry. It forwards each command to `gvx-gpu-renderer`, a separate confined host process.

[`cli.md`](../cli.md#415-gpu-extension--tags-ext_gpu) defines the flags and the host requirements. [`SECURITY.md`](../../SECURITY.md) states the trust boundary of the renderer. [`extensions-plan.md`](../extensions-plan.md) and [`moonshots.md`](../moonshots.md) record the plan. This specification maps the parts to files.

---

## 2. Design and Invariants

Three parts share one protocol and one lifetime: the plugin and its client, the render node, and the renderer. The subsections below cover the processes, the lookup of the renderer, the memory budgets, and the exit of the renderer.

### 2.1 Process Topology and Lifecycle

The renderer is a separate C11 host process. It runs only on `darwin/arm64`; on every other host, `Start` returns `ErrUnsupported` (`ext/extensions/gpu/client/doc.go`).

> [!IMPORTANT]
> Open a GPU sandbox only in a process whose lockdown is not active yet. The extension needs a helper process, so `openExtensions` returns `ErrLockdownActive` under a lockdown that an earlier sandbox applied (`pkg/gvx/extension_runner.go`).

1. Call `CLIPlugin.ApplyConfig` to parse `-gpu` and append one `Extension` to `gvx.Config.Extensions` (`ext/extensions/gpu/plugin.go`).
2. Let `Extension.Validate` reject a restore, a checkpoint directory, and any host but `darwin/arm64` on macOS 26 or later (`ext/extensions/gpu/plugin.go`).
3. Let the same method reject every backend except `auto` and `hvf`.
4. Let `Extension.OpenPreLockdown` locate the renderer and start it through `PreLockdownEnv.SpawnHelper` (`ext/extensions/gpu/client/process_darwin.go`).
5. Add the sysfs topology when the kernel mounts `/sys`. Attach the render node before `devtmpfs` mounts, so `/dev` lists it (`pkg/gvx/boot_vfs.go`).
6. Call `AbortPending` in `closeWithExtensions`, then stop the renderer with the other helper processes (`pkg/gvx/extension_runner.go`). Step 4 runs before `hostlockdown.Apply()`.

The extension requests no lockdown grant, because `LockdownRequirements` returns the empty value. It reports `CheckpointUnsupported`, so checkpointing refuses a GPU sandbox (`ext/extensions/gpu/plugin.go`).

### 2.2 Flags and Renderer Lookup

The plugin registers three flags on `run` and `restore` (`ext/extensions/gpu/plugin.go`). [`cli.md` Section 4.15](../cli.md#415-gpu-extension--tags-ext_gpu) states their defaults, the renderer lookup order, and the host requirements.

| Flag | Effect |
| :--- | :--- |
| `-gpu` | Selects `off`, `venus`, or `virgl`. An empty value equals `off` and adds no extension. |
| `-gpu-renderer` | Explicit path of the renderer. The lookup then checks only that path. |
| `-gpu-memory-limit` | Byte budget of the device for blobs, with suffixes such as `512m` and `2g`. |

`ApplyConfig` rejects `-gpu-renderer` and `-gpu-memory-limit` without `-gpu` with `gvx.ErrInvalidConfig`. `Locate` in `ext/extensions/gpu/client/locate.go` runs the lookup order.

### 2.3 Shared Memory and Budgets

A blob reply carries one POSIX shared-memory descriptor in an `SCM_RIGHTS` message (`ext/extensions/gpu/client/doc.go`, `ext/extensions/gpu/client/wire_darwin.go`). Two budgets bound that memory. `Limits` in `ext/extensions/gpu/virtgpu/limits.go` reserves the size of a blob before its request under the byte budget of the device. The `shm.Importer` of `pkg/gvx` charges each imported region under its own quota. [`extensions-plan.md` Section 4.2](../extensions-plan.md#42-seam-2-zero-copy-shared-memory-importer-pkggvxshm) specifies the importer. [`components/sandbox.md`](sandbox.md) places it in the teardown order of `Close`.

### 2.4 Renderer Exit

The renderer is untrusted. A protocol violation, an end of file, a process exit, or a reply timeout loses the renderer. The client kills the process, fails every pending and later call with `gpuproto.ErrRendererLost`, and reports the loss once (`ext/extensions/gpu/client/doc.go`). The client never starts a second process.

The render node marks every context as lost and fails its fences (`ext/extensions/gpu/virtgpu/events.go`). `rendererErrno` maps `ErrRendererLost` to `EIO` for the guest (`ext/extensions/gpu/virtgpu/renderer.go`).

---

## 3. Component Limits

Consult [`../cli.md`](../cli.md#415-gpu-extension--tags-ext_gpu) for the host requirements; the invariants below apply specifically to the extension:

- **No checkpoint**: `CheckpointUnsupported` refuses `checkpoint` and `restore` for a GPU sandbox.
- **One process per sandbox**: Each GPU sandbox starts its own renderer before lockdown.
- **Protocol caps**: One blob is at most 1 GiB and one command buffer at most 16 MiB (`ext/extensions/gpu/gpuproto/proto.go`). One context has at most 64 rings (`gpuproto.MaxRings`). The device allows 64 contexts, 65,536 live blobs, and 4,096 pending fences (`ext/extensions/gpu/virtgpu/limits.go`).
- **`sync_file`**: The descriptor becomes readable when its fence signals. It answers no ioctl and cannot be read or written (`ext/extensions/gpu/virtgpu/syncfile.go`).
- **Renderer confinement residue**: POSIX shared-memory names exist in the global namespace between `shm_open` and `shm_unlink`. Broad `file-read-metadata` stays enabled (`ext/workers/gpu-renderer/src/confine_darwin.c`).

---

## 4. Implementation Map

The tables below map the six parts of the extension to their files. `ext/e2e/` holds the gates, and `scripts/gpu/` holds the build scripts of the renderer.

### 4.1 CLI and Plugin

| Files | Role |
| :--- | :--- |
| `ext/cmd/rungvx/main.go`, `ext/cmd/rungvx/plugins.go`, `ext/cmd/rungvx/register_gpu.go` | Entry point of the extended CLI, the build-time plugin list, and the GPU registration behind `ext_gpu` or `ext_all`. |
| `ext/extensions/gpu/plugin.go` | `Extension`, `boundGPU`, and `CLIPlugin` with the three flags; validation, pre-lockdown open, and kernel attachment. |
| `ext/extensions/gpu/plugin_darwin.go`, `ext/extensions/gpu/plugin_other.go` | Host macOS version through `sysctl`, and the stub for other hosts. |
| `ext/go.mod` | Module `z.gfire.dev/gvx/ext` with `golang.org/x/sys` as its only requirement. |

### 4.2 Renderer Client (`ext/extensions/gpu/client`)

| Files in `ext/extensions/gpu/client/` | Role |
| :--- | :--- |
| `doc.go` | Package contract: start before lockdown, descriptor 3, untrusted renderer, and the loss rules. |
| `options.go` | `EnvRenderer`, timeouts, `Options`, and the error values. |
| `locate.go` | `Locate`, the lookup of the renderer binary. |
| `client_darwin.go`, `client_other.go` | `Client` with handshake, RPC calls, reply matching, deadlines, and loss; the stub for other hosts. |
| `process_darwin.go` | Renderer arguments, scrubbed environment, socketpair, process start, wait, and kill. |
| `wire_darwin.go` | Frame reads with `SCM_RIGHTS`, the write lock, and frame writes. |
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
| `src/confine_darwin.c`, `src/confine_checks.c` | Seatbelt profile, resource limits, and the confinement checks. |
| `src/bundle_darwin.c`, `src/watchdog_darwin.c` | Bundle and `libvulkan` loading, and the memory watchdog. |
| `src/vk_probe.c`, `src/gl_cgl_darwin.c`, `src/virgl_res.c`, `src/vulkan_shim.c` | Vulkan probe and self-test, the OpenGL context, virgl resources, and the `libvulkan` shim. |
| `src/selftest.c` | The stages of `--selftest`. |
| `meson.build`, `meson.options`, `third_party.lock`, `patches/`, `licenses/` | Build and its options, pinned inputs, Mesa and virglrenderer patches, and the license manifest. |
| `selftest/` | The compute shader `probe.comp` and its SPIR-V header `probe_spv.h`, which the Vulkan probe submits. |

### 4.6 Gates, Probe, and Scripts

| Files | Role |
| :--- | :--- |
| `ext/e2e/gate_gpu_test.go`, `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_gl_test.go` | GPU gates G1 to G3 of the test files: Vulkan, Chromium, and OpenGL. |
| `ext/e2e/gate_gpu_guard_test.go`, `ext/e2e/gate_gpu_kill_test.go`, `ext/e2e/gate_gpu_webglcts_test.go`, `ext/e2e/webglcts_test.go` | Venus guard, renderer kill, and the WebGL CTS run with its helpers. |
| `ext/e2e/gate_browser_test.go`, `ext/e2e/bench_browser_e2e_test.go` | Browser gates with software rendering and the browser benchmark. |
| `ext/e2e/harness_test.go`, `ext/e2e/testdata/` | Shared test helpers of the gates and the embedded guest assets. |
| `ext/extensions/gpu/gpuprobe/` | Linux guest probe that exercises the render node and its sysfs tree. |
| `scripts/gpu/build-renderer.sh`, `scripts/gpu/stage_driver.py`, `scripts/gpu/package-renderer.sh` | Renderer build, driver staging, and bundle packaging. |
| `scripts/gpu/gen_vkr_format_table.py`, `scripts/gpu/ci-metal-probe.sh` | A generated table for one virglrenderer patch, and a host GPU diagnostic. |
| Tests | `ext/extensions/gpu/`, `ext/e2e/`. |
