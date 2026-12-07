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

The renderer is a separate C11 host process. It runs only on `darwin/arm64`; on every other host, `Start` returns `ErrUnsupported` (`ext/extensions/gpu/client/doc.go`).

> [!IMPORTANT]
> Open a GPU sandbox only in a process not yet under host lockdown. Because the extension spawns a helper process, `openExtensions` returns `ErrLockdownActive` if an earlier sandbox already applied lockdown (`pkg/gvx/extension_runner.go`).

A GPU sandbox progresses through five runtime stages:

1. `CLIPlugin.ApplyConfig` parses `-gpu` and appends an `Extension` to `gvx.Config.Extensions` (`ext/extensions/gpu/plugin.go`).
2. `Extension.Validate` rejects restore, checkpoint directories, hosts other than `darwin/arm64` on macOS 26+, and backends other than `auto` or `hvf` (`ext/extensions/gpu/plugin.go`).
3. Before `hostlockdown.Apply()`, `Extension.OpenPreLockdown` locates the renderer and starts it via `PreLockdownEnv.SpawnHelper` (`ext/extensions/gpu/client/process_darwin.go`).
4. During kernel boot, `pkg/gvx/boot_vfs.go` adds the `sysfs` topology under `/sys` and attaches the render node before `devtmpfs` mounts.
5. During teardown, `closeWithExtensions` calls `AbortPending` and stops the renderer alongside other helper processes (`pkg/gvx/extension_runner.go`).

The extension requests no lockdown grant, because `LockdownRequirements` returns a zero value. It reports `CheckpointUnsupported`, so checkpointing rejects GPU sandboxes (`ext/extensions/gpu/plugin.go`).

### 2.2 Flags and Renderer Lookup

The plugin registers three flags on `run` and `restore` (`ext/extensions/gpu/plugin.go`). [`cli.md` Section 4.15](../cli.md#415-gpu-extension--tags-ext_gpu) states their defaults, the renderer lookup order, and the host requirements.

| Flag | Effect |
| :--- | :--- |
| `-gpu` | Selects `off`, `venus`, or `virgl`. An empty value equals `off` and adds no extension. |
| `-gpu-renderer` | Explicit path to the renderer binary; restricts lookup to that path. |
| `-gpu-memory-limit` | Device byte budget for blobs, accepting suffixes such as `512m` and `2g`. |

`ApplyConfig` returns `gvx.ErrInvalidConfig` when a caller sets `-gpu-renderer` or `-gpu-memory-limit` without `-gpu`. `Locate` in `ext/extensions/gpu/client/locate.go` implements the lookup order.

### 2.3 Shared Memory and Budgets

A blob reply carries one POSIX shared-memory descriptor via `SCM_RIGHTS` (`ext/extensions/gpu/client/doc.go`, `ext/extensions/gpu/client/wire_darwin.go`). Two budgets bound this memory. `Limits` (`ext/extensions/gpu/virtgpu/limits.go`) reserves each blob size against the device byte budget before issuing the request. `pkg/gvx`'s `shm.Importer` charges each imported region against its own quota (see [`extensions-plan.md` Section 4.2](../extensions-plan.md#42-seam-2-zero-copy-shared-memory-importer-pkggvxshm) and [`components/sandbox.md`](sandbox.md) for `Close` teardown ordering).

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

---

## 4. Implementation Map

The tables below map the six extension components to their files; `ext/e2e/` holds the test gates and `scripts/gpu/` holds the renderer build scripts.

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
| `locate.go` | `Locate`, the renderer binary lookup. |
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
| `ext/e2e/gate_gpu_test.go`, `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_gl_test.go` | GPU gates G1 to G3: Vulkan, Chromium, and OpenGL. |
| `ext/e2e/gate_gpu_guard_test.go`, `ext/e2e/gate_gpu_kill_test.go`, `ext/e2e/gate_gpu_webglcts_test.go`, `ext/e2e/webglcts_test.go` | Venus guard, renderer kill, and WebGL CTS runner and helpers. |
| `ext/e2e/gate_browser_test.go`, `ext/e2e/bench_browser_e2e_test.go` | Software-rendering browser gates and browser benchmark. |
| `ext/e2e/harness_test.go`, `ext/e2e/testdata/` | Shared gate test helpers and embedded guest assets. |
| `ext/extensions/gpu/gpuprobe/` | Linux guest probe that exercises the render node and its sysfs tree. |
| `scripts/gpu/build-renderer.sh`, `scripts/gpu/stage_driver.py`, `scripts/gpu/package-renderer.sh` | Renderer build, driver staging, and bundle packaging. |
| `scripts/gpu/gen_vkr_format_table.py`, `scripts/gpu/ci-metal-probe.sh` | A generated table for one virglrenderer patch, and a host GPU diagnostic. |
| Tests | `ext/extensions/gpu/`, `ext/e2e/`. |
