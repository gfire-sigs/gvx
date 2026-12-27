# Research Proposal: GPU Acceleration for Browser and GUI Guests

Linux browser and GUI guests access the host GPU through three layers. These layers are guest Mesa drivers, a virtual DRM render node in the Sentry, and a confined host renderer. The optional `ext/` submodule implements Phase 0 browser gates and headless macOS Phase 2 paths (`rungvx run -gpu=venus` and `-gpu=virgl`) behind `-tags ext_gpu`. On Windows, `-gpu=virgl` runs on the `whpx` backend. `-gpu=venus` on Windows and Phase 3 remain proposals.

| Field | Value |
| :--- | :--- |
| **Status** | Phase 0 browser gates and headless macOS Phase 2 (`-gpu=venus`, `-gpu=virgl`) implemented in `ext/` (`-tags ext_gpu`); `-gpu=virgl` implemented on Windows with `whpx`; `-gpu=venus` on Windows and Phase 3 proposed. |
| **Isolation Tier** | Tier 1: `ext/extensions/gpu/` (`virtgpu`, `gpuproto`, `client`, `gpuprobe`), `ext/workers/gpu-renderer/`, `ext/e2e/`, and `scripts/gpu/`; Tier 2: `pkg/sentry/fsimpl/sys/ext_xplat.go`; Tier 3: existing `seam` in `pkg/sentry/fsimpl/sys/sys.go`. |
| **Target Hosts** | `darwin/arm64` (implemented, headless), `windows/amd64`, `windows/arm64` (proposed); `linux/amd64` and `linux/arm64` optional. |
| **Companion Specifications** | [`architecture.md`](architecture.md), [`components/gpu-extension.md`](components/gpu-extension.md), [`extensions-plan.md`](extensions-plan.md), [`systrap-windows.md`](systrap-windows.md) |

Execution proceeds strictly in phases; each phase begins only after the preceding phase satisfies its exit criterion.

| Phase | Scope | Status |
| :--- | :--- | :--- |
| Phase 0 | Software-rendering baseline gates for Chromium, Playwright, and Electron | Implemented in `ext/e2e/` (`GVX_E2E_BROWSER=1`) on `hvf`; Windows and Linux runs pending |
| Phase 1 | Renderer bring-up without Sentry changes | Done on macOS; Windows `vtest` prototype not started |
| Phase 2 | Virtual DRM render node in Sentry (`ext/extensions/gpu/virtgpu`) plus confined headless host renderer (`ext/workers/gpu-renderer`) | Implemented on macOS (`-gpu=venus` and `-gpu=virgl` behind `-tags ext_gpu`) and on Windows with `whpx` (`-gpu=virgl` only) |
| Phase 3 | Display presentation to the host desktop | Not started |

---

## 1. Scope and Objectives

Target workloads are Chromium-based browsers, browser automation frameworks (Playwright and Puppeteer), and Electron applications. Chromium deprecates automatic WebGL fallback to CPU SwiftShader and requires `--enable-unsafe-swiftshader` when no GPU exists.

| Objective | Requirement |
| :--- | :--- |
| Headless rendering | Headless Chromium renders WebGL and compositing on the host GPU on macOS and Windows. |
| Pure-Go runtime | The `rungvx` binary remains pure Go (`CGO_ENABLED=0`) without linking host C graphics libraries. |
| Opt-in isolation | GPU access is strictly opt-in; default sandboxes retain their existing security posture. |
| Unmodified guests | Guests run unmodified distribution packages (Mesa, Chromium, Electron). |
| Desktop display | A subsequent phase presents guest windows on the host desktop if user demand warrants it. |

Out of scope: GPU machine-learning compute (CUDA, ROCm, Metal compute), hardware video codecs, native macOS/Windows guest apps, and full Linux desktop session managers.

---

## 2. Background and Current Browser State

Linux guest browsers are ELF64 binaries served by the Sentry; they cannot `dlopen` host Mach-O `Metal.framework` or PE `d3d11.dll`. Standard virtualization architectures serialize guest graphics calls into a command stream decoded by a host renderer (`virtio-gpu` paired with `virglrenderer`).

### 2.1 Evidence in `gvx`

Opt-in `ext/e2e/` gates cover Chromium, Playwright, and Electron under software rendering, and Phase 2 added the DRM render node behind `-tags ext_gpu`. Browser benchmarks measure startup, tab creation, and SwiftShader CPU time.

| Aspect | State |
| :--- | :--- |
| Browser and Electron gates | `ext/e2e/gate_browser_test.go` runs Chromium, Playwright, and Electron with software rendering on demand (`GVX_E2E_BROWSER=1`), and `ext/e2e/bench_browser_e2e_test.go` provides benchmarks; no CI job enables them by default. |
| GPU gates | `ext/e2e/gate_gpu_chromium_test.go` and `ext/e2e/gate_gpu_webglcts_test.go` run the `venus` and `virgl` modes on `darwin/arm64` on demand (`GVX_E2E_GPU=1`). |
| `/dev/shm` | Mounted as `tmpfs` with no fixed size limit (inherits Linux's 50% of host RAM default). |
| Registered guest devices | `memdev`, `/dev/kmsg`, `ttydev`, `/dev/fuse`, and `tundev` (`nvproxy`, `rdmaproxy`, `tpuproxy` exist in upstream code but stay unregistered). |
| DRM device (`/dev/dri/*`) | `ext/extensions/gpu/virtgpu` registers `/dev/dri/renderD128` in `-tags ext_gpu` builds; default builds register no DRM device. |
| `fork` + `exec` cost on Windows `systrap` | 6.4 ms (`amd64`) and 22 ms (`arm64`) on hosted runners ([`systrap-windows.md`](systrap-windows.md#39-cross-backend-micro-benchmarks-and-spin-windows)). |

Because Chromium forks separate renderer and GPU utility processes, Windows `systrap` process-creation latency will likely affect tab startup time (inference, not a measurement).

---

## 3. Prior Art

Four existing systems illustrate relevant command-stream translation and confinement designs:

| Project | Host | Guest Driver | Host Renderer | Implication for `gvx` |
| :--- | :--- | :--- | :--- | :--- |
| UTM | macOS | Mesa `virgl` (GL), `venus` (Vulkan) | `virglrenderer` + ANGLE/Metal or MoltenVK | Demonstrates `virgl` over ANGLE/Metal; UTM disabled GPU acceleration by default in v4.1.6 due to guest Mesa bugs and notes Linux desktops fail over `venus`. |
| `libkrun` / `krunkit` | macOS | Mesa `venus` | `virglrenderer` (`venus`) + MoltenVK | Demonstrates Linux Vulkan containers on Apple GPUs (used by Podman Machine). |
| `crosvm` | Linux | Mesa `virgl`, `venus`, cross-domain | Confined `virglrenderer` process | Demonstrates renderer confinement and Wayland forwarding (`sommelier`). |
| WSLg | Windows | Mesa `d3d12` | DirectX 12 via `/dev/dxg` (`dxgkrnl`) | Requires `D3DKMT` calls through `win32k`, which conflict with `gvx`'s Sentry lockdown (inference). |

Phase 1 must verify `virglrenderer` over ANGLE on Direct3D 11 experimentally before Phase 2 commits to it.

---

## 4. Constraints Imposed by `gvx`

| Constraint | Source | Architectural Consequence |
| :--- | :--- | :--- |
| No post-lockdown child processes | `hostlockdown.Apply` | Renderer process must launch prior to lockdown, analogous to the `systrap` stub host. |
| No `win32k` syscalls inside Sentry | `AGENTS.md` Section 3.2 | Direct3D calls must stay confined to the separate renderer process. |
| Pure-Go `rungvx` (`CGO_ENABLED=0`) | `.github/workflows/release.yml` | C graphics libraries (`virglrenderer`, ANGLE) reside in a separate renderer binary communicating over IPC. |
| `hostfs` sockets live in Sentry memory | [`components/hostfs.md`](components/hostfs.md) | Guests cannot connect to host Unix sockets through bind mounts; display protocols need a dedicated socket bridge or TCP. |
| Distinct guest memory models per backend | `hvf`, `whpx`, `systrap` | Zero-copy renderer blob buffers require per-backend `memmap.File` imports. |
| No physical GPU on hosted CI runners | GitHub Actions | Windows CI can test functionally on WARP; macOS hardware testing and performance checks require physical hosts. |
| Upstream diff ceiling (< 5.0% CI) | `tools/upstream` | New packages must register in `tier1Prefixes`; `sysfs` `/sys/class/drm` requires one Tier 3 seam. |

---

## 5. Architecture

The Sentry implements a Linux `virtio_gpu` DRM render node (`/dev/dri/renderD128`). It forwards each command to a separate confined renderer process over a socketpair, and that process alone calls host graphics APIs.

The table states the architecture as implemented; [`components/gpu-extension.md`](components/gpu-extension.md) maps it to files. Sections 5.2 and 5.3 retain the original proposal analysis.

```mermaid
flowchart LR
    subgraph guest["Guest (Linux ELF)"]
        app["Chromium / Electron<br/>(Unmodified Guest Binary)"]
        mesa["Mesa virtio_gpu Driver<br/>(virgl or venus stream)"]
        app -->|"GLES / Vulkan"| mesa
    end

    subgraph sentry["Sentry (Pure Go)"]
        node["/dev/dri/renderD128<br/>(ext/extensions/gpu/virtgpu)"]
        mem["Blob Memory<br/>(pkg/gvx/shm)"]
    end

    subgraph renderer["Confined Host Renderer Process (C)"]
        virgl["virglrenderer<br/>(Stream Decoder)"]
        angle["ANGLE"]
        vk["KosmicKrisp (macOS) or<br/>Host Vulkan"]
        virgl -->|"GLES"| angle
        virgl -->|"Vulkan"| vk
    end

    api["Host GPU API<br/>Metal (macOS) /<br/>Direct3D 11 & Vulkan (Windows)"]

    mesa -->|"DRM ioctl"| node
    node -->|"Unix socketpair"| virgl
    mem <-->|"Shared blob memory"| virgl
    angle -->|"Native GPU"| api
    vk -->|"Native GPU"| api
```

### 5.1 Subsystem Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Guest driver | Unmodified image (`libgl1-mesa-dri`, `mesa-vulkan-drivers`) | Encodes OpenGL ES or Vulkan calls into `virgl` or `venus` streams. |
| Virtual render node | `ext/extensions/gpu/virtgpu` | Registers DRM major `226` at minor `128`, serves 14 DRM and `virtio-gpu` ioctls, and owns GEM handles, blobs, contexts, and `sync_file` fences. |
| Device enumeration | `ext/extensions/gpu/virtgpu/sysfs.go` | Publishes the device's PCI and virtio identity in `/sys` so `libdrm` and Mesa discover `/dev/dri/renderD128`. |
| Blob memory adapter | `pkg/gvx/shm` | Imports renderer shared-memory descriptors into guest memory. |
| Host renderer | `ext/workers/gpu-renderer` | Runs `virglrenderer` on `darwin/arm64`, with `venus` through KosmicKrisp or Metal and `virgl` through Apple OpenGL, inside a Seatbelt profile. |
| IPC transport | `ext/extensions/gpu/gpuproto`, `ext/extensions/gpu/client` | Carries framed messages over one `AF_UNIX` `SOCK_STREAM` socketpair; blob replies pass a shared-memory descriptor. |

### 5.2 Guest DRM Surface

Mesa requires 28 ioctls plus two file types (`dma-buf` and `sync_file`) and `sysfs` entries:

| Group | Requests | Purpose |
| :--- | :--- | :--- |
| DRM core (2) | `DRM_IOCTL_VERSION`, `DRM_IOCTL_GET_CAP` | Reports driver `virtio_gpu` (`SET_CLIENT_CAP` and `GET_UNIQUE` return `EACCES` on render nodes). |
| GEM / PRIME (3) | `GEM_CLOSE`, `PRIME_HANDLE_TO_FD`, `PRIME_FD_TO_HANDLE` | Buffer lifetimes and cross-process dma-buf sharing. |
| Sync objects (12) | `DRM_IOCTL_SYNCOBJ_*` and `EXECBUFFER` fences | GPU-CPU and cross-process synchronization. |
| `virtio-gpu` (11) | `VIRTGPU_{GETPARAM,GET_CAPS,CONTEXT_INIT,RESOURCE_CREATE,RESOURCE_CREATE_BLOB,RESOURCE_INFO,MAP,EXECBUFFER,TRANSFER_TO_HOST,TRANSFER_FROM_HOST,WAIT}` | Context creation, resource transfers, and command submission. |
| File operations | `mmap`, `poll`, `read` | Mapped GEM buffers and completion events. |

The implemented node in Section 5.1 serves 14 of these 28 requests and rejects the rest.

### 5.3 Command Streams, Memory Mapping, and Display Paths

- **`virgl` (OpenGL ES) vs. `venus` (Vulkan)**: Phase 2 begins with `virgl` using explicit `TRANSFER_TO_HOST`/`TRANSFER_FROM_HOST` copies. `venus` eliminates host ANGLE translation but requires `VIRTGPU_PARAM_RESOURCE_BLOB` and host-visible memory export across `hvf` (`hv_vm_map` 16 KiB aligned), `whpx` (`WHvMapGpaRange`), and Windows `systrap` (`sectionCache` imported handles).
- **Renderer confinement**: Launched per sandbox before `hostlockdown.Apply()`, with no handle granting write access to Sentry memory. Windows applies a Low-integrity restricted token, one-process job, and file denial while allowing `dxgi.dll`/`d3d11.dll`; macOS applies Seatbelt denying forks, writes, and network while permitting Metal `iokit-open`; optional Linux uses `seccomp` and namespaces.
- **Display options (Phase 3)**: X11 over TCP copies every frame (~2 GB/s at 4K 60 Hz; MIT-SHM does not cross hosts); VNC encodes and decodes every frame; RDP/VAIL (WSLg) lacks a `gvx` shared-memory client path; a Wayland cross-domain bridge enables zero-copy blob presentation at the cost of per-OS host compositors.

---

## 6. Security Analysis

Adding a C renderer that parses guest command streams and calls host GPU drivers enlarges the sandbox attack surface.

| Threat | Evidence | Mitigation |
| :--- | :--- | :--- |
| Memory corruption in `virglrenderer` | [CVE-2019-18389](https://access.redhat.com/security/cve/cve-2019-18389) (heap overflow), [CVE-2022-0135](https://access.redhat.com/security/cve/cve-2022-0135) (out-of-bounds write). | Isolate renderer per sandbox under OS confinement; pin and update versions. |
| Host GPU driver defects | Drivers execute in the host kernel or privileged graphics services. | Keep GPU acceleration strictly opt-in and document the trade-off. |
| Resource exhaustion | Malicious guests can allocate excessive VRAM or stall fences. | Cap resource memory and submission size in Sentry; time out stalled contexts. |
| Cross-sandbox leakage | Shared GPU processes risk context leaks. | Strictly one renderer process per sandbox. |

---

## 7. Corrections to an Earlier Draft

| Earlier Claim | Corrected Finding | Basis |
| :--- | :--- | :--- |
| ~10 Sentry ioctls suffice | 28 ioctls plus dma-buf, `sync_file`, and `sysfs` enumeration are needed. | Section 5.2 |
| Chromium enables GPU automatically | GPU blocklists may disable `virgl` without `--ignore-gpu-blocklist`. | Inference; tested in Phase 1 |
| Tens-of-times speedup across automation | Applies to WebGL; rasterization, PDFs, and screenshots remain partly CPU-bound. | Measured in Phase 0 |
| Guest sockets reach host X11/Wayland directly | `hostfs` sockets stay in Sentry memory; host display requires TCP or a bridge. | Section 4 |
| Zero-copy 4K60 over X11 | X11 over TCP copies every frame; zero copy needs blobs plus a compositor bridge. | Section 5.3 |
| `/dev/shm` capped at 64 MB | `gvx` mounts `/dev/shm` with Linux's 50% host RAM default. | `pkg/gvx/kernel_runner.go` |
| Licenses fit Apache-2.0 | `virglrenderer` (MIT), ANGLE (BSD-3-Clause), and MoltenVK (Apache-2.0) are compatible. | Upstream licenses |

---

## 8. Risks and Phased Exit Criteria

| Risk | Mitigation | Tested In |
| :--- | :--- | :--- |
| Software-rendered browsers fail on a backend | Fix core Sentry or backend defects first. | Phase 0 |
| Speedup over SwiftShader is below threshold | Halt after Phase 0 or Phase 1. | Phases 0 and 1 |
| `virglrenderer` + ANGLE/D3D11 unstable on Windows | Evaluate `venus` on host Vulkan or retain CPU rendering on Windows. | Phases 1 and 2 |
| Multi-layer translation rendering bugs | Gate on a WebGL conformance subset. | Phases 1 and 2 |
| C build and archive overhead | Build and distribute renderer as a separate optional archive. | Phase 2 |

### 8.1 Phase 0: Baseline Software Gates

1. Add `e2e/` gates for headless Chromium, Playwright (screenshot and PDF), and Electron across `hvf`, `whpx`, Windows `systrap`, and Linux `systrap`.
2. Measure browser startup, tab spawn cost, and SwiftShader CPU share (`--enable-unsafe-swiftshader`).
3. Define the minimum SwiftShader time share and speedup threshold justifying Phase 1.

### 8.2 Phase 1: `vtest` Socket Prototype

> [!CAUTION]
> Execute the `vtest` prototype only on a local development machine with trusted test pages. The prototype server parses guest graphics streams in unconfined C code.

1. Build `virglrenderer` + ANGLE on macOS and port `vtest` to Windows.
2. Relay guest `vtest` Unix traffic over NAT TCP to the host prototype.
3. Run a WebGL conformance subset and Phase 0 workloads on `virgl` (deferring `venus` to Phase 2).
4. Proceed to Phase 2 only if conformance passes and rendering speedup clears the Phase 0 threshold.

### 8.3 Phase 2: Virtual Render Node and Confined Renderer

1. Implement `ext/extensions/gpu/virtgpu`, `sysfs` DRM entries, IPC transport, and the separate renderer binary.
2. Launch and confine the renderer prior to `hostlockdown.Apply()`, with negative confinement tests.
3. Enforce resource caps and fence timeouts; add blob resources before testing `venus` (MoltenVK and host Vulkan).
4. Ship the renderer as a separate archive; gate Windows CI on WARP and verify macOS manually on physical hardware.

### 8.4 Phase 3: Desktop Display Output

1. Publish a quantitative comparison of display options and target 1080p/4K frame rates.
2. Implement the selected bridge or compositor and verify an Electron window on macOS and Windows.

---

## 9. Open Questions and External Sources

| Open Question | Resolved In |
| :--- | :--- |
| Does Chromium run multi-process sandboxing in `gvx`, or require `--no-sandbox`? | Phase 0 |
| What fraction of target automation time is spent in SwiftShader? | Phase 0 |
| Does `virglrenderer` + ANGLE/D3D11 pass the WebGL conformance subset? | Phase 1 |
| Does `venus` run reliably on Windows `amd64` and `arm64` vendor Vulkan drivers? | Phase 2 |
| Which Windows confinement policy retains Direct3D 11 functionality? | Phase 2 |
| Do users require headed desktop windows beyond headless rendering? | Before Phase 3 |

External references: [Linux `virtgpu_drm.h`](https://github.com/torvalds/linux/blob/master/include/uapi/drm/virtgpu_drm.h), [`virglrenderer`](https://gitlab.freedesktop.org/virgl/virglrenderer), [ANGLE](https://chromium.googlesource.com/angle/angle), [UTM Graphics](https://github.com/utmapp/UTM/blob/main/Documentation/Graphics.md), [UTM v4.1.6](https://github.com/utmapp/UTM/releases/tag/v4.1.6), [`krunkit`](https://github.com/containers/krunkit), [WSLg](https://github.com/microsoft/wslg), [CVE-2019-18389](https://access.redhat.com/security/cve/cve-2019-18389), [CVE-2022-0135](https://access.redhat.com/security/cve/cve-2022-0135), and [Chromium SwiftShader](https://chromium.googlesource.com/chromium/src/+/main/docs/gpu/swiftshader.md).
