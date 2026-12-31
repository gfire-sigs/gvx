# GPU Renderer (`gvx-gpu-renderer`)

`ext/workers/gpu-renderer/` builds the `gvx-gpu-renderer` worker executable for macOS and Linux. The macOS bundle (`darwin/arm64`) adds the `libvulkan.dylib` shim, links `virglrenderer` (`venus` and `vrend`) and `libepoxy` statically, and bundles KosmicKrisp (`libvulkan_kosmickrisp.dylib`). The Linux build (`linux/amd64`, `linux/arm64`) is a VirGL-only EGL/GBM worker with seccomp confinement. The two platforms share the protocol, wire, self-test, and `virglrenderer` sources under `src/`.

## Build Modes (Descriptive Module)

`scripts/gpu/build-renderer.sh` reads all pinned source commits, archive digests, and Homebrew pins from [`third_party.lock`](third_party.lock). It supports three driver sources through `--driver-source`.

| Driver source | Driver origin | Intended use |
| :--- | :--- | :--- |
| `pinned` (default) | SHA-256-verified Homebrew bottles (`BOTTLE.*` in `third_party.lock`) | Local development and `ci.yml` validation |
| `mesa-source` | Pinned Mesa tarball (`DRIVER_SOURCE_*`) with `patches/mesa/*.patch` | Release archives (`release.yml`) and full WebGL conformance runs |
| `homebrew` | Local unpinned Homebrew formulas | Local experiments only; `package-renderer.sh` rejects it |

When `build-renderer.sh` stages a driver into `build/gpu/cache/`, it writes SHA-256 digests of every staged output file to `.gvx-stage.sha256`. On later runs, the script verifies that manifest before reusing the cached directory and rebuilds the staged driver on any missing file or digest mismatch.

[Mesa](patches/mesa/README.md) and [virglrenderer](patches/virglrenderer/README.md) patch notes document the pinned driver patches.

## Release Reproducibility and Toolchain Pins (Descriptive Module)

In `--driver-source mesa-source` mode, Meson links static archives and bitcode from four Homebrew formulas (`llvm`, `libclc`, `spirv-llvm-translator`, and `spirv-tools`) into `libvulkan_kosmickrisp.dylib`. Release reproducibility therefore depends on matching those exact Homebrew toolchain versions in addition to the Mesa source tarball and patches.

`third_party.lock` pins each required formula version under `TOOLCHAIN.<formula>.version`. Both `scripts/gpu/build-renderer.sh` and `scripts/gpu/stage_driver.py` compare `brew list --versions <formula>` against the pinned version and fail on any mismatch. The scripts record the verified versions as `BUILD_TOOL` lines in `BUILDINFO`.

The version pin is a host check that fails closed; it does not download a pinned toolchain. When Homebrew updates one of the four formulas, the `release.yml` build fails until a maintainer updates `third_party.lock`. Run a `mesa-source` build with the new pins before you push a release tag. An old tag cannot be rebuilt after Homebrew removes the pinned formula version.

## Build and Verification Procedure (Procedural Module)

Run these steps on an Apple Silicon host with macOS 26 or later.

1. Install the build tools `meson`, `ninja`, and `pkgconf`.
2. For a `mesa-source` build, install `cmake`, `llvm`, `libclc`, `spirv-llvm-translator`, and `spirv-tools`.
3. Run `scripts/gpu/build-renderer.sh` to create the bundle in `build/gpu/gvx-gpu-renderer/`.
4. Run the `venus` self-test.
5. Verify that the `venus` self-test prints `selftest: PASS`.
6. Run the `virgl` self-test.
7. Verify that the `virgl` self-test prints `selftest: PASS`.

```bash
scripts/gpu/build-renderer.sh
build/gpu/gvx-gpu-renderer/bin/gvx-gpu-renderer --selftest
build/gpu/gvx-gpu-renderer/bin/gvx-gpu-renderer --selftest --mode=virgl
```

## Linux Build Dependencies (Descriptive Module)

The Linux worker is a C11 Meson/Ninja program for glibc. `src/confine.h` rejects musl and other libcs at compile time because the thread filter matches glibc `clone` flags; musl uses `CLONE_DETACHED` and is not verified. It uses the system EGL, GBM, Epoxy, Python YAML, pkg-config, and GCC packages below. libdrm is auto-detected by virglrenderer, and the GPU-free confinement test needs no DRM header. The pinned `virglrenderer` subproject sets `venus=false`, `vrend=true`, and empty `platforms=`, building only VirGL with Venus, video, and EGL/GLX winsys disabled.

## Linux Runtime Constraints (Descriptive Module)

The worker opens one host DRM render node (`/dev/dri/renderD128` by default or `GVX_GPU_RENDER_NODE`) and rejects card or generic devices. It fails startup with `GVX_GPU_EXIT_INIT` if another DRM or accel node remains after EGL initialization. A required renderer context that fails to create or bind after initialization also exits with `GVX_GPU_EXIT_INIT` instead of reporting success. Before serving, it assigns explicit retained descriptor roles, installs default-deny TSYNC seccomp, and verifies matching pre- and post-filter snapshots, or exits with `GVX_GPU_EXIT_CONFINE`. Its watchdog samples `VmHWM` since worker exec from `/proc/self/status` every `GVX_GPU_WATCHDOG_PERIOD_MILLIS` and enforces `--memory-limit` plus `GVX_GPU_WATCHDOG_HEADROOM_BYTES`. It exits with `GVX_GPU_EXIT_MEMORY_LIMIT` above the limit or `GVX_GPU_EXIT_CONFINE` after repeated sample failure, without blocking on stderr. See [`docs/components/gpu-extension.md`](../../../docs/components/gpu-extension.md#3-component-limits) and the selftests for invariants and test coverage.

## Linux Build and Verification (Procedural Module)

The Linux build uses the pinned `virglrenderer` checkout from [`third_party.lock`](third_party.lock). `scripts/gpu/build-renderer.sh` applies the macOS patch series and driver staging, which the Linux flow does not edit or run.

> [!IMPORTANT]
> This procedure builds from source. `meson test` needs no GPU. The worker's `--selftest` needs `/dev/dri/renderD128`, but does not start a guest.

1. Install the Meson, Ninja, pkg-config, C compiler, Python YAML, and graphics development packages.
2. Read the pinned `virglrenderer` URL and commit from [`third_party.lock`](third_party.lock), then clone and detach that commit in Meson's `subprojects/` directory.
3. Configure and compile the worker from the repository root.
4. Run the host-side Meson test. It needs no render node.
5. Point an `ext_gpu` `rungvx` at the built worker, or set `GVX_GPU_RENDERER`.

On Debian/Ubuntu, install the build dependencies with:

```bash
# 1. Build dependencies (Debian/Ubuntu package names).
sudo apt-get install --no-install-recommends \
  meson ninja-build pkg-config gcc libc6-dev python3-yaml \
  libegl-dev libgbm-dev libepoxy-dev libdrm-dev
```

```bash
# 2. Fetch the pinned virglrenderer checkout. third_party.lock has dotted
#    TOOLCHAIN.* and BOTTLE.* keys that a shell cannot source. Read the two
#    simple keys with sed instead of sourcing the file.
lock=ext/workers/gpu-renderer/third_party.lock
url=$(sed -n 's/^VIRGLRENDERER_URL=//p' "$lock")
commit=$(sed -n 's/^VIRGLRENDERER_COMMIT=//p' "$lock")
mkdir -p ext/workers/gpu-renderer/subprojects
git clone "$url" ext/workers/gpu-renderer/subprojects/virglrenderer
git -C ext/workers/gpu-renderer/subprojects/virglrenderer checkout --detach "$commit"
```

```bash
# 3. Configure and compile. build_info is an optional label of at most 55 bytes.
meson setup build/linux ext/workers/gpu-renderer -Dbuild_info=linux-virgl
meson compile -C build/linux
```

The executable is `build/linux/gvx-gpu-renderer`. Meson 1.3 or newer is required; the verified host used Meson 1.7.0, Ninja 1.12.1, and GCC 14.2.0 on Debian 13.

```bash
# 4. Host-side verification: the seccomp confinement test needs no render node.
meson test -C build/linux
```

The tests print `1/3 confine-linux-seccomp OK`, `2/3 egl-gbm-linux OK`, and `3/3 watchdog-linux-memory OK`, with `Ok: 3`. The confinement and watchdog tests need glibc and no graphics development headers beyond libc. The EGL/GBM callback test uses the installed EGL, GBM, and Epoxy headers and libraries. None of the tests needs a render node. The worker's `--selftest` opens EGL/GBM and fails without `/dev/dri/renderD128`, so it is not hardware-free.

```bash
# 5. Wire an ext_gpu rungvx to the locally built worker.
rungvx run -gpu=virgl -gpu-renderer="$PWD/build/linux/gvx-gpu-renderer" IMAGE [COMMAND...]
```

On Linux only `-gpu=virgl` runs, on `kvm` or `systrap`, and needs guest Mesa (`libgl1-mesa-dri`, `libegl-mesa0`). `auto` resolves to `systrap`, which needs 4 KiB host pages with sub-block mode off. On a 4 KiB host with usable `/dev/kvm`, pass `--backend=kvm` explicitly. `-gpu-renderer` or `GVX_GPU_RENDERER` locates the worker, and only the worker opens the host render node. See [`docs/cli.md`](../../../docs/cli.md#415-gpu-extension--tags-ext_gpu) Section 4.15 for limits and search paths.
