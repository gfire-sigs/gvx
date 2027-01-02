# Environment Variables

This reference lists the `GVX_*` environment variables that a user, an embedder, a test, or a build script can set. Each row names the files that read the variable. When a file reads a variable through a constant, the row also lists the file defining that constant.

When adding a `GVX_*` variable, list every reader in the `Source` column. `go run ./tools/upstream -mode=doccheck` checks the table against the code in both directions, including stale file references.

`doccheck` scans Go files and scripts ending in `.sh`, `.bash`, `.bats`, `.ps1`, `.py`, `.js`, `.mjs`, and `.ts`. It detects literal names, Go constants holding those names, and script lookups (`process.env`, `$`, `printenv`, `$env:`, `environ`, `getenv`). The scanner does not detect dynamic runtime variable names or `os.ExpandEnv` calls. It skips workflows, Makefiles, C sources, and scripts with other suffixes.

Variables set exclusively by tests for child processes are omitted from this reference. Matching CLI flags take precedence over environment variables.

---

## 1. Runtime Switches

These variables configure or trace a running sandbox.

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_DEBUG_LOG` | Any value prints the Sentry kernel log on stderr. `2` adds debug lines, including unresolved guest faults. | Off | `pkg/gvx/kernel_runner.go` |
| `GVX_STRACE` | Any value traces guest Linux system calls and return values on stderr. | Off | `pkg/gvx/kernel_runner.go` |
| `GVX_DIRECT_MMAP` | `off`, `0`, or `false` serves read-only and private `hostfs` mappings from the chunk cache instead of mapping the host file directly. Applies only on 4 KiB Linux `systrap` mounts without `noexec`. | On on 4 KiB Linux `systrap`; off elsewhere | `pkg/gvx/chunkmemory.go` |
| `GVX_HUGEPAGES` | Linux (excluding Android and 16 KiB hosts): selects host transparent huge page use for the Sentry memory file. `auto` follows host `shmem_enabled` and `defrag` as `runsc` does. `on` also requests huge pages when `shmem_enabled` is `advise` and `defrag` is `madvise`, `defer+madvise`, or unknown. `off` never requests them. | `auto` | `pkg/gvx/hugepages.go` |
| `GVX_SYSTRAP_TRACE` | Windows `systrap` trace level: `1` prints guest exception stops; `2` adds patched-trap stops and a 3 s stub state dump; `3` prints exception stops and dumps without patched traps; `4` adds 5 ms hot-PC sampling to `3`. | Off | `pkg/sentry/platform/systrap/debug_windows.go` |
| `GVX_SYSTRAP_FASTPATH` | Windows `systrap`: `1` requires the fast path and fails `New` when its self-test fails; `0` disables the fast path. | Try the fast path and fall back to the debug path | `pkg/sentry/platform/systrap/fastpath_windows.go` |
| `GVX_SYSTRAP_SPIN_US` | Windows `systrap` spin windows as `stub,sentry` in microseconds. An invalid value fails `New`. | `64,8` | `pkg/sentry/platform/systrap/spin_windows.go` |
| `GVX_SYSTRAP_SUBBLOCKS` | Linux `systrap`: `1` runs the 16 KiB sub-block layer on a 4 KiB host to exercise the 16 KiB host code path in CI. | On only when the host page size exceeds 4 KiB | `pkg/sentry/platform/systrap/subblock_xplat.go`, `pkg/gvx/chunkmemory.go` |
| `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING` | Linux `amd64` `systrap`: `1`, `true`, or `on` disables `usertrap` syscall patching and routes guest syscalls through the `SIGSYS` trap path (syscall user dispatch or seccomp). `0`, `false`, or `off` overrides gVisor host-kernel detection (host-sealed `[0x60000, 0x70000)` pages still disable patching). `auto` detects gVisor host kernels via `uname(2)`. Unknown values warn and fall back to `auto`. | `auto` (on inside gVisor; off elsewhere) | `pkg/sentry/platform/systrap/unmap_regions_xplat.go` |
| `GVX_ALLOW_NO_HYPERVISOR` | `1` lets `--backend=auto` and checkpoint restore accept Windows `systrap`. Hypervisor tests skip when the hypervisor is absent. | Off | `pkg/gvx/sandbox.go`, `pkg/gvx/restore.go`, `internal/hvtest/hvtest.go`, `pkg/gvx/extension_conformance_test.go`, `pkg/sentry/platform/hvf/hvf_darwin_test.go`, `pkg/sentry/platform/hvf/hypervisor_darwin_test.go`, `e2e/sandbox_e2e_test.go`, `pkg/gvx/sandbox_hw_test.go`, `pkg/rungvx/main_hw_test.go`, `pkg/gvx/guest_features_darwin_arm64_test.go`, `pkg/gvx/vdso_hvf_darwin_test.go` |

`gvx` sets these four internal variables for child processes; only `GVX_HVF_SIGNED` documents a caller override.

| Variable | Set By | Purpose | Source |
| :--- | :--- | :--- | :--- |
| `GVX_SYSTRAP_STUBHOST` | The Windows `systrap` platform | Marks the re-executed process running the Windows `systrap` stub host loop. | `pkg/sentry/platform/systrap/stubhost_windows.go` |
| `GVX_HVF_SIGNED` | The `hvf` platform | Marks the re-executed binary carrying the hypervisor entitlement to prevent re-signing. Setting any value before launch disables self-signing. | `pkg/sentry/platform/hvf/entitlement_darwin.go`, `pkg/sentry/platform/hvf/entitlement_darwin_test.go` |
| `GVX_HVF_TEMP_DIR` | The `hvf` platform | Temporary directory holding the self-signed binary. | `pkg/sentry/platform/hvf/entitlement_darwin.go` |
| `GVX_HELPER_HANDLES` | Windows helper launcher | Lists the inherited handles of a helper process in decimal, separated by commas. The GPU renderer worker for Windows finds its pipes there. | `pkg/gvx/helperhandles/helperhandles.go`, `ext/workers/gpu-renderer-windows/main_windows.go`, `ext/workers/gpu-renderer-windows/program_windows_test.go`, `ext/workers/gpu-renderer-windows/compiler_windows_test.go`, `ext/extensions/gpu/client/client_windows_test.go`, `pkg/gvx/helper_proc_windows_test.go` |

---

## 2. CLI and SDK Inputs

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_CONTROL_SOCKET` | Default control socket for control subcommands when `-S` and `-n` are omitted. | Error naming `-S` and `-n` | `pkg/rungvx/control_client.go` |
| `GVX_CONTROL_TOKEN` | Control token when `--token` is empty. | Empty | `pkg/rungvx/control_client.go` |
| `GVX_KEEP_BLOBS` | Sets the default for `-keep-blobs` to `true` (`1`, `true`, `yes`, or `on`). | `false` | `pkg/rungvx/imagecmd.go` |
| `GVX_VOLUME_DIR` | Named-volume directory when `-volume-dir` and `-cache-dir` are omitted; also derives the ephemeral-volume root. | Host's user-data directory | `pkg/gvx/volume_dir.go`, `pkg/gvx/ephemeral_volume.go` |
| `GVX_GPU_DRIVER_VERSION` | Supported nvproxy driver version to use when the host NVIDIA driver is unsupported; `--gpu-driver-version` overrides it. Needs `--gpus`. | Empty: the host driver must be supported | `ext/extensions/nvproxy/driver.go`, `ext/extensions/nvproxy/plugin.go` |
| `GVX_GPU_ALLOW_LANDLOCK_V4` | `1` or `true` accepts `--gpus` under a host lockdown with Landlock ABI v4, which lacks `IOCTL_DEV`, and warns on each run that nvproxy's ioctls can also reach device nodes inside mounted host directories. Needs `--gpus`. | Empty: Landlock ABI v5 or later is required | `ext/extensions/nvproxy/driver.go`, `ext/extensions/nvproxy/plugin.go` |
| `GVX_GPU_RENDERER` | Path to `gvx-gpu-renderer`; restricts lookup to this path when set. | `gvx-gpu-renderer/bin/gvx-gpu-renderer` beside `rungvx`, then `../libexec/gvx-gpu-renderer/bin/gvx-gpu-renderer` | `ext/extensions/gpu/client/options.go`, `ext/extensions/gpu/client/locate.go`, `ext/e2e/gate_gpu_test.go`, `ext/e2e/gate_gpu_webglcts_test.go`, `ext/extensions/gpu/client/gpurendertest/gpurendertest.go`, `ext/extensions/gpu/plugin_darwin_test.go`, `cmd/gvx-viewer/gate/android.sh` |
| `GVX_GPU_RENDER_NODE` | Linux only (not Android): the host DRM render node that `gvx-gpu-renderer` opens through EGL/GBM and virglrenderer. The worker opens one real render node (DRM major 226, render minor 128+), rejecting card nodes; see [component limits](components/gpu-extension.md#3-component-limits) for EGL/GBM admission. The Go client passes the operator value through the worker's scrubbed environment and supplies the default when unset. This selects the GPU node; `GVX_GPU_RENDERER` selects the worker binary. The Sentry never opens the node and receives no host device grant. | `/dev/dri/renderD128` | `ext/extensions/gpu/client/options.go`, `ext/extensions/gpu/client/driverenv_linux.go` |
| `GVX_RUNGVX` | Path to the `rungvx` executable for `gvx-viewer device` and the `gvx-viewer` Android tests. | `gvx-viewer device`: next to its own executable, then `PATH`. Tests: required. | `cmd/gvx-viewer/gate/android.sh`, `cmd/gvx-viewer/device/sandbox.go` |
| `GVX_DEVICE_DIR` | Folder for the definitions and other files of `gvx-viewer device`, such as logs. | `gvx/devices` in the user's data folder | `cmd/gvx-viewer/device/device.go` |

---

## 3. CI and Test Gates

CI sets some of these variables to select and shape test suites. The others are opt-in switches for targeted runs. `1` enables a test unless the row says otherwise. A test that needs a registry skips when the registry is unreachable, unless `GVX_E2E_REQUIRE_NETWORK` is set.

`ext.yml` and `release.yml` read the GitHub repository variable `GVX_CI_METAL` (not an environment variable). When set to `1`, both workflows run the renderer self-test, and `ext.yml` also runs renderer-backed GPU package tests.

### 3.1 `e2e/` Gates

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_E2E_OFFLINE` | `1` skips every test that pulls an image, without a registry probe. | Probe the registry and skip when it is unreachable | `e2e/sandbox_e2e_test.go`, `e2e/docker_build_e2e_test.go`, `e2e/gate_binder_test.go`, `e2e/gate_android_boot_test.go`, `internal/acceptprog/acceptprog.go`, `internal/acceptprog/browsertools.go`, `internal/acceptprog/gpudebs.go`, `internal/acceptprog/k8stools.go`, `ext/e2e/harness_test.go`, `ext/e2e/webglcts_unit_test.go` |
| `GVX_E2E_REQUIRE_NETWORK` | Any value in `e2e/` and `1` in `ext/e2e/` turn a download or registry failure into a test failure. | Skip on failure | `e2e/sandbox_e2e_test.go`, `e2e/gate_android_boot_test.go`, `internal/acceptprog/acceptprog.go`, `internal/acceptprog/browsertools.go`, `internal/acceptprog/k8stools.go`, `ext/e2e/harness_test.go` |
| `GVX_E2E_REQUIRE_KVM` | `1` fails Linux KVM tests instead of skipping when `/dev/kvm` is unavailable. `pkg/gvx` and `e2e/` also count a `-race` build as unavailable, since `pkg/gvx` refuses KVM there. | Skip on Linux when unavailable | `e2e/sandbox_e2e_test.go`, `e2e/nested_gvx_linux_test.go`, `pkg/gvx/platform_kvm_linux_test.go`, `pkg/gvx/exttest/exttest.go`, `pkg/sentry/platform/kvm/mmap_defer_amd64_nocgo_xplat_test.go` |
| `GVX_PREBUILT_DIR` | Directory of prebuilt guest binaries. A missing file fails the test. `e2e/sandbox_e2e_test.go` and `e2e/nested_gvx_linux_test.go` also look there for a prebuilt `rungvx` binary. | Build with the Go toolchain | `internal/acceptprog/acceptprog.go`, `e2e/sandbox_e2e_test.go`, `e2e/nested_gvx_linux_test.go` |
| `GVX_E2E_DIND_CACHE_DIR` | Layer cache of the `docker:dind` tests. | Shared temporary directory | `e2e/docker_build_e2e_test.go` |
| `GVX_E2E_CPUMAX_CHECKS` | Comma-separated `cpumaxprobe` checks that `TestE2ECPUMaxEnforcement` runs. | All checks | `e2e/cpumax_e2e_test.go` |
| `GVX_E2E_ANDROID` | `1` runs the Android guest gates against `redroid/redroid:16.0.0_64only-latest`. `TestE2EGateAndroidServiceManager` runs the unmodified `servicemanager` over binder. `TestE2EGateAndroidBoot` boots the image to `sys.boot_completed=1`. `TestE2EGateAndroidStream` boots the image in its stream mode and verifies the input devices, the VNC server port, and `input.touch`. The boot and stream gates skip unless the automatic backend is whpx or hvf. All three gates skip on hosts other than `amd64` and with `GVX_E2E_OFFLINE=1`. | Skip | `e2e/gate_binder_test.go`, `e2e/gate_android_boot_test.go` |
| `GVX_E2E_BENCH` | `1` runs `TestE2EMicroBench`. | Skip | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_BENCH_REPEAT` | Repetitions of each micro-benchmark. A value below `1` fails the test. | `3` | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_BENCH_ONLY` | Comma-separated names of the micro-benchmarks to run. | All | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_BENCH_IOURING` | `on` or `both` runs the micro-benchmarks with `io_uring` and adds the cases that compare it with plain system calls. | `off` | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_THROUGHPUT_MIB` | Enables `TestE2ENATThroughput` and sets the transfer size in MiB. | Skip | `e2e/nat_throughput_e2e_test.go` |
| `GVX_E2E_LIBURING` | `1` runs the liburing conformance gate `TestE2ELiburingConformance`. It then fails without a reachable registry or a working backend. | Skip | `e2e/iouring_liburing_e2e_test.go` |
| `GVX_E2E_LIBURING_VERSION` | liburing release that the gate builds. | `2.9` | `e2e/iouring_liburing_e2e_test.go` |
| `GVX_E2E_LIBURING_SHA256` | SHA-256 of the source archive of a release without a profile in `e2e/testdata/liburing`. The gate refuses it for a release with a profile. | Unset | `e2e/iouring_liburing_e2e_test.go` |
| `GVX_E2E_LIBURING_TESTS` | Comma-separated liburing tests that the gate runs. An unknown name fails the gate. | All built tests | `e2e/iouring_liburing_e2e_test.go` |
| `GVX_E2E_LIBURING_CACHE_DIR` | Persistent cache directory for the liburing builds. | Directory that lasts for one test run | `e2e/iouring_liburing_build_test.go` |
| `GVX_E2E_CONFORMANCE` | `1` runs the Sonobuoy conformance tests (15 minutes or longer). | Skip | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_CONFORMANCE_FOCUS` | Replaces the focus expression of the Services conformance test. The minimum passed count becomes `1`. | `\[sig-network\] Services.*\[Conformance\]`, at least 10 passed | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_CONFORMANCE_PROBE` | Any value starts a pod and node connectivity probe. | No probe | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_CONFORMANCE_K3S_ARGS` | Extra arguments passed to `k3s server`. | Empty | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_NATIVE_K3S` | `1` runs `TestE2EK3sMultiNodeMixedKernels`, which installs and removes `k3s` on the host with `sudo`. | Skip | `e2e/k3s_multinode_e2e_test.go` |
| `GVX_E2E_K3S_TRACE` | Any value copies the transcript of each `k3s` guest to stderr. | Off | `e2e/k3s_multinode_e2e_test.go` |

### 3.2 GPU and Browser Gates (`ext/`)

These gates run in `ext/e2e/` and pull images of roughly 1 GB. Consult [`components/gpu-extension.md`](components/gpu-extension.md) for the extension file map.

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_E2E_GPU` | `1` enables the GPU gates on `darwin/arm64` and the OpenGL gate on `linux/amd64` and `linux/arm64`. Set `GVX_GPU_RENDERER` to the worker binary. | Skip | `ext/e2e/gate_gpu_test.go` |
| `GVX_E2E_GPU_MODES` | Comma-separated GPU modes that the gates run: `venus`, `virgl`. | Both | `ext/e2e/gate_gpu_test.go` |
| `GVX_E2E_ARTIFACT_DIR` | Base directory for gate records (overwrites prior records for the same gate). | Test temporary directory | `ext/e2e/gate_gpu_test.go` |
| `GVX_E2E_GPU_CHROMIUM_FLAGS` | Overrides Chromium flags for the `venus` pass. | `--use-angle=vulkan --ignore-gpu-blocklist --disable-vulkan-surface` | `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_GPU_CHROMIUM_VIRGL_FLAGS` | Overrides Chromium flags for the `virgl` pass. | `--use-gl=angle --use-angle=gl-egl --ignore-gpu-blocklist` | `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_WEBGL_CTS` | Scope of the WebGL CTS run: `subset` (or `1`), `full`, or `full-deqp`. | Skip | `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_WEBGL_CTS_PAGES` | Comma-separated selectors that replace the subset list. The run is recorded as a diagnosis run. | Scope list or subset file | `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_BROWSER` | `1` enables the Chromium, Playwright, and Electron browser gates. | Skip | `ext/e2e/gate_browser_test.go` |
| `GVX_E2E_BROWSER_BENCH` | `1` runs `TestE2EBrowserBench`. It also needs `GVX_E2E_BROWSER=1`. | Skip | `ext/e2e/bench_browser_e2e_test.go` |
| `GVX_LIBDRM_DIR` | `libdrm` source directory for `TestABITableIsCurrent`. | Skip | `ext/extensions/gpu/virtgpu/abi_test.go` |
| `GVX_G2_NAV_TIMEOUT_MS` | Diagnostic override for browser navigation timeouts in the Chromium gate; forwarded into the guest browser script. | 30000 ms per browser | `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/testdata/gpu/gpu-webgl.js` |

### 3.3 Shim Interoperability Tests

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_SHIM_BINARY` | Absolute path to the shim binary under test. The containerd interop test and `tools/shiminterop` skip without it. | The test binary itself | `internal/gvxshim/process_test.go`, `internal/gvxshim/interop_linux_test.go`, `tools/shiminterop/shim_manager_linux_test.go` |
| `GVX_CONTAINERD_BINARY` | Absolute path to the containerd daemon. Set alongside `GVX_SHIM_BINARY` to run the interop test. | Skip | `internal/gvxshim/interop_linux_test.go` |

### 3.4 Test Probes and Stress Knobs

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_PROBE_LAYOUT` | Enables the stub layout measurement. The value is the stub count. | Skip | `pkg/sentry/platform/systrap/probe_layout_windows_test.go` |
| `GVX_PROBE_BRINGUP` | Enables the stub bring-up measurement. The value is the number of requests. | Skip | `pkg/sentry/platform/systrap/probe_bringup_windows_test.go` |
| `GVX_SLOT_STRESS_SECONDS` | Duration for the Windows `systrap` fast-path slot stress test. A positive value overrides the default. | `3` seconds | `pkg/sentry/platform/systrap/fastisland_reclaim_windows_test.go` |
| `GVX_IOURING_MATRIX_DUMP` | Directory for one `<mode>.tsv` result table per mode of the `io_uring` off-task matrix. | No dump | `pkg/sentry/syscalls/linux/iouring_offtask_matrix_xplat_test.go` |
| `GVX_IOURING_MATRIX_KINDS` | Regular expression that selects the file kinds of the off-task matrix. | All kinds | `pkg/sentry/syscalls/linux/iouring_offtask_matrix_xplat_test.go` |
| `GVX_UPDATE_OFFTASK_FIXTURE` | `1` rewrites the EROFS image of the off-task matrix instead of comparing it. | Compare | `pkg/oci/offtask_fixture_test.go` |
| `GVX_IOURING_PATH_ROOT` | Parent directory for the temporary directories of the `iouringprobe` path tests. | `os.TempDir()` | `internal/acceptprog/iouringprobe/path.go` |
| `GVX_GATE_PORT` | Host port forwarded to the guest VNC server during viewer tests. | `5901` | `cmd/gvx-viewer/gate/run.sh`, `cmd/gvx-viewer/gate/android.sh` |
| `GVX_CACHE_DIR` | Image cache passed to `rungvx -cache-dir` by the viewer tests. | Default `rungvx` cache | `cmd/gvx-viewer/gate/run.sh`, `cmd/gvx-viewer/gate/android.sh` |

[`systrap-windows.md`](systrap-windows.md#11-reproduction-procedures) shows the commands that use the two probes.

---

## 4. Build Script Knobs

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_GOPROXY` | Module proxy for hermetic builds. | `https://proxy.golang.org/` | `scripts/repro-build.sh`, `scripts/slim-build.sh` |
| `GVX_GOSUMDB` | Checksum database for hermetic builds. | `sum.golang.org` | `scripts/repro-build.sh`, `scripts/slim-build.sh` |
| `GVX_BUILDVCS` | Value of `-buildvcs`. | `true` | `scripts/repro-build.sh`, `scripts/slim-build.sh` |
| `GVX_BUILD_TAGS` | Value of `-tags`. | No `-tags` flag | `scripts/repro-build.sh`, `scripts/slim-build.sh`, `scripts/verify-repro-gvx.sh` |
| `GVX_SLIM_FIX_REFLECT_METHODS` | Value passed to `tools/slimlink -fix-reflect-methods`. | `true` | `scripts/slim-build.sh` |
| `GVX_SLIMLINK_FIX_REFLECT_METHODS` | `1` enables the `tools/slimlink` linker fix preventing generic `Methods` collisions from triggering `reflectSeen`; set by `tools/slimlink` from `-fix-reflect-methods`. | Set by `tools/slimlink` | `tools/slimlink/main.go`, `tools/slimlink/patch.go` |
| `GVX_SLIM_CACHE_DIR` | Cache directory for the patched linker. | No cache directory | `scripts/slim-build.sh` |
| `GVX_REPRO_GOOS` | Target OS for reproducible builds. | `linux` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_GOARCH` | Target architecture for reproducible builds. | `amd64` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_PKG` | Package compiled by both reproducible builds. | `./cmd/rungvx` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_BUILD_SCRIPT` | Build script run by both reproducible builds. | `scripts/repro-build.sh` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_IMAGE` | Go OCI image in which the guest build runs. | `golang:<go.mod version>-bookworm` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_PLATFORM` | Value of `-platform` for the `rungvx run` that hosts the guest build. | `auto` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_CACHE_DIR` | Layer cache passed as `-cache-dir`. | No cache directory | `scripts/verify-repro-gvx.sh` |
| `GVX_GPU_DRIVER_SOURCE` | Driver source for the renderer build; overridden by `--driver-source`. | `pinned` | `scripts/gpu/build-renderer.sh` |
| `GVX_GPU_PYTHON` | Python 3.10+ interpreter for the renderer build. | The first match among `python3`, `python3.14` to `python3.10` | `scripts/gpu/build-renderer.sh` |
| `GVX_SNAPSHOT_DEMO_APP_IMAGE` | Tag for the application image built by the snapshot demo. | `gvx-snapshot-demo-app:local` | `scripts/snapshot-image-demo.sh` |
| `GVX_SNAPSHOT_DEMO_IMAGE` | Tag for the snapshot image built and restored by the demo. | `gvx-snapshot-demo:local` | `scripts/snapshot-image-demo.sh` |
| `GVX_SNAPSHOT_DEMO_WARMUP` | Warm-up delay before the demo server listens; paid on cold boot and skipped on restore. | `3s` | `scripts/snapshot-image-demo.sh` |
