# Environment Variables

This reference lists the `GVX_*` environment variables that a user, an embedder, a test, or a build script can set. Each row names the files that read the variable. A row that reads it through a constant also names the file that defines the constant.

`go run ./tools/upstream -mode=doccheck` fails when a file of a Source cell does not name its variable. It fails as well when a Go or script file of the repository reads a listed variable and the row lacks it. It fails in the other direction too, when a `GVX_` variable without a row has a reader outside test code.

It reads Go files and scripts with the suffixes `.sh`, `.bash`, `.bats`, `.ps1`, `.py`, `.js`, `.mjs`, and `.ts`. A read is a literal name, a constant that holds it, or one of the script forms `process.env`, `$`, `printenv`, `$env:`, `environ`, and `getenv`. A name that a variable holds at run time stays invisible, and so does a read through `os.ExpandEnv`. It reads no workflow, Makefile, C source, or script without such a suffix.

Variables that only test code sets for its own child processes are outside this page. A flag that covers the same setting as a variable wins over the variable.

---

## 1. Runtime Switches

These variables change one running sandbox.

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_DEBUG_LOG` | Any value prints the Sentry kernel log on stderr. `2` adds debug lines, including unresolved guest faults. | Off | `pkg/gvx/kernel_runner.go` |
| `GVX_STRACE` | Any value traces guest Linux system calls and return values on stderr. | Off | `pkg/gvx/kernel_runner.go` |
| `GVX_SYSTRAP_TRACE` | Windows `systrap` trace level. `1` prints each guest exception stop. `2` adds the stops of patched traps and a stub state dump every 3 s. `3` prints the stops and the dump but not the patched traps. `4` adds hot-PC sampling every 5 ms to `3`. | Off | `pkg/sentry/platform/systrap/debug_windows.go` |
| `GVX_SYSTRAP_FASTPATH` | Windows `systrap`: `1` requires the fast path and fails `New` when its self test fails. `0` turns the fast path off. | Try the fast path and fall back to the debug path | `pkg/sentry/platform/systrap/fastpath_windows.go` |
| `GVX_SYSTRAP_SPIN_US` | Windows `systrap` spin windows as `stub,sentry` in microseconds. An invalid value fails `New`. | `64,8` | `pkg/sentry/platform/systrap/spin_windows.go` |
| `GVX_SYSTRAP_SUBBLOCKS` | Linux `systrap`: `1` runs the 16 KiB sub-block layer on a 4 KiB host. CI uses it to test the code path of a 16 KiB host. | On only when the host page size exceeds 4 KiB | `pkg/sentry/platform/systrap/subblock_xplat.go` |
| `GVX_ALLOW_NO_HYPERVISOR` | `1` lets `--backend=auto` and checkpoint restore accept Windows `systrap`. Hypervisor tests skip when the hypervisor is absent. | Off | `pkg/gvx/sandbox.go`, `pkg/gvx/restore.go`, `internal/hvtest/hvtest.go`, `pkg/gvx/extension_conformance_test.go`, `pkg/sentry/platform/hvf/hvf_darwin_test.go`, `pkg/sentry/platform/hvf/hypervisor_darwin_test.go`, `e2e/sandbox_e2e_test.go`, `pkg/gvx/sandbox_hw_test.go`, `pkg/rungvx/main_hw_test.go`, `pkg/gvx/guest_features_darwin_arm64_test.go`, `pkg/gvx/vdso_hvf_darwin_test.go` |

`gvx` sets the three variables below for its own child processes. The rows state what happens when a caller sets one of them.

| Variable | Set By | Purpose | Source |
| :--- | :--- | :--- | :--- |
| `GVX_SYSTRAP_STUBHOST` | The Windows `systrap` platform | Marks the copy of the process that runs the stub host loop. | `pkg/sentry/platform/systrap/stubhost_windows.go` |
| `GVX_HVF_SIGNED` | The `hvf` platform | Marks the re-executed copy that carries the hypervisor entitlement, so that it does not sign itself again. A caller that sets any value before the start turns the self-signing off. | `pkg/sentry/platform/hvf/entitlement_darwin.go`, `pkg/sentry/platform/hvf/entitlement_darwin_test.go` |
| `GVX_HVF_TEMP_DIR` | The `hvf` platform | Names the private directory of the signed copy. | `pkg/sentry/platform/hvf/entitlement_darwin.go` |

---

## 2. CLI and SDK Inputs

These variables supply a value that a flag can override.

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_CONTROL_SOCKET` | Control socket of the control subcommands when `-S` and `-n` are absent. | An error that names the flags | `pkg/rungvx/control_client.go` |
| `GVX_CONTROL_TOKEN` | Control token when `--token` is empty. | Empty | `pkg/rungvx/control_client.go` |
| `GVX_KEEP_BLOBS` | `1`, `true`, `yes`, or `on` set the default of `-keep-blobs`. | `false` | `pkg/rungvx/imagecmd.go` |
| `GVX_VOLUME_DIR` | Directory of named volumes when `-volume-dir` and `-cache-dir` are absent. The root of the ephemeral volumes derives from it under the same condition. | User data directory of the host | `pkg/gvx/volume_dir.go`, `pkg/gvx/ephemeral_volume.go` |
| `GVX_GPU_RENDERER` | Path of `gvx-gpu-renderer`. When set, `gvx` searches only that path. | Beside `rungvx`, then `../libexec/gvx-gpu-renderer` | `ext/extensions/gpu/client/options.go`, `ext/extensions/gpu/client/locate.go`, `ext/e2e/gate_gpu_test.go`, `ext/e2e/gate_gpu_webglcts_test.go`, `ext/extensions/gpu/client/gpurendertest/gpurendertest.go`, `ext/extensions/gpu/plugin_darwin_test.go` |

---

## 3. CI and Test Gates

CI sets some of these variables to select and shape test suites. The others are opt-in switches for targeted runs. `1` enables a test unless the row says otherwise. A test that needs a registry skips when the registry is unreachable, unless `GVX_E2E_REQUIRE_NETWORK` is set.

`ext.yml` and `release.yml` read the GitHub repository variable `GVX_CI_METAL`, which is not an environment variable. Both run the renderer self-test, and `ext.yml` also the GPU package tests with the renderer, only when it equals `1`.

### 3.1 `e2e/` Gates

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_E2E_OFFLINE` | `1` skips every test that pulls an image, without a registry probe. | Probe the registry and skip when it is unreachable | `e2e/sandbox_e2e_test.go`, `e2e/docker_build_e2e_test.go`, `internal/acceptprog/acceptprog.go`, `internal/acceptprog/browsertools.go`, `internal/acceptprog/gpudebs.go`, `internal/acceptprog/k8stools.go`, `ext/e2e/harness_test.go`, `ext/e2e/webglcts_unit_test.go` |
| `GVX_E2E_REQUIRE_NETWORK` | Any value in `e2e/` and `1` in `ext/e2e/` turn a download or registry failure into a test failure. | Skip on failure | `e2e/sandbox_e2e_test.go`, `internal/acceptprog/acceptprog.go`, `internal/acceptprog/browsertools.go`, `internal/acceptprog/k8stools.go`, `ext/e2e/harness_test.go` |
| `GVX_E2E_REQUIRE_KVM` | Any value fails `TestE2EKVMBackend` rather than skipping it when `/dev/kvm` is unavailable. CI sets it on `linux/amd64`. | Skip when `/dev/kvm` is unavailable | `e2e/sandbox_e2e_test.go` |
| `GVX_PREBUILT_DIR` | Directory of prebuilt guest binaries. A missing file fails the test. `e2e/sandbox_e2e_test.go` and `e2e/nested_gvx_linux_test.go` also look there for a prebuilt `rungvx` binary. | Build with the Go toolchain | `internal/acceptprog/acceptprog.go`, `e2e/sandbox_e2e_test.go`, `e2e/nested_gvx_linux_test.go` |
| `GVX_E2E_DIND_CACHE_DIR` | Layer cache of the `docker:dind` tests. | Shared temporary directory | `e2e/docker_build_e2e_test.go` |
| `GVX_E2E_CPUMAX_CHECKS` | Comma-separated `cpumaxprobe` checks that `TestE2ECPUMaxEnforcement` runs. | All checks | `e2e/cpumax_e2e_test.go` |
| `GVX_E2E_BENCH` | `1` runs `TestE2EMicroBench`. | Skip | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_BENCH_REPEAT` | Repetitions of each micro-benchmark. A value below `1` fails the test. | `3` | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_BENCH_ONLY` | Comma-separated names of the micro-benchmarks to run. | All | `e2e/microbench_e2e_test.go` |
| `GVX_E2E_THROUGHPUT_MIB` | Size of each transfer in MiB. A value runs `TestE2ENATThroughput`. | Skip | `e2e/nat_throughput_e2e_test.go` |
| `GVX_E2E_CONFORMANCE` | `1` runs the sonobuoy conformance tests, which take 15 minutes or more. | Skip | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_CONFORMANCE_FOCUS` | Replaces the focus expression of the Services conformance test. The minimum passed count becomes `1`. | `\[sig-network\] Services.*\[Conformance\]`, at least 10 passed | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_CONFORMANCE_PROBE` | Any value starts a pod and node connectivity probe. | No probe | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_CONFORMANCE_K3S_ARGS` | Extra arguments of the `k3s server` command line. | Empty | `e2e/k3s_conformance_e2e_test.go` |
| `GVX_E2E_NATIVE_K3S` | `1` runs `TestE2EK3sMultiNodeMixedKernels`, which installs and removes `k3s` on the host with `sudo`. | Skip | `e2e/k3s_multinode_e2e_test.go` |
| `GVX_E2E_K3S_TRACE` | Any value copies the transcript of each `k3s` guest to stderr. | Off | `e2e/k3s_multinode_e2e_test.go` |

### 3.2 GPU and Browser Gates (`ext/`)

These gates run in `ext/e2e/` and need images of about 1 GB. [`components/gpu-extension.md`](components/gpu-extension.md) maps the extension to its files.

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_E2E_GPU` | `1` turns on the GPU gates on `darwin/arm64`. `GVX_GPU_RENDERER` is then required. | Skip | `ext/e2e/gate_gpu_test.go` |
| `GVX_E2E_GPU_MODES` | Comma-separated GPU modes that the gates run: `venus`, `virgl`. | Both | `ext/e2e/gate_gpu_test.go` |
| `GVX_E2E_ARTIFACT_DIR` | Base directory of the gate records. An earlier record of the same gate is removed. | Temporary directory of the test | `ext/e2e/gate_gpu_test.go` |
| `GVX_E2E_GPU_CHROMIUM_FLAGS` | Replaces the Chromium flags of the `venus` pass. | `--use-angle=vulkan --ignore-gpu-blocklist --disable-vulkan-surface` | `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_GPU_CHROMIUM_VIRGL_FLAGS` | Replaces the Chromium flags of the `virgl` pass. | `--use-gl=angle --use-angle=gl-egl --ignore-gpu-blocklist` | `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_WEBGL_CTS` | Scope of the WebGL CTS run: `subset` (or `1`), `full`, or `full-deqp`. | Skip | `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_WEBGL_CTS_PAGES` | Comma-separated selectors that replace the subset list. The run is recorded as a diagnosis run. | Scope list or subset file | `ext/e2e/gate_gpu_webglcts_test.go` |
| `GVX_E2E_BROWSER` | `1` turns on the browser gates of Chromium, Playwright, and Electron. | Skip | `ext/e2e/gate_browser_test.go` |
| `GVX_E2E_BROWSER_BENCH` | `1` runs `TestE2EBrowserBench`. It also needs `GVX_E2E_BROWSER=1`. | Skip | `ext/e2e/bench_browser_e2e_test.go` |
| `GVX_LIBDRM_DIR` | libdrm source directory of `TestABITableIsCurrent`. | Skip | `ext/extensions/gpu/virtgpu/abi_test.go` |
| `GVX_G2_NAV_TIMEOUT_MS` | Replaces the navigation timeout of every browser in the Chromium gate, for diagnosis only. The test passes a set value into the guest, where the browser script reads it. | 30000 ms per browser | `ext/e2e/gate_gpu_chromium_test.go`, `ext/e2e/testdata/gpu/gpu-webgl.js` |

### 3.3 Shim Interoperability Tests

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_SHIM_BINARY` | Absolute path of the shim binary under test. The containerd interop test and `tools/shiminterop` skip without it. | The test binary itself | `internal/gvxshim/process_test.go`, `internal/gvxshim/interop_linux_test.go`, `tools/shiminterop/shim_manager_linux_test.go` |
| `GVX_CONTAINERD_BINARY` | Absolute path of the containerd daemon. Set it together with `GVX_SHIM_BINARY` to run the interop test. | Skip | `internal/gvxshim/interop_linux_test.go` |

### 3.4 Probes and Traces of Tests

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_PROBE_LAYOUT` | Enables the stub layout measurement. The value is the stub count. | Skip | `pkg/sentry/platform/systrap/probe_layout_windows_test.go` |
| `GVX_PROBE_BRINGUP` | Enables the stub bring-up measurement. The value is the number of requests. | Skip | `pkg/sentry/platform/systrap/probe_bringup_windows_test.go` |
| `GVX_SLOT_STRESS_SECONDS` | Duration of the slot stress test of the Windows `systrap` fast path. A positive value overrides the default. | `3` seconds | `pkg/sentry/platform/systrap/fastisland_reclaim_windows_test.go` |

[`systrap-windows.md`](systrap-windows.md#11-reproduction-procedures) shows the commands that use the two probes.

---

## 4. Build Script Knobs

The build and demo scripts read these variables. Each has a default that keeps a build reproducible.

| Variable | Effect | Default | Source |
| :--- | :--- | :--- | :--- |
| `GVX_GOPROXY` | Module proxy of the hermetic build. | `https://proxy.golang.org/` | `scripts/repro-build.sh`, `scripts/slim-build.sh` |
| `GVX_GOSUMDB` | Checksum database of the hermetic build. | `sum.golang.org` | `scripts/repro-build.sh`, `scripts/slim-build.sh` |
| `GVX_BUILDVCS` | Value of `-buildvcs`. | `true` | `scripts/repro-build.sh`, `scripts/slim-build.sh` |
| `GVX_BUILD_TAGS` | Value of `-tags`. | No `-tags` flag | `scripts/repro-build.sh`, `scripts/slim-build.sh`, `scripts/verify-repro-gvx.sh` |
| `GVX_SLIM_FIX_REFLECT_METHODS` | Value of `-fix-reflect-methods` of `tools/slimlink`. | `true` | `scripts/slim-build.sh` |
| `GVX_SLIMLINK_FIX_REFLECT_METHODS` | `1` turns on the fix of `tools/slimlink` in the patched linker, which prevents a generic `Methods` name collision from triggering `reflectSeen`. `tools/slimlink` sets it from `-fix-reflect-methods`. | Set by `tools/slimlink` | `tools/slimlink/main.go`, `tools/slimlink/patch.go` |
| `GVX_SLIM_CACHE_DIR` | Cache directory of the patched linker. | No cache directory | `scripts/slim-build.sh` |
| `GVX_REPRO_GOOS` | Target OS of the reproducible build. | `linux` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_GOARCH` | Target architecture of the reproducible build. | `amd64` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_PKG` | Package that both reproducible builds compile. | `./cmd/rungvx` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_BUILD_SCRIPT` | Build script that both reproducible builds run. | `scripts/repro-build.sh` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_IMAGE` | Go OCI image in which the guest build runs. | `golang:<go.mod version>-bookworm` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_PLATFORM` | Value of `-platform` for the `rungvx run` that hosts the guest build. | `auto` | `scripts/verify-repro-gvx.sh` |
| `GVX_REPRO_CACHE_DIR` | Layer cache passed as `-cache-dir`. | No cache directory | `scripts/verify-repro-gvx.sh` |
| `GVX_GPU_DRIVER_SOURCE` | Driver source of the renderer build. `--driver-source` overrides it. | `pinned` | `scripts/gpu/build-renderer.sh` |
| `GVX_GPU_PYTHON` | Python 3.10 or later interpreter of the renderer build. | The first match among `python3`, `python3.14` to `python3.10` | `scripts/gpu/build-renderer.sh` |
| `GVX_SNAPSHOT_DEMO_APP_IMAGE` | Tag of the application image that the snapshot demo builds. | `gvx-snapshot-demo-app:local` | `scripts/snapshot-image-demo.sh` |
| `GVX_SNAPSHOT_DEMO_IMAGE` | Tag of the snapshot image that the demo builds and restores. | `gvx-snapshot-demo:local` | `scripts/snapshot-image-demo.sh` |
| `GVX_SNAPSHOT_DEMO_WARMUP` | Delay that the demo server spends before it listens. A cold boot pays it, and a restore does not. | `3s` | `scripts/snapshot-image-demo.sh` |
