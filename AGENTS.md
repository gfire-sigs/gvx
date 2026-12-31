# Agent Operating Manual (`AGENTS.md`)

This manual governs engineering sessions in the `gvx` repository. It establishes the startup protocol, package and upstream isolation boundaries, ownership invariants, prose discipline, verification procedures, and release rules. `gvx` treats Windows (`windows/amd64`, `windows/arm64`) and macOS (`darwin/arm64`) as co-equal Priority-0 hosts alongside official Linux (`linux/amd64`, `linux/arm64`) and Android (`android/arm64`) support.

> [!IMPORTANT]
> Read [`docs/architecture.md`](docs/architecture.md) before planning, writing code, or reviewing changes. Use the routing table in Section 1 to read only the sections covering your change. Identify the owning subsystem and verify its package boundaries before editing any file.

---

## 1. Mandatory Startup Protocol

Execute these steps before editing repository files.

1. Read the [`docs/architecture.md`](docs/architecture.md) sections listed in the routing table below for your change.
2. Inspect the target package and its Go build constraints (`windows`, `darwin`, `linux`, `amd64`, `arm64`).
3. Activate the applicable engineering skills under `.agents/skills/` from the skill table below.
4. Implement and verify `darwin/arm64` paths natively first when working on cross-platform features, then add `windows/{amd64,arm64}` bindings and verify them in CI.
5. Verify that modified upstream code stays below the 5.0% CI audit budget.

| Task Category | Required Skill (`.agents/skills/`) | Scope of Enforcement |
| :--- | :--- | :--- |
| **Umbrella Engineering** | [`just-good-practices`](.agents/skills/just-good-practices/SKILL.md) | Incremental implementation, guard clauses, and boundary error translation. |
| **Go Implementation** | [`go-practices`](.agents/skills/go-practices/SKILL.md) | Go 1.27+ standard library usage, context ordering, and `%w` / `errors.Join` (`gojgp` lint disabled). |
| **API and Signatures** | [`api-design`](.agents/skills/api-design/SKILL.md) | Explicit resource ownership, typed options, and constructor dependency injection. |
| **Code Health** | [`code-health`](.agents/skills/code-health/SKILL.md) | Shallow control flow, domain naming, and separation of pure logic from I/O. |
| **Testing** | [`testing-practices`](.agents/skills/testing-practices/SKILL.md) | Hermetic fixtures, `testing/synctest`, and behavioral boundary assertions. |
| **Performance and Limits** | [`performance-proof`](.agents/skills/performance-proof/SKILL.md) | Measured cause first, invariants proved with Z3, and exhaustive tests that tie the model to the code. |
| **Writing and Anti-Slop** | [`deslop`](.agents/skills/deslop/SKILL.md) & [`zero-slop`](.agents/skills/zero-slop/SKILL.md) | Controlled concise prose, zero em-dashes, zero buzzwords, and behavioral tests. |
| **Diff and PR Review** | [`code-review`](.agents/skills/code-review/SKILL.md) | Atomic commits, risk classification, and evidence-backed verification reports. |

This table maps each change target to its [`architecture.md`](docs/architecture.md) sections and owning specification. Read those entries instead of the full documentation set.

| Change Target | Sections of [`architecture.md`](docs/architecture.md) | Owning Specification |
| :--- | :--- | :--- |
| Sandbox lifecycle, mounts, volumes, limits, or checkpoint | [3.15](docs/architecture.md#315-sandbox-lifecycle), [3.12](docs/architecture.md#312-state-shared-across-sandboxes-in-one-process), and [3.13](docs/architecture.md#313-pre-lockdown-checkpoint-and-restore) | [`components/sandbox.md`](docs/components/sandbox.md) |
| CLI flag or subcommand | None | [`cli.md`](docs/cli.md), [`components/rungvx.md`](docs/components/rungvx.md) |
| Tunable (`pkg/gvx/tuning`) | None | [`tunables.md`](docs/tunables.md) |
| Control socket (`gvx-ctrl/2`) | None | [`control-protocol.md`](docs/control-protocol.md) |
| Execution backend (`whpx`, `hvf`, `systrap`, `kvm`) | [3.1](docs/architecture.md#31-host-os-primitives-and-build-tag-decoupling) to [3.4](docs/architecture.md#34-register-preservation-and-two-tier-synchronization) | [`components/hypervisors.md`](docs/components/hypervisors.md) (`whpx`, `hvf`), [`systrap-windows.md`](docs/systrap-windows.md) (`systrap`), and [`architecture.md` Section 1.1](docs/architecture.md#11-supported-host-targets) (`kvm`) |
| Filesystem driver (`hostfs`, `ext4lite`) or overlay mount | [3.7](docs/architecture.md#37-host-filesystem-driver-pkgsentryfsimplhostfs) and [3.8](docs/architecture.md#38-volume-filesystem-driver-pkgsentryfsimplext4lite) | [`components/hostfs.md`](docs/components/hostfs.md), [`components/ext4lite.md`](docs/components/ext4lite.md) |
| Networking, port forwarding, VXLAN, or WireGuard link | [3.5](docs/architecture.md#35-dual-track-networking-backend-pkgnetbackend) and [3.11](docs/architecture.md#311-guest-kernel-interfaces-for-docker-engine-and-kubernetes) | [`components/netbackend.md`](docs/components/netbackend.md) |
| Image pull, layer cache, or host certificates | [3.6](docs/architecture.md#36-oci-image-compilation-and-host-ca-injection) | [`components/oci.md`](docs/components/oci.md) |
| Host lockdown or `seccomp` filter | [3.9](docs/architecture.md#39-host-self-lockdown-and-security-model) | [`components/hostlockdown.md`](docs/components/hostlockdown.md) |
| Containerd shim | [3.10](docs/architecture.md#310-optional-containerd-control-adapter) | [`components/containerd-shim.md`](docs/components/containerd-shim.md) |
| Android host | [3.14](docs/architecture.md#314-android-host-runtime-and-packaging) | [`components/android.md`](docs/components/android.md) |
| Linux interface inside an upstream package | [2.2](docs/architecture.md#22-three-tier-upstream-isolation-model) and [3.11](docs/architecture.md#311-guest-kernel-interfaces-for-docker-engine-and-kubernetes) | [`tier2-index.md`](docs/tier2-index.md) |
| CPU register or task state preservation | [3.4](docs/architecture.md#34-register-preservation-and-two-tier-synchronization) | [`components/hypervisors.md`](docs/components/hypervisors.md), [`systrap-windows.md`](docs/systrap-windows.md) |
| Lock order or state shared across sandboxes | [3.12](docs/architecture.md#312-state-shared-across-sandboxes-in-one-process) and [3.15](docs/architecture.md#315-sandbox-lifecycle) | [`components/sandbox.md`](docs/components/sandbox.md) |
| GPU extension (`ext/`) | None | [`components/gpu-extension.md`](docs/components/gpu-extension.md); [`extensions-plan.md`](docs/extensions-plan.md) records the plan |
| Upstream sync or isolation tier | [2](docs/architecture.md#2-repository-layout-and-upstream-synchronization) | [`tier2-index.md`](docs/tier2-index.md) |
| Runtime failure with a visible symptom | None | [`troubleshooting.md`](docs/troubleshooting.md), column `Source` |
| Environment variable | None | [`environment.md`](docs/environment.md) |
| Shared-memory importer (`pkg/gvx/shm`) | None | [`components/gpu-extension.md`](docs/components/gpu-extension.md), [`extensions-plan.md` Section 4.2](docs/extensions-plan.md#42-seam-2-zero-copy-shared-memory-importer-pkggvxshm) |
| `e2e/` gate or test switch | None | [`environment.md`](docs/environment.md), [`compatibility.md`](docs/compatibility.md) |
| Tier 2 index, documentation check, or `tools/upstream` mode | [2](docs/architecture.md#2-repository-layout-and-upstream-synchronization) | [`tier2-index.md`](docs/tier2-index.md); [`architecture.md` Section 2.3](docs/architecture.md#23-upstream-diff-and-synchronization-procedure) for `tools/upstream` modes |
| CI workflow or CI variable | [4.2](docs/architecture.md#42-continuous-integration-matrix) | Section 5.1 of this document; [`environment.md`](docs/environment.md) Section 3 |
| `internal/xsys/unix` | [4.4](docs/architecture.md#44-embedded-internalxsysunix-package) | [`architecture.md`](docs/architecture.md) Section 4.4 |
| `tools/gostateify` or `tools/licenses` | [4.6](docs/architecture.md#46-native-state-code-generator-toolsgostateify) and [4.7](docs/architecture.md#47-third-party-license-collector-toolslicenses) | [`architecture.md`](docs/architecture.md) Sections 4.6 and 4.7 |
| Release or version tag | None | Sections 5.2 and 5.3 of this document |

---

## 2. Layered Subsystem Map and Upstream Sync Rules

`gvx` tracks the `go` branch of `https://github.com/google/gvisor.git` (`upstream/go`) and records the synced commit SHA in `UPSTREAM_COMMIT`. Host bindings remain segregated from the pure-Go Sentry kernel across three isolation tiers.

Every file belongs to one of three isolation tiers; [`docs/architecture.md`](docs/architecture.md#22-three-tier-upstream-isolation-model) holds the canonical package and file lists.

1. **Tier 1 (Additive Packages)**: Packages that `gvx` owns and that `upstream/go` lacks. Place every new package here.
2. **Tier 2 (Sibling Files)**: Files inside upstream packages carrying a `_windows`, `_darwin`, or `_xplat` filename token. They use zero diff budget; [`docs/tier2-index.md`](docs/tier2-index.md) lists all non-test source files. Run `go run ./tools/upstream -mode=index` after adding, removing, or renaming a sibling file, or editing its leading doc comment.
3. **Tier 3 (Build-Tag and Seam Patches)**: Patches in allowlisted upstream files. `tools/upstream/buildtag_allowlist.txt` lists every patched Tier 3 file. Register every build-tag change (`linux || windows || darwin`) there. Keep modified upstream code lines below 5.0%.

Name an additive helper in a shared package `*_xplat.go` or `*_darwin*.go`. The audit then counts it as a Tier 2 sibling.

The optional containerd shim (`internal/gvxshim`) owns the G3 control boundary beside M2. It must never import `pkg/gvx`, Sentry, `pkg/hostlockdown`, or the upstream `runsc` shim. The standalone SDK never imports the shim adapter, and a live control daemon does not represent a running sandbox. The isolated `tools/shiminterop` module exercises real containerd SDK `2.1.5` without importing the root module or altering root telemetry dependencies.
The isolated `cmd/gvx-viewer` module shows the screen of a guest VNC server. It imports no root package, and its graphics dependencies do not enter the root `go.mod`.

---

## 3. Resource Ownership and Concurrency Invariants

Every subsystem that allocates host kernel handles, virtual memory arenas, or CPU register state obeys the ownership rules below.

### 3.1 Memory and Address Space Ownership

`pgalloc.MemoryFile` owns backing shared memory created via `CreateFileMappingW` and `MapViewOfFile3` on Windows or `mmap(MAP_ANON)` and `mach_vm_remap` on macOS. `platform/whpx` (`WHvMapGpaRange`) and `platform/hvf` (`hv_vm_map`) map 4 KiB slices into guest physical memory; `AddressSpace.Unmap()` unmaps GPA ranges before `MemoryFile` releases backing pages.

On Windows, `platform/systrap` (`winsystrap`) owns one stub process per address space and one shared debug object. A stub host started prior to `hostlockdown.Apply()` creates the stubs from a generated 1 KiB PE image held open with read-only sharing until exit. macOS has no `systrap` engine because `darwinsystrap` could not accommodate non-PIE executables or 4 KiB-aligned segments. `winsystrap` patches `syscall` with `jmp rel32` or `CC 90` on `amd64` and `svc #0` with `B` or `brk` on `arm64`, serving fast traps through `winSysmsg` pages and faults through the debug object. Read [`docs/systrap-windows.md`](docs/systrap-windows.md) before modifying it; set `GVX_SYSTRAP_TRACE=1` to inspect traps.

### 3.2 Host Handle and Lockdown Ordering

> [!CAUTION]
> Do not spawn child processes, open unbound host paths, or invoke `win32k` APIs after `hostlockdown.Apply()` returns. Windows Job Objects (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1`) and macOS Seatbelt (`deny process-fork`, `deny file-*`) reject or terminate violating calls immediately. Open all host handles (`whpx`/`hvf` VM, pre-spawned `systrap` stub host and `sysmsg` memory, cached `.erofs` layers, `ext4lite` volume images, `/workspace` `os.Root`, `-p` listeners, and the `-net=wg` UDP socket) before calling `hostlockdown.Apply()`.

`pkg/fd.HostHandle` wraps every Windows `syscall.Handle` and POSIX file descriptor with explicit `Close()` ownership. `pkg/oci` compiles multi-arch (`amd64`/`arm64`) OCI layers in memory into cached `<sha256>.erofs` files without extracting files onto NTFS or APFS. `pkg/netbackend` routes `pkg/tcpip` traffic through either L4 Go `net` NAT and port forwarders (`-net=nat`) or an L3 in-memory `wireguard-go` tunnel (`-net=wg`). `pkg/sentry/fsimpl/hostfs` opens workspace paths relative to a pinned `os.Root` handle (`NtCreateFile` on Windows; `openat`/`openat2` on Unix), enforces `FILE_OPEN_REPARSE_POINT` or `O_NOFOLLOW`, and persists POSIX metadata in `.gvx_meta`.

---

## 4. Documentation and Zero-Slop Standard

All documentation (`README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/**/*.md`), code comments, and commit messages are written in plain, concise English adhering to the rules below and [`.agents/skills/deslop/SKILL.md`](.agents/skills/deslop/SKILL.md).

| Writing Rule | Mandatory Constraint |
| :--- | :--- |
| **Procedural Sentence Length** | At most 20 words per sentence; one instruction per sentence; begin with an imperative verb (`Run`, `Call`, `Open`, `Set`, `Verify`). |
| **Descriptive Sentence Length** | At most 25 words per sentence; at most 6 sentences per paragraph; prefer active voice and clear agency. |
| **Compound Noun Clusters** | At most 3 consecutive nouns; unpack longer chains with prepositions (`of`, `for`, `in`, `on`) or hyphenated modifiers. |
| **Exact Verbs** | Use concrete mechanical verbs (`parse`, `validate`, `dispatch`, `allocate`, `verify`, `obey`) rather than vague `handle`, `manage`, `process`, or `check`. |
| **Zero Em-Dashes and Arrows** | Never emit `U+2014`, spaced `U+2013`, prose double hyphens, or prose arrows (`U+2192`). Use `:`, `;`, `()`, `.`, or `,`. |
| **Zero AI-Slop Vocabulary** | Never emit marketing buzzwords or throat-clearing prefaces listed in Section 4 of [`.agents/skills/deslop/SKILL.md`](.agents/skills/deslop/SKILL.md). |
| **Modular Separation** | Keep conceptual prose, numbered procedures, and fault or reference tables in distinct sections. |
| **Pre-Procedure Alerts** | Place `> [!CAUTION]`, `> [!WARNING]`, and `> [!IMPORTANT]` immediately before the procedure or code block they govern (at most 3 sentences). |
| **Heading Lead Rule** | Never place two headings back-to-back without a brief scope lead or summary table. |
| **English Only** | Write all repository documentation, comments, and commit messages in English. |

---

## 5. Build, Audit, and Verification Procedure

Keep `e2e/` black-box tests OS-agnostic across Windows, macOS, and Linux, isolating host-specific unit tests in `*_darwin_test.go` and `*_windows_test.go`. Do not run `gojgp` lint; it is disabled owing to upstream gVisor conventions.

> [!IMPORTANT]
> Run `go test` through `scripts/codesign-exec.sh` on macOS. Unsigned test binaries cannot verify TLS certificates and skip network image tests silently.

1. Format source files and run native unit and `e2e/` tests on `darwin/arm64` via `scripts/codesign-exec.sh`.
2. Cross-compile all packages across `darwin/arm64`, `windows/amd64`, `windows/arm64`, `linux/amd64`, and `linux/arm64`.
3. Run the upstream diff audit to confirm modified upstream code lines remain below 5.0%.
4. Run `go run ./tools/upstream -mode=index` after adding, removing, or renaming a Tier 2 file. Re-run it after editing a file's leading doc comment.
5. Run `go run ./tools/upstream -mode=doccheck` after editing documentation or moving documented files. Resolve any broken links, anchors, paths, filenames, [`environment.md`](docs/environment.md) rows, or unlisted non-test `GVX_*` readers.
6. Run `./scripts/gostateify.sh -check` to verify generated state files match source annotations.
7. Run `scripts/gvisorlint.sh` (`checklocks`, `checkconst`, `checklinkname`) across all five targets. Consult [`docs/architecture.md`](docs/architecture.md#45-the-gvisor-static-analyzers-toolsgvisorlint) to resolve findings.
8. Run the typographic check against all Markdown documentation files.
9. Push the branch and inspect CI results for platforms the local host cannot execute.

```bash
# 1. Format and test natively on the active host (gojgp lint is disabled)
go fmt ./...
go test -race -exec "$PWD/scripts/codesign-exec.sh" ./...

# 2. Cross-compile all five production targets
GOOS=darwin  GOARCH=arm64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
GOOS=windows GOARCH=arm64 go build ./...
GOOS=linux   GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=arm64 go build ./...

# 3. Audit upstream diff budget (< 5.0% CI gate)
go run ./tools/upstream -mode=audit -max-ratio=0.05

# 4. Regenerate the Tier 2 index after a sibling file changes, then verify it
go run ./tools/upstream -mode=index
go run ./tools/upstream -mode=index -check

# 5. Verify that documentation links, anchors, and repository paths resolve
go run ./tools/upstream -mode=doccheck

# 6. Verify generated state files match source annotations
./scripts/gostateify.sh -check

# 7. Run gVisor static analyzers across all five targets (must produce no output)
scripts/gvisorlint.sh

# 8. Verify zero em-dashes, spaced en-dashes, or prose arrows in documentation
rg -n "\x{2014}| \x{2013} |\x{2192}" README.md AGENTS.md CONTRIBUTING.md SECURITY.md docs/ 2>/dev/null
```

### 5.1 Continuous Integration

`.github/workflows/ci.yml` builds and vets all five targets, runs `gvisorlint`, audits the upstream diff, verifies third-party licenses, and tests `linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64`. Its `android-arm64` job tests `android/arm64` packages and offline `e2e/` on `ubuntu-24.04-arm` through the glibc loader. Its `repro` job executes `scripts/verify-repro-gvx.sh` to confirm identical SHA-256 hashes between host and in-`gvx` builds. Its `dind-build` job runs `TestE2EDockerBuildDindLocalRegistry` against cached `docker:dind` layers. Hosted macOS and `windows-11-arm` runners lack nested hypervisors and therefore skip hypervisor-only tests. Step 1 of Section 5.3 runs the skipped `hvf` tests on a physical Mac.

Additional workflows serve specialized verification: `ext.yml` builds, vets, and tests the nested `ext/` submodule with `-tags ext_gpu` and `-tags ext_all`; `e2e-images.yml` pulls registry images weekly; `diagnose.yml` runs targeted diagnostics on demand; `pjdfstest.yml` runs the POSIX suite on `ext4lite` and `hostfs` (recording unavoidable host limits in `scripts/pjdfstest/known-failures.txt`); `android.yml` runs `scripts/android/emulator-smoke.sh` on an x86-64 Android 16 KVM emulator; `linux16k.yml` boots a Debian trixie `arm64-16k` kernel in QEMU; and `release.yml` builds, attests, and publishes tagged releases. On Linux, run `scripts/seccomp-audit.sh` whenever adding a host system call.

The `docs.yml` workflow runs the Tier 2 index check, reference check, third-party license check, and documentation tests on `main` pushes and pull requests. It runs unconditionally because `ci.yml` skips documentation-only changes.

Native shim tests re-execute production `Main` without `GVX_SHIM_BINARY`. Explicit interoperability tests set `GVX_SHIM_BINARY` (and `GVX_CONTAINERD_BINARY` for the external-daemon smoke test), documented in [`docs/architecture.md`](docs/architecture.md#43-containerd-shim-verification).

Keep CI consumption modest. Avoid redundant jobs. Reserve the variables in [`docs/environment.md`](docs/environment.md) for CI or targeted diagnostics.

### 5.2 Release Version Rule

Every release tag takes the form `vMAJOR.MINOR.PATCH` obeying SemVer 2.0 with no leading zeros. `release.yml` rejects any tag that disagrees with the Go module version. The `PATCH` field encodes both the `gvx` release counter and the synced upstream gVisor release date.

| Field | Example (`v0.22.10002026111600`) | Rule |
| :--- | :--- | :--- |
| `MAJOR` | `0` | Retain `0`. |
| `MINOR` | `22` | Increment by 1 when a release adds a feature or alters behavior; an upstream sync alone does not increment `MINOR`. |
| `PATCH` | `10002026111600` | Concatenate the four decimal segments below in table order. |

| PATCH Segment | Digits | Example Value | Rule |
| :--- | ---: | :--- | :--- |
| Fixed prefix | 1 | `1` | Always `1`, preventing a leading zero when the counter is `000`. |
| Release counter | 3 | `000` | Reset to `000` (`1000`) only when `MINOR` (or `MAJOR`) increments. Otherwise increment unconditionally by 1 (`1000`, `1001`, `1002`, ...) on every release, even when the upstream date or suffix changes. |
| Upstream date | 8 | `20261116` | The `YYYYMMDD` portion of `release_tag` (`release-YYYYMMDD.N`) in `tools/upstream/sync_manifest.json`. |
| Upstream suffix | 2 | `00` | The `N` suffix of `release_tag`, zero-padded to two digits. |

For example, an upstream sync after `v0.36.10002026113000` on the `0.36` series requires `v0.36.10012026120700` (not `v0.36.10002026120700`). Only incrementing `MINOR` (or `MAJOR`) resets the counter to `1000` (for example, `v0.37.10002026120700`). Because the counter precedes the upstream date, successive releases within one `MINOR` series sort monotonically (up to 1,000 releases per `MINOR`). Appending a hyphenated suffix such as `-rc.1` publishes a pre-release. `release.yml` enforces this rule via `go run ./tools/upstream -mode=versioncheck`.

### 5.3 Release Procedure

Record only the final, observable changes since the previous release in the leading `## [Unreleased]` section of `CHANGELOG.md`. Create the section when needed. Consolidate related edits into the resulting behavior, compatibility impact, and required user action. Omit implementation history, intermediate fixes, work logs, test runs, and release attempts. Do not rewrite published sections.

1. Wait for `main` checks to pass. For optional physical HVF coverage, run `scripts/test-darwin-hvf.sh` on the clean candidate commit. Hosted runners cannot exercise HVF.
2. Run **Actions > release > Run workflow** on `main`. Leave `version` empty for the next patch or supply a complete version from Section 5.2, including the optional prerelease suffix. Use `dry_run` for preflight only.
3. The workflow dates the changelog in UTC and pushes the release commit and both annotated tags atomically. It starts a second `release.yml` run at the tag. If dispatch fails after the push, dispatch the existing tag, not `main`.
4. Check the tag run for full core, extension, and documentation gates, nine archives, checksums, provenance, and the runtime image. Retry failed jobs in that run without moving the tags.

### 5.4 Slim Linker and Dead-Method Elimination Rules

Release binaries build through `scripts/slim-build.sh` and `tools/slimlink`. The wrapper patches `GOROOT/src/cmd/link/internal/ld/deadcode.go` via `-overlay` and preserves stock `pclntab`, stack traces, `runtime.Caller`, GC maps, and `pprof`.

> [!CAUTION]
> Never strip `pclntab` (`funcnametab`, `filetab`, or `InlTree`) in production releases. Go runtime internals (`isSystemGoroutine`, `panicwrap`, `gorecover`, `isAsyncSafePoint`, and `reflect.makeFuncStub`) depend on undocumented `pclntab` invariants across Go versions.

1. Run `go test -race ./tools/slimlink/...` after every `go.mod` Go upgrade to verify the patch anchors in `GOROOT/src/cmd/link/internal/ld/deadcode.go`.
2. Keep `cmd/rungvx` and `ext/cmd/rungvx` (`-tags ext_all`) free of `<ReflectMethod>` symbols, enforced in CI via `-ldflags=-dumpdep`.
3. Avoid adding `reflect.Type.Method`, `reflect.Value.Method`, or non-constant `MethodByName` calls under `cmd/rungvx` dependencies.
4. Never call `reflect.Type.Methods` or `reflect.Value.Methods` solely through a generic interface constraint or `MethodByName("Methods")`.
5. Keep `pkg/rungvx/template_eval.go` free of reflection method dispatch; expose new `--format` values as struct fields or explicit builtins.

---

## 6. Change Size, Review, and Test Source Rules

Past regressions that escaped CI (an assumed floating-point layout fixed in PR #84, a reused lookup across two safety checks in PR #81, and a process-wide limit counter in PR #80) motivate the six mandatory rules below.

| Rule | Mandatory Constraint | Verification Before Merge |
| :--- | :--- | :--- |
| **One behavior per Tier 3 PR** | A PR modifying Tier 3 files changes one behavior and stays under roughly 400 changed lines excluding tests and generated files. | `gh pr diff <N> --name-only` and the PR description confirm one behavior. |
| **Independent review** | Any PR modifying Tier 3 files, a platform engine, or signal, memory, or locking paths receives a review from a person or reviewer agent who did not author it. | A review comment records findings or "no blocker". |
| **Real producers in tests** | Tests checking cross-boundary data (registers, signal frames, shared memory, wire formats) obtain data from the real platform, kernel, or guest probe rather than synthetic fixtures built with the same assumption. | The test fails before the fix when producer and consumer disagree. |
| **One contract per shared format** | Define any data layout shared between packages once with named constants and reference those constants on both sides. | `rg` finds no duplicated literal offsets outside the definition. |
| **Invariant for each race fix** | Every concurrency fix states the restored invariant and audits every caller of modified helpers. | The PR body lists the invariant and all callers. |
| **Per-sandbox state** | Never store per-sandbox limits, accounting, or guest-visible IDs in process-wide upstream globals. Document intentional host-wide globals in [`docs/architecture.md`](docs/architecture.md#312-state-shared-across-sandboxes-in-one-process). | Changes to accounting, limits, or IDs include a test running two sandboxes concurrently in one host process. |
