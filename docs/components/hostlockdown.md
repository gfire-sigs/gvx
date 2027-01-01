# Pre-Execution Host Self-Lockdown: `pkg/hostlockdown`

`pkg/hostlockdown` is the third defense boundary of `gvx`. Before guest instructions execute, `hostlockdown.Apply()` seals the host process using OS-native confinement primitives.

---

## 1. Purpose and Scope

Running a sandbox inside one ordinary host process avoids VM setup, yet leaves host privileges reachable if Sentry is compromised. Without host containment, a Sentry flaw could spawn child processes, open arbitrary host paths, or open unauthorized sockets.

`pkg/hostlockdown` strips OS privileges and seals forks, unbound file opens, and unauthorized sockets before guest code enters execution. Every platform translates sandbox mounts and listeners into native rules: Windows Untrusted/Restricted tokens and Job Objects, macOS Seatbelt, or Linux Landlock and `seccomp-bpf`.

| Ring | Owning Packages | Enforced Invariant |
| :--- | :--- | :--- |
| **Ring 1: Execution Boundary** | `platform/whpx`, `platform/hvf`, `platform/systrap` | Confines guest machine code in 4 KiB hardware page tables or Linux `seccomp` stubs. |
| **Ring 2: Application Kernel** | `pkg/sentry/kernel`, `hostfs`, `ext4lite`, `pkg/netbackend` | Serves Linux syscalls in Go, pins workspaces to `os.Root`, and confines volumes to open files. |
| **Ring 3: Host OS Containment** | `pkg/hostlockdown` | Blocks child creation, unbound file opens, and unauthorized sockets inside the host OS kernel. |

```mermaid
flowchart TD
    pre_init["1. Pre-Initialization<br/>Launch rungvx or pkg/gvx under unprivileged user account"]
    handles_open["2. Pre-Open All Host Resources<br/>Open WHPX/HVF partition (or pre-spawn systrap stub host),<br/>cached .erofs layers, .ext4 volumes, -p listeners, and pinned os.Root handles"]

    subgraph lockdown["3. Apply Irreversible Host OS Containment (hostlockdown.Apply)"]
        win["Windows Lockdown<br/>Pinned Handle Broker + SE_PRIVILEGE_REMOVED +<br/>NULL_SID Restricted Token + JobObject (ActiveProcess=1) + NoWin32k"]
        mac["macOS Lockdown<br/>sandbox_init Seatbelt Profile<br/>(deny process-fork, process-exec, unbound file-*) + RLIMIT_NPROC=0"]
        linux["Linux Lockdown<br/>Landlock FS Ruleset (mounted paths only) +<br/>PR_SET_NO_NEW_PRIVS + seccomp-bpf Allowlist on all threads"]
    end

    guest_running["4. Guest Execution Loop<br/>Enter Linux ELF64 Entrypoint (amd64 or arm64) inside Locked-Down Process"]

    pre_init -->|"Resolve image & mounts"| handles_open
    handles_open -->|"Windows"| win
    handles_open -->|"macOS"| mac
    handles_open -->|"Linux"| linux
    win -->|"Locked"| guest_running
    mac -->|"Locked"| guest_running
    linux -->|"Locked"| guest_running
```

---

## 2. Design and Pre-Lockdown Ordering

> [!CAUTION]
> Open every host resource before calling `hostlockdown.Apply()`, including hypervisor partitions, `.erofs`/`.ext4` handles, `os.Root` mounts, DNS config, `-p` listeners, and control sockets. After `Apply()` returns, the host OS kernel rejects child process spawns and unbound file opens.

### 2.1 Windows (`lockdown_windows.go`, `broker_windows.go`, `netbroker_windows.go`)

Because `CreateProcessAsUser` cannot swap a running process primary token, Windows places `RestrictedSids` on thread impersonation tokens. To defend against `SetThreadToken(nil, 0)` dropping thread restrictions, `lockdown_windows.go` lowers the primary token itself to Untrusted integrity (`S-1-16-0`):

1. Update `TokenDefaultDacl` on the primary token so unnamed kernel objects admit `NULL_SID`.
2. Pin mounted directory and single-file handles without modifying NTFS ACLs or labels.
3. Strip all privileges from the primary token (`SE_PRIVILEGE_REMOVED`).
4. Start locked `winMountBroker` and thread-sweeper OS threads before lowering the primary token.
5. Start the locked Low-integrity `winNetBroker` worker pool when `-net=nat` or `--auto-publish` is active.
6. Verify containment using an Untrusted restricted token containing `NULL_SID`.
7. Assign the process to a Job Object with `JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 1` and `JOB_OBJECT_UILIMIT_ALL`.
8. Call `SetProcessMitigationPolicy` (`DisallowWin32kSystemCalls = 1`) to block `win32kfull.sys`.
9. Bind the pre-warmed Go threads.
10. Lower the primary token to Untrusted integrity. Keep a copy of the old token on the calling thread until each older thread is bound.
11. Start the background sweeper so new Go OS threads inherit the restricted token. It visits the threads after its last visited thread each 2 ms, and all threads each 20 ms. It cannot change the threads from before step 10, and the last of them is its first place in the list. A new thread before the last visited thread gets the token after up to about 20 ms, and so does a new thread that dropped its token. Each failed attach adds up to about 20 ms.

### 2.2 macOS (`lockdown_darwin.go`)

1. Pin `GOMAXPROCS` so Seatbelt denials on CPU `sysctl` queries cannot shrink Go parallelism.
2. Call `setrlimit(RLIMIT_NPROC, {0, 0})` to reject `fork()` at the XNU kernel boundary.
3. Apply a `deny default` Seatbelt SBPL profile blocking forks, execs, unbound `file-*`, and unauthorized binds.
4. Execute denial self-probes for forks, unbound files, and unbound sockets; fail startup if any succeeds.

The Seatbelt profile permits only explicit mount paths, resolved targets, and `localhost:*` when `--auto-publish` or `--dynamic-ports` is active.

### 2.3 Linux and Android (`landlock_linux.go`, `lockdown_linux.go`, `pkg/gvx/syscallfilter_linux.go`)

Because `pkg/hostlockdown` forbids importing Sentry packages, `pkg/gvx` builds the `seccomp-bpf` allowlist (`runsc/boot/filter/config`) and passes `Options.InstallSyscallFilter`:

1. Apply a Landlock ruleset scoped to `Options.Mounts` (ABI v1 through v5) across all threads. A `HostMount` with `Device` set names one character device and receives `READ_FILE`, `WRITE_FILE`, and, from ABI v5 on, `IOCTL_DEV` only. `Status.LandlockABI` reports the ABI of the enforced ruleset, or zero when `Apply` enforced none.
2. Build `config.Rules` for `systrap` or `kvm`, network mode, mounts, extension `RecvMsgFDs`, extension device grants, and loopback binds (`--auto-publish`/`--dynamic-ports`).
3. Append `EPERM` rules for `execve`, `execveat`, `clone`, `openat`, and `socket` so embedders receive Go errors instead of `SIGSYS`.
4. Install the seccomp filter across all threads (`SECCOMP_FILTER_FLAG_TSYNC`) and run containment probes.

The filter rejects `close` and descriptor replacement on slots granted by `RecvMsgFDs`; those slots stay reserved until process exit, even after shutdown. With an active grant, it also permits the read-only `fcntl(F_GET_SEALS)` query on received memfds.

On `linux/amd64` `!cgo` builds with `kvm`, `applyHostLockdown` pre-opens `/proc/self/maps` before Landlock and splices KVM's `SYS_MMAP` trap rule into the filter. After `TSYNC`, it maps live host VMAs from that descriptor into KVM. In cgo builds, threads unregister `rseq` across `fork` (`rseq_xplat.go`) so child stubs avoid unmap faults. On Android, `pkg/hostlockdown` gates on `runtime.GOOS == "android"`, skips Landlock syscalls trapped with `SIGSYS`, and relies on per-UID SELinux domains.

`ProbeLandlockABI()` queries and caches the Landlock ABI version before `Apply()` installs `seccomp`. When Landlock is unavailable (`ENOSYS`, `EOPNOTSUPP`, or `EPERM`), sandboxes without host bind mounts still enforce `seccomp`. Boot-time `-v` or `--mount` host binds fail unless the caller uses a named `ext4lite` volume, passes `--allow-bind-attach`, or passes `-lockdown=false`.

With `--allow-bind-attach`, Linux skips Landlock for both boot-time and runtime binds (`Status.UnboundFileOpenBlocked` stays `false`). `seccomp` still confines subprocesses, sockets, and the syscall allowlist, yet cannot inspect pathnames on `openat` or `open_how` structs on `openat2` (`pkg/gvx/syscallfilter_linux.go`). Skipping Landlock therefore removes kernel path confinement. Bind containment relies on in-process `hostfs` using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, or single-component `O_NOFOLLOW` `openat` when `openat2` returns `ENOSYS`. Callers that need a kernel boundary without Landlock can isolate `rungvx` in a Linux mount namespace with a minimal root exposing only shared directories.

A `-race` build keeps the same containment. `pkg/gvx` sets `config.Options.OmitInstrumentation`, because the runsc race rules allow `clone` and `openat` (and `open` on `amd64`) with any arguments. It adds one rule instead: the anonymous `MAP_FIXED|MAP_NORESERVE` `mmap` that the race runtime uses for shadow memory (`pkg/gvx/syscallfilter_race_linux.go`). `-asan` and `-msan` builds also lose their runsc rules and get no replacement rules. On `linux/amd64`, no such build that links `pkg/gvx` succeeds, because two `nosplit` functions in `platform/kvm` exceed the stack limit. On other targets these builds are untested, so a sanitizer call outside the allowlist can still kill the process.

---

## 3. Component Limits

Consult [`../compatibility.md`](../compatibility.md) for host-wide limits; the invariants below apply specifically to `pkg/hostlockdown`:

- **Windows primary-token revert**: Compromised host code could call `SetThreadToken(nil, 0)` to drop thread restricted SIDs. The Untrusted primary token still blocks raw sockets, `NO_READ_UP` reads, and Low/Medium writes.
- **Windows threads that `Apply` cannot open**: Other software in the process can give its thread an access list that denies each access. `Apply` skips such a thread. It keeps only the Untrusted primary token.
- **Linux seccomp socket addresses**: `seccomp-bpf` cannot inspect `sockaddr` pointers, so Linux cannot pin a WireGuard peer UDP endpoint like macOS Seatbelt.
- **One-way process-wide lockdown**: `hostlockdown.Apply()` is process-global; a subsequent sandbox needing helper spawns, ungranted `RecvMsgFDs`, or ungranted `HostDevices` or `DeviceFilters` fails with `ErrLockdownActive`. A sandbox whose extension implements `gvx.HelperSpawnExtension` reserves lockdown ownership before its extension callback, and a competing `pkg/gvx` sandbox applying lockdown gets `ErrLockdownActive` immediately instead of waiting. The owner keeps the reservation until its apply succeeds or `Sandbox.Close` finishes extension and helper teardown, including when the sandbox starts with `Config.DisableHostLockdown` set. Raw `hostlockdown.Apply` calls outside `pkg/gvx` are not serialized by this reservation; callers must not race them with helper-dependent extension startup.
- **Extension device grants need Landlock ABI v5**: `ExtensionLockdown.HostDevices` adds `openat(2)` relative to one pinned `/dev` descriptor. Without Landlock `IOCTL_DEV`, that rule would reach every host device, so `pkg/gvx` refuses device grants under lockdown when the kernel lacks Landlock ABI v5 (ABI v4 is accepted with a warning when `Config.DeviceLandlockV4` is set: there, the allowed ioctls also reach device nodes already inside a mounted host directory), on Android, and with `--allow-bind-attach`. `ProbeLandlockABI()` probes the kernel before `Apply`, and `pkg/gvx` checks `Status.LandlockABI` again after it.
- **Opt-out flag**: `-lockdown=false` disables confinement for debugging and emits a stderr warning.

---

## 4. Implementation Map

| Files | Role |
| :--- | :--- |
| `pkg/hostlockdown/lockdown.go`, `mountpaths.go`, `dial*.go`, `bind_other.go` | Shared `Options`, `Status`, mount path normalization, broker dispatch wrappers. |
| `pkg/hostlockdown/lockdown_windows.go`, `token_windows.go`, `job_windows.go`, `broker_windows.go`, `netbroker_windows.go`, `workspace_windows.go`, `probe_windows.go` | Windows tokens, Job Object, Win32k block, file and socket brokers, probes. |
| `pkg/hostlockdown/lockdown_darwin.go`, `lockdown_darwin_*.s`, `extension_darwin.go`, `probe_darwin.go` | macOS Seatbelt generator, `sandbox_init` trampolines, file-extension tokens, probes. |
| `pkg/hostlockdown/lockdown_linux.go`, `landlock*_linux.go`, `landlock_other.go`, `pkg/gvx/syscallfilter_linux.go`, `pkg/gvx/syscallfilter_race_linux.go` | Landlock rulesets (ABI v1-v5) and probe on Linux, `seccomp-bpf` allowlist, `scripts/seccomp-audit.sh`. |
| Tests | `pkg/hostlockdown/*_test.go`, `e2e/gate_m4_test.go`, `e2e/sandbox_e2e_test.go`, `e2e/checkpoint_e2e_test.go`. |
