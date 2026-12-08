# Pure-Go io_uring Engine: `pkg/sentry/iouring`

This specification describes the `pkg/sentry/iouring` engine, which implements Linux `io_uring` inside the Sentry on all five host targets. It records design decisions with rejected alternatives, ABI reference tables, and the milestone breakdown. `pkg/sentry/syscalls/linux/sys_iouring_xplat.go` binds syscalls 425 to 427 to `pkg/sentry/iouring` behind the opt-in `-io-uring` switch (`gvx.Config.IOUring.Enabled`).

---

## 1. Purpose and Scope

An unmodified liburing 2.5 to 2.9 program runs on `io_uring` inside `gvx`. The target runtimes are libuv (Node.js), Bun, tokio-uring, monoio, glommio, QEMU, fio, RocksDB, and nginx. One pure-Go engine serves `windows/amd64`, `windows/arm64`, `darwin/arm64`, `linux/amd64`, and `linux/arm64`; `android/arm64` inherits the Linux build. The engine never forwards an operation to a host `io_uring` instance.

The current tree supports almost none of this. The table lists the starting point that the milestones replace.

| Component | Current Behavior | Location |
| :--- | :--- | :--- |
| `io_uring_setup` | Accepts no setup flags; maps every `iouringfs.New` error to `EPERM`. | `pkg/sentry/syscalls/linux/sys_iouring.go` |
| `io_uring_enter` | Accepts only `IORING_ENTER_GETEVENTS`; rejects a signal set with `EFAULT`. | `pkg/sentry/syscalls/linux/sys_iouring.go` |
| `io_uring_register` | Returns `ENOSYS` (table entry 427). | `pkg/sentry/syscalls/linux/linux64.go` |
| Opcodes | `IORING_OP_NOP` and `IORING_OP_READV` with offset 0 and no SQE flags. | `pkg/sentry/fsimpl/iouringfs/iouringfs.go` |
| Completion | Synchronous in the submitting task; a full CQ drops the CQE and increments `cq_overflow`. | `ProcessSubmissions` |
| Gate | `Kernel.IOUringEnabled`; `pkg/gvx` never sets it, so guests receive `ENOSYS`. | `pkg/gvx/kernel_runner.go` |
| Host stubs | `iouring_enosys_{darwin,windows}.go` define `Setup`, `Enter`, and `Register`; only their own tests call them. | `pkg/sentry/fsimpl/iouringfs` |

---

## 2. Package Layout and Upstream Budget

The engine lives in a new Tier 1 package and reaches the syscall table through the existing Tier 2 override file. This section states the decision, the file map, the syscall binding, ABI additions, import rules, and state generation.

### 2.1 Layout Decision

Three layouts were compared against the 4.5% audit gate (`touched=102/2544`, 4.01% today). Layout (b) costs zero budget units and keeps every upstream `io_uring` file pristine.

| Option | Description | Budget Cost | Decision |
| :--- | :--- | ---: | :--- |
| (a) | Engine in `*_xplat.go` files inside `iouringfs` with seam edits to `iouringfs.go`. | 1 to 2 | Rejected. New savable fields must attach to the upstream `FileDescription`, which needs a struct edit or a forbidden cross-tier hook. Upstream edits to `iouringfs` would then conflict. |
| (b) | New Tier 1 package `pkg/sentry/iouring`; syscalls rebound in `table_xplat.go`; opcode bodies in `pkg/sentry/syscalls/linux/iouring_ops_*_xplat.go`. | 0 | Selected. |
| (c) | Whole engine in `pkg/sentry/syscalls/linux/*_xplat.go`. | 0 | Rejected. One upstream package would hold about 13,000 `gvx` lines, and its Tier 2 rule would admit nearly every Sentry package. |

The only Tier 3 edit is a two-line seam in `pkg/sentry/kernel/task_run.go` (milestone M4). `tools/upstream/buildtag_allowlist.txt` already registers that file (`seam pkg/sentry/kernel/task_run.go`), so the audit count stays at 102. `iouringfs.go`, `sys_iouring.go`, `linux64.go`, and `pkg/abi/linux/iouring.go` stay pristine. The upstream `iouringfs` package and `IOUringSetup`/`IOUringEnter` remain compiled because `linux64.go` names them; no `gvx` path calls them after M1.

### 2.2 File Map

The table lists every file the plan creates or edits. "Cost" counts audit budget units; Tier 1 and Tier 2 files cost nothing.

| Path | Tier | Content | Milestone | Cost |
| :--- | :--- | :--- | :--- | ---: |
| `pkg/abi/linux/iouring_xplat.go` | 2 | Constants, hand-written structs, SQE accessors. | M0 | 0 |
| `pkg/sentry/iouring/{doc,ring,mem,sq,cq,wait,eventfd,ops,probe,register,registry}.go` | 1 | Ring object, memory regions, SQ/CQ protocol, wait, eventfd, op and register registries, limits. | M1 | 0 |
| `pkg/sentry/iouring/save.go` | 1 | Checkpoint refusal (M2), then quiesce and restore (M13). | M2, M13 | 0 |
| `pkg/sentry/iouring/{request,taskwork,issuer,worker,arm,classify}.go` | 1 | Request lifecycle, task work, identity capture, workers, internal poll arming. | M3 | 0 |
| `pkg/sentry/iouring/exit.go` | 1 | Task exit cancellation. | M4 | 0 |
| `pkg/sentry/iouring/{link,timeout,cancel}.go` | 1 | Chains, drain, timeouts, cancellation, sync cancel, clock. | M5 | 0 |
| `pkg/sentry/iouring/poll.go` | 1 | `POLL_ADD`, `POLL_REMOVE`, multishot and level polls. | M6 | 0 |
| `pkg/sentry/iouring/{files,rsrc}.go` | 1 | Fixed file table, direct descriptors, resource nodes and tags. | M7a | 0 |
| `pkg/sentry/iouring/buffers.go` | 1 | Fixed buffers and buffer cloning. | M7b | 0 |
| `pkg/sentry/iouring/{personality,restrict,ringfd,iowq}.go` | 1 | Personalities, restrictions, registered ring descriptors, worker limits. | M7c | 0 |
| `pkg/sentry/iouring/pbuf.go` | 1 | Legacy provided buffers and buffer rings. | M8 | 0 |
| `pkg/sentry/iouring/msgring.go` | 1 | `MSG_RING` and `REGISTER_SEND_MSG_RING`. | M11 | 0 |
| `pkg/sentry/iouring/sqpoll.go` | 1 | SQPOLL goroutine and wake protocol. | M12 | 0 |
| `pkg/sentry/syscalls/linux/sys_iouring_xplat.go` | 2 | `io_uring_setup`, `io_uring_enter`, `io_uring_register` entry points. | M1 | 0 |
| `pkg/sentry/syscalls/linux/table_xplat.go` | 2 | Rebind entries 425, 426, and 427 on both tables. | M1 | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_rw_xplat.go` | 2 | `READ`, `WRITE`, `READV`, `WRITEV`, `FSYNC`. | M3 | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_epoll_xplat.go` | 2 | `EPOLL_CTL`, `EPOLL_WAIT`. | M6 | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_fd_xplat.go` | 2 | `CLOSE`, `FILES_UPDATE`, `FIXED_FD_INSTALL`. | M7a | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_fixed_xplat.go` | 2 | `READ_FIXED`, `WRITE_FIXED`, `READV_FIXED`, `WRITEV_FIXED`. | M7b | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_pbuf_xplat.go` | 2 | `PROVIDE_BUFFERS`, `REMOVE_BUFFERS`, `READ_MULTISHOT`. | M8 | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_net_xplat.go` | 2 | Socket opcodes. | M9 | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_path_xplat.go` | 2 | Path and xattr opcodes. | M10a | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_file_xplat.go` | 2 | `FALLOCATE`, `FTRUNCATE`, `FADVISE`, `MADVISE`, `SYNC_FILE_RANGE`, `SPLICE`, `TEE`, `PIPE`. | M10b | 0 |
| `pkg/sentry/syscalls/linux/iouring_ops_futex_xplat.go`, `iouring_ops_waitid_xplat.go` | 2 | `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAITV`, `WAITID`. | M11 | 0 |
| `pkg/sentry/kernel/task_exit_hook_xplat.go` | 2 | `RegisterTaskExitHook` and `runTaskExitHooks`. | M4 | 0 |
| `pkg/sentry/kernel/task_run.go` | 3 | Call `t.runTaskExitHooks()` when the run state becomes nil. | M4 | 0 (registered seam) |
| `pkg/sentry/kernel/thread_group_events_xplat.go` | 2 | Child-event waiter registration for `WAITID`. | M11 | 0 |
| `pkg/sentry/fsimpl/iouringfs/iouring_enosys_*` (4 files) | 2 | Delete: unreferenced stubs. | M1 | 0 |
| `pkg/gvx/{config,kernel_runner,checkpoint}.go` | 1 | Config, kernel gate, limits, checkpoint refusal. | M2 | 0 |
| `pkg/gvx/{checkpoint,kernel_runner,sandbox}.go` | 1 | Quiesce, restore resume, shutdown, manifest field. | M13 | 0 |
| `pkg/rungvx/run_flags.go`, `docs/cli.md` | 1 | `-io-uring` flag and its CLI row. | M2 | 0 |
| `internal/acceptprog/iouringprobe/*`, `internal/acceptprog/acceptprog.go` | 1 | Guest probe and `BuildIOUringProbe`. | M2, then one file per milestone | 0 |
| `e2e/iouring_*_e2e_test.go` | 1 | Backend-matrix tests and the conformance gate. | M2 to M14 | 0 |
| `tools/upstream/{boundaries.go,file_mask.txt}`, `tools/gostateify/{packages.txt,stateify/tier.go}`, `.github/workflows/ci.yml` | 1 | Rules, prefixes, and CI package list. | M1, M3 | 0 |

### 2.3 Syscall Table Binding

`pkg/sentry/syscalls/linux/table_xplat.go` already replaces upstream entries in an `init` that runs after `linux64.go` builds `AMD64` and `ARM64`. The `io_uring` syscalls use the same numbers on both architectures (425, 426, 427), so one helper call per syscall covers both tables. M1 adds three bindings and extends `TestXplatSyscallTableBindings`.

```go
const (
	ioUringSetupNo    = 425
	ioUringEnterNo    = 426
	ioUringRegisterNo = 427
)

// In init, before AMD64.Init() and ARM64.Init():
AMD64.Table[ioUringSetupNo] = syscalls.PartiallySupported("io_uring_setup", ioUringSetupXplat, "See docs/components/io-uring.md.", nil)
ARM64.Table[ioUringSetupNo] = AMD64.Table[ioUringSetupNo]
AMD64.Table[ioUringEnterNo] = syscalls.PartiallySupported("io_uring_enter", ioUringEnterXplat, "See docs/components/io-uring.md.", nil)
ARM64.Table[ioUringEnterNo] = AMD64.Table[ioUringEnterNo]
AMD64.Table[ioUringRegisterNo] = syscalls.PartiallySupported("io_uring_register", ioUringRegisterXplat, "See docs/components/io-uring.md.", nil)
ARM64.Table[ioUringRegisterNo] = AMD64.Table[ioUringRegisterNo]
```

Each entry point returns `ENOSYS` while `Kernel.IOUringEnabled` is false. `io_uring_setup` returns the engine errno directly and drops the upstream `EPERM` mapping.

### 2.4 ABI Additions and Marshalling

`gvx` builds from the pre-generated upstream `go` branch and has no `go_marshal` generator, so no `*_xplat.go` file carries a `+marshal` type today. `pkg/abi/linux/iouring_xplat.go` therefore defines hand-written fixed-size structs with `SizeBytes`, `MarshalBytes`, and `UnmarshalBytes` methods over `hostarch.ByteOrder`. Callers copy raw bytes with `CopyInBytes` and `CopyOutBytes`. Both guest architectures are little-endian, and each layout is tested against a transcription of the Linux uapi header (Section 12.1).

The upstream `IOUringSqe` keeps the union fields unexported (`specialFlags`, `personality`, `spliceFDOrFileIndex`, `addr3`). Accessor methods in `iouring_xplat.go` share the package and read those fields without editing `iouring.go`. The engine reads ring header words through `PreComputedIOSqRingOffsets` and `PreComputedIOCqRingOffsets`, so the unexported `IORings.sqFlags` and `cqFlags` need no accessor.

### 2.5 Import Boundaries

Opcode bodies need sockets, control messages, pipes, futexes, and unexported syscall helpers (`getTaskPathOperation`, `copyInOpenHow`, `getSCMRights`, `writeAddress`, `setTempSignalSet`). An `fsimpl` or Tier 1 package cannot import `pkg/sentry/syscalls/linux`, because that package imports the engine. The engine therefore owns ring state and scheduling, and it calls opcode bodies through a registry that `syscalls/linux` fills from `init` functions. The engine never imports `pkg/sentry/syscalls/*` or `pkg/sentry/socket/*`.

M1 applies these `tools/upstream/boundaries.go` changes. M1 adds the complete planned import set, so later milestones do not edit the rules.

```go
// Remove: iouringfs keeps no gvx-owned file after M1 deletes the stubs.
{
	pkg:       "pkg/sentry/fsimpl/iouringfs",
	tier:      Tier2Sibling,
	allowed:   []string{"pkg/abi/linux", "pkg/errors/linuxerr"},
	forbidden: append([]string{xSysWindows, "pkg/sentry/platform/*"}, tier2UpperBans...),
},

// Add to the Tier 1 block.
{
	pkg:  "pkg/sentry/iouring",
	tier: Tier1Additive,
	allowed: []string{
		"pkg/abi/linux", "pkg/atomicbitops", "pkg/context", "pkg/errors/linuxerr",
		"pkg/hostarch", "pkg/ilist", "pkg/log", "pkg/safemem",
		"pkg/sentry/fsimpl/eventfd", "pkg/sentry/kernel", "pkg/sentry/kernel/auth",
		"pkg/sentry/kernel/futex", "pkg/sentry/ktime", "pkg/sentry/limits",
		"pkg/sentry/memmap", "pkg/sentry/mm", "pkg/sentry/pgalloc", "pkg/sentry/usage",
		"pkg/sentry/vfs", "pkg/state", "pkg/sync", "pkg/usermem", "pkg/waiter",
	},
	forbidden: append([]string{
		"pkg/sentry/syscalls/*", "pkg/sentry/socket/*", "pkg/sentry/platform/*",
		"pkg/sentry/fsimpl/iouringfs",
	}, tier2UpperBans...),
},

// Extend the pkg/sentry/syscalls/linux Tier 2 rule (add entries not yet granted
// by a boundaryExceptions line).
allowed: []string{ /* existing entries */
	"pkg/context", "pkg/fspath", "pkg/marshal/primitive", "pkg/sentry/fsimpl/eventfd",
	"pkg/sentry/iouring", "pkg/sentry/kernel/auth", "pkg/sentry/kernel/futex",
	"pkg/sentry/kernel/pipe", "pkg/sentry/ktime", "pkg/sentry/mm",
	"pkg/sentry/socket", "pkg/sentry/socket/control", "pkg/syserr", "pkg/usermem",
},

// Add "pkg/waiter" to the pkg/sentry/kernel Tier 2 rule if VerifyBoundaries
// rejects thread_group_events_xplat.go (M11).
```

M1 also makes four tooling edits. It adds `"pkg/sentry/iouring"` to `sentryAPIUsers` and `"pkg/sentry/iouring/"` to `tier1Prefixes` in `tools/gostateify/stateify/tier.go`. It removes the two `PROTECT pkg/sentry/fsimpl/iouringfs/*` lines from `file_mask.txt`. It replaces `./pkg/sentry/fsimpl/iouringfs/...` with `./pkg/sentry/iouring/...` in `ci.yml`.

### 2.6 State Generation

M1 lists `pkg/sentry/iouring tier1` in `tools/gostateify/packages.txt`, so `./scripts/gostateify.sh` emits `iouring_state_autogen.go`. M3 adds `pkg/sentry/syscalls/linux tier2` for the savable per-opcode argument types, which produces `linux_xplat_state_autogen.go` beside the untouched upstream autogen file. Savable engine types are non-generic: request lists use `pkg/ilist` or slices. No sibling file declares `beforeSave` or `afterLoad` on an upstream struct.

---

## 3. Execution Model

The engine executes every request on one of four sites and never runs an opcode body inside a wake callback. This section defines the request lifecycle, execution sites, task-work delivery, identity capture, workers, task lifecycle events, the lifecycle pool, and ring teardown.

### 3.1 Request Lifecycle

A request is one SQE after copy and validation. An atomic state word decides every race between completion, wake, and cancellation; exactly one compare-and-swap into `Completing` wins.

```mermaid
stateDiagram-v2
    [*] --> Prepared: SQE copied and validated
    Prepared --> Deferred: link successor or drain
    Prepared --> Issuing: issue site available
    Deferred --> Issuing: predecessor done or drain clear
    Issuing --> Completing: result ready
    Issuing --> Armed: ErrWouldBlock on pollable file
    Issuing --> Queued: worker class or task-bound retry
    Issuing --> Waiting: timer, futex, or child event
    Armed --> Queued: readiness event
    Queued --> Issuing: task work or worker runs
    Waiting --> Completing: expiry or wake
    Armed --> Completing: cancel
    Queued --> Completing: cancel
    Waiting --> Completing: cancel
    Completing --> Armed: multishot continues
    Completing --> [*]: CQE posted or skipped
```

| Current State | Event or Guard | Next State | Side Effect |
| :--- | :--- | :--- | :--- |
| `Prepared` | Head of chain, no drain pending | `Issuing` | Resolve file; classify. |
| `Prepared` | `IO_LINK` successor or drain pending | `Deferred` | Store on predecessor or drain queue. |
| `Issuing` | Body returns a result | `Completing` | Post CQE; start link successor. |
| `Issuing` | Body returns `ErrWouldBlock` | `Armed` | Register `waiter.Entry` on the file; re-test readiness once. |
| `Issuing` | `ClassWorker` on a blocking-capable file | `Queued` | Append to worker queue. |
| `Armed` | Readiness callback | `Queued` | Append to owner task work; deliver by mode (Section 3.3). |
| `Armed`, `Queued`, `Waiting` | Cancel wins the CAS | `Completing` | Unregister waiter or stop timer; post `ECANCELED`. |
| `Running` (worker) | Cancel | unchanged | Interrupt the worker context; the body returns `EINTR` or a result. |
| `Completing` | Multishot with `F_MORE` and CQ space | `Armed` | Re-arm readiness. |
| `Completing` | CQ full for a multishot request | `[*]` | Post final CQE without `F_MORE` to the overflow list. |

### 3.2 Execution Sites

Opcode bodies that call `socket.Socket` methods or install descriptors through syscall helpers need a `*kernel.Task` on its own goroutine. These bodies are task-bound and run only on the owner task. All other bodies are task-free and run with a captured identity (Section 3.4).

| Site | Goroutine | Runs | Identity |
| :--- | :--- | :--- | :--- |
| Submit | Submitter task inside `io_uring_enter` | `Prep` for every SQE; first `Issue` of ready requests. | Submitter task. |
| Task work | Owner task before return to user space, or inside its `io_uring_enter` wait | Retries after readiness, linked successors, task-bound completions (`SCM_RIGHTS` install, `recvmsg` header write-back, `waitid` `infop`). | Owner task. |
| Worker | Engine goroutine (bounded) | `ClassWorker` bodies on regular, block, and directory files and all path opcodes. | Captured identity. |
| SQPOLL | One engine goroutine per SQPOLL ring | `Prep` and task-free `Issue`. | Ring creator's captured identity. |
| Wake callback | `waiter.Queue.Notify`, timer, or futex goroutine | State transition and queue append only. | None. |

`classify` selects the worker site for a `ClassWorker` opcode on an `S_IFREG`, `S_IFBLK`, or `S_IFDIR` file. Files on the memory-backed filesystems `{tmpfs, proc, sysfs, cgroup2, devtmpfs}` complete inline instead. Pipes, sockets, character devices, `eventfd`, `timerfd`, `signalfd`, terminals, and `epoll` files use the pollable path: a non-blocking attempt, then readiness arming. A worker-class request goes straight to a worker. Pollable requests never move to the worker pool and therefore never pin worker slots.

`IOSQE_ASYNC` moves the first attempt of a pollable request from the submitter to task work, as Linux `io_wq_submit_work` does. Task work arms readiness only when that attempt returns `ErrWouldBlock`, so a terminal opcode error wins over a failed `EventRegister`. `armPollTarget` registers the waiter and then tests readiness, so no wake is lost between the attempt and the registration.

`asyncMultishotStart` starts an `IOSQE_ASYNC` multishot `RECV`, `RECVMSG`, `ACCEPT`, or `READ_MULTISHOT` by its file, as Linux `io_wq_submit_work` does. A file that cannot poll (`FileCanPoll`) fails the request with `EBADFD`. `FileCanPoll` follows the file's poll operation (`Epollable`), not its type, so `/proc/[pid]/mountinfo` polls. A file with `O_NONBLOCK` or `FMODE_NOWAIT` arms before the first issue. Sockets, `pipe2` pipes, `eventfd`, `timerfd`, `signalfd`, and `/dev/random` count as `FMODE_NOWAIT`. Any other file attempts first. Task-bound routes (sockets under SQPOLL, and linked successors off the owner task) reach task work first, so `runQueuedTaskWork` applies the same rule there.

On a pollable file without either flag, Linux also clears `REQ_F_APOLL_MULTISHOT`. The engine keeps multishot mode. Every socket has `FMODE_NOWAIT`, so `RECV`, `RECVMSG`, and `ACCEPT` on such a file fail with one `ENOTSOCK` CQE either way. `READ_MULTISHOT` can differ once its buffers run out; Section 11.7 records that divergence.

`IORING_RECVSEND_POLL_FIRST` and `IORING_ACCEPT_POLL_FIRST` defer an issue until the request has armed readiness. `Request.PollArmed` mirrors Linux `REQ_F_POLLED`: an issue after arming proceeds. `RECV` and `ACCEPT` test `POLL_FIRST` before they resolve the socket, so a non-socket fails with `ENOTSOCK` only after it becomes ready. `RECVMSG`, `SEND`, and `SENDMSG` resolve the socket first, as Linux does.

`pollFirstResult` applies the Linux limits on that deferral. With `MSG_DONTWAIT` or `IORING_ACCEPT_DONTWAIT`, the first issue fails with `EAGAIN`, even on a ready file. On a file that cannot poll, it fails with `EAGAIN`, or with `EBADFD` when it is multishot. When `EventRegister` fails, the engine still sets `PollArmed` and issues once more, as Linux retries after an aborted arm. If that issue would block again, the request completes with the registration error. A multishot request that armed first fails with `ECANCELED` instead.

Once armed, a pollable request keeps its `waiter.Entry` registered across task-work retries until finalization. Before each retry `Issue`, the engine clears its woken flag. On `ErrWouldBlock`, it republishes `Armed` and re-reads that flag without re-testing level `Readiness`.

### 3.3 Task Work Delivery Modes

A readiness callback appends the request to the owner's `taskCtx.pending` list and registers one `kernel.TaskWorker` per task with `Task.RegisterWork`. The kernel runs that worker before the task returns to user space, as it does for Linux `task_work`. The setup flags choose whether the engine also interrupts the owner.

| Mode | Setup Flags | Delivery | Interrupt |
| :--- | :--- | :--- | :--- |
| Default | none | `RegisterWork` on the owner. | `Task.Interrupt` unless the owner is the current goroutine or waits in any `io_uring_enter` call. |
| Cooperative | `COOP_TASKRUN` | `RegisterWork` on the owner. | Wakes ring pollers and eventfd; interrupts the owner whenever it is not running in application mode (including `RunningSys` and `BlockedInterruptible`), independent of ring pollers or eventfd (`TWA_SIGNAL_NO_IPI`). |
| Flagged | `TASKRUN_FLAG` with `COOP_TASKRUN` or `DEFER_TASKRUN` | As the chosen mode; sets `IORING_SQ_TASKRUN` while work is pending. | As the chosen mode. |
| Deferred | `DEFER_TASKRUN` (requires `SINGLE_ISSUER`) | Runs only in the issuer's `io_uring_enter` with `GETEVENTS`. | Never interrupts the task; wakes ring pollers and signals any registered eventfd. |

An owner that waits in `io_uring_enter` is woken through its `taskCtx` channel and drains its own pending list without an interrupt. A request that runs as task work never observes the interrupt that queued work causes. `drain` clears it after each read of the pending list. `enqueue` does not interrupt an owner that is draining, because the drain loop reads the list again before it stops. Linux `io_run_task_work` also clears `TIF_NOTIFY_SIGNAL` before it runs the work.

The default-mode and `COOP_TASKRUN` interrupts give a blocked syscall the outcome of an interrupt without a delivered signal. Syscalls that restart transparently restart; syscalls that never restart (for example `epoll_wait`) return `EINTR` and must retry. Runtimes that cannot tolerate `EINTR` on non-restarting syscalls set `DEFER_TASKRUN`. Ring readiness reports `EPOLLIN` while the CQ is non-empty, the overflow list is non-empty, or `COOP_TASKRUN` or `DEFER_TASKRUN` work is pending.

### 3.4 Issuer Identity and SUBMIT_STABLE

`Prep` copies every user pointer at submit time: iovec arrays, paths, socket addresses, `msghdr` and control buffers, `timespec`, `open_how`, `futex_waitv`, and `epoll_event`. The copies live in savable per-opcode argument structs. Data buffers stay as address ranges and are accessed when the body runs. This satisfies `IORING_FEAT_SUBMIT_STABLE`.

Each request captures an identity at submit time, which also satisfies `IORING_FEAT_CUR_PERSONALITY` and `IORING_FEAT_NATIVE_WORKERS`.

| Captured Item | Source at Submit | Reference Held | Released |
| :--- | :--- | :--- | :--- |
| Credentials | Personality table entry, else `Task.Credentials()` | Immutable pointer | With the request. |
| Memory manager | `Task.MemoryManager()` | `IncUsers` for worker and wait requests | At completion (`DecUsers`). |
| File table | `Task.FDTable()` | `IncRef` for worker and SQPOLL requests | At completion. |
| Root, working directory, mount namespace | `Task.FSContext()` | `IncRef` for path opcodes | At completion. |
| Resource limits | `Task.ThreadGroup().Limits()` | Pointer | With the request. |
| Futex manager | `Task.Futex()` | Pointer | With the request. |

The worker context implements `context.Context` and `context.Blocker`. `Value` returns the captured credentials, root, working directory, mount namespace, PID, UTS, IPC, and network namespaces, and limits, and delegates kernel-wide keys to `Kernel.SupervisorContext()`. `CtxCanTrace` returns `false` off-task, so `/proc/[pid]` files that require a ptrace decision fail on SQPOLL and `IOSQE_ASYNC` paths. It never reads the owner task, so a worker survives owner exit. `Block`, `BlockOn`, and `BlockWithTimeout` return `linuxerr.ErrInterrupted` when the request is cancelled, so a FIFO open or a blocked `rpcfs` call stops on cancellation. They also return it after a checkpoint quiesce interrupts the worker softly (Section 9.2).

A held memory manager keeps the address space alive after the owner exits or calls `execve`. Task work compares the request's memory manager with `Task.MemoryManager()` and completes a mismatched request with `ECANCELED`, which covers `execve` without a kernel seam.

### 3.5 Worker Pool

Workers are short-lived goroutines, one per running request, bounded by a per-sandbox semaphore (`Limits.MaxWorkers`, default 64) and an optional per-ring cap from `IORING_REGISTER_IOWQ_MAX_WORKERS`. Requests above the cap wait in a FIFO queue. Workers are not counted in `TaskSet.aioGoroutines`, so `Kernel.Pause` never waits on a worker blocked in a FIFO open. `QuiesceForSave` drains them instead (Section 9). A worker posts its CQE directly and moves a linked successor to the owner's task work or to the worker queue.

Workers run guest bodies only. Work that cancels, completes, or releases requests runs on the lifecycle pool (Section 3.7), so guest bodies blocked in every worker slot cannot delay it.

### 3.6 Task Exit, Exec, and Fork

`Task.taskWork` is dropped when a task exits, so pending retries of an exiting owner need an explicit hook. `kernel.RegisterTaskExitHook` registers an engine hook called from `task_run.go` when `runState` becomes nil, before the goroutine leaves `runningGoroutines`. The engine hook marks the task's `taskCtx` exited, drains queued task work, cancels every request that the task owns across all live rings of the sandbox, posts `ECANCELED` CQEs that other tasks observe, and prunes the idle `taskCtx`. Requests whose target descriptor is an `io_uring` file are refused with `EINVAL` unless the opcode explicitly permits ring targets, preventing ring-on-ring reference cycles.

| Event | Engine Behavior |
| :--- | :--- |
| Owner exit | Exit hook cancels armed, queued, and waiting requests and interrupts running workers. It never waits for a worker, a futex watcher, or a poller. SQPOLL transfers task-bound ownership only to a live task sharing the creator's address space and descriptor table, cancelling orphaned requests with `ECANCELED`. |
| `execve` | Ring descriptors close by default (`O_CLOEXEC`). A pre-exec hook increments the owner's `taskCtx.execGen` before the exec replaces the descriptor table. The exec hook increments it again and then cancels surviving requests. Admission refuses a request bound to an older generation, so a linked successor never issues in the new image. |
| `fork` | The child shares the ring descriptor; the child owns the requests it submits; `SINGLE_ISSUER` rings return `EEXIST` to the child. Registered buffers keep resolving through the registering memory manager, as Linux pinned pages do. |
| Ring close | `Release` signals the SQPOLL poller to stop, cancels every request, and returns without a wait (Section 3.8). The actor that drops the last teardown reference frees ring memory. |

Exit and `execve` publish revocation facts before they sweep `Ring.inflight` (Invariant LC-6). Every admission calls `revokedLocked` under `Ring.mu`. `admitLocked` covers a submission, a promoted link successor, and a `LINK_TIMEOUT` arm. `dispatchChain`, the SQPOLL task-bound handoff (`enqueueTaskBound`), and inline link promotion (`completeInlineSubmitterBatch`) call it directly. A refused request cancels its chain with `ECANCELED`, as the sweep would have done. Each fact below is monotonic.

| Revocation Fact | Publisher | Refused Requests |
| :--- | :--- | :--- |
| `Ring.closed` | `Release` (`cancelForRelease`) | Every request. |
| `taskCtx.execGen` differs from `Request.submitExecGen` | Pre-exec hook, before the exec replaces the descriptor table; exec hook, before its sweep | Every request bound to the owner before the `execve`. |
| Owner `taskCtx` exited | Exit hook, before its sweep | Requests that may not survive a thread exit (`survivesTaskExitLocked`). |
| `Ring.sqPollAdmissionClosed` | `closeSQPollAdmission`, when the creator thread group execs or has no task left that is not exiting | Requests whose chain pins the creator thread group (`chainPinsThreadGroupLocked`). |

A descriptor-creating opcode (`OPENAT`, `OPENAT2`, `FIXED_FD_INSTALL`, `SOCKET`, `PIPE`) gets its table from `Request.InstallFDTable` (Invariant LC-10). On-task, the table is the current table of the task, so an install after `unshare(CLONE_FILES)` lands in the new table, as Linux task work does. Off-task, it is the current table of the live owner, or the table pinned at submission when no owner is live. `InstallFDTable` reads the table first and then calls `revokedLocked`. `execve` replaces the table under the task mutex after the pre-exec hook, so a read of the post-exec table always sees the new `execGen`. An install that races the exec lands in the pre-exec table, as any open that completes before `execve` does. `ACCEPT` and `RECVMSG` with `SCM_RIGHTS` install on-task without `InstallFDTable`. `checkTaskFDTable` and the memory manager check of `runQueuedTaskWork` refuse them after `execve`.

An SQPOLL inline issue never joins `Ring.inflight`, so the poller runs `sqPollInlineRevoked` after classification instead. Once SQPOLL admission is closed, it refuses a request that would borrow the batch's creator memory manager or descriptor table. It also refuses one that holds a transient pin, such as the fixed-buffer memory manager (`bufMM`) that `Prep` takes.

`execGen`, `submitExecGen`, and `sqPollAdmissionClosed` are `nosave` fields. `PrepareAfterRestore` sets `sqPollAdmissionClosed` again for a ring whose poller stopped or died before the save. Section 15.4 lists the cases that revocation does not cover yet.

### 3.7 Lifecycle Pool and Execution Capabilities

Off-task lifecycle work runs on `lifecyclePool` (`pool.go`), one per sandbox. That work covers follow-ups that a callback or poller cannot run inline, memory manager and descriptor table releases, and file drops. Each lane starts workers on demand through `goroutineTracker.spawn`. An idle worker exits after 10 ms (`poolIdleTimeout`). A job never waits for another engine goroutine or pool job, so a wedged `laneDrop` never delays `laneCont` or `lanePin`.

| Lane | Workers | Idle Workers | Jobs |
| :--- | ---: | ---: | :--- |
| `laneCont` | 4 | 1 | Non-blocking continuations in FIFO order: follow-ups, link successors, and timer publication. |
| `lanePin` | 8 | 1 | Memory manager releases (`mmQueue`) ahead of descriptor table releases (`fdtQueue`). At most 6 workers run `fdtQueue` jobs, so 2 stay free for memory managers. |
| `laneDrop` | 32 | 2 | File drops, ring teardown with registered files, SQPOLL creator references, and futex re-arms. Each job runs under an abortable `dropContext`. |

A `laneDrop` job can block in a host call, and a completed request can leave one behind. Queued and running `laneDrop` jobs therefore count against `MaxInflight` (Invariant LC-12). When drop jobs pile up, new submissions return `EBUSY` until the jobs finish.

An `execCap` (`execcap.go`) states what the calling goroutine may block on when it drops request references. `callerCap` is its only source. It compares the goroutine ID with the owner of the context, so a context passed to another goroutine yields `capNoBlock`.

| Capability | Goroutine | Drop Rule |
| :--- | :--- | :--- |
| `capNoBlock` | Pollers, foreign callbacks, exit and exec hooks, `Ring.Release`, and the checkpoint goroutine | Sends memory managers and descriptor tables to `lanePin` and other drops to `laneDrop`. |
| `capTask` | The task goroutine named by the context | Drops inline; a signal or `Kernel.Pause` interrupts a blocking release. |
| `capDrop` | A `lanePin` or `laneDrop` worker that owns the `dropContext` | Drops references that are not the last inline. Sends a last memory manager or descriptor table to `lanePin`, and drops the rest inline under that context. |
| `capWorker` | The `workerPool` goroutine of the request attempt | Drops references that are not the last, and the files of a regular-file request, inline. Sends a last memory manager or descriptor table to `lanePin` and other file drops to `laneDrop`. |
| `capCont` | A `laneCont` worker | Runs follow-ups inline but drops like `capNoBlock`, so a lingering socket never holds `laneCont`. |

`PreQuiesceForSave`, `QuiesceForSave`, and `Shutdown` call `abortDrops`, which interrupts every `dropContext` wait, such as a `SO_LINGER` close. `ResumeAfterSave` reopens drops before it reopens foreign callbacks, so a drop never starts under the abort of an ended quiesce.

### 3.8 Ring Teardown

`Ring.Release` never waits for a worker, a futex watcher, a task-work notifier, or the SQPOLL poller. A task reaches it from `close`, `dup2`, `close_range`, `munmap`, exit, `execve`, and registered ring descriptor drops. A wait there would hold up `Kernel.Pause` behind a host call. Linux defers the blocking part of ring exit to `io_ring_exit_work` in the same way.

1. `Release` counts a pending teardown in `Registry.teardownRings`.
2. It signals the SQPOLL poller to stop (`stopSQPollNoWait`).
3. It sets `Ring.closed` and cancels every inflight request with the supervisor context (`cancelForRelease`).
4. It closes task-work notification and drops the base teardown reference.

`Ring.teardownRefs` counts a base reference, one per inflight request, one per active task-work notifier, and one per active SQPOLL poller (Invariant T-1). `releaseResources` runs exactly once, after the last reference drops. It runs inline in `Release` only when the fixed file table holds no file (`releaseInlineSafe`). Otherwise the last actor queues it on `laneDrop`. A follow-up that runs after teardown posts nothing, because `Ring.closed` is already set.

`releaseResources` releases SQPOLL creator references (FS context and namespaces) on `laneDrop` unless it already runs there. A `lanePin` worker can run `Release` inline when a descriptor table drops the last ring reference. An inline creator drop there would hold a reserved slot. An SQPOLL ring returns its `MaxRings` and `MaxSQPollRings` slots only after its poller exits. The slot bounds live poller goroutines, as Linux `io_ring_exit_work` frees the ring asynchronously.

`Shutdown` is the only caller that joins the SQPOLL poller (`stopSQPoll`). It also still waits on `Ring.inflightWG` (Section 15.2).

---

## 4. Ring Memory and Completion Protocol

Ring regions are `pgalloc.MemoryFile` ranges mapped into the guest by `ConfigureMMap` and into the Sentry by `MapInternal`. This section defines the regions, the treatment of guest-writable fields, CQ posting, waiting, eventfd notification, and page-size rules.

### 4.1 Memory Regions

The engine keeps the upstream layout: one range holds `struct io_rings`, the CQE array, and the SQ index array, and a second range holds the SQEs. `IORING_OFF_SQ_RING` and `IORING_OFF_CQ_RING` translate to the same range, which satisfies `IORING_FEAT_SINGLE_MMAP`.

| mmap Offset | Region | Size Rule | Milestone |
| :--- | :--- | :--- | :--- |
| `IORING_OFF_SQ_RING` (`0x0`) | `io_rings`, CQEs, SQ array | Header + `cq_entries * 16` + `sq_entries * 4` (array omitted with `NO_SQARRAY`), page-rounded | M1 |
| `IORING_OFF_CQ_RING` (`0x8000000`) | Same range as SQ ring | Same | M1 |
| `IORING_OFF_SQES` (`0x10000000`) | SQE array | `sq_entries * 64`, page-rounded | M1 |
| `IORING_OFF_PBUF_RING \| bgid << IORING_OFF_PBUF_SHIFT` (`0x80000000`, shift 16) | Buffer ring of group `bgid` registered with `IOU_PBUF_RING_MMAP` | `ring_entries * 16`, page-rounded | M8 |

`ConfigureMMap` masks the offset with `IORING_OFF_MMAP_MASK` (`0xf8000000`) and returns `EINVAL` for any other value. `Translate` reads only immutable region fields, because the memory manager calls it with `mappingMu` held.

The upstream `sharedBuffer` copy scheme is not thread-safe and is replaced. Header words are accessed with `safemem.LoadUint32`, `safemem.SwapUint32`, and `safemem.CompareAndSwapUint32` on the 4-byte block that holds each word. The header occupies the first 320 bytes of a page-aligned range and never crosses a block. SQE reads and CQE writes use `safemem.CopySeq`, which accepts a multi-block mapping. Go atomics are sequentially consistent, which satisfies the acquire load of `sq.tail` and the release store of `cq.tail` that liburing expects.

### 4.2 Untrusted Ring Fields

Every guest-writable word is untrusted input. The engine keeps private copies of the words it owns and never reads them back from shared memory.

| Field | Writer | Engine Rule |
| :--- | :--- | :--- |
| `sq.tail` | Guest | Load once per batch; pending count is `tail - head` in `uint32` arithmetic, capped at `sq_entries`. |
| `sq.head` | Engine | Private `Ring.sqHead`; the shared word is store-only. |
| SQ array entry | Guest | Read once; an index at or above `sq_entries` increments `sq_dropped` and consumes the slot. With `NO_SQARRAY` the slot is `head & sq_ring_mask`. |
| SQE (64 bytes) | Guest | Copied once into a Sentry value before decode; never re-read. |
| `cq.head` | Guest | Load per post; used count `cqTail - head` above `cq_entries` counts as full. |
| `cq.tail` | Engine | Private `Ring.cqTail`; the shared word is store-only. |
| `sq_flags` | Engine | Atomic OR and AND on `NEED_WAKEUP`, `CQ_OVERFLOW`, and `TASKRUN`; guest writes are overwritten. |
| `cq_flags` | Guest | `IORING_CQ_EVENTFD_DISABLED` read at each notification. |
| `sq_dropped`, `cq_overflow` | Engine | `sq_dropped` is stored from a private counter. `cq_overflow` is incremented in place for each dropped tag CQE, as Linux does. |
| Buffer ring tail and entries | Guest | Tail loaded once per selection; each entry copied once; `addr` and `len` validated before use. |

### 4.3 Completion Posting and Overflow

Any goroutine posts a CQE under `Ring.mu`. When the CQ is full, the CQE joins `Ring.overflow` and the engine sets `IORING_SQ_CQ_OVERFLOW`. The engine moves overflow entries into the CQ in order on every `io_uring_enter` and clears the flag when the list empties. Every overflow entry holds one unit of `MaxInflight`, so the limit bounds the list. A request CQE uses the reservation of its request. A resource tag CQE has no request and reserves its own unit (`postTagCQE`). Without a free unit, a tag CQE goes only into free CQ space. Otherwise the engine drops it, as Linux drops a CQE that it cannot allocate. `MaxInflight` is per sandbox, so another process of the same sandbox can use up the units. It increments `cq_overflow`, and the next `io_uring_enter` wait that would block returns `EBADR` once. Request CQEs are never dropped.

Overflow memory is bounded without dropping. Each submission reserves one `Limits.MaxInflight` slot before consuming an SQE. The slot stays reserved until its CQE enters the CQ ring or the ring closes. At capacity, submission stops and returns the short count, or `EBUSY` when nothing was submitted. A multishot request that meets a full CQ posts its final CQE without `IORING_CQE_F_MORE` and stops, as Linux does. `IOSQE_CQE_SKIP_SUCCESS` suppresses the CQE when the result is not negative (`IORING_FEAT_CQE_SKIP`).

### 4.4 Waiting for Completions

`io_uring_enter` with `GETEVENTS` runs the caller's pending task work, flushes overflow, and waits until `min_complete` CQEs are available. The wait selects on the ring's CQ queue, the caller's `taskCtx` channel, the timeout, and task interruption. `IORING_ENTER_EXT_ARG` passes a 24-byte `io_uring_getevents_arg` (`sigmask`, `sigmask_sz`, `min_wait_usec`, `ts`); any other `argsz` or a nonzero `min_wait_usec` returns `EINVAL`. Without `EXT_ARG`, the fifth argument is a signal set and the sixth its size. The entry point swaps the signal mask with `setTempSignalSet`, as `ppoll` does.

| Outcome | Return Value |
| :--- | :--- |
| `submitted > 0` | `submitted` (a wait failure is not reported). |
| Wait satisfied, nothing submitted | `0`. |
| Timeout expired | `ETIME`. |
| Signal delivered | `EINTR`. |
| Interrupt without a signal (checkpoint stop) | `ERESTART_RESTARTBLOCK` with the remaining deadline and `to_submit = 0`. |
| Ring disabled (`R_DISABLED`) | `EBADFD`. |
| `SINGLE_ISSUER` violation | `EEXIST`. |
| No request or overflow capacity and nothing submitted | `EBUSY`. |

### 4.5 Eventfd Notification

`IORING_REGISTER_EVENTFD` stores an `eventfd` reference under `Ring.tableMu`. The engine calls `EventFileDescription.Signal(1)` once per batch of posted CQEs, after it releases every engine lock. `IORING_REGISTER_EVENTFD_ASYNC` signals only for CQEs posted outside the submit site. A set `IORING_CQ_EVENTFD_DISABLED` bit suppresses the signal. A `POLL_ADD` on the registered eventfd causes no recursion, because its callback only appends to task work.

### 4.6 Page Size

Region sizes round up to `hostarch.PageSize`, which is the guest page size on every target. It is 4 KiB on macOS and Windows and equals the host page size on Linux. The engine accesses rings only through `MapInternal` and `safemem`, so it makes no host page-size assumption. On 16 KiB hosts, `pgalloc` places allocations of 16 KiB or more on 16 KiB boundaries and shares smaller ones (architecture.md Section 3.1). The guest probe runs on the `linux16k.yml` QEMU job to cover a 16 KiB guest page.

---

## 5. Registered Resources

Registered resources are per-ring tables guarded by `Ring.tableMu`. Each request that uses an entry holds a reference on the entry's resource node until it completes.

### 5.1 Fixed Files and Direct Descriptors

The fixed table holds `*vfs.FileDescription` references (at most `RLIMIT_NOFILE` slots). `REGISTER_FILES2` with `IORING_RSRC_REGISTER_SPARSE` creates empty slots. `IORING_FILE_INDEX_ALLOC` allocates the lowest free slot inside the range set by `REGISTER_FILE_ALLOC_RANGE` and returns the index in `res`. The table rejects an `io_uring` file with `EBADF`, which prevents a reference cycle between rings.

With tags (`IORING_FEAT_RSRC_TAGS`), replacing or removing a slot posts a CQE with `user_data` equal to the tag after the last request releases the old node. Non-fixed descriptors resolve at issue time through the captured file table. A linked successor resolves its descriptor only when it issues, so a direct descriptor installed by a predecessor is visible (`IORING_FEAT_LINKED_FILE`).

`ACCEPT` with a direct descriptor calls `socket.Accept`, which installs a descriptor in the owner's table. The body then removes that descriptor and stores the file in the fixed slot. Other threads can observe the transient descriptor; Section 11.7 records this divergence.

### 5.2 Fixed Buffers

Linux pins registered buffer pages. The engine instead records `(memory manager, address range)` per buffer without holding a long-lived user reference on the registering memory manager. Omitting that reference avoids a `Ring` to `MemoryManager` VMA cycle on exit. Each fixed-buffer request borrows `IncUsers` on that memory manager until completion. This keeps registration savable without pinned host pages and keeps per-sandbox `MemoryFile` accounting exact. Registration charges `RLIMIT_MEMLOCK` without `CAP_IPC_LOCK` and charges `Limits.MaxRegisteredBufferBytes` and `Limits.MaxFixedBuffers` per sandbox; any excess returns `ENOMEM`.

While the registering memory manager stays live, `fork` sharers resolve fixed buffers through it, matching Linux pinned pages. After `munmap`, or after exit or `execve` drops that memory manager to zero users, later fixed I/O returns `EFAULT`. `REGISTER_CLONE_BUFFERS` shares buffer entries across rings without duplicating byte accounting.

### 5.3 Provided Buffers

Legacy groups (`PROVIDE_BUFFERS`, `REMOVE_BUFFERS`) store `(addr, len, bid)` lists. Buffer rings (`REGISTER_PBUF_RING`) use guest memory at `ring_addr`, or engine-allocated memory mapped at the `IORING_OFF_PBUF_RING` offset when `IOU_PBUF_RING_MMAP` is set. The head index is private; the guest owns the tail. Selection happens when data is ready, not at arming, so a waiting request never holds a buffer. A selected buffer that the body does not consume returns to its group.

`REGISTER_PBUF_STATUS` reports the private head. `IOU_PBUF_RING_INC` returns `EINVAL`.

### 5.4 Personalities, Restrictions, and Ring Descriptors

`REGISTER_PERSONALITY` stores the caller's credentials and returns an identifier starting at 1; the SQE `personality` field selects them. `REGISTER_RESTRICTIONS` is accepted once, only while the ring is disabled, and filters register opcodes, SQE opcodes, and SQE flags. `REGISTER_ENABLE_RINGS` enables the ring and starts SQPOLL. `REGISTER_RING_FDS` stores up to 16 ring references in the caller's `taskCtx`, so `IORING_ENTER_REGISTERED_RING` and `IORING_REGISTER_USE_REGISTERED_RING` index that table (`IORING_FEAT_REG_REG_RING`). `REGISTER_IOWQ_AFF` validates the CPU mask and stores it without effect, because Sentry goroutines have no guest CPU placement.

---

## 6. Chains, Timeouts, and Cancellation

Ordering obeys Linux semantics. The engine stores successors on the predecessor and keeps one drain queue per ring.

| Mechanism | Rule |
| :--- | :--- |
| `IOSQE_IO_LINK` | The successor issues after the predecessor succeeds. A negative result, a short `READ` or `WRITE`, or a short `SEND` or `RECV` with `MSG_WAITALL` fails the remaining links with `ECANCELED`. |
| `IOSQE_IO_HARDLINK` | The successor issues regardless of the predecessor result. |
| Prep failure in a chain | The failing SQE posts its errno; every other member of the chain posts `ECANCELED`. |
| `IOSQE_IO_DRAIN` | The request waits until all earlier requests complete; later submissions wait behind it. |
| `IORING_OP_TIMEOUT` | Completes with `ETIME` at expiry, or with `0` after `off` CQEs post. Supports `ABS`, `BOOTTIME`, `REALTIME`, `ETIME_SUCCESS`, and `MULTISHOT` (`off` repetitions, 0 for infinite). |
| `IORING_OP_TIMEOUT_REMOVE` | Removes a timeout (`ECANCELED` CQE for it), or re-arms it with `IORING_TIMEOUT_UPDATE` or `IORING_LINK_TIMEOUT_UPDATE`. |
| `IORING_OP_LINK_TIMEOUT` | Arms when its predecessor leaves the issue site unfinished. Expiry cancels the predecessor (`ECANCELED`, or `EINTR` for a started worker) and posts `ETIME`, or `1` when the predecessor is a `FUTEX_WAIT`, `FUTEX_WAITV`, or `WAITID`. Earlier completion posts `ECANCELED` for the timeout. |
| `IORING_OP_ASYNC_CANCEL` | Matches by `user_data` (default), descriptor (`FD`, `FD_FIXED`), opcode (`OP`), any request (`ANY`), and all matches (`ALL`). Returns `0`, a count with `ALL` or `ANY`, `ENOENT`, or `EALREADY` for a running worker. A single `FUTEX_WAIT`, `FUTEX_WAITV`, or `WAITID` target returns `1`, as Linux `io_futex_cancel` and `io_waitid_cancel` return their count. That worker posts `ECANCELED` when it unwinds with zero progress. It posts `EINTR` after a side-effect mark (Section 9.2.3). |
| `REGISTER_SYNC_CANCEL` | Same match rules; the caller blocks until running targets complete or the timeout returns `ETIME`. A won futex target always counts. The caller waits until it leaves `Ring.inflight`, so its CQE posts before the call returns. The timeout does not limit that wait; a signal ends it with the count. |
| `REGISTER_CLOCK` | Selects `CLOCK_MONOTONIC` or `CLOCK_BOOTTIME` for enter waits and relative timeouts. |

When a cancellation claims its target, the target CQE posts before the CQE of the `ASYNC_CANCEL`, `POLL_REMOVE`, or `LINK_TIMEOUT` that claimed it. A futex target publishes from its watcher after `fm.WaitComplete`, which can wait on a contended futex bucket. The claimer then parks as a `partner` of that target (`partner.go`). The last target to publish posts the partner CQE in its own `Ring.mu` section, right after its own CQE. The orders are `[target, ASYNC_CANCEL]` and `[master, LINK_TIMEOUT, LINK_TIMEOUT_UPDATE]`.

Follow-ups (link successors and count `TIMEOUT` requests) of a master and its `LINK_TIMEOUT` run after both CQEs post. A task, a worker, or a `laneCont` worker runs follow-ups inline. A poller, a foreign callback, a timer, or `Ring.Release` queues them on `laneCont`.

---

## 7. SQPOLL Emulation

A Linux SQPOLL thread is a kernel thread that shares the creator's files, memory, and credentials. The engine replaces it with one goroutine per ring that holds the creator's captured identity (Section 3.4). The goroutine runs `Prep` and task-free `Issue`, so non-socket file I/O under SQPOLL never interrupts a task (`IORING_FEAT_SQPOLL_NONFIXED`). Task-bound bodies (`SPLICE`, `TEE`, `PIPE`, socket opcodes, `WAITID`) and pollable socket I/O (`READ`, `WRITE`, `READV`, `WRITEV`, `READ_MULTISHOT` on sockets) run as creator task work and can interrupt the creator. After the creator exits, they run only on a live task sharing its address space and descriptor table; otherwise they complete with `ECANCELED`.

| Phase | Behavior |
| :--- | :--- |
| Active | Consume SQEs; after the last SQE, yield with `runtime.Gosched` for up to 50 µs. |
| Polling | Poll `sq.tail` every 1 ms until `sq_thread_idle` elapses (0 selects 1 s; values above `SQPollIdleMax` clamp to it). |
| Idle | Set `IORING_SQ_NEED_WAKEUP`, re-read `sq.tail` once to avoid a lost wake, and block. |
| Wake | `IORING_ENTER_SQ_WAKEUP` sends a non-blocking signal; the goroutine clears `NEED_WAKEUP`. |
| `IORING_ENTER_SQ_WAIT` | The caller blocks until the SQ has a free slot. |

`IORING_SETUP_SQ_AFF` requires `IORING_SETUP_SQPOLL` (`EINVAL` otherwise), validates `sq_thread_cpu` against the online CPU count, and does not place the goroutine. `IORING_SETUP_ATTACH_WQ` validates that `wq_fd` names a ring of the same sandbox (`ENXIO` for an invalid descriptor or `EINVAL` for a non-ring descriptor) and shares worker accounting. A sandbox holds at most `Limits.MaxSQPollRings` SQPOLL rings; the next request returns `EPERM`. SQPOLL and worker goroutines consume host CPU outside the `cpu.max` enforcement of guest tasks, which the limits bound.

The poller reads the creator identity through an `sqIdentity` snapshot (`mm`, `fdTable`, `gen`, `live`) taken under `sqPoll.mu`. Every stop and every clear of the creator pointers increments `gen`. A task matches the creator only when the snapshot is live and names its memory manager and descriptor table (`matchesTaskSelf`, `matchesTaskOther`). `EnterSQPoll` and `waitSQSpace` read this snapshot and stop a dead poller with `stopSQPollNoWait`.

`sqPoll.pollerActive` counts poller goroutines from their spawn to their exit defer. A paused poller that has not exited yet and the poller that `resumeSQPoll` spawned behind it can both count. The stopper or exit defer that sees the poller stopped with `pollerActive == 0` clears the creator pointers (Invariant M-7). Each active poller holds one teardown reference (Section 3.8).

When the creator thread group execs, or loses its last task that is not exiting, `closeSQPollAdmission` sets `Ring.sqPollAdmissionClosed` before the sweep. A batch request either joins `Ring.inflight` first and is swept, or is refused (Section 3.6). The batch also stops between chains once admission closes, ahead of the poller stop that follows the sweep. A rejected batch drops its memory manager and descriptor table pins after `leaveBusy`, and its ring reference last.

---

## 8. Locks and Invariants

The table orders the engine locks and the upstream locks that the engine takes while it holds one. The order is total; a goroutine acquires locks only in increasing rank.

| Rank | Lock | Type | Protects |
| ---: | :--- | :--- | :--- |
| 1 | `Ring.submitMu` | `sync.Mutex` | `sqHead`, SQ consumption, issuer identity for `SINGLE_ISSUER`, enable state, restrictions, register operations. |
| 2 | `Ring.tableMu` | `sync.RWMutex` | Fixed files, fixed buffers, buffer groups, personalities, eventfd registration. |
| 3 | `Ring.mu` | `sync.Mutex` | In-flight list, link successors, drain queue, timeout lists, overflow list, `cqTail`, `sq_flags` writes. |
| 4 | `waiter.Queue.mu` of a target file | upstream | Waiter entries of that file. |
| 5 | `taskCtx.mu` | `sync.Mutex` | Pending task-work list and wait channel of one task. |
| 6 | `Task.taskWorkMu` | upstream | `Task.taskWork`. |
| Leaf | `Registry.mu`, `Ring.taskrunMu`, `workerPool.mu`, `sqPoll.mu`, `goroutineTracker.mu` | `sync.Mutex` | Sandbox ring set, `taskCtx` map, accounting; pending task-work count and `IORING_SQ_TASKRUN`; worker queue and semaphore; SQPOLL state and creator identity; live engine goroutine counts. |
| Leaf pair | `poolLane.mu`, then `lifecyclePool.mu` | `sync.Mutex` | Lane job queues and worker counts; pool drain and drop abort state. `poolLane.mu` precedes `lifecyclePool.mu`; both are otherwise leaves. |

External locks obey these rules. `FDTable` and memory-manager locks are acquired only inside kernel calls made while the engine holds at most `submitMu` and `tableMu`. Timer callbacks can take `Ring.mu`, so the engine calls `ktime.Timer` methods only after it releases `Ring.mu`. The ring's own CQ queue is notified with no engine lock held. A goroutine never holds the locks of two rings; `MSG_RING` releases the source ring's locks before it locks the target.

The checklocks annotations state these invariants. `scripts/gvisorlint.sh` must print nothing.

```go
type Ring struct {
	submitMu sync.Mutex `state:"nosave"`
	// +checklocks:submitMu
	sqHead uint32

	tableMu sync.RWMutex `state:"nosave"`
	// +checklocks:tableMu
	files fileTable

	mu sync.Mutex `state:"nosave"`
	// +checklocks:mu
	cqTail uint32
	// +checklocks:mu
	overflow cqeList
	// +checklocks:mu
	inflight requestList
}

// postCQELocked writes one CQE to the CQ or appends it to the overflow list.
//
// +checklocks:r.mu
func (r *Ring) postCQELocked(cqe linux.IOUringCqe)

// notifyCompletions wakes CQ waiters, ring pollers, and the registered eventfd.
//
// +checklocksexclude:r.mu
// +checklocksexclude:r.tableMu
func (r *Ring) notifyCompletions(ctx context.Context)
```

| Invariant | Statement |
| :--- | :--- |
| I1 | The shared `cq.tail` word equals `Ring.cqTail` whenever `Ring.mu` is free. |
| I2 | Only a holder of `Ring.submitMu` advances `Ring.sqHead` and its shared word. |
| I3 | No engine lock is held during `waiter.Queue.Notify` on the ring queue or during `eventfd` `Signal`. |
| I4 | A request sits on exactly one of: in-flight list, a `taskCtx` pending list, the worker queue, the drain queue, or a predecessor's successor slot. |
| I5 | Only the CAS into `Completing` leads to CQE posting; wake and cancel race on it and exactly one wins. |
| I6 | No user-memory access happens while `Ring.mu` is held. |
| I7 | A readiness callback acquires only `taskCtx.mu` and `Task.taskWorkMu`. |
| I8 | No goroutine holds locks of two rings. |

The lifecycle invariants below bound every wait that a guest task, callback, poller, or pool worker can reach.

| Invariant | Statement | Mechanical Check |
| :--- | :--- | :--- |
| LC-3 | Only `Shutdown` waits for engine goroutines or pool jobs without a deadline. It mints the only `blocker` value, which `goroutineTracker.waitIdle` and `lifecyclePool.waitIdle` require. Quiesce waits carry a deadline. | `checkquiesce` rejects a `blocker` literal outside `Shutdown`. |
| LC-4 | `callerCap` is the only source of an `execCap`. A capability other than `capNoBlock` requires the caller to run on the goroutine that owns the context. | Review of `execcap.go`. |
| LC-5 | After publication, `linkNext`, `linkTimeout`, `futexWS`, and `futexPaused` change only under `Ring.mu`, through the helpers in `graph.go` or inside an existing `Ring.mu` section. | `checklocks` annotations. |
| LC-6 | Exit, `execve`, SQPOLL admission close, and `Release` publish monotonic revocation facts before they sweep `Ring.inflight`. Every admission calls `revokedLocked` under `Ring.mu`, and every SQPOLL inline issue calls `sqPollInlineRevoked` (Section 3.6). | Audit of `revokedLocked` and `sqPollInlineRevoked` callers. |
| LC-10 | A descriptor install reads its table and then calls `revokedLocked`. The pre-exec hook increments `execGen` before `execve` replaces the table, so no request bound before the `execve` installs into the post-exec table. | `TestIOUring*NeverInstallsInPostExecTable` in `pkg/gvx`; review of `InstallFDTable` callers. |
| LC-12 | Queued and running `laneDrop` jobs count against `MaxInflight`. A full count makes `tryReserveInflight` return `EBUSY` and parks SQPOLL pollers, and each finished job wakes parked pollers. | `TestLaneDropJobsCountAgainstMaxInflight`; review of `hasInflightRoomLocked` callers. |
| LC-7 | Off-task drops send memory managers and descriptor tables to `lanePin` and other drops to `laneDrop`. A `laneCont` worker drops no guest file inline. A `lanePin` worker that runs `Ring.Release` inline queues SQPOLL creator references on `laneDrop`. | Review of `execcap.go` and `releaseSQPollResources`. |
| LC-8 | Every engine goroutine starts through `goroutineTracker.spawn` or `spawnWorker`. Every foreign callback registers through a wrapper in `callbacks.go` or `wait.go`. | `checkquiesce` rejects other `go` statements, timer constructors, and direct registrations. |
| T-1 | `releaseResources` runs once, after the last teardown reference drops (Section 3.8). | Audit of `teardownRefs` increments and `decTeardownRef` calls. |
| M-7 | Creator pointers of an SQPOLL ring clear only when the poller is stopped and `pollerActive == 0`. Readers use an `sqIdentity` snapshot (Section 7). | `checklocks` on `sqPoll.mu`. |

---

## 9. Checkpoint and Restore

`gvx` saves and restores live `io_uring` state through a two-phase quiesce on save and a split activation around `Kernel.Start` on restore. Event-loop workloads holding open rings, armed requests, timers, futex waits, and `SQPOLL` rings checkpoint without closing descriptors.

> [!IMPORTANT]
> Run `iouring.QuiesceForSave` strictly before network (`NATForwarder`, `WireGuardEndpoint`, `PortForwarder`) and `rpcfs` quiescers. Reversing this order can stall an in-flight `io_uring` socket or `rpcfs` operation against a paused backend.

### 9.1 Two-Phase Quiesce and Foreign Callback Exclusion

Checkpoint quiesce runs in two phases around `Kernel.Pause`. Phase 1 lets a stalled body fail before guest vCPUs stop. Phase 2 brings every request and engine goroutine to a savable state.

1. Before `Kernel.Pause`, `Sandbox.Checkpoint` calls `iouring.PreQuiesceForSave(ctx, k, 5*time.Second)`. It evicts idle lifecycle pool workers (`beginDrain`) and aborts drops (`abortDrops`). It then closes the worker dispatch gate and soft-interrupts each running body that Section 9.2 allows (`waitWorkersQuiesced`).
2. Phase 1 then waits until `Registry.teardownRings` reaches zero (`waitRingTeardownsUntil`). A closed ring whose last actor still runs shows up only there, for example a futex watcher blocked in `fm.WaitComplete`. On expiry of the 5 s deadline, `reopenWorkers` reopens drops, ends the pool drain, and reopens the worker gate. Phase 1 then returns `ErrBusy`.
3. After `Kernel.Pause` and `Kernel.ReceiveTaskStatesChecked`, `Sandbox.Checkpoint` calls `iouring.QuiesceForSave(ctx, k, 500*time.Millisecond)` strictly before network and `rpcfs` quiescers. Every phase-2 wait obeys this deadline. On expiry, `ResumeAfterSave` rolls back and the call returns `ErrCheckpointIOUringBusy`.
4. `QuiesceForSave` drains the pool and aborts drops again. It sets the quiesce bit in `Registry.cbState` and joins every mid-flight foreign `pollCallback.NotifyEvent` call (`beginQuiesceCallbacksUntil`). A timer armed while `isQuiescing()` is set pauses immediately (`timeoutState.paused`).
5. It pauses live SQPOLL pollers (`pauseSQPollUntil`) and drains running workers (`waitWorkersQuiesced`).
6. A convergence loop of at most 16 passes (`quiesceMaxPasses`) follows. Each pass pauses armed `ktime.SampledTimer` instances and waits for task-work notifiers and timer callbacks. It then pauses futex waits (`pauseFutexWaits`) and waits for pool jobs and workers. It pauses futex waits a second time, waits for pool jobs again, and waits for every tracked engine goroutine.
7. Each pass ends with `verifyQuiesced` and `Ring.assertQuiescedLocked`. Every timer on `timeouts` and `linkTimeouts` is paused. No request sits in a transient state. No engine goroutine remains live. The unsavable waiter queues are empty (`unsavableCQWaiters`, `syncCancelWaiters`, `syncCancelQueue`, `workerBlockWaiters`). No parked request holds an uncommitted provided buffer (`req.pbuf.active == false`). Exhausting the passes or the deadline rolls back and returns `ErrCheckpointIOUringBusy`.
8. After convergence, `validateSQPollForSave` clears the creator pointers of dead pollers and validates live ones (Invariant M-7). `tagQueuedForSave` stamps 1-based FIFO order onto `Request.workerQueueSeq`, so `Registry.StateFields` stays unchanged.

A live SQPOLL poller stays out of phase 1. The guest still runs then, so a pause would stall `IORING_ENTER_SQ_WAIT`. Each batch also runs inside a `sqPoll.busyWG` busy section. A running guest keeps starting new ones, so a wait for an idle poller would not settle. Phase 2 closes `pauseCh` and waits for the poller to exit (`pauseSQPollUntil`).

`pauseFutexWaits` claims each futex wait parked in `reqWaiting` and settles its watcher with a pause continuation. It never waits for the watcher. The watcher runs `fm.WaitComplete`, which keeps `futex.Manager` buckets empty for `state:"zerovalue"`, and probes its waiter channel without blocking. A delivered `FUTEX_WAKE` completes the request with `0` or the woken index (Invariant M-3). Otherwise the request returns to `reqWaiting` with `futexPaused` set. If a rollback already ended the quiesce, the continuation re-arms the wait on `laneDrop` instead.

`ParkFutexWait` reads the quiesce bit after it publishes the watcher, so a wait that parks during quiesce pauses itself (Invariant Q-3). The second `pauseFutexWaits` pass therefore finds nothing today. It costs one scan and covers any future producer of an unsettled watcher.

`ResumeAfterSave` clears queued worker tags and reopens drops and the pool before it reopens foreign callbacks. For each ring, `resumeRingActive` resumes timers, re-arms paused futex waits on `laneDrop`, and enqueues every armed request once. `ResumeAfterSave` then dispatches ready workers, resumes SQPOLL, and opens the worker gate last. `WaitPrepare` can fault on guest memory, so a re-arm never runs on the resume goroutine or a watcher.

A checkpoint resumes in the reverse of the quiesce order: `rpcfs` mounts, then network backends, then `ResumeAfterSave`, then `Kernel.Unpause`.

`Sandbox.Pause` runs both phases in the same order as a checkpoint, so no worker, poller, or timer runs guest-visible work while the sandbox is paused. When a phase returns `ErrBusy`, `Pause` leaves the sandbox running and returns `ErrPauseIOUringBusy`. A checkpoint of a paused sandbox skips both phases, and its rollback leaves `io_uring` quiesced. `Unpause` resumes the network backends, then `io_uring`, then the kernel.

Section 9.2 defines how a running worker reaches a quiescent state. `Ring.Release`, task exit, and `execve` never wait for a worker, a watcher, or a poller (Section 3.8). `Kernel.Pause` therefore never waits behind a blocked host call.

Performance notes: `Registry.cbState` is a single registry-wide atomic word shared across every foreign `pollCallback.NotifyEvent` cache line in the sandbox. The unconditional post-checkpoint rescan of `reqArmed` requests enqueues each armed request once, interrupting each owning task once on resume or restore.

| Request State | At Quiesce | In the Image | After Resume or Restore |
| :--- | :--- | :--- | :--- |
| Armed readiness | Foreign `NotifyEvent` gated and joined | `waiter.Entry` and `pollCallback` saved in target queue | Full unconditional rescan enqueues every `reqArmed` request (guarding non-ready exited-owner survivors). |
| Timer | `SampledTimer.Pause()` and `NotifyTimer` joined; new timers armed paused | `ktime.SampledTimer` saved | `SampledTimer.Resume()` in `ResumeAfterSave` or `StartAfterRestore`. |
| Pending task work | Tasks stopped by `Kernel.Pause` | `Task.taskWork` and `taskCtx` queues saved | `PrepareAfterRestore` rebuilds `pendingTaskWork` and `IORING_SQ_TASKRUN`; runs on next return or `GETEVENTS`. |
| Worker running, soft-interruptible, unwound without a side effect | Soft-interrupted, buffer recycled, and requeued with zero progress | Saved as `reqQueued` with `workerQueueSeq` | Restored in FIFO order; dispatched when gate opens. |
| Worker running, partial transfer, marked side effect, or abortable FIFO open | Soft-interrupted; completed with the count or `-EINTR` before the save | CQE in ring memory | Guest reaps the CQE. |
| Worker running, not soft-interruptible (for example a `fuse` mutation), `rpcfs` reply pending, or host call stalled | Waited for up to 5 s pre-pause, 500 ms post-pause | Absent (`ErrCheckpointIOUringBusy` if still blocked) | Guest resumes on rollback. |
| Worker queued | Dispatch gate closed; `workerQueueSeq` stamped | Saved as `reqQueued` | Rebuilt in FIFO order in `PrepareAfterRestore`; dispatched in `StartAfterRestore`. |
| Futex wait | Claimed and settled with a pause continuation; a delivered wake completes the request | `futexPaused=true`; `futex.Manager` empty (`zerovalue`) | Re-armed on `laneDrop`; a changed word completes with `0` (`FUTEX_WAIT`) or exact changed index `idx` (`FUTEX_WAITV`). |
| `WAITID` wait | Foreign `NotifyEvent` gated and joined | Entry saved on thread group queue | Rescanned in `ResumeAfterSave` and `StartAfterRestore`. |
| Closed ring with a live actor | Phase 1 waits for `teardownRings == 0` | Absent (`ErrCheckpointIOUringBusy` if still pending) | Guest resumes on rollback. |
| `SQPOLL` goroutine | Paused and joined within deadline; dead creator pointers cleared | Parameters and live creator refs saved | Live pollers restarted by `StartAfterRestore`; dead pollers stay `EOWNERDEAD`. |
| Ring memory | Internal mappings quiescent | `MemoryFile` pages; offsets recomputed on load | Internal mappings rebuilt lazily on first access. |

### 9.2 Soft Interruption of Running Workers

One guest request must not block checkpoint when an interruption can neither lose nor duplicate its effect. Quiesce therefore interrupts a running worker body only when an allowlist proves that an interruption error means zero side effects. Every other running body runs to completion, or it holds checkpoint until the deadline.

`waitWorkersQuiesced` calls `workerPool.interruptForQuiesce` on every pass and at least every `quiesceRepollInterval` (10 ms), because a body can become interruptible after it starts. It sets `workerContext.quiesceRequeue` and soft-interrupts each running attempt for which `workerContext.quiesceInterruptible` is true. After a soft interruption, `Block`, `BlockOn`, `BlockWithTimeout`, `Done`, and `Interrupted` report an interruption. The `Abandoned` channel stays open: only request cancellation (`ASYNC_CANCEL`, `LINK_TIMEOUT`, owner exit, ring close, and `Shutdown`) closes it through `workerContext.Interrupt`.

The pool reads only atomic fields of the worker context, never the request. A completing request clears its file and arguments without `wp.mu`. The worker goroutine therefore stores `quiesceClass` (restartable, tracked) before `Issue` and before its gate check. `BlockOn` sets `inAbortableWait` on the same goroutine.

`workerContext.quiesceInterruptible` is true in three cases:

- **Idempotent request.** The opcode has `OpCapCheckpointRestartable`, and its `OpDesc.CheckpointRestartable` predicate accepts the request (Q-2). A repeated attempt has the same effect as one attempt, so a requeue is safe after any interruption.
- **Tracked request.** `OpDesc.QuiesceTracked` returns true. The read and write opcodes declare it, and it is true only when the file is on a filesystem that implements `iouring.SideEffectReporter`. Only `rpcfs` implements it.
- **Abortable wait.** The body blocks in a wait that `OpDesc.QuiesceAbortableWait` accepts. An interruption there has the effects of a signal on the same wait on the task path. The body already resolved its target, so the engine completes it with `-EINTR` and never requeues it. Only `OPENAT` and `OPENAT2` declare it, for the FIFO open wait (Section 9.2.2).

#### 9.2.1 Allowlist of Non-Idempotent Worker Opcodes

The table records the audit of each non-idempotent `ClassWorker` opcode against each filesystem. `TestIOUringQuiesceAllowlistAudit` fails when a new opcode declares `QuiesceTracked` or `OpCapCheckpointRestartable` without an entry here.

| Opcode | Soft-Interrupted When | Excluded Elsewhere Because |
| :--- | :--- | :--- |
| `WRITE`, `WRITEV`, `WRITE_FIXED`, `WRITEV_FIXED` | The file is on `rpcfs`. | `fuse` forgets a request that the daemon already read. `tmpfs`, `overlay`, `ext4lite`, `hostfs`, and `proc` do not report a partial mutation. A full pipe or socket returns `EAGAIN` and arms poll, so it does not hold a worker. |
| `READ`, `READV`, `READ_FIXED`, `READV_FIXED` that use the file position | The file is on `rpcfs`. | Another filesystem can advance the position, or a `fuse` daemon can apply a read side effect, before an interruption error. |
| `OPENAT`, `OPENAT2` with `O_CREAT` or `O_TRUNC` | The attempt waits in a FIFO open for the peer, on any filesystem. The request completes with `-EINTR` and is not requeued (Section 9.2.2). | Any other target can be created or truncated before an interruption error, for example by `rpcfs` `Create` or `fuse` `FUSE_CREATE`. |
| `FALLOCATE`, `FTRUNCATE` | Never. | `tmpfs` commits an allocated range, including end-of-file growth, before it checks for an interruption. A requeue after a guest truncate grows the file again. |
| `MKDIRAT`, `RENAMEAT`, `UNLINKAT`, `SYMLINKAT`, `LINKAT` | Never. | The filesystem is unknown until the body resolves the path. A `fuse` daemon can apply the change before an interruption error, and the replay reports `EEXIST` or `ENOENT` for the request's own change. |
| `FSETXATTR`, `SETXATTR` | Never. | `fuse` forwards the change to the daemon. |
| Inline opcodes on a worker through `IOSQE_ASYNC`, for example `CLOSE` | Never. | `CLOSE` removes the descriptor before it reports `EINTR`. |

A requeue of a path-based opcode resolves the path again, and by then the path can name another inode. The requeue is therefore sound in two cases only. Either the body has not resolved the path, or it changes no state on any inode that the path can name. The table records this audit for each path-based opcode. `TestIOUringQuiescePathRequeueAudit` fails when the registered table disagrees.

| Path-Based Opcode | Requeued After Path Resolution | Reason |
| :--- | :--- | :--- |
| `STATX`, `GETXATTR` | Yes. | The body only reads. It is still pending when the guest renames the path, so a result for the new inode equals the result of a later submission. |
| `OPENAT`, `OPENAT2` without `O_CREAT`, `O_TRUNC`, and `O_TMPFILE` | Yes. | The open changes no Sentry inode state, and an interrupted FIFO open drops its count. A descriptor for the new inode equals the result of a later submission. This row inherits upstream restartability (Q-2) and is not a proof of zero effects: a `fuse` `FUSE_OPEN` can allocate a daemon handle, and a requeue sends it again. |
| `OPENAT`, `OPENAT2` with `O_CREAT` or `O_TRUNC` | No. | A requeue can create or truncate an inode that the first attempt never reached. A FIFO wait completes with `-EINTR` (Section 9.2.2); every other body runs on. |
| `MKDIRAT`, `RENAMEAT`, `UNLINKAT`, `SYMLINKAT`, `LINKAT`, `SETXATTR` | No. | The body changes the directory or inode that it resolved. The engine requeues it only before `Issue` starts. |

#### 9.2.2 FIFO Open Wait

A guest `OPENAT(O_WRONLY|O_CREAT|O_TRUNC)` on a FIFO without a reader blocks until a reader opens the FIFO. Such an open is neither idempotent nor tracked. Quiesce interrupts it only while it waits for the peer, and the request then completes with `-EINTR` before the save.

The body calls `VirtualFilesystem.OpenAt` with the original flags and path operation, as the `openat(2)` path does. Access checks, `openat2` scoping, the reachability check after the open, and inotify events therefore match the task path. `pipe.VFSPipe.Open` blocks with `BlockOn` on a waitable that `pipe.IsFIFOOpenWait` recognizes. `OPENAT` and `OPENAT2` declare that predicate as `OpDesc.QuiesceAbortableWait`. The worker context sets `inAbortableWait` in `BlockOn` before it checks for an interruption, and quiesce reads only that flag.

The engine thus completes the request exactly as a signal would end the same open on the task path. The wait is not free of effects. The FIFO open in `kernel/pipe` drops its reader or writer count when it is interrupted, as Linux `fifo_open` does. A writer open that is interrupted can wake a reader that waits for a writer, as in Linux. Releasing the unfinished file description can also emit an inotify close event. Each of these effects also follows a signal on the task path.

`openatCheckpointRestartable` returns false for these flags, so the engine never requeues an interrupted attempt. A requeue would resolve the path again. If the guest renamed the FIFO and reused its name for a regular file, the requeued open would truncate that file. Without checkpoint, the open stays bound to the FIFO and completes when a reader opens the renamed FIFO.

`open(2)` documents `EINTR` for a FIFO open that a signal interrupts, so a guest must already accept this result. Saving the resolved dentry and the FIFO wait as checkpoint state was rejected: it needs a saved pipe waiter and a new restore path.

#### 9.2.3 rpcfs Side-Effect Contract

The io_uring worker context implements `rpcfs.SideEffectTracker` (`MarkSideEffect`, `HasSideEffect`, and `Abandoned`). For a caller context that implements it, `rpcfs` obeys these rules:

- It calls `MarkSideEffect` before it sends the first mutating RPC of an operation (`Write`, `Create`, `Mkdir`, `Unlink`, `Rmdir`, `Rename`, `Truncate`, `Chmod`, `Utimens`, and `Symlink`).
- It admits no new mutating operation after a soft interruption: it returns `ERESTARTSYS` without a mark before that operation's first mutating RPC. An operation admitted earlier keeps its mark and sends its remaining RPCs.
- After a mark, every wait of the operation (client acquisition, read-only RPC, and mutating RPC) ignores a soft interruption. The wait ends when the reply arrives or `Abandoned` closes. A soft interruption therefore never splits an operation that started to change remote state.
- A write stops between chunks after an interruption and reports the count that the peer confirmed. `writeRegularLoop` also stops after an interruption.
- `Client.Create` applies `O_TRUNC` to an existing file in its own open, on the local peer and on the stream peer. `OpenAt` therefore sends no `Truncate` after its own `Create`. An older `rungvx mount serve` ignores `O_TRUNC` on the same `gvx-ctrl/2` protocol, so upgrade it together with the sandbox ([`control-protocol.md`](../control-protocol.md)).

Contexts without `SideEffectTracker` (guest tasks) keep the previous `rpcfs` behavior.

#### 9.2.4 Outcome Rules

| Body Outcome After Soft Interruption | Engine Action | Guest-Visible Result |
| :--- | :--- | :--- |
| `Issue` not started (gate closed or `quiesceRequeue` set before the body runs) | Requeue with zero progress (any opcode class). | None; the request runs after resume or restore. |
| Interrupt error (`ErrInterrupted`, `EINTR`, `ERESTARTSYS`, `ERESTARTNOINTR`, `ERESTARTNOHAND`), idempotent request | Recycle a selected provided buffer and requeue. | None; this matches a Linux syscall restart after `-ERESTARTSYS`. |
| Interrupt error, tracked request without a side-effect mark | Recycle a selected provided buffer and requeue. | None; the filesystem proves that nothing changed. |
| Interrupt error, tracked request after `MarkSideEffect` | Complete with `-EINTR` before the save. `rpcfs` returns an interruption error after a mark only on abandonment, which cancellation completes first, so this rule is a defensive fallback. | `-EINTR`. |
| Interrupt error, abortable request (FIFO wait of an `O_CREAT` or `O_TRUNC` open) | Complete with `-EINTR` before the save. | `-EINTR`, as for `open(2)` on a FIFO that a signal interrupts. |
| Partial transfer (`Res > 0`) | Complete with the count before the save. | Short count, as for Linux `write(2)` after a signal. |
| Any other result | Complete normally. | The real result. |
| Body still running at the deadline | Roll back with `ErrCheckpointIOUringBusy`. | None; the guest resumes. |

A soft interruption stays on the worker context for the rest of that attempt, also when the checkpoint rolls back. The body then acts as if a signal interrupted it. For example, a multi-chunk `rpcfs` write past its first chunk completes with the count of the chunks that the peer confirmed.

Invariant S-1: a worker attempt posts at most one outcome, and a soft interruption never discards the reply of an RPC that `MarkSideEffect` recorded. Cancellation always wins over a soft interruption: it closes `Abandoned`, and `rpcfs` then returns `ERESTARTSYS` at once.

A cancelled running body posts `-ECANCELED` only when it proves zero progress. It proves it when it unwinds with `ErrInterrupted` and no mark. A restart error proves it only for a tracked body without a mark.

Every other cancelled running body posts `-EINTR`. A marked body may still have its RPC applied by the peer. An untracked body may have reached a `fuse` daemon that already applied the request. A cancelled FIFO open wait (Section 9.2.2) posts the `-EINTR` of `VFSPipe.Open`.

A link timeout posts `-EINTR` for a running target that it interrupts. A queued target that never started posts `-ECANCELED`. The `LINK_TIMEOUT` SQE posts its own result (Section 6).

Invariant S-2: the engine requeues a body that started only on proof of zero side effects. The proof is an idempotent request, or a tracked request on a `SideEffectReporter` filesystem without a mark. A path-based body that resolved its path is requeued only when it changes no state on any inode that the path can name (Section 9.2.1). An `OPENAT` without `O_CREAT`, `O_TRUNC`, and `O_TMPFILE` inherits restartability from upstream (Q-2). On `fuse`, its `FUSE_OPEN` can allocate a daemon handle, so this inherited divergence is not a proof of zero effects.

#### 9.2.5 Remaining Busy Window

Checkpoint still fails with `ErrCheckpointIOUringBusy` when a worker is running at the deadline in one of these states:

| State | Who Can Open It | Closes When |
| :--- | :--- | :--- |
| A `fuse` daemon holds a non-idempotent request, for example `FUSE_MKDIR`, `FUSE_CREATE`, or `FUSE_WRITE`. | The guest, with its own `fuse` daemon. | The daemon replies. |
| An `rpcfs` mutating RPC reached the peer, and the peer did not reply. | The host peer only. `rpcfs` refuses to open FIFOs, sockets, and devices (`ENXIO`). | The peer replies. |
| A `hostfs` or `ext4lite` host system call does not return. | The host disk only. | The host call returns. |
| An `IOSQE_ASYNC` `CLOSE` of a `fuse` file waits in `OnClose` for the `FUSE_FLUSH` reply. | The guest, with its own `fuse` daemon. `CLOSE` is never soft-interrupted (Section 9.2.1). | The daemon replies. |

Linux has a similar limit for the `fuse` state: system suspend can fail when the freezer cannot freeze a task that waits for a `fuse` reply. The engine does not report `-EINTR` in any of these states, because the request can still take effect after the CQE. No policy knob changes this rule: each alternative (report `EIO`, drop the request, or kill the guest) loses or duplicates a guest-visible side effect. An idempotent `fuse` request is still requeued and sent again after resume, as in upstream gVisor (Q-2). Examples are a `READ` at a fixed offset and an `OPENAT` without `O_CREAT` and `O_TRUNC`.

### 9.3 Manifest Version 4, Split Restore, and Tighter Limits

Checkpoint bundles written with `Config.IOUring.Enabled == true` use manifest version `4` with `"io_uring": true` and explicit `"nat_policy_required"`. Bundles written with `Config.IOUring.Enabled == false` keep versions `1`, `2`, and `3` unchanged. `gvx.Restore` validates the manifest preflight (returning `ErrCheckpointManifest` on corrupt version-4 metadata and `ErrInvalidConfig` when `Config.IOUring.Enabled` disagrees with the bundle) and re-verifies `k.IOUringEnabled` after `Kernel.LoadFrom`. Checkpoints do not cross `gvx` binary versions: `pkg/state` verifies a binary-wide `schemaFingerprint()` across every registered `+stateify savable` type, so a checkpoint taken before M13 cannot be restored by this build and is rejected explicitly with a schema-fingerprint mismatch error (`TestRejectPreM13CommittedFixtureBundle` and `TestRejectPreM13RegistryWireFixture`).

Restoring with tighter `Config.IOUring.Limits` than saved usage never refuses restore: `applyInitialKernelLimits` installs the new bounds while keeping all saved objects alive, blocks new allocations until usage drops below the cap, and releases counters without underflow.

Restore splits `io_uring` activation around `Kernel.Start` so no `Task.Interrupt` call ever runs before `Task.Start` initializes every task's `platform.Context`:

1. Call `iouring.PrepareAfterRestore(ctx, k)` before `Kernel.Start` to rebuild cross-object slot indices, `inflightWG`, `pendingTaskWork`, `IORING_SQ_TASKRUN`, `sqPoll` contexts, and global worker FIFO order (`afterLoad` methods mutate only their own object fields).
2. Call `k.Pause()` before `k.Start()` so restored tasks initialize their platform contexts and park at `Task.doStop()`.
3. Call `iouring.StartAfterRestore(ctx, k)` after `k.Start()` to resume timers, re-arm futex waits, rescan every armed request, open worker dispatch, and restart live `SQPOLL` pollers.
4. Call `k.Unpause()` so guest tasks resume execution.
5. On sandbox exit and `Sandbox.Close`, call `iouring.Shutdown(k.SupervisorContext(), k)` before `MemoryFile.Destroy()`.

---

## 10. Enable Path and Policy

The engine is opt-in per sandbox. This section defines the configuration surface, the default, and the per-sandbox limits.

### 10.1 Configuration Surface

`gvx.Config` gains one field. `rungvx` exposes `-io-uring`, modeled on `-allow-unconfined-systrap` in `pkg/rungvx/run_flags.go`. Limits stay SDK-only.

```go
// IOUringConfig enables the in-Sentry io_uring engine for one sandbox.
type IOUringConfig struct {
	// Enabled exposes io_uring_setup, io_uring_enter, and io_uring_register.
	// When false, the three syscalls return ENOSYS.
	Enabled bool
	// Limits bounds engine resources. A zero field selects its default; a
	// negative field fails New with ErrInvalidConfig.
	Limits IOUringLimits
}

// IOUringLimits bounds io_uring resources of one sandbox.
type IOUringLimits struct {
	MaxRings                 int
	MaxInflight              int
	MaxWorkers               int
	MaxSQPollRings           int
	MaxRegisteredBufferBytes int64
}

// Config gains:
//	IOUring IOUringConfig
```

`initFreshKernel` sets `Kernel.IOUringEnabled` from `cfg.IOUring.Enabled`. `applyInitialKernelLimits` calls `iouring.SetLimits(k, limits)` on both the fresh and the restore paths. `SetLimits` stores the limits in the per-`Kernel` `Registry`, which lives in `kernelExtState` under the key `gvx.iouring`. No limit or counter is a package variable. The task exit hook list is a process-wide code registry filled once from `init`; it holds no guest-visible state.

### 10.2 Default Setting

The recommended default is off. The reasons are listed below.

| Reason | Detail |
| :--- | :--- |
| Container defaults | Docker Engine and containerd default seccomp profiles deny the three `io_uring` syscalls, so OCI workloads already run without them. |
| Guest seccomp expectations | A guest seccomp filter cannot inspect `io_uring` opcodes; a guest that denies `connect(2)` still reaches `IORING_OP_CONNECT`. |
| Attack surface | About 13,000 new Sentry lines become reachable from untrusted guests; host lockdown contains a compromise, but resource exhaustion needs explicit limits. |
| Host CPU | SQPOLL and worker goroutines run outside `cpu.max` enforcement. |
| Upstream precedent | `runsc` keeps `io_uring` behind its opt-in `-iouring` flag. |
| Graceful fallback | libuv, tokio, Bun, and glibc callers fall back to `epoll` or threads on `ENOSYS`. |

Revisit the default after the liburing gate (M14) passes on all five targets for two consecutive releases.

### 10.3 Per-Sandbox Limits

| Limit | Default | Scope | Excess Behavior |
| :--- | ---: | :--- | :--- |
| `MaxRings` | 1,024 | Sandbox | `io_uring_setup` returns `ENOMEM`. |
| SQ entries | 32,768 (`IORING_MAX_ENTRIES`) | Ring | `EINVAL`, or clamp with `IORING_SETUP_CLAMP`. |
| CQ entries | 65,536 (`IORING_MAX_CQ_ENTRIES`) | Ring | `EINVAL`, or clamp with `IORING_SETUP_CLAMP`. |
| `MaxInflight` | 65,536 | Sandbox | Bounds active requests and queued overflow CQEs; submission stops, returning `EBUSY` when nothing was submitted. |
| `MaxWorkers` | 64 | Sandbox | Requests wait in the FIFO worker queue. |
| `MaxFixedFiles` | 65,536 | Sandbox | Registration returns `ENFILE`; per-ring `RLIMIT_NOFILE` and 1,048,576 caps return `EMFILE`. |
| `MaxFixedBuffers` | 65,536 | Sandbox | Registration returns `ENOMEM`; per-ring 16,384 cap returns `EINVAL`. |
| `MaxPersonalities` | 65,536 | Sandbox | Registration returns `ENOMEM`; per-ring `MaxPersonalitiesPerRing` (65,535) returns `EBUSY`. |
| `MaxPbufGroups` | 4,096 | Sandbox | `PROVIDE_BUFFERS` and `REGISTER_PBUF_RING` return `ENOMEM`. |
| `MaxPbufLegacyBuffers` | 65,536 | Sandbox | `PROVIDE_BUFFERS` returns `ENOMEM`. |
| `MaxPbufRingEntries` | 262,144 | Sandbox | `REGISTER_PBUF_RING` returns `ENOMEM`. |
| `MaxRegisteredBufferBytes` | 1 GiB | Sandbox | `ENOMEM`; `RLIMIT_MEMLOCK` also applies without `CAP_IPC_LOCK`. |
| `MaxPrepCopyBytes` | 16 MiB | Sandbox | Prep-time guest copies (paths, xattr names and values, iovecs, sockaddrs, `futex_waitv` arrays) return `ENOMEM` when exceeded. |
| `MaxSQPollRings` | 4 | Sandbox | `io_uring_setup` returns `EPERM`. |
| `SQPollIdleMax` | 1 s | Ring | `sq_thread_idle` clamps to it. |
| Quiesce deadline | 5 s | Checkpoint | `ErrCheckpointIOUringBusy`. |

Ring memory is charged to the sandbox `MemoryFile` accounting through `AllocOpts.MemCgID`, as the upstream allocation does.

---

## 11. ABI Reference

The tables in this section are the implementation contract. Each item appears in exactly one milestone; items marked "refuse" return the stated errno for the life of the design.

### 11.1 Setup Flags

| Flag | Bit | Decision | Milestone |
| :--- | ---: | :--- | :--- |
| `IOPOLL` | 0 | Refuse (`EINVAL`) | None |
| `SQPOLL` | 1 | Implement | M12 |
| `SQ_AFF` | 2 | Accept and validate | M12 |
| `CQSIZE` | 3 | Implement | M1 |
| `CLAMP` | 4 | Implement | M1 |
| `ATTACH_WQ` | 5 | Accept and validate | M12 |
| `R_DISABLED` | 6 | Implement | M1 |
| `SUBMIT_ALL` | 7 | Implement | M1 |
| `COOP_TASKRUN` | 8 | Implement | M3 |
| `TASKRUN_FLAG` | 9 | Implement | M3 |
| `SQE128` | 10 | Refuse (`EINVAL`) | None |
| `CQE32` | 11 | Refuse (`EINVAL`) | None |
| `SINGLE_ISSUER` | 12 | Implement | M3 |
| `DEFER_TASKRUN` | 13 | Implement | M3 |
| `NO_MMAP` | 14 | Refuse (`EINVAL`) | None |
| `REGISTERED_FD_ONLY` | 15 | Refuse (`EINVAL`) | None |
| `NO_SQARRAY` | 16 | Implement | M1 |
| `HYBRID_IOPOLL` | 17 | Refuse (`EINVAL`) | None |

Each flag returns `EINVAL` until its milestone merges.

### 11.2 Feature Bits

A feature bit is advertised only from the milestone that satisfies its obligation.

| Feature | Bit | Obligation | Milestone |
| :--- | ---: | :--- | :--- |
| `SINGLE_MMAP` | 0 | SQ and CQ rings share one mapping. | M1 |
| `NODROP` | 1 | No request CQE is dropped. A resource tag CQE beyond `MaxInflight` is dropped and reported as `EBADR` (Section 4.3). | M1 |
| `SUBMIT_STABLE` | 2 | All user pointers are copied at submit. | M3 |
| `RW_CUR_POS` | 3 | Offset `-1` uses and advances the file position. | M3 |
| `CUR_PERSONALITY` | 4 | Requests run with submit-time credentials. | M3 |
| `FAST_POLL` | 5 | Pollable files arm readiness instead of blocking. | M3 |
| `POLL_32BITS` | 6 | `poll32_events` carries all 32 event bits. | M6 |
| `SQPOLL_NONFIXED` | 7 | SQPOLL accepts non-fixed descriptors. | M12 |
| `EXT_ARG` | 8 | `io_uring_getevents_arg` with signal mask and timeout. | M1 |
| `NATIVE_WORKERS` | 9 | Workers use the submitter's files, memory, and credentials. | M3 |
| `RSRC_TAGS` | 10 | Tagged files and buffers post release CQEs. | M7b |
| `CQE_SKIP` | 11 | `IOSQE_CQE_SKIP_SUCCESS` suppresses CQEs. | M5 |
| `LINKED_FILE` | 12 | Linked successors resolve descriptors at issue. | M10a |
| `REG_REG_RING` | 13 | `io_uring_register` accepts registered ring indexes. | M7c |

`RECVSEND_BUNDLE`, `MIN_TIMEOUT`, `RW_ATTR`, and `NO_IOWAIT` stay unadvertised.

### 11.3 Enter Flags

| Flag | Bit | Decision | Milestone |
| :--- | ---: | :--- | :--- |
| `GETEVENTS` | 0 | Implement | M1 |
| `SQ_WAKEUP` | 1 | Implement | M12 |
| `SQ_WAIT` | 2 | Implement | M12 |
| `EXT_ARG` | 3 | Implement | M1 |
| `REGISTERED_RING` | 4 | Implement | M7c |
| `ABS_TIMER`, `EXT_ARG_REG`, `NO_IOWAIT` | 5 to 7 | Refuse (`EINVAL`) | None |
| Legacy signal set | not a flag | Implement | M1 |

### 11.4 Opcodes

"Class" names the execution class: inline, poll (non-blocking attempt then readiness), worker, or wait. "Worker or poll" selects by file classification (Section 3.2). "Task" marks task-bound bodies.

| Op | Name | Decision | Class | Task | Milestone |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 0 | `NOP` | Implement | Inline | No | M1 |
| 1 | `READV` | Implement | Worker or poll | No | M3 |
| 2 | `WRITEV` | Implement | Worker or poll | No | M3 |
| 3 | `FSYNC` | Implement | Worker | No | M3 |
| 4 | `READ_FIXED` | Implement | Worker or poll | No | M7b |
| 5 | `WRITE_FIXED` | Implement | Worker or poll | No | M7b |
| 6 | `POLL_ADD` | Implement | Wait | No | M6 |
| 7 | `POLL_REMOVE` | Implement | Inline | No | M6 |
| 8 | `SYNC_FILE_RANGE` | Implement | Worker | No | M10b |
| 9 | `SENDMSG` | Implement | Poll | Yes | M9 |
| 10 | `RECVMSG` | Implement (multishot) | Poll | Yes | M9 |
| 11 | `TIMEOUT` | Implement | Wait | No | M5 |
| 12 | `TIMEOUT_REMOVE` | Implement | Inline | No | M5 |
| 13 | `ACCEPT` | Implement (multishot, direct) | Poll | Yes | M9 |
| 14 | `ASYNC_CANCEL` | Implement | Inline | No | M5 |
| 15 | `LINK_TIMEOUT` | Implement | Wait | No | M5 |
| 16 | `CONNECT` | Implement | Poll | Yes | M9 |
| 17 | `FALLOCATE` | Implement | Worker | No | M10b |
| 18 | `OPENAT` | Implement (direct) | Worker | No | M10a |
| 19 | `CLOSE` | Implement (direct) | Inline | No | M7a |
| 20 | `FILES_UPDATE` | Implement | Inline | No | M7a |
| 21 | `STATX` | Implement | Worker | No | M10a |
| 22 | `READ` | Implement (buffer select) | Worker or poll | No | M3 |
| 23 | `WRITE` | Implement | Worker or poll | No | M3 |
| 24 | `FADVISE` | Implement | Inline | No | M10b |
| 25 | `MADVISE` | Implement | Inline | No | M10b |
| 26 | `SEND` | Implement | Poll | Yes | M9 |
| 27 | `RECV` | Implement (multishot) | Poll | Yes | M9 |
| 28 | `OPENAT2` | Implement (direct) | Worker | No | M10a |
| 29 | `EPOLL_CTL` | Implement | Inline | No | M6 |
| 30 | `SPLICE` | Implement | Poll | Yes | M10b |
| 31 | `PROVIDE_BUFFERS` | Implement | Inline | No | M8 |
| 32 | `REMOVE_BUFFERS` | Implement | Inline | No | M8 |
| 33 | `TEE` | Implement | Poll | Yes | M10b |
| 34 | `SHUTDOWN` | Implement | Inline | Yes | M9 |
| 35 | `RENAMEAT` | Implement | Worker | No | M10a |
| 36 | `UNLINKAT` | Implement | Worker | No | M10a |
| 37 | `MKDIRAT` | Implement | Worker | No | M10a |
| 38 | `SYMLINKAT` | Implement | Worker | No | M10a |
| 39 | `LINKAT` | Implement | Worker | No | M10a |
| 40 | `MSG_RING` | Implement | Inline | No | M11 |
| 41 | `FSETXATTR` | Implement | Worker | No | M10a |
| 42 | `SETXATTR` | Implement | Worker | No | M10a |
| 43 | `FGETXATTR` | Implement | Worker | No | M10a |
| 44 | `GETXATTR` | Implement | Worker | No | M10a |
| 45 | `SOCKET` | Implement (direct) | Inline | Yes | M9 |
| 46 | `URING_CMD` | Refuse (`EINVAL`) | None | None | None |
| 47 | `SEND_ZC` | Implement as copy | Poll | Yes | M9 |
| 48 | `SENDMSG_ZC` | Implement as copy | Poll | Yes | M9 |
| 49 | `READ_MULTISHOT` | Implement | Poll | No | M8 |
| 50 | `WAITID` | Implement | Wait | Yes | M11 |
| 51 | `FUTEX_WAIT` | Implement | Wait | No | M11 |
| 52 | `FUTEX_WAKE` | Implement | Inline | No | M11 |
| 53 | `FUTEX_WAITV` | Implement | Wait | No | M11 |
| 54 | `FIXED_FD_INSTALL` | Implement | Inline | No | M7a |
| 55 | `FTRUNCATE` | Implement | Worker | No | M10b |
| 56 | `BIND` | Implement | Inline | Yes | M9 |
| 57 | `LISTEN` | Implement | Inline | Yes | M9 |
| 58 | `RECV_ZC` | Refuse (`EINVAL`) | None | None | None |
| 59 | `EPOLL_WAIT` | Implement | Poll | No | M6 |
| 60 | `READV_FIXED` | Implement | Worker or poll | No | M7b |
| 61 | `WRITEV_FIXED` | Implement | Worker or poll | No | M7b |
| 62 | `PIPE` | Implement (direct) | Inline | Yes | M10b |
| 63 and above | `NOP128`, `URING_CMD128`, later opcodes | Refuse (`EINVAL`) | None | None | None |

`IORING_REGISTER_PROBE` reports `last_op = 62` and sets `IO_URING_OP_SUPPORTED` exactly for opcodes present in the op registry. Each milestone registers its opcodes from `init`, so the probe result tracks the merged set.

### 11.5 SQE and Opcode Flags

| Flag Group | Values | Milestone |
| :--- | :--- | :--- |
| SQE flags | `ASYNC` (M3); `IO_LINK`, `IO_HARDLINK`, `IO_DRAIN`, `CQE_SKIP_SUCCESS` (M5); `FIXED_FILE` (M7a); `BUFFER_SELECT` (M8) | As listed |
| Poll | `IORING_POLL_ADD_MULTI`, `UPDATE_EVENTS`, `UPDATE_USER_DATA`, `ADD_LEVEL` | M6 |
| Timeout | `ABS`, `UPDATE`, `BOOTTIME`, `REALTIME`, `LINK_TIMEOUT_UPDATE`, `ETIME_SUCCESS`, `MULTISHOT` | M5 |
| Cancel | `ALL`, `FD`, `ANY`, `FD_FIXED`, `USERDATA`, `OP` | M5 |
| Accept | `MULTISHOT`, `DONTWAIT`, `POLL_FIRST` | M9 |
| Send and receive | `RECVSEND_POLL_FIRST`, `RECV_MULTISHOT`, `RECVSEND_FIXED_BUF`, `SEND_ZC_REPORT_USAGE`; `RECVSEND_BUNDLE` refused | M9 |
| `MSG_RING` | `IORING_MSG_DATA`, `IORING_MSG_SEND_FD`, `MSG_RING_CQE_SKIP`, `MSG_RING_FLAGS_PASS` | M11 |
| Fixed install | `IORING_FIXED_FD_NO_CLOEXEC` | M7a |
| CQE flags | `F_BUFFER`, `F_MORE`, `F_SOCK_NONEMPTY`, `F_NOTIF`; `F_BUF_MORE` never set | M3 to M9 |

`SEND_ZC` copies the payload during the send, posts the result CQE with `F_MORE`, and then posts the `F_NOTIF` CQE. Of the gvx socket providers, only netstack TCP and UDP sockets support zero copy, as Linux `SOCK_SUPPORT_ZC` does. On any other socket, `SEND_ZC` and `SENDMSG_ZC` fail with `EOPNOTSUPP` before `POLL_FIRST` applies, and still post both CQEs. With `SEND_ZC_REPORT_USAGE`, the notification `res` carries `IORING_NOTIF_USAGE_ZC_COPIED`, both after a copy and after a refused send that never used zero copy.

### 11.6 Register Opcodes

| Op | Name | Decision | Milestone |
| ---: | :--- | :--- | :--- |
| 0, 1 | `REGISTER_BUFFERS`, `UNREGISTER_BUFFERS` | Implement | M7b |
| 2, 3 | `REGISTER_FILES`, `UNREGISTER_FILES` | Implement | M7a |
| 4, 5 | `REGISTER_EVENTFD`, `UNREGISTER_EVENTFD` | Implement | M1 |
| 6 | `REGISTER_FILES_UPDATE` | Implement | M7a |
| 7 | `REGISTER_EVENTFD_ASYNC` | Implement | M1 |
| 8 | `REGISTER_PROBE` | Implement | M1 |
| 9, 10 | `REGISTER_PERSONALITY`, `UNREGISTER_PERSONALITY` | Implement | M7c |
| 11 | `REGISTER_RESTRICTIONS` | Implement | M7c |
| 12 | `REGISTER_ENABLE_RINGS` | Implement | M1 |
| 13, 14 | `REGISTER_FILES2`, `REGISTER_FILES_UPDATE2` | Implement | M7a |
| 15, 16 | `REGISTER_BUFFERS2`, `REGISTER_BUFFERS_UPDATE` | Implement | M7b |
| 17, 18 | `REGISTER_IOWQ_AFF`, `UNREGISTER_IOWQ_AFF` | Validate and store | M7c |
| 19 | `REGISTER_IOWQ_MAX_WORKERS` | Implement as per-ring cap | M7c |
| 20, 21 | `REGISTER_RING_FDS`, `UNREGISTER_RING_FDS` | Implement | M7c |
| 22, 23 | `REGISTER_PBUF_RING`, `UNREGISTER_PBUF_RING` | Implement | M8 |
| 24 | `REGISTER_SYNC_CANCEL` | Implement | M5 |
| 25 | `REGISTER_FILE_ALLOC_RANGE` | Implement | M7a |
| 26 | `REGISTER_PBUF_STATUS` | Implement | M8 |
| 27, 28 | `REGISTER_NAPI`, `UNREGISTER_NAPI` | Refuse (`EINVAL`) | None |
| 29 | `REGISTER_CLOCK` | Implement | M5 |
| 30 | `REGISTER_CLONE_BUFFERS` | Implement | M7b |
| 31 | `REGISTER_SEND_MSG_RING` | Implement | M11 |
| 32 | `REGISTER_ZCRX_IFQ` | Refuse (`EINVAL`) | None |
| 33 | `REGISTER_RESIZE_RINGS` | Refuse (`EINVAL`) | None |
| 34 | `REGISTER_MEM_REGION` | Refuse (`EINVAL`) | None |
| Flag bit 31 | `IORING_REGISTER_USE_REGISTERED_RING` | Implement | M7c |

### 11.7 Scope Decisions and Divergences

The tables below record each item moved between "implement" and "refuse", and each behavior that differs from Linux.

| Item | Decision | Reason |
| :--- | :--- | :--- |
| `IOPOLL`, `HYBRID_IOPOLL` | Refuse | Polled I/O needs `O_DIRECT` on block devices with poll queues; no guest filesystem has them, so every request would fail with `EOPNOTSUPP`. |
| `SQE128`, `CQE32` | Refuse | Only `URING_CMD` passthrough consumes the large formats, and `URING_CMD` is refused. Doubling slot sizes touches every SQ and CQ path. |
| `NO_MMAP`, `REGISTERED_FD_ONLY` | Refuse | Rings in guest memory need pinned ranges whose `memmap.File` references are not savable. `REGISTERED_FD_ONLY` requires `NO_MMAP`. |
| `URING_CMD`, `RECV_ZC`, `ZCRX_IFQ`, `NAPI` | Refuse | No guest device driver, NIC queue, or busy-poll backend exists. |
| `RESIZE_RINGS`, `MEM_REGION` | Refuse | Both move ring memory under live guest mappings. |
| `RECVSEND_BUNDLE`, `IOU_PBUF_RING_INC`, `ABS_TIMER`, `EXT_ARG_REG`, `min_wait_usec` | Refuse | Outside the liburing 2.5 to 2.9 target; their feature bits stay unadvertised. |
| `CLONE_BUFFERS`, `SEND_MSG_RING`, `PBUF_STATUS`, `CLOCK` | Implement | Each reuses an existing table or path in under 100 lines. |
| `EPOLL_WAIT`, `READV_FIXED`, `WRITEV_FIXED`, `PIPE` | Implement | Each wraps an exported Sentry primitive (`EpollInstance.ReadEvents`, fixed buffers, `pipe.NewVFSPipe`). |
| `SEND_ZC`, `SENDMSG_ZC` | Implement as copy | The notification contract holds when the payload is copied before `F_NOTIF`. |
| `IOWQ_MAX_WORKERS` | Implement | A per-ring cap on the existing worker semaphore costs less than a validated no-op. |

| Divergence | gvx Behavior | Linux Behavior |
| :--- | :--- | :--- |
| Fixed buffer after `munmap`, remap, or registering `MemoryManager` release | Fixed I/O reads or writes the current mapping at the registered virtual range in the registering `MemoryManager`; unmapped pages or a released `MemoryManager` return `EFAULT`, and a fork sharer or `CLONE_BUFFERS` clone observes remaps made by the registering process. | Pinned physical pages registered at `REGISTER_BUFFERS` time stay usable regardless of later `munmap` or remap. |
| Guest-memory buffer ring after `munmap` or remap | Selection reads the current mapping in the registering memory manager; unmapped pages return `EFAULT`. | Pinned pages stay usable. |
| Direct descriptor from `ACCEPT` | A transient descriptor appears in the owner's table. | No transient descriptor. |
| SQPOLL task-bound opcodes and pollable socket I/O | `SPLICE`, `TEE`, `PIPE`, socket opcodes, `WAITID`, and pollable socket I/O (`READ`, `WRITE`, `READV`, `WRITEV`, `READ_MULTISHOT`) run as task work on the creator or a compatible sibling. They can interrupt that task and complete with `ECANCELED` when no task shares the creator's address space and descriptor table. | Run on the SQPOLL kernel thread. |
| `execve` | Surviving requests cancel immediately via the exec hook after image replacement. | Cancelled during `execve`. |
| Worker and SQPOLL CPU time | Not charged to guest `cpu.max`. | Charged to the `io-wq` and SQPOLL threads. |
| Parked futex waits | Each parked `FUTEX_WAIT` or `FUTEX_WAITV` runs one watcher goroutine. A sandbox runs at most 4096 (`maxFutexWatchers`); a further wait completes with `ENOMEM`. | Bounded only by memory; a failed allocation returns `ENOMEM`. |
| `OPENAT2` with `RESOLVE_CACHED` | Rejects `O_CREAT`, `O_TRUNC`, and `O_TMPFILE` with `EAGAIN`; otherwise resolves normally without dentry-cache refusal. | Returns `EAGAIN` whenever any path component misses the dentry cache. |
| Remote `MSG_RING` at sandbox inflight cap | Returns `EOVERFLOW` when target overflow or deferred queues exhaust `MaxInflight`. | Allocates overflow nodes until memory exhaustion returns `ENOMEM`. |
| Socket opcodes with registered personality or deferred execution | Socket creation, bind, connect, accept, and control-message credential validation use the executing task's current credentials. A personality cannot override them, and a deferred socket operation without a personality uses credentials at execution time rather than submit time. Full support requires a Tier 3 subjective-credentials pointer on `kernel.Task` (not implemented). | Evaluates socket permissions against submit-time or personality-overridden subjective credentials. |
| Off-task `/proc/[pid]` ptrace gating | `CtxCanTrace` returns `false` off-task, so `/proc/[pid]` files requiring a ptrace decision fail with `EACCES` on SQPOLL and `IOSQE_ASYNC` paths. | Evaluates ptrace access against the submitting task's credentials. |
| Task-bound pollable I/O on thread exit | Task-bound pollable requests (`READ`, `RECV`, `WRITE`, `SEND` parked on pipes or sockets) cancel with `ECANCELED` immediately when the submitting thread exits. | Linux v6.12 leaves non-tracked pollable I/O armed across thread exit and completes it with `ECANCELED` on the next file wakeup (`PF_EXITING`). |
| `ASYNC_CANCEL` and `REGISTER_SYNC_CANCEL` with `CANCEL_ALL` or `CANCEL_ANY` | Returns the exact count `N` of cancelled requests across poll, timeout, futex, waitid, and worker targets. | Linux v6.12 `__io_async_cancel` counts `io_try_cancel` calls rather than individual requests and returns `1` for `N` cancelled futex or waitid waiters. |
| Cross-process fixed-buffer borrow across registering group exit | An active fixed-buffer request in a live thread group retains a transient `MemoryManager` reference (`bufMM`) on the exiting registering group until that request completes, preserving `CLONE_BUFFERS` semantics. | Pinned physical pages outlive the registering `mm_struct` without holding an `mm_users` reference. |
| Multishot `POLL_ADD` on an `epoll` fd watching the ring's own `eventfd` | `vfs.EpollInstance` drops `eventUringWake`, so multishot re-fires until `cq_entries` fills and stops; the guest consumes only its own CPU. | Linux forwards `EPOLL_URING_WAKE` through `ep_poll_callback` and switches the poll to one-shot on the first self-wakeup. |
| Checkpoint with a blocked worker | Quiesce soft-interrupts a running worker only in the three cases of Section 9.2. These are an idempotent request, an `rpcfs` read or write, and an `O_CREAT` or `O_TRUNC` open that waits in a FIFO. For the FIFO open, `-EINTR` has the effects of a signal on the task path. The first two are requeued, or complete with their count before the save. The FIFO open completes with `-EINTR`, because a requeue would resolve its path again. Every other body runs on; if it still runs after the 5 s timeout, checkpoint fails with `ErrCheckpointIOUringBusy` and the guest resumes. A guest `fuse` daemon keeps this window open until it replies to a non-idempotent request or to the `FUSE_FLUSH` of an `IOSQE_ASYNC` `CLOSE`. Otherwise only a stalled `rpcfs` peer or host call opens it (Section 9.2.5). An `OPENAT` without `O_CREAT`, `O_TRUNC`, and `O_TMPFILE` on `fuse` is requeued as in upstream, although its `FUSE_OPEN` can allocate a daemon handle (Invariant S-2). | CRIU freezes user threads and cannot checkpoint active `io_uring` instances natively. |
| Interrupted blocking FIFO open (pre-existing upstream gVisor behavior) | `pipe.VFSPipe.Open` drops the new file description on interruption, so inotify reports `IN_CLOSE_WRITE` (`IN_CLOSE_NOWRITE` for a reader) without `IN_OPEN`. A guest `open(2)` and an `OPENAT` that quiesce completes with `-EINTR` report the same event. | `fifo_open` fails before `do_dentry_open` sets `FMODE_OPENED`, so `__fput` reports no close event. |
| Off-task write to `/proc/[pid]/comm` | `commData.Write` requires a calling task in the same thread group, so `WRITE`, `WRITEV`, `WRITE_FIXED`, and `WRITEV_FIXED` fail with `EINVAL` on SQPOLL and `IOSQE_ASYNC` paths. | `io-wq` and SQPOLL threads belong to the submitting process, so the write succeeds. |
| `FMODE_NOWAIT` file set for `IOSQE_ASYNC` multishot | Sockets, `pipe2` pipes, `eventfd`, `timerfd`, `signalfd`, and `/dev/random` count as `FMODE_NOWAIT`. A `READ_MULTISHOT` on another pollable file without `O_NONBLOCK` attempts first. | Every other Linux file with `FMODE_NOWAIT` and a poll method also arms first. Arming first changes only the order of the first attempt and the arm. |
| `O_PATH` file descriptors | The engine resolves `O_PATH` files for every opcode. Each opcode then fails on its own, for example with `EBADFD` for an `IOSQE_ASYNC` multishot request. | `io_file_get_normal` calls `fget` (`io_uring/io_uring.c:1909`), which refuses `FMODE_PATH` files (`fs/file.c:1016-1019`), so every such request fails with `EBADF`. |
| Zero copy on other socket providers | The zero-copy test reads the protocol from `Socket.Type`. The runsc `hostinet` and network plugin providers report the requested protocol, so they refuse TCP and UDP sockets created with protocol 0. gvx does not build them. | Linux also allows zero copy on UDP-Lite and on eligible `AF_VSOCK` connections, which gvx does not provide. |
| Stalled `CheckpointStream(LeaveRunning=false)` writer during `Sandbox.Close` | `CheckpointStream` holds `ckptMu` across the writer and checks `streamAbort` between writes. If a `Write` call wedges, `Close` times out at `stopTimeout`. It keeps memory, mounts, and the platform until the `Write` returns and `Close` is retried. | Not applicable: this is a host SDK boundary with no Linux counterpart. |
| `READ_MULTISHOT` on a blocking pollable file after its buffers run out | On a pollable file without `O_NONBLOCK` or `FMODE_NOWAIT`, the engine keeps multishot mode, inline or with `IOSQE_ASYNC`. Once the buffer group runs out, the issue loop can fail the request with a final `ENOBUFS` while the file is empty. | An issue that no multishot poll drives posts one `IORING_CQE_F_MORE` result and returns `-EAGAIN` (`io_uring/rw.c:992-1002`). With `IOSQE_ASYNC`, `io_wq_submit_work` also clears `REQ_F_APOLL_MULTISHOT` (`io_uring/io_uring.c:1834`), so the poll is one-shot (`io_uring/poll.c:733`). The request then waits for the next readiness event, so the guest can replenish or cancel first. |
| Pollable request whose `EventRegister` fails twice | After one more issue that would block, the request completes with the registration error, such as `EPERM` on an unmounted `/dev/fuse`. | The `io-wq` retry blocks in the operation. |
| Level-triggered `POLL_ADD` on an unmounted `/dev/fuse` | The upstream FUSE device refuses `EventRegister` with `EPERM`. An edge-triggered `POLL_ADD` completes with the sampled `POLLERR` in every mode, and socket opcodes fail with `ENOTSOCK`. A `POLL_ADD` with `IORING_POLL_ADD_LEVEL` that registers a waiter (multishot, or with `IOSQE_ASYNC`) completes with `EPERM`. | `fuse_dev_poll` reports `EPOLLERR` without a waiter. `__io_arm_poll_handler` completes an edge-triggered poll with that mask and fails a level-triggered one with `EINVAL`. |
| Explicit cancel CQE ordering | When a cancellation claims its target, the target CQE posts before the `ASYNC_CANCEL`, `POLL_REMOVE`, or `LINK_TIMEOUT` CQE. Under futex bucket contention, both CQEs wait together (Section 6). | Target completions run through `task_work`, without a general target-before-cancel order. |
| Task exit, `execve`, and ring close with a non-interruptible host call | Exit, `execve`, and `close` of a ring return at once, so `Kernel.Pause` never stalls. A worker, SQPOLL batch, or `laneDrop` job in a non-interruptible host call pins only its own operands. Quiesce then returns `ErrCheckpointIOUringBusy`. | `io_uring_cancel_generic` sleeps in the exiting task until its inflight count reaches zero. |
| `SO_LINGER` on a request drop | A drop on a verified task goroutine blocks under that task; a signal or `Kernel.Pause` interrupts it. An off-task drop runs on `laneDrop` under `dropContext` and ends early on quiesce or `Shutdown`. | Runs in `__fput` through `task_work` or a delayed workqueue. Linger is skipped when `PF_EXITING` is set (not verified). |
| Sequential close inside one descriptor table | `lanePin` drops descriptor tables without waiting behind `laneDrop` file drops, so an unrelated lingering socket never delays pipe EOF. Inside one table, upstream `kernel.FDTable.destroy` still closes a lower-numbered lingering socket ahead of higher descriptors. | `__close_range` and `put_files_struct` close descriptors in table order. |

---

## 12. Test Strategy

Tests obey the AGENTS.md rule "Real producers in tests". Cross-boundary data comes from a guest program or from liburing, never from fixtures built with the engine's own layout. This section lists the layers, the guest probe, the conformance gate, and the performance harnesses.

### 12.1 Test Layers

| Layer | Location | Producer | Proves |
| :--- | :--- | :--- | :--- |
| ABI conformance | `pkg/abi/linux/iouring_xplat_test.go` | `testdata/iouring_uapi.json`, transcribed from `include/uapi/linux/io_uring.h` with its kernel release recorded | Sizes, field offsets, and constant values match the uapi header. |
| Engine owner types | `pkg/sentry/iouring/*_test.go` | Real `pgalloc.MemoryFile` and pure functions | Index arithmetic, overflow order, cancel matching, link state, worker queueing (`testing/synctest`), limits per `Kernel`. |
| Syscall table | `pkg/sentry/syscalls/linux/table_xplat_test.go` | Real `AMD64` and `ARM64` tables | Entries 425 to 427 bind the `gvx` functions. |
| Guest probe | `internal/acceptprog/iouringprobe`, `e2e/iouring_*_e2e_test.go` | Static `GOOS=linux` Go program with its own uapi transcription | Every feature on every backend (`fixedAddressBackends`). |
| liburing gate | `e2e/iouring_liburing_e2e_test.go` | liburing compiled against real uapi headers | Conformance with the reference library. |
| Off-task matrix | `pkg/sentry/syscalls/linux/iouring_offtask_*_xplat_test.go` | Real Sentry kernel, filesystems, devices, and sockets | Every registered opcode on every file kind in every execution mode posts one Linux-plausible CQE without a panic or a hang (Section 12.6). |

The probe transcribes layouts independently from `pkg/abi/linux` on purpose. A shared definition would let producer and consumer agree on a wrong offset. The AGENTS.md rule "One contract per shared format" governs layouts shared between `gvx` packages; the probe is a guest producer, like liburing.

### 12.2 Guest Probe

`iouringprobe` uses raw `syscall.Syscall6`, maps the three regions from the returned `io_uring_params`, and accesses ring words with `sync/atomic` on the mapped memory. Each area file registers named subtests from `init`. The program prints `PASS <name>`, `FAIL <name>: <detail>`, and a final `DONE`. Every wait in the probe carries a timeout, so a hang becomes a `FAIL` line. `acceptprog.BuildIOUringProbe(tb, goarch)` builds it, and a helper `runIOUringProbe` in `e2e/iouring_core_e2e_test.go` runs it with `Config.IOUring.Enabled` set.

### 12.3 liburing Conformance Gate

`TestE2ELiburingConformance` runs only with `GVX_E2E_LIBURING=1`. It builds liburing inside an `alpine:3.20` guest, modeled on the `buildCStatic` precedent in `e2e/gate_etexec_test.go`. No host C toolchain is needed.

1. Run `apk add build-base linux-headers patch` in an `alpine:3.20` guest with `-net=nat`.
2. Download `liburing-<version>.tar.gz` from the `axboe/liburing` GitHub release with `wget`.
3. Copy `test/<base>.c` to `test/<base>-gvx-sub.c` for each variant patch.
4. Apply each patch of the release with GNU `patch --fuzz=0`; a patch that does not apply fails the gate.
5. Run `./configure`, `make -C src`, `make -k -C test`, and `make -C test <base>-gvx-sub.t` for each variant.
6. Verify that the built binaries match the release profile; a missing or unlisted binary fails the gate before the build is cached.
7. Cache the `test/` binaries in `sharedCacheDir` keyed by version, architecture, and a digest of the patch set.
8. Run each test binary in an `alpine:3.20` guest with `IOUring.Enabled`, any per-test limit override, and a 60-second timeout unless the profile sets a per-test timeout.
9. Compare failures with the expectation file of the release.

`GVX_E2E_LIBURING_VERSION` selects the release (default `2.9`), and `GVX_E2E_LIBURING_TESTS` selects a comma-separated subset. No CI workflow sets `GVX_E2E_LIBURING=1`; run the gate on demand.

The gate accepts a release only as a dotted decimal version (`^[0-9]+(\.[0-9]+)*$`) before it builds a cache path or a URL. The guest builds into a private staging directory. A complete build is published with one rename into `<cache>/<version>-<arch>/<key>`, where `key` digests the release and its patch set. Two gates that share `GVX_E2E_LIBURING_CACHE_DIR` therefore never see a partly replaced build. A gate never moves or removes a published key directory. When the key holds a mismatched build, the gate runs from its own staging tree and removes that tree at cleanup.

#### Release Profiles

A liburing program stops at its first failed subcase. An expected failure therefore hides every later subcase of that program. A release profile removes this blind spot for one liburing release.

| Profile Part | Release with a Patch Set (2.9) | Release without a Patch Set (for example 2.5) |
| :--- | :--- | :--- |
| Patches | `e2e/testdata/liburing-patches/<version>/*.patch` | None |
| Expectations | `e2e/testdata/liburing-patches/<version>/known-failures.txt` | `e2e/testdata/liburing-known-failures.txt` |
| Limit overrides | `liburingLimitOverrides[<version>]` | None; an override without a patch set fails the gate |
| Required binaries | Exactly the names in `e2e/testdata/liburing-patches/<version>/tests.txt`, which must include every patched, variant, overridden, and expected-fail test | None beyond the build itself |

A patched release also derives a must-pass set. It holds every patched test, every variant, every limit-override test, and every expected failure of the unpatched list that the patch set unmasks. A whole-program skip (exit 77) of a must-pass test is an unexpected failure, because a skip would hide the unmasked subcases. Other upstream skips stay skips.

The reduced expectation list lives inside the patch set directory, so an unpatched release cannot run against it. A patch set directory without a patch or without `known-failures.txt` fails the gate. The gate loads patches with LF line endings, and `.gitattributes` keeps them LF in a Windows checkout.

#### Patch Rules

Two patch kinds exist. A refused-feature patch edits a test in place. A variant patch builds `<base>-gvx-sub` from a copy of an expected-fail test and must pass.

| Rule | Refused-Feature Patch | Variant Patch |
| :--- | :--- | :--- |
| Scope | Turns only a subcase that needs a refused Section 11.7 feature into a skip. | Bypasses only the documented non-io_uring cause of its base test. |
| Detection | Skips only when the kernel refuses the feature (`-EINVAL` from `io_uring_queue_init` for `IORING_SETUP_IOPOLL`, or a probe result without the opcode). | Bypasses only when a plain-syscall probe shows the cause. |
| Assertions | Never changes an assertion of a supported subcase. | Never changes an assertion of another subcase. |
| Marker | Prints a `gvx-skip:` line for each skip; the gate logs it beside `PASS`. | Same. |
| Header | Names the refused feature and its Section 11.7 row. | Names the non-io_uring cause. |
| Expectations | The test must pass; it is not an expected failure. | The base is an expected failure; the variant must pass. |

`TestLiburingPatchesValid` verifies the header, target file, marker, and expectation rules of every patch. `TestLiburingPatchValidationRejects` verifies that each rule rejects a violating patch.

| Refused-Feature Patch (2.9) | Refused Feature | Skipped Subcases |
| :--- | :--- | :--- |
| `cq-overflow` | `IORING_SETUP_IOPOLL` | `test_overflow_handling` with `poll=1` |
| `defer` | `IORING_SETUP_IOPOLL` | `test_canceled_userdata`, `test_thread_link_cancel` |
| `link` | `IORING_SETUP_IOPOLL` | `test_single_link_fail` |
| `msg-ring` | `IORING_SETUP_IOPOLL` | `test_own` on the `IOPOLL` ring |
| `msg-ring-overflow` | `IORING_SETUP_IOPOLL` | `test` with an `IOPOLL` destination ring |
| `read-before-exit` | `IORING_SETUP_IOPOLL` | The `test(IORING_SETUP_IOPOLL)` loop |
| `rsrc_tags` | `IORING_SETUP_IOPOLL` | `test_files` on the `IOPOLL` ring |
| `bind-listen` | `IORING_OP_URING_CMD` | The `SOCKET_URING_OP_SETSOCKOPT` link step in `setup_srv` |

| Variant Patch (2.9) | Non-io_uring Cause and Probe | Bypass |
| :--- | :--- | :--- |
| `poll-gvx-sub` | A 2-byte `send(2)` with `SO_SNDBUF=1` leaves the `AF_UNIX` sender writable (`poll(2)`). | Keeps the multishot `POLL_ADD`, its completion loop, and the `POLLIN\|POLLOUT` assertion of `test_missing_events`. Fills the sender with plain `send(2)` until plain `poll(2)` clears `POLLOUT`, then drains the fill after the original `recv(2)`. |
| `connect-rep-gvx-sub` | A second `connect(2)` after `ECONNREFUSED` returns `ECONNABORTED`. | Keeps the reused client socket for all 32 `IORING_OP_CONNECT` submissions per mode. It repeats each step with plain `connect(2)` on a parallel reused socket. Both results must be `ECONNREFUSED`. Only on a retry may both be the documented `ECONNABORTED`. |
| `send-zerocopy-gvx-sub` | `connect(2)` to `::1` returns `EADDRNOTAVAIL`; a UDP `sendto(2)` with `MSG_MORE` returns `EINVAL`. | Skips IPv6 and UDP cork cases of `test_inet_send`; runs IPv6-only socket pairs over IPv4. |

`socket-getsetsock-cmd` has no variant. Its first failure is a plain `getsockopt(2)` with `SO_PEERNAME`, which `GetSockOptSocket` in `pkg/sentry/socket/netstack/netstack.go` does not implement (`ENOPROTOOPT`). Every later subcase submits the refused `IORING_OP_URING_CMD`, so no supported subcase is hidden.

#### Limit Overrides

Two 2.9 tests exceed a documented sandbox limit without using a refused feature. The gate raises the limit for that test only.

| Test | Override | Reason |
| :--- | :--- | :--- |
| `sq-poll-dup` | `MaxSQPollRings` 5 | `test(fd, 0, 0)` duplicates `rings[0].ring_fd` and never closes the original, so one `SQPOLL` ring stays live while later subcases create four more. Linux shares one thread across `IORING_SETUP_ATTACH_WQ`; `gvx` runs one goroutine per ring (Section 7). |
| `poll-gvx-sub` | `MaxInflight` 131,072 | `test_self_poll` keeps 65,536 `POLL_ADD` requests pending and then submits a `NOP`. Linux bounds pending requests only by memory. |

The `sq-poll-dup` override runs the unmodified source, including the leaked live ring. A patch that closed the leaked descriptor would remove that coverage.

The profile also sets a 180-second timeout for `send-zerocopy-gvx-sub`. It runs every remaining `test_inet_send` case over IPv4 loopback. It takes about 31 seconds on an idle `darwin/arm64` host and reached 53 to 60 seconds during concurrent guest builds. Other tests keep the 60-second timeout.

### 12.4 liburing Test Map

The table assigns liburing 2.9 `test/` programs to the milestone that must make them pass. A program not listed is expected to pass once all milestones merge.

| Milestone | liburing Tests |
| :--- | :--- |
| M1, M2 | `nop`, `probe`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `cq-full`, `cq-overflow`, `cq-size`, `eventfd`, `eventfd-disable`, `eventfd-reg` |
| M3 | `read-write`, `fsync`, `defer-taskrun`, `submit-reuse`, `sq-full` |
| M4 | `exit-no-cleanup`, `ring-leak` |
| M5 | `link`, `submit-link`, `link-timeout`, `link_drain`, `defer`, `multicqes_drain`, `timeout` |
| M6 | `poll`, `poll-cancel`, `poll-mshot-update`, `poll-many`, `poll-ring` |
| M7a | `file-register`, `file-update`, `fd-install` |
| M7b | `fixed-buf-iter`, `fixed-link`, `rsrc_tags` |
| M7c | `personality`, `register-restrictions` |
| M8 | `buf-ring`, `read-mshot` |
| M9 | `send_recv`, `send_recvmsg`, `send-zerocopy`, `recv-multishot`, `accept`, `accept-link`, `connect`, `shutdown`, `socket`, `bind-listen` |
| M10a | `openat2`, `open-close`, `statx`, `rename`, `unlink`, `mkdir`, `symlink`, `hardlink`, `xattr` |
| M10b | `fallocate`, `fadvise`, `madvise`, `splice`, `truncate` |
| M11 | `msg-ring`, `futex`, `waitid` |
| M12 | `sq-poll-kthread`, `sq-poll-share`, `sqpoll-sleep`, `sqpoll-exec` |

### 12.5 Performance Measurement

Two harnesses measure what enabling `io_uring` costs and saves. In-process engine benchmarks isolate Sentry work; guest micro-benchmark pairs include guest traps and host CPU. Results are not yet recorded.

#### Metrics

An `io_uring` request saves guest traps: one `io_uring_enter` call submits and reaps 32 SQEs, where `pread64` traps 32 times. It can add host work: a worker goroutine handoff, an SQPOLL goroutine, and Go heap allocations for each SQE. Worker and SQPOLL goroutines run outside the `cpu.max` enforcement of guest tasks (Section 7).

| Metric | Harness | Meaning in `gvx` |
| :--- | :--- | :--- |
| `ns/op` | Engine | Wall time for one SQE or one system call, measured by the Go benchmark loop. No guest trap is included. |
| `B/op`, `allocs/op` | Engine | Go heap allocations for each op, from all goroutines (worker and SQPOLL goroutines included). |
| `ns_per_op` (`guest_ns/op`) | Guest | Guest wall time for one op, with traps included. For a batch case, one op is one SQE. |
| `host_user_ms`, `host_sys_ms` | Guest | Host CPU time of the whole test process during the measured guest pass. |
| `cpu_pct` | Guest | Host CPU time divided by wall time. Worker and SQPOLL goroutines raise it while the guest waits. |
| `host_new`, `host_run_exit`, `host_close` | Guest | Cold start of a guest that exits at once. A difference between `iouring=off` and `iouring=on` is the cost of the enable path. |

Each guest case except `shm_sparse_idle` first calibrates its operation count. It then prints `MICROBENCH_WINDOW_START`, runs one measured pass of about the case duration, and prints the result. The case duration is 400 ms or 600 ms, and 1.5 s for `fork_wait` and `fork_exec_true`. Fixtures (files, rings, registrations, and mapped buffers) are set up before calibration.

`shm_sparse_idle` does not calibrate: it touches its mapping, prints the marker, and times a fixed 2 s sleep. In every case, `ns_per_op` and the host CPU columns cover the span from the marker to the result line. The host columns also include a small cost to print the marker and format the result.

For every case except `shm_sparse_idle`, host CPU history recorded before the measured-pass change covered the sandbox from guest start, including calibration. Do not compare `cpu_pct` or `host_*_ms` of those cases across that change. `shm_sparse_idle` printed the marker before that change too, so its history stays comparable. Except for `pipe_pingpong` (see below), `ns_per_op` keeps its meaning: one pass of about the case duration after warm-up.

`pipe_pingpong` changed its `ns_per_op` meaning in the same series. It now creates its pipes before calibration and closes them after the result, as `uring_pipe_pingpong` does. Each side also verifies all 64 bytes of every message. Earlier `pipe_pingpong` history includes two pipe creations and four closes in each pass and no content check. Do not compare `pipe_pingpong` across that change.

The SQPOLL poller has three phases (Section 7). After its last SQE, it yields with `runtime.Gosched` until 50 µs pass or 64 yields end (`sqPollActiveSpinMax`, `sqPollActiveMaxYields`). It then rechecks `sq.tail` on a Go timer with a nominal 1 ms interval (`sqPollInterval`) until `sq_thread_idle` elapses. A batch that arrives in the timer phase waits for the next tick. That wait is up to 1 ms plus host scheduling delay, which grows on a loaded host. `IORING_ENTER_SQ_WAKEUP` wakes the poller at once, but liburing and these benchmarks pass it only while `IORING_SQ_NEED_WAKEUP` is set.

#### Engine Benchmarks

`pkg/sentry/syscalls/linux/iouring_bench_xplat_test.go` boots one real kernel with a tmpfs root and one task for each test binary. The kernel has no complete shutdown path, so all benchmarks share it. The task writes SQEs and reads CQEs through pinned host mappings of the ring pages, as a guest does with plain loads and stores. Each benchmark reports `ns/op` and `allocs/op`.

| Benchmark | Sub-benchmarks | Baseline |
| :--- | :--- | :--- |
| `BenchmarkIOUringNop` | `mode={enter,sqpoll}`, `batch={1,8,32}`; one op is one SQE. | None (a direct call has no trap to save). |
| `BenchmarkIOUringFile4K` | `op={read,write}`, `qd={1,32}`, `issue={inline,async,sqpoll}`, `res={fd,regfile,fixedbuf}`; SQPOLL for reads only. | `BenchmarkSyscallFile4K` (`op={pread,pwrite}`). |
| `BenchmarkIOUringRoundTrip` | `file={pipe,eventfd}`, `order={read_first,write_first}`; one op is one write and one read. | `BenchmarkSyscallRoundTrip` (`write` and `read`). |

Op `i` of every file case uses block, buffer, and fixed buffer `i mod 32` of a 128 KiB file. This holds at every queue depth and matches the baselines. With `order=read_first`, the READ finds no data and arms a readiness wait. The WRITE then wakes it, and task work completes it. With `order=write_first`, both complete inline.

#### Guest Benchmarks

`internal/acceptprog/microbench` drives the ring with raw system calls and its own uapi transcription. `TestE2EMicroBench` runs every backend twice: `iouring=off` (backend `hvf`) and `iouring=on` (backend `hvf+uring`). A `uring_` case prints `MICROBENCH_SKIP` when `io_uring_setup` returns `ENOSYS`; the harness records `MBSKIP` with `iouring=off` and fails with `iouring=on`.

`io_uring_enter` can return before a batch completes: a short submission returns at once, and an interrupted wait returns the submitted count, as on Linux. The guest then reads the SQ head and CQ tail, submits the pending SQEs, and waits again. It prints the counts of such early returns as `MICROBENCH_DIAG`, which the harness logs as `MBDIAG`. A nonzero `empty_success` count marks an engine defect. It counts returns of 0 with no SQE passed and no CQE visible; Linux returns `EINTR` or restarts there.

| Case | Work for each op | Baseline |
| :--- | :--- | :--- |
| `uring_nop_b1` | One NOP, one `io_uring_enter`. | `getpid` |
| `uring_nop_b32` | One NOP of a 32-SQE batch. | `getpid` |
| `uring_pread4k_qd1` | One 4 KiB `READ` at a fixed offset of a tmpfs file. | `pread4k` |
| `uring_pread4k_qd32` | One 4 KiB `READ` of a 32-SQE batch. | `pread4k` |
| `uring_pwrite4k_qd1` | One 4 KiB `WRITE` at a fixed offset. | `pwrite4k` |
| `uring_sqpoll_pread4k_qd32` | As `uring_pread4k_qd32` on an SQPOLL ring. | `pread4k` |
| `uring_fixed_pread4k_qd32` | As `uring_pread4k_qd32` with a registered file and `READ_FIXED`. | `pread4k` |
| `uring_pipe_pingpong` | One round trip between two threads; each thread links two SQEs in one `io_uring_enter` and verifies the echoed 64 bytes. | `pipe_pingpong` |

The 4 KiB file cases use `/dev/shm/mb.io`, which is tmpfs in a `gvx` guest. Op `i` of each file case uses block and buffer `i mod 32` of the 128 KiB file at every queue depth. Each buffer is anonymous mapped memory, as in a C program, so the Go runtime cannot move a buffer that the engine still uses. The baseline cases also run with `iouring=on`. Compare their `iouring=on` and `iouring=off` rows to verify that an unused engine costs nothing.

#### Filesystem Caveats

The filesystem of the target file decides the issue site of `READ` and `WRITE` without `IOSQE_ASYNC` (`classifyTarget` in `classify.go`). Measure each filesystem separately; a tmpfs result does not predict the others.

| Filesystem | Guest Path | Issue Site | Effect on Results |
| :--- | :--- | :--- | :--- |
| `tmpfs` | `/dev/shm`, engine benchmark root | Inline in `io_uring_enter` | Lowest engine cost; batching saves traps directly. |
| `overlay` over `tmpfs` | `/`, `/tmp` | Worker (inline with `RWF_NOWAIT`) | Adds a goroutine handoff for each SQE. |
| `ext4lite` | Volume mounts | Worker | Host file I/O dominates; workers overlap it at queue depth above 1. |
| `hostfs` | `/workspace` | Worker | Host system calls dominate; host latency varies with the host filesystem. |
| `rpcfs` | `rpcfs` mounts | Worker | Remote calls dominate; a blocked call holds one of `MaxWorkers` (64) slots. |

#### Measurement Procedure

> [!CAUTION]
> Run measurements on an idle host. Other `hvf` or `whpx` VMs, builds, and test runs share CPUs with worker goroutines and move results by more than the effect.

1. Stop other VMs, builds, and test runs on the host.
2. Run the engine benchmarks 10 times and save the output.
3. Compare two saved outputs with `benchstat`.
4. Collect a CPU profile of one engine benchmark when a result needs an explanation.
5. Run the guest benchmarks with `scripts/bench/iouring-compare.sh`.
6. Read Table 1 for `uring_` cases against baselines and Table 2 for `iouring=on` against `iouring=off`.

```bash
# 2-3. Engine benchmarks (no hypervisor); compare two runs with benchstat
go test -count=10 -run '^$' -bench 'IOUring|Syscall' -benchmem \
  -exec "$PWD/scripts/codesign-exec.sh" ./pkg/sentry/syscalls/linux/ | tee new.txt
benchstat old.txt new.txt

# 4. CPU profile of one engine benchmark
go test -run '^$' -bench 'IOUringFile4K/op=read/qd=32/issue=async' -benchtime=2s \
  -cpuprofile=cpu.out -exec "$PWD/scripts/codesign-exec.sh" ./pkg/sentry/syscalls/linux/
go tool pprof -top linux.test cpu.out

# 5-6. Guest benchmarks on every backend, io_uring off and on, 5 runs each
GVX_E2E_BENCH_REPEAT=5 scripts/bench/iouring-compare.sh -o iouring-bench.log
scripts/bench/iouring-compare.sh -f iouring-bench.log
```

`GVX_E2E_BENCH_ONLY` selects cases, and `GVX_E2E_BENCH_IOURING=off|on|both` selects configurations. On a push and in the weekly run, the `benchmark` workflow runs the seven legacy cases with `off`, so CI time stays unchanged. Only a manual run uses every case. Its `iouring` input selects `off`, `on`, or `both` (default `both`). `BenchmarkE2EGuestMicroBench` reports the same metrics in `go test -bench` format for `benchstat`.

#### Layout Sensitivity

The SQPOLL benchmarks with one SQE in flight react to the code and data layout of the test binary. Two build-only changes moved them by 18% to 30% with no change to engine behavior. Compare such results only between binaries built from the same test files. Confirm a regression with a variant that keeps the layout change and drops the behavior change.

| Change | Affected Benchmarks | Evidence |
| :--- | :--- | :--- |
| PR 7 added the test-only file `iouring_ordered_publish_xplat_test.go` to the syscalls test package. | `BenchmarkIOUringFile4K`, `op=read`, `qd=1`, `issue=sqpoll`, every `res` | With the file: +26% to +30% (p at most 0.003). Without it: -9.2% to +5.8% (p 0.13 to 0.20). The file has no `init`, package variable, or `linkname`. `go list -deps -test` lists the same 398 packages. 8 rotating rounds, `-test.cpu=8`. |
| A PR 9 fix added the test hook `testSQPollBusyHook`, a package function variable read in `consumeOnce`. | `BenchmarkIOUringNop`, `mode=sqpoll`, `batch=1` | Variant X7 adds only a read of an unrelated package function variable in a cold function to base `2b84b570`: +18.2% (p=0.000, 12 rounds). The `pollerActive` counter without the hook, struct padding, and a cold `noinline` helper stayed within noise. A later commit moved the hook into `sqPoll.busyHook` and removed the global. The delta stayed: +20.3% against `2b84b570` (p=0.005, 8 rounds, host load 18 to 35). |

#### Later Steps

Real workloads come after the micro-benchmarks. Planned runs are `fio` with the `io_uring` engine on tmpfs, `ext4lite`, and `hostfs`, and PostgreSQL 18 with `io_method=io_uring` against `io_method=worker`.

#### Results

Results are not yet recorded.

### 12.6 Off-Task Matrix

`TestIOUringOffTaskMatrix` runs every registered opcode against every file kind that the test kernel can produce, in every execution mode. Off-task paths include SQPOLL, `io-wq` workers, task work, linked successors, and personalities. The matrix executes them, so it replaces code search as the evidence that they tolerate a nil task and a fail-closed `workerContext`.

| Axis | Source | Size on `darwin/arm64` |
| :--- | :--- | ---: |
| Opcode | `IORING_REGISTER_PROBE` on a live ring. `TestIOUringOffTaskMatrixBuilderCoverage` fails when an opcode has no entry in `offTaskBuilders`. | 61 opcodes, 73 SQE variants |
| File kind | `socket(2)` probes over every family, type, and candidate protocol. Directory walks of `/proc`, `/proc/[pid]`, `/sys`, `/dev`, cgroup2, and `bpf`, plus one directory cell for `/proc/[pid]/task/[tid]`. The manual list in `offTaskStaticKinds`, and the host-backed kinds in `iouring_offtask_hostfs_xplat_test.go`. | 368 kinds |
| Mode | `offTaskModes`: inline, `IOSQE_ASYNC`, SQPOLL, SQPOLL with `IOSQE_ASYNC`, a linked chain with `IOSQE_ASYNC`, a linked chain under SQPOLL, and a registered personality with `IOSQE_ASYNC`. | 7 modes |

One run executes 26,816 cells per mode and 187,712 cells in total, in about 10 seconds under `-race`. Each mode boots its own kernel and runs as a parallel subtest.

#### Cell Contract

Each cell opens a fresh instance of its kind, submits its SQE chain, and obeys the rules below.

| Rule | Failure Condition |
| :--- | :--- |
| One terminal CQE per SQE | A missing, duplicated, or unexpected `user_data`. `user_data` carries the batch, so a CQE of an earlier batch fails. |
| Correct setup | A setup step fails, or a CQE that setup did not submit arrives. Each batch clears the fixed-file slots, so no cell reads a file from an earlier batch. |
| Independent inputs | Each cell owns its buffer groups and its xattr name, so its result does not depend on the order of other cells. |
| Linux-plausible result | A negative result below `-133`, the largest Linux errno. |
| Required result | A cell that names its result gets another. `FIXED_FD_INSTALL` requires `EBADF` for an `io_uring` file and `EPERM` under a personality. |
| No Sentry panic | Any panic in the engine, an opcode, or a filesystem. |
| Bounded completion | A request that ignores `ASYNC_CANCEL` with `CANCEL_ANY` and `CANCEL_ALL` for 5 seconds. The batch is idle once every SQE is consumed and two 5 ms reaps return nothing with zero workers. Requests still pending then are cancelled, and `ECANCELED` is a valid result. |
| No wait for deterministic opcodes | An opcode in `offTaskDeterministicOps` (`NOP`, `CLOSE`, `FILES_UPDATE`, and others that never wait) is still pending when the batch is cancelled, although its predecessors completed. |

`FUTEX_WAIT` completes with `ECANCELED` by design, as do reads, receives, and polls on kinds that never become ready. The `LINK_TIMEOUT` cell races a 1 ms timer against a `POLL_ADD`. The timer cancels the poll on a kind that is not ready, and the poll cancels the timer on a ready kind. A kind that becomes ready within 1 ms can produce either outcome.

The harness releases what it creates after each test. It drops the root network namespace, which destroys the netstack, and releases the VFS. It then closes the borrowed hostfs workspace and `os.Root`, removes the host directories, and reports any error. `Kernel.Release` needs mounts that only the loader creates, so the harness does not call it. The CPU clock ticker of `Kernel.Start` has no stop function and stays parked. `TestIOUringHarnessReleasesHostResources` verifies that no TCP processor or workspace loop survives the cleanup.

#### Registry Guards

The kind axis is derived from registries where possible. The guards below fail when a registry grows beyond the matrix or a fixture drifts. `testdata/offtask_registry.txt` is the one list of covered filesystem types, aliases, devices, socket providers, and netlink protocols. Both registry guards read it. They read `vfs.FilesystemTypes`, which includes types registered without `AllowUserList`, and `socket.ProviderTypes` and `netlink.Protocols`, which list the providers that the test binary links.

| Guard | Location | Failure Condition |
| :--- | :--- | :--- |
| `TestIOUringOffTaskMatrixSocketGuard` | `iouring_offtask_kinds_xplat_test.go` | A protocol below 256, or its byte-swapped form, finds a socket implementation that the candidate protocols miss. A family at or above `offTaskAFMax` that succeeds also fails it. An `AF_INET` or `AF_INET6` socket is keyed by the protocol that `Socket.Type` reports, so UDP and ICMP datagram sockets are distinct kinds. |
| `TestIOUringOffTaskMatrixRegistries` | `iouring_offtask_kinds_xplat_test.go` | The matrix kernel registers a filesystem type, device, socket provider, or netlink protocol that differs from the fixture. |
| `TestOffTaskMatrixCoversKernelVFS` | `pkg/gvx/offtask_matrix_coverage_test.go` | `registerKernelVFS`, or a provider that `pkg/gvx` links, registers an entry that the fixture lacks. An alias must resolve to the same implementation as its target. `TestOffTaskMatrixGapsDetectsUnlistedRegistration` proves that an unlisted dummy registration, a false alias, and a missing provider fail it. |
| `TestOffTaskMatrixEROFSFixture` | `pkg/oci/offtask_fixture_test.go` | `testdata/offtask_slots.erofs.gz` differs from the output of `oci.CompileTarToEROFS`. |

#### Exclusions

The matrix skips directory entries that it cannot open, `/proc` entries of other processes, and the `/proc/self` and `/proc/thread-self` aliases. It also skips entries below the walk depth: 4 for `/proc`, 3 for `/sys`, 2 for `/dev`, and 1 for cgroup2 and `bpf`. `/dev/net/tun` is present only when the netstack supports it. Refused opcodes (Section 11.7) are absent from the probe and therefore from the matrix.

#### Extending the Matrix

Follow these steps to extend the matrix or to diagnose a divergence.

1. Add a builder to `offTaskBuilders` for each new opcode; the coverage test names any opcode that lacks one.
2. Add a kind to `offTaskStaticKinds` for each new anonymous file type.
3. Register a new filesystem type or device in `setupOffTaskFilesystems`.
4. Add the new entry to `testdata/offtask_registry.txt`.
5. Add protocols to `offTaskCandidateProtocols` when the socket guard reports a missing implementation.
6. Set `GVX_IOURING_MATRIX_DUMP` to a directory to write one `<mode>.tsv` result table per mode.
7. Compare the off-task tables with `inline.tsv` to find divergences from inline execution.
8. Set `GVX_IOURING_MATRIX_KINDS` to a regular expression to run only the matching kinds.
9. Run `GVX_UPDATE_OFFTASK_FIXTURE=1 go test ./pkg/oci -run TestOffTaskMatrixEROFSFixture` after a change to the EROFS compiler.

---

## 13. Milestone Plan

Each milestone is one mergeable pull request that builds on all five targets and passes its tests. The order makes a liburing program start at M2 and run real I/O at M3.

### 13.1 Dependencies and Parallel Work

Milestones after M3 own disjoint files. Each milestone registers its opcodes, register opcodes, setup flags, and feature bits through `init` calls in its own files. No milestone edits another milestone's dispatch table.

```mermaid
flowchart TD
    M0["M0 ABI"] --> M1["M1 Engine core"]
    M1 --> M2["M2 Enable path and probe"]
    M2 --> M3["M3 Execution model"]
    M3 --> M4["M4 Exit seam (Tier 3)"]
    M3 --> M5["M5 Links, timeouts, cancel"]
    M3 --> M6["M6 Poll and epoll"]
    M3 --> M7a["M7a Fixed files"]
    M3 --> M7c["M7c Identity and ring fds"]
    M3 --> M8["M8 Provided buffers"]
    M3 --> M10b["M10b File opcodes"]
    M3 --> M12["M12 SQPOLL"]
    M7a --> M7b["M7b Fixed buffers"]
    M7a --> M10a["M10a Path opcodes"]
    M5 --> M10a
    M7a --> M9["M9 Network opcodes"]
    M8 --> M9
    M7a --> M11["M11 MSG_RING, futex, waitid"]
    M4 --> M13["M13 Checkpoint and restore"]
    M5 --> M13
    M6 --> M13
    M7b --> M13
    M7c --> M13
    M9 --> M13
    M10a --> M13
    M10b --> M13
    M11 --> M13
    M12 --> M13
    M13 --> M14["M14 Conformance and docs"]
```

| Wave | Milestones in Parallel | Precondition |
| ---: | :--- | :--- |
| 1 | M0 | None |
| 2 | M1 | M0 |
| 3 | M2 | M1 |
| 4 | M3 | M2 |
| 5 | M4, M5, M6, M7a, M7c, M8, M10b, M12 | M3 |
| 6 | M7b, M11 (after M7a); M10a (after M5, M7a); M9 (after M7a, M8) | As listed |
| 7 | M13 | M4 to M12 |
| 8 | M14 | M13 |

M4 and M9 are the only Tier 3 pull requests (M4 adds the task exit/exec hook seam in `pkg/sentry/kernel/task_run.go`; M9 adds the `SCM_RIGHTS` filter seam in `pkg/sentry/socket/control/control.go`). Every engine milestone changes locking paths, so each needs a review from a person or reviewer agent who did not author it (AGENTS.md Section 6).

### 13.2 Milestones

The line estimates count production lines and exclude tests and generated files.

#### M0: ABI Constants and Layouts

M0 adds the `io_uring` ABI surface without guest-visible behavior.

- **Files**: create `pkg/abi/linux/iouring_xplat.go`, `pkg/abi/linux/iouring_xplat_test.go`, and `pkg/abi/linux/testdata/iouring_uapi.json`. Upstream cost: 0.
- **Estimate**: 450 lines.

```go
func (s *IOUringSqe) OpFlags() uint32
func (s *IOUringSqe) Personality() uint16
func (s *IOUringSqe) SpliceFDOrFileIndex() int32
func (s *IOUringSqe) AddrLen() uint16
func (s *IOUringSqe) Addr3() uint64

// Hand-written layouts, each with SizeBytes, MarshalBytes, and UnmarshalBytes:
// IOUringGeteventsArg (24), IOUringRsrcRegister (32), IOUringRsrcUpdate2 (32),
// IOUringFilesUpdate (16), IOUringProbeHeader (16), IOUringProbeOp (8),
// IOUringRestriction (16), IOUringBuf (16), IOUringBufReg (40),
// IOUringBufStatus (40), IOUringSyncCancelReg (64), IOUringFileIndexRange (16),
// IOUringRecvmsgOut (16), IOUringClockRegister (16), IOUringCloneBuffers (32),
// FutexWaitv (24).
```

| Test | Proves |
| :--- | :--- |
| `TestIOUringLayoutsMatchUAPI` | Each hand-written struct has the uapi size and field offsets. |
| `TestIOUringConstantsMatchUAPI` | Every new constant equals the uapi value. |
| `TestIOUringSqeAccessorsDecodeUnionFields` | Accessors return the bytes at offsets 28, 42, 44, and 48 of a marshalled SQE. |

#### M1: Engine Core and Syscall Rebinding

M1 creates the engine with setup, mmap, SQ and CQ protocol, `NOP`, `PROBE`, enter waits, eventfd, and the limits registry. The syscalls stay unreachable until M2 sets `Kernel.IOUringEnabled`.

- **Behavior**: setup flags `CQSIZE`, `CLAMP`, `SUBMIT_ALL`, `R_DISABLED`, `NO_SQARRAY`; features `SINGLE_MMAP`, `NODROP`, `EXT_ARG`; enter `GETEVENTS`, `EXT_ARG`, legacy signal set; register opcodes 4, 5, 7, 8, 12.
- **Files**: create the M1 engine files of Section 2.2 and `sys_iouring_xplat.go`; edit `table_xplat.go` and `table_xplat_test.go`; delete four `iouring_enosys_*` files; edit `boundaries.go`, `file_mask.txt`, `tier.go`, `packages.txt`, and `ci.yml`. Upstream cost: 0.
- **Estimate**: 1,500 lines.

```go
func New(ctx context.Context, entries uint32, params *linux.IOUringParams) (*vfs.FileDescription, error)
func FromFile(f *vfs.FileDescription) (*Ring, bool)
func (r *Ring) Submit(t *kernel.Task, n uint32) (int, error)
func (r *Ring) Wait(t *kernel.Task, w WaitSpec) error
func (r *Ring) Register(t *kernel.Task, op uint32, arg hostarch.Addr, nrArgs uint32) (int, error)

type WaitSpec struct {
	MinComplete uint32
	HasDeadline bool
	Deadline    ktime.Time
}

type ExecClass uint8

const (
	ClassInline ExecClass = iota
	ClassPoll
	ClassWorker
	ClassWait
)

type OpDesc struct {
	Name      string
	Class     ExecClass
	NeedsTask bool
	PollMask  waiter.EventMask
	Caps      OpCaps
	Prep      func(pc PrepContext, sqe *linux.IOUringSqe, req *Request) error
	Issue     func(ic *IssueContext, req *Request) Result
}

func RegisterOp(op uint8, d OpDesc)
func RegisterRegisterOp(op uint32, fn RegisterFunc)
func AllowSetupFlags(mask uint32)
func AdvertiseFeatures(mask uint32)

type Limits struct {
	MaxRings                 int
	MaxInflight              int
	MaxWorkers               int
	MaxSQPollRings           int
	MaxRegisteredBufferBytes uint64
	SQPollIdleMax            time.Duration
}

func DefaultLimits() Limits
func SetLimits(k *kernel.Kernel, l Limits) error
```

| Test | Proves |
| :--- | :--- |
| `TestNewRejectsUnsupportedSetupFlags` | Each refused or unmerged flag returns `EINVAL`. |
| `TestNewClampsEntriesOnlyWithClamp` | Oversized entries fail without `CLAMP` and clamp with it. |
| `TestNewParamsDescribeMappableRegions` | Every `sq_off` and `cq_off` field lies inside its region; `Translate` covers the region and rejects other offsets. |
| `TestSQPendingCapsGuestTail` | A guest tail far ahead of head yields at most `sq_entries` pending SQEs. |
| `TestSQIndexOutOfRangeCountsDropped` | An array index at or above `sq_entries` increments `sq_dropped`. |
| `TestOverflowQueueKeepsOrder` | Overflowed CQEs reach the CQ in post order as head advances. |
| `TestProbeReportsRegisteredOpsOnly` | `PROBE` flags exactly the registered opcodes. |
| `TestLimitsAreScopedToKernel` | Two `Kernel` values keep separate ring counts. |
| `TestXplatSyscallTableBindings` | Entries 425 to 427 bind the `gvx` functions on both tables. |

#### M2: Enable Path, Policy, and Guest Probe

M2 makes the engine reachable behind `-io-uring` and adds the probe and the interim checkpoint refusal. A liburing program that needs only `NOP`, `PROBE`, and CQ waits starts here.

- **Files**: edit `pkg/gvx/config.go`, `kernel_runner.go`, `checkpoint.go`; create `pkg/sentry/iouring/save.go`; edit `pkg/rungvx/run_flags.go`, `run_flags_test.go`, `docs/cli.md`; create `internal/acceptprog/iouringprobe/{main.go,main_other.go,ring.go,uapi.go,core.go}`; edit `internal/acceptprog/acceptprog.go`; create `e2e/iouring_core_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 450 lines (probe code counts as test code).

```go
type IOUringConfig struct{ Enabled bool; Limits IOUringLimits }
type IOUringLimits struct{ MaxRings, MaxInflight, MaxWorkers, MaxSQPollRings int; MaxRegisteredBufferBytes int64 }
var ErrCheckpointIOUringBusy = errors.New("gvx: in-flight io_uring work prevents checkpoint")
var ErrBusy = errors.New("iouring: in-flight work prevents checkpoint")
func QuiesceForSave(ctx context.Context, k *kernel.Kernel, timeout time.Duration) error
func ResumeAfterSave(k *kernel.Kernel)
func BuildIOUringProbe(tb testing.TB, goarch string) string
```

| Test | Proves |
| :--- | :--- |
| `TestConfigRejectsNegativeIOUringLimits` | A negative limit fails `New` with `ErrInvalidConfig`. |
| `TestRunFlagsIOUringIsOptIn` | `-io-uring` sets `IOUring.Enabled`; the default leaves it false. |
| `TestE2EIOUringDisabledReturnsENOSYS` | Without the flag, all three syscalls return `ENOSYS` on every backend. |
| `TestE2EIOUringCore` | Subtests `setup-params`, `single-mmap`, `nop`, `probe-exact`, `cq-overflow-nodrop`, `enter-timeout-etime`, `enter-sigmask-eintr`, `eventfd`, `eventfd-disabled`, `no-sqarray`, `sq-dropped`, `r-disabled-ebadfd` pass. |
| `TestE2EIOUringLimitsArePerSandbox` | Two concurrent sandboxes: `MaxRings=1` refuses a second ring with `ENOMEM` while the default sandbox opens two. |
| `TestE2EIOUringCheckpointOpenRingLeaveRunning` | `Checkpoint(LeaveRunning=true)` succeeds with an open ring and the guest continues using it. |

#### M3: Execution Model and Read/Write Opcodes

M3 adds request objects, task work, identity capture, workers, and readiness arming, with the first real I/O opcodes.

- **Behavior**: opcodes `READ`, `WRITE`, `READV`, `WRITEV`, `FSYNC`; setup flags `COOP_TASKRUN`, `TASKRUN_FLAG`, `SINGLE_ISSUER`, `DEFER_TASKRUN`; SQE flag `ASYNC`; features `SUBMIT_STABLE`, `RW_CUR_POS`, `CUR_PERSONALITY`, `FAST_POLL`, `NATIVE_WORKERS`.
- **Files**: create the M3 engine files of Section 2.2 and `iouring_ops_rw_xplat.go`; edit `packages.txt`; create `iouringprobe/io.go` and `e2e/iouring_io_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 1,400 lines.

```go
type PrepContext interface {
	context.Context
	CopyInBytes(addr hostarch.Addr, dst []byte) (int, error)
	CopyInString(addr hostarch.Addr, maxLen int) (string, error)
	CopyInIovecs(addr hostarch.Addr, n int) ([]hostarch.AddrRange, error)
	Credentials() *auth.Credentials
}

type IssueContext struct {
	Ctx  context.Context
	Task *kernel.Task // Non-nil only on the owner task goroutine.
	Ring *Ring
}

type Result struct {
	Res   int32
	Flags uint32
	Err   error // linuxerr.ErrWouldBlock arms readiness.
	More  bool
}

type OpArgs interface{ Release(ctx context.Context) }

func (req *Request) File() *vfs.FileDescription
func (req *Request) DataIO() usermem.IO
func (req *Request) SetArgs(a OpArgs)
func (req *Request) Args() OpArgs
func (r *Ring) SelectBuffer(ic *IssueContext, req *Request, maxLen int) (hostarch.AddrRange, error)
```

| Test | Proves |
| :--- | :--- |
| `TestRequestCompletionHasSingleWinner` | Concurrent wake and cancel on one request post exactly one CQE. |
| `TestWorkerPoolQueuesBeyondCap` | With the cap reached, requests start in FIFO order as workers finish (`synctest`). |
| `TestWorkerContextBlockReturnsOnCancel` | `Block` on the worker context returns `ErrInterrupted` after cancellation. |
| `TestClassifySelectsWorkerOutsideMemoryFilesystems` | `classify` maps file type and filesystem name to the documented site. |
| `TestE2EIOUringIO` | Subtests `read-regular`, `write-regular`, `read-pipe-armed`, `readv-cur-pos`, `write-socket`, `fsync`, `submit-stable-iovec`, `cross-thread-completion`, `coop-taskrun`, `taskrun-flag`, `defer-taskrun`, `single-issuer-eexist`, `async-flag` pass. |

#### M4: Task Exit Hook (Tier 3)

M4 changes one behavior: requests owned by an exiting task complete with `ECANCELED`.

- **Files**: edit `pkg/sentry/kernel/task_run.go` (two lines; registered seam; cost 0); create `pkg/sentry/kernel/task_exit_hook_xplat.go`, `pkg/sentry/iouring/exit.go`, and `iouringprobe/exit.go`; extend `e2e/iouring_io_e2e_test.go`.
- **Estimate**: 120 lines.

```go
// TaskExitHook runs on the task goroutine after the task released its memory
// manager and file table and before the goroutine leaves the task set.
type TaskExitHook func(t *Task)

// RegisterTaskExitHook appends h. Call it only from package init functions.
func RegisterTaskExitHook(h TaskExitHook)

func (t *Task) runTaskExitHooks()
```

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringIO/exit-cancels-armed-read` | A thread arms a read on an empty pipe and exits; the main thread receives `ECANCELED`. The subtest fails (timeout) before the seam. |
| `TestE2EIOUringIO/exit-keeps-other-owner` | Requests of a surviving thread stay armed after another thread exits. |

#### M5: Links, Drain, Timeouts, and Cancellation

M5 implements Section 6 and the related flags.

- **Behavior**: `TIMEOUT`, `TIMEOUT_REMOVE`, `LINK_TIMEOUT`, `ASYNC_CANCEL`; SQE flags `IO_LINK`, `IO_HARDLINK`, `IO_DRAIN`, `CQE_SKIP_SUCCESS`; `REGISTER_SYNC_CANCEL`, `REGISTER_CLOCK`; feature `CQE_SKIP`.
- **Files**: create `pkg/sentry/iouring/{link,timeout,cancel}.go`, `iouringprobe/order.go`, and `e2e/iouring_order_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 1,000 lines.

| Test | Proves |
| :--- | :--- |
| `TestLinkFailureCancelsSuccessors` | A failed or short head cancels the rest of the chain. |
| `TestTimeoutCountFiresInOrder` | Count timeouts complete in target order. |
| `TestCancelMatchRules` | `USERDATA`, `FD`, `FD_FIXED`, `OP`, `ANY`, and `ALL` select the documented requests. |
| `TestE2EIOUringOrder` | Subtests `link-order`, `link-break`, `hardlink`, `drain`, `timeout-count`, `timeout-abs`, `timeout-update`, `timeout-multishot`, `link-timeout-fires`, `link-timeout-cancelled`, `cancel-*`, `cqe-skip`, `sync-cancel`, `register-clock` pass. |

#### M6: Poll and Epoll Opcodes

M6 adds explicit polling and the two `epoll` opcodes.

- **Behavior**: `POLL_ADD` (one-shot, multishot, level, update), `POLL_REMOVE`, `EPOLL_CTL`, `EPOLL_WAIT`; feature `POLL_32BITS`. A `POLL_ADD` on a ring descriptor holds a weak target reference, and the target ring's `Release` notifies `EPOLLHUP`.
- **Files**: create `pkg/sentry/iouring/poll.go`, `iouring_ops_epoll_xplat.go`, `iouringprobe/poll.go`, and `e2e/iouring_poll_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 650 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringPoll` | Subtests `poll-oneshot`, `poll-multishot`, `poll-level`, `poll-update`, `poll-remove`, `poll-32bits`, `poll-ring-fd-close`, `epoll-ctl`, `epoll-wait` pass. |

#### M7a: Fixed Files and Direct Descriptors

M7a adds the fixed file table, direct descriptors, and file resource tags.

- **Behavior**: register opcodes 2, 3, 6, 13, 14, 25; opcodes `CLOSE`, `FILES_UPDATE`, `FIXED_FD_INSTALL`; SQE flag `FIXED_FILE`; `file_index` and `IORING_FILE_INDEX_ALLOC` support for later opcodes.
- **Files**: create `pkg/sentry/iouring/{files,rsrc}.go`, `iouring_ops_fd_xplat.go`, `iouringprobe/files.go`, and `e2e/iouring_files_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 850 lines.

| Test | Proves |
| :--- | :--- |
| `TestFileTableRejectsRingFiles` | Registering an `io_uring` descriptor returns `EBADF`. |
| `TestE2EIOUringFiles` | Subtests `files-register`, `files-update`, `files-sparse-alloc`, `file-alloc-range`, `fixed-file-read`, `fixed-fd-install`, `close-direct`, `rsrc-tags-files` pass. |

#### M7b: Fixed Buffers

M7b adds registered buffers by memory manager and range (Section 5.2).

- **Behavior**: register opcodes 0, 1, 15, 16, 30; opcodes `READ_FIXED`, `WRITE_FIXED`, `READV_FIXED`, `WRITEV_FIXED`; feature `RSRC_TAGS`.
- **Files**: create `pkg/sentry/iouring/buffers.go`, `iouring_ops_fixed_xplat.go`, `iouringprobe/buffers.go`, and `e2e/iouring_fixedbuf_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 550 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringBuffers` | Subtests `read-fixed`, `write-fixed`, `readv-fixed`, `buffers-update`, `clone-buffers`, `fixed-after-munmap-efault`, `memlock-enomem`, `rsrc-tags-buffers` pass. |
| `TestE2EIOUringBufferBytesArePerSandbox` | A sandbox at its `MaxRegisteredBufferBytes` cap does not reduce the cap of a concurrent sandbox. |

#### M7c: Personalities, Restrictions, and Ring Descriptors

M7c adds identity selection and per-task ring registration.

- **Behavior**: register opcodes 9, 10, 11, 17 to 21, and flag bit 31; enter flag `REGISTERED_RING`; feature `REG_REG_RING`.
- **Files**: create `pkg/sentry/iouring/{personality,restrict,ringfd,iowq}.go`, `iouringprobe/identity.go`, and `e2e/iouring_identity_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 650 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringIdentity` | Subtests `personality`, `cur-personality-after-setuid`, `restrictions`, `restrictions-once`, `enable-rings`, `registered-ring-enter`, `registered-ring-register`, `iowq-max-workers`, `iowq-aff` pass. |

#### M8: Provided Buffers

M8 adds buffer groups, buffer rings, and multishot reads.

- **Behavior**: `PROVIDE_BUFFERS`, `REMOVE_BUFFERS`, `READ_MULTISHOT`; register opcodes 22, 23, 26; SQE flag `BUFFER_SELECT`; the `IORING_OFF_PBUF_RING` region.
- **Files**: create `pkg/sentry/iouring/pbuf.go`, `iouring_ops_pbuf_xplat.go`, `iouringprobe/pbuf.go`, and `e2e/iouring_pbuf_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 750 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringProvidedBuffers` | Subtests `provide-remove`, `buf-ring-user`, `buf-ring-mmap`, `pbuf-status`, `select-read`, `enobufs`, `read-multishot` pass. |

#### M9: Network Opcodes

M9 adds all socket opcodes, multishot receive and accept, and zero-copy emulation.

- **Behavior**: opcodes 9, 10, 13, 16, 26, 27, 34, 45, 47, 48, 56, 57 with the flags of Section 11.5.
- **Files**: create `iouring_ops_net_xplat.go`, `pkg/sentry/socket/control/scm_rights_filter_xplat.go`, `iouringprobe/net.go`, and `e2e/iouring_net_e2e_test.go`; edit `pkg/sentry/socket/control/control.go` (5-line `SCM_RIGHTS` filter seam; upstream cost: 1).
- **Estimate**: 1,300 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringNet` | Subtests `send-recv`, `sendmsg-recvmsg-scm-rights`, `recv-multishot-pbuf`, `recvmsg-multishot-header`, `accept-multishot`, `accept-direct-alloc`, `connect-inprogress`, `shutdown`, `socket-direct`, `bind-listen`, `send-zc-notif`, `sendmsg-zc`, `poll-first`, `sock-nonempty` pass. |

#### M10a: Path Opcodes

M10a adds path and xattr opcodes, all on workers, and advertises `LINKED_FILE`.

- **Behavior**: opcodes 18, 21, 28, 35 to 39, 41 to 44.
- **Files**: create `iouring_ops_path_xplat.go`, `iouringprobe/path.go`, and `e2e/iouring_path_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 750 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringPath` | Subtests `openat`, `openat2-resolve-beneath`, `openat-direct-linked-read`, `statx`, `renameat`, `unlinkat`, `mkdirat`, `symlinkat`, `linkat`, `xattr` pass on `tmpfs` and on a `hostfs` workspace. |

#### M10b: File Opcodes

M10b adds descriptor-based file opcodes and `PIPE`.

- **Behavior**: opcodes 8, 17, 24, 25, 30, 33, 55, 62.
- **Files**: create `iouring_ops_file_xplat.go`, `iouringprobe/file.go`, and `e2e/iouring_fileops_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 600 lines.

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringFile` | Subtests `fallocate`, `ftruncate`, `fadvise`, `madvise`, `sync-file-range`, `splice-pipe`, `tee`, `pipe-op`, `pipe-op-direct` pass. |

#### M11: MSG_RING, Futex, and Waitid

M11 adds cross-ring messages and the wait opcodes.

- **Behavior**: opcodes 40, 50 to 53; register opcode 31. `WAITID` arms through a new child-event registration on the thread group.
- **Files**: create `pkg/sentry/iouring/msgring.go`, `iouring_ops_futex_xplat.go`, `iouring_ops_waitid_xplat.go`, `pkg/sentry/kernel/thread_group_events_xplat.go`, `iouringprobe/wait.go`, and `e2e/iouring_msg_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 750 lines.

```go
func (tg *ThreadGroup) EventRegisterChildren(e *waiter.Entry)
func (tg *ThreadGroup) EventUnregisterChildren(e *waiter.Entry)
```

| Test | Proves |
| :--- | :--- |
| `TestE2EIOUringWait` | Subtests `msg-ring-data`, `msg-ring-send-fd`, `msg-ring-flags-pass`, `msg-ring-cqe-skip`, `send-msg-ring`, `futex-wait-wake`, `futex-waitv`, `waitid-exit` pass. |

#### M12: SQPOLL

M12 implements Section 7.

- **Behavior**: setup flags `SQPOLL`, `SQ_AFF`, `ATTACH_WQ`; enter flags `SQ_WAKEUP`, `SQ_WAIT`; feature `SQPOLL_NONFIXED`.
- **Files**: create `pkg/sentry/iouring/sqpoll.go`, `iouringprobe/sqpoll.go`, and `e2e/iouring_sqpoll_e2e_test.go`. Upstream cost: 0.
- **Estimate**: 650 lines.

| Test | Proves |
| :--- | :--- |
| `TestSQPollIdleSetsNeedWakeup` | After the idle period, the goroutine sets `NEED_WAKEUP` and blocks (`synctest`). |
| `TestE2EIOUringSQPoll` | Subtests `submit-without-enter`, `need-wakeup`, `sq-wait`, `nonfixed-file`, `socket-op`, `attach-wq`, `sq-aff`, `limit-eperm` pass. |

#### M13: Checkpoint and Restore (Implemented)

M13 replaces the interim refusal with two-phase quiesce, split restore around `Kernel.Start`, manifest version 4, and full state persistence (Section 9).

- **Files**: `pkg/sentry/iouring/{save,registry,ring,request,mem,timeout,msgring,arm,worker,sqpoll,pbuf,taskwork}.go`, `pkg/sentry/mm/pinned_xplat.go`, `pkg/gvx/{checkpoint,restore,kernel_runner,sandbox}.go`, `pkg/gvx/iouring_{checkpoint,kernel_checkpoint}_test.go`, `internal/acceptprog/iouringprobe/checkpoint.go`, and `e2e/iouring_checkpoint_e2e_test.go`. Upstream cost: 0.

```go
func PreQuiesceForSave(ctx context.Context, k *kernel.Kernel, timeout time.Duration) error
func QuiesceForSave(ctx context.Context, k *kernel.Kernel, timeout time.Duration) error
func ResumeAfterSave(k *kernel.Kernel)
func PrepareAfterRestore(ctx context.Context, k *kernel.Kernel) error
func StartAfterRestore(ctx context.Context, k *kernel.Kernel) error
func Shutdown(ctx context.Context, k *kernel.Kernel)
```

| Test | Proves |
| :--- | :--- |
| `TestQuiesceWaitsForRunningWorkers`, `TestQuiesceTimesOutWithErrBusyAndRollbacks`, `TestQuiescePhase2WaitsRespectDeadlineAndRollback` | Worker gate waits, bounded phase-2 deadlines, and `ErrBusy` / context-cancel rollbacks (`synctest` and live waits). |
| `TestQuiesceInterruptsAndRequeuesRestartableWorker`, `TestQuiesceRapidResumeAndReQuiesceRestartableWorker`, `TestQuiescePreservesDeliveredFutexWake` | Restart-safe worker requeue, rapid resume/re-quiesce synchronization, and delivered `FUTEX_WAKE` preservation under `-race`. |
| `TestQuiescePausesTimerArmedByInflightAsyncHelper`, `TestQuiesceReturnsErrBusyWhenConvergenceExhausted`, `TestQuiesceStressConcurrentTimersPollsFutexesWorkers` | Verified quiesce convergence (`assertQuiescedLocked`), pausing timers armed during quiesce, pass-exhaustion rollback, and `liveEngineGoroutines() == 0` under stress. |
| `TestIOUringQ2RPCFSApplyThenStallWriteNoDoubleApply`, `TestIOUringQ2RPCFSOpenatCreateExclNoSpuriousEEXIST`, `TestIOUringQ2FPosReadRequeuedAndFixedOffsetBufSelectRecycled` | A real `rpcfs` mount keeps checkpoint busy for an applied-then-stalled `WRITE` and `O_CREAT|O_EXCL`, then sends exactly one remote call. It requeues a soft-interrupted `f_pos` `READ` and recycles an `IOSQE_BUFFER_SELECT` buffer across repeated quiesce cycles. |
| `TestQuiesceSoftInterruptRequeuesUnmarkedTrackedWorker`, `TestQuiesceSoftInterruptCompletesEINTRAfterSideEffect`, `TestQuiesceSoftInterruptCompletesEINTRForAbortableWorker`, `TestQuiesceSoftInterruptLeavesAbandonedOpenUntilCancel`, `TestQuiesceDoesNotSoftInterruptInlineOpOnWorker`, `TestQuiesceDoesNotSoftInterruptUntrackedNonIdempotentWorker` | Soft interruption rules (Section 9.2). A tracked body without a mark is requeued, and a marked body completes with `-EINTR`. An abortable body that becomes interruptible after it starts completes with `-EINTR` and no requeue. Cancellation closes `Abandoned`, and a marked body then posts `-EINTR`. An inline or untracked non-idempotent body is never soft-interrupted. |
| `TestIOUringQuiesceAllowlistAudit`, `TestIOUringQuiescePathRequeueAudit`, `TestIOUringQuiesceTrackedRejectsLocalFiles` | The registered opcode table matches the Section 9.2.1 allowlist and path-based requeue audit, and real `tmpfs` and pipe files do not report side effects. |
| `TestIOUringCheckpointFUSEMkdirNotRequeued`, `TestRPCFSCreateExclTruncNotSplitBySoftInterrupt` | A `MKDIRAT` that a real `fuse` daemon already applied is not requeued (no second `FUSE_MKDIR`, no `EEXIST`); a soft interruption after a real local-peer `Create` does not split `OPENAT(O_CREAT|O_EXCL|O_TRUNC)`. |
| `TestMutatingRPCWaitsForReplyAfterSoftInterrupt`, `TestMutatingRPCNotSentAfterSoftInterrupt`, `TestMutatingRPCAbandonedOnCancel`, `TestMutatingRPCSoftInterruptAfterRefusalCheck`, `TestAbandonedWriteChunkIsImmutable` | `rpcfs` keeps a sent mutating RPC until its reply, sends no new one after a soft interruption, and abandons on cancellation. One check decides between refusal and a mark, and an abandoned chunk keeps its own offset and slice. |
| `TestIOUringCancelStalledRPCFSWorker`, `TestAppendWriteErrorKeepsFileOffset` | `ASYNC_CANCEL` of a real-ring worker that waits for a stalled `rpcfs` peer posts `-ECANCELED` for a `READ` and `-EINTR` for a marked `WRITE`. A failed `O_APPEND` write keeps the file offset. |
| `TestIOUringCheckpointRequeueVariants` | A requeued idempotent worker keeps its linked timeout, its `IOSQE_IO_DRAIN` hold, and its `SQPOLL` origin across save and restore. |
| `TestIOUringCheckpointFIFOCreateOpenCompletesEINTR`, `TestIOUringRPCFSMultiChunkWriteStopsAtChunkBoundary`, `TestE2EIOUringCheckpointFIFOCreateWorker` | A guest `OPENAT(O_WRONLY|O_CREAT|O_TRUNC)` on a FIFO without a reader no longer vetoes checkpoint. In `pkg/gvx` it completes once with `-EINTR`, also when the guest renames the FIFO and reuses its name for a regular file. The file keeps its data, and the FIFO keeps no writer. The e2e probe cannot observe the FIFO wait, so it accepts `-EINTR` or a descriptor after restore. A soft-interrupted multi-chunk `rpcfs` `WRITE` completes with the confirmed count and sends no further chunk. |
| `TestIOUringReadyBetweenQuiesceAndSaveAllArmedClasses`, `TestIOUringCheckpointRestoreReferenceAuditAndExitLeak` | Ready-between-quiesce-and-save for all 5 armed classes (`LeaveRunning` and restore) and pre/post reference audit + L-1 exit cleanup. |
| `TestCheckpointManifestIOUringValidation`, `TestCheckpointIOUringRollbackAndSecondCheckpointSucceeds`, `TestRestoreV1BundleIOUringDisabled`, `TestRejectPreM13CommittedFixtureBundle`, `TestRejectPreM13RegistryWireFixture` | Manifest v4 validation, `SaveTo` and post-save rollback + retry, v1 `io_uring`-off restore on this build, and explicit schema-fingerprint rejection of pre-M13 `7ffda0ee` bundles. |
| `TestE2EIOUringCheckpointRestoreArmedAllClasses`, `TestE2EIOUringCheckpointDeferTaskrunPendingLocalWork`, `TestE2EIOUringCheckpointFreshProcessSQPoll`, `TestE2EIOUringCheckpointDeadSQPoll`, `TestE2EIOUringCheckpointFIFOWorkerRequeue`, `TestE2EIOUringCheckpointTighterRestoreLimits`, `TestE2EIOUringCheckpointConcurrentSandboxes` | Full end-to-end checkpoint and restore across all armed classes, `DEFER_TASKRUN`, fresh-process `SQPOLL`, dead `SQPOLL`, FIFO worker requeue, tighter restore limits, and concurrent sandboxes. |

#### M14: Conformance Gate and Documentation (Implemented)

M14 adds the opt-in liburing conformance gate and makes the documentation edits of Section 14.

- **Files**: create `e2e/iouring_liburing_e2e_test.go` and `e2e/testdata/liburing-known-failures.txt`; edit `README.md`, `docs/compatibility.md`, `docs/architecture.md`, `AGENTS.md`, and this file. Upstream cost: 0.
- **Estimate**: 350 lines plus documentation.

| Test | Proves |
| :--- | :--- |
| `TestE2ELiburingConformance` | Every liburing 2.9 test outside the known-failure list passes, and stale known-failure entries fail the gate. |
| `TestLiburingPatchesValid` | Every patch obeys the patch rules of Section 12.3 against the expectations of its release. |
| `TestLiburingProfileSelection` | Only a release with a patch set uses its reduced expectations and limit overrides. |
| `TestLiburingRequiredTests`, `TestLiburingWithheldBinaries` | A build that lacks a listed binary, or produces an unlisted one, fails the gate. |
| `TestLiburingMustPassSkipIsUnexpected` | A whole-program skip of a must-pass test fails the gate; other upstream skips stay skips. |
| `TestLiburingPublishBuild` | Publication never replaces a published build; a mismatched key leaves the run on its private build. |

Refused-feature patches (Section 12.3) unmask subcases hidden in `cq-overflow`, `defer`, `link`, `msg-ring`, `msg-ring-overflow`, `read-before-exit`, `rsrc_tags`, and `bind-listen`. A per-test `MaxSQPollRings` override unmasks `sq-poll-dup`. Required variants run the later subcases of the non-io_uring expected failures `poll`, `connect-rep`, and `send-zerocopy`. None of the unmasked subcases exposed an engine defect.

The full liburing 2.9 gate ran on `darwin/arm64` with `hvf` and recorded 203 tests. Of these, 175 passed, 21 skipped, and 7 were expected failures. No test failed unexpectedly, timed out, or left a stale entry.

### 13.3 Acceptance Procedure

Run this procedure for every milestone before merge. Replace `<area>` with the milestone's e2e suffix.

> [!IMPORTANT]
> Run `go test` through `scripts/codesign-exec.sh` on macOS. Unsigned test binaries skip hypervisor and network tests silently.

1. Format the tree and run the focused unit and e2e tests on `darwin/arm64`.
2. Cross-compile all five targets.
3. Run the upstream audit and confirm `touched=103/2544`.
4. Verify that generated state files match source annotations.
5. Run the gVisor analyzers and confirm empty output.
6. Run the typographic check on the edited Markdown files.
7. Push the branch and inspect the Windows and Linux CI jobs.

```bash
go fmt ./...
go test -race -exec "$PWD/scripts/codesign-exec.sh" ./pkg/abi/linux/... ./pkg/sentry/iouring/... ./pkg/sentry/syscalls/linux/... ./pkg/gvx/... ./pkg/rungvx/...
go test -exec "$PWD/scripts/codesign-exec.sh" ./e2e -run 'TestE2EIOUring<area>' -count=1
for t in darwin/arm64 windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} go build ./...
done
go run ./tools/upstream -mode=audit -max-ratio=0.045
./scripts/gostateify.sh -check
scripts/gvisorlint.sh
rg -n "\x{2014}| \x{2013} |\x{2192}" README.md AGENTS.md CONTRIBUTING.md SECURITY.md docs/
```

---

## 14. Documentation Edits for the Final Milestone

M14 makes these edits. M2 already adds the `-io-uring` row to `docs/cli.md`.

| File | Location | Edit |
| :--- | :--- | :--- |
| `README.md` | Line 145 ("Omitted kernel interfaces") | Remove `io_uring` from the list. Add a bullet: `io_uring` is opt-in through `-io-uring` or `gvx.Config.IOUring`; `IOPOLL`, `SQE128`, `CQE32`, `NO_MMAP`, and `URING_CMD` return `EINVAL`. |
| `docs/compatibility.md` | Line 54 (`io_uring` row) | State the `ENOSYS` default, the `-io-uring` switch, the refused features of Section 11.7, and the fixed-buffer `munmap` divergence. |
| `docs/architecture.md` | Line 194 (`pkg/sentry/syscalls` row) | Replace the row with `pkg/sentry/iouring`: one pure-Go engine on all hosts. The Linux column wrongly claims host passthrough today. |
| `docs/architecture.md` | Sections 1.2, 2.1, 2.2 | Add `pkg/sentry/iouring` to the deliverables table, the layered map, and the Tier 1 list. |
| `docs/architecture.md` | Sections 3.12, 3.13, 4.1 | Record the per-`Kernel` `Registry`, the code-only task exit hook list, the checkpoint quiesce step, and `iouringprobe`. |
| `AGENTS.md` | Section 2 table, Section 5.1 variables | Add `pkg/sentry/iouring` to Tier 1; add `GVX_E2E_LIBURING`, `GVX_E2E_LIBURING_VERSION`, and `GVX_E2E_LIBURING_TESTS`. |
| `CHANGELOG.md` | `## [Unreleased]` | Add one feature entry per merged milestone. |
| `docs/components/io-uring.md` | Whole file | Change the lead from "planned" to the implemented state and remove the milestone plan. |

---

## 15. Lifecycle Redesign Record

The lifecycle redesign replaced unbounded joins in ring close, task exit, and checkpoint with the lifecycle pool, teardown references, and revocation facts. This section records accepted deviations, design items that differ from the code, commit message corrections, and open residuals.

### 15.1 Accepted Deviations

Each row was reported with its reason and accepted in review.

| PR | Deviation | Reason |
| :--- | :--- | :--- |
| 8 | The non-test change is about 805 lines (+525/-280), above the 400-line guide. | The watcher continuation, partner ordering, and pause re-arm depend on each other. A partial split leaves a join or an ordering hole. |
| 8 | The `RingClose` subtest of `TestIOUringFutexCancelWithBlockedWaitCompleteDoesNotBlockPause` landed in PR 9. | `Ring.Release` waited for inflight requests until PR 9 made it event-driven. |
| 8 | `REGISTER_SYNC_CANCEL` waits until each won futex target leaves `Ring.inflight`. The timeout does not limit that wait, and a signal ends it with the count. | The target CQEs then post before the call returns. Linux `io_sync_cancel` applies the timeout only to running targets (`-EALREADY`). |
| 8 | A target runs `finishPartners` before its own `inflightWG.Done`. | The target's inflight reference keeps ring memory live while a partner finishes, even one whose insert failed on a closed ring. |
| 8 | A futex cancel posts `1`, and partner tests expect `1`. | Linux `io_futex_cancel` returns its count (`cancelReturnsCount`). |
| 9 | The two lingering-socket tests require `Kernel.Pause` to return and checkpoint to succeed. They no longer expect `ErrBusy` with one ring left. | PR 5 made drops abortable. |
| 9 | An SQPOLL ring returns its `MaxRings` and `MaxSQPollRings` slots only after its poller exits. Five tests and every SQPOLL setup of the guest probe wait for teardown. | The slot bounds live poller goroutines, as Linux `io_ring_exit_work` frees the ring asynchronously. |
| 9 | The phase 1 teardown test closes a ring whose futex watcher blocks in `fm.WaitComplete`. | A ring whose SQPOLL batch stalls in `Stat` never reaches teardown, because the batch holds a ring reference. |
| 9 | A live SQPOLL poller stays out of phase 1 (Section 9.1). | The guest still runs, so a pause would stall `IORING_ENTER_SQ_WAIT`. Phase 2 pauses the poller. |
| 9 | `Shutdown` keeps the blocking `stopSQPoll`. | `Shutdown` is the only caller allowed to join engine goroutines (Invariant LC-3). |
| 9 fix | The `pollerActive` test is a package test, not a `pkg/gvx` reproduction. | The race needs a pause timeout and rollback while a poller sits in a busy section. Only the package test hook `sqPoll.busyHook` holds it there. |
| 9 fix | The `lanePin` test uses a descriptor table release as its producer. | That release is the real path on which a `lanePin` worker drops the last ring reference. |
| 9 fix | The `supervisorContext(r.k)` base for the queued creator release has no separate test. | The base context changes no observable result. |
| 10 | `releaseParked` inserts a parked partner when `Ring.closed` is false, without `revokedLocked`. | Refusing a parked partner would strand it untracked. |
| 10 fix | `sqPollInlineRevoked` also refuses a request without a captured identity that needs a memory manager or descriptor table, or that holds a transient pin (fixed-buffer `bufMM`). | An inline SQPOLL issue borrows the batch's creator identity and captures nothing, so a check of chain pins alone would pass it. |
| 10 fix | The restore test for `sqPollAdmissionClosed` drives `registerInflight` directly. | A stopped poller takes no batch after restore, so no guest path reaches that admission today. |

### 15.2 Design Items That Differ from the Code

The table compares the lifecycle design with the code in this tree. The code column is authoritative.

| Design Item | Code |
| :--- | :--- |
| LC-1 and LC-2 name `Ring.claim`, `parkPartnerLocked`, `publishLocked`, and `publishMoreLocked` as the only claim and publication sites. | Several helpers win `reqCompleting` by compare-and-swap (`request.go`, `poll.go`, `partner.claim`). `postCQELocked` has callers in `cq.go`, `link.go`, and `msgring.go`. Invariant I5 still holds. |
| LC-3 deletes `Ring.inflightWG` and the SQPOLL stop join. | `Shutdown` still calls `Ring.inflightWG.Wait` and the joining `stopSQPoll` without a `blocker`. No other caller waits on either. |
| LC-10 validates `Request.submitMM` in `AcquireInstallFDTable`. | `Request.submitMM` does not exist. `Request.InstallFDTable` checks `revokedLocked` after it reads the table, and a pre-exec hook publishes `execGen` first (Section 3.6). The checkpoint case stays open (Section 15.4). |
| LC-11 adds `Sandbox.streamAbort` and bounded `Sandbox.Close` joins (PR 1). | The SDK close commits implement it with a single-flight `Sandbox.Close`. Section 11.7 records the stalled `CheckpointStream` writer. The `ShutdownControl` drain gap stays open (Section 15.4). |

### 15.3 Commit Message Corrections

The commits below stay unchanged; this table corrects their messages.

| Commit | Message Claim | Correction |
| :--- | :--- | :--- |
| `5b5a4048` (run the link timeout master drop under the supervisor) | Only `NotifyTimer` reaches the changed `fromTimer` branch of `handleTimeoutExpiry`. | `issueTimeoutRemove` also reaches it. A `TIMEOUT_UPDATE` or `LINK_TIMEOUT_UPDATE` from the SQPOLL poller passes `ic.FromSQPoll` as `fromTimer`. The job uses `supervisorContext(r.k)` on both paths, so the change still holds. |

### 15.4 Open Residuals

Each residual names its source and the planned fix. Severity follows the review scale (P1 most severe).

| Source | Residual | Status and Planned Fix |
| :--- | :--- | :--- |
| SQPOLL identity, item 1 (P1) | A queued `OPENAT` bound before an `execve` can survive a checkpoint. `execGen` is `nosave`, so after restore the request no longer looks revoked and can install into the post-exec table. | Invariant LC-10 covers the live cases: a worker `OPENAT` that outlives `execve` or runs mid-exec, and a hard-linked `SOCKET` or `FIXED_FD_INSTALL` promoted after the exec sweep. Fix the checkpoint case by revoking exec-stale requests in `QuiesceForSave`, as the held commit `d5673c98` does. |
| SQPOLL identity, item 2 (P2) | In held `5d319852`, `usesLiveFDTableAuthority` treats every `SOCKET` as using the live table. A direct `SOCKET` after `unshare(CLONE_FILES)` then fails with `ECANCELED`. | Applies when the held series lands. A direct `SOCKET` updates only the ring table, so the check must follow the request variant. |
| SQPOLL identity, item 3 | The held series slows SQPOLL `NOP` batches 1 and 8 by 16% to 18%. It slows `qd=1` SQPOLL reads by 14% to 20% (p at most 0.015). | Not attributed to one commit. It may be the layout effect of Section 12.5; this is not verified. |
| SQPOLL identity, item 4 | In held `d5673c98`, the `QuiesceForSave` caller inventory omits `soft_quiesce_test.go` lines 88, 163, and 245. | Applies when the held series lands. |
| SQPOLL identity, item 5 | A valid off-task SQPOLL `OPENAT` after creator `unshare(CLONE_FILES)` into a shared table fails with `EBADF`. | Fixed only in the held series; fix with item 1. |
| SDK close, item 1 (P2) | After an extension `Close` timeout detaches the control server, `ShutdownControl` returns nil while the retained drain is still open. | Open. Fix with item 2 in a separate PR. |
| SDK close, item 2 (P1) | In the dropped `ee8854e9` only, a retried `ServeControl` can publish a new server after `Close` published the first drain. `Close` then closes the platform while the first handler still runs. | The fix must allow one server owner at publication, reject publication once stopping starts, and make `ShutdownControl` wait for every outstanding drain. |
| SDK close, item 3 | `TestControlNetDialPolicyGatesLoopbackFallback` can return `BUSY` (pre-existing on `27620687`). `executeActiveKernel` holds `opMu` across startup, and `admitNATControlTunnel` uses `TryRLock`. | Add a readiness check that observes the release of the startup `opMu`. |
| Engine, test gap from `b95ec634` | The revoked-head branch of `dispatchChain` for a drained chain has no dedicated test. It cancels the chain and sends its follow-ups to `laneCont`. A test needs `Ring.Release` to close the ring while a drained chain is submitted. | Add a test that closes the ring between identity capture and the drain check. |
| Engine | `Shutdown` joins the SQPOLL poller and `Ring.inflightWG` without a `blocker` (Section 15.2). | An optional `blocker` parameter for `stopSQPoll` is not implemented. |
| Engine | A partner whose `releaseParked` insert fails on a closed ring stays off `Ring.inflight`, so `Release` and exit sweeps do not find it. It finishes when its last target publishes. | Recheck against event-driven `Release` (Section 3.8). |
| Engine, from `5e90c35c` (P2) | `registerSyncCancel` latches `waitsRunning` once and never recomputes it. A running target can leave `Ring.inflight` while a won futex target stays. The timeout then still applies, so `IORING_REGISTER_SYNC_CANCEL` returns `-ETIME` or `-EINTR` instead of the count. No CQE is lost. | Track won and running targets apart, and apply the deadline only while a running target remains. |
| liburing gate | `poll-many` and `poll-mshot-update` take 35 to 82 seconds under host load, against the 60-second cap. Both time out on `27620687` as well. | Add both tests to `liburingTimeoutOverrides` with a longer cap. |
