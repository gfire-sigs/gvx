# Containerd Control Shim: `internal/gvxshim`

This specification describes `cmd/containerd-shim-gvx-v2` and `internal/gvxshim`, the optional control-plane shim that answers containerd Task v3 bootstrap and shutdown for runtime `io.containerd.gvx.v2`. The shim creates no sandbox and launches no guest workload.

---

## 1. Purpose and Scope

containerd starts one shim process per container before it creates a task. A runtime that cannot answer that bootstrap cannot register with containerd. The shim answers the bootstrap, holds the endpoints, and reports `Unimplemented` for every request that needs a guest.

[`architecture.md`](../architecture.md#310-optional-containerd-control-adapter) lists the RPC surface, the response of each RPC, and the endpoint paths. [`architecture.md`](../architecture.md#43-containerd-shim-verification) records the integration evidence. This specification maps the lifecycle and the files.

---

## 2. Design and Invariants

One binary answers three actions. Two lock files coordinate them, and a barrier holds each shutdown reply until the peer reads it. The subsections below follow one shim from `start` to `delete`.

### 2.1 Three Actions, One Binary

containerd invokes the shim binary with one action (`main.go`). `start` requires EOF on standard input, so containerd runtime options fail with an error.

| Action | Purpose | Owner |
| :--- | :--- | :--- |
| `start` | Record the instance, spawn the detached `serve` child, probe it, and print the bootstrap JSON. | `startInstance` (`lifecycle.go`) |
| `serve` | Listen on the task and stop endpoints, serve ttRPC, hand off, drain, and close. | `serveInstance` (`lifecycle.go`) |
| `delete` | Request a stop, wait for the lease, remove the transient state, and print the Task v2 delete response. | `deleteInstance` (`stop.go`) |

### 2.2 Identity, Locks, and State Record

`endpointKey` in `state.go` hashes the JSON array of owner, containerd address, namespace, ID, and bundle with SHA-256. The key names the endpoint directory on Unix and the named pipes on Windows (`platform_unix.go`, `platform_windows.go`).

Two lock files coordinate the actions (`platform_common.go`):

- **`command.lock`**: `start` takes it without blocking. A held lock makes `start` fail with `duplicate start` and makes `delete` wait.
- **`lease`**: The serving process holds it for its whole lifetime. `start` reports `duplicate start` when the lease is held. `delete` waits on it to learn that the daemon exited.

`<bundle>/.gvx-shim/state.json` holds the version 1 record with the phases `prepared` and `ready` (`types.go`, `state.go`). `publishRecord` writes a synced temporary file and renames it over the record after it validates the pinned identities again.

### 2.3 Shutdown Barrier

A containerd `Shutdown` call must read its response before the shim exits. `BeginRPCStop` in `control.go` counts one pending reply for each `Shutdown` and `ShutdownSandbox` request. `taskConnection.Write` in `replybarrier.go` parses each outbound ttRPC frame and reports a completed empty response through `ReplyWritten`.

`drainServer` in `lifecycle.go` then runs three steps in order: `WaitAndSeal`, `server.Shutdown`, and `AwaitConnections`. A connection that wrote bytes stays open until the peer closes it or `peerCloseGrace` (`1 s`) passes.

### 2.4 What the Shim Never Does

- **No signal from metadata**: `delete` never signals a PID from the state record. It writes the generation token to the stop endpoint and waits on the lease (`stop.go`).
- **One kill site**: The only kill in the package is `child.Process.Kill()` on the launcher's own child during rollback (`lifecycle.go`).
- **No guest and no `pkg` import**: `internal/gvxshim` never imports `pkg/*`. `tools/upstream/boundaries.go` enforces the rule.

---

## 3. Component Limits

Consult [`../architecture.md`](../architecture.md#310-optional-containerd-control-adapter) for the RPC surface; the invariants below apply specifically to the shim:

- **Control plane only**: `CreateSandbox` attaches the caller and returns `Unimplemented`. No RPC starts a guest.
- **Timeout bound**: The `-timeout` flag defaults to `5 s` and bounds startup, handoff, drain, and cleanup (`main.go`).
- **Log buffer**: Diagnostics wait in a bounded queue of 64 records. They reach the containerd FIFO or the protected log pipe (`log_common.go`, `log_unix.go`, `log_windows.go`).

---

## 4. Implementation Map

This table maps the shim files to their role.

| File in `internal/gvxshim/` | Role |
| :--- | :--- |
| `cmd/containerd-shim-gvx-v2/main.go` | Entry point that calls `gvxshim.Main`. |
| `internal/gvxshim/main.go` | Action parsing, the timeout context, the instance identity, and private JSON framing over pipes. |
| `internal/gvxshim/types.go` | Instance identity, file identity, owned entries, state record, pinned directory, lock, endpoint, and phase types. |
| `internal/gvxshim/lifecycle.go` | `startInstance` and `serveInstance`: record, spawn, report, probe, bootstrap, listen, serve, hand off, and drain. |
| `internal/gvxshim/control.go` | Attach state, handoff expiry, stop requests, shutdown reply counting, and sealing. |
| `internal/gvxshim/service.go` | Task v3 `Connect` and `Shutdown`, Sandbox `CreateSandbox` and `ShutdownSandbox`, and the namespace and ID validation. |
| `internal/gvxshim/stop.go` | Token-checked stop listener, independent stop request, transient cleanup, and `deleteInstance`. |
| `internal/gvxshim/replybarrier.go` | Task listener wrapper, connection cap, and the parser that discharges shutdown replies. |
| `internal/gvxshim/state.go` | Identity and record validation, endpoint key, `state.json` read and publish. |
| `internal/gvxshim/platform_common.go` | Pinned directories through `os.Root`, path revalidation, private files, locks, and owned removal. |
| `internal/gvxshim/platform_unix.go`, `platform_linux.go`, `platform_darwin.go` | Unix addresses, `openat` primitives, `flock`, pinned socket bind, and peer UID checks. |
| `internal/gvxshim/platform_windows.go` | SID owner identity, named pipes, `NtCreateFile` relative opens, DACL validation, and `LockFileEx`. |
| `internal/gvxshim/lifecycle_io_unix.go`, `lifecycle_io_windows.go` | Blocking stdio pipe I/O bounded by the context deadline. |
| `internal/gvxshim/log_common.go`, `log_unix.go`, `log_windows.go` | Bounded diagnostic queue and delivery to the containerd FIFO, the log pipe, or `diagnostics.log`. |
| `internal/gvxshim/pipe_listener_windows.go` | Retry of the go-winio listener close. |
| Tests | `internal/gvxshim/*_test.go`, `tools/shiminterop`. |
