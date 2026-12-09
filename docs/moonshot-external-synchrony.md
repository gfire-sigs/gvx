# Research Proposal: External Synchrony for `ext4lite` Volumes

A guest `fsync` on an `ext4lite` volume returns before the host flush finishes. The sandbox holds every output that an outside observer can see until that flush is done. An observer outside the sandbox therefore sees the same durability as today.

This document conforms to the format of `docs/moonshots.md` in the `gvx` repository. Phase 1 is done. Phase 2 has its commit engine in `ext4lite`, its gate in `pkg/outputgate`, the gates for stdio and the exit status in `pkg/gvx`, the gate of `eth0` in `pkg/netbackend`, the gate of the control protocol in `pkg/gvx/control`, and the gate of `rpcfs` in `pkg/gvx`. Phase 2 now has every gate of its scope. Phase 3 has the gates of published ports, of unix forwards, and of `hostfs`, its crash recovery tests, its measurements, and the decision about the default: the option stays opt-in (Section 7.4). Phase 4 adds a tracker of the dependencies of each process for the standard output and the standard error, as a second option (Section 7.5).

| Field | Value |
| :--- | :--- |
| **Status** | Phases 0 and 1 done on `darwin/arm64`. Phase 2 has every gate of its scope there, and its tests meet the exit criterion with the limit that Section 7.3 names. Phase 3 done there: the crash recovery tests pass on a model of the power loss, and the default does not change. Phase 4 done there for the standard streams: the process scope is an option, and the sandbox scope stays the default. |
| **Isolation Tier** | Tier 1: `pkg/sentry/fsimpl/ext4lite`, `pkg/netbackend`, `pkg/gvx`, `pkg/outputgate`, `pkg/gvx/procdeps`. Phase 4 has one Tier 3 seam of two lines in `pkg/sentry/vfs/resolving_path.go`, and two Tier 2 sibling files. |
| **Target Hosts** | `darwin/arm64` first, because `fcntl(F_FULLFSYNC)` costs 4 to 5 ms there. Other hosts are not measured. |
| **Companion Specifications** | `docs/components/ext4lite.md` (2.3), `docs/components/netbackend.md`, `docs/control-protocol.md`, `docs/components/sandbox.md` |

Each phase starts only after the phase before it meets its exit criterion.

| Phase | Scope | Status |
| :--- | :--- | :--- |
| Phase 0 | Measure the cost of the host flush and the upper bound of the gain | Done |
| Phase 1 | A test for the group commit that `ext4lite` already has, and a fix for a flag race | Done |
| Phase 2 | Durability epochs and the output gate for the channels with one choke point, behind an opt-in volume option | Every gate of the scope exists |
| Phase 3 | Remaining channels, evaluation on real workloads, and the decision about the default | Done. The option stays opt-in. |
| Phase 4 | Dependency tracking for each process, for the standard output and the standard error | Done as a second option. The sandbox scope stays the default. |

---

## 1. Scope and Objectives

The target workloads call `fsync` many times between two outputs. Examples are package managers, build caches, `git`, image builds in a nested Docker daemon, and the translation cache of Box64.

| Objective | Requirement |
| :--- | :--- |
| Same external guarantee | An outside observer never sees an output that depends on a change that a power failure can still remove. |
| Same write order | Everything that a sync call covers reaches stable storage before every write that follows the call. |
| No per-call flush | The wall-clock cost of `fsync` in the guest is the cost of the journal write, not of the host flush. |
| Fail-stop on flush errors | When a host flush fails after `fsync` returned, the sandbox releases no further output and stops. |
| Opt-in first | The default durability of a volume does not change before Phase 3 decides it. |
| Unmodified guests | Guests need no new system call, mount flag, or library. |

Out of scope: `hostfs` durability, volumes without a journal, and weaker modes that drop the external guarantee (see Section 8).

The option does not keep the POSIX meaning of a sync call. Section 6.1 lists what changes for the guest.

---

## 2. Background and Measured State

`ext4lite` keeps an ordered JBD2 journal in one host file. `fsync`, `fdatasync`, `sync`, and `O_SYNC` commit a transaction and flush the host file before they return. On macOS the flush is `fcntl(F_FULLFSYNC)`.

The physical floor is one host flush for each durable commit. On the test host one flush takes 4.1 to 5.1 ms. A faster flush does not exist, so a large gain can only come from a change of who waits for the flush.

### 2.1 Phase 0 Measurements

Host: Mac Studio (Apple M4 Max), macOS 26.5.1, `hvf` backend. The Box64 loops start with an empty translation cache. Each Box64 process writes its cache with `fsync`, `rename`, and two directory `fsync` calls.

The first table uses a throwaway build that replaces the host flush call. Values are the mean of 2 rounds. The build included the first commit of pull request #389.

| Host call for each flush | 200 subshells | 200 `fork` and `exec` calls | `fsync`, `rename`, 2 directory `fsync` | Durability |
| :--- | :--- | :--- | :--- | :--- |
| `F_FULLFSYNC` (today) | 11.5 s | 21.2 s | 19.8 ms | Survives power loss |
| `F_BARRIERFSYNC` | 3.4 s | 7.6 s | 3.0 ms | Order only |
| `fsync(2)` | 2.3 s | 5.2 s | 1.7 ms | Lost on power loss |
| No host call | 2.1 s | 4.8 s | 1.2 ms | None |
| Cache directory on `tmpfs` (upper bound) | 1.5 s | 4.2 s | Not applicable | Not applicable |

The row "No host call" sets the upper bound for this proposal. It runs 4.4 times faster on the `fork` and `exec` loop and 16 times faster on the `fsync` pattern.

The second table shows the two changes that are ready now. They keep the durability of each `fsync`. Values are the median of 3 rounds.

| Build | 200 subshells | 200 `fork` and `exec` calls | `fsync`, `rename`, 2 directory `fsync` |
| :--- | :--- | :--- | :--- |
| `main` | 11.9 s | 21.4 s | 24.4 ms |
| Pull request #389 (skip redundant flush, data barrier) | 9.7 s | 17.9 s | 15.1 ms |
| The same with `noatime` (pull request #390) | 7.2 s | 14.1 s | 15.4 ms |

Not measured: Linux and Windows hosts, database workloads, and package installs.

---

## 3. Prior Art

| Work | Relevance |
| :--- | :--- |
| Nightingale, Veeraraghavan, Chen, and Flinn, "Rethink the Sync", OSDI 2006 | Defines external synchrony. The `xsyncfs` file system returns from a synchronous write early and holds external output until the commit is durable. It tracks which process depends on which commit. |
| Group commit in databases and in JBD2 | Several waiters share one flush. `ext4lite` already has an implicit form of it (see Section 5.1). |
| `fcntl(F_BARRIERFSYNC)` on macOS | Orders writes without a wait for the drive cache. Pull request #389 uses it for the data barrier of a commit. |
| `libeatmydata` and similar tools | Turn `fsync` into a no-op. They give the speed but drop the guarantee. This proposal keeps the guarantee for outside observers. |

`xsyncfs` tracks dependencies for each process, which needs changes across the kernel. Phases 1 to 3 of this proposal use one dependency domain for the whole sandbox. The Sentry owns every exit of the sandbox, so the coarse domain needs no tracking inside the guest kernel. Phase 4 adds the tracking for each process as an option, for two output channels (Section 7.5).

---

## 4. Constraints Imposed by `gvx`

| Constraint | Consequence |
| :--- | :--- |
| Three-tier isolation rule | The gate lives in `gvx` packages. A hook in upstream system call code is not acceptable. |
| Host lockdown | The design uses only the open volume file. It adds no path-based host call. |
| Each volume has its own `flushMu`, flusher, and journal sequence | The gate waits for every volume that has a pending promise. The volumes share no sequence, so the order between two volumes comes from the host device (Section 5.5). |
| Checkpoint | `PrepareSave` already flushes under `flushMu`. A checkpoint therefore sees only durable epochs. |
| Process crash of the Sentry | Completed writes stay in the host page cache. Only a power failure or a host kernel panic can remove a promised change. |

---

## 5. Architecture

External synchrony decouples guest `fsync` completion from host drive flushes using durability epochs, a barrier-ordered commit engine, and a sandbox-wide output gate. Sections 5.1 to 5.4 specify each mechanism and list every output channel of a sandbox.

### 5.1 Durability Epochs

Each volume keeps two numbers. `promised` is the last transaction that an `fsync` returned for. `durable` is the last transaction that a host flush covered. Today the two are always equal when `fsync` returns.

The journal already has a sequence number (`j.seq` in `journal.go`), `flushMu`, and one flusher goroutine for each file system. Concurrent `fsync` calls queue on `flushMu`. A snapshot takes every dirty node of the volume. A queued call therefore often finds its change in the transaction of an earlier call, and it then needs no flush.

A probe ran 16 concurrent `fsync` calls on new files with a host flush of 5 ms. It needed 4 to 5 host flushes on `main` and 2 with pull request #389. `ext4lite` therefore has group commit already.

### 5.2 Commit Engine

1. An `fsync` writes its transaction to the journal and puts a barrier behind it. A call that finds only file data puts the barrier behind the data. The call then sets `promised` and returns.
2. When an output waits for a promise, the flusher starts one host flush at once. The gate reports the wait to the volume. Without an output, the flush starts 100 ms after the flusher saw the oldest promise without a flush. A promise that arrives during a flush also waits for the end of that flush.
3. Every transaction that arrives during the flush joins the next flush. This is group commit.
4. After the flush, the flusher sets `durable` and wakes the gate.

An output therefore waits for two flushes at most, which is about 10 ms on the test host.

The first version of step 2 started a flush for each promise at once. The measurements of Phase 3 showed that this takes the gain away. On the test host, a barrier that starts while a flush of the device runs takes the time of that flush.

| Host call, after a write of 4 KiB | Median time |
| :--- | :--- |
| `F_FULLFSYNC`, alone | 3.98 ms |
| `F_BARRIERFSYNC`, alone | 0.18 ms |
| `F_BARRIERFSYNC`, while a loop of `F_FULLFSYNC` runs on another file of the device | 4.54 ms |
| `F_BARRIERFSYNC`, while a loop of `F_FULLFSYNC` runs on the same file | 7.85 ms |

A guest with many sync calls kept the flusher in a flush all the time, so each sync call waited for a flush again. A guest that makes sync calls without an output now gets one flush in each 100 ms, and the device is free for its barriers in the rest of the time. A loss of power can remove the promises that no output waited for: those of the last 100 ms and of one flush before them. No observer saw an output that depends on them.

The barrier of step 1 keeps the order that the host flush gives today. Everything that the call covers reaches stable storage before every write that follows the call. The transaction therefore precedes its home blocks and new data in a block that it freed. A database relies on the same order between a log record and the change that the record describes. A hole punch of a freed block has no such order, so it waits for `durable`.

The barrier needs a host call that orders writes without a wait. Only macOS has one (`fcntl(F_BARRIERFSYNC)`). On other hosts a volume keeps the flush inside `fsync`, and the option changes nothing.

### 5.3 Output Gate

The sandbox is one dependency domain, unless the sandbox uses the process scope of Section 7.5. Each output records the `promised` value of every volume at the moment the guest emits it. The gate releases the output when `durable` reaches that value on every volume.

The gate has two forms. A channel uses the form that fits its code.

| Form | Behavior | Use |
| :--- | :--- | :--- |
| Hold | The gate queues the output, and the guest task continues. | Packets, stream data |
| Wait | The producer of the output blocks in the call until the epoch is durable. | Control frames, and channels with many write paths, such as `hostfs` |

A sandbox with no pending promise pays one atomic comparison for each output.

```mermaid
sequenceDiagram
    participant G as Guest task
    participant V as ext4lite volume
    participant F as Flusher
    participant O as Output gate
    participant X as Outside observer
    G->>V: write, fsync
    V-->>G: return (promised = 7)
    G->>O: send "COMMIT OK" (needs 7)
    V->>F: promised ahead of durable
    F->>V: one host flush
    F-->>O: durable = 7
    O->>X: "COMMIT OK"
```

### 5.4 Output Channels

The inventory comes from a read of the code at commit `7ab9c50f`. "Single point" means that every output of the channel passes one function.

| Channel | Candidate gate | Single point | Form |
| :--- | :--- | :--- | :--- |
| NAT egress | `natLinkEndpoint.WritePackets` (`pkg/netbackend/nat_forwarder.go`) | Yes | Hold |
| WireGuard egress | `wgLinkEndpoint.WritePackets` (`wireguard_endpoint.go`) | Yes | Hold |
| Packet link, also between sandboxes | `packetLinkEndpoint.WritePackets` (`packet_link.go`) | Yes | Hold |
| Published ports (`-p`, `port.add`), TCP and `unix:` | The host side of the relay, behind `outputgate.NewConn` (`relayTCPClient` and `relayGuestUnixClient` in `port_forwarder.go`) | Yes for each relay. These connections do not cross `eth0`. | Wait in the relay |
| Published ports, UDP replies | `runUDPSession` (`port_forwarder.go`) | Yes | Wait in the relay |
| Boot unix forwards | The dial of the host socket and the host side of `relayUnixConnPair` (`pkg/gvx/unix_forward.go`) | Yes | Wait in the relay |
| `--auto-publish` listeners | `reconcileDynamicPorts` (`dynamic_forwarder.go`) | Yes, a 200 ms poll | Wait |
| stdio | `stdioFD.Write` (`pkg/gvx/boot_stdio.go`) | Yes, except TTY echo | Hold |
| Control protocol v2 | `Conn.waitSendGate` before `Conn.writeFrameLocked` (`pkg/gvx/control/mux.go`) | Yes | Wait |
| Sandbox exit status | `collectKernelExitStatus` (`pkg/gvx/kernel_runner.go`) | Yes | Wait |
| `rpcfs` | The client that `doRPC` calls (`pkg/sentry/fsimpl/rpcfs/rpcfs.go`), behind `gateRPCFSClient` (`pkg/gvx/external_sync_rpcfs.go`) | Yes | Wait |
| `hostfs` (workspace, bind mount, volume with the `hostfs` driver) | `Workspace.beforeChange` in each call that changes the host directory, `gatedWrite` for the data of a write, and `flushGatedLocked` for mapped pages (`pkg/sentry/fsimpl/hostfs/change_gate.go`) | No. 12 entry points share `beforeChange`. The data of a write, the mapped pages, and the hidden files have their own wait. | Wait |
| Shared memory (`pkg/gvx/shm`) and GPU blobs | None: the guest stores into memory that the host sees | No | Not possible |
| Checkpoint | `PrepareSave` | Yes | Already a full flush |

In-guest tunnels (`vxlan`, WireGuard links, `/dev/net/tun`) send through the guest stack, so the `eth0` gates cover them.

### 5.5 Several Volumes and Devices

A guest can order two writes on two volumes with a sync call between them. A database with its log on one volume and its data on another volume does this. Without the option the sync call ends with a host flush, so the order holds on every device.

With the option the order comes from the barrier, and the host defines the barrier for one device. The manual page of `fcntl` gives three facts.

- `F_BARRIERFSYNC` does the work of `fsync(2)` and then issues a barrier. The writes that an `fsync(2)` flushed on the same device before persist before every write after the barrier.
- The barrier exists on HFS and APFS. It needs the support of the drive, and the page promises that support for the SSDs of Apple only.
- `F_FULLFSYNC` drains the queue of the whole device.

The order therefore holds between two volumes whose image files are on one host device, for every change that a sync call covered. A volume on that device without the option keeps the order too, because its sync call ends with `F_FULLFSYNC`. The order does not hold between two devices. No test of this project cuts the power of real hardware, so these statements rest on the manual page.

| Store that the guest can write | Rule |
| :--- | :--- |
| `ext4lite` volume with the option | Every such volume of one sandbox has its image file on one host device. |
| `ext4lite` volume without the option | Its image file is on the same host device, or the volume is read-only. |
| `ephemeral` volume | No rule. The volume does not outlive the sandbox. |
| `rpcfs` | No device rule. Its requests wait at the gate (Section 5.4). |
| `hostfs` | No device rule. Each change of the guest waits at the gate (Section 5.4), so it reaches the host directory after the volume changes that it can depend on. A sync call on a `hostfs` file ends with its host flush, as without the option. |

The sandbox applies the rules when it starts. It compares the device numbers (`st_dev`) of the image files and rejects a configuration that breaks a rule. This check is part of Phase 2. The volume engine does not know the other volumes.

A host process that copies the image file of a running sandbox reads past the gate. Such a copy can hold a change that the volume loses in a power failure. Today this is true for a change that no sync call covered. The option extends it to a change that a sync call returned for.

---

## 6. Durability and Failure Analysis

| Topic | Result |
| :--- | :--- |
| Outside observer | Sees no output that depends on a non-durable change. A database client gets "COMMIT OK" only after the flush. |
| Guest process | Can see `fsync` return before the change is durable. After a power failure the whole guest is gone, so no guest process keeps that knowledge. |
| Volume after power loss | Consistent. The journal order does not change. The volume can lack promised transactions, but no observer saw an output that depends on them. |
| Flush error after `fsync` returned | The volume enters an error state. The gate releases nothing more, and the sandbox stops with a distinct exit status. |
| Memory of held output | Each channel has a bound. A full queue makes the guest task wait. |
| Channels with no gate | A sandbox with a shared-memory import or a GPU device cannot use the mode. Startup rejects the combination. |

The second row is the one real change of semantics. It matters only for an observer that survives the power failure, and every such observer is behind the gate.

### 6.1 Contract of a Volume With the Option

The option replaces the POSIX meaning of a sync call with a guarantee for the outside observer. The table lists each guarantee that a storage engine uses.

| Guarantee | Without the option | With the option |
| :--- | :--- | :--- |
| `fsync`, `fdatasync`, `sync`, `O_SYNC`, and `fsync` of a directory | The change is on stable storage when the call returns. | Not kept. The change is behind a barrier when the call returns. It is on stable storage before any later output leaves the sandbox. |
| Order between a sync call and a later write | The change of the call is durable first. | Kept on one host device (Sections 5.2 and 5.5). Not kept between two devices, so startup rejects that configuration. |
| Crash consistency of the volume | The journal gives it. | Kept. The barrier keeps the journal order. |
| Atomic `rename` | One journal transaction. | Kept. The transaction does not change. |
| Torn write of a journal block | The CRC-32 of the commit block detects it, and replay does not apply that transaction. | Kept. A torn page of file data is the business of the guest program, as today. |
| Error of a host flush | The sync call returns `EIO`. | Not kept for the call that already returned. Every later sync call returns `EIO`, the gate releases no further output, and the sandbox stops. |
| State after a power failure | Holds every change that a sync call returned for. | Can lack the last such changes. No outside observer saw an output that depends on them. |

A guest program that reads the result of `fsync` as proof of stable storage is wrong until the flush ends. This is safe only because a power failure removes the guest too, and the gate covers every observer that survives.

### 6.2 Database Workloads

The design keeps the durability that a database client sees. With every gate of Phases 2 and 3 in place, the client gets its commit reply only after the host flush. The design also keeps the order between the log and the data on one host device.

| Statement | Evidence | Missing |
| :--- | :--- | :--- |
| The volume is consistent after a power failure. | The crash audit cuts a deferred volume inside every span between two barriers, with torn sectors. | A power failure on real hardware. |
| A log record persists before the change that it describes. | A test on the same model, and the manual text of the barrier. The crash recovery tests run each engine with two volumes, and they show the need of the barrier only for SQLite (Section 7.4). | A power failure on real hardware. |
| A failed flush stops all output. | Unit tests of the volume and of the gate. | A test with a real sandbox (Phase 2 exit criterion). |
| A database recovers every commit that a client saw. | The crash recovery tests with PostgreSQL, InnoDB, and SQLite on a model of the power loss (Section 7.4). | A power failure on real hardware, and a client on a published port. |

The Phase 3 tests pass on a model of the power loss, and no test cuts the power of real hardware. Until such a test exists, the project does not recommend the option for a database whose data must survive a power failure. Build caches, package managers, and CI jobs are the first targets, because a lost change there costs a repeat of the work. Replication and backup of a database are not examined.

---

## 7. Risks and Phased Exit Criteria

| Risk | Mitigation |
| :--- | :--- |
| One missed output channel breaks the guarantee | The channel table is part of the review. A test delays the flush and verifies each channel emits no early output. |
| `hostfs` has no single point | Phase 3 uses the wait form in each call of `hostfs` that changes the host directory. A test runs each such call while the gate holds, and it compares the host directory before and after. A new call without the wait is the remaining risk. Section 7.4 names the limits. |
| Latency of interactive output | Output waits only while a promise is pending. The bound is two flushes. |
| Gain on real workloads is smaller than on Box64 | Phase 3 measures it before any default changes. |
| The host barrier does not give the order that its manual page states | No test cuts the power of real hardware. The decision of Phase 3 names this limit. |

### 7.1 Phase 0: Measurements

Done. Section 2.1 holds the results.

### 7.2 Phase 1: Group Commit

The first plan for this phase was an explicit group commit. The probe in Section 5.1 shows that the snapshot already gives one.

Scope: a test that pins this behavior, and a fix for the data flag of a write that races with a flush. The numbers `promised` and `durable` move to Phase 2, because they have no use while `fsync` waits for the flush.

**Exit criterion:** The crash audit tests pass. A test with 16 concurrent `fsync` calls shows 2 host flushes.

Done. `TestConcurrentFsyncCallsShareHostFlushes` holds the first host flush until 15 more files are dirty, and it then counts 2 host flushes. `TestDataFlagSurvivesAFlushThatRacesWithTheWrite` and `TestSyncAfterAFailedHostFlushFlushesAgain` cover the flag fixes. The tests are in `pkg/sentry/fsimpl/ext4lite`.

This phase is useful alone. It stays even when Phases 2 and 3 stop.

### 7.3 Phase 2: Output Gate, Opt-In

Scope: `promised` and `durable` for each volume, and a flusher that a promise wakes. A volume option that lets `fsync` return at `promised`. Gates for the three `eth0` link types, stdio, control v2, the exit status, and `rpcfs`. Startup rejects the option together with shared memory, GPU, or an ungated channel in the configuration. Shared memory and GPU come from extensions, and the check rejects every extension. Startup also rejects volumes on more than one host device (Section 5.5).

**Exit criterion:** For each gated channel, a test delays the host flush and observes the output on the host only after the flush. A test with a failing flush observes no output and a stopped sandbox.

Progress: the commit engine is done (`VolumeOptions.Durability` and `durability.go` in `pkg/sentry/fsimpl/ext4lite`). The crash audit tests pass on a volume that defers every host flush.

The gate itself is done (`pkg/outputgate`): `Gate` is the domain, `Source` takes the events of a volume, `Ticket` and `Wait` give the wait form, and `Queue` gives the hold form.

A sandbox uses the option through `Mount.ExternalSync` (`sync=external` in `--mount`). The code is in `pkg/gvx/external_sync.go`.

| Part | State |
| :--- | :--- |
| stdio, with TTY echo in the same queue | Done, hold form. A test with a real guest covers it. |
| Exit status and the end of `Run` | Done, wait form. The same test covers it. |
| A lost change | Done. The guest gets `SIGKILL`, held output is dropped, and `Run` returns `ErrDurabilityLost` with exit status 74. |
| Device rule of Section 5.5 | Done at startup and at restore. |
| A canceled run | Done. The gate drops the held output, a guest write that waits for space returns, and `Run` returns the cancel. No output leaves after `Run` returned. |
| A sandbox that its owner closes while the guest runs | Done. `Run` returns an error in place of the exit status, because the volumes flush only in `Close`. |
| `eth0` link types (NAT, WireGuard, packet link) | Done, hold form (`pkg/netbackend/egress_gate.go`). The gate holds 4 MiB of packet data and then drops, as a full transmit queue does. The exit status waits until every promise is durable and the gate is empty. A test with a real guest covers the NAT link, also after a restore, and a test of each link type covers the stack without a guest. |
| Control v2 | Done, wait form (`ServerConfig.SendGate`). Every frame that the server sends after the handshake waits for the promises of that moment, and so does the response of a legacy checkpoint request. The writer of the frame is a goroutine of the server, so the guest task continues until its pipe is full. After a lost change the server sends no frame, and the next frame that reaches the gate ends the connection. `Close` closes the gate before the server, so it does not wait for a flush. It does not offer the methods that add, remount, or remove a mount, because they change the mounts that the startup rules examined. A test with a real guest covers a response and the output of a started process. |
| `rpcfs` | Done, wait form (`gateRPCFSClient`). The sandbox wraps each client that it gives to `rpcfs`: the client of `mount.serve` and the client of `Config.ServeMounts` at a restore. Every request waits for the promises of that moment, also a read, because it names a path of the guest to the peer. The guest task blocks in the call, and a signal ends the wait. A request that a signal ended does not leave later. After a lost change a request fails with `EIO`. A watch request has a limit of five seconds in `rpcfs`, so a flush that takes longer leaves the guest without change events for that path. A served host directory keeps its metadata file `.gvx_meta` with a delay. That write follows requests that passed the gate, so it depends on no later promise. A test with a real guest covers a served mount, and a second test covers a mount that a restore serves from a host directory. |
| Phase 3 channels | Startup rejects the option with extensions, and with a mount attachment to the running sandbox. Section 7.4 has the state of the other channels. |

The tests delay a flush with a second source of the gate, not with a slow host file. No test fills the queue of a real guest and then cancels the run. A test of the writer alone covers that wait.

`Sandbox.Stack` returns nil for a sandbox with the option. A connection that an embedder opens into the guest through the stack does not cross `eth0`, so it has no gate.

The debug log of the Sentry (`Config.DebugLog`, `GVX_DEBUG_LOG`) and the system call trace (`GVX_STRACE`) are not behind the gate. They are tools of the operator. Do not send them to an observer that acts on them. The control method `debug.log_level` changes the level of the debug log, and it stays available.

### 7.4 Phase 3: Remaining Channels and Evaluation

Scope: published ports, unix forwards, `net.dial`, `--auto-publish`, and `hostfs`. Measurements with `pgbench`, SQLite, `apt-get install`, `pip install`, and a nested Docker build.

| Part | State |
| :--- | :--- |
| Published ports, TCP and `unix:` (`-p`, `-P`, and the control method `port.add`) | Done. The relay writes to the host side through `outputgate.NewConn`. A write, the end of the write side, and the close each wait for the promises of that moment. The close waits because it can report that the guest closed, or that the guest does not listen. A test with a real guest covers a static TCP port and a TCP port of `port.add`. The two `unix:` forms have tests of the forwarder only, with a guest stack and without a guest kernel. |
| Published ports, UDP | Done. A reply of the guest waits in the relay of its session. A test with a real guest covers it. |
| `--auto-publish` | Done. The forwarder reads the listeners of the guest and then waits, before it opens or closes a listener on the host. A poll that changes no listener does not wait. A test with a real guest covers it. |
| Boot unix forwards (`Config.UnixForwards`) | Done. The connection to the host socket waits, and the relay then uses `outputgate.NewConn`. A test with a real guest covers both. |
| `net.unix_forward`, `net.unix_accept`, `net.dial` | No work. These methods send only frames of the control connection, and every frame waits at the gate of Phase 2. The sandbox offers the two unix methods again. |
| `hostfs` (a writable workspace, a writable bind mount, and a volume with the `hostfs` driver) | Done, wait form (`hostfs.OpenOptions.ChangeGate`). The text below the table has the rules. A test with a real guest covers the three kinds of mount. |
| Crash recovery tests | Done. The text below the table has the model, the result, and the limits. |
| Measurements and the decision | Done. The text below the table has the results and the decision. |

The relay of a port is not a task of the guest, so the wait is in the relay. The relay reads no further output of the guest while it waits. The socket buffer of the guest then fills, and the guest blocks in its write, or the stack drops a datagram. The held output of one connection therefore has the bound of one relay buffer and one socket buffer. For the guest this is the hold form.

A gate does not cover the direction from the host to the guest. The host peer can see how fast the guest reads, as a change of its send window. This is a timing signal without data, and it has no gate.

After a lost change the relay sends no held byte, and it closes the host connection. The peer sees the end of the connection, as it does after a power failure.

A relay holds the bytes that it read, and the gate does not see them. A guest can therefore end while a relay holds its last bytes. The sandbox waits for the relays after the first process of the guest ended, and before it closes the forwards. Each socket of the guest closes then, and each relay ends its output with that. The wait has a limit of 5 seconds, because a peer that does not read keeps its relay. After the limit the sandbox drops the bytes. The wait covers a UDP reply only after its relay read it.

A host process can read a `hostfs` directory at once, so each change of the guest there is an output. `hostfs` has four kinds of change, and each has its rule.

| Change | Rule |
| :--- | :--- |
| A call that changes a name or an attribute: create, `O_TRUNC`, `O_TMPFILE`, `mkdir`, `mknod`, `symlink`, `link`, `rename`, `unlink`, `rmdir`, `truncate`, `chmod`, `chown`, `utimens`, `fallocate`, and the extended attributes | The call waits before it takes a lock of `hostfs`. A signal ends the wait, and the call then changed nothing. |
| The data of `write` and `pwrite` | The call copies at most 256 KiB from the memory of the guest, waits, and then writes the copy. A second thread of the guest cannot change bytes that wait. A write of more than 256 KiB is therefore not atomic against another write to the same file. |
| The pages of a writable mapping | The guest stores into them without a call. They are an output when `hostfs` writes them to the host file: at `msync`, `fsync`, `munmap`, a read of the same range, and the end of the file description or the inode. The flush copies at most 1 MiB of pages, waits, and writes the copy. A store during the wait stays in the page for the next flush. |
| The removal of the hidden host file of a file without a name (`O_TMPFILE`) | The removal waits when the inode ends. |

The wait of a mapped page, and of the removal of a hidden file, has no task, so a signal does not end it. The wait of a mapped page is under locks that a page fault of another thread needs. The wait of a hidden file is under the lock of the `hostfs` file system, so the other calls on that mount wait too. Such a wait must not depend on a guest thread, and the volume guarantees that. Between a promise and its durable event, the flusher of a volume waits only for the host flush. It takes no lock that a guest thread holds across a wait. The wait therefore takes at most the rest of the flush that runs and one more flush. The reclaim of freed blocks needs `flushMu`, which a sync call can hold while it waits for a guest call, so a second goroutine does the reclaim (`startDurabilityFlusher`).

The close of the gate does not end a wait of `hostfs` (`Gate.WaitStored`). A held message of a closed sandbox has no reader, but a mapped page is data of the guest. After a normal end and after a canceled run, the page reaches the host file when a host flush covers the promises of its wait. After a lost change no call changes the host directory. A call returns `EIO`, and `hostfs` drops the dirty pages of a mapping.

`.gvx_meta` has no gate of its own. It holds only the results of calls that passed the gate, and `hostfs` writes it up to 250 ms later, also after a lost change.

A checkpoint copies the data of a file without a name into a hidden host file. That copy waits at the gate too.

Limits of the `hostfs` gate:

- The offset of a `write` is the offset of the file description after the wait. A second thread that shares the description can move the offset during the wait. The bytes are then at a place that can depend on a later promise.
- A read of a file range with dirty mapped pages flushes those pages first. That read waits as the flush does.
- The host can set the access time of a host file when the guest reads it. The gate does not hold that.
- A restore removes hidden host files that no restored file uses. That removal has no wait. A restored sandbox has no promise at that point.
- The direction from the host to the guest has no gate. A change of a host process is an input of the guest.
- The tests delay a flush with a second source of the gate. A unit test of `hostfs` covers each call, and the test with a real guest covers create, `O_TRUNC`, `write`, `unlink`, and a mapped page.

Crash recovery tests come before the measurements. PostgreSQL, InnoDB, and SQLite run in a guest while a client records each commit reply that leaves the sandbox. The test cuts the image files at a point of the power loss model and starts the database again. The database must recover, and it must hold every commit that the client recorded. One run keeps the log and the data on one volume, and one run uses two volumes.

`TestE2EExternalSyncCrashRecovery` (`e2e/external_sync_crash_e2e_test.go`) is that test. The guest commits 120 rows and prints a line after each commit. PostgreSQL and SQLite use one transaction for each row, and MariaDB uses one statement with autocommit. The line is an output behind the gate. The test is the client: it reads the standard output of the sandbox.

`internal/hosttrace` records each change, barrier, and flush of the volume files of the run, in one order for all files. A change is a write, a change of the file size, or a hole punch. The test reads the position of this log when it sees a line. For a loss of power at a position, the package builds the file contents that the host can leave. The model has these rules.

- The device got a change for sure when a barrier or a flush of the same file ended after the change returned.
- A finished flush of a file makes durable the changes of that file that returned before the flush started. It also makes durable every change that the device got before the flush started.
- A change that the device got after a finished barrier survives only together with every change that the device got before that barrier. This holds for two files too.
- A hole punch has no order against a barrier. It is durable only after a flush of its own file.
- Every other change that started can survive or not. A write can also survive in parts of 512 bytes.

The test takes six positions in each run. Each position is the moment of a line, which is the earliest moment that must keep its row. For each position it builds nine sets of images.

| Sets | Changes that are not durable |
| :--- | :--- |
| 1 | None survives. |
| 2 | A random part survives, with the order of the barriers. |
| 2 | A random part survives, and writes are torn. |
| 2 | All survive but one, and the changes that need it. |
| 2 | One survives, with the changes that it needs. |

The test starts the database on each set in a new sandbox. The database must start, and it must hold every row whose line the test saw. Each engine also runs a check: `amcheck` of the table and its index for PostgreSQL, `CHECK TABLE ... EXTENDED` for InnoDB, and `PRAGMA integrity_check` for SQLite.

| Engine | One volume | Two volumes |
| :--- | :--- | :--- |
| PostgreSQL 16.6 | The data directory holds the write-ahead log. | The write-ahead log is on the second volume (`initdb --waldir`). |
| MariaDB 11.4 with InnoDB | The data directory holds the redo log. | The redo log is on the second volume (`innodb_log_group_home_dir`). |
| SQLite (Python 3.13) | One database with a write-ahead log. | One transaction changes two database files, one on each volume. The check also compares the two files. |

After the workload, the test makes sure that the record is complete. The contents that the record gives must equal each volume file, and no two writes of one file overlap in time and in bytes. Each volume needs a barrier, and the volume of the log needs one barrier for each commit.

Result on the test host (macOS 26.5 on `arm64`, APFS on the internal drive): the six runs pass, with 324 recoveries. A volume made between 18 and 148 host flushes and between 131 and 1,319 barriers in a run, and no barrier was a flush. With the first flusher of Phase 2, which flushed for each promise, the runs passed too, with between 117 and 1,029 flushes for each volume.

`TestE2EExternalSyncCallsShareHostFlushes` runs with the same variable. A guest makes 400 `fsync` calls and then one output. On the test host, the volume file got 417 barriers and 7 flushes.

Two changes of the code show what the test can find. They are not a part of the repository.

- Without the gate of the standard output (`gatedWriter` passes each write), each of the six runs loses the first row.
- With a volume that issues no barrier, SQLite on one volume does not recover. PostgreSQL and InnoDB on one volume pass their 54 recoveries. The three runs with two volumes stop at the count of the barriers, before a recovery.

The test therefore shows the need of the gate for each engine. It shows the need of the barrier only for SQLite.

Limits of the crash recovery tests:

- The loss of power is a model. It takes the manual page of `fcntl` as the truth. No test cuts the power of real hardware.
- The model takes each host call as one change at one moment. A write that reaches the device in parts between two calls is not a case of the model.
- The client reads the standard output. No test uses a client on a published port.
- The positions are moments of an output. A run has 120 commits and six positions, and nine sets are a sample of the possible states.
- The record has the calls of the volume file. The growth of a file with zero bytes is a size change in the record and a write on the host.
- MariaDB runs with `innodb_flush_method=fsync` and without native asynchronous I/O.
- The sandboxes of the test run without the host lockdown, and all volume files are on the internal drive of the test host.
- The test needs `GVX_E2E_CRASH_RECOVERY=1`, the public registry, and about five minutes. No workflow of the project runs it: the image tests run on Linux and Windows, and the option has an effect on macOS only.

Measurements follow the crash recovery tests. `TestE2EExternalSyncMeasure` (`e2e/external_sync_measure_e2e_test.go`) runs each workload on an `ext4lite` volume, without the option and with it. Each run has a new volume of 8 GiB and a new sandbox. The test reports the median of three rounds, and it makes no assertion about the values.

| Workload | Content |
| :--- | :--- |
| `pgbench` | PostgreSQL 16.6 with its data directory on the volume. Scale 2, one client with 1,500 transactions, then eight clients with 400 transactions each. |
| SQLite | Python 3.13. 2,000 commits with a write-ahead log, and 1,000 commits with a rollback journal, both with `synchronous=full`. |
| `apt-get install` | `git`, `make`, `patch`, and `curl` (53 packages) from packages that are already in the guest. The root volume has no option, so the test copies the root to the volume and installs with `chroot`. |
| `pip install` | `flask`, `requests`, and `numpy` from wheels that are already in the guest, into a directory of the volume. |
| Nested Docker build | A Docker daemon in the guest with `/var/lib/docker` on the volume. A build with five steps, without the build cache. |
| Service with a client outside | A Python service in the guest commits one row to SQLite for each request and then answers. A client on the host uses a published port, with one connection and with eight. |
| Output during `fsync` calls | One thread of the guest calls `fsync` in a loop. A second thread prints a line with its clock every 2 ms. The host measures the delay of each line. |

Result on the test host (Mac Studio with Apple M4 Max, macOS 26.5, `hvf` backend, internal drive), with the flusher of Section 5.2:

| Workload | Metric | Without the option | With the option | Ratio |
| :--- | :--- | ---: | ---: | ---: |
| `pgbench`, one client | Transactions per second | 162 | 686 | 4.2 |
| `pgbench`, eight clients | Transactions per second | 202 | 853 | 4.2 |
| SQLite, write-ahead log | Commits per second | 174 | 694 | 4.0 |
| SQLite, rollback journal | Commits per second | 58 | 249 | 4.3 |
| `apt-get install` | Seconds | 9.69 | 6.03 | 0.62 |
| `pip install` | Seconds | 1.62 | 1.61 | 0.99 |
| Nested Docker build | Seconds | 4.96 | 2.36 | 0.48 |
| Service, one client outside | Commits per second | 152 | 144 | 0.95 |
| Service, eight clients outside | Commits per second | 173 | 159 | 0.92 |
| Output during `fsync` calls | `fsync` calls per second | 205 | 301 | 1.47 |
| Output during `fsync` calls | Median delay of a line | 0.03 ms | 2.36 ms | |
| Output during `fsync` calls | Delay of a line, 99th percentile | 0.18 ms | 6.65 ms | |
| Output during `fsync` calls | Largest delay of a line | 1.80 ms | 15.82 ms | |

The measurements show four facts.

- A workload with many sync calls between two outputs gains. The databases run 4.0 to 4.3 times faster. The package installation takes 38 percent less time, and the image build takes 52 percent less time.
- `pip install` does not change.
- A service that answers a client outside after each commit loses 5 to 8 percent. Each answer needs a host flush, as before, and the sync call adds a barrier before it.
- Every output of the sandbox waits while a promise waits. A line of a thread that writes no file waited 2.4 ms in the median, and up to 21 ms in one round.

The first run of these workloads used the flusher that flushed for each promise. It showed no gain: `pgbench` with one client ran at 169 and 183 transactions per second. Section 5.2 has the cause and the change.

Limits of the measurements:

- One host, one drive, and three rounds. For the database workloads with the option, the rounds differ by up to 41 percent of the median.
- The databases run their client in the guest, so no output leaves the sandbox during the run. This is the best case of the option.
- The root volume has no option. A package installation into the root of a container gets no gain without the copy that the test makes.
- The lag of 100 ms is one value. No measurement compares it with other values.
- The program that measured the time of a barrier during a flush (Section 5.2) is not a part of the repository.
- The test needs `GVX_E2E_EXTERNAL_SYNC_MEASURE=1`, the public registry, and about eight minutes. No workflow of the project runs it.

#### Decision About the Default

The default of a volume does not change. `sync=external` stays an option that the user sets for a volume.

| Reason | Evidence |
| :--- | :--- |
| The option is slower for a service with a client outside. | 5 to 8 percent fewer commits per second. |
| The option delays every output of the sandbox, also of a process that writes no file. | The delay of a line rises from 0.03 ms to 2.4 ms in the median. The process scope of Section 7.5 removes that delay for the standard streams of a process that depends on no sync call. |
| The option changes what a sync call means for the guest. | Section 6.1. After a power failure the volume can lack the last changes that a sync call returned for. An error of a host flush stops the sandbox. |
| The evidence for a power loss is a model. | No test cuts the power of real hardware. The crash recovery tests show the need of the barrier only for SQLite. |
| The option has an effect on one host type. | macOS only. The flush cost of Linux and Windows hosts is not measured. |
| A sandbox with the option has more startup rules. | All volumes with write access must be on one host device (Section 5.5). A sandbox with a shared-memory import, a GPU device, or an extension cannot use the option. |

The stop conditions of Section 7.6 do not hold. Every channel has a gate or a startup rejection. The held output has a bound. The workloads with many sync calls gain more than 1.5 times, except `pip install`, which does not change. No crash recovery test lost a commit.

Use the option for a volume of a build, a package installation, a CI job, or a bulk load of a database. Do not use it for a service whose clients are outside the sandbox and wait for each commit.

The default becomes a new question when these three results exist.

- A crash recovery test with a power cut of real hardware.
- A design that keeps the output of an unrelated process free of the delay on every channel. Section 7.5 has it for the standard streams.
- The option for the root volume.

**Exit criterion:** The crash recovery tests pass. A written decision about the default exists, based on the measurements. Both hold, with the limits that this section names.

### 7.5 Phase 4: Process Scope

Scope: an output waits only for the sync calls that its process depends on. This phase covers the standard output and the standard error of the guest. Every other channel keeps the sandbox scope.

Phase 3 measured the cost of one domain. A line of a thread that writes no file waited 2.4 ms in the median. `xsyncfs` avoids that cost with dependency tracking in the kernel (Section 3). The Sentry is the kernel of the guest, so it can track the same dependencies. The package `pkg/gvx/procdeps` is that tracker.

A sandbox selects the scope with `Config.ExternalSyncScope` (`--external-sync-scope`). The value `sandbox` is the default, and it is the behavior of Phases 2 and 3. The value `process` starts the tracker. A sandbox with a terminal keeps the sandbox scope, and so does a sandbox that starts from a checkpoint.

#### Model

If an output is causally after the sync call that made a promise, the output waits for that promise. The tracker follows that relation with five rules.

- **Start:** The return of a sync call to a process starts a dependency. The process then depends on every promise that waits. The sync calls are `fsync`, `fdatasync`, `sync`, `syncfs`, `msync`, and `sync_file_range`. A write to a descriptor with `O_SYNC` or `O_DSYNC` is a sync call too, and so is `pwritev2` with `RWF_SYNC` or `RWF_DSYNC`.
- **Flow:** A dependency moves with data. A process that reads an object takes the promises of the object. An object that a process changes takes the promises of the process.
- **Time:** Time is not data. A process that sees a slow neighbor learns nothing that a slow synchronous `fsync` does not also explain. The same holds for an event that did not occur yet.
- **No rule:** Some calls have no rule, and their effect is complete at their return. Such a call moves every promise that waits to every process.
- **No view:** Some calls have an effect that the tracker cannot follow. The first such call ends the process scope. The sandbox then uses the sandbox scope until it ends.

The last two rules make the design safe against a gap in the tracker. The tracker has a rule for each system call that it knows, by name. A call that is not in the table ends the process scope, unless the guest kernel answers `ENOSYS`. `io_uring`, AIO, `ptrace`, `mount`, `unshare`, and `setns` are such calls. A test compares the table with the system call tables of the guest kernel. If a later upstream version adds a call, the test fails until the call has a rule.

These actions also end the process scope.

- A `clone` call with a flag outside the common set, for example a new namespace or `CLONE_PARENT`, or with an exit signal other than `SIGCHLD`.
- A process that shares its descriptors or its working directory with another process, and a thread that has its own. `close_range` with `CLOSE_RANGE_UNSHARE` makes such a thread.
- `prctl(PR_SET_PDEATHSIG)`, because the end of the parent then sends a signal without a call.
- A signal for the events of a descriptor: `F_SETOWN`, `F_SETSIG`, `O_ASYNC`, and `FIOASYNC`.
- A mapping of a device.
- A timer that sends a stop signal.
- A lock of `flock`, or an open file description lock, on an open file in a message of a socket. The same holds for an open file that a process mapped before the lock.
- A device in a message of a socket.

A label is the set of promises of one object. The table shows which objects share a label.

| Object | Label |
| :--- | :--- |
| Memory of a process | One for each process. Threads share it. A child of `vfork` shares it until its `execve` call. If the parent has a shared anonymous mapping, a child of `fork` shares it too. |
| File of an `ext4lite` volume, of a `tmpfs` mount, or of the device directory | One for each file system. |
| File of the root file system, of a host directory, or of an `rpcfs` mount | One label for all of them, because two mounts can show the same file. |
| Pipe | One for each pipe. |
| `eventfd`, `timerfd`, `signalfd`, `epoll` | One for each open file. An `epoll` instance also gives the labels of each object that it watched. |
| Socket | One for each socket, and one that all sockets share. |
| System V shared memory, and a futex that two processes can share | One label for all of them. |
| `pidfd` | The memory of its process. |
| Standard streams of the sandbox | A write is an output. A read is an input from the host. One label for each stream holds the modes that `fcntl` sets. |
| `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` | None, because these devices keep no data. A file lock on one of them is a call without a rule. |
| File of `proc`, `sysfs`, a cgroup, or a file system that is not in this table. An `inotify` instance. | None. A read takes every promise. A change is a call without a rule. |
| Each other device, for example a terminal of the guest | None. Each call on it is a call without a rule. |

These rules cover the relations between processes.

- The end of a process gives its promises to each process that can read the end with `wait4`. These are the parent, each ancestor, and the first process of the PID namespace, because Linux gives an orphan to one of them.
- A signal gives the promises of the sender to the target. A stop signal or `SIGCONT` also gives them to the parents of the target. A failed `kill` call gives every promise to the sender, because the target is gone. A signal to a group is a call without a rule.
- The end of a process gives its promises to each pipe, socket, and event object that it has open. A reader of a pipe sees the end of the data then. An `execve` call does the same for each descriptor with the close-on-exec flag, and a `close` call does it for one descriptor.
- A lock of a process goes away at the close of any descriptor of the file. After a process took a lock, each of its close calls therefore changes the file.
- A lock of `flock` belongs to the open file, and it goes away with the last descriptor of that open file in any process. The tracker marks the open file. Each close of a marked open file changes the file. A mapping also holds the open file. A process that maps a marked open file therefore gives its promises to the file for as long as its memory lives.
- The guest kernel releases each lock of a process at its `execve` call. After a process took a lock, the rule of `execve` therefore covers each of its descriptors.
- A descriptor in a message of a socket (`SCM_RIGHTS`) stays open until a process receives it, or until the socket goes away. From the send call, the object of such a descriptor takes the promises of the label that all sockets share.
- If a process has a shared mapping, each of its futex calls without `FUTEX_PRIVATE_FLAG` reads and changes the label of shared memory. The end of each of its threads gives the promises of the process to that label. The kernel then wakes the waiters of the locks that the thread held.
- The end of a session leader, or of the first process of a PID namespace, gives its promises to every process. So does the end of each process after any process sent a stop signal.
- A mapping of a file gives the promises of the file to the memory at each moment, without a call. If the process can store to a shared mapping, the mapping also gives the promises of the memory to the file.
- A `setpgid` call for another process gives the promises of the caller to that process.

A system call names a path, and the path can cross a mount point or follow a symbolic link. The path resolution of the Sentry therefore reports each file system that it leaves and each one where it ends (`vfs.PathObserver`). A lookup reads their labels. A call that changes a name also changes the last one. A path can be empty. The call then works on the object of its directory descriptor, and the tracker reads or changes the label of that object. The attributes of a device and of a pipe with a name are in a file system. A call that reads or changes them through a descriptor also uses the label of that file system.

A call takes time. A second thread of a writer can return from `fsync` while the write call of the first thread still runs. The tracker therefore links the memory of the caller and the object for the time of the call, in both directions. A reader takes the promises of an object and of each process that changes the object at that moment. A second thread of a reader takes the promises of the data that the read call already copied.

A write of data can copy from the memory a long time after its start. The tracker therefore follows each write of data, also while no promise waits.

The handler of `execve` only starts the work. After its return, the kernel reads the program, ends the other threads, closes descriptors, and replaces the memory. The tracker therefore keeps the call open until the next call of the task, or until its end. During that time the path observer records the files of the program. Each object that the call closes has the memory of the caller as a source. If the task has a new memory at the end, the call worked. The process then gets a new record that maps the files that the call read. The old record takes them too, because a parent of `vfork` still uses it.

#### Order of the Output

Several processes share one stream. In each pass, the queue of the stream reads the durable promises once. It then releases each output whose promises are durable at that moment, in the order of arrival. An earlier output of another process can still wait then. The order of one process stays, because the promises of a process only grow. A link that lasts for one call can end, so each process also keeps the promises of its own outputs. An output that depends on an earlier output of another process has the promises of that output, so it does not pass it.

An observer therefore sees an order that a run with a slow synchronous `fsync` also produces.

#### Cost

The handlers of the system call tables get a wrapper at the start of the process. A sandbox without the tracker pays one atomic load for each call. A sandbox with the tracker pays more. While no promise waits, the tracker records structure: new processes, `execve`, mappings, `epoll` registrations, and file locks. In that state it also follows each write of data, and each call that can give data to the memory before its end: `recvmmsg`, and a receive call with `MSG_WAITALL`. It follows each `ioctl` call, because a terminal of the guest can stop its caller. It follows every other call only while a promise waits.

`BenchmarkCallOnAnObject` measures the work of the tracker for one call that reads and changes an object. On the test host it is 0.23 µs while no promise waits, and 0.32 µs while one waits. The lookup of the task and of the open file is not in these numbers.

#### Limits

- Only the standard output and the standard error use the promises of a process. The network, the control socket, `rpcfs`, the port forwards, and a host directory keep the sandbox scope.
- A file system has one label. If a process writes to the root file system after its sync call, each reader of the root file system depends on that call.
- All sockets share one label, so two processes that use sockets depend on each other.
- A read of data moves a file position that two processes can share. Such a read therefore also gives the promises of the reader to the object. `pread64`, `fstat`, and the other calls that only read do not.
- The threads of a process share one memory. If one thread calls `fsync`, the output of each thread waits.
- The parents of a process take its promises at its end. A shell or an init process that prints therefore waits for its children.
- While a call without a rule runs, every output of the sandbox waits for every promise.
- A call that began while no promise waited records no path. If a promise waits at its end, a call with a path takes every promise.
- For the other threads of its process, a call is one step. The tracker reads a descriptor and the arguments in memory before the handler reads them. If a thread changes a descriptor or an argument during a call of another thread, the two can differ. A thread can also read the buffer of a call that still runs, and so can a process that maps the same file shared. All of these are outside the rules.
- A process that locks a file with `flock` and then maps it gives its promises to each reader of that file system. `bbolt` works that way.
- A call that changes a name gives the promises of its caller to the readers of each file system on its path. The link lasts for the time that the path spends there. A path from the root therefore reaches the readers of the root file system for a moment.
- The free space of a file system is not data in the model. The last close of a deleted file changes it without a rule.
- While a promise waits, each new output starts a pass over the outputs that the queue of the stream holds. A process that writes many small outputs then costs processor time until the promise is durable.
- A sandbox that mounts a file system, creates a namespace, or uses `io_uring` or AIO falls back to the sandbox scope. A container engine in the guest does all of these.
- The table of rules is written by hand. The test finds a new system call. A new flag of a known call needs a review.
- The tracker does not follow a timing channel.

#### Review

A reviewer agent, not the author, read the first version of the tracker and of the queue. The table lists the findings and the change for each one.

| Finding | Change |
| :--- | :--- |
| The queue tested each output at a different time, so a later output of one process left before an earlier one. | A pass reads the durable promises once. `TestQueueKeepsTheOrderOfOnePartUnderLoad` fails without the change. |
| A failure that wrapped a canceled context made the queue spin. The removal of an output cost a copy of the queue. | A pass tests its own context, and it removes its outputs in one step. |
| `io_submit`, `io_uring`, and the new mount calls had an effect after their return, or no rule at all. | The rule "No view" ends the process scope at such a call. |
| A `clone` call ignored its flags. A signal at the end of a parent was lost over `execve`. A signal for the events of a descriptor had a rule for one process only. | Each of these actions ends the process scope. |
| A call with an empty path read nothing from its directory descriptor, and a change through it left no label. | The call reads or changes the object of the descriptor. |
| A mapped file reached the memory only before the next call. The end of a process and a call of another thread read an old state. | A mapped file feeds the memory at each moment. The same link holds for the time of each call. |
| `execve` closed descriptors without a rule. | The rule for the end of a process also runs for the descriptors with the close-on-exec flag. |
| A process that the host started had no parent in the model, so its orphans reached no one. | The end of a process gives its promises to each ancestor and to the first process of the PID namespace. |
| `EPOLL_CTL_DEL` removed an object that a second descriptor still registered. | An `epoll` instance keeps each object until the file closes. |
| A file lock on a device without data moved information without a label. `setpgid` for another process had no rule for the target. | A lock on such a device is a call without a rule. `setpgid` gives the promises of the caller to the target. |
| If a process replaced its memory at the same time, a promise for the process was lost. Two threads added a promise in an order that left a shared mapping without it. | A sender retries until the current memory has the promise. A shared mapping reads the memory of its writers at each moment. |
| The rule for the end of a process read files under the lock of the descriptor table. | It collects the files under the lock and reads them after. |
| The tracker read the `O_SYNC` flag of a descriptor after the call. | It reads the flag before the call, and it follows each write of data. |
| Each call paid a map insert and a map delete. `epoll_ctl` read the whole list of an instance. | Each task has one record that the tracker reuses. An instance keeps its objects in a map. |
| Two tests passed also before the guest wrote the lines that they looked for. One test did not tell the rule for the end of a process from a hold of every output. | The tests wait until the gate holds the outputs. The second test makes sure that an unrelated process still prints. |

The review also named costs that stay: the labels that file systems and sockets share, the hold during a call without a rule, and the read that moves a file position. The limits above list them.

A second review read the version with these changes, and a third one read the changes for its findings. Both were reviews by a reviewer agent, not the author.

| Finding | Change |
| :--- | :--- |
| The handler of `execve` returns before the kernel reads the program, closes descriptors, and replaces the memory. The rule ran too early. A failed call still replaced the record of the process. | The call stays open until the next call of the task. `TestExternalSyncProcessScopeFollowsTheFilesOfANewProgram` fails without the change. |
| A lock of `flock` ended at the last close of its open file, in a process that took no lock. | The tracker marks the open file. `TestExternalSyncProcessScopeFollowsALockThatEndsWithItsOpenFile` fails without the change. |
| A mapping, a message of a socket, and a thread with its own descriptor table each held an open file outside the rules. | A descriptor in a message takes the label of the sockets. A mapping of a locked open file gives the promises of the memory to the file. The other cases end the process scope. |
| A receive call with `MSG_WAITALL` copies a part of its data and then waits. It had no rule during that time when it began while no promise waited. | The tracker always follows such a call. |
| The tracker reads descriptors and arguments apart from the handler. | No change. The limits name it. The reviews found no case without a second thread of the same process. |
| A futex in a shared mapping that the caller cannot write had no rule. | A futex call that two processes can share uses the label of shared memory. |
| The promises of a process were smaller after a link of one call ended. The queue then released two outputs of the process in the wrong order. | Each process keeps the promises of its own outputs. |
| After `clone` and `execve`, two processes had one working directory. | Such a `clone` call ends the process scope. |
| The attributes of a device and of a pipe with a name had no label. | They use the label of their file system. The device directory has a label. |
| A timer and an exit signal stopped a process without a `kill` call. | Both end the process scope. A call on a terminal of the guest is a call without a rule. |
| The guest kernel releases the locks of a process at `execve`. | The rule of `execve` covers each descriptor of a process that took a lock. |
| The first fix marked the open file for each kind of lock. SQLite and LMDB then ended the process scope. A read of an `inotify` instance counted as a call on a device. | Only `flock` and the open file description locks mark the open file. An object without a file type is not a device. |
| After a process took any lock, its end held every output of the sandbox, because it closed the standard streams. | Only a lock on an object without a label has that effect. |
| One new test also passed without its fix, because the runtime of the new program reads kernel state. | The test reads the line of the starter, which shares its memory with the child until the call. |

#### Measurements

`TestE2EExternalSyncMeasure` has two workloads for this phase. One process writes a small file and calls `fsync` in a loop. A second process prints a line with a time stamp every few milliseconds, and it shares no data with the first one. The test measures the delay of each line at the host. The table has the medians of three rounds on the test host of Section 7.4.

| Scope | Metric | Without the option | With the option |
| :--- | :--- | ---: | ---: |
| `sandbox` | Median delay of a line | 0.03 ms | 2.31 ms |
| `sandbox` | Delay of a line, 99th percentile | 0.13 ms | 8.22 ms |
| `sandbox` | Longest delay of a line | 1.18 ms | 13.37 ms |
| `sandbox` | `fsync` calls per second | 206 | 288 |
| `process` | Median delay of a line | 0.03 ms | 0.01 ms |
| `process` | Delay of a line, 99th percentile | 0.18 ms | 0.03 ms |
| `process` | Longest delay of a line | 1.99 ms | 0.26 ms |
| `process` | `fsync` calls per second | 201 | 3702 |

In the process scope the lines of the second process do not wait. No output depends on the sync calls of the first process there, so no output asks the volume for a flush. The first process then runs at the speed of the journal commit: the three rounds gave 3702, 3747, and 2247 calls per second.

- The workload is the best case. Two processes that share a pipe, a socket, or a changed file depend on each other.
- No measurement gives the cost of the tracker for a whole workload.
- One host, one drive, and three rounds.

#### Tests

| Test | Result |
| :--- | :--- |
| `TestExternalSyncProcessScopeHoldsOnlyTheDependentOutput` | Six guest processes run while a promise waits. The line of the process that called `fsync` stays in the sandbox. So do the lines of the processes that got its data through a pipe, a signal, and a file. The lines of a process that took nothing leave. |
| `TestExternalSyncProcessScopeFollowsTheEndOfAProcess` | The process ends after its sync call. The line of the reader that saw the end of the pipe stays in the sandbox, and an unrelated process still prints. |
| `TestExternalSyncProcessScopeFollowsTheDescriptorsThatExecveCloses` | The process replaces its program, which closes its end of the pipe. The line of the reader stays in the sandbox. |
| `TestExternalSyncProcessScopeFollowsTheFilesOfANewProgram` | The process gives a program a name on the volume. A second process runs the program by that name. Its line and the line of the program stay in the sandbox. |
| `TestExternalSyncProcessScopeFollowsALockThatEndsWithItsOpenFile` | The process closes the last descriptor of a file that another process locked. The line of the process that then gets the lock stays in the sandbox. |
| `TestExternalSyncProcessScopeHoldsEveryOutputAfterACallWithoutARule` | The process calls `setpriority`, which has no rule. Every output of the sandbox waits for the promises of that moment. |
| `TestExternalSyncProcessScopeEndsAfterACallThatTheTrackerCannotFollow` | The process calls `unshare`, which is not in the table. The sandbox then holds every output for a promise that no process took. |
| `TestExternalSyncProcessScopeKeepsTwoSandboxesApart` | Two guests run in one process. A call that ends the process scope of one guest leaves the tracker of the other one in place. |
| `TestExternalSyncSandboxScopeHoldsEveryOutput` | The same guest in the sandbox scope. The line of the process that took nothing also waits. |
| `TestQueueKeepsTheOrderOfOnePartUnderLoad` and the other queue tests of `pkg/outputgate` | An output without a promise leaves while an earlier output waits. The order of one process stays while its promises become durable during a pass. |
| Unit tests of `pkg/gvx/procdeps` | Calls that still run, mappings, `fork`, the end of an `execve` call, and the marks of an open file. The order of two outputs, and the `epoll` set. One test compares the table of rules with the system call tables of the guest kernel. |

A mutation run removed or broke one rule at a time, 28 rules in total. The tests failed for each of them. The rules for a futex, a timer, a message with descriptors, and the attributes of a device have no test with a real guest.

**Exit criterion:** While a promise of another process waits, the process scope releases the standard output of a process that depends on no sync call. The tests for each rule pass, and a missing rule falls back to the sandbox scope. A review by a person or agent other than the author exists. All three hold for the standard output and the standard error, with the limits that this section names. The sandbox scope stays the default.

### 7.6 Stop Conditions

Stop the work and keep only Phase 1 when one of these holds.

- A channel has no gate, and the configuration cannot exclude it.
- The memory of held output has no bound.
- The fsync-heavy workloads of Phase 3 gain less than 1.5 times.
- A crash recovery test of Phase 3 loses a commit that a client saw, and no fix exists.

---

## 8. Open Questions and Alternatives

- **One domain or per-process tracking:** One domain is simple. A sandbox with an unrelated chatty process pays extra latency for it. Phase 3 measured a median delay of 2.4 ms for each line of such a process (Section 7.4). Phase 4 tracks each process for the standard streams (Section 7.5). The other channels, and a finer label than one for each file system, are open.
- **Default:** Every channel has a gate now. The decision of Phase 3 keeps the option opt-in, and Section 7.4 names what a new decision needs.
- **Volumes on two host devices:** A gate on the writes to the other device can replace the startup rejection. It is not planned.
- **Linux and Windows hosts:** The flush cost there is not measured, so the gain is unknown.
- **Weaker opt-in mode:** Using `F_BARRIERFSYNC` for every flush speeds up Box64 loops by 2.8 to 3.4 times with a small change. It drops the guarantee for outside observers after a power failure. It is an alternative for scratch data, not a part of this proposal.
- **Ephemeral volumes:** An `ephemeral` volume does not outlive its sandbox. It probably needs no host flush at all. This is not verified against the checkpoint and migration paths.
- **`relatime`:** `ext4lite` sets the access time on every read. A `relatime` default reduces dirty inodes for most workloads, but not for Box64, which changes the directory before each read.

Source for Section 3: E. B. Nightingale, K. Veeraraghavan, P. M. Chen, and J. Flinn, "Rethink the Sync", 7th USENIX Symposium on Operating Systems Design and Implementation (OSDI), 2006.
