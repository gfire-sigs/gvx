# Research Proposal: External Synchrony for `ext4lite` Volumes

A guest `fsync` on an `ext4lite` volume returns before the host flush finishes. The sandbox holds every output that an outside observer can see until that flush is done. An observer outside the sandbox therefore sees the same durability as today.

This document conforms to the format of `docs/moonshots.md` in the `gvx` repository. Phase 1 is done. Phase 2 has its commit engine in `ext4lite`, its gate in `pkg/outputgate`, the gates for stdio and the exit status in `pkg/gvx`, the gate of `eth0` in `pkg/netbackend`, the gate of the control protocol in `pkg/gvx/control`, and the gate of `rpcfs` in `pkg/gvx`. Phase 2 now has every gate of its scope. Phase 3 has the gates of published ports, of unix forwards, and of `hostfs`, its crash recovery tests, its measurements, and the decision about the default: the option stays opt-in (Section 7.4).

| Field | Value |
| :--- | :--- |
| **Status** | Phases 0 and 1 done on `darwin/arm64`. Phase 2 has every gate of its scope there, and its tests meet the exit criterion with the limit that Section 7.3 names. Phase 3 done there: the crash recovery tests pass on a model of the power loss, and the default does not change. |
| **Isolation Tier** | Tier 1: `pkg/sentry/fsimpl/ext4lite`, `pkg/netbackend`, `pkg/gvx`. No Tier 3 patch is planned. |
| **Target Hosts** | `darwin/arm64` first, because `fcntl(F_FULLFSYNC)` costs 4 to 5 ms there. Other hosts are not measured. |
| **Companion Specifications** | `docs/components/ext4lite.md` (2.3), `docs/components/netbackend.md`, `docs/control-protocol.md`, `docs/components/sandbox.md` |

Each phase starts only after the phase before it meets its exit criterion.

| Phase | Scope | Status |
| :--- | :--- | :--- |
| Phase 0 | Measure the cost of the host flush and the upper bound of the gain | Done |
| Phase 1 | A test for the group commit that `ext4lite` already has, and a fix for a flag race | Done |
| Phase 2 | Durability epochs and the output gate for the channels with one choke point, behind an opt-in volume option | Every gate of the scope exists |
| Phase 3 | Remaining channels, evaluation on real workloads, and the decision about the default | Done. The option stays opt-in. |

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

`xsyncfs` tracks dependencies for each process, which needs changes across the kernel. This proposal uses one dependency domain for the whole sandbox. The Sentry owns every exit of the sandbox, so the coarse domain needs no tracking inside the guest kernel.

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

The sandbox is one dependency domain. Each output records the `promised` value of every volume at the moment the guest emits it. The gate releases the output when `durable` reaches that value on every volume.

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
| The option delays every output of the sandbox, also of a process that writes no file. | The delay of a line rises from 0.03 ms to 2.4 ms in the median. Per-process tracking is not a part of this design (Section 8). |
| The option changes what a sync call means for the guest. | Section 6.1. After a power failure the volume can lack the last changes that a sync call returned for. An error of a host flush stops the sandbox. |
| The evidence for a power loss is a model. | No test cuts the power of real hardware. The crash recovery tests show the need of the barrier only for SQLite. |
| The option has an effect on one host type. | macOS only. The flush cost of Linux and Windows hosts is not measured. |
| A sandbox with the option has more startup rules. | All volumes with write access must be on one host device (Section 5.5). A sandbox with a shared-memory import, a GPU device, or an extension cannot use the option. |

The stop conditions of Section 7.5 do not hold. Every channel has a gate or a startup rejection. The held output has a bound. The workloads with many sync calls gain more than 1.5 times, except `pip install`, which does not change. No crash recovery test lost a commit.

Use the option for a volume of a build, a package installation, a CI job, or a bulk load of a database. Do not use it for a service whose clients are outside the sandbox and wait for each commit.

The default becomes a new question when these three results exist.

- A crash recovery test with a power cut of real hardware.
- A design that keeps the output of an unrelated process free of the delay.
- The option for the root volume.

**Exit criterion:** The crash recovery tests pass. A written decision about the default exists, based on the measurements. Both hold, with the limits that this section names.

### 7.5 Stop Conditions

Stop the work and keep only Phase 1 when one of these holds.

- A channel has no gate, and the configuration cannot exclude it.
- The memory of held output has no bound.
- The fsync-heavy workloads of Phase 3 gain less than 1.5 times.
- A crash recovery test of Phase 3 loses a commit that a client saw, and no fix exists.

---

## 8. Open Questions and Alternatives

- **One domain or per-process tracking:** One domain is simple. A sandbox with an unrelated chatty process pays extra latency for it. Phase 3 measured a median delay of 2.4 ms for each line of such a process (Section 7.4).
- **Default:** Every channel has a gate now. The decision of Phase 3 keeps the option opt-in, and Section 7.4 names what a new decision needs.
- **Volumes on two host devices:** A gate on the writes to the other device can replace the startup rejection. It is not planned.
- **Linux and Windows hosts:** The flush cost there is not measured, so the gain is unknown.
- **Weaker opt-in mode:** Using `F_BARRIERFSYNC` for every flush speeds up Box64 loops by 2.8 to 3.4 times with a small change. It drops the guarantee for outside observers after a power failure. It is an alternative for scratch data, not a part of this proposal.
- **Ephemeral volumes:** An `ephemeral` volume does not outlive its sandbox. It probably needs no host flush at all. This is not verified against the checkpoint and migration paths.
- **`relatime`:** `ext4lite` sets the access time on every read. A `relatime` default reduces dirty inodes for most workloads, but not for Box64, which changes the directory before each read.

Source for Section 3: E. B. Nightingale, K. Veeraraghavan, P. M. Chen, and J. Flinn, "Rethink the Sync", 7th USENIX Symposium on Operating Systems Design and Implementation (OSDI), 2006.
