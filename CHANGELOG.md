# Changelog

This file records the observable changes of each `gvx` release. The release workflow `.github/workflows/release.yml` publishes the section of a tag as its release notes. A tag with a hyphen, such as `v0.1.0-rc.1`, publishes a pre-release.

## [Unreleased]

This release boots an unmodified Android 16 image to `sys.boot_completed=1` with `-android-devices` on Windows (WHPX). The measurements of 2026-12-21 used the image `redroid/redroid:16.0.0_64only-latest` with the digest `sha256:7b1e389bd15f37af3bcd06138f5b2ffa7cfba4332bd5ef54c53e99c2f160a15b`. Without a volume, the boot took 119 s, 73 s, and 64 s. With a new `/data` volume, the first boot took 64 s, and the second boot with that volume took 27 s. See `docs/android-guest.md` for the results and the limits.

### Features

- On Windows, an idle sandbox uses much less processor time: about 0.04 instead of 0.6 of one core for a guest that only sleeps. The thread sweeper of the host lockdown visits new threads each 2 ms and all threads each 20 ms. Before, it visited all threads each 2 ms, often with a snapshot of all threads of the host. A new thread before the last visited thread now gets its restricted token after up to about 20 ms, and so does a new thread that dropped its token. Each failed attach adds up to about 20 ms. Each of these times was 2 ms before.
- On Windows, each thread that starts while the host lockdown runs now gets the restricted token if `Apply` can open it. The broker threads and the sweeper thread are exceptions. Before, a thread that started in the last steps of the lockdown kept the primary token.
- **Android guest binder and ashmem devices (`pkg/sentry/devices/binder`, `pkg/sentry/fsimpl/binderfs`, `pkg/sentry/devices/ashmem`, `pkg/rungvx`, `pkg/gvx`)**: Adds the binder driver for Android guests, with the `binderfs` devices `binder`, `hwbinder`, and `vndbinder`, and `/dev/ashmem`. The `GET_PIN_STATUS` call of `/dev/ashmem` returns "pinned" for a valid range.
  - The binder core passes 60 probe cases. Its 184 compared lines match a Linux 7.0.0-44 reference trace on WHPX and systrap.
  - The unmodified `servicemanager` and `service` programs of `redroid/redroid:16.0.0_64only-latest` run over binder (`TestE2EGateAndroidServiceManager`, with `GVX_E2E_ANDROID=1`).
  - Known differences from Linux remain, such as the lack of priority inheritance. See `docs/android-guest.md` for the list.
- **Built-in Android extension (`pkg/gvx/android_extension.go`)**: `-android-devices` on `rungvx run` and `Config.AndroidDevices` add the built-in extension `android` to the sandbox. Its `AttachKernel` runs before the mounts of `/proc`, `/sys`, and `/dev`. It registers `/dev/loop-control` (`/dev/loop0` to `/dev/loop7`), `/dev/dma_heap/system`, `binderfs`, `/dev/ashmem`, and `/dev/hw_random`, and it sets the uevent sender of the disks.
- **Loop devices and the read-only ext4 type (`pkg/gvx`, `pkg/sentry/devices/loopdev`, `pkg/sentry/fsimpl/ext4ro`, `pkg/sentry/fsimpl/sys`)**: The built-in Android extension registers `/dev/loop-control` and `/dev/loop0` to `/dev/loop7` before the mounts of `/proc`, `/sys`, and `/dev`. Each named loop disk appears in `/sys/devices/virtual/block` with a `uevent` file and a `queue` directory. That folder exists only when a named disk exists. The `ext4` type mounts a loop-device image through the read-only ext4 reader. A mount with `InternalData` goes to the `ext4lite` driver.
- **BPF commands, inert programs, and `bpffs` pins (`pkg/sentry/syscalls/linux`, `pkg/sentry/bpfmap`, `pkg/sentry/fsimpl/sys`)**: An Android guest accepts the `bpf(2)` map commands: create, lookup, update, delete, next key, lookup and delete, freeze, and object info. It also accepts program load, attach, detach, and query, and the pin and get commands.
  - The sandbox accepts map types 1, 2, 5, 6, 9, 10, 11, and 25, and it refuses other map types.
  - `PROG_LOAD` stores a program of one of nine inert types, and nothing runs it.
  - `PROG_LOAD` also passes `BPF_PROG_TYPE_CGROUP_DEVICE` to the upstream loader, which accepts it. Loaded device programs have no effect.
  - gvx stores 16 cgroup attach types. Attaching another type, except `BPF_CGROUP_DEVICE`, gives `EINVAL` after the capability test.
  - `bpffs` stores each pin as a regular file.
  - Each sandbox holds at most 4096 live objects and 256 MiB of object bytes. Maps and inert programs count toward both limits.
- **Netlink, uevent, and network provisioning (`pkg/sentry/socket/netlink`, `pkg/sentry/fsimpl/proc`, `pkg/gvx`)**:
  - The uevent sender of the loop disks uses the root network namespace of the sandbox. On an Android guest, the uevent netlink socket accepts any group mask, and each datagram reports group 1.
  - On an Android guest, a route netlink socket joins only groups 1, 5, 7, 9, and 11. A membership request for another group from 1 to 36 succeeds without events, and a group above 36 gives `EINVAL`.
  - On an Android guest, `RTM_NEWRULE` accepts `FRA_UID_RANGE` only as the range 0-0, which matches every UID. Other ranges give `EOPNOTSUPP`, and other guests give `EOPNOTSUPP` for every well-formed range. The rule dump omits `FRA_UID_RANGE`.
  - `SIOCSIFADDR` and `SIOCSIFNETMASK` set the IPv4 address of a link. Other guests get `ENOTTY`.
  - `SO_TIMESTAMP` on a netlink socket stores 0 or 1. Other guests get `ENOPROTOOPT`.
  - On an Android guest, the netfilter ULOG subsystem accepts only its configuration message, and other message types give `EINVAL`. The subsystem logs no packet.
  - On an Android guest, the IPv6 link files `accept_ra_defrtr`, `use_tempaddr`, and `disable_ipv6` exist and store their values only. The IPv6 neighbor files `retrans_time_ms` and `base_reachable_time_ms` exist only for an Android guest.
- **`/proc` pressure and memory files (`pkg/sentry/fsimpl/proc`)**: The option adds `/proc/pressure/cpu`, `/proc/pressure/io`, and `/proc/pressure/memory`, which have mode 0666. It also adds `/proc/vmstat` and `/proc/zoneinfo`.
  - Each sandbox holds at most 64 PSI triggers.
  - The `cpu` and `io` files read a total of 0, so their triggers never fire.
  - A write longer than 32 bytes gives `EINVAL` before the `EBUSY` test of an armed file.
  - While a trigger exists, a monitor samples the memory use every 100 ms. It scans the memory file only when the known committed memory plus the size of that file is above 80% of the total memory. At or below that limit, no stall grows, and a sample needs no scan.
- **`/dev/hw_random` and `/dev/dma_heap/system` (`pkg/sentry/devices/memdev`, `pkg/sentry/devices/dmaheap`)**: The built-in Android extension registers `/dev/hw_random` and the system DMA heap before the mounts of `/proc`, `/sys`, and `/dev`, and DMA heap buffers are backed by guest memory.
- **POSIX ACLs on `ext4lite` volumes (`pkg/sentry/fsimpl/ext4lite`)**: `ext4lite` accepts `system.posix_acl_access` and `system.posix_acl_default` in set, get, list, and remove calls. `ext4lite` stores the ACLs as ext4 attributes, and the access ACL takes part in permission decisions. A new file takes the default ACL of its folder, and `chmod` updates the mask. Every guest that mounts an `ext4lite` volume gets this.
- **Android kernel settings (`pkg/sentry/kernel`, `pkg/sentry/syscalls/linux`, `pkg/sentry/fsimpl/proc`)**: The guest release is `5.4.289-gvisor` in `uname`, `/proc/version`, `/proc/sys/kernel/osrelease`, and the `BOOT_IMAGE` line of `/proc/cmdline`. The kernel stores the real-time policies `SCHED_FIFO` and `SCHED_RR` per task, and the scheduler does not read them. `PR_SET_SECUREBITS` clears two lock bits, `SECBIT_KEEP_CAPS_LOCKED` and `SECBIT_NO_SETUID_FIXUP_LOCKED`, from its argument, so the kernel does not enforce them. The files `/proc/sys/kernel/kptr_restrict` and `/proc/sys/vm/mmap_rnd_bits` store their values only.
- **Opt-in boot gate (`TestE2EGateAndroidBoot`, `e2e/gate_android_boot_test.go`)**: The gate runs only with `GVX_E2E_ANDROID=1`, on an amd64 host, and with the whpx or hvf backend. It skips with `GVX_E2E_OFFLINE=1`. It waits for `sys.boot_completed=1`, then runs 13 rows: packages, services, crashes, activity, kernel, codecs, recording, provisioning, rules, table, dns, tcp, and validation.
- **Android input devices (`pkg/sentry/devices/input`, `pkg/sentry/fsimpl/sys`, `pkg/gvx`)**: A sandbox with `-android-devices` registers `/dev/uinput` and the event files `/dev/input/eventN`. In the stream mode, `uinputd` of the image creates `redroid vinput` through `/dev/uinput`, and the input reader of Android reads it. See `docs/android-guest.md` (section "Input Devices") for the limits and the measured runs.
  - Core: The pure package `pkg/sentry/devices/input/evdev` holds the devices, the clients, and the event queues. Each evdev call that a recorded probe measured gives the result that a Linux kernel gave. A full queue starts again with `SYN_DROPPED`.
  - Event files: Each sandbox has a table of at most 32 devices. The event files use the major 13 and the minors 64 to 95. They read whole records of 24 bytes and wait with `poll` and `epoll`.
  - `uinput`: `/dev/uinput` (misc major 10, minor 223) creates and destroys devices, and a write injects whole records. A create sends the `add` uevents, and a destroy or a close sends the `remove` uevents. The create call returns after each uevent reader took the `add` uevents and came back for more, or after 500 ms. The disks and the input devices share one `SEQNUM` sequence.
  - `sysfs`: `/sys/devices/virtual/input`, `/sys/class/input`, and `/sys/dev/char` show the devices of the table in every `sysfs` mount. A write to a `uevent` file sends the uevents again. Other guests do not change.
  - Protocol B: A device with the slot axis keeps the values of the multi-touch axes for each slot, from 1 to 100 slots. `EVIOCGMTSLOTS` gives the values of the slots.
  - Touch screen: `gvx touchscreen` has 10 slots of protocol B and `INPUT_PROP_DIRECT`. Each frame holds the full set of contacts, and a new contact takes the lowest free slot.
  - `input.touch`: A control client writes frames of contacts into the touch screen. The first request makes the screen and its node in `/dev/input`. Until the guest opens the device, a request gives a retryable `BUSY`. A sandbox accepts 240 frames per second, with a burst of 60. Only a sandbox with `-android-devices` lists the capability. See `docs/control-protocol.md`.
  - Measured: In each of three runs of 2026-12-21 with `gvx-viewer`, two contacts from the viewer window reached two slots, and `dumpsys input` reported `pointerCount=2`.
- **Opt-in stream gate (`TestE2EGateAndroidStream`, `e2e/gate_android_stream_test.go`)**: The gate boots the image with `androidboot.use_redroid_stream=1` and `androidboot.use_redroid_vnc=1`, and it has the skip rules of the boot gate. It runs the boot gate rows packages, services, and crashes, five input rows (uinputd, node, sysfs, getevent, input), and the row vnc. Four touch rows then send `input.touch` requests and read the touch screen in the guest. The selection `-run TestE2EGateAndroid` boots the image two times, and a `-timeout` of 40 min covers the bounded waits of both boots. On 2026-12-21, all 13 rows held in each of ten runs on `whpx`.
- **GPU path on Windows (`ext/extensions/gpu`, `ext/workers/gpu-renderer-windows`, `pkg/gvx`, `pkg/gvx/shm`)**: With `-gpu virgl` and the `whpx` backend, a guest on a Windows host draws with the host GPU through a confined worker process. On 2026-12-21, the unmodified Android image booted on this path in 53 s, 54 s, and 59 s in three runs. SurfaceFlinger named `virgl` with the host adapter. See `docs/android-guest.md` for the procedure, the limits, and the measured runs.
  - Start: The GPU extension accepts `windows/amd64` and `windows/arm64` with the `whpx` backend in the `virgl` mode. The `venus` mode and the other backends give a platform error. The sandbox starts the worker before the host lockdown, in a Job Object with a restricted token at the low integrity level. The worker inherits only its request, reply, and stderr pipes. On Windows, the renderer search looks for `gvx-gpu-renderer.exe`.
  - Helper spawn: On Windows, the helper spawn passes the `ExtraFiles` and the standard streams of `gvx.HelperSpec` through a handle list. The helper inherits no other handle. The helper reads the values of its `ExtraFiles` handles from `GVX_HELPER_HANDLES`. A nil stream gives the helper no handle for it. A stream that is not an `*os.File` gives `ErrInvalidConfig`.
  - Device: The sandbox makes a committed section for each `virgl` resource, and each transfer copies the rows of its box over the pipes. The client bounds the copies in flight to 128 MiB. With the Windows worker, the render node serves PRIME export and import. A DMA buffer file maps the resource, gives its size in `stat` and `lseek`, and accepts `DMA_BUF_IOCTL_SYNC`. The macOS renderer does not grant the attach feature, so PRIME stays refused there.
  - Worker: The module `ext/workers/gpu-renderer-windows` serves the GPU1 protocol with the `virgl` decoder of `ggfx` on Direct3D 11. It opens the hardware adapter first, and WARP when that fails. A refused command ends only its guest context. The `replace` line of the module names a fork of `ggfx` with the `virgl` decoder until upstreamed. CI builds, vets, and tests the module on Windows WARP in `ext.yml`. Its `go` commands run with `GOWORK=off`.
  - Decoder: The worker draws points, lines, and triangles. It translates the integer and math opcodes of the shaders that Android apps send. After an internal error of the shader compiler, the compiler process compiles the text once more without optimization. The decoder refuses a wide line, a wide point, and a point sprite coordinate. See the limits in `docs/android-guest.md`.
  - Compiler process: The worker compiles each shader in a child process (`--compiler`) at the untrusted integrity level with a protected restrictive process/thread DACL. A nested job limits it to one process and 1 GiB of committed memory. One compile try has 5 s with a 15 s cumulative budget per `SUBMIT`. Timed-out compiles are not retried; unexpected compiler crashes retry once in a new process, and the device records failures so the same text does not compile again.
  - Loss: After each request, the worker asks the decoder whether the host removed or reset the device. On a loss, it logs the reason and ends with exit code 8 (`gpuproto.ExitDeviceLost`, `GVX_GPU_EXIT_DEVICE_LOST` in the C header). The client reports `renderer exited (device lost)`. The worker opens no second device, so one sandbox causes at most one reset of the host GPU.
- **Guest screen viewer (`cmd/gvx-viewer`)**: Adds an isolated Go module with an RFB viewer for guest screens. The viewer draws with `ggfx` in a `ggwd` window through the renderer `ggui/wdfx`, accepts only a loopback address unless `-allow-remote` is set, and shares the clipboard only with `-clipboard`. `-snapshot` writes a PNG of the screen and exits. The snapshot waits for the first complete screen update.
- **Touch input of the viewer (`cmd/gvx-viewer`, `cmd/gvx-viewer/ctrl`)**: `-control PATH` names the Unix control socket of the sandbox. With the flag, each touch change of the window sends the full list of contacts through the control request `input.touch`. A touch never goes over RFB, and the mouse and the keys still go over RFB. When the window loses the focus or closes, the viewer lifts every contact. Without the flag, the viewer asks for no touch events.
  - `PATH` can start with `unix://` or `unix:`, and the viewer removes that prefix. The viewer reads the token from the socket path plus `.token`, when that file exists.
  - The viewer exits with the code 1 when it cannot connect, or when the socket does not list `input.touch`.
  - The first list on each connection is empty, so no contact of an earlier viewer stays down. That list also makes the touch screen of the sandbox, so the screen appears when the viewer starts.
  - After `BUSY` or `LIMIT_EXCEEDED`, the viewer sends a list again for at most 10 s. After any other error, the touch input stops for the rest of the session.
  - Touch events come only on Windows.
  - The touch input needs a control socket that lists `input.touch`. A sandbox with `-android-devices` serves that request.
  - The `replace` line of `cmd/gvx-viewer/go.mod` names a fork of `ggwd` with the touch events for Windows.
  - Measured: In each of three runs of 2026-12-21, the viewer sent two contacts from its window to the Android image. Android reported two pointers, and no touch reached the input device of the VNC server.
- **Control client with commands (`cmd/gvx-viewer/ctrl`, `cmd/gvx-viewer/gate`)**: The control client of the viewer module runs commands (`exec.start`), imports one file (`fs.import`), and pauses and continues the sandbox. The viewer runs commands only with `-android`.
  - The client reads frames up to the `max_frame_bytes` of the server and obeys the credit of each stream. The limit was 64 KiB before, so a larger frame ended the connection.
  - When the context of a command ends, the client sends `SIGKILL` to its process and waits at most 2 s for the end. The signal does not reach the children of the process.
  - A frame on a stream that the client never opened ends the connection. The client skipped such a frame before.
  - `bash cmd/gvx-viewer/gate/android.sh client` runs the client against a small Linux guest. `GVX_RUNGVX` names `rungvx`.
  - Measured: On 2026-12-23, this gate passed on `windows/amd64` with 3 MiB of output, 3 MiB of input, and an import of 64 MiB. Each SHA-256 value of the guest was equal to the value of the host.
- **Rotation of an Android guest (`cmd/gvx-viewer`, `cmd/gvx-viewer/android`)**: `-android` turns the picture of the viewer with the screen of an Android guest. Each click and each touch goes to the place that the user sees. The flag needs `-control` and a socket that lists `exec` and `input.touch`.
  - A change between portrait and landscape exchanges the width and the height of the window, unless the window has the new shape already. A window that is maximized, full screen, or minimized takes the new shape when it is normal again. On Linux, the viewer does not see a full screen that the window manager starts, and on Wayland it does not see a minimized window. A change in such a state can change the size at once, or it can have no effect on the window.
  - The viewer reads each new rotation from a `logcat` in the guest. The `logcat` ends with the viewer, also when the viewer crashes.
  - The viewer can start before Android. It tries the screen connection each second for at most 180 s, and it sends its first touch list after the boot is complete. The title of the window shows the state.
  - With `-snapshot`, the PNG file has the direction that the user sees. The viewer exits with the code 3 when the guest gives no rotation in 60 s. After a `-snapshot-after` of more than 50 s, this limit is 10 s after the delay.
  - Without `-android`, the viewer works as before.
  - `bash cmd/gvx-viewer/gate/android.sh rotation` and the stage `early` test the viewer against Android on a Windows host. The script now also needs `GVX_GPU_RENDERER`, and `GVX_GATE_PORT` sets its host port.
- **Control panel for an Android guest (`cmd/gvx-viewer/panel`, `cmd/gvx-viewer`, `cmd/gvx-viewer/android`)**: `-android` also opens a control panel in a second window beside the viewer. Its buttons press the keys of the phone, turn the screen, take a screenshot, and record the screen. They also set the size of the screen, the location, and the battery, and they pause the sandbox.
  - The panel is a page in a browser of the host. Chrome, Edge, Brave, and Vivaldi show it in a window without tabs, and so does Chromium on Linux and macOS. Without them, the default browser shows it. The page draws a universe in the cube of the gvx logo. The cube rises when Android runs, and it goes down during a pause.
  - The command `gvx-viewer panel` serves the page in its own process on a loopback address. Each press on a button and each request for the state need a key. When the panel does not start, the title of the viewer gives the reason, and the viewer goes on. The panel closes when the viewer closes.
  - The panel needs a control socket that lists `exec`. The button Pause also needs `lifecycle.pause`.
  - The files go to the folder `gvx` in the folder for pictures of the user. The panel overwrites no file, and it removes an incomplete one.
  - A close during a recording first saves the recording. A close also continues a sandbox that the panel paused. The end of the viewer and Ctrl+C in its terminal do the same. When this work fails while the viewer runs, the title of the viewer gives the reason.
  - Android ends a recording after 180 s. A recording of a still screen has one frame and the length 0.
  - `bash cmd/gvx-viewer/gate/android.sh panel` runs each action against Android and reads its effect with other commands.
- **Drop of files on the viewer (`cmd/gvx-viewer/drop`, `cmd/gvx-viewer`, `cmd/gvx-viewer/android`)**: With `-android`, a drop of files on the window sends them to the Android guest. The viewer installs a file with the suffix `.apk` and puts each other file into the folder Download. The control socket must list `exec` and `fs.import`.
  - The viewer overwrites no file. A second `note.txt` becomes `note-2.txt`. Each file has the time of its transfer.
  - The title shows how many files arrived, and the name and the reason of the first failure or of a lost connection. It shows the newest message of the guest, of the control panel, or of a drop.
  - A drop has at most 100 files, and a dropped folder gives a message. A second drop waits for the first one, and both give one result. A third one gives a message.
  - While a request of a drop waits for a paused sandbox, the title shows "Waits for Continue".
  - A refusal of the control server gives the text of the server as the reason, also in the control panel. An example is `no space left on device`.
  - A close of the window during a drop ends the transfer, removes the temporary file, and writes one line to standard error. The exit code does not change.
  - `bash cmd/gvx-viewer/gate/android.sh drop` sends files to Android and reads the result with other commands. `go run ./gate/drop` in `cmd/gvx-viewer` tests the file system that `ggwd` makes for real paths of Windows.

### Behavior Changes

- **Size of the guest tmpfs in memory (`pkg/gvx`)**: A tmpfs keeps the writes of the guest in memory. Its size is the host RAM, or the `-memory` limit when that limit is larger. This tmpfs is the root of a guest without an image, the upper layer of the root overlay, and each image volume. `statfs` reports that size, and a write past it gives `ENOSPC`. The memory guard usually stops the guest before that point. Before, `statfs` reported 2^51 - 1 blocks of 4 KiB (8.0 EiB). On an Android guest, `dumpsys diskstats` then reported `Invalid stat` for `/data`, and `android.ext.services` stopped at boot in `CacheQuotaHint$Builder.setQuota` with `IllegalArgumentException`.
- **Checkpoint and restore of an Android sandbox (`pkg/gvx`)**: `Sandbox.Checkpoint`, `Sandbox.CheckpointStream`, and `gvx.Restore` return `ErrCheckpointExtensionUnsupported` for a sandbox with `Config.AndroidDevices`. A checkpoint error names the first extension that refuses checkpoints, or `Config.AndroidDevices`. A restore error names each extension of the sandbox in order, with `Config.AndroidDevices` last. `gvx.Restore` refuses before it reads `manifest.json`.
- **Reserved extension name `android` (`pkg/gvx`)**: A sandbox with `Config.AndroidDevices` rejects an extension named `android` with `ErrInvalidConfig`.
- **No console for an Android guest without a terminal (`pkg/gvx`)**: A sandbox with `Config.AndroidDevices` and without a terminal gets no `/dev/console`. Android init runs a shell on the console. The output-only console gave that shell EOF, so init started it again every 5 s.
- **`GVX_STRACE` trace filter (`pkg/gvx`, `pkg/sentry/strace`)**: `GVX_STRACE` accepts a comma-separated list of call names and traces only those calls. A value with a name that is not a call name, such as `1` or `true`, traces every call. The first kernel start of a process reads the variable once, after the syscall tables are final. The variable never fails a sandbox, and its trace bits apply to every sandbox of the process.
- **Filter run after the event stop of a vsyscall (`pkg/sentry/kernel`)**: At the `PTRACE_EVENT_SECCOMP` stop of a vsyscall on `amd64`, `orig_rax` holds the number of the vsyscall, and `rax` holds `-ENOSYS`. Before, `orig_rax` could hold the number of an earlier system call, and the Sentry then ended the task with `SIGSYS`. After the stop, the seccomp filters run again on the arguments that the tracer left. `SECCOMP_RET_TRACE` then acts as `SECCOMP_RET_ALLOW`. Before, the vsyscall ran without a second filter run, so a tracer could pass arguments that the filters had not seen. System calls already follow these rules. Linux rule: `ptrace(2)` (`PTRACE_EVENT_SECCOMP` stops), `seccomp(2)` (`SECCOMP_RET_TRACE`), and the section Caveats of the kernel document `seccomp_filter`.
- **Denied or skipped vsyscall returns to its caller (`pkg/sentry/kernel`)**: A vsyscall that seccomp denies returns to its caller with the result of the filter. A vsyscall that a tracer skips with `orig_rax` -1 returns with the result of the tracer. Before, the thread faulted on the vsyscall page again, without an end. Linux rule: `seccomp(2)` (`SECCOMP_RET_ERRNO`) and the section Caveats of the kernel document `seccomp_filter`.
- **Exit notices of a traced thread group leader (`pkg/sentry/kernel`)**: When the kernel reaps the last other thread of a traced thread group leader, the leader repeats its exit notices. The tracer gets a queue notice and `SIGCHLD`. A parent that already got an early notice gets one more notice, with the termination signal of the group. When no tracer is left, a parent that ignores `SIGCHLD` or that sets `SA_NOCLDWAIT` gets no zombie. Before, that leader stayed a zombie. An untraced leader still sends one notice. Linux rule: `ptrace(2)`, "Death under ptrace" (no source verifies the exact wording), and `wait(2)`, NOTES. The probe `exitprobe` passes on Linux 6.18.
- **Made-up TLS selectors (`pkg/sentry/arch`)**: The made-up TLS selectors are `0x6b` for `gs` and `0x63` for `fs`. `PtraceSetRegs` ignores a tracer write of one also when the real selector is 0. Before, it ignored the write only when the base was not 0. A selector that a tracer writes over a real selector stays as written. Linux rule: `ptrace(2)` `PTRACE_SETREGS` copies the registers; no source verifies the selector rule.
- **Segment selectors at signal delivery (`pkg/sentry/arch`)**: At delivery of a signal to a 64-bit task, the handler starts with `ds` and `es` unchanged when they are 0 or `0x2b` (`userDS`). The Sentry clears any other value to 0. Before, it set both to `0x2b`. Linux rule: no man page gives it. The signal case of `segprobe` passes on Linux 6.18.
- **`ENOENT` before `EACCES` in overlay and hostfs (`pkg/sentry/fsimpl`)**: `unlink`, `rmdir`, and `rename` of a missing name give `ENOENT` before the write permission test. The order is search permission, then lookup, then the write and sticky tests. A read-only mount still gives `EROFS` first. Linux rule: `unlink(2)`, `rmdir(2)`, and `rename(2)` list `ENOENT` and `EACCES`; tmpfs on Linux 6.18 has the same order. A plain tmpfs mount of a guest keeps the upstream order and gives `EACCES`.
- **`ENOENT` before `EACCES` in ext4lite (`pkg/sentry/fsimpl/ext4lite`)**: `unlink`, `rmdir`, and `rename` of a missing name give `ENOENT` before the write permission test. The write test runs after the lookup. A read-only volume gives `EROFS` first. Linux rule: `unlink(2)`, `rmdir(2)`, and `rename(2)`; ext4 on Linux 6.18 has the same order.
- **Dot names in overlay (`pkg/sentry/fsimpl/overlay`)**: `rmdir .` gives `EINVAL`, and `rmdir ..` gives `ENOTEMPTY`. `unlink .` and `unlink ..` give `EISDIR`. These tests run before the read-only test, so they give their errno before `EROFS`. Linux rule: `rmdir(2)` and `unlink(2)` ERRORS. A read-only overlay on Linux 6.18 gives the same errors.
- **POSIX ACL permission semantics on ext4lite (`pkg/sentry/fsimpl/ext4lite`)**: The umask applies before the VFS, so the reduced mode masks an inherited ACL. This is stricter than Linux. Linux rule: `acl(5)` access algorithm; no source verifies whether Linux ext4 enables ACLs by default.
- **Owner ACL read on ext4lite (`pkg/sentry/fsimpl/ext4lite`)**: The owner of an `ext4lite` node does not read its ACL. A damaged xattr block therefore does not block the owner's path walk. Every other caller reads the ACL and fails with `EUCLEAN` on a damaged block. Linux rule: `acl(5)`; the owner class uses only the `ACL_USER_OBJ` entry.
- **Trailing slash in unlink (`pkg/sentry/fsimpl/ext4lite`)**: `unlink` of a name with a trailing slash gives `EISDIR` for a directory and `ENOTDIR` for any other entry. The test runs after the lookup and before the write permission test. Linux rule: `unlink(2)`; ext4 on Linux 6.18 has the same order.
- **Empty names in listxattr (`pkg/sentry/fsimpl/ext4lite`)**: `listxattr` skips an on-disk entry with an empty name. The two POSIX ACL entries keep their empty names. Before, `listxattr` listed such an entry as `user.`. Linux rule: not verified.
- **Peer credentials of `SOCK_SEQPACKET` (`pkg/sentry/socket/unix`)**: A connected `SOCK_SEQPACKET` socket gets the peer credentials of the client at `connect`, as `SOCK_STREAM` does. Before, only `SOCK_STREAM` swapped the credentials. Linux rule: `unix(7)` `SO_PEERCRED` names connected stream sockets and does not name `SOCK_SEQPACKET`.
- **`startstack` in `/proc/[pid]/stat` (`pkg/sentry/fsimpl/proc`)**: Field 28 (`startstack`) reports `ArgvStart`, an address inside the main stack, for a reader that may trace the task. It reports 0 when the reader cannot trace the task or the task has no memory manager. Before, field 28 was 0. The stat files in `/proc/[pid]/task` still report 0. Linux rule: `proc_pid_stat(5)` defines field 28 as the bottom of the stack. gvx reports an address inside the main stack, not the bottom.
- **`security.selinux` owner write (`pkg/sentry/vfs`)**: The owner of a file, or a caller that can act as the owner, may set `security.selinux`. The VFS owner rule returns `EPERM` for any other caller. Other `security.*` names, except `security.capability`, still give `EOPNOTSUPP`. Linux rule: not verified; `xattr(7)` gives no owner rule.
- **Scheduler priority limits (`pkg/sentry/syscalls/linux`)**: `sched_get_priority_max` gives 99 and `sched_get_priority_min` gives 1 for `SCHED_FIFO` and `SCHED_RR`. Both give 0 for `SCHED_NORMAL`, `SCHED_BATCH`, `SCHED_IDLE`, and `SCHED_DEADLINE`. Linux rule: `sched_get_priority_max(2)` gives 1 to 99 for `SCHED_FIFO` and `SCHED_RR`, 0 for the other policies, and `EINVAL` for an unknown policy.
- **Alarm clocks in `timerfd_create` (`pkg/sentry/syscalls/linux`)**: `timerfd_create` accepts `CLOCK_REALTIME_ALARM` and `CLOCK_BOOTTIME_ALARM`. The timer runs on `CLOCK_REALTIME` or `CLOCK_BOOTTIME`, because the sandbox never sleeps, so an alarm never wakes the sandbox. Without `CAP_WAKE_ALARM` the call gives `EPERM`, and other invalid flags give `EINVAL`. Linux rule: `timerfd_create(2)` ERRORS.
- **Address flags and cache info in netlink (`pkg/sentry/socket/netlink/route`)**: Every `RTM_NEWADDR` and `RTM_DELADDR` message sets `IFA_F_PERMANENT` in its header flags. It adds the `IFA_FLAGS` and `IFA_CACHEINFO` attributes. `IFA_CACHEINFO` holds infinite lifetimes and zero time stamps. gvx has no address lifetimes, so every address is permanent. Linux rule: `rtnetlink(7)` defines `IFA_F_PERMANENT`; the page does not name `IFA_FLAGS`, and no source verifies the infinite value.
- **Rule attribute order (`pkg/sentry/socket/netlink/route`)**: `RTM_NEWRULE` reads its attributes in ascending type order. The errno of a request with two bad attributes no longer depends on the Go map order. Linux rule: not verified.
- **Memory line in debug logs (`pkg/gvx`)**: With debug logging on, the Sentry log gets a memory line every 30 seconds. Without debug logging, nothing changes. On Windows, the line also gives the committed memory of the memory file, and the private memory and working set of the host process. With `systrap`, freed pages keep their commit charge, so the committed value does not drop after a release. Linux rule: none; this is a gvx diagnostic.
- **Sync files of the render node (`ext/extensions/gpu/virtgpu`)**: A sync file of the render node answers `SYNC_IOC_FILE_INFO` and `SYNC_IOC_MERGE`. Before, both requests gave `ENOTTY`. `EXECBUFFER` accepts `VIRTGPU_EXECBUF_FENCE_FD_IN` with a sync file of the same device. Before, the flag gave `EINVAL`. Every guest with `-gpu` sees this change, in both modes and also on macOS. Linux rule: not verified.
  - `SYNC_IOC_FILE_INFO` gives the name, the status, and the count of fences. With a nonzero `num_fences`, it writes up to that count of fence records with the driver name `virtio_gpu`.
  - A merge drops each fence that signaled, and it keeps each fence that is not committed yet. Of the committed fences of one context and ring, it keeps only the fence with the largest ID. When every fence signaled, the new file keeps the fence with the latest signal time. A merge that would keep more than 4096 fences gives `ENOMEM`, and the new descriptor has close-on-exec.
  - `EXECBUFFER` waits for each fence of the input sync file before it changes any state. A signal to the task ends the wait with `ERESTARTSYS`. The call then restarts, or it gives `EINTR` when the signal handler lacks `SA_RESTART`.
  - Other sync file requests, such as `SYNC_IOC_SET_DEADLINE`, still give `ENOTTY`.
  - No macOS run verified this change. A `darwin/arm64` build of the device tests and `go vet` of the GPU extension passed.
- **Extension devices in every sysfs mount (`pkg/sentry/fsimpl/sys`, `pkg/gvx`)**: Every sysfs mount of a sandbox shows the sysfs topologies of its extensions, also a mount that the guest makes. Before, only the mount of `/sys` that gvx makes showed them. With `-gpu`, a guest that mounts sysfs itself now finds the render node, also on macOS. Linux rule: not verified.
  - `sys.ValidateTopologyAdditions` refuses a topology that holds `/sys/devices/system`, or `block`, `input`, or `dmi` in `/sys/devices/virtual`. A sandbox with such a topology does not start.
  - No macOS run verified this change.

### Sentry and Filesystems

- **Attributes of another file after a host change (`pkg/sentry/fsimpl/hostfs`)**: On Linux, `stat` could give the size, times, and inode number of another file. This happened after a host process replaced several files, for example with `git checkout`. A file with a reused inode number now gets its own inode.

### Known limitations

- **Android guest**: `docs/android-guest.md` lists the limits of the Android guest and its differences from Linux.
- **GPU path on Windows**: `docs/android-guest.md` (section "GPU Path on Windows") lists the limits of the Windows worker, such as no restart after a loss.
- **Allocator service of the image on the GPU path on Windows**: `allocator@2.0-service` stops one time with `SIGFPE` in `gralloc.gbm.so` in each of the two GPU path runs of 2026-12-21. In one run of an earlier build with a request log, each logged request of the service succeeded before the signal. The service starts again, and the boot, the frames, and touch input work. `docs/android-guest.md` (section "GPU Limits and Measured Runs") gives the details.
- **VNC server of the image on the software path**: Without `-gpu`, the VNC server of the image sends frames of 2 colors. In a run of 2026-12-21, `logcat` had 142 `error creating EGLImage: 0x300c` lines, and input through the VNC server worked. On the GPU path, two runs of 2026-12-21 had no `0x300c` line, and the VNC server showed the screen.

## [v0.43.10042026122500] - 2026-12-25

- Updated gVisor to `release-20261225.0` (`b1507870c4`). Only unlinked `runsc/cmd` files changed, so checkpoints from `v0.43.10032026122400` stay load-compatible.
- Added upstream release resolution (`-mode=resolve`) and reachability triage (`-mode=triage`) in `tools/upstream`, along with the scheduled `.github/workflows/upstream-sync.yml` workflow.

## [v0.43.10032026122400] - 2026-12-24

- Updated gVisor to `release-20261224.0` (`06fa0e486e`). Checkpoints from earlier `v0.43.x` releases won't load because the saved state of procfs, mounts, and TCP connections changed.
- Added `mount_setattr(2)` on `amd64` and `arm64`. Switching a mount to read-only now returns `EBUSY` during active mutations in `rpcfs`, `hostfs`, and `ext4lite`.
- `rpcfs` now returns `EAGAIN` at 64 pending mutations per filesystem. Interrupted writes count until the peer replies or disconnects. Checkpointing returns `EBUSY` if the attached mounts don't drain within five seconds.
- Open files for forwarding, `rp_filter` under `all` and `default`, bridge netfilter switches, and other per-namespace network settings now keep using the opener's network namespace. Per-link `conf/<link>` entries still use the root namespace.
- Updated TCP listener locking and D-SACK tracking. The Linux event loop no longer rearms unchanged epoll interests.

## [v0.43.10022026122300] - 2026-12-23

- Synced upstream gVisor from `release-20261214.0` to `release-20261223.0` (`2f1afbf170ab`, 246 commits). Checkpoints saved by earlier `v0.43.x` releases are not load-compatible because upstream state schemas changed across netstack, filesystems, and VFIO.
- Enforced read permission checks and `IN_MASK_CREATE` / `IN_MASK_ADD` validation in `inotify_add_watch(2)` across `hostfs`, `ext4lite`, `rpcfs`, and upstream filesystems, and wired Landlock `LANDLOCK_ACCESS_FS_TRUNCATE` checks on `truncate(2)` and `ftruncate(2)`.
- Retired the temporary `NoMadvFree` Linux Sentry seccomp option after upstream reverted `madvdontneed=0` and restored unconditional `MADV_DONTNEED` alongside `MADV_FREE`, and updated `systrap` stub filter lookups for upstream stub process filtering.
- Adopted two-phase `veth` and netstack pause, resume, and restore across root and child network namespaces, streaming `tun` reads (`TUN_PKT_STRIP` on truncation, `EFAULT` on partial header copies) with `MaxWriteSize()` validation, `NETLINK_NETFILTER` batch ack and error delivery, and `seqcount`-based clock calibration.

## [v0.43.10012026121400] - 2026-12-23

- Fixed a Sentry panic when guests query `iptables` or `ip6tables` after checkpoint restore, in child network namespaces, or when running with `NetRaw` disabled.

## [v0.43.10002026121400] - 2026-12-22

- Windows sandboxes release resident image pages from the working set periodically. Use `memory.image.release_interval` (default `1m`) to tune the minimum interval.
- On WHPX, copy-on-write after `fork` copies 16 KiB instead of up to 2 MiB, lowering host memory use in forked guests at the cost of slower random writes over large forked regions.
- `fs.import` preserves literal backslashes in tar entry paths on Linux-backed mounts and returns `EINVAL` on `rpcfs` (including overlays backed by `rpcfs`).
- Guest `lo` now has `::1/128` configured alongside `127.0.0.1/8`, including after restore.
- Fixed a deadlock when restoring checkpoints with active TCP connections in child network namespaces, and fixed cross-sandbox interference during concurrent TCP restores.
- Netstack supports `RTN_LOCAL` routes in netlink and policy routing, keeping packet marks intact on loopback delivery. Route lookups also respect `SO_BINDTODEVICE`.

## [v0.42.10042026121400] - 2026-12-22

- Guest monotonic clocks guard against timestamp jumps when Linux resumes from suspend-to-idle.
- Checkpoints pause network timers across child stacks and drain pending DNS and WireGuard operations before saving state.
- The macOS GPU renderer builds with LLVM 23.1.8.

## [v0.42.10012026121400] - 2026-12-20

This release wires the pure-Go `io_uring` guest syscalls behind an opt-in switch (`-io-uring` / `Config.IOUring`), refuses `io_uring` descriptors in `SCM_RIGHTS` with `EINVAL`, adds extra in-guest NAT DNS stub listeners and lowercase `/etc/hosts` aliases, adds extra L3 packet-link NICs alongside NAT `eth0`, adds a `hostfs` `fstatat` fallback for pre-4.11 Linux kernels, and updates the macOS GPU renderer `mesa-source` Homebrew `spirv-tools` pin to `1.4.370.0`. It supersedes tag `v0.42.10002026121400`, whose `gpu-renderer` release build failed before publication due to the upstream Homebrew `spirv-tools` bump. Existing `v0.41.10052026121400` checkpoint archives remain load-compatible when `io_uring` is disabled; sandboxes with `io_uring` enabled write manifest version 4 (`io_uring: true`) and require matching `Config.IOUring.Enabled` on restore.

### Sentry and `io_uring`

- **Opt-in `io_uring` syscall wiring (`pkg/sentry/syscalls/linux`, `pkg/sentry/iouring`, `pkg/gvx`, `pkg/rungvx`, `docs/components/io-uring.md`, `e2e/`)** (#548):
  - Routes `io_uring_setup` (425), `io_uring_enter` (426), and `io_uring_register` (427) on `amd64` and `arm64` to `pkg/sentry/iouring` behind `Config.IOUring.Enabled` and `rungvx run -io-uring` (disabled by default, returning `ENOSYS`).
  - Exposes `Config.IOUring.Limits` (defaulting zero fields and rejecting negative values with `ErrInvalidConfig`) and registers the core engine opcodes (`NOP`, `POLL_ADD`, `POLL_REMOVE`, `TIMEOUT`, `TIMEOUT_REMOVE`, `ASYNC_CANCEL`, and `LINK_TIMEOUT`) along with register opcodes.
  - Adds two-phase `io_uring` quiesce for `Pause` and `Checkpoint` (`ErrPauseIOUringBusy`, `ErrCheckpointIOUringBusy`, manifest version 4 with `io_uring`), resumes checkpoint teardown in strict reverse quiesce order, and parks restored tasks across `Kernel.Start` before `StartAfterRestore`.
  - Adds 41 syscall tests, 15 sandbox pause/checkpoint/restore tests, and 10 guest `iouringprobe` E2E tests across backends and 16 KiB / Android suites.
- **`SCM_RIGHTS` refusal errno parity (`pkg/sentry/socket/control`, `internal/acceptprog/iouringprobe`, `e2e/`)** (#561):
  - Returns `EINVAL` instead of `EBADF` in `NewSCMRights` when a file reports `DenySCMRights()`, matching Linux v6.18 `net/core/scm.c:scm_fp_copy` while preserving fd-by-fd `EBADF` ordering for invalid descriptors.
  - Adds the `scm-rights-einval` guest subtest to `iouringprobe` and `TestE2EIOUringCore`.

### Netstack and Networking

- **Extra in-guest DNS stub addresses and lowercase `/etc/hosts` aliases (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `pkg/tcpip/stack`, `e2e/`)** (#559, fixes #554):
  - Adds `Config.DNSStubAddrs` and repeatable `--dns-stub` (`run` and `restore`) in NAT mode so guests can query extra stub listeners (such as `127.0.0.11:53` and `10.0.2.53:53`) over UDP and TCP through the virtual DNS relay alongside `10.0.2.3:53`.
  - Aligns `NATPolicy` explicit stub matching before the `10.0.2.3:53` fallback across admission, replies, upstream tracking, TX bandwidth shaping, and live replacement revocation.
  - Keeps `dnsStubLoopbackEndpoint` unsavable across checkpoint/restore (`preserve_restore_xplat.go` checks `NetworkLinkEndpoint` before `IsLoopback`) and emits a lowercase `/etc/hosts` alias for mixed-case hostnames.
- **Extra L3 packet-link NICs alongside NAT `eth0` (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `e2e/`)** (#560, fixes #558):
  - Adds `Config.ExtraLinks` and repeatable `--link-nic name=NAME,socket=PATH[,mtu=N]` (`run` and `restore`) in NAT mode, reusing `packet_link` framing and socket handling without owning or closing the shared NAT stack.
  - Snapshots and reapplies per-NIC `nic_id`, addresses, MTU, and routes by configured name under `CheckpointManifest.ExtraLinks` across checkpoint and restore, preserving stable NIC IDs regardless of slice order.

### Filesystems and Host Compatibility

- **Pre-4.11 Linux `hostfs` `fstatat` fallback (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`)** (#541):
  - Falls back from `statx` to `fstatat` (and `fstat` for open descriptors) after the first `ENOSYS` on Linux kernels before 4.11 (such as 4.9 kernels on upgraded Android 11/12 devices).
  - Keeps `.gvx_meta` records keyed by path when birth time is unavailable and allows `fstatat` in the Sentry seccomp filter only when the host kernel lacks `statx`.

### macOS GPU Renderer Packaging

- **Homebrew `mesa-source` `spirv-tools` toolchain pin (`ext/workers/gpu-renderer/third_party.lock`)** (#563):
  - Updates `TOOLCHAIN.spirv-tools.version` (`1.4.363.0` to `1.4.370.0`) to match current `macos-26` Homebrew formulas, verified with `--driver-source mesa-source`, `--selftest` (`venus` and `virgl`), GPU extension tests, and Gate G1 (`TestE2EGateGPUVulkan`).

## [v0.42.10002026121400] - 2026-12-20

Superseded before release publication by `v0.42.10012026121400`. This tag wires the pure-Go `io_uring` guest syscalls behind an opt-in switch (`-io-uring` / `Config.IOUring`), refuses `io_uring` descriptors in `SCM_RIGHTS` with `EINVAL`, adds extra in-guest NAT DNS stub listeners and lowercase `/etc/hosts` aliases, adds extra L3 packet-link NICs alongside NAT `eth0`, and adds a `hostfs` `fstatat` fallback for pre-4.11 Linux kernels. Existing `v0.41.10052026121400` checkpoint archives remain load-compatible when `io_uring` is disabled; sandboxes with `io_uring` enabled write manifest version 4 (`io_uring: true`) and require matching `Config.IOUring.Enabled` on restore.

### Sentry and `io_uring`

- **Opt-in `io_uring` syscall wiring (`pkg/sentry/syscalls/linux`, `pkg/sentry/iouring`, `pkg/gvx`, `pkg/rungvx`, `docs/components/io-uring.md`, `e2e/`)** (#548):
  - Routes `io_uring_setup` (425), `io_uring_enter` (426), and `io_uring_register` (427) on `amd64` and `arm64` to `pkg/sentry/iouring` behind `Config.IOUring.Enabled` and `rungvx run -io-uring` (disabled by default, returning `ENOSYS`).
  - Exposes `Config.IOUring.Limits` (defaulting zero fields and rejecting negative values with `ErrInvalidConfig`) and registers the core engine opcodes (`NOP`, `POLL_ADD`, `POLL_REMOVE`, `TIMEOUT`, `TIMEOUT_REMOVE`, `ASYNC_CANCEL`, and `LINK_TIMEOUT`) along with register opcodes.
  - Adds two-phase `io_uring` quiesce for `Pause` and `Checkpoint` (`ErrPauseIOUringBusy`, `ErrCheckpointIOUringBusy`, manifest version 4 with `io_uring`), resumes checkpoint teardown in strict reverse quiesce order, and parks restored tasks across `Kernel.Start` before `StartAfterRestore`.
  - Adds 41 syscall tests, 15 sandbox pause/checkpoint/restore tests, and 10 guest `iouringprobe` E2E tests across backends and 16 KiB / Android suites.
- **`SCM_RIGHTS` refusal errno parity (`pkg/sentry/socket/control`, `internal/acceptprog/iouringprobe`, `e2e/`)** (#561):
  - Returns `EINVAL` instead of `EBADF` in `NewSCMRights` when a file reports `DenySCMRights()`, matching Linux v6.18 `net/core/scm.c:scm_fp_copy` while preserving fd-by-fd `EBADF` ordering for invalid descriptors.
  - Adds the `scm-rights-einval` guest subtest to `iouringprobe` and `TestE2EIOUringCore`.

### Netstack and Networking

- **Extra in-guest DNS stub addresses and lowercase `/etc/hosts` aliases (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `pkg/tcpip/stack`, `e2e/`)** (#559, fixes #554):
  - Adds `Config.DNSStubAddrs` and repeatable `--dns-stub` (`run` and `restore`) in NAT mode so guests can query extra stub listeners (such as `127.0.0.11:53` and `10.0.2.53:53`) over UDP and TCP through the virtual DNS relay alongside `10.0.2.3:53`.
  - Aligns `NATPolicy` explicit stub matching before the `10.0.2.3:53` fallback across admission, replies, upstream tracking, TX bandwidth shaping, and live replacement revocation.
  - Keeps `dnsStubLoopbackEndpoint` unsavable across checkpoint/restore (`preserve_restore_xplat.go` checks `NetworkLinkEndpoint` before `IsLoopback`) and emits a lowercase `/etc/hosts` alias for mixed-case hostnames.
- **Extra L3 packet-link NICs alongside NAT `eth0` (`pkg/netbackend`, `pkg/gvx`, `pkg/rungvx`, `e2e/`)** (#560, fixes #558):
  - Adds `Config.ExtraLinks` and repeatable `--link-nic name=NAME,socket=PATH[,mtu=N]` (`run` and `restore`) in NAT mode, reusing `packet_link` framing and socket handling without owning or closing the shared NAT stack.
  - Snapshots and reapplies per-NIC `nic_id`, addresses, MTU, and routes by configured name under `CheckpointManifest.ExtraLinks` across checkpoint and restore, preserving stable NIC IDs regardless of slice order.

### Filesystems and Host Compatibility

- **Pre-4.11 Linux `hostfs` `fstatat` fallback (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`)** (#541):
  - Falls back from `statx` to `fstatat` (and `fstat` for open descriptors) after the first `ENOSYS` on Linux kernels before 4.11 (such as 4.9 kernels on upgraded Android 11/12 devices).
  - Keeps `.gvx_meta` records keyed by path when birth time is unavailable and allows `fstatat` in the Sentry seccomp filter only when the host kernel lacks `statx`.

## [v0.41.10052026121400] - 2026-12-17

This patch release syncs upstream gVisor from `release-20261207.4` (`be2bd80cce`) to `release-20261214.0` (`6ef94a75066d`, 27 upstream commits) and ports memory-proportional TCP receive buffer clamping to `gvx` netstack initialization. Because upstream `gofer`/`nvproxy` state schemas and `guestNetnsCreator` gained saved fields, checkpoints from earlier `v0.41.x` releases are not load-compatible with this release.

### Upstream gVisor Sync (`release-20261214.0`) (#555)

- **Networking and `tcpip` (`pkg/tcpip/transport/tcp`, `pkg/sentry/socket/netstack`, `pkg/sentry/fsimpl/proc`)**:
  - Adopts upstream TCP receive buffer tuning updates (`tcp.MaxReceiveBufferSize` raised to 32 MiB) and upstream `inet.Stack.Forwarding(protocol)`.
  - Renames Tier 2 `netstack.Stack.Forwarding(protocol, isDefault)` to `ForwardingSwitch` in `pkg/sentry/socket/netstack/sysctl_store_xplat.go` and its callers to avoid colliding with upstream `inet.Stack.Forwarding`.
- **Filesystems and Devices (`pkg/erofs`, `pkg/sentry/fsimpl/erofs`, `pkg/sentry/fsimpl/gofer`, `pkg/sentry/fsimpl/tmpfs`, `pkg/sentry/fsimpl/iouringfs`, `pkg/lisafs`, `pkg/sentry/devices/nvproxy`)**:
  - Adopts upstream EROFS device table support (`#18118`) and updates `pkg/sentry/fsimpl/erofs/blockstats_xplat.go` to use `erofs.Image.TotalBlocks()`.
  - Pulls in upstream `gofer` save/restore updates, `tmpfs` and `iouringfs` fixes, `lisafs` handler fixes, and `nvproxy` DMA-buf `mmap` support.
- **Platform and Packaging (`pkg/sentry/platform`, `pkg/pinring`, `pkg/rungvx/licenses`)**:
  - Drops deleted upstream `pkg/pinring` (replaced upstream by `fdparking` in `runsc`), resolves the import conflict in `pkg/sentry/platform/platform.go`, and refreshes `UPSTREAM_COMMIT`, `tools/upstream/sync_manifest.json`, `gostateify` outputs, and `THIRD_PARTY_LICENSES.txt` while keeping the Tier 3 diff budget at `124/2556` (`4.85%`).

### Netstack and Runtime (#555)

- **Memory-proportional TCP receive buffer clamping (`pkg/netbackend`, `pkg/gvx`)**:
  - Ports upstream `runsc` TCP receive buffer clamping (`96aef9170c`) into `netbackend.StackOptions.MemoryBytes`, capping `TCPReceiveBufferSizeRangeOption.Max` to `min(max(mem/128, 4 MiB), 32 MiB)` so small-memory sandboxes do not allocate 32 MiB receive buffers per connection.
  - Wires `Sandbox.stackOptions()` to `reportedMemory` and persists `memoryBytes` in `guestNetnsCreator` so guest-created network namespaces inherit the same limit across checkpoint/restore.

## [v0.41.10042026120704] - 2026-12-16

This patch release fixes `AF_PACKET` `getsockname(2)`, `recvfrom(2)`, and `PACKET_RX_RING` `sockaddr_ll` metadata, enables gratuitous ARP neighbor cache updates for container IP reuse on Linux bridges, wires `net.ipv4.conf.*.drop_gratuitous_arp`, and removes a startup timeout flake in `pkg/oci`. Existing `v0.41.x` checkpoint archives remain compatible.

### Netstack and Networking

- **Linux `AF_PACKET` `sockaddr_ll` encoding and validation (`pkg/sentry/socket`, `pkg/sentry/socket/netstack`, `pkg/tcpip/stack`, `e2e/`)** (#551, fixes #545):
  - Populates `sll_protocol`, `sll_ifindex`, `sll_hatype`, `sll_halen`, `sll_addr`, and exact Linux `socklen_t` (`12 + sll_halen`) on `AF_PACKET` `getsockname(2)` and `recvfrom(2)`/`recvmsg(2)` across Ethernet, loopback, fresh `IFF_TAP`, `ARPHRD_NONE`, unbound, and deleted interfaces so tools such as `iputils arping -U` announce the interface hardware address.
  - Adds a lock-free `Stack.NICARPHardwareType` atomic snapshot and populates `sll_hatype` and `sll_halen` in `PACKET_RX_RING` (`packetmmap`) without acquiring `Stack.mu` inside `DeliverLinkPacket`.
  - Updates `socket.AddressAndFamily` to decode `12 + sll_halen` buffers cleanly for Sentry `strace` while enforcing Linux `packet_snd()` length and `SOCK_DGRAM` Ethernet/loopback destination MAC checks in `SendMsg`.
  - Adds unit tests, deadlock regression tests, and `TestE2EAFPktGetSockNameAndArping`.
- **Gratuitous ARP neighbor updates and `drop_gratuitous_arp` enforcement (`pkg/tcpip/network/arp`, `pkg/tcpip/stack`, `pkg/sentry/socket/netstack`, `e2e/`)** (#552, fixes #546):
  - Updates existing neighbor entries to `Stale` with the announced MAC on gratuitous ARP requests and replies (`SPA == TPA`) across `Incomplete`, `Reachable`, `Stale` (refreshing `UpdatedAt`), `Delay`, `Probe`, and `Unreachable` (`NUD_FAILED`) while preserving `arp_accept=0` and `Static` entries.
  - Prevents `ProxyARPReply` from answering gratuitous ARP or `255.255.255.255` targets, validates ARP request targets and reply senders before DAD or neighbor updates via read-only subnet broadcast lookup (`IsSubnetBroadcastReadOnly`), and prevents local-IP conflict GARP requests from inserting local neighbor entries.
  - Wires `net.ipv4.conf.<link|default|all>.drop_gratuitous_arp` across runtime and checkpoint/restore via `DropGratuitousARPPolicy`.
  - Adds deterministic `ManualClock` NUD state-machine unit tests, an offline bridge plus `veth` plus ARP test (`TestBridgeGratuitousARPUpdatesNeighborAndFDB`), and `TestE2EGratuitousARPUpdatesBridgeNeighbor`.

### Testing and CI

- **Deterministic stall trigger in `TestRegistryClientFailsWhenTheBodyStalls` (`pkg/oci/registry_test.go`)** (#553):
  - Opens the fake registry blob and reads the initial chunk under the default idle timeout before lowering `idleBody.idle` to `100ms` and triggering `idleBody.Read` timer reset, eliminating false dial and header timeouts on loaded CI runners.

## [v0.41.10032026120704] - 2026-12-16

This patch release disables `amd64` `usertrap` syscall patching automatically under detected gVisor host kernels (including outer KVM hosts), adds `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING`, restores 13 Linux 6.18 `io_uring` engine parity behaviors, fixes a control-API startup race on `liveMemoryLimit`, adds `android/arm64` runtime CI coverage, hardens `k3s` service readiness checks, and updates the macOS GPU renderer `mesa-source` Homebrew `libclc` pin to `23.1.8`. It supersedes tag `v0.41.10022026120704`, whose `gpu-renderer` release build failed before publication due to the upstream Homebrew `libclc` bump. Existing `v0.41.x` checkpoint archives remain compatible.

### Systrap and Nested Execution

- **Automatic `usertrap` disablement under gVisor host kernels (`pkg/sentry/platform/systrap`, `e2e/`, `docs/`)** (#542, #538):
  - Caches host `uname(2)` release and version strings pre-lockdown on `amd64` to detect `-gvisor` and legacy `4.4.0` gVisor host kernels without false positives on custom Linux host localversions.
  - Routes host-kernel detection and the tri-state `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING` override (`auto`, `1`/`true`/`on`, `0`/`false`/`off`) through `ensureNestedUsertrapDisabled`, preserving `vsyscall` emulation and unpatching restored bare-metal checkpoints before the first guest switch.
  - Adds unit tests for policy evaluation, concurrent disablement, and `vsyscall` preservation, plus a nested outer-KVM E2E test (`TestE2ENestedRungvxInKVMPatchableSyscall`), and updates nested execution and environment documentation.

### Sentry, `io_uring`, and Control API

- **Linux 6.18 `io_uring` engine parity fixes (`pkg/sentry/kernel`, `pkg/sentry/iouring`)** (#534, #539):
  - Stops treating pending `io_uring` task work as a real interrupt in `ClearSpuriousInterrupt` so `io_uring_enter` waits do not return spurious `EINTR`.
  - Returns `EINVAL` for NULL arguments across `io_uring_register` opcodes (`PROBE`, `IOWQ_AFF`, `IOWQ_MAX_WORKERS`, `PBUF_RING`, `UNREGISTER_PBUF_RING`, `SYNC_CANCEL`, `FILE_ALLOC_RANGE`, `PBUF_STATUS`, `CLOCK`, `CLONE_BUFFERS`, and `SEND_MSG_RING`).
  - Bounds ring and provided-buffer ring mappings (`AddMapping`, `CopyMapping`, `Translate`, `ConfigureMMap`) to `guestLen` so 16 KiB host padding is never exposed.
  - Aligns timeout and cancellation semantics with Linux 6.18: preserves the target clock and clears count/multishot limits on timeout updates, cancels regular timeouts on `IORING_LINK_TIMEOUT_UPDATE` without `IORING_TIMEOUT_UPDATE`, arms default timeouts on `CLOCK_MONOTONIC` regardless of `IORING_REGISTER_CLOCK`, applies all `FILES_UPDATE` entries despite pending signals, keeps deferred drain/link requests uncancellable, and returns `0` for unmatched `ASYNC_CANCEL_ALL`/`ANY`.
- **Control-API startup memory-guard ordering (`pkg/gvx`)** (#550):
  - Moves `startKernelMemoryGuard` inside the startup `opMu.Lock()` section before closing `kernelStartDone` and releasing `opMu`, so early `sandbox.stats` RPCs never observe `LimitBytes == 0` and early `resource.update` calls are never overwritten by startup initialization.

### macOS GPU Renderer Packaging

- **Homebrew `mesa-source` `libclc` toolchain pin (`ext/workers/gpu-renderer/third_party.lock`)** (#547):
  - Updates `TOOLCHAIN.libclc.version` (`23.1.7` to `23.1.8`) to match current `macos-26` Homebrew formulas, verified with `--driver-source mesa-source`, `--selftest` (`venus` and `virgl`), GPU extension race tests, and Gate G1 (`TestE2EGateGPUVulkan`).

### Testing and CI

- **Linux ARM64 `android/arm64` CI test job (`.github/workflows/ci.yml`, `AGENTS.md`, `docs/`)** (#543):
  - Adds `test android/arm64 on linux/arm64` on `ubuntu-24.04-arm`, running `tools/androidprobe`, Android-path package and `ext4lite` unit tests, and offline `e2e/` through a `/system/bin/linker64` symlink to the glibc loader with `GLIBC_TUNABLES=glibc.pthread.rseq=0`.
- **Single-node `k3s` service endpoint convergence (`e2e/k3s_e2e_test.go`)** (#549):
  - Adds HTTP `/hostname` `readinessProbe` checks to `deploy/web` and `deploy/solo` and waits for both Kubernetes `Endpoints` and `kube-proxy` legacy NAT `KUBE-SEP-*` rules before running `B3`, `B4`, and `B5`.

## [v0.41.10022026120704] - 2026-12-16

Superseded before release publication by `v0.41.10032026120704`. This tag disables `amd64` `usertrap` syscall patching automatically under detected gVisor host kernels (including outer KVM hosts), adds `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING`, restores five Linux 6.18 `io_uring` engine parity behaviors, and adds `android/arm64` runtime CI coverage on Linux ARM64 runners. Existing `v0.41.x` checkpoint archives remain compatible.

### Systrap and Nested Execution

- **Automatic `usertrap` disablement under gVisor host kernels (`pkg/sentry/platform/systrap`, `e2e/`, `docs/`)** (#542, #538):
  - Caches host `uname(2)` release and version strings pre-lockdown on `amd64` to detect `-gvisor` and legacy `4.4.0` gVisor host kernels without false positives on custom Linux host localversions.
  - Routes host-kernel detection and the tri-state `GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING` override (`auto`, `1`/`true`/`on`, `0`/`false`/`off`) through `ensureNestedUsertrapDisabled`, preserving `vsyscall` emulation and unpatching restored bare-metal checkpoints before the first guest switch.
  - Adds unit tests for policy evaluation, concurrent disablement, and `vsyscall` preservation, plus a nested outer-KVM E2E test (`TestE2ENestedRungvxInKVMPatchableSyscall`), and updates nested execution and environment documentation.

### Sentry and `io_uring`

- **Linux 6.18 `io_uring` engine parity fixes (`pkg/sentry/kernel`, `pkg/sentry/iouring`)** (#534):
  - Stops treating pending `io_uring` task work as a real interrupt in `ClearSpuriousInterrupt` so `io_uring_enter` waits do not return spurious `EINTR`.
  - Returns `EINVAL` for NULL register arguments on `IORING_REGISTER_PROBE`, `IORING_REGISTER_IOWQ_AFF`, and `IORING_REGISTER_IOWQ_MAX_WORKERS`.
  - Bounds ring and provided-buffer ring mappings (`AddMapping`, `CopyMapping`, `Translate`, `ConfigureMMap`) to `guestLen` so 16 KiB host padding is never exposed.
  - Accepts `IORING_TIMEOUT_UPDATE | IORING_LINK_TIMEOUT_UPDATE` in `TIMEOUT_REMOVE`, and leaves drained request files unresolved until execution so `IORING_ASYNC_CANCEL_FD` matches Linux 6.18.

### Testing and CI

- **Linux ARM64 `android/arm64` CI test job (`.github/workflows/ci.yml`, `AGENTS.md`, `docs/`)** (#543):
  - Adds `test android/arm64 on linux/arm64` on `ubuntu-24.04-arm`, running `tools/androidprobe`, Android-path package and `ext4lite` unit tests, and offline `e2e/` through a `/system/bin/linker64` symlink to the glibc loader with `GLIBC_TUNABLES=glibc.pthread.rseq=0`.

## [v0.41.10012026120704] - 2026-12-15

This patch release fixes nested `systrap` crashes and hangs on `linux/amd64` when an outer gVisor or `rungvx` Sentry seals pages in the `[usertrap]` address window, hardens `usertrap` mapping failure handling, and improves fatal-signal exit diagnostics. Existing `v0.41.x` checkpoint archives remain compatible.

### Systrap and Nested Execution

- **Host-sealed `[usertrap]` handling in nested `systrap` (`pkg/sentry/platform/systrap`, `pkg/sentry/platform/systrap/usertrap`)** (#537):
  - Tracks discovered host-sealed pages via a lock-free copy-on-write snapshot (`sealedHolesSnapshot`) so non-nested hosts and nested unmaps outside sealed spans incur zero mutex or heap overhead.
  - Routes `subprocess.Unmap` and `subprocessBlockHost.unmapRange` through `unmapRange`/`unmapRangeErr` (with a lazy `EPERM` fallback) so lowest-PMA `munmap` sweeps and `MMap` rollbacks skip host-sealed pages instead of panicking.
  - Disables `usertrap` syscall patching before the first guest switch on `amd64` when the host seals pages overlapping `[0x60000, 0x70000)`, running `UnpatchSyscalls` via Sentry internal mappings so bare-metal checkpoints restored into nested `systrap` cleanly revert patched `.text` sites without touching stub `MapFile`.
  - Rejects `subBlockLayer.mapFile` ranges overlapping host-sealed blocks with `EPERM` before mutating block state or allocating composite pages.
  - Makes `loadUsertrap` fail closed with `PlatformEffectPopulate` and `RequirePlatformEffect: true`, disabling patching on failure to prevent retry spam and guest code corruption.
- **Diagnostics and regression tests (`pkg/gvx`, `internal/testelf`, `e2e/`)** (#537):
  - Logs fatal PID 1 signal exits in `collectKernelExitStatus` (`Warningf` for crash signals, `Infof` for normal termination signals).
  - Adds unit tests for sealed-hole snapshots, concurrent nested disable, sub-block overlap rejection, fail-closed `loadUsertrap`, and restored table unpatching, plus a deterministic nested patchable-syscall and low-`munmap` E2E test (`TestE2ENestedRungvxPatchableSyscall`).

## [v0.41.10002026120704] - 2026-12-14

This minor release adds Linux read-only direct file mapping in `hostfs`, host transparent huge pages for the Sentry memory file, and the pure-Go `io_uring` engine. It also hardens `hostfs`, `pgalloc`, checkpoint restore, and resource bounds. Existing `v0.40.x` checkpoint archives remain compatible.

### Performance and Memory

- **Linux read-only direct host file mapping in `hostfs` (`pkg/sentry/fsimpl/hostfs`, `pkg/gvx`, `docs/`)** (#517, #535):
  - Maps read-only and private `hostfs` mappings directly through `fsutil.MmapPreciseFile` on 4 KiB Linux `systrap` mounts without `MS_NOEXEC`.
  - Adds `GVX_DIRECT_MMAP` (`off`, `0`, or `false` to disable). Falls back to the chunk cache on writable shared mappings, `noexec` mounts, 16 KiB hosts, Android, KVM, and non-Linux hosts.
  - Caps optional direct-mmap readahead at 4 MiB, requires `O_RDONLY` host handles, and clears pending mmap handles on FD release.
- **Host transparent huge pages for the Sentry memory file (`pkg/gvx`, `pkg/sentry/pgalloc`, `docs/`)** (#518):
  - Adds `GVX_HUGEPAGES` (`auto` default, `on`, or `off`) on 4 KiB Linux hosts with 2 MiB huge pages, matching `runsc` pre-lockdown THP probing.
  - Fixes a multi-hugepage partial-edge release leak in `pgalloc.MemoryFile.releaseLocked` that dropped sub-release counts.
  - Hardens THP sysfs probing with `O_NOFOLLOW`, regular-file checks, a 4 KiB cap, and strict token validation. Sets `MADV_NOHUGEPAGE` when `off` on forced-shmem hosts.

### Sentry, `io_uring`, and Filesystems

- **Pure-Go `io_uring` engine package (`pkg/sentry/iouring`, `pkg/gvx`)** (#409, #520):
  - Adds the `pkg/sentry/iouring` engine package implementing ring state, worker lanes, polling, timeouts, linked requests, and save/restore quiesce, not yet wired to guest syscalls.
  - Drops teardown references before signaling actor exit during ring shutdown.
- **Side-effect tracking across soft interruptions in `rpcfs` (`pkg/sentry/fsimpl/rpcfs`)** (#533):
  - Implements `SideEffectTracker` and `ReportsSideEffects()` so sent mutating RPCs wait through soft interruptions while refusing new RPCs after abandonment.
  - Preserves `ctx.Block` in `acquireClient` during save quiesce to prevent deadlocks with `rpcfs.QuiesceForSave`.
- **Restore, kernel log, and resource boundary hardening (`pkg/gvx`, `pkg/sentry/kernel`, `pkg/sentry/pgalloc`, `pkg/sentry/fsimpl/chunkcache`)** (#518, #535):
  - Uses saturating arithmetic in `restoreFileLimit`, adds `MaxCommittedBytes`, and validates `MemAcct.Kind`, `Unfree*.Refs`, void-tail coverage, and `Subreleased` bounds in `pgalloc` metadata loading.
  - Re-applies `AllowSUID`, `SetReportedMemory`, and `ResizeKernelLogBufLen` after `Kernel.LoadFrom`, clamps restored `KernelLog` state in `afterLoad`, and caps manifest layer counts at 256.
  - Fixes `ParseCPUs` overflow and negative-zero edge cases, guards `PageRoundUp` overflow in `chunkcache`, and locks `s.cfg.Tuning` in `Checkpoint`.

### Testing, CI, and Documentation

- **CI, Android, and release workflow hardening (`.github/workflows/`, `pkg/cpuid`, `scripts/`)** (#519, #529, #535):
  - Compiles all Android-divergent package tests in CI, uses exported `cpuid` accessors, and adds isolated diff-lint and 16 KiB `io_uring` CI coverage.
  - Hardens `scripts/test-darwin-hvf.sh` and `.github/workflows/release.yml` with `ext/<tag>` commit parity and changelog validation before build and attestation.
- **Documentation and website updates (`README.md`, `docs/`, `website/`)** (#522, #523, #524, #525, #526, #527, #530, #531):
  - Adds the Blink ARM64 recipe, runtime comparison guide, community ecosystem showcase, and platform-specific README commands.
  - Enforces HTTPS in `normalizeSiteUrl` and improves website landing page metadata.

## [v0.40.10002026120704] - 2026-12-13

This minor release lowers the Android library and sample minimum to Android 11 (API 30), fixes Android host `/proc/cpuinfo` detection, reflects page presence in Sentry page-fault signal frames, and adds the Linux 6.18 `io_uring` UAPI and kernel task lifecycle hooks. Existing `v0.39.x` checkpoint archives remain compatible.

### Android Support

- **Android 11 (API 30) support (`android/`, `tools/androidprobe`, `docs/`)** (#514):
  - Lowers `minSdkVersion` from 31 to 30 across the Android AAR library and sample app, and guards `FOREGROUND_SERVICE_TYPE_SPECIAL_USE` on API 34+ with a `FOREGROUND_SERVICE_TYPE_NONE` fallback on older versions.
  - Adds the `tools/androidprobe` device capability probe for checking seccomp, `memfd`, `eventfd`, and `systrap` prerequisites on Android targets, skipping optional Linux 5.0+ and 6.3+ checks cleanly when unsupported.
- **Host `/proc/cpuinfo` parsing on Android (`pkg/cpuid`)** (#515):
  - Reads host `/proc/cpuinfo` on `GOOS=android` as on Linux so Android arm64 guests report accurate CPU implementer, architecture, variant, part, and revision fields instead of zeroed values.

### Sentry and Kernel

- **Page-presence reporting in fault error codes (`pkg/sentry/mm`, `pkg/sentry/arch`, `pkg/sentry/kernel`, `e2e/`)** (#513):
  - Reports whether a hardware-present PMA with non-empty effective permissions already covers the faulting address in `HandleUserFault`, distinguishing cold or `PROT_NONE` faults from prefaulted protection faults on both `amd64` (`PF_PROT`) and `arm64` (`ESR` fault-status class).
  - Applies recorded fault presence uniformly to `SIGSEGV` and `SIGBUS` across both architectures via shared pending-fault tracking in `pkg/sentry/arch/signal_fault_xplat.go`, with guest signal-frame probe coverage in `e2e/gate_sigframe_test.go`.
- **Task pre-exec, exec, and exit hooks (`pkg/sentry/kernel`, `pkg/gvx`, `docs/architecture.md`)** (#408):
  - Adds lock-free atomic copy-on-write task hook registries (`RegisterTaskPreExecHook`, `RegisterTaskExecHook`, and `RegisterTaskExitHook`) returning idempotent unregister handles, dispatched along the `Task.run` state machine with concurrent sandbox isolation tests.
- **Linux 6.18 `io_uring` UAPI definitions (`pkg/abi/linux`)** (#406):
  - Adds the Linux 6.18 `io_uring` setup, feature, enter, register, opcode, SQE/CQE flag constants, and register argument structs in `pkg/abi/linux/iouring_xplat.go`, verified against `testdata/iouring_uapi.json`.

## Archived Releases

Older release notes are split by version range in `changelogs/`:

- [`changelogs/v0.30-v0.39.md`](changelogs/v0.30-v0.39.md) (`v0.30.10002026112300` through `v0.39.10012026120704`)
- [`changelogs/v0.20-v0.29.md`](changelogs/v0.20-v0.29.md) (`v0.20.10002026111600` through `v0.29.10002026112300`)
- [`changelogs/v0.10-v0.19.md`](changelogs/v0.10-v0.19.md) (`v0.10.10002026110200` through `v0.19.10002026111600`)
- [`changelogs/v0.1-v0.9.md`](changelogs/v0.1-v0.9.md) (`v0.1.0` through `v0.9.10012026110200`)
