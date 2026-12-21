# Android Guest

This page covers the Android 16 guest of gvx on Windows. The guest runs the unmodified image `redroid/redroid:16.0.0_64only-latest`. The page gives the goals, the measured results, the run procedures, the limits, the Linux differences, the changes for every guest, and the gates.

## Goal and Roadmap (Descriptive Module)

The first Android release is done when four results hold on Windows. The list gives the four goals, and the table gives the status of each milestone.

- The image reaches `sys.boot_completed=1`.
- `adb` installs an `x86_64` app and an `arm64-v8a` app.
- The `gvx` viewer shows and controls the screen.
- Google Play services stay up from an image layer that the user adds.

| Milestone | Content | Status |
| :--- | :--- | :--- |
| Binder | `binder`, `binderfs`, and `ashmem`; the unmodified `servicemanager` answers a call | Implemented. See the binder gates. |
| First boot | Loop devices, APEX mounts, uevents, BPF maps, alarm timers, network, and `adb` | Implemented. The boot gate passes. BPF programs are inert. |
| Screen | `screenrecord`, `adb` screenshots and input, `uinput`, the VNC server of the image, multi-touch, and the viewer on Android | Partly. `screenrecord`, `adb` screenshots, and input work on this commit. The branch does not implement `uinput` or the VNC server of the image. |
| Viewer | `ggfx` and `ggwd` window that shows a VNC server of a Linux guest | Separate track |
| Decoder start | `virgl` decoder on `ggfx`; one clear and one triangle from unmodified Mesa | Separate track |
| Guest GPU | Decoder behind `virtgpu.Renderer`; PRIME; WHPX blob memory | Separate track |
| Apps | `arm64-v8a` apps through the translator of the image; Google Play services gate | Partly. `adb install` of Termux, Termux:X11, and Cromite worked in the tests of 2026-11-27 with an earlier build. No test covers the `arm64-v8a` install or Google Play services. |

## Measured Results (Reference Module)

The table lists the values of a measurement of 2026-11-28 with an earlier build. The measurement used a Windows host with the `whpx` backend and the image digest in the table. CI does not run the boot gate. The gate is opt-in through `GVX_E2E_ANDROID=1`, pulls the image from a registry, and needs the `whpx` or `hvf` backend.

| Measurement | Result |
| :--- | :--- |
| Date and build | 2026-11-28, an earlier build |
| Host and backend | Windows 11, `whpx` backend |
| Image | `redroid/redroid:16.0.0_64only-latest`, manifest digest `sha256:7b1e389bd15f37af3bcd06138f5b2ffa7cfba4332bd5ef54c53e99c2f160a15b` |
| Boot without a volume | `sys.boot_completed=1` after 73 s, 73 s, and 93 s in three runs. All 13 gate rows pass in each run. |
| First boot with a new `/data` volume | `sys.boot_completed=1` after 93 s |
| Second boot with the same volume | `sys.boot_completed=1` after 29 s. The second boot keeps a file that `adb` wrote in the first boot. |
| `adb shell id` over host port 5655 | `uid=2000(shell) gid=2000(shell) groups=2000(shell),1011(adb)` |
| `ro.build.version.release` and `ro.build.version.sdk` | `16` and `36` |
| `ro.product.cpu.abilist` | `x86_64,arm64-v8a` |
| `uname -r` in the guest | `5.4.289-gvisor` |

The app tests ran on the same build. They used a `/data` volume that holds Termux, Termux:X11, and a Debian 13 userland with LXQt.

| App test | Result |
| :--- | :--- |
| Framework restart (`stop`, then `start`) | `system_server` starts with a new PID (337, then 1698), and the launcher draws. |
| Desktop mode (procedure below) | The task has `mode=freeform`. The window has a title bar with minimize, maximize, and close buttons. |
| Plain `am start` in desktop mode | The window opens full screen (`mode=fullscreen`), with the taskbar. |
| Desktop settings after a new boot with the same volume | `enable_freeform_support` is 1, and `persist.wm.debug.desktop_mode` is `true`. |
| Screenshot and input | `adb exec-out screencap -p` gives a PNG screenshot (run in Git Bash). `input text` and `input keyevent` through `rungvx exec` type into Termux. |

## Run Procedure (Procedural Module)

The first procedure starts the image and connects `adb` to it. The desktop mode procedure follows, and it needs a guest that has booted.

> [!IMPORTANT]
> The option `-android-devices` adds kernel devices and interfaces, and it is off by default.
> A sandbox that runs with the option refuses checkpoint and restore.
> The guest enforces no SELinux policy, and it runs no program that `bpf(2)` loads.

1. Run the sandbox with `--name android --control`, `-android-devices`, `-v NAME:/data`, and `-p 127.0.0.1:5555:5555`.
2. Repeat `rungvx exec -n android /system/bin/getprop sys.boot_completed` in a second terminal until it prints `1`.
3. Connect with `adb connect 127.0.0.1:5555`.
4. Verify that `adb shell getprop ro.build.version.release` prints `16`.

```
rungvx run --name android --control -android-devices -v androiddata:/data -p 127.0.0.1:5555:5555 redroid/redroid:16.0.0_64only-latest androidboot.use_memfd=true
rungvx exec -n android /system/bin/getprop sys.boot_completed
adb connect 127.0.0.1:5555
adb shell getprop ro.build.version.release
```

### Desktop mode (Procedural Module)

The desktop mode procedure needs a booted guest from the first procedure. The settings `enable_freeform_support` and `persist.wm.debug.desktop_mode` persist across a reboot that keeps the same `/data` volume. The measurement ran every command of this procedure through `rungvx exec`.

1. Set `enable_freeform_support` to `1` in the global settings.
2. Set `force_resizable_activities` to `1` in the global settings.
3. Set `persist.wm.debug.desktop_mode` to `true`.
4. Restart the framework with `stop`, then `start`.
5. Repeat `service check package` until it prints `found`.
6. Open the Settings activity in a freeform window.

```
rungvx exec -n android /system/bin/sh -c "settings put global enable_freeform_support 1"
rungvx exec -n android /system/bin/sh -c "settings put global force_resizable_activities 1"
rungvx exec -n android /system/bin/sh -c "setprop persist.wm.debug.desktop_mode true"
rungvx exec -n android /system/bin/sh -c "stop"
rungvx exec -n android /system/bin/sh -c "start"
rungvx exec -n android /system/bin/sh -c "service check package"
rungvx exec -n android /system/bin/sh -c "am start --windowingMode 5 -a android.settings.SETTINGS"
```

## Limits (Reference Module)

The table lists each limit, grouped by area. Rows that say Every guest also hold for guests that run without `-android-devices`.

| Area | Behavior in the guest | Reason or effect |
| :--- | :--- | :--- |
| Boot and system | The Android guest stores the real-time policies `SCHED_FIFO` and `SCHED_RR` per task. | The scheduler never reads the stored policy, so a task runs the same way with or without it. |
| Boot and system | The Android guest clears `SECBIT_KEEP_CAPS_LOCKED` and `SECBIT_NO_SETUID_FIXUP_LOCKED` from the argument of `PR_SET_SECUREBITS`. | The guest neither stores nor enforces these two locks, so a later call can change the flags again. |
| Boot and system | The guest stores `security.selinux` labels as ordinary extended attributes. It loads and enforces no SELinux policy. | Every guest. The owner of a file may set `security.selinux`. |
| Boot and system | `GVX_STRACE` applies to all sandboxes of the process. | Every guest. The first kernel of the process reads the value once, and later sandboxes use that value. |
| Boot and system | Two Android boots and a third guest that run at the same time can stop one boot. | WHPX returned HRESULT `0x800705aa` in a recorded network test. Run one Android sandbox at a time on Windows. |
| Boot and system | Every uevent datagram reports multicast group 1 in its source address, including a unicast reply. | Linux reports group 0 for a unicast reply (`netlink(7)` ties a nonzero `nl_groups` to multicast). No source shows that ueventd sends a request, so the difference has no known effect. |
| Boot and system | `/proc/sys/kernel/kptr_restrict` and `/proc/sys/vm/mmap_rnd_bits` store their values only. | Only an Android guest has these files. |
| Boot and system | `userfaultfd` returns `ENOSYS` in both syscall tables. | Every guest. |
| Network | `accept_ra_defrtr`, `use_tempaddr`, and `disable_ipv6` accept any int32 value. | Only an Android guest has these files. Each file stores a value, and no network stack code reads it. A value of 1 in `disable_ipv6` does not disable IPv6. |
| Network | The IPv6 `base_reachable_time_ms` and `retrans_time_ms` files store values only. | Only an Android guest has the IPv6 files, and no stack code reads their keys. The IPv4 files of the same names exist on every guest (`ipv4NeighInts` in `netconf_xplat.go`). |
| Network | The branch adds no IPv6 `conf/all` or `conf/default` file. | Only the per-link directories gain files. |
| Network | On an Android guest, a routing rule accepts the UID range `0-0` only, and the rule applies to every UID. | On an Android guest, other ranges give `EOPNOTSUPP`. On other guests, every valid range gives `EOPNOTSUPP`. A range with a wrong length, or a start above the end, gives `EINVAL` on every guest. |
| Network | The rule dump omits `FRA_UID_RANGE`. | Every guest. The rule engine has no UID field, so it cannot report a range. |
| Network | Every address carries `IFA_F_PERMANENT`, and `IFA_CACHEINFO` holds infinite lifetimes. | Every guest. gvx has no address lifetimes, so every address is permanent. |
| Network | A ping gets no echo reply through the NAT. | Every guest with `-net=nat`. The NAT has no ICMP echo relay, and the gate expects no reply. |
| Network | `FRA_IP_PROTO`, `FRA_SPORT_RANGE`, `FRA_DPORT_RANGE`, `FRA_TUN_ID`, and `FRA_SUPPRESS_IFGROUP` give `EOPNOTSUPP`. A nonzero `FRA_L3MDEV` does too. | Every guest. |
| Network | The network stack sets no maximum on policy rules. | Every guest. Each `AddRule` copies the rule list. The branch leaves this older limit in `pkg/tcpip` unchanged. |
| Network | The netfilter code ignores a message shorter than its generic header. | Every guest. The guest sends no error reply. |
| Memory | In boots of 2026-11-27 with an earlier build, `lmkd` received memory events and closed no app. | The memory file models the stall: `some` starts at 80 percent and `full` at 90 percent of the committed fill. No run on this commit repeats this test. |
| Memory | The `cpu` and `io` pressure files always read 0. | Their triggers never fire, so `lmkd` sees memory stall only. |
| Memory | The PSI averages (`avg10`, `avg60`, `avg300`) and the totals keep their last values while the sandbox has no armed trigger. | No monitor runs without a trigger. |
| Memory | A sandbox holds at most 64 armed PSI triggers. The PSI files have mode `0666`. | A write that would arm a 65th trigger gives `ENOMEM`. |
| Memory | A write longer than 32 bytes to an armed PSI file gives `EINVAL` before `EBUSY`. | The size test runs before the armed test. |
| Memory | Every guest. The memory guard uses the `-memory` value as its limit. Without `-memory`, it uses the host RAM. | At the limit, the guard sends `SIGKILL` to the init process of the sandbox, which ends the sandbox. The guard kills the sandbox without closing an app first. |
| Memory | `/proc/vmstat` reports 0 for `nr_dirty` and `nr_writeback`. | The dirty accounting covers every sandbox of the process, so the file does not report it. |
| Memory | On Windows, every guest. `MemoryFile.TotalUsage` returns the known committed span. | The count omits pages that the guest committed after the last usage scan. |
| Storage | Every guest with overlay. Copy-up of `security.selinux` sets the owner before it copies the xattr. | A mounter that is not the owner and has no `CAP_FOWNER` gets `EPERM`, and the copy-up stops. The root overlay mounts with root credentials (`boot_vfs.go:227`, `kernel_runner.go:379`). |
| Storage | With no root volume, `statfs` of the root reports 8.0 EiB free. | The upper layer is a tmpfs with no default size limit, so the memory guard is the only limit. Every guest without a root volume. |
| Storage | The umask applies before the VFS to a directory that has a default ACL. | The umask masks the inherited ACL before the VFS applies it. Every guest, because this applies to ext4lite and tmpfs. |
| Storage | `ext4ro` reads one directory of at most 16 MiB and at most 65536 records that name an inode. | A directory over 16 MiB gives `EUCLEAN` at mount. A directory with more than 65536 records that name an inode, including `.` and `..`, gives `EINVAL` at mount. |
| Storage | The directories that one `ext4ro` mount reads, in total, may not exceed the image size. | A total past the image size gives `EUCLEAN`. |
| Storage | The mapped data bytes of one `ext4ro` file may not exceed the image size. | A file that maps more data bytes than the image holds gives `EUCLEAN`. |
| Storage | An `ext4ro` mount scans at most 200000 inodes, 400000 directory entries, and depth 64. | A scan that passes a limit gives `EUCLEAN`. Each mount has its own inode cap. |
| Storage | `ext4ro` accepts only the incompat features `filetype`, `extents`, `64bit`, `flex_bg`, and `csum_seed`. | Another incompat feature gives `EINVAL` at mount. |
| Storage | `LOOP_SET_STATUS64` changes the offset, size limit, and name of a mounted loop device. | The ioctl refuses an unbound device (`ENXIO`) and an offset or size limit above the maximum (`EOVERFLOW`). It does not refuse a mounted device, so the capacity changes under the mount. |
| Storage | The loop block size accepts only 512, 1024, 2048, and 4096 bytes. | Any other size gives `EINVAL`. |
| Storage | The loop registry holds 256 loop devices. | Only `loop0` to `loop7` exist at boot. |
| Storage | The loop capacity read in `sectors()` uses `context.Background`. | A `/sys/block/loopN/size` read keeps waiting while the backing file blocks, because no context stops it. |
| Storage | Every guest. The `SetStat` path of ext4lite changes the size and the mode in two steps. | The size step runs first (`setstat.go:154`), and the mode step follows (`setstat.go:161-174`). A failure in the mode step leaves the new size. |
| Binder and shared memory | For a valid range, `ASHMEM_GET_PIN_STATUS` returns `ASHMEM_IS_PINNED`. | gvx never purges unpinned ranges, so the data stays valid. |
| Binder and shared memory | A binder process holds at most 32768 pending transaction buffers. | A call past this count fails as if the buffer space were full, with `BR_FAILED_REPLY` and `ENOSPC`. |
| Binder and shared memory | One binder transaction resolves at most 32768 descriptors, counted over its FD objects and FD arrays. | The driver refuses a further FD object as a bad descriptor, and it refuses an FD array that crosses the limit as a whole. |
| Binder and shared memory | `BC_FREE_BUFFER` closes the descriptors of a buffer only for the thread group that opened the binder file. | Any other caller leaves the descriptors installed. |
| Binder and shared memory | A binderfs mount holds at most 1048576 devices by default. | The `max=N` option sets another count. |
| BPF | BPF programs are inert. They load, pin, attach, and answer queries. | No BPF program of Android runs. The guest does not enforce the per-app controls that Android builds on these programs: the `INTERNET` permission, the data saver, and the per-app firewall. No test covers this. |
| BPF | `PROG_LOAD` accepts nine inert program types (socket filter, kprobe, sched cls and act, tracepoint, and four cgroup types) and `BPF_PROG_TYPE_CGROUP_DEVICE`. | The upstream loader accepts the device type, and the guest runs no program of that type. Other program types give `EINVAL`. |
| BPF | BPF map creation accepts eight map types: 1, 2, 5, 6, 9, 10, 11, and 25. | Other types give `EINVAL`. A map holds at most 1048576 entries and 64 MiB. |
| BPF | Each sandbox holds at most 4096 live BPF objects and 256 MiB of map and program bytes. | A new object past either limit fails with `ENOMEM`. `ENOSPC` means only that the sandbox has run out of identifiers. |
| Screen and media | In a test with an earlier build, `screenrecord` ignored `--time-limit` in the frame modes. | `SIGINT` stopped it in about 500 ms with status 0. No run on this commit repeats this test. |
| Screen and media | By the code, the `/proc/[pid]/fd` link of a DMA buffer names the heap device `/dev/dma_heap/system`. | The buffer reuses the dentry of the heap device. No test or run reads the link. |
| Screen and media | A DMA buffer request past the guest memory size gives `ENOMEM`. | The driver rounds each buffer up to a page. |
| Screen and media | The image stream mode does not work. | It starts the VNC server and `uinputd`. The branch has no `/dev/uinput` device, and the VNC frame import fails. |
| Screen and media | `screenrecord --output-format=raw-frames` reached about 15 frames per second in the app tests of 2026-11-27. | The code search finds no frame-rate cap. |
| Screen and media | Chromium cannot play H.264 video in this image. | The test of 2026-11-27 with an earlier build recorded `DECODER_ERROR_NOT_SUPPORTED`. No run on this commit repeats it. |
| Checkpoint | The checkpoint refuses a sandbox with the Android devices (`Config.AndroidDevices`). | The refusal wraps `ErrCheckpointExtensionUnsupported`. A checkpoint error names the first extension that refuses checkpoints, or `Config.AndroidDevices`. A restore error names each extension of the sandbox in order, with `Config.AndroidDevices` last. (`checkExtensionCheckpointGuard` and `checkpointRefusal` in `extension_runner.go`) |
| Checkpoint | Every guest that can checkpoint. A checkpoint saves the block device registry, whose state follows the build. | No test covers restore into another build. An Android sandbox refuses checkpoints. |

## Known Differences from Linux (Reference Module)

The binder rows below apply to the Android guest only. The second table lists the other differences from Linux, and its Guests column names the guests that show each difference.

| Binder area | Behavior in the guest |
| :--- | :--- |
| Buffer map on `fork` | The Sentry copies the buffer map on `fork`. Only the first address space has addresses for the buffer. |
| Poll readiness | `poll` reports readiness for the process, not for the calling thread. |
| `BINDER_FREEZE` device scope | The freeze covers one device, not all devices of the process. |
| File transfer | The driver refuses a binder file as a transaction descriptor, because a binder file could hold itself. The driver also refuses an `O_PATH` descriptor. No source verifies the Linux behavior. |
| Descriptors per transaction | A transaction carries at most 32768 descriptors. |
| Priority inheritance | The driver does not implement priority inheritance, and it ignores the scheduling fields of the flags. |
| Binder logs | The `binder_logs` files are empty. |
| `BINDER_FREEZE` caller | A process that can open a binder device can freeze a process on that device. The guest has no SELinux policy, so no policy blocks this call. |
| `TF_UPDATE_TXN` | The driver accepts the flag and ignores it. The driver does not replace an outdated one-way call. |

The other differences follow.

| Guests | Difference |
| :--- | :--- |
| Android guest only | A route socket accepts multicast groups 1 to 36 without a capability test. The socket sends events for groups 1, 5, 7, 9, and 11 only. A membership request for another group from 1 to 36 succeeds and sends no events. |
| Android guest only | A bind or add of a group without events joins nothing, and `NETLINK_LIST_MEMBERSHIPS` then omits that group. A membership request for a group above 36 gives `EINVAL`. |
| Other guests | On other guests, `SO_TIMESTAMP` on a netlink socket gives `ENOPROTOOPT`. The Android guest stores the flag and adds no timestamp message. |
| Every guest | Rename returns `EROFS` before the search permission of the old parent, in overlay, tmpfs, ext4lite, and hostfs. |
| Every guest with overlay | Copy-up changes the owner of the upper file before it copies the xattrs. A non-owner without `CAP_FOWNER` gets `EPERM`, and the copy-up stops. |
| Every guest | The Sentry keeps its own copy of `ds` and `es`. No platform updates it from the hardware. A task that loads `0x2b` into `ds` reads `ds=0` through `PTRACE_GETREGS` on WHPX and systrap. |
| Every guest | A tracer can store any selector with RPL 3 in `ds`, `es`, `fs`, or `gs`. A write of `0x63` into `fs` stays when the base is 0 and the real selector is nonzero. WHPX refuses a selector other than `0` or `0x2b` and sends `SIGSEGV` on the next return to user mode. |
| Every guest | A bpffs rename of a directory onto an existing empty directory returns `EEXIST`. |
| Every guest | A bpffs rename of one name onto another name of the same node returns `EEXIST`. |
| Every guest | Two hostfs tests fail inside a gvx Linux guest (a sandbox that runs the Go tests): `TestListingReportsTypeAndInodeOfEveryEntry` and `TestDirectoryLinkCountFollowsSubdirectories`. The `readdir` inode differs from the `lstat` inode, and a folder link count stays 2 after a new subfolder. A recorded run shows that both tests pass on Linux under WSL. No run on this branch repeats that result. |
| Every guest | Four ext4lite tests of hole punching, `FITRIM`, and host `ENOSPC` fail inside a gvx Linux guest (a sandbox that runs the Go tests). The guest file system does not return the space of punched holes. The race run of 2026-11-27 recorded this result, and no run on this branch repeats it. |

## Changes for Every Guest (Reference Module)

These changes apply to every guest, including guests that run without `-android-devices`. Each row names the Linux rule or man page for the change. Rows that name no man page say so.

| Change | Linux rule or man page |
| :--- | :--- |
| In ext4lite, unlink, rmdir, and rename of a missing name give `ENOENT` before the write permission test. A read-only volume gives `EROFS` first. | `unlink(2)`, `rmdir(2)`, and `rename(2)` list both errors. Follows the behavior of Linux. No man page verifies the order. |
| The ext4lite volume accepts and stores the `system.posix_acl_access` and `system.posix_acl_default` names. The access ACL takes part in permission decisions, and a new file takes the default ACL of its folder. The umask applies first and masks the inherited ACL. | `acl(5)`, the owner, named user, group, and other classes. No man page verifies default ACL support on ext4. |
| The owner of an ext4lite node does not read its ACL, so a damaged xattr block does not block the owner path walk. Other callers read the ACL and fail with `EUCLEAN` on a damaged block. | `acl(5)`, owner class: only the `ACL_USER_OBJ` entry decides access. |
| In ext4lite, `listxattr` skips an on-disk entry with an empty name. The two POSIX ACL entries keep their empty names. | Follows the behavior of Linux. No man page verifies this rule. |
| A connected `SOCK_SEQPACKET` socket gets the peer credentials of the client at connect, as `SOCK_STREAM` does. | `unix(7)` gives the `SO_PEERCRED` credentials in effect at `connect`, `listen`, or `socketpair`. The page does not name `SOCK_SEQPACKET`. |
| `/proc/[pid]/stat` field 28 (`startstack`) reports the start of the argument strings, for a reader that can trace the task. It reports 0 when the reader cannot trace the task or the task has no memory manager. The stat files in `/proc/[pid]/task` report 0. | `proc_pid_stat(5)` defines field 28 as the bottom of the stack. The value does not match that text. The intended meaning remains open. |
| The owner of the file, or a caller that acts as the owner, can set `security.selinux`. Other callers get `EPERM`. Other `security.*` names, except `security.capability`, still give `EOPNOTSUPP`. On file systems that run the write test first, a caller without write permission gets `EACCES`. | Follows the behavior of Linux. No man page verifies the owner rule. |
| `sched_get_priority_max` gives 99 and `sched_get_priority_min` gives 1 for `SCHED_FIFO` and `SCHED_RR`. Both give 0 for `SCHED_NORMAL`, `SCHED_BATCH`, `SCHED_IDLE`, and `SCHED_DEADLINE`. | `sched_get_priority_max(2)`: 1 to 99 for `SCHED_FIFO` and `SCHED_RR`, 0 for the other policies, and `EINVAL` for an unknown policy. |
| `timerfd_create` accepts `CLOCK_REALTIME_ALARM` and `CLOCK_BOOTTIME_ALARM`. The timer runs on `CLOCK_REALTIME` or `CLOCK_BOOTTIME`, because the sandbox never sleeps, so an alarm never wakes it. Without `CAP_WAKE_ALARM`, the call gives `EPERM`. Other flags give `EINVAL`. | `timerfd_create(2)`: `EPERM` for an alarm clock without `CAP_WAKE_ALARM`. `EINVAL` for invalid flags. |
| Every `RTM_NEWADDR` and `RTM_DELADDR` message sets `IFA_F_PERMANENT` in the `ifa_flags` byte of the address message header. It adds `IFA_FLAGS` and `IFA_CACHEINFO` attributes. `IFA_CACHEINFO` holds infinite lifetimes and zero timestamps. | `rtnetlink(7)`, `IFA_F_PERMANENT`. No man page verifies `IFA_FLAGS` or the infinite lifetime. |
| `RTM_NEWRULE` reads its attributes in ascending type order. The errno of a request with two bad attributes no longer depends on map order. | Follows the behavior of Linux. No man page verifies this rule. |
| The gvx code reads `GVX_STRACE` once per process, when a kernel starts. A spec that names only known calls enables those calls. A spec with an unknown name, such as `1` or `true`, enables every call. A bad spec never fails a sandbox, and the code does not cache its error. The setting applies to all sandboxes of the process. | No Linux rule. gvx diagnostic. |
| With debug logging on, the Sentry log gets a memory line every 30 seconds. Without debug logging, nothing changes. On Windows, the line also gives the committed memory of the memory file, and the private memory and working set of the host process. With `systrap`, freed pages keep their commit charge, so the committed value does not drop after a release. | No Linux rule. gvx diagnostic. |

## Gates (Reference Module)

The binder gates `TestE2EBinderMatchesLinux`, `TestE2EBinderTwoSandboxes`, and `TestE2EBinderOff` run on the automatic backend and on systrap. `TestE2EGateAndroidServiceManager` and `TestE2EGateAndroidBoot` run on the automatic backend only. A gate that uses WHPX or hvf fails when no hypervisor starts, unless the environment sets `GVX_ALLOW_NO_HYPERVISOR=1`.

### Binder gates (Reference Module)

The binder gates compare the guest with a reference trace from Linux. The trace comes from Linux 7.0.0-44-generic in QEMU with KVM, and `scripts/binderref/run.sh` records it. The gate compares 184 lines after the `REF-KERNEL` line. The probe `internal/acceptprog/binderprobe` runs 60 cases.

| Gate | Result |
| :--- | :--- |
| `TestE2EBinderMatchesLinux` | The probe output equals the reference trace on each backend. |
| `TestE2EBinderTwoSandboxes` | Two sandboxes in one process run five rounds. The second manager does not get `EBUSY`. Only the WHPX subtest skips. |
| `TestE2EBinderOff` | Without `-android-devices`, the probe stops at the mount of `binderfs` with `ENODEV`. |
| `TestE2EGateAndroidServiceManager` | With `GVX_E2E_ANDROID=1`, the unmodified `servicemanager` and `service` programs of the image run over binder. |

### Boot gate (Reference Module)

`TestE2EGateAndroidBoot` starts the image with `-android-devices` and waits for `sys.boot_completed=1` through the control socket. The gate waits 30 s after the boot and then runs one probe for each row. The 13 rows are packages, services, crashes, activity, kernel, codecs, recording, provisioning, rules, table, dns, tcp, and validation. It runs only with `GVX_E2E_ANDROID=1` on an `amd64` host with the automatic backend `whpx` or `hvf`, and it skips when the environment sets `GVX_E2E_OFFLINE=1`.

### Probes without the image (Reference Module)

The tests below run the probe programs of `internal/acceptprog` in a guest, and they do not start the Android image. The loop, BPF, and DMA heap probes run with the Android devices, and their `Off` tests run without them.

| Area | Tests | Probe |
| :--- | :--- | :--- |
| Device listing | `TestE2EAndroidDeviceListing` | `devlistprobe` |
| Loop devices | `TestE2ELoopProbe`, `TestE2ELoopOff` | `loopprobe` |
| BPF | `TestE2EBPFProbe`, `TestE2EBPFOff` | `bpfprobe` |
| DMA heap | `TestE2EDMAHeapProbe`, `TestE2EDMAHeapOff` | `dmaheapprobe` |
