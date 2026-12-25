# Android Guest

This page describes the Android 16 guest on Windows. It states the goal, the roadmap, the limits, the differences from Linux, and the results of the binder gates. The probe section at the end records the first missing kernel interfaces of an unmodified build of `rungvx`.

## Goal and Roadmap (Descriptive Module)

The first Android release is done when four results hold on Windows. The image reaches `sys.boot_completed=1`. `adb` installs an `x86_64` app and an `arm64-v8a` app. The `gvx` viewer shows and controls the screen. Google Play services stay up from an image layer that the user adds.

The first three milestones form the current work. Each later milestone needs its own plan.

| Milestone | Content | Status |
| :--- | :--- | :--- |
| Binder | `binder`, `binderfs`, and `ashmem`; the unmodified `servicemanager` answers a call | Implemented. See the binder gates below. |
| Viewer | `ggfx` and `ggwd` window that shows a VNC server of a Linux guest | Separate library track |
| Decoder start | `virgl` decoder on `ggfx`; one clear and one triangle from unmodified Mesa | Separate library track |
| First boot | Loop devices, APEX mounts, uevents, eBPF maps, alarm timers, cgroup paths; `adb shell` | Needs its own plan |
| Screen | `uinput`, the VNC server of the image, multi-touch, and the viewer on Android | Needs its own plan |
| Guest GPU | Decoder behind `virtgpu.Renderer`; PRIME; WHPX blob memory | Needs its own plan |
| Apps | `arm64-v8a` apps through the translator of the image; Google Play services gate | Needs its own plan |

## Limits (Descriptive Module)

The guest is not a full Android boot. The guest has no property service, and `/init` stops with `Failed to initialize property area`. The guest has no SELinux, so every binder transaction carries one fixed security label. Checkpoint and restore refuse a sandbox that enables the Android devices.

## Known Differences from Linux (Reference Module)

The binder driver keeps the following differences from Linux. Each row states the behavior of the guest.

| Area | Behavior in the guest |
| :--- | :--- |
| Buffer map on `fork` | The Sentry copies the buffer map on `fork`. Only the first address space has addresses for the buffer. Linux does not copy the map. |
| Poll readiness | `poll` reports readiness for the process, not for the calling thread. |
| `BINDER_FREEZE` | The freeze covers one device, not all devices of the process. |
| File transfer | A binder file description cannot be sent through binder. Linux allows it, but the description could then hold a reference to itself. |
| Descriptors per transaction | A transaction carries at most 32768 descriptors. |
| Errors with two faults | A call with two faults can report a different errno than Linux. |
| Priority inheritance | Not implemented. The scheduling fields of the flags are ignored. |
| Security label | Every transaction uses the constant `u:r:gvx:s0`, because the guest has no SELinux. |
| Binder logs | The `binder_logs` files are empty. |
| `BINDER_FREEZE` | Any process of the sandbox can freeze another process. The guest has no SELinux, so no policy blocks this call. |
| `TF_UPDATE_TXN` | The driver accepts the flag and ignores it. An outdated one-way call is not replaced. |
| Buffer fragmentation | The search for free space is linear in the number of free blocks. |

## Binder Gates (Reference Module)

The probe `internal/acceptprog/binderprobe` runs 60 cases. The gate `TestE2EBinderMatchesLinux` compares the output of the guest with the reference trace `e2e/testdata/binder/linux.trace`. The trace comes from Linux 7.0.0-44 in QEMU with KVM, and `scripts/binderref/run.sh` records it. The gate compares 184 lines after the `REF-KERNEL` line, on WHPX and systrap.

| Gate | Result |
| :--- | :--- |
| `TestE2EBinderMatchesLinux` | The probe output equals the reference trace on each engine. |
| `TestE2EBinderTwoSandboxes` | Two sandboxes in one process run in rounds. Each sets its own context manager, and the second does not get `EBUSY`. It skips on WHPX. |
| `TestE2EBinderOff` | Without `-android-devices`, the probe stops at the mount of `binderfs` with `ENODEV`. |
| `TestE2EGateAndroidServiceManager` | With `GVX_E2E_ANDROID=1`, the unmodified `servicemanager` and `service` programs of `redroid/redroid:16.0.0_64only-latest` run over binder. |

## Probe (Reference Module)

The runs below predate the binder devices. The `/dev/binder` line records the guest state before the binder work.

Commit 6b71a608 ran the image `redroid/redroid:16.0.0_64only-latest` in three runs. The log shows the backend `platform=whpx`, and the runs took place on 2026-11-24.

| Run | Line | Interface | Milestone |
| :--- | :--- | :--- | :--- |
| 1 | Line 11: `linker: Warning: failed to find generated linker configuration from "/linkerconfig/ld.config.txt"` | `/linkerconfig/ld.config.txt` (missing file) | First boot (inferred from APEX linker config) |
| 1 | Line 12: `WARNING: linker: Warning: failed to find generated linker configuration from "/linkerconfig/ld.config.txt"` | `/linkerconfig/ld.config.txt` (missing file) | First boot (inferred from APEX linker config) |
| 1 | Line 13: `Binder driver '/dev/binder' could not be opened. Error: 2 (No such file or directory) Opening '/dev/binder' failed. Terminating.` | `/dev/binder` (missing file, fatal) | Binder |
| 1 | Line 14: `libc: Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid 1 (servicemanager), pid 1 (servicemanager)` | `SIGABRT` of servicemanager (fatal, follows line 13) | Binder |
| 2 | Line 11: `linker: Warning: failed to find generated linker configuration from "/linkerconfig/ld.config.txt"` | `/linkerconfig/ld.config.txt` (missing file) | First boot (inferred from APEX linker config) |
| 2 | Line 12: `WARNING: linker: Warning: failed to find generated linker configuration from "/linkerconfig/ld.config.txt"` | `/linkerconfig/ld.config.txt` (missing file) | First boot (inferred from APEX linker config) |
| 3 (`--name probe3 --control`) | Kernel log line 13: `[    0.073844] <3> init: mkdir("/dev/pts", 0755) failed File exists` | `/dev/pts` (mkdir) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 14: `[    0.073893] <3> init: mount("devpts", "/dev/pts", "devpts", 0, NULL) failed Device or resource busy` | `devpts` mount on `/dev/pts` | None named |
| 3 (`--name probe3 --control`) | Kernel log line 15: `[    0.073909] <3> init: mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL) failed No such device` | `selinuxfs` mount on `/sys/fs/selinux` | None named |
| 3 (`--name probe3 --control`) | Kernel log line 16: `[    0.073922] <3> init: mknod("/dev/kmsg", S_IFCHR \| 0600, makedev(1, 11)) failed File exists` | `/dev/kmsg` (mknod) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 17: `[    0.073933] <3> init: mknod("/dev/random", S_IFCHR \| 0666, makedev(1, 8)) failed File exists` | `/dev/random` (mknod) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 18: `[    0.073941] <3> init: mknod("/dev/urandom", S_IFCHR \| 0666, makedev(1, 9)) failed File exists` | `/dev/urandom` (mknod) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 19: `[    0.073952] <3> init: mknod("/dev/ptmx", S_IFCHR \| 0666, makedev(5, 2)) failed File exists` | `/dev/ptmx` (mknod) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 20: `[    0.073960] <3> init: mknod("/dev/null", S_IFCHR \| 0666, makedev(1, 3)) failed File exists` | `/dev/null` (mknod) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 22: `[    0.074301] <6> init: Unable to open /lib/modules, skipping module loading.` | `/lib/modules` (open) | None named |
| 3 (`--name probe3 --control`) | Kernel log line 27: `[    0.296970] <2> init: Failed to initialize property area` | Init property area | None named |

The same host start messages (lines 1, 2, 3, 5, and 8) appear in all three runs, also in run 2 that exited with 0, and this table omits them.

Run 2 printed `Linux gvx 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 x86_64 Toybox`, which shows that the bootstrap linker and bionic run on the unmodified build.

| Run | Command | Exit code |
| :--- | :--- | ---: |
| 1 | `--entrypoint /system/bin/servicemanager` | 134 |
| 2 | `--entrypoint /system/bin/bootstrap/linker64 /system/bin/toybox uname -a` | 0 |
| 3 | Image default entrypoint, with `androidboot.use_memfd=true` | 129 |
| 3 (`--name probe3 --control`) | Image default entrypoint, with `androidboot.use_memfd=true` | 129 |

Exit code 129 means that the guest init asked for a restart.
