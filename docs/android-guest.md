# Android Guest

This page covers the Android 16 guest of gvx on Windows. The guest runs the unmodified image `redroid/redroid:16.0.0_64only-latest`. The page gives the goals, the measured results, the run procedures, the limits, the Linux differences, the changes for every guest, and the gates.

## Goal and Roadmap (Descriptive Module)

The first Android release is done when four results hold on Windows. The list gives the four goals, and the table gives the status of each milestone. A row without a date gives the status on 2026-12-21.

- The image reaches `sys.boot_completed=1`.
- `adb` installs an `x86_64` app and an `arm64-v8a` app.
- The `gvx` viewer shows and controls the screen.
- Google Play services stay up from an image layer that the user adds.

| Milestone | Content | Status |
| :--- | :--- | :--- |
| Binder | `binder`, `binderfs`, and `ashmem`; the unmodified `servicemanager` answers a call | Implemented. See the binder gates. |
| First boot | Loop devices, APEX mounts, uevents, BPF maps, alarm timers, network, and `adb` | Implemented. The boot gate passes. BPF programs are inert. |
| Screen | `screenrecord`, `adb` screenshots and input, `uinput`, the VNC server of the image, multi-touch, and the viewer on Android | Partly: `screenrecord`, `adb` screenshots, and `adb` input work. In runs of 2026-12-21, `uinput`, the event files, and multi-touch through `input.touch` worked (see [Input Devices](#input-devices)). The VNC server of the image shows the screen on the GPU path only. In the same runs on the GPU path, the viewer showed the screen and sent touches through `input.touch`. The gate tool `sendkeys` sent a key and a tap over RFB with the `rfb` package of that viewer. |
| Viewer | `ggfx` and `ggwd` window that shows a VNC server of a Linux guest | Implemented in the separate module `gvx-viewer`, which is not part of this tree yet. In runs of 2026-12-21 with the Android image, the viewer showed the screen and sent two touch contacts. On 2026-12-21, the VNC guest gate with a Debian guest printed `VIEWER-GATE-OK`. |
| Decoder start | `virgl` decoder on `ggfx`; one clear and one triangle from unmodified Mesa | Implemented on Windows with `whpx`. The worker draws the launcher of the unmodified image with this decoder. See [GPU Path on Windows](#gpu-path-on-windows). |
| Guest GPU | Decoder behind `virtgpu.Renderer`; PRIME; WHPX blob memory | Implemented on Windows with `whpx` in the `virgl` mode, with PRIME. Blob memory and `venus` stay open on Windows. See [GPU Path on Windows](#gpu-path-on-windows). |
| Apps | `arm64-v8a` apps through the translator of the image; Google Play services gate | Partly. `adb install` of Termux, Termux:X11, and Cromite worked in the tests of 2026-11-27 with an earlier build. In the app tests of 2026-11-28 with an earlier build, Termux ran LXQt on Termux:X11. On 2026-12-30, a privileged test app from an [own image layer](#apps-in-the-image-procedural-module) worked. No test covers the `arm64-v8a` install or Google Play services. |

## Measured Results (Reference Module)

The table lists the values of the measurement of 2026-12-21. The measurement used a Windows host with the `whpx` backend and the image digest in the table. CI does not run the boot gate. The gate is opt-in through `GVX_E2E_ANDROID=1`, pulls the image from a registry, and needs the `whpx` or `hvf` backend.

| Measurement | Result |
| :--- | :--- |
| Date and build | 2026-12-21, a build of the complete Android series before its merge |
| Host and backend | Windows 11, `whpx` backend |
| Image | `redroid/redroid:16.0.0_64only-latest`, manifest digest `sha256:7b1e389bd15f37af3bcd06138f5b2ffa7cfba4332bd5ef54c53e99c2f160a15b` |
| Boot without a volume | `sys.boot_completed=1` after 119 s, 73 s, and 64 s in three runs of the boot gate. All 13 gate rows pass in each run. Other programs loaded the host in each run, most of all in the first one. |
| First boot with a new `/data` volume | `sys.boot_completed=1` after 64 s |
| Second boot with the same volume | `sys.boot_completed=1` after 27 s. The second boot keeps a file that `adb` wrote in the first boot. |
| `adb shell id` over host port 5655 | `uid=2000(shell) gid=2000(shell) groups=2000(shell),1011(adb),1007(log),1004(input),3003(inet),3002(net_bt),3001(net_bt_admin),1028(sdcard_r),1015(sdcard_rw),3006(net_bw_stats),3009(readproc),3011(uhid),1078(ext_data_rw),1079(ext_obb_rw),3012(readtracefs)` |
| `ro.build.version.release` and `ro.build.version.sdk` | `16` and `36` |
| `ro.product.cpu.abilist` | `x86_64,arm64-v8a` |
| `uname -r` in the guest | `5.4.289-gvisor` |

The app tests ran on 2026-11-28 with an earlier build, and no run of 2026-12-21 repeats them. They used a `/data` volume that holds Termux, Termux:X11, and a Debian 13 userland with LXQt.

| App test | Result |
| :--- | :--- |
| Framework restart (`stop`, then `start`) | `system_server` starts with a new PID (337, then 1698), and the launcher draws. |
| Desktop mode (procedure below) | The task has `mode=freeform`. The window has a title bar with minimize, maximize, and close buttons. |
| Plain `am start` in desktop mode | The window opens full screen (`mode=fullscreen`), with the taskbar. |
| `proot` in default mode, with its seccomp filter | A login shell, `dpkg --version`, `ls`, `id`, `dpkg -l` (366 packages), and `apt-get -s install --reinstall hostname` each exit with status 0. |
| LXQt on Termux:X11 through `proot-distro`, default mode | `lxqt-session`, `lxqt-panel`, `openbox`, `pcmanfm-qt`, and `qterminal` run. The desktop, the panel, and two windows draw. |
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

### Apps in the Image (Procedural Module)

The image contains no Google apps, and `gvx` does not supply them. The command `rungvx image append` puts a layer with your own apps above the image. The original image stays unchanged.

On 2026-12-30, Android 16 started a test app from such a layer as a privileged app with the permission `INSTALL_PACKAGES`. An update with `pm install -r` kept these rights. No test covers Google Play services.

> [!IMPORTANT]
> Use the path `system/product` in the layer. `/product` is a link in the image, and the command refuses a folder in its place.

1. Put each app in `layer/system/product/priv-app/NAME/NAME.apk`. Its native code must be for `x86_64`.
2. Put the permission files and other settings of the apps in `layer/system/product/etc`.
3. Create the image.

   ```sh
   rungvx pull redroid/redroid:16.0.0_64only-latest
   rungvx image append redroid/redroid:16.0.0_64only-latest ./layer my/android:apps
   ```

4. Start `my/android:apps` in place of the original image.

## GPU Path on Windows

This section covers the host GPU path of the Android guest on Windows (`-gpu virgl`). Mesa in the guest sends `virgl` commands to the render node `/dev/dri/renderD128`, and a worker process draws them with Direct3D 11. The modules below give the host parts, the run procedure, the limits, and the measured runs.

### Host Parts and Confinement (Descriptive Module)

Three host parts serve the GPU of one sandbox. The table gives the place of each part, and the confinement or the memory isolation that applies to it.

| Part | Place | Confinement or isolation |
| :--- | :--- | :--- |
| Render node | The Sentry of the sandbox, in the `rungvx` process | The sandbox makes a committed section for each `virgl` resource, and the guest maps it. The worker never maps guest memory: each transfer copies the rows of its box over the pipes. |
| Worker | `gvx-gpu-renderer.exe`, a helper process that the sandbox starts before the host lockdown | A Job Object with UI limits, and a restricted token at the low integrity level. The job ends the worker after an unhandled exception. The worker inherits only its request, reply, and stderr pipes, and it gets a scrubbed environment. |
| Compiler process | `gvx-gpu-renderer.exe --compiler`, a child process of the worker | A token at the untrusted integrity level, so the process cannot open the worker to read or change it. A nested job holds one process with 1 GiB of committed memory. The handle list holds only the two pipes. |

The worker serves the protocol `GPU1` with the `virgl` decoder of `ggfx` on one Direct3D 11 device. It opens the hardware adapter first, and it opens WARP, the software adapter of Windows, when that fails. One goroutine on one OS thread serves every guest context of the sandbox. A command that the decoder refuses ends only its guest context. A frame that breaks the protocol, or a panic of the decoder, ends the worker.

With this worker, the render node serves PRIME export and import. An export makes a DMA buffer file, and an import in another DRM file attaches the resource to the context of that file. The sync files of the render node answer `SYNC_IOC_FILE_INFO` and `SYNC_IOC_MERGE`, and `EXECBUFFER` accepts an input fence. The GPU client of the sandbox bounds the bytes of the copies in flight to 128 MiB.

The device compiles each HLSL stage in the compiler process, not in the worker. The worker starts the process at the first compile, and again at the next compile after each end of it. One compile has a time limit of 5 s, with a cumulative 15 s compile budget per `SUBMIT`. Timed-out compiles are not retried; an unexpected compiler process exit retries once in a new process while budget remains. The device records compile errors, full-budget timeouts, and repeated crashes, and does not compile that text again. The record holds at most 256 texts and the first 4 KiB of each error text.

The decoder draws points, lines, and triangles. The optimizer of the HLSL compiler can make output that the validator of the compiler refuses. The compile then ends with an internal compiler error, and the compiler process compiles the text once more without optimization. Both compiles belong to one try.

The GPU client of the sandbox loses the renderer on a protocol fault, an end of file, a worker exit, or a reply timeout. It then ends the job of the worker, which also ends the compiler process. Each pending and later GPU call of the guest fails with `EIO`, and the client never starts a second worker. After each request, the worker asks the decoder whether the host removed or reset the device. On a loss, the worker logs the reason and ends with exit code 8 (`gpuproto.ExitDeviceLost`). It opens no second device, so one sandbox causes at most one reset of the host GPU.

### GPU Run Procedure (Procedural Module)

This procedure builds `rungvx` with the GPU extension and the worker, and it boots the image on the GPU path. It needs a Windows host with the `whpx` backend, and Git Bash. Git Bash rewrites an argument that starts with `/`, such as `/system/bin/getprop`, unless `MSYS_NO_PATHCONV` is 1. The renderer search of `rungvx` finds the worker in `gvx-gpu-renderer/bin` beside `rungvx.exe`; `-gpu-renderer` and `GVX_GPU_RENDERER` name another path.

> [!IMPORTANT]
> The `replace` line of the worker module names a fork of `ggfx` with the `virgl` decoder for this worker.
> Run each `go` command of the worker module with `GOWORK=off`.

1. Open Git Bash at the root of the gvx tree.
2. Set `MSYS_NO_PATHCONV=1`.
3. Change to the folder `ext`.
4. Build `rungvx` with `-tags ext_all`, as the measured runs did.
5. Build the worker to `gvx-gpu-renderer/bin/gvx-gpu-renderer.exe` beside `rungvx.exe`, with `GOWORK=off`.
6. Run the sandbox with `--name android`, `--control`, `-android-devices`, `-gpu virgl`, `androidboot.use_memfd=true`, `androidboot.redroid_gpu_mode=host`, and `androidboot.redroid_gpu_node=/dev/dri/renderD128`.
7. Open a second Git Bash terminal in the folder `ext`.
8. Set `MSYS_NO_PATHCONV=1` in the second terminal.
9. Repeat `getprop sys.boot_completed` in the second terminal until it prints `1`.
10. Verify that `getprop ro.hardware.egl` prints `mesa`.
11. Verify that the `GLES` line of `dumpsys SurfaceFlinger` names `virgl` and the host adapter.

```
# First terminal, at the root of the gvx tree
export MSYS_NO_PATHCONV=1
cd ext
go build -trimpath -buildvcs=false -ldflags="-buildid=" -tags ext_all ./cmd/rungvx
cd workers/gpu-renderer-windows
GOWORK=off go build -trimpath -buildvcs=false -ldflags="-buildid=" -o ../../gvx-gpu-renderer/bin/gvx-gpu-renderer.exe .
cd ../..
./rungvx run --name android --control -android-devices -gpu virgl redroid/redroid:16.0.0_64only-latest androidboot.use_memfd=true androidboot.redroid_gpu_mode=host androidboot.redroid_gpu_node=/dev/dri/renderD128
```

```
# Second terminal, in the folder ext
export MSYS_NO_PATHCONV=1
./rungvx exec -n android /system/bin/getprop sys.boot_completed
./rungvx exec -n android /system/bin/getprop ro.hardware.egl
./rungvx exec -n android /system/bin/dumpsys SurfaceFlinger | grep GLES
```

### GPU Limits and Measured Runs (Reference Module)

The first table lists the limits of the GPU path on Windows. The second table lists the measured runs of 2026-12-21 on a host with an NVIDIA GeForce GTX 1660 Ti. Four rows come from an earlier build, a test build, or the review of the decoder, and each of these rows says so. The Screen row of the status table and the VNC server row of [Limits](#limits-reference-module) give the VNC server results of both paths.

| Limit | Reason or effect |
| :--- | :--- |
| Only `-gpu virgl` on the `whpx` backend runs on Windows. | `-gpu venus` and the `systrap` backend fail with a platform error. Blob memory stays open on Windows. |
| One shader compile times out after 5 s (`compilerTimeLimit`), with a cumulative 15 s compile budget per `SUBMIT`. | Timed-out compiles are not retried (only unexpected compiler process crashes retry once). This keeps worst-case compile time below the client submit timeout (30 s) so a slow shader fails only its own context rather than killing the worker. |
| The renderer does not restart after a loss. The worker does not fall back to WARP after a device loss. | Each GPU call of the guest fails with `EIO` until the sandbox ends. The sandbox and its other services stay up. |
| Worker and compiler processes use protected restrictive DACLs with explicit `OWNER RIGHTS` (`D:P(A;;GA;;;SY)(A;;0x101000;;;OW)` for processes, `D:P(A;;GA;;;SY)(A;;0x100000;;;OW)` for threads) in addition to Low/Untrusted integrity levels and Job Objects. | Explicit `OWNER RIGHTS` revokes implicit `WRITE_DAC`/`READ_CONTROL` and restricts same-user access to wait/limited-query, preventing sibling sandboxes from hijacking each other's worker or compiler processes. |
| The worker enforces `-gpu-memory-limit` through its Windows Job Object (`JOB_OBJECT_LIMIT_JOB_MEMORY`), Go's soft memory limit (`debug.SetMemoryLimit`), and render-node resource accounting. | The Job Object also caps active processes (`ActiveProcessLimit=2`: worker plus one compiler child). |
| The decoder draws lines and points of 1 pixel only, and it does not smooth them. | It refuses a larger line width, a larger point size, a line stipple, the last pixel of a line, and a point sprite coordinate. A refused draw call ends its guest context. |
| CI cross-builds and vets the worker module for `windows/amd64` and `windows/arm64`, and runs its Direct3D 11 WARP test suite on `windows-latest` in `ext.yml`. | The module stays outside `ext/go.work`, and its `replace` line names a fork of `ggfx` carrying the `virgl` decoder (`virgl.CompileStage`, `virgl.DeviceOptions.Compile`, `virgl.NewDeviceDecoder`) until upstreamed. |
| No test removes a hardware device. | Direct3D 11 has no call that removes a device, and a forced timeout detection and recovery resets the GPU of the whole host. A test removes a WARP device with an out-of-range copy. |
| The allocator service of the image (`allocator@2.0-service`) stops with `SIGFPE` (`FPE_INTDIV`) in `gralloc.gbm.so`, about 13 s after it starts. | Each of the three GPU path runs of 2026-12-21 had one such signal. A run of an earlier build with a request log showed it after the export of a 4 x 4 resource with a 16-byte stride. The replies to that `RESOURCE_CREATE` and `PRIME_HANDLE_TO_FD` had no field of 0, and two earlier exports of the same thread succeeded. The service starts again and serves later requests. The software path uses the gralloc module `redroid` and has no such signal. |

| Run | Result |
| :--- | :--- |
| GPU path boot, with the arguments of the procedure, `androidboot.use_redroid_stream=1`, `androidboot.use_redroid_vnc=1`, and a published port for 5900 | `sys.boot_completed=1` after 53 s, 54 s, and 59 s in three runs. `ro.hardware.egl` is `mesa`, and `ro.hardware.gralloc` is `gbm`. |
| `dumpsys SurfaceFlinger` on the GPU path | `GLES: Mesa, virgl (NVIDIA GeForce GTX 1660 Ti), OpenGL ES 2.0 Mesa 24.0.8` |
| Software path boot (no `-gpu`, and only `androidboot.use_memfd=true`) | `sys.boot_completed=1` after 59 s, with `angle` on SwiftShader. No worker process started. |
| Screen captures of the two paths | Both captures have 720 x 1280 pixels. Outside rows 0 to 47 (the status bar), the mean absolute difference is 0.016 of 255. No channel differs by more than 32. A capture of one color fails the same comparison. |
| VNC frames on the GPU path | The RFB probe received 3 full frames of 720 x 1280 with 1000 colors or more. The probe stops its count at 1000. `logcat` had no `0x300c` line. |
| Host processes on the GPU path | The worker ran at the low integrity level and the compiler process at the untrusted level. Each one was in a job. In the three runs, the working set of the worker was 155 MiB, 119 MiB, and 114 MiB. The working set of the compiler process was 22 MiB, 18 MiB, and 18 MiB. |
| Error counts on the GPU path | In each run, the run log had 0 refusals of the renderer and 0 lost guest contexts. Its one `renderer lost` line (`client closed`) came from the stop of the sandbox. `logcat` had no `0x3004` line, no fatal SurfaceFlinger line, no abort message, and no `FATAL EXCEPTION`. |
| Sentry log with `GVX_DEBUG_LOG=1` | The log names the adapter of the worker (`adapter NVIDIA GeForce GTX 1660 Ti`) and the PID of each compiler process that starts. |
| Boot with the compiler process | Each GPU path boot above ran with the compiler process. The host showed one compiler process under the worker in each run. |
| `D3DCompile` in one process, measured in the review of the decoder, before the compiler process | A text of 10000 statements took 82 s to compile, and an expression of 4000 terms crashed `d3dcompiler_47`. The worker then compiled on its only thread, so such a text held every context or ended the worker. |
| Compiler tests of the worker, with the compiler process | The 17 tests whose names contain `Compil` pass. In `TestCompilerCrash`, the expression of 4000 terms ended only the compiler process, with exit code `0x2`. The next text compiled in a new compiler process. |
| Render node requests of `allocator@2.0-service`, with an earlier build and an added request log | The log skips `EXECBUFFER`, `WAIT`, and the two transfer requests. It has 40 requests of the service, and each one succeeded. In the `virgl` mode, gvx answers 0 to the `GETPARAM` requests for blob resources, host-visible memory, and cross-device sharing. The log does not show these answers. The last two requests were a `RESOURCE_CREATE` of 4 x 4 pixels (reply: size 64, stride 16) and a `PRIME_HANDLE_TO_FD`. The `SIGFPE` came after that export, and no `GEM_CLOSE` of that resource followed. |
| Kill of the worker with `taskkill /F`, with an earlier build | The run log got one `renderer lost` line with exit code 1. After 45 s more, `sys.boot_completed` was 1, and the guest process list had not changed. |
| Device loss from a test build of the worker | The test build reported a loss 120 s after the open. The worker logged the reason, and the client reported `renderer exited (device lost)` once. The sandbox stayed up, `surfaceflinger` and `system_server` kept their PIDs, and no worker stayed on the host. |

## Input Devices

This section covers the input devices of an Android guest, the stream mode of the image, and the virtual touch screen. The boot arguments `androidboot.use_redroid_stream=1` and `androidboot.use_redroid_vnc=1` select the stream mode. That mode starts `uinputd`, which creates the input device `redroid vinput`, and the VNC server of the image on port 5900. The modules below give the parts, the limits, and the measured runs.

### Input Parts (Descriptive Module)

A sandbox with `-android-devices` registers `/dev/uinput` and the event files of the input devices. The table gives each part, its package, and its behavior. Each evdev call that a recorded probe measured gives the result that a Linux kernel gave. The probe ran on the WSL kernel `6.18.33.2-microsoft-standard-WSL2` between 2026-11-30 and 2026-12-03.

| Part | Package | Behavior |
| :--- | :--- | :--- |
| evdev core | `pkg/sentry/devices/input/evdev` | Pure Go. It holds the devices, the open clients, and one event queue of at most 511 records for each client. A device allows 32 clients. A full queue drops its records and stores one `SYN_DROPPED` record. The filter drops repeated key and axis values, events without their capability bits, and empty frames. |
| Event files | `pkg/sentry/devices/input` | Each sandbox has its own table of at most 32 devices. `/dev/input/eventN` has the major 13, a minor from 64 to 95, the group `input`, and the mode `0660`. A new device takes the lowest free event number and the next input number. The files read whole records of 24 bytes, and they wait with `poll` and `epoll`. |
| `/dev/uinput` | `pkg/sentry/devices/input` | The misc major 10, the minor 223, and the mode `0600`. The create call adds a device to the table, and the destroy call or the close removes it. A write injects whole records, at most 256 for each call. |
| Uevents | `pkg/sentry/devices/input`, `pkg/gvx` | A create sends the `add` uevents of the input device and of its event file. A removal sends the `remove` uevents in the reverse order. The `ueventd` of the image creates the node from them. The disks and the input devices share one `SEQNUM` sequence. |
| Uevent wait | `pkg/sentry/socket/netlink`, `pkg/sentry/devices/input` | The create call returns after each uevent reader took the `add` uevents and came back for more, or after 500 ms. A Linux kernel gives no such order. gvx adds it, so that `uinputd` finds the node that `ueventd` makes. The wait assumes a reader that reads one uevent and acts on it before its next read. A reader that reads a batch of uevents before it acts can end the wait early. A reader that blocks only in `read(2)`, or a socket that closes during the wait, keeps the create call waiting for the full 500 ms. |
| `sysfs` | `pkg/sentry/fsimpl/sys` | `/sys/devices/virtual/input`, `/sys/class/input`, and one link in `/sys/dev/char` for each device. The name of the link is the major and the minor of the event file, such as `13:64` for `event0`. Each lookup reads the table, so every `sysfs` mount shows later devices, also the mount of `init`. A write of `add`, `remove`, or `change` to a `uevent` file sends the uevents again. Other guests have none of these entries. |
| Slots of protocol B | `pkg/sentry/devices/input/evdev` | A device with the slot axis `ABS_MT_SLOT` keeps one value of each multi-touch axis for each slot. The slot count is the maximum of that axis plus 1, from 1 to 100. `EVIOCGMTSLOTS` gives the values of the slots. A device without the slot axis passes every value of the multi-touch axes. |
| Touch screen | `pkg/sentry/devices/input`, `pkg/gvx` | `gvx touchscreen` has 10 slots of protocol B, the bus type `0x06`, and `INPUT_PROP_DIRECT`. X and Y go from 0 to 32767, and tracking IDs go from 0 to 65535. |

The first `input.touch` request makes the touch screen and its node `/dev/input/eventN`. One `mknod` call gives the node the owner `root`, the group `input`, and the mode `0660`. The request makes the node, because the `ueventd` of the image puts input nodes in `/dev`. The input reader of Android scans only `/dev/input`. Until the guest opens the device, a request writes no frame and gives `BUSY`. The section [RPC Method Reference](control-protocol.md#3-rpc-method-reference) of the control protocol gives the request, its errors, and its rate limit.

Each `input.touch` request holds the full set of contacts of the new frame. A missing contact lifts, a known contact moves, and a new contact takes the lowest free slot. A new contact gets the next tracking ID that no held contact uses, and the ID after 65535 is 0. `BTN_TOUCH` goes down with the first contact and up with the last lift. One call writes the whole frame, and the core drops each value that a slot already holds.

### Input Limits and Measured Runs (Reference Module)

The first table lists the limits of the input devices. The second table lists the measured runs of 2026-12-21 on a Windows host with `whpx`. The GPU path runs also used the GPU worker, the viewer, and the VNC server of the image.

| Limit | Reason or effect |
| :--- | :--- |
| `/dev/uinput` gives `EINVAL` for the set bit calls of misc, LED, sound, force feedback, and switch bits. The call that sets the physical path gives `EINVAL` too. | `uinputd` of the image does not make these calls. No measured run gives the Linux result. |
| `epoll_ctl` on `/dev/uinput` gives `EPERM`, because the file is not epollable. | The image does not add `/dev/uinput` to an epoll set. No measured run gives the Linux result. |
| The uevents have no `MODALIAS` field. The `sysfs` folders have no `modalias`, `inhibited`, `power`, or `mouseN` entry. | The Linux probe gave `MODALIAS`, `modalias`, `inhibited`, and `mouse0` for the device of `uinputd`. The stream gate holds without them. |
| The axis info call accepts only the size 24. | The probe measured only that size, so the refusal of other sizes is a choice of gvx. |
| A device stores the `Fuzz` value of an axis, and it does not apply it to the events. | No Linux probe measured `Fuzz`. |
| The set clock call keeps the queued records. | No probe measured whether Linux clears the queue. |
| A switch value of 2 passes and keeps the state, as a key value of 2 does. | The Linux probe measured the values of keys only. |
| Four more results are choices of gvx. | A client is readable when one record is queued, also before the `SYN_REPORT` of its frame. A bit map call for a type without a bit map returns no data. A slot axis with a negative maximum gives 1 slot. The `uinput` get name call with a buffer of 0 bytes copies nothing. No Linux probe measured these results. |
| The unit test of the clock ids cannot tell `CLOCK_BOOTTIME` from `CLOCK_MONOTONIC`. | The kernel of the test fixture has a boot time offset of 0. The test separates `CLOCK_REALTIME` from the other two clocks. |

| Run | Result |
| :--- | :--- |
| Stream gate | All 13 rows held in each of ten runs. |
| Viewer and VNC server | In each of three runs, the viewer snapshot equaled the screen capture, with a mean difference of 0.000. Through the VNC server, `KEY_A` went down and up, and a tap reached `event0` at `0x64`, `0x3c`. |
| One contact from the viewer window, in each of three runs | On `event1` (`gvx touchscreen`): tracking ID 0 and `BTN_TOUCH` `DOWN`, then tracking ID `ffffffff` and `BTN_TOUCH` `UP` after 1.2 s. |
| Two contacts from the viewer window, same runs | On `event1`: tracking ID 1, then `ABS_MT_SLOT` 1 with tracking ID 2 after 5 ms in two runs and after 10 ms in one run. Windows reports each finger down in a separate message, so the viewer sends two lists. The lift gave `ffffffff` in slots 0 and 1, and `BTN_TOUCH` `UP`. |
| Pointers during the hold, same runs | `dumpsys input` gave `Last Cooked Touch: pointerCount=2` for `gvx touchscreen`. |
| Touch path, same runs | During the touches, `event0` (`redroid vinput`) got no touch event, so no touch went over RFB. `logcat` had no `0x300c` line. |
| VNC input on the software path | A tap at 360,640 gave `BTN_TOUCH` `DOWN`, `ABS_MT_POSITION_X 00000168`, and `ABS_MT_POSITION_Y 00000280` on `event0`. The key Home gave `KEY_HOME` down and up. |

## Limits (Reference Module)

The table lists each limit, grouped by area. The row about the VNC server of the image gives runs of 2026-12-21. Rows that say Every guest also hold for guests that run without `-android-devices`.

| Area | Behavior in the guest | Reason or effect |
| :--- | :--- | :--- |
| Boot and system | The Android guest stores the real-time policies `SCHED_FIFO` and `SCHED_RR` per task. | The scheduler never reads the stored policy, so a task runs the same way with or without it. |
| Boot and system | The Android guest clears `SECBIT_KEEP_CAPS_LOCKED` and `SECBIT_NO_SETUID_FIXUP_LOCKED` from the argument of `PR_SET_SECUREBITS`. | The guest neither stores nor enforces these two locks, so a later call can change the flags again. |
| Boot and system | The guest stores `security.selinux` labels as ordinary extended attributes. It loads and enforces no SELinux policy. | Every guest. The owner of a file may set `security.selinux`. |
| Boot and system | `GVX_STRACE` applies to all sandboxes of the process. | Every guest. The first kernel of the process reads the value once, and later sandboxes use that value. |
| Boot and system | Two Android boots and a third guest at the same time stopped one boot in an older network test. | WHPX returned HRESULT `0x800705aa` in that test, and the cause is not known. On 2026-12-25, two Android guests and one Linux guest ran for 10 minutes without a failure. That run used an earlier build, no `-memory` flag, and a Windows host with 48 GB of memory. The main process of each Android guest used at most 1,740 MB. |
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
| Storage | Every guest with overlay. Copy-up of `security.selinux` sets the owner before it copies the xattr. | A mounter that is not the owner and has no `CAP_FOWNER` gets `EPERM`, and the copy-up stops. The root overlay mounts with root credentials (`mountGuestRoot` in `boot_vfs.go`, `initFreshKernel` in `kernel_runner.go`). |
| Storage | With no root volume, `statfs` of the root reports the host RAM as its size, or the `-memory` limit when that limit is larger. An image volume reports the same size. | The upper layer and each image volume are a tmpfs in memory. The memory guard usually stops the guest before the tmpfs is full. A sparse file that the guest maps with `MAP_SHARED` can fill the tmpfs first and give `SIGBUS`, because each new fault takes 64 KiB. The size does not follow a live update of `-memory`. A restore keeps the size of the checkpoint, also on a host with other RAM. Every guest without a root volume. |
| Storage | The umask applies before the VFS to a directory that has a default ACL. | The umask masks the inherited ACL before the VFS applies it. Every guest, because this applies to ext4lite and tmpfs. |
| Storage | `ext4ro` reads one directory of at most 16 MiB and at most 65536 records that name an inode. | A directory over 16 MiB gives `EUCLEAN` at mount. A directory with more than 65536 records that name an inode, including `.` and `..`, gives `EINVAL` at mount. |
| Storage | The directories that one `ext4ro` mount reads, in total, may not exceed the image size. | A total past the image size gives `EUCLEAN`. |
| Storage | The mapped data bytes of one `ext4ro` file may not exceed the image size. | A file that maps more data bytes than the image holds gives `EUCLEAN`. |
| Storage | An `ext4ro` mount scans at most 200000 inodes, 400000 directory entries, and depth 64. | A scan that passes a limit gives `EUCLEAN`. Each mount has its own inode cap. |
| Storage | `ext4ro` accepts only the incompat features `filetype`, `extents`, `64bit`, `flex_bg`, and `csum_seed`. | Another incompat feature gives `EINVAL` at mount. |
| Storage | `LOOP_SET_STATUS64` changes the offset, size limit, and name of a mounted loop device. | The ioctl refuses an unbound device (`ENXIO`) and an offset or size limit above the maximum (`EOVERFLOW`). It does not refuse a mounted device, so the capacity changes under the mount. |
| Storage | The loop block size accepts only 512, 1024, 2048, and 4096 bytes. | Any other size gives `EINVAL`. `LOOP_CONFIGURE` takes a size of 0 as 512. |
| Storage | The loop registry holds 256 loop devices. | Only `loop0` to `loop7` exist at boot. |
| Storage | The loop capacity read in `sectors()` uses `context.Background`. | A `/sys/block/loopN/size` read keeps waiting while the backing file blocks, because no context stops it. |
| Storage | Every guest. The `SetStat` path of ext4lite changes the size and the mode in two steps. | The size step runs first (`setstat.go:154`), and the mode step follows (`setstat.go:161-213`). A failure in the mode step leaves the new size. |
| Binder and shared memory | For a valid range, `ASHMEM_GET_PIN_STATUS` returns `ASHMEM_IS_PINNED`. | gvx never purges unpinned ranges, so the data stays valid. |
| Binder and shared memory | A binder process holds at most 32768 pending transaction buffers. | A call past this count fails as if the buffer space were full, with `BR_FAILED_REPLY` and `ENOSPC`. |
| Binder and shared memory | One binder transaction resolves at most 32768 descriptors, counted over its FD objects and FD arrays. | The driver refuses a further FD object as a bad descriptor, and it refuses an FD array that crosses the limit as a whole. |
| Binder and shared memory | `BC_FREE_BUFFER` closes the descriptors of a buffer only for the thread group that opened the binder file. | Any other caller leaves the descriptors installed. |
| Binder and shared memory | A binderfs mount holds at most 1048576 devices by default. | The `max=N` option sets a count from 3 to 1048576. |
| BPF | BPF programs are inert. They load, pin, attach, and answer queries. | No BPF program of Android runs. The guest does not enforce the per-app controls that Android builds on these programs: the `INTERNET` permission, the data saver, and the per-app firewall. No test covers this. |
| BPF | `PROG_LOAD` accepts nine inert program types (socket filter, kprobe, sched cls and act, tracepoint, and four cgroup types) and `BPF_PROG_TYPE_CGROUP_DEVICE`. | The upstream loader accepts the device type, and the guest runs no program of that type. Other program types give `EINVAL`. |
| BPF | BPF map creation accepts eight map types: 1, 2, 5, 6, 9, 10, 11, and 25. | Other types give `EINVAL`. A map holds at most 1048576 entries and 64 MiB. |
| BPF | Each sandbox holds at most 4096 live BPF objects and 256 MiB of map and program bytes. | A new object past either limit fails with `ENOMEM`. `ENOSPC` means only that the sandbox has run out of identifiers. |
| Screen and media | In a test with an earlier build, `screenrecord` ignored `--time-limit` in the frame modes. | `SIGINT` stopped it in about 500 ms with status 0. No run on this commit repeats this test. |
| Screen and media | By the code, the `/proc/[pid]/fd` link of a DMA buffer names the heap device `/dev/dma_heap/system`. | The buffer reuses the dentry of the heap device. No test or run reads the link. |
| Screen and media | A DMA buffer request past the guest memory size gives `ENOMEM`. | The driver rounds each buffer up to a page. |
| Screen and media | The VNC server of the image shows the screen on the GPU path only. On the software path, it sends frames of 2 colors. Input through the VNC server works on both paths. | In runs of 2026-12-21, `logcat` of the GPU path had no `0x300c` line, and a viewer snapshot equaled the screen capture. A key and a tap through the VNC server reached `/dev/input/event0` on both paths. `logcat` of the software path had 142 `error creating EGLImage: 0x300c` lines. A trace of 2026-11-30 with an earlier build found no kernel call in the failing frame path of the VNC server. |
| Screen and media | `screenrecord --output-format=raw-frames` reached about 15 frames per second in the app tests of 2026-11-27 with an earlier build. | The code search finds no frame-rate cap. |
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
| Every guest with overlay | Copy-up changes the owner of the upper file before it copies the xattrs. A non-owner without `CAP_FOWNER` gets `EPERM` for `security.selinux`, and the copy-up stops. |
| Every guest | The Sentry keeps its own copy of `ds` and `es`. No platform updates it from the hardware. A task that loads `0x2b` into `ds` reads `ds=0` through `PTRACE_GETREGS` on WHPX and systrap. |
| Every guest | A tracer can store any selector with RPL 3 in `ds`, `es`, `fs`, or `gs`. A write of `0x63` into `fs` stays when the base is 0 and the real selector is nonzero. WHPX refuses a selector other than `0` or `0x2b` and sends `SIGSEGV` on the next return to user mode. |
| Every guest that can checkpoint | Under a `PTRACE_SYSCALL` tracer, the enter stop clears the restart bypass of a checkpoint. The filters then run on the number that the tracer leaves, `restart_syscall` by default. Under `PTRACE_SYSEMU`, neither the filters nor the call run. An untraced task keeps the bypass. Android refuses checkpoints, so the effect does not reach Android. |
| Android guest without a terminal | The guest has no `/dev/console`. Android init runs a shell on the console, and an output-only console gives that shell EOF at once. Init would then start the shell again every 5 s. Other guests get the output-only console. |
| Every guest | A bpffs rename of a directory onto an existing empty directory returns `EEXIST`. |
| Every guest | Two hostfs tests fail inside a gvx Linux guest (a sandbox that runs the Go tests): `TestListingReportsTypeAndInodeOfEveryEntry` and `TestDirectoryLinkCountFollowsSubdirectories`. The `readdir` inode differs from the `lstat` inode, and a folder link count stays 2 after a new subfolder. A recorded run shows that both tests pass on Linux under WSL. No run on this branch repeats that result. |
| Every guest | Four ext4lite tests of hole punching, `FITRIM`, and host `ENOSPC` fail inside a gvx Linux guest (a sandbox that runs the Go tests). The guest file system does not return the space of punched holes. The race run of 2026-11-27 recorded this result, and no run on this branch repeats it. |

## Changes for Every Guest (Reference Module)

These changes apply to every guest, including guests that run without `-android-devices`. Each row names the Linux rule or man page for the change. Rows that name no man page say so. Some rows name a run on Linux 6.18. Those runs used the WSL2 kernel `6.18.33.2` on 2026-12-14 and 2026-12-21, without a sandbox.

| Change | Linux rule or man page |
| :--- | :--- |
| At the `PTRACE_EVENT_SECCOMP` stop of a vsyscall, `orig_rax` holds the number of the vsyscall, and `rax` holds `-ENOSYS`. After the stop, the seccomp filters run again on the arguments that the tracer left. `SECCOMP_RET_TRACE` then acts as `SECCOMP_RET_ALLOW`. System calls already follow these rules. | `ptrace(2)` documents the order of the `PTRACE_EVENT_SECCOMP` stops since Linux 4.8. `seccomp(2)`, `SECCOMP_RET_TRACE`. The [seccomp filter document](https://docs.kernel.org/userspace-api/seccomp_filter.html) of Linux describes `orig_rax` in its section Caveats. |
| A vsyscall that seccomp denies returns to its caller with the result of the filter. A vsyscall that the tracer skips with `orig_rax` -1 returns with the result of the tracer. Before, the thread faulted on the vsyscall page again, without an end. | `seccomp(2)`, `SECCOMP_RET_ERRNO`, for the errno. The [seccomp filter document](https://docs.kernel.org/userspace-api/seccomp_filter.html) says that Linux emulates the `ret` instruction of the vsyscall. |
| When the kernel reaps the last other thread of a traced group leader, the leader repeats its exit notices. The tracer receives a queue notice and `SIGCHLD` again. An untraced leader sends one notice. When no tracer is left, a parent that ignores `SIGCHLD` gets no zombie. | `ptrace(2)`, death under ptrace. No source confirms the verbatim wording. `wait(2)`, NOTES, for the ignored `SIGCHLD`. The probe `exitprobe` passes on Linux 6.18. |
| The Sentry ignores a tracer write of the made-up TLS selector (`0x6b` for `gs`, `0x63` for `fs`), also when the real selector is 0. | `ptrace(2)`, `PTRACE_SETREGS`, copies the registers. Follows the behavior of Linux. No man page verifies the selector rule. |
| At signal delivery, the handler starts with `ds` and `es` unchanged when they are 0 or `0x2b` (`userDS`). The Sentry sets any other value to 0. | Follows the behavior of Linux. No man page verifies this rule. The signal case of `segprobe` passes on Linux 6.18. |
| In overlay and hostfs, unlink, rmdir, and rename of a missing name give `ENOENT` before the write permission test. A read-only mount still gives `EROFS` first. A plain tmpfs mount keeps the upstream order and gives `EACCES`. | `unlink(2)`, `rmdir(2)`, and `rename(2)` list both errors. No man page gives the order. Tmpfs on Linux 6.18 has the same order. |
| In ext4lite, unlink, rmdir, and rename of a missing name give `ENOENT` before the write permission test. A read-only volume gives `EROFS` first. | `unlink(2)`, `rmdir(2)`, and `rename(2)` list both errors. No man page gives the order. Ext4 on Linux 6.18 has the same order. |
| In overlay, rmdir of `.` gives `EINVAL`, and rmdir of `..` gives `ENOTEMPTY`. Unlink of `.` or `..` gives `EISDIR`. These errors take precedence over `EROFS`. | `rmdir(2)`: `EINVAL` for `.`, and `ENOTEMPTY` for `..`. `unlink(2)`: `EISDIR` for a directory. A read-only overlay on Linux 6.18 gives the same errors. |
| The ext4lite volume accepts and stores the `system.posix_acl_access` and `system.posix_acl_default` names. The access ACL takes part in permission decisions, and a new file takes the default ACL of its folder. The umask applies first and masks the inherited ACL. | `acl(5)`, the owner, named user, group, and other classes. No man page verifies default ACL support on ext4. |
| The owner of an ext4lite node does not read its ACL, so a damaged xattr block does not block the owner path walk. Other callers read the ACL and fail with `EUCLEAN` on a damaged block. | `acl(5)`, owner class: only the `ACL_USER_OBJ` entry decides access. |
| In ext4lite, unlink of a name with a trailing slash gives `EISDIR` for a directory and `ENOTDIR` for any other entry. The test runs after the lookup and before the write permission test. | `unlink(2)` lists both errors. No man page gives the order against `EACCES`. Ext4 on Linux 6.18 has the same order. |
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

The binder gates `TestE2EBinderMatchesLinux`, `TestE2EBinderTwoSandboxes`, and `TestE2EBinderOff` run on the automatic backend and on systrap. `TestE2EGateAndroidServiceManager`, `TestE2EGateAndroidBoot`, and `TestE2EGateAndroidStream` run on the automatic backend only. A gate that uses WHPX or hvf fails when no hypervisor starts, unless the environment sets `GVX_ALLOW_NO_HYPERVISOR=1`.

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

### Stream gate (Reference Module)

`TestE2EGateAndroidStream` boots the image with `androidboot.use_memfd=true`, `androidboot.use_redroid_stream=1`, and `androidboot.use_redroid_vnc=1`. It has the skip rules of the boot gate. It runs only with `GVX_E2E_ANDROID=1` on an `amd64` host with the automatic backend `whpx` or `hvf`. It skips when the environment sets `GVX_E2E_OFFLINE=1`. After the boot, it runs the rows packages, services, and crashes of the boot gate, and then the rows of the first table.

| Row | Command in the guest | Holds when |
| :--- | :--- | :--- |
| `uinputd` | `getprop init.svc.vendor.uinputd` | The output is `running`. |
| `node` | `ls -l /dev/input` | `event0` is `crw-rw----`, `root`, `input`, `13,`, and `64`. |
| `sysfs` | `cat /sys/devices/virtual/input/input0/name` and `readlink /sys/dev/char/13:64` | The output is `redroid vinput` and `../../devices/virtual/input/input0/event0`. |
| `getevent` | `getevent -p /dev/input/event0` | The output names `redroid vinput` and has a line that starts with `ABS (0003)`. |
| `input` | `dumpsys input` | The output names `redroid vinput`, and the first `Classes:` line after the name has `TOUCH_MT`. |
| `vnc` | `cat /proc/net/tcp` and `cat /proc/net/tcp6` | A socket listens on port 5900: the local port is `:170C`, and the state is `0A`. |

The touch rows of the second table come last. They send `input.touch` requests through the control socket of the gate. A request that gives `BUSY` goes again every 100 ms, for at most 10 s. The other touch rows do not run when `touch-open` fails.

| Row | Action | Holds when |
| :--- | :--- | :--- |
| `touch-open` | A request with no contacts | The request succeeds within 10 s. |
| `touch-node` | `ls -l /dev/input` | Within 15 s, `event1` is `crw-rw----`, `root`, `input`, `13,`, and `65`. |
| `touch-input` | `dumpsys input` | Within 15 s, the output names `gvx touchscreen`, and the first `Classes:` line after the name has `TOUCH_MT`. |
| `touch-events` | `timeout 20 getevent -l -c 15 /dev/input/event1` during two frames: two contacts down, then no contacts | The output has `ABS_MT_SLOT` 1, the tracking IDs 0, 1, `ffffffff`, and `ffffffff`, and `BTN_TOUCH` `DOWN` and `UP`. The row accepts any exit code. |

The selection `-run TestE2EGateAndroid` runs `TestE2EGateAndroidServiceManager`, `TestE2EGateAndroidBoot`, and `TestE2EGateAndroidStream`, and it boots the image two times. Each boot waits at most 10 min for `sys.boot_completed`, then 30 s before the rows, and at most 30 s for the exit after `rungvx stop`. With the 5 min context of the touch rows, these bounded waits add up to about 27 min for the two boots. Each `rungvx exec` call of a row, other than the `getevent` call of `touch-events`, has its own limit of 2 min, outside that sum. The servicemanager gate runs two guests, each with a limit of 30 min, also outside that sum.

A `-timeout` of 40 min covers the bounded waits: `GVX_E2E_ANDROID=1 go test ./e2e -run TestE2EGateAndroid -count=1 -timeout 40m`. No recorded run measured the time of the full selection.

### Probes without the image (Reference Module)

The tests below run the probe programs of `internal/acceptprog` in a guest, and they do not start the Android image. The loop, BPF, DMA heap, and uinput node probes run with the Android devices. The `Off` tests of the first three run without them.

| Area | Tests | Probe |
| :--- | :--- | :--- |
| Segment selectors | `TestE2ESegmentSelectorProbe` (skips on hosts other than `amd64`) | `segprobe` |
| Vsyscall under seccomp | `TestE2EVsyscallProbe` (skips on hosts other than `amd64`) | `vsyscallprobe` |
| Group exit | `TestE2EExitProbe` | `exitprobe` |
| Device listing | `TestE2EAndroidDeviceListing` | `devlistprobe` |
| Loop devices | `TestE2ELoopProbe`, `TestE2ELoopOff` | `loopprobe` |
| BPF | `TestE2EBPFProbe`, `TestE2EBPFOff` | `bpfprobe` |
| DMA heap | `TestE2EDMAHeapProbe`, `TestE2EDMAHeapOff` | `dmaheapprobe` |
| Uinput node | `TestE2EUinputNodeExistsAfterCreate` | `uinputnodeprobe` |
