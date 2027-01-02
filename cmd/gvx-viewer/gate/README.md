# VNC guest gate

Run `bash cmd/gvx-viewer/gate/run.sh` from the repository root after changing the viewer or its RFB client. For Android controls or file transfers, see the [Android guest gate](#android-guest-gate).

You'll need a desktop session, a Go toolchain and a host that can run `rungvx`. The viewer opens a window for about six seconds. Even with cached image layers, the Debian guest downloads X server packages on each run.

The script builds `rungvx`, `gvx-viewer`, `checkpng` and `sendkeys`. Once the guest prints `GUEST-READY`, the viewer takes a snapshot after five seconds. `checkpng` samples three pixels from the root window and one from the test window. A separate RFB client, `sendkeys`, moves the pointer, presses **A** and clicks. The guest event log must show both presses within ten seconds.

If port 5901 is busy, set `GVX_GATE_PORT` to another free host port. `GVX_CACHE_DIR` selects the image cache. The script prints its working directory first. On success it removes that directory and prints `VIEWER-GATE-OK`. On failure, inspect `rungvx.log` there before removing it.

## Android guest gate

Run `bash cmd/gvx-viewer/gate/android.sh STAGE` from the repository root. Each invocation starts one sandbox, or two for `bluetooth`, and stops them on exit. Set `GVX_RUNGVX` to the `rungvx` executable. Start with `client` if you've changed the control protocol: it uses an Alpine guest and doesn't need a GPU worker or a desktop.

| Stage | Run after changing | What to check |
| --- | --- | --- |
| `client` | `ctrl` | `execprobe` checks 3 MiB streams in both directions, a 64 MiB import, exit status and stderr, SIGINT, cancellation, pause and resume. |
| `rotation` | Input mapping or rotation | Snapshots match Android screenshots at rotations 1, 2 and 3. Clicks and touches reach the displayed point. Closing or killing the viewer leaves no rotation listener or panel behind. |
| `early` | Boot handling | Android claims `/dev/input/event0` before the viewer registers its touch screen on `/dev/input/event1`. The panel opens without taking focus. |
| `panel` | Panel actions | `actions` sends commands without a browser. Independent guest queries check keys, rotation, display profiles, fold postures, location, routes, battery, thermal state, networks, screenshots, recordings, a bug report and pause behavior. The bug report takes about four minutes. |
| `helper` | `helper` or its Android program | The command `helper` hears a click of Android, finds the microphone, and sends Korean text through the clipboard in both directions. It then kills Android's system server and sends text again, and it looks for leftover processes and files. It opens no window and plays no sound. |
| `bluetooth` | `helper`, its program `Bluetooth` or `ctrl` | The command `bluetooth` joins the Bluetooth of two Androids, and each finds the other. It then turns the Bluetooth of the second one off and on, and it replaces the viewer in the middle of the join. At the end, the service of the image runs again, no process or file is left, and Android counted no crash. This is also so after an end during the start. The stage opens no window and needs about 4 GB of memory. |
| `drop` | File transfer | `send` checks APK installation, name collisions, shell characters, transfer timestamps, disconnects, a full disk, paused imports and stale file cleanup. |

The Android stages require `rungvx` with `-android-devices` and a matching GPU worker in `GVX_GPU_RENDERER`. `panel` also needs a `rungvx` with the control feature `eth0_link`. The first run downloads the guest image. `GVX_CACHE_DIR` selects the image cache. `GVX_GATE_PORT` defaults to 5901 and forwards to port 5900 in Android.

`rotation` and `early` require a Windows desktop with Chrome, Edge, Brave or Vivaldi and room for both windows. Use drive-letter paths for the executables. Close any existing **Android controls** window first. Leave the keyboard and mouse alone during the run.

The rotation gate turns off Android animations. If the screen changes during a comparison, the gate can take both images again up to five times. `comparepng` accepts equal-sized images when at most 1% of pixels differ by more than 8. The pointer check allows a two-pixel difference.

For a single operation, `actions -control SOCKET -out FOLDER key Home` presses Home and prints the panel status. `send -control SOCKET note.txt app.apk` prints transfer progress and exits successfully only if both files arrived. Add `-break` to exercise a lost connection.

Android has no command that records, so `helper` doesn't listen to the microphone. After a change of the class `Microphone`, use an app that records. It has no command that pairs either. After a change of the packets in `bluetooth`, open two viewers, one of them with `-bluetooth`, and pair the two in the settings of Android.

Look for `ANDROID-GATE-OK STAGE` on the last line. On failure, inspect the sandbox log before removing the work directory. If the socket path exceeds 100 bytes, point `TMPDIR` at a shorter directory. The script allows about 300 seconds for guest startup and 30 seconds for shutdown before killing the process.

## Windows drop file system

On Windows, run `go run ./gate/drop -second FILE` from `cmd/gvx-viewer`. Choose a file on a different volume from `TMP`. The gate opens a small window, sends three `WM_DROPFILES` messages and checks the names exposed through `ggwd`. It reads no file contents and needs no sandbox. Success prints `DROP-GATE-OK`.

This tests the file system that `ggwd` builds from paths. It doesn't test Explorer's OLE delivery of the drop itself.

## Known limits of the viewer

The VNC gate checks the US key map and basic input. It doesn't cover these layout and clipboard limitations:

- A chord uses the US position of a key. On a German layout, Ctrl+Z sends Ctrl+Y.
- On macOS, an IME that consumes a key also sends it.
- The marked text of an IME is not drawn. A Korean syllable appears when it is complete.
- Without `-android`, the clipboard exchange is Latin-1.
- On macOS, Option text (for example `@` on a German layout) is not sent.
- On X11, AltGr sends a short Alt press.
- At most 1024 runes of one text event are sent. The rest of the event is dropped.
