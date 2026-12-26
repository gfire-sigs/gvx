# VNC guest gate

The VNC guest gate runs gvx-viewer against a real Linux screen. The gate starts a Debian guest with an X server, and it compares the result with fixed expected values. Run the gate after you change the viewer or the rfb package. The section [Android guest gate](#android-guest-gate) describes the second script of this folder.

## What the gate proves

The gate proves three facts. Each fact has its own stage in the script. The script stops at the first stage that fails.

- The viewer decodes a frame from a real X server and writes the frame to a PNG file.
- Three pixels of the PNG file have the colour of the root window, and one pixel has the colour of the test window.
- The rfb package sends pointer and key events, and the X server answers the request that follows them.

The viewer sends no input in this gate. The sendkeys program, which uses the rfb package, moves the pointer, presses the letter a, and clicks the pointer. The event log of the guest then holds a key press and a button press.

## Requirements

The host needs a desktop session, a network, and a Go toolchain. The guest downloads its packages from the Debian mirror on every run.

| Requirement | Reason |
| :--- | :--- |
| A Windows, macOS, or Linux host that runs rungvx | The gate starts the guest with rungvx. |
| A desktop session | The viewer opens a window for about 6 seconds. |
| A network | The guest downloads packages, and rungvx forwards the guest port. |
| A free host port, 5901 by default | rungvx publishes the guest port on this host port. |
| A Go toolchain | The script builds rungvx, gvx-viewer, checkpng, and sendkeys. |

## Variables

The gate reads two variables. Both are optional.

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `GVX_CACHE_DIR` | Not set | Passes `-cache-dir` to rungvx. The directory holds the image layers. |
| `GVX_GATE_PORT` | `5901` | Sets the host port that forwards to port 5901 of the guest. |

## Run the gate

Run the gate from the root of the repository. The script prints the path of its work directory first. A successful run removes that directory.

> [!IMPORTANT]
> A viewer window opens for about 6 seconds. Keep the desktop session open while the gate runs. The run fails without a network.

1. Open a shell at the root of the repository.
2. Optional: set the image cache with `export GVX_CACHE_DIR=/path/to/cache`.
3. Run `bash cmd/gvx-viewer/gate/run.sh`.
4. Read the last line of the output. The line `VIEWER-GATE-OK` means success.
5. After a failure, open the file `rungvx.log` in the work directory.
6. Remove the work directory after you read the log.

## Script stages

The script runs these stages in order. A failed stage stops the run and prints the end of the guest log.

- Build rungvx, gvx-viewer, checkpng, and sendkeys in the work directory.
- Start the guest in the background. The guest installs its packages, starts a VNC server, and prints GUEST-READY.
- Run gvx-viewer with a snapshot after 5 seconds.
- Compare four pixels of the snapshot with the expected colours.
- Send the pointer and key events with sendkeys.
- Wait up to 10 seconds for the key press and the button press in the event log of the guest.
- Stop the guest. Remove the work directory after a success.

## Android guest gate

The script `android.sh` starts one sandbox, runs the programs of one stage against it, and stops it. The stage `client` starts a small Linux guest in place of Android. Run this stage after you change the ctrl package. Run the stages `rotation` and `early` after you change the rotation, the geometry, or the start with `-android`. Run the stage `panel` after you change the panel package or a command of the control panel. Run the stage `drop` after you change the drop package or a command of a drop.

| Stage | Guest | Programs |
| :--- | :--- | :--- |
| `client` | Alpine Linux with the command `sleep 3600` | `execprobe` |
| `rotation` | Android with its screen server | gvx-viewer, `pointer`, `comparepng`, and the test `TestGuestInputEnd` |
| `early` | Android with its screen server | gvx-viewer and `pointer` |
| `panel` | Android with its screen server | `actions` and `comparepng` |
| `drop` | Android with its screen server | `send` |

The program `execprobe` proves these facts about the ctrl package:

- A command gives 3 MiB of output in frames of 256 KiB, and another command takes 3 MiB of input.
- The import of a file of 64 MiB is complete. `sha256sum` in the guest gives the sum of the host for each transfer.
- The client reads the exit code 7 and the standard error of a command.
- SIGINT ends a command with the exit code 130.
- When the context of a command ends, its process ends within 3 seconds.
- A paused sandbox refuses a command, and it runs a command after it continues.

The stage `rotation` proves these facts about the viewer with `-android`:

- For the rotations 1, 2, and 3, the PNG file of `-snapshot` is equal to a screenshot of Android.
- A viewer that starts after a rotation has a window in the landscape shape. The log of Android then has 200 other lines after the rotation.
- A window that is open takes the portrait shape when Android turns back.
- A browser shows the window of the control panel beside the viewer, and the window does not keep the focus. It closes and the process of the panel ends after the viewer closes, and also after a kill of the viewer.
- No `logcat` of the viewer runs in Android 3 seconds after its window closes or after a kill of its process.
- No `logcat` stays when the input of the command ends directly after its start. The test repeats this ten times.
- A press of the mouse and a touch reach the logical point that the user sees, for each of the three rotations.

The script turns the animations of Android off. With animations, the icons of the home screen can move for about two seconds after a new screen connection.

The script compares each PNG file with a screenshot that it takes after the snapshot. When they differ, and Android changed its screen during the snapshot, the script takes both again, at most five times.

The program `pointer` sends each press through the geometry of the viewer. It then finds the two lines of the pointer display in a screenshot. The point can differ by 2 pixels. The program `comparepng` accepts two pictures of the same size when at most 1% of the pixels differ by more than 8.

The stage `early` starts the viewer while Android starts. It proves these facts:

- Android gives `/dev/input/event0` to its own input device and `/dev/input/event1` to the touch screen of the viewer.
- A browser shows the window of the control panel beside the viewer, and the window does not keep the focus. It closes and the process of the panel ends after the viewer closes.
- A press of the mouse and a touch then reach the correct point.

The stage `panel` runs each action of the control panel with the program `actions`. This program uses the code of the panel without its window. The stage then reads the effect with other commands of Android. It proves these facts:

- Back, Home, and Overview bring the correct activity to the front. Two presses on a volume key change the volume by one, because the first press only shows the volume.
- Power turns the screen off, and a second press turns it on.
- The rotation buttons turn Android by one step in the correct direction, and Automatic gives the rotation back.
- Each profile gives Android its size and its density, and the profile Default gives the values of the device.
- Both location providers give the location, and no provider of the panel stays after Clear.
- The battery has the level, the status, and the charger of the panel. After Reset, it has its first values.
- The start of the panel removes an old recording. It keeps the new recordings and the old files with a similar name.
- A recording of 5 seconds is a complete MP4 file with a length from 3 to 6 seconds. The guest keeps no recording.
- The second of two screenshots shows the present screen of Android.
- A pause stays after the end of `actions`. The guest then refuses a command, and it runs the command after Continue.

The program `actions` runs one action for each call, for example `actions -control SOCKET -out FOLDER key Home`. It prints the status line of the panel. The exit code is 0 only when the action is done.

The stage `drop` gives files to the program `send`, which uses the code of the viewer for a drop without its window. The stage then reads the result with other commands of Android. It proves these facts:

- Android installs an APK file, and the installed file is equal to the file of the host. A file with the suffix `.apk` and another content gives the text of Android.
- Each other file is complete in the folder Download. A name that exists already, also as a folder, gives the new file a number.
- Characters of the shell in a file name have no effect.
- A file of the year 2020 has the time of its transfer in Android.
- When the connection ends after the first MiB of an import, no part of the file stays. The title has the error of the connection.
- A full disk gives the reason of the server in the title, and no part of the file stays. For this step, a file system of 1 MiB covers the folder `/data/local/tmp`.
- A pause of 5 seconds during an import of 64 MiB gives a complete file.
- A drop removes only the old temporary files. It keeps the new ones and the old files of the user with a similar name.

The program `send` sends files in one drop, for example `send -control SOCKET note.txt app.apk`. It prints each message that the title of the viewer shows. With `-break`, it also prints a line before it ends the connection. The exit code is 0 only when all files arrived.

The host needs a Go toolchain, rungvx, and the GPU worker of the same build. The first run also needs a network, because rungvx pulls the image. rungvx must have the option `-android-devices`. Each stage with Android publishes its screen server on a loopback port.

The stages `client`, `panel`, and `drop` open no window. The stages `rotation` and `early` need a Windows host with a desktop session, because the script closes a window as the user does. They also need Chrome, Edge, Brave, or Vivaldi for the control panel, and a monitor with room for both windows. A window with the title "Android controls" that is open before one of these stages ends the script.

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `GVX_RUNGVX` | None. The script stops without it. | Names the program rungvx. The script does not build it. |
| `GVX_GPU_RENDERER` | None. The script stops without it. | Names the GPU worker of rungvx. |
| `GVX_CACHE_DIR` | Not set | Passes `-cache-dir` to rungvx. |
| `GVX_GATE_PORT` | `5901` | Sets the host port that forwards to port 5900 of Android. |

> [!IMPORTANT]
> On Windows, write each path with a drive letter, such as `D:/tools/rungvx.exe`.
> The stages `rotation` and `early` open viewer windows. Do not use the mouse or the keyboard on these windows.

1. Open a shell at the root of the repository.
2. Set the program with `export GVX_RUNGVX=/path/to/rungvx`.
3. Set the GPU worker with `export GVX_GPU_RENDERER=/path/to/gvx-gpu-renderer`.
4. Run `bash cmd/gvx-viewer/gate/android.sh STAGE`.
5. Read the last line of the output. The line `ANDROID-GATE-OK STAGE` means success.
6. After a failure, read the reason and the end of the sandbox log in the output.
7. Remove the work directory after you read the log.

The script always stops the sandbox. When the sandbox still runs after 30 seconds, the script kills its process. The script waits about 300 seconds at most for the start of the guest. The socket of the sandbox is in the work directory, and its path can have at most 100 bytes. Set `TMPDIR` to a shorter folder when the script refuses the path.

## Gate for the file system of a drop

The program `drop` proves that the drop package reads the file system that `ggwd` makes for real paths of Windows. It opens a small window for a short time and sends it the message `WM_DROPFILES` three times. The program needs no sandbox. It reads only the names of the files.

The program does not prove that the window receives a drop of the Explorer. Such a drop comes through OLE, and `ggwd` then makes the same file system from its paths.

> [!IMPORTANT]
> The file of `-second` must be on another volume than the folder of the variable `TMP`.

1. Open a shell in the folder `cmd/gvx-viewer`.
2. Run `go run ./gate/drop -second FILE`.
3. Read the last line of the output. The line `DROP-GATE-OK` means success.

## Known limits of the viewer

The viewer has these known limits. The gate does not test them, because they come from the design of the viewer.

- A chord uses the US position of a key. On a German layout, Ctrl+Z sends Ctrl+Y.
- On macOS, an IME that consumes a key also sends it.
- The marked text of an IME is not drawn. A Korean syllable appears when it is complete.
- The clipboard exchange is Latin-1.
- On macOS, Option text (for example `@` on a German layout) is not sent.
- On X11, AltGr sends a short Alt press.
- At most 1024 runes of one text event are sent. The rest of the event is dropped.
