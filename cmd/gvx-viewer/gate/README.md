# VNC guest gate

The VNC guest gate runs gvx-viewer against a real Linux screen. The gate starts a Debian guest with an X server, and it compares the result with fixed expected values. Run the gate after you change the viewer or the rfb package.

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

## Known limits of the viewer

The viewer has these known limits. The gate does not test them, because they come from the design of the viewer.

- A chord uses the US position of a key. On a German layout, Ctrl+Z sends Ctrl+Y.
- On macOS, an IME that consumes a key also sends it.
- The marked text of an IME is not drawn. A Korean syllable appears when it is complete.
- The clipboard exchange is Latin-1.
- On macOS, Option text (for example `@` on a German layout) is not sent.
- On X11, AltGr sends a short Alt press.
- At most 1024 runes of one text event are sent. The rest of the event is dropped.
