# Running linux/amd64 Images on ARM64 Hosts with Box64

This guide shows how to run the programs of a `linux/amd64` OCI image on an ARM64 host. `gvx` runs only guests of the host architecture, so the image runs through [Box64](https://github.com/ptitSeb/box64), a user-space translator for `x86_64` Linux programs.

Box64 runs as an ordinary `linux/arm64` program inside the sandbox. The `amd64` root filesystem lives in a named volume, and `chroot` makes it the root directory of the translated programs.

Follow the steps below to build Box64 and run an image, or consult [`../compatibility.md`](../compatibility.md) and [`../cli.md`](../cli.md) for reference. If you need Alpine (`musl`) images, static `amd64` binaries, scripts with `amd64` interpreter lines, or `system(3)` and `popen(3)` support, see the companion [Blink recipe](blink-amd64.md).

## 1. Architecture of the Setup

`rungvx` starts an unmodified `debian:trixie-slim` sandbox for `linux/arm64`. All other parts run inside that sandbox.

| Component | Role |
| :--- | :--- |
| `-v box64-amd64:/amd64` | Stores the Box64 build and the `amd64` root filesystem in one `ext4lite` volume, so both persist across restarts. |
| Box64 `v0.4.4` | Translates `x86_64` code to ARM64 code, built from source in the sandbox. The Debian package (`0.3.4`) is too old for current images. |
| `skopeo` and `umoci` | Copy the `linux/amd64` image from the registry and unpack it into a directory. |
| `chroot` | Makes the unpacked root filesystem the root directory, so `amd64` programs find their own libraries. |
| Native C library files | Box64 is a dynamic ARM64 program. Its loader and C library must exist inside the `chroot`. |
| `BOX64_PREFER_EMULATED=1` | Tells Box64 to load the `amd64` libraries of the image instead of native ARM64 libraries. |
| `BOX64_BASH=/bin/bash` | Names the `amd64` shell that Box64 uses for shell scripts. |

The guest kernel has no `binfmt_misc`, so it cannot start an `amd64` file by itself. Start each program through `box64`. Box64 then translates the programs that its children start with `fork` and `exec`.

## 2. Building Box64

This procedure builds Box64 in the sandbox. It requires `rungvx` (see [`../../README.md`](../../README.md#install)), an ARM64 host, and access to the internet.

1. Start the sandbox with a named volume and one published port.

   ```sh
   rungvx run -it -p 127.0.0.1:8080:8000 -v box64-amd64:/amd64 debian:trixie-slim bash
   ```

2. Install the build tools and the image tools.

   ```sh
   apt-get update
   apt-get install -y --no-install-recommends \
     ca-certificates git cmake make gcc libc6-dev python3 skopeo umoci
   ```

3. Download the Box64 source and build it. The build takes about 90 seconds on an Apple M4 Max.

   ```sh
   git clone --depth 1 --branch v0.4.4 https://github.com/ptitSeb/box64.git /amd64/src
   cmake -S /amd64/src -B /amd64/build -DARM_DYNAREC=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
   make -C /amd64/build -j"$(nproc)"
   ```

4. Make sure that the binary starts.

   ```sh
   /amd64/build/box64 --version
   ```

   Expected output: `Box64 arm64 v0.4.4 ... with Dynarec`.

## 3. Unpacking a linux/amd64 Image

These steps copy the `amd64` variant of `python:3.13-slim-trixie` and unpack it. Use an image with the GNU C library. Section 9 lists the images that do not run.

1. Copy the image into an OCI layout directory on the volume.

   ```sh
   skopeo copy --override-os linux --override-arch amd64 \
     docker://docker.io/library/python:3.13-slim-trixie oci:/amd64/oci:python
   ```

2. Unpack the image. The root filesystem is in `/amd64/python/rootfs`.

   ```sh
   umoci unpack --image /amd64/oci:python /amd64/python
   ```

3. Read the entrypoint and the environment of the image from the generated configuration.

   ```sh
   grep -A 12 '"args"' /amd64/python/config.json
   ```

## 4. Preparing the Root Filesystem

These steps add Box64 and its native libraries to the root filesystem, then mount the kernel filesystems.

1. Set the path of the root filesystem.

   ```sh
   ROOT=/amd64/python/rootfs
   ```

2. Copy Box64, its loader, and the native C library files.

   ```sh
   cp /amd64/build/box64 "$ROOT/usr/local/bin/box64"
   mkdir -p "$ROOT/usr/lib/aarch64-linux-gnu"
   for lib in ld-linux-aarch64.so.1 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 \
     librt.so.1 libresolv.so.2 libutil.so.1 libgcc_s.so.1; do
     cp -L "/usr/lib/aarch64-linux-gnu/$lib" "$ROOT/usr/lib/aarch64-linux-gnu/"
   done
   ln -sf aarch64-linux-gnu/ld-linux-aarch64.so.1 "$ROOT/usr/lib/ld-linux-aarch64.so.1"
   ```

3. Copy the DNS configuration of the sandbox.

   ```sh
   cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
   ```

4. Mount `/proc`, `/dev`, and `/sys` in the root filesystem.

   ```sh
   mount -t proc proc "$ROOT/proc"
   mount --rbind /dev "$ROOT/dev"
   mount -t sysfs sysfs "$ROOT/sys"
   ```

The volume keeps the result of steps 2 and 3. After a restart of the sandbox, repeat only steps 1 and 4.

## 5. Running the Image

These steps run the Python interpreter of the image and then serve HTTP on the published port.

1. Set the Box64 environment.

   ```sh
   export BOX64_PREFER_EMULATED=1 BOX64_BASH=/bin/bash BOX64_NOBANNER=1
   ```

2. Run the entrypoint of the image through Box64.

   ```sh
   chroot "$ROOT" /usr/local/bin/box64 /usr/local/bin/python3 \
     -c 'import platform, sys; print(platform.machine(), sys.version.split()[0])'
   ```

   Expected output: `x86_64 3.13.x`.

3. Start an HTTP server in the image.

   ```sh
   chroot "$ROOT" /usr/local/bin/box64 /usr/local/bin/python3 -m http.server 8000
   ```

4. Request the server from a second terminal on the host.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
   ```

   Expected output: `200`.

Box64 uses its dynamic recompiler by default. To use the interpreter instead, set `BOX64_DYNAREC=0`. Section 8 shows the cost.

## 6. Running One Program Without `chroot`

Box64 can also run one `amd64` program directly in the ARM64 sandbox. `BOX64_LD_LIBRARY_PATH` then names the directories of the `amd64` libraries.

```sh
BOX64_LD_LIBRARY_PATH=$ROOT/usr/lib/x86_64-linux-gnu \
  /amd64/build/box64 "$ROOT/usr/bin/sha256sum" /etc/os-release
```

This mode fits a program that reads only its libraries from the image. A program that reads other files of the image, such as the Python standard library, needs the `chroot` of Section 5.

## 7. Verified Workloads

The table records a manual evaluation, not an automated `e2e/` test. Each workload ran with `BOX64_DYNAREC=0` (interpreter) and with `BOX64_DYNAREC=1` (dynamic recompiler).

| Item | Value |
| :--- | :--- |
| Host | Mac Studio (`Mac16,9`, Apple M4 Max), macOS `26.5.1` |
| Backend | `hvf`, 4 KiB guest pages |
| `rungvx` | `v0.35.10002026113001-0.20261207045545-825ffafbe972` (commit `825ffafb`) |
| Box64 | `v0.4.4` (commit `2f130fa`), built in the sandbox |
| Images | `debian:trixie-slim`, `python:3.13-slim-trixie`, `node:22-trixie-slim` (`linux/amd64`) |

| Workload | Interpreter | Dynamic Recompiler |
| :--- | :--- | :--- |
| `bash` pipeline with `seq`, `sort`, `gzip`, and `sha256sum` | Pass | Pass |
| `bash` loop with 200 `fork` and `exec` calls | Pass | Pass |
| Python 3.13: 8 threads, `subprocess`, `sqlite3`, `zlib`, and `ssl` | Pass | Pass |
| Python `http.server` with a `urllib` client | Pass | Pass |
| Python `http.server` requested from the host through `-p` | Not run | Pass |
| `python3 -m pip install` and an HTTPS request with `requests` | Not run | Pass |
| Node.js 22: V8 JIT loop | Pass | Pass |
| Node.js 22: HTTP server with a `fetch` client | Pass | Pass |
| `sha256sum` without `chroot` (Section 6) | Pass | Pass |

The Python thread and `subprocess` checks and the Node.js HTTP workload also ran 25 times in each mode. No run failed.

The Box64 build itself (`cmake`, `gcc`, 16 parallel jobs) also ran in the sandbox as native ARM64 work.

## 8. Performance

The numbers are single measurements on the host of Section 7. They show the order of magnitude and are not a benchmark.

| Work | Native ARM64 | Dynamic Recompiler | Interpreter |
| :--- | :--- | :--- | :--- |
| Python loop, 5 million iterations | 0.29 s | 0.99 s | 62 s |
| `sha256sum` of 256 MiB | 0.23 s | 0.79 s | 6.6 s |
| `bash` loop with 200 `fork` and `exec` calls | Not measured | 13 s | 1.8 s |

The dynamic recompiler is about 3 times slower than native code for long computations. It translates the code of each new process again, so a script that starts many short processes runs faster with the interpreter.

On a Linux `7.2` kernel on the same host, the `fork` loop takes 3.5 seconds with the dynamic recompiler. The Python loop takes the same time on the two kernels within 2 percent.

## 9. Known Limitations

Each row except the last two is an observed result on the host of Section 7. Static binaries, musl images, and the Debian package fail in the same way on a Linux `7.2` kernel. These three rows are limits of Box64 and not of `gvx`.

| Area | Limitation | Consequence |
| :--- | :--- | :--- |
| **No `binfmt_misc`** | The guest kernel cannot start an `amd64` file. | Start each program through `box64`. A direct `chroot "$ROOT" /bin/bash` fails with `Exec format error`. |
| **`system(3)` and `popen(3)`** | Box64 passes these calls to the native C library, which starts `/bin/sh` without Box64. | `system(3)` returns exit status `127`. `apt-get` does its work but exits with an error for its hook scripts. Install packages during the image build. |
| **Scripts with an `amd64` interpreter line** | The kernel cannot start the interpreter of a line such as `#!/usr/local/bin/python3`. | Name the interpreter in the command: `python3 -m pip` instead of `pip`. Box64 runs `#!/bin/sh` and `#!/bin/bash` scripts with `BOX64_BASH`. |
| **Static `amd64` binaries** | Box64 prints `not really compatible with staticaly linked binaries`. | Static `busybox` and `ldconfig` crash, and a static Go 1.27 program fails at start. Use dynamic programs. |
| **Images with the musl C library** | The `busybox` of `alpine:3.20` crashes at start under Box64. | Use an image with the GNU C library, such as a Debian image. |
| **Debian package `box64` `0.3.4`** | The package of Debian 13 fails with the Python and Node.js images of Section 7. | Build Box64 `v0.4.4` from source (Section 2). |
| **A native launcher as `/bin/sh`** | Box64 calls `popen("lscpu")` at each start. A launcher that starts Box64 again causes an endless loop. | Do not replace `/bin/sh` in the root filesystem with a program that starts Box64. |
| **Other backends** | Only `hvf` was evaluated. `linux/arm64` (`kvm`, `systrap`) and `windows/arm64` (`whpx`) were not tested. | Test the workload on your host before you depend on it. |
| **Windows `systrap`** | Self-reads of code pages observe patched bytes on Windows `systrap` (see [`../compatibility.md`](../compatibility.md#3-unsupported-features-and-platform-limits)). | This recipe does not cover `windows/arm64` with the `systrap` backend. Box64 was not run on that backend. |
