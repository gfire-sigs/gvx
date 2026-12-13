# Running linux/amd64 Programs on ARM64 Hosts with Blink

This guide shows how to run `linux/amd64` binaries and OCI images on an ARM64 host inside `gvx`. Because `gvx` executes only binaries matching the host CPU architecture, this setup runs [Blink](https://github.com/jart/blink) as an ordinary `linux/arm64` program inside the sandbox. Blink is a compact user-space `x86_64` Linux emulator with an ARM64 JIT.

Blink compiles into one static ARM64 binary and needs no native ARM64 shared libraries inside an `amd64` root filesystem. Unlike Box64, it runs Alpine (`musl` C library) images, static `amd64` binaries (such as Go executables), `system(3)`, `popen(3)`, and scripts with `amd64` interpreter lines.

Follow the steps below to build Blink and run images or static binaries, or consult [`../compatibility.md`](../compatibility.md) and [`../cli.md`](../cli.md) for general flags and platform limits.

## 1. Choosing Between Blink and Box64

`gvx` documents two user-space `x86_64` emulators for ARM64 hosts. Pick the one that matches your workload before building.

| Workload Need | Blink (this guide) | [Box64](box64-amd64.md) |
| :--- | :--- | :--- |
| **Alpine (`musl`) images and `apk`** | Runs cleanly | Crashes on `busybox` at start |
| **Static `amd64` binaries (Go, `ldconfig`)** | Runs cleanly | Fails or crashes at start |
| **Non-shell `amd64` shebangs (`pip`), `system(3)`, `popen(3)`** | Supported | Fails (`#!/bin/sh` and `#!/bin/bash` work via `BOX64_BASH`; `system` returns `127`) |
| **Debian `apt-get` / `dpkg` inside guest** | Fails (`mremap()` unimplemented; `dpkg` hangs) | Runs packages; hook scripts fail on exit |
| **Node.js / `libuv` (`eventfd` apps)** | Fails (`eventfd` unimplemented) | Runs cleanly (V8 JIT and `fetch`) |
| **CPU-heavy `glibc` loops** | Slower (~66x to 133x slower than native with `-m` mode; see Section 4) | Faster (~3x slower than native with its Dynarec JIT) |
| **Build dependencies and setup** | `make` and `gcc` (~14 s on Apple M1); static binary, no `.so` copies | `cmake`, `gcc`, `python3` (~90 s on Apple M4 Max); copy 9 ARM64 `.so` files |

## 2. Building a Static Blink Binary

This procedure builds Blink inside a `debian:trixie-slim` ARM64 sandbox and stores it on a persistent named `ext4lite` volume (created automatically by `-v`). It requires `rungvx` (see [`../../README.md`](../../README.md#install)), an ARM64 host, and internet access. Section 7 records manual verification on macOS ARM64 (`hvf`); Linux and Windows ARM64 hosts remain untested (see Section 9).

Build from `master` rather than the older `1.1.0` tag. Recent commits add SSE4.1, SSE4.2, AVX, AVX2, and ARM64 JIT fixes needed by current Linux images.

1. Start the sandbox with a persistent named volume and one published port for HTTP testing.

   ```sh
   rungvx run -it -p 127.0.0.1:8080:8000 -v blink-amd64:/amd64 debian:trixie-slim bash
   ```

2. Install the compiler and OCI image tools inside the sandbox.

   ```sh
   apt-get update
   apt-get install -y --no-install-recommends \
     ca-certificates git make gcc libc6-dev skopeo umoci
   ```

3. Clone Blink, compile a static release binary, and return to `/`. The build takes about 14 seconds on an Apple M1.

   ```sh
   git clone --depth 1 https://github.com/jart/blink.git /amd64/src
   cd /amd64/src
   ./configure --static MODE=rel
   make -j"$(nproc)" o/rel/blink/blink
   cp o/rel/blink/blink /amd64/blink
   cd /
   ```

4. Verify that the binary starts and links statically.

   ```sh
   /amd64/blink -v
   ldd /amd64/blink || true
   ```

   Expected output: `Blink Virtual Machine 1.1.0 (...)` (`master` still prints `1.1.0` in `-v`) followed by `not a dynamic executable` from `ldd`.

Because `/amd64/blink` is static (about 4.6 MiB), you can drop it into any `amd64` root filesystem without copying ARM64 shared libraries. Stay inside this sandbox session for Sections 3 and 4 so `skopeo` and `umoci` remain installed; exiting discards the ephemeral root layer.

## 3. Running an Alpine (`musl`) Image

These steps unpack `alpine:3.20` (`linux/amd64`), install a package with `apk`, and run a shell pipeline inside the active sandbox from Section 2.

> [!IMPORTANT]
> Use `chroot` rather than Blink's `-C` virtual-root flag (Section 4.2) for Alpine images. Alpine links `/bin/sh` and core utilities via absolute symlinks to `/bin/busybox`, which fail to resolve under `-C`.

1. Pull the `linux/amd64` Alpine image into a local OCI image directory and unpack its root filesystem.

   ```sh
   skopeo copy --override-os linux --override-arch amd64 \
     docker://docker.io/library/alpine:3.20 oci:/amd64/oci:alpine
   umoci unpack --image /amd64/oci:alpine /amd64/alpine
   ```

2. Copy the static Blink binary and DNS configuration into the unpacked root filesystem.

   ```sh
   ROOT=/amd64/alpine/rootfs
   mkdir -p "$ROOT/usr/local/bin"
   cp /amd64/blink "$ROOT/usr/local/bin/blink"
   cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
   ```

3. Mount `/proc`, `/dev`, and `/sys` inside the root filesystem.

   ```sh
   mount -t proc proc "$ROOT/proc"
   mount --rbind /dev "$ROOT/dev"
   mount -t sysfs sysfs "$ROOT/sys"
   ```

4. Verify the guest architecture and run a shell pipeline inside the `chroot`.

   ```sh
   chroot "$ROOT" /usr/local/bin/blink /bin/sh -c 'uname -m && seq 1 1000 | sort -n | gzip | sha256sum'
   ```

   Expected output: `x86_64` on the first line, followed by a SHA-256 digest.

5. Install and run an `amd64` package with `apk`.

   ```sh
   chroot "$ROOT" /usr/local/bin/blink /bin/sh -c \
     'apk update -q && apk add -q --no-cache jq && echo "{\"ok\":7}" | jq .ok'
   ```

   Expected output: `7`.

The `/amd64` volume keeps the unpacked root filesystem, `/usr/local/bin/blink`, and `/etc/resolv.conf` across sandbox restarts. After restarting the sandbox, set `ROOT=/amd64/alpine/rootfs` first, then repeat step 3 (`mount`).

## 4. Running a Debian or Python (`glibc`) Image

These steps unpack `python:3.13-slim-trixie` (`linux/amd64`), run `python3` and `pip`, and serve HTTP on the published host port. Note that `apt-get` and `dpkg` fail inside Debian guests under Blink (see Section 9); install Debian packages when building the image instead.

> [!IMPORTANT]
> Pass `-m` (memory-safe mode) whenever you run Debian, Python, or other `glibc` dynamic binaries under Blink inside `gvx`. Without `-m`, Blink's default linear memory mode fails at load time with `cannot map zero-fill pages` on `glibc` shared libraries.

### 4.1 Running Inside `chroot`

Run these steps inside the active sandbox from Section 2. This section reassigns `ROOT` from `/amd64/alpine/rootfs` to `/amd64/python/rootfs`.

1. Pull and unpack the `linux/amd64` Python image.

   ```sh
   skopeo copy --override-os linux --override-arch amd64 \
     docker://docker.io/library/python:3.13-slim-trixie oci:/amd64/oci:python
   umoci unpack --image /amd64/oci:python /amd64/python
   ```

2. Copy Blink and DNS settings, then mount `/proc`, `/dev`, and `/sys`.

   ```sh
   ROOT=/amd64/python/rootfs
   mkdir -p "$ROOT/usr/local/bin"
   cp /amd64/blink "$ROOT/usr/local/bin/blink"
   cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
   mount -t proc proc "$ROOT/proc"
   mount --rbind /dev "$ROOT/dev"
   mount -t sysfs sysfs "$ROOT/sys"
   ```

3. Run Python and verify `pip` works directly through its `#!` interpreter line.

   ```sh
   chroot "$ROOT" /usr/local/bin/blink -m /usr/local/bin/python3 \
     -c 'import platform, sys; print(platform.machine(), sys.version.split()[0])'
   chroot "$ROOT" /usr/local/bin/blink -m /usr/local/bin/pip --version
   ```

   Expected output: `x86_64 3.13.x`, followed by the installed `pip` version line.

4. Start an HTTP server inside the image.

   ```sh
   chroot "$ROOT" /usr/local/bin/blink -m /usr/local/bin/python3 -m http.server 8000
   ```

5. Send an HTTP request from a second terminal on the host. On Windows PowerShell, use `curl.exe -s -o NUL -w '%{http_code}\n'`.

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
   ```

   Expected output: `200`. Press `Ctrl-C` in the sandbox terminal to stop `http.server`.

After restarting the sandbox, keep `-p 127.0.0.1:8080:8000` if you need HTTP forwarding, set `ROOT=/amd64/python/rootfs`, and repeat the `mount` commands in step 2. Blink enables its ARM64 JIT by default; pass `-j` to disable the JIT and run in interpreter mode.

### 4.2 Quick Runs Without `chroot` (`-C`)

For `glibc` images whose entrypoint does not rely on absolute symlinks, Blink's `-C` virtual-root flag runs a program without `chroot` or kernel mounts. Run this command back in the sandbox shell after stopping `http.server`:

```sh
/amd64/blink -m -C /amd64/python/rootfs /usr/local/bin/python3 \
  -c 'import platform; print(platform.machine())'
```

Expected output: `x86_64`.

Use `chroot` (Section 4.1) for full shells, Alpine images, or tools expecting mounted `/proc`, `/dev`, and `/sys`.

## 5. Running a Standalone Static `linux/amd64` Binary

Static `linux/amd64` executables need no root filesystem, `chroot`, or `-m` flag. Run this procedure from the host after exiting the Section 2 sandbox.

> [!IMPORTANT]
> Exit the Section 2 sandbox before launching a new `rungvx` process with the `blink-amd64` volume. `gvx` holds an exclusive file lock (`LOCK_EX`) on a read-write named volume, blocking a second sandbox from mounting it concurrently.

1. Place a static `linux/amd64` binary in your current host directory. For Go, compile with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o ./hello-amd64 .`.

2. Mount the persistent volume read-only alongside your host directory and run the binary with Blink.

   ```sh
   rungvx run -v blink-amd64:/amd64:ro -v "$PWD:/work:ro" debian:trixie-slim \
     /amd64/blink /work/hello-amd64
   ```

Blink runs static binaries in its default linear memory mode with JIT enabled.

## 6. How the Setup Works

`rungvx` boots a standard `linux/arm64` sandbox where Blink runs as a normal user-space process. Blink translates guest `x86_64` instructions and Linux system calls into `linux/arm64` syscalls served by `gvx`'s user-space Linux kernel (Sentry).

| Component | Role |
| :--- | :--- |
| `-v blink-amd64:/amd64` | Persists the compiled `blink` binary and unpacked `amd64` root filesystems on one `ext4lite` volume. |
| Static `blink` (`MODE=rel`) | Translates `x86_64` ELF64 programs with an ARM64 JIT. Static linking removes all ARM64 library dependencies inside `chroot`. |
| `-m` flag | Enables Blink's software page-table mode. Required for `glibc` dynamic binaries inside `gvx`; optional for static binaries and Alpine. |
| `-C PATH` flag | Sets a virtual root directory without `chroot` or mounts; suitable for `glibc` entrypoints without absolute symlinks. |
| `-j` flag | Disables the JIT compiler and forces interpreter mode. |
| `skopeo` and `umoci` | Pull the `linux/amd64` OCI image and unpack its layers into a root filesystem directory. |
| `chroot` | Isolates the unpacked root filesystem and resolves absolute symlinks (such as Alpine's `/bin/sh`) inside `$ROOT`. |

The Sentry kernel provides no `binfmt_misc` (Linux's automatic binary-format handler), so it cannot launch an `amd64` binary directly. Start the initial command through `blink`. Blink intercepts `execve`, `#!` scripts, `system(3)`, and `popen(3)` inside the emulator, so child processes stay translated automatically.

## 7. Verified Workloads

The tables below record a manual evaluation on one host, not an automated end-to-end (`e2e/`) CI test.

| Item | Value |
| :--- | :--- |
| Host | MacBook Air (`MacBookAir10,1`, Apple M1), macOS `26.7.3` |
| Backend | `hvf`, 4 KiB guest pages |
| `rungvx` | commit `3cf56d54` (`go1.27.5 darwin/arm64`) |
| Blink | commit `b7b70356` (`./configure --static MODE=rel`), built in the sandbox |
| Images and binaries | `alpine:3.20`, `debian:trixie-slim`, `python:3.13-slim-trixie`, `node:22-trixie-slim` (`linux/amd64`), static Go `1.27.5` (`linux/amd64`) |

Each row below lists the tested workload, Blink execution mode, and observed outcome.

| Workload | Mode | Result |
| :--- | :--- | :--- |
| Static Go `1.27.5` binary (8 goroutines, channels) | Linear JIT (no `chroot`, `-v ...:ro`) | Pass |
| Alpine `3.20`: `busybox`, shell pipeline (`seq`, `sort`, `gzip`, `sha256sum`) | Linear JIT and `-m` JIT (`chroot`) | Pass |
| Alpine `3.20`: `apk update && apk add --no-cache jq` | Linear JIT and `-m` JIT (`chroot`) | Pass |
| Debian Trixie: `bash` pipeline (`seq`, `sort`, `gzip`, `sha256sum`) | `-m` JIT and `-m -j` (`chroot` and `-C`) | Pass |
| Debian Trixie: `bash` loop with 200 `fork` and `exec` calls | `-m` JIT and `-m -j` (`chroot`) | Pass |
| Debian Trixie: static `/sbin/ldconfig` | `-m` JIT (`chroot`) | Pass |
| Debian Trixie: `apt-get update && apt-get install jq` | `-m` JIT (`chroot`) | Fail (see Section 9) |
| Python `3.13`: `pip --version` via `#!` line, `os.system`, and `os.popen` | `-m` JIT (`chroot` and `-C`) | Pass |
| Python `3.13`: 8 threads, `subprocess`, `sqlite3`, `zlib`, `ssl` | `-m` JIT (`chroot` and `-C`) | Pass (25/25 repeats) |
| Python `3.13`: `http.server` with `urllib` client and host `-p` curl | `-m` JIT (`chroot` and `-C`) | Pass (`HTTP 200`) |
| Python `3.13`: `pip install requests` and HTTPS `GET https://example.com` | `-m` JIT (`chroot`) | Pass (with `/tmp` cleanup warnings) |
| Node.js `22`: `node -v`, V8 loop, and `fetch` | `-m` JIT and `-m -j` (`chroot`) | Fail (see Section 9) |

## 8. Performance

These single-run timings come from the Apple M1 host in Section 7 inside `gvx` (`hvf`). They illustrate order of magnitude rather than a formal benchmark. Linear JIT ran on Alpine `busybox` for `sha256sum`; `glibc` workloads (Debian and Python) require `-m` and therefore show `N/A` under Linear JIT.

| Workload | Native ARM64 | Blink Linear JIT | Blink `-m` JIT | Blink `-m -j` Interpreter |
| :--- | ---: | ---: | ---: | ---: |
| `sha256sum` of 256 MiB | 0.40 s | 10.2 s | 26.3 s | 313 s |
| Python loop, 5 million iterations | 0.30 s | N/A | 39.8 s | 238 s |
| `bash` loop, 200 `fork` and `exec` calls | 0.18 s | N/A | 2.90 s | 2.74 s |

Two tradeoffs stand out in these measurements:

- **Compute throughput:** Enabling `-m` adds software page-table translation, which roughly doubles compute time compared to linear mode (21.0 s vs. 10.2 s on Alpine `sha256sum`). For CPU-bound `glibc` programs, [Box64](box64-amd64.md) Dynarec is roughly 20x to 40x faster.
- **Process-spawning scripts:** Blink completes 200 `fork` and `exec` calls in under 3 seconds in both JIT and interpreter modes.

## 9. Known Limitations

Every row except the last reflects observed behavior on the host in Section 7 or direct inspection of `blink/syscall.c`.

| Area | Limitation | Practical Consequence |
| :--- | :--- | :--- |
| **`glibc` dynamic binaries without `-m`** | Blink's default linear memory mode fails with `cannot map zero-fill pages` on `glibc` shared libraries inside `gvx`. | Pass `-m` for Debian, Python, and other `glibc` images. |
| **Missing Linux syscalls (`eventfd`, `timerfd`, `signalfd`, `clone3`)** | `blink/syscall.c` omits `eventfd` and related Linux event descriptors. | `node:22-trixie-slim` aborts at startup in `uv_loop_init`. Use [Box64](box64-amd64.md) for Node.js and `libuv` workloads. |
| **`mremap()` unimplemented and `apt-get` / `dpkg` hangs** | `blink/syscall.c` stubs `mremap()` as unsupported. `apt-get` reports `Dynamic MMap ran out of room` and `unlockpt` errors, then hangs during `dpkg` unpack even with `APT::Cache-Start` and `APT::Sandbox::User=root`. | Install Debian packages during image creation or use Alpine with `apk` instead. |
| **`pip` temporary-directory cleanup** | `pip install` completes and installs working packages, but prints `Failed to remove contents in a temporary directory '/tmp/pip-...'`. | Clean stale `/tmp/pip-*` directories manually if disk space matters. |
| **Absolute symlinks under `-C`** | Blink's `-C` virtual-root mode does not resolve absolute symlinks such as Alpine's `/bin/sh` pointing to `/bin/busybox` inside the virtual root. | Use `chroot "$ROOT" /usr/local/bin/blink` for Alpine and shell-heavy images. |
| **Static build with `-s` syscall logging** | Passing `-s` (`strace`) to the static `MODE=rel` binary triggered `Segmentation fault` inside `gvx`. | Omit `-s` with the static release build. |
| **No `binfmt_misc`** | The `gvx` Sentry kernel cannot launch an `amd64` ELF directly. | Always start the top-level program through `blink`. |
| **Untested hosts and backends** | Only `darwin/arm64` (`hvf`) was evaluated. `linux/arm64` (`kvm`, `systrap`) and `windows/arm64` (`whpx`, `systrap`; see [`../compatibility.md`](../compatibility.md)) were not tested. | Validate your target workload on your host before relying on it. |
