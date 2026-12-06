# Building a Pre-Warmed Snapshot Image

This guide shows how to package a warmed workload as a container image that restores a checkpoint instead of booting. The image holds a static `rungvx`, the EROFS layer cache, and a checkpoint bundle taken after the workload became ready.

A container started from the image skips the image pull, the layer conversion, and the application start. Its entrypoint runs `rungvx restore --pull=never`, and the guest listeners answer on the published ports as soon as the restore ends.

Follow the steps below to build an image, or consult [`../cli.md`](../cli.md#411-checkpoint-and-restore) and [`../troubleshooting.md`](../troubleshooting.md#21-running-rungvx-in-a-linux-container) for reference and recovery.

## 1. Contents of the Image

`tools/snapshotimage` boots the workload once on the build host and writes a Docker build context. The generated `Dockerfile` copies three paths onto the base image `gcr.io/distroless/static-debian12:nonroot`, which supplies the CA certificates.

| Image Path | Content |
| :--- | :--- |
| `/usr/local/bin/rungvx` | The static `rungvx` binary that saved the bundle (`CGO_ENABLED=0`). |
| `/cache` | The layer cache: one EROFS file per image layer, with no compressed blobs. |
| `/snapshot` | The checkpoint bundle: `manifest.json`, `state.img`, `pages.meta`, and `pages.img`. |
| `ENTRYPOINT` | `rungvx restore --pull=never -cache-dir=/cache -checkpoint-dir=/snapshot --cpus=N -p=0.0.0.0:PORT:GUEST_PORT`. |

UID `65532` owns the three paths and runs `rungvx`. The restore reads the cache and the bundle and writes neither, so the container also runs with a read-only root filesystem.

## 2. Building and Running an Image

This procedure builds a snapshot image of a web server that listens on guest port `8080`. It requires Go, Docker, and a `linux/amd64` or `linux/arm64` host of the same kind as the hosts that will run the image.

1. Build a static `rungvx` and the builder from the repository root.

   ```sh
   CGO_ENABLED=0 go build -o ./rungvx ./cmd/rungvx
   go build -o ./snapshotimage ./tools/snapshotimage
   ```

2. Boot the workload, wait for its health endpoint, and save the checkpoint. Replace `registry.example/app:1.2` with your image.

   ```sh
   ./snapshotimage \
     -rungvx ./rungvx \
     -out ./snapshot-context \
     -publish 8080 \
     -ready http:8080/healthz \
     registry.example/app:1.2
   ```

   The builder prints `restore verified` after it restores the bundle once and repeats the readiness checks.

3. Build the image from the generated context.

   ```sh
   docker build -t app-snapshot ./snapshot-context
   ```

4. Run the image and send a request.

   ```sh
   docker run --rm -p 8080:8080 app-snapshot
   curl http://127.0.0.1:8080/healthz
   ```

`IMAGE` is a registry reference or the path of a `docker save` archive, as in `rungvx run`. Arguments after `IMAGE` replace the image `Cmd`.

## 3. Builder Flags

The builder accepts these flags before `IMAGE`.

| Flag | Default | Effect |
| :--- | :--- | :--- |
| `-rungvx PATH` | `rungvx` | The binary that boots the workload and that the image runs. It must be a static executable. |
| `-out DIR` | (required) | The output directory. It must be absent or empty. |
| `-publish [CONTAINER_PORT:]GUEST_PORT` | none | Publish a guest TCP port in the image (repeatable). |
| `-ready CHECK` | (required) | A readiness check (repeatable, run in order). See Section 4. |
| `-ready-timeout DURATION` | `2m` | The time limit of each readiness wait. |
| `-cpus N` | `1` | The guest CPU count of the warm-up boot and of every restore. |
| `-run-arg FLAG` | none | An extra `rungvx run` flag for the warm-up boot (repeatable). |
| `-restore-arg FLAG` | none | An extra `rungvx restore` flag, also written to the entrypoint (repeatable). |
| `-base IMAGE` | `gcr.io/distroless/static-debian12:nonroot` | The base image of the `Dockerfile`. |
| `-user UID:GID` | `65532:65532` | The owner of the image files and the user that runs `rungvx`. |
| `-verify` | `true` | Restore the saved bundle once and repeat the readiness checks. |
| `-dockerfile` | `true` | Copy `rungvx` and write the `Dockerfile`. Pass `-dockerfile=false` to keep only `cache` and `snapshot`. |

A flag that changes the mounts, the backend, or the network mode must appear in both `-run-arg` and `-restore-arg`. For example, pass `-run-arg=-net=none -restore-arg=-net=none` for a workload without a network.

## 4. Readiness Checks

The builder runs the `-ready` checks in the given order. After the last check passes, the builder saves the checkpoint. Choose the check that shows that the workload finished its warm-up.

| Check | Passes When |
| :--- | :--- |
| `http:PORT[/PATH]` | A `GET` request to the published guest port returns a `2xx` status. |
| `tcp:PORT` | The guest accepts a connection and keeps it open for one second, or sends data. |
| `delay:DURATION` | The duration elapsed. Use it for a workload without a listener. |

A published port accepts host connections before the guest listens. For this reason the `tcp` check does not pass on a successful connect alone.

## 5. Restore Limits

`rungvx restore` refuses a bundle whose manifest does not match the host. Build the image on a host of the same kind as the hosts that run it.

| Limit | Rule |
| :--- | :--- |
| Platform scope | `linux/amd64` and `linux/arm64` with the `systrap` backend. |
| `rungvx` binary | The image runs the binary that saved the bundle. Rebuild the image for each new `rungvx` version. |
| Host | Host OS, architecture, backend, and user address holes must equal the values of the build host. |
| CPU features | The restore host must offer every CPU feature of the build host. Build on the oldest CPU model of the fleet. |
| CPU count | The restore host must have at least `-cpus` CPUs. |
| Layers and mounts | Layer digests, mounts, and the network mode must equal the values of the warm-up boot. |
| Connections | The guest listeners survive. The application must open its connections to other hosts again. |

A portable CPU profile will relax the CPU feature limit (issue `#300`). Until then, a bundle from a newer CPU model can fail on an older model.

## 6. Container Settings

The image needs no capability, no device, and no privileged mode. The table lists the settings. [`../troubleshooting.md`](../troubleshooting.md#21-running-rungvx-in-a-linux-container) explains the AppArmor and `ptrace` failures.

| Setting | Required Value |
| :--- | :--- |
| User | Non-root (UID `65532` by default). |
| Capabilities | None. `--cap-drop ALL` and `--security-opt no-new-privileges` work. |
| Root filesystem | Read-only works (`--read-only`). |
| `seccomp` | The runtime default profile works. |
| AppArmor | A profile that permits `ptrace` and signals between the container processes, or `Unconfined` on older runtimes. |
| `kernel.yama.ptrace_scope` | `0` or `1` on the host. |

Do not pass `-lockdown=false` in `-restore-arg`. `rungvx` applies host lockdown before loading the checkpoint state and pages, confining the guest inside the container.

## 7. Secrets and Shared State

Every container that starts from the image resumes the same memory. Treat the image as a copy of the warmed process.

- Do not give secrets to the warm-up boot. `state.img` and `pages.img` store the environment, the files, and the memory of the guest.
- Load credentials after the restore, for example from a file or an endpoint that the application reads on its first request.
- Do not create keys, tokens, or random identifiers during the warm-up. All containers share the values that the guest created before the checkpoint.
- Treat the image as you treat the application image. A reader of the image can read the guest memory.

## 8. Reproducible Example

`scripts/snapshot-image-demo.sh` runs the full procedure on a Linux host with Go and Docker. It builds an image of a small Go HTTP server (`internal/acceptprog/warmhttp`) and starts a container with `--read-only` and `--cap-drop ALL`.

```sh
./scripts/snapshot-image-demo.sh
```

The server creates a random boot ID before it listens. If the container answers its first request with the boot ID of the warmed process, the script passes.

The `snapshot-image` job of `.github/workflows/ci.yml` runs this script. `TestE2ESnapshotImageRestoresWarmHTTPServer` in `e2e/` makes the same check on each host OS without Docker.

## 9. Runtime Image of a Release

Each release pushes a runtime image to `ghcr.io/gfire-sigs/gvx` for `linux/amd64` and `linux/arm64`. `scripts/runtime-image/Dockerfile` defines the image, and `release.yml` builds it from the release archives.

| Image Property | Value |
| :--- | :--- |
| Base | `gcr.io/distroless/static-debian12:nonroot`, which supplies the CA certificates. |
| `/usr/local/bin/rungvx` | The static `rungvx` of the release. It is the entrypoint. |
| `/cache` | An empty layer cache directory that UID `65532` owns (`XDG_CACHE_HOME=/cache`). |
| User | `65532:65532`. |
| Tags | The release tag, such as `v1.2.3`. A release without a pre-release suffix also moves `latest`. |

Run a sandbox with the image as you run `rungvx` on the host. Replace `<VERSION>` with a release tag.

```sh
docker run --rm ghcr.io/gfire-sigs/gvx:<VERSION> run alpine:3.20 uname -a
```

To build a snapshot image without a Go toolchain for `rungvx`, copy the release binary out of the runtime image. Then pass it to the builder with `-rungvx ./rungvx`.

```sh
docker create --name gvx-runtime ghcr.io/gfire-sigs/gvx:<VERSION>
docker cp gvx-runtime:/usr/local/bin/rungvx ./rungvx
docker rm gvx-runtime
```

The image carries a SLSA build provenance attestation. Use this command to examine it.

```sh
gh attestation verify oci://ghcr.io/gfire-sigs/gvx:<VERSION> \
  --repo gfire-sigs/gvx \
  --signer-workflow gfire-sigs/gvx/.github/workflows/release.yml
```
