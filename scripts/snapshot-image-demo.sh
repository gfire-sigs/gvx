#!/usr/bin/env bash
# Builds a pre-warmed snapshot image of the guest warmhttp server with
# tools/snapshotimage, then restores it in a new unprivileged container. The
# restored server must report the boot ID of the process that the build warmed.
# Run it on a linux/amd64 or linux/arm64 host with Go and Docker.
# See docs/recipes/snapshot-image.md.
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
app_image=${GVX_SNAPSHOT_DEMO_APP_IMAGE:-gvx-snapshot-demo-app:local}
snapshot_image=${GVX_SNAPSHOT_DEMO_IMAGE:-gvx-snapshot-demo:local}
# The delay that the server spends before it listens. A cold boot pays it; a
# restore does not.
warmup=${GVX_SNAPSHOT_DEMO_WARMUP:-3s}
guest_port=8080

if [ "$(uname -s)" != "Linux" ]; then
	printf 'snapshot-image-demo: a snapshot image restores only on a Linux host\n' >&2
	exit 1
fi
for tool in go docker curl; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		printf 'snapshot-image-demo: %s is not installed\n' "$tool" >&2
		exit 1
	fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/gvx-snapshot-demo.XXXXXX")
container=""
cleanup() {
	status=$?
	trap - EXIT
	if [ -n "$container" ]; then
		if [ "$status" -ne 0 ]; then
			docker logs "$container" >&2 || true
		fi
		docker rm -f "$container" >/dev/null 2>&1 || true
	fi
	docker image rm -f "$app_image" >/dev/null 2>&1 || true
	rm -rf -- "$work" || true
	exit "$status"
}
trap cleanup EXIT

cd -- "$repo_root"
mkdir -p -- "$work/app"
CGO_ENABLED=0 go build -trimpath -o "$work/rungvx" ./cmd/rungvx
CGO_ENABLED=0 go build -trimpath -o "$work/snapshotimage" ./tools/snapshotimage
CGO_ENABLED=0 go build -trimpath -o "$work/app/warmhttp" ./internal/acceptprog/warmhttp

# The application image holds only the server. docker save writes the archive
# that the builder boots, so the demo needs no registry.
printf 'FROM scratch\nCOPY warmhttp /warmhttp\nENTRYPOINT ["/warmhttp"]\n' >"$work/app/Dockerfile"
docker build --quiet --tag "$app_image" "$work/app" >/dev/null
docker save --output "$work/app.tar" "$app_image"

"$work/snapshotimage" \
	-rungvx "$work/rungvx" \
	-out "$work/context" \
	-publish "$guest_port" \
	-ready "http:$guest_port/healthz" \
	"$work/app.tar" "-warmup=$warmup" 2>&1 | tee "$work/build.log"

warm_boot_id=$(sed -n 's/^LISTENING boot_id=\([0-9a-f]*\) .*/\1/p;T;q' "$work/build.log")
if [ -z "$warm_boot_id" ]; then
	printf 'snapshot-image-demo: the build log holds no boot ID\n' >&2
	exit 1
fi

docker build --quiet --tag "$snapshot_image" "$work/context" >/dev/null

# The container gets no capability, no new privilege, and no writable root.
container=$(docker run --detach \
	--read-only \
	--cap-drop ALL \
	--security-opt no-new-privileges \
	--publish "127.0.0.1::$guest_port" \
	"$snapshot_image")
host_addr=$(docker port "$container" "$guest_port/tcp" | head -n 1)

restored=""
for _ in $(seq 1 300); do
	if restored=$(curl --silent --fail --max-time 5 "http://$host_addr/"); then
		break
	fi
	if [ "$(docker inspect --format '{{.State.Running}}' "$container")" != "true" ]; then
		printf 'snapshot-image-demo: the snapshot container exited\n' >&2
		exit 1
	fi
	sleep 0.1
done

printf 'warmed boot ID: %s\nrestored response: %s\n' "$warm_boot_id" "$restored"
case "$restored" in
*"\"boot_id\":\"$warm_boot_id\""*"\"requests\":1}"*) ;;
*)
	printf 'snapshot-image-demo: the container did not restore the warmed server\n' >&2
	exit 1
	;;
esac
printf 'snapshot-image-demo: OK\n'
