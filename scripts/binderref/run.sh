#!/usr/bin/env bash
# Records the reference trace of binderprobe on a real Linux kernel.
#
# Run this script inside the Ubuntu distribution of WSL2, as root. It changes
# nothing else on the system.
#
# What it installs: qemu-system-x86, cpio, and zstd, through apt-get, and only
# when one of the commands qemu-system-x86_64, cpio, or zstd is missing. It
# never installs the kernel package.
#
# What it downloads: linux-image-unsigned-7.0.0-44-generic and
# linux-modules-7.0.0-44-generic, both at version 7.0.0-44.44, into
# /var/tmp/binderref/debs, with apt-get download. The apt package cache keeps a copy.
#
# What it extracts: only ./boot/vmlinuz-7.0.0-44-generic from the image package,
# and only the binder module from the modules package, into /var/tmp/binderref/root.
# No package is installed.
#
# The script refuses any file whose SHA-256 differs from the value in this script.
#
# What it boots: the kernel three times in QEMU with KVM, with no network. The
# initramfs holds init, the probe, and binder_linux.ko. The script prints the
# trace only when the three runs are equal and pass the checks of check_trace.
#
# Writes: /var/tmp/binderref and the apt package cache. Nothing else.
#
# Usage:
#   scripts/binderref/run.sh [PROBE] [INIT] > e2e/testdata/binder/linux.trace
#     PROBE  Default: /var/tmp/binderref/binderprobe (built for linux/amd64)
#     INIT   Default: /var/tmp/binderref/init
#   scripts/binderref/run.sh --check TRACE1 TRACE2 TRACE3
#     Checks three existing recordings without a boot.
#
# Build the two programs on any host with Go:
#   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o binderprobe ./internal/acceptprog/binderprobe
#   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o init scripts/binderref/init.go
#
# Kernel command line: console=ttyS0 rdinit=/init panic=-1 quiet loglevel=0 lsm=capability
set -euo pipefail

# Standard output is reserved for the trace. Descriptor 3 keeps it, and every
# other command writes to standard error.
exec 3>&1
exec 1>&2

version=7.0.0-44-generic
pkgver=7.0.0-44.44
image_pkg=linux-image-unsigned-$version
modules_pkg=linux-modules-$version

# SHA-256 values of the files that the script uses.
sha_image_deb=14f76a15ade308c767be79bf2833f0a4a9460b5e4fc077cee18ac99902ee06d5
sha_modules_deb=f337c0089e5cf7dcb9bc8bd5fd42bafac09a24cfdf24b6b3edebe0fd82714df2
sha_vmlinuz=25cc1d3b4f9c91958a6f35ae3ddf05f640990c08c489f3eea7f661061ef59719
sha_module=43246ab14520dd30b22da4a4b370c0b3faec5422e2baf5af63d08e6df0b1349c

# Paths of the two members inside the packages, as tar names them.
vmlinuz_member=./boot/vmlinuz-$version
module_member=./usr/lib/modules/$version/kernel/drivers/android/binder_linux.ko.zst

# The probe prints one BINDERPROBE-DONE line with the number of cases it ran.
expected_cases=60

work=/var/tmp/binderref
probe=${1:-$work/binderprobe}
init=${2:-$work/init}
cmdline="console=ttyS0 rdinit=/init panic=-1 quiet loglevel=0 lsm=capability"
qemu_limit=900
runs=3

log() { echo "run.sh: $*" >&2; }
die() { log "error: $*"; exit 1; }

# check_sha refuses a file whose SHA-256 is not the wanted value.
check_sha() {
	local file=$1 want=$2 got
	got=$(sha256sum "$file" | cut -d' ' -f1)
	[ "$got" = "$want" ] || die "SHA-256 of $file is $got, want $want"
}

# check_trace refuses a recording that is not a complete and clean trace.
check_trace() {
	local file=$1 first last n bad
	[ -s "$file" ] || die "refused $file: the trace is empty"
	first=$(head -n 1 "$file")
	last=$(tail -n 1 "$file")
	case "$first" in
	"REF-KERNEL "?*) ;;
	*) die "refused $file: the first line is not REF-KERNEL: $first" ;;
	esac
	bad=$(grep -n -E 'timeout|exit=|no reply' "$file" | head -n 1 || true)
	if [ -n "$bad" ]; then
		die "refused $file: line ${bad%%:*} has a failure word: ${bad#*:}"
	fi
	bad=$(sed -n '2,$p' "$file" | grep -n -v -E '^[a-z0-9-]+ (main|server|client) [0-9]+ |^BINDERPROBE-DONE [0-9]+$' | head -n 1 || true)
	if [ -n "$bad" ]; then
		die "refused $file: line $(( ${bad%%:*} + 1 )) is not a probe line: ${bad#*:}"
	fi
	case "$last" in
	"BINDERPROBE-DONE "*) ;;
	*) die "refused $file: the last line is not BINDERPROBE-DONE: $last" ;;
	esac
	n=${last#BINDERPROBE-DONE }
	[ "$n" = "$expected_cases" ] || die "refused $file: BINDERPROBE-DONE $n, want $expected_cases"
}

# same_runs refuses the set of traces when one differs from the first.
same_runs() {
	local first=$1 other
	local count
	count=$(wc -l < "$first")
	for other in "$@"; do
		if [ "$(wc -l < "$other")" != "$count" ]; then
			die "refused: $other has $(wc -l < "$other") lines, $first has $count"
		fi
		if ! cmp -s "$first" "$other"; then
			diff "$first" "$other" | head -n 10 >&2 || true
			die "refused: $other differs from $first"
		fi
	done
}

if [ "${1:-}" = "--check" ]; then
	shift
	[ "$#" -eq "$runs" ] || die "--check needs $runs trace files"
	for f in "$@"; do
		check_trace "$f"
	done
	same_runs "$@"
	log "the $runs traces are equal and pass the checks"
	exit 0
fi

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -f "$probe" ] || die "missing probe: $probe"
[ -f "$init" ] || die "missing init: $init"
command -v apt-get >/dev/null 2>&1 || die "apt-get is required"

# Step 1: install the tools that are missing.
for tool in qemu-system-x86_64 cpio zstd; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		log "installing qemu-system-x86, cpio, and zstd"
		apt-get update
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-x86 cpio zstd
		break
	fi
done

# Step 2: fetch each package at the pinned version, and check its hash.
mkdir -p "$work/debs"
fetch() { # PACKAGE SHA
	local name=$1 want=$2 file="$work/debs/$1_${pkgver}_amd64.deb"
	if [ ! -f "$file" ]; then
		apt-get update
		(cd "$work/debs" && apt-get download "$name=$pkgver")
	fi
	check_sha "$file" "$want"
}
fetch "$image_pkg" "$sha_image_deb"
fetch "$modules_pkg" "$sha_modules_deb"

# Step 3: extract only the two members. The tar names start with ./.
rm -rf "$work/root" "$work/initramfs"
mkdir -p "$work/root" "$work/initramfs"
dpkg-deb --fsys-tarfile "$work/debs/${image_pkg}_${pkgver}_amd64.deb" | tar -x -f - -C "$work/root" "$vmlinuz_member"
dpkg-deb --fsys-tarfile "$work/debs/${modules_pkg}_${pkgver}_amd64.deb" | tar -x -f - -C "$work/root" "$module_member"
vmlinuz="$work/root/boot/vmlinuz-$version"
module_zst="$work/root/usr/lib/modules/$version/kernel/drivers/android/binder_linux.ko.zst"
check_sha "$vmlinuz" "$sha_vmlinuz"
check_sha "$module_zst" "$sha_module"

# Step 4: build the initramfs. The file order is fixed, so the archive is the same each time.
[ -f "$probe" ] && [ -f "$init" ] || die "missing probe or init"
zstd -d -q -f -o "$work/initramfs/binder_linux.ko" "$module_zst"
cp "$init" "$work/initramfs/init"
cp "$probe" "$work/initramfs/binderprobe"
chmod 0755 "$work/initramfs/init" "$work/initramfs/binderprobe"
chmod 0644 "$work/initramfs/binder_linux.ko"
(cd "$work/initramfs" && printf '%s\n' binder_linux.ko init binderprobe | cpio -o -H newc --quiet --owner 0:0) | gzip -n -1 > "$work/initramfs.cpio.gz"

# Step 5: boot the kernel, and record the trace of each boot.
record_run() { # RUN
	local i=$1 raw console trace status=0
	raw="$work/qemu-$i.raw"
	console="$work/console-$i.log"
	trace="$work/run-$i.trace"
	# The LSM is limited to capability, so no policy changes the result.
	timeout "$qemu_limit" qemu-system-x86_64 -accel kvm -cpu host -m 1024 -smp 2 -nographic -no-reboot -nic none \
		-kernel "$vmlinuz" -initrd "$work/initramfs.cpio.gz" -append "$cmdline" \
		</dev/null >"$raw" 2>&1 || status=$?
	# The BIOS writes terminal reset codes before the first line. Remove them with the CR bytes.
	tr -d '\r' < "$raw" | sed -E 's/\x1b(\[[0-9;?]*[A-Za-z]|c)//g' > "$console"
	[ "$status" -eq 0 ] || die "run $i: qemu exit status $status, see $console"
	grep -E '^(INIT|ERR)\| ' "$console" >&2 || true
	# The BIOS text can end without a newline, so the prefix is matched anywhere on a line.
	grep -q 'REF| REF-KERNEL ' "$console" || die "run $i: no kernel line, see $console"
	grep -a -o 'REF| .*' "$console" | sed 's/^REF| //' > "$trace"
	check_trace "$trace"
}

traces=()
for i in $(seq 1 "$runs"); do
	record_run "$i"
	traces+=("$work/run-$i.trace")
done

# Step 6: keep the trace only when every run is equal.
same_runs "${traces[@]}"
cat "${traces[0]}" >&3
