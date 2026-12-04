#!/bin/sh
# Runs the guest micro-benchmarks with io_uring off and on, and prints two
# tables from the MBRESULT and MBSUMMARY lines:
#
#   1. Each uring_ case against its plain system call baseline (io_uring on).
#   2. Each case and cold-start stage with io_uring on against io_uring off.
#
# A ratio below 1.00 means the io_uring side is faster. Run it on an idle host:
# other VMs and builds move the numbers.
#
# Usage:
#   scripts/bench/iouring-compare.sh [-o log]   run TestE2EMicroBench, then report
#   scripts/bench/iouring-compare.sh -f log     report from a saved log
#
# The script passes GVX_E2E_BENCH_REPEAT, GVX_E2E_BENCH_ONLY, and
# GVX_E2E_BENCH_IOURING through to the test. See docs/components/io-uring.md,
# section "Performance Measurement", for the in-process engine benchmarks,
# which you compare with benchstat instead.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
log=""
input=""
status=0

while getopts "f:o:h" opt; do
	case "$opt" in
	f) input=$OPTARG ;;
	o) log=$OPTARG ;;
	*)
		sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
		exit 2
		;;
	esac
done

if [ -z "$input" ]; then
	if [ -z "$log" ]; then
		log=$(mktemp "${TMPDIR:-/tmp}/iouring-bench.XXXXXX")
	fi
	echo "Running TestE2EMicroBench; the log goes to $log" >&2
	# Only macOS needs the signing wrapper. Go on Windows starts the -exec
	# program with CreateProcess, which cannot run a shell script.
	if [ "$(uname -s)" = "Darwin" ]; then
		set -- -exec "$root/scripts/codesign-exec.sh"
	else
		set --
	fi
	set +e
	(cd "$root" && GVX_E2E_BENCH=1 go test -count=1 -v -timeout 60m \
		-run TestE2EMicroBench "$@" ./e2e/) >"$log" 2>&1
	status=$?
	set -e
	if [ "$status" -ne 0 ]; then
		echo "TestE2EMicroBench failed with status $status; the tables below can be partial." >&2
		grep -E "MBFAIL|--- FAIL" "$log" >&2 || true
	fi
	input=$log
fi

if [ ! -r "$input" ]; then
	echo "iouring-compare.sh: cannot read $input" >&2
	exit 2
fi
if [ "$status" -eq 0 ] && grep -qE "^(--- )?FAIL" "$input"; then
	echo "iouring-compare.sh: $input records a test failure; the tables can be partial." >&2
	status=1
fi

# Plain sh has no pipefail, so each stage writes a file and the script checks
# its status.
tables=$(mktemp "${TMPDIR:-/tmp}/iouring-tables.XXXXXX")
trap 'rm -f "$tables"' EXIT

if ! awk '
function base(b) { sub(/\+uring$/, "", b); return b }
function fields(s,    n, i, kv, toks) {
	delete f
	n = split(s, toks, /[ \t]+/)
	for (i = 1; i <= n; i++) {
		if (index(toks[i], "=") > 0) {
			split(toks[i], kv, "=")
			f[kv[1]] = substr(toks[i], length(kv[1]) + 2)
		}
	}
}
function ratio(a, b) { return (b > 0) ? sprintf("%.2f", a / b) : "n/a" }
/MBSUMMARY / {
	fields(substr($0, index($0, "MBSUMMARY ") + 10))
	k = base(f["backend"]) SUBSEP f["iouring"] SUBSEP f["name"]
	ns[k] = f["median_ns_per_op"]; cpu[k] = f["median_cpu_pct"]; records++
	if ("baseline" in f) pair[base(f["backend"]) SUBSEP f["name"]] = f["baseline"]
	names[f["name"]] = 1; backends[base(f["backend"])] = 1
	next
}
/MBRESULT / && /median_ns=/ {
	fields(substr($0, index($0, "MBRESULT ") + 9))
	k = base(f["backend"]) SUBSEP f["iouring"] SUBSEP f["name"]
	ns[k] = f["median_ns"]; cpu[k] = ""; records++
	names[f["name"]] = 1; backends[base(f["backend"])] = 1
	next
}
/MBSKIP / { skips++ }
END {
	if (records == 0) {
		print "iouring-compare.sh: no MBSUMMARY or cold-start MBRESULT lines in the input" > "/dev/stderr"
		exit 3
	}
	print "Table 1: uring_ case against its baseline, io_uring on (median ns per op; ratio = case / baseline)"
	printf "%-10s %-28s %-15s %14s %14s %7s %9s %9s\n", "backend", "case", "baseline", "case_ns", "base_ns", "ratio", "case_cpu%", "base_cpu%"
	for (pk in pair) {
		split(pk, p, SUBSEP)
		b = p[1]; c = p[2]; bl = pair[pk]
		kc = b SUBSEP "on" SUBSEP c; kb = b SUBSEP "on" SUBSEP bl
		if (!(kc in ns) || !(kb in ns)) continue
		printf "%-10s %-28s %-15s %14.0f %14.0f %7s %9s %9s\n", b, c, bl, ns[kc], ns[kb], ratio(ns[kc], ns[kb]), cpu[kc], cpu[kb]
	}
	print ""
	print "Table 2: io_uring on against off (median ns per op; ratio = on / off)"
	printf "%-10s %-28s %14s %14s %7s %9s %9s\n", "backend", "case", "off_ns", "on_ns", "ratio", "off_cpu%", "on_cpu%"
	for (b in backends) for (n in names) {
		ko = b SUBSEP "off" SUBSEP n; kn = b SUBSEP "on" SUBSEP n
		if (!(ko in ns) || !(kn in ns)) continue
		printf "%-10s %-28s %14.0f %14.0f %7s %9s %9s\n", b, n, ns[ko], ns[kn], ratio(ns[kn], ns[ko]), cpu[ko], cpu[kn]
	}
	print ""
	printf "Skipped uring_ cases with io_uring off: %d\n", skips
	print "For the in-process engine benchmarks, run them with -count=10 and compare with benchstat:"
	print "  go test -count=10 -run \"^$\" -bench \"IOUring|Syscall\" -benchmem ./pkg/sentry/syscalls/linux/ > new.txt"
	print "  benchstat old.txt new.txt"
}
' "$input" >"$tables"; then
	echo "iouring-compare.sh: cannot parse $input" >&2
	# Report the test failure first when there is one.
	[ "$status" -ne 0 ] && exit "$status"
	exit 2
fi

# Sort the rows of each table, and keep headers and notes in place.
if ! awk '
	/^Table / || /^backend / || /^$/ || /^Skipped/ || /^For / || /^  / { flush(); print; next }
	{ rows[++n] = $0 }
	function flush(   i, j, t) {
		for (i = 2; i <= n; i++) { t = rows[i]; for (j = i - 1; j >= 1 && rows[j] > t; j--) rows[j + 1] = rows[j]; rows[j + 1] = t }
		for (i = 1; i <= n; i++) print rows[i]
		n = 0
	}
	END { flush() }
	' "$tables"; then
	echo "iouring-compare.sh: cannot format the tables" >&2
	exit 2
fi

if [ "$status" -ne 0 ]; then
	echo "iouring-compare.sh: TestE2EMicroBench failed with status $status" >&2
fi
exit "$status"
