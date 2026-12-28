#!/bin/sh
# Runs the guest micro-benchmarks with io_uring off and on, and prints two
# tables of medians:
#
#   1. Each io_uring case against its plain system call baseline.
#   2. Each other case and cold-start stage with io_uring on against off.
#
# A ratio below 1.00 means that the io_uring side is faster. A "~" after the
# ratio means that the ranges of the two sides overlap, so the runs do not show a
# difference. A "-" stands for a value that the log does not have or that does
# not compare. Run it on an idle host: other VMs and builds move the numbers.
#
# Usage:
#   scripts/bench/iouring-compare.sh [-o log]   run TestE2EMicroBench and report
#   scripts/bench/iouring-compare.sh -f log     report from a saved log
#
# GVX_E2E_BENCH_REPEAT and GVX_E2E_BENCH_ONLY select the runs and the cases.
# Section 12.5 of docs/components/io-uring.md describes the cases.
set -eu

usage() {
	sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

root=$(cd "$(dirname "$0")/../.." && pwd)
log=""
has_f=0
has_o=0
while getopts "f:o:h" opt; do
	case "$opt" in
	f) [ -n "$OPTARG" ] || usage; log=$OPTARG has_f=1 ;;
	o) [ -n "$OPTARG" ] || usage; log=$OPTARG has_o=1 ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
if [ "$has_f" -eq 1 ] && [ "$has_o" -eq 1 ]; then
	echo "iouring-compare.sh: -f and -o cannot be used together" >&2
	usage
fi
if [ "$#" -ne 0 ]; then
	echo "iouring-compare.sh: unexpected argument: $1" >&2
	usage
fi
if [ "$has_f" -eq 1 ] && [ ! -r "$log" ]; then
	echo "iouring-compare.sh: cannot read $log" >&2
	exit 2
fi

status=0
if [ "$has_f" -eq 0 ]; then
	[ -n "$log" ] || log=$(mktemp "${TMPDIR:-/tmp}/iouring-bench.XXXXXX")
	echo "Running TestE2EMicroBench; the log goes to $log" >&2
	# Only macOS needs the signing wrapper.
	if [ "$(uname -s)" = "Darwin" ]; then
		set -- -exec "$root/scripts/codesign-exec.sh"
	else
		set --
	fi
	(cd "$root" && GVX_E2E_BENCH=1 GVX_E2E_BENCH_IOURING=both \
		go test -count=1 -v -timeout 60m -run TestE2EMicroBench "$@" ./e2e/) >"$log" 2>&1 || status=$?
fi
if [ "$status" -ne 0 ] || grep -qE '^(--- )?FAIL' "$log"; then
	echo "The log records a failure, so the tables can be partial:" >&2
	grep -E 'MBFAIL|--- FAIL' "$log" >&2 || true
	status=1
fi

awk '
/MB(SUMMARY|SPREAD) |MBRESULT .* median_ns=/ {
	split("", f)
	for (i = 1; i <= NF; i++) if ((eq = index($i, "=")) > 0) f[substr($i, 1, eq - 1)] = substr($i, eq + 1)
	backend = f["backend"]
	on = sub(/\+uring$/, "", backend)
	key = backend SUBSEP f["name"]
	if ("min" in f) { low[key, on] = f["min"]; high[key, on] = f["max"]; next }
	if (!(key in seen)) { seen[key] = 1; keys[++count] = key }
	ns[key, on] = ("median_ns" in f) ? f["median_ns"] : f["median_ns_per_op"]
	if ("median_cpu_pct" in f) cpu[key, on] = f["median_cpu_pct"]
	if ("baseline" in f) baseline[key] = f["baseline"]
}
function get(array, key) { return (key in array) ? array[key] : "-" }
function range(key) { return (key in low) ? low[key] "-" high[key] : "-" }
function row(name, against, a, b, compareCPU,    p, ratio) {
	split(a, p, SUBSEP)
	ratio = "-"
	if ((a in ns) && (b in ns) && ns[b] + 0 > 0) {
		ratio = sprintf("%.2f", ns[a] / ns[b])
		if ((a in low) && (b in low) && low[a] + 0 <= high[b] + 0 && low[b] + 0 <= high[a] + 0) ratio = ratio "~"
	}
	printf "%-8s %-26s %-10s %11s %11s %6s %23s %23s %9s %9s\n", p[1], name, against, get(ns, a), get(ns, b), ratio,
		range(a), range(b), compareCPU ? get(cpu, a) : "-", compareCPU ? get(cpu, b) : "-"
}
function header(title) {
	print title
	printf "%-8s %-26s %-10s %11s %11s %6s %23s %23s %9s %9s\n", "backend", "case", "against", "case_ns", "against_ns", "ratio",
		"case_range", "against_range", "case_cpu%", "agst_cpu%"
}
END {
	if (count == 0) { print "iouring-compare.sh: no results in the log" > "/dev/stderr"; exit 2 }
	header("Table 1: io_uring case against its baseline, both with io_uring on")
	for (i = 1; i <= count; i++) if (keys[i] in baseline) {
		split(keys[i], p, SUBSEP)
		base = baseline[keys[i]]
		# The CPU time of getpid includes its calibration, so it does not
		# compare with the measured pass of an io_uring case.
		row(p[2], base, keys[i] SUBSEP 1, p[1] SUBSEP base SUBSEP 1, base != "getpid")
	}
	header("\nTable 2: io_uring on against off")
	for (i = 1; i <= count; i++) if (!(keys[i] in baseline)) {
		split(keys[i], p, SUBSEP)
		row(p[2], "off", keys[i] SUBSEP 1, keys[i] SUBSEP 0, 1)
	}
}
' "$log"
exit "$status"
