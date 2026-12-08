#!/usr/bin/env bash
# Prints the packages of the OWNED_* groups in .github/workflows/ci.yml on one
# line, or fails when it finds none. check-ci-owned.sh and test-darwin-hvf.sh
# read the lists from here.
set -euo pipefail

cd "$(dirname "$0")/.."

owned=$(awk '
	/^  OWNED(_[A-Z0-9_]+)?: >-/ { in_owned = 1; next }
	/^  OWNED(_[A-Z0-9_]+)?: [^>]/ {
		sub(/^  OWNED(_[A-Z0-9_]+)?:[[:space:]]*/, "")
		printf "%s ", $0
		in_owned = 0
		next
	}
	in_owned && /^    / { sub(/^    /, ""); printf "%s ", $0; next }
	in_owned { in_owned = 0 }
' .github/workflows/ci.yml)

if [ -z "${owned// /}" ]; then
	echo "ci-owned.sh: no OWNED_* group in .github/workflows/ci.yml" >&2
	exit 1
fi
printf '%s\n' "$owned"
