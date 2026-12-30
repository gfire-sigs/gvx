#!/usr/bin/env bash
# Builds the programs of gvx-viewer for Android: cmd/gvx-viewer/helper/helper.dex.
#
# Usage: scripts/android/build-viewer-helper.sh [-check]
#
# The viewer embeds the file. helper.sum has the SHA-256 value of the source, so
# a test of the viewer fails when the source has no new build. With -check, the
# script writes nothing and compares a new build with the file.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

dir="$android_root/cmd/gvx-viewer/helper"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The stubs declare the classes of Android that android.jar does not have.
android_javac "$work/stub" "$dir/stub"
android_jar="$android_jar:$work/stub" android_javac "$work/classes" "$dir/src"
"$android_bt/d8" --release --min-api 34 --lib "$android_jar" --classpath "$work/stub" --output "$work" \
	$(find "$work/classes" -name '*.class' | LC_ALL=C sort)
if [ "${1:-}" = -check ]; then
	cmp "$work/classes.dex" "$dir/helper.dex"
	exit
fi
cp "$work/classes.dex" "$dir/helper.dex"
# A checkout on Windows can have other line ends.
cat "$dir"/src/dev/gfire/gvx/viewer/*.java | tr -d '\r' | sha256sum | cut -d' ' -f1 >"$dir/helper.sum"
