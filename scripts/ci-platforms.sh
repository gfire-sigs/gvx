#!/usr/bin/env bash
# Compare the tested merge tree with its first parent, not just the last PR commit.
set -euo pipefail

all='linux android windows darwin'
full() {
    echo "targets=$all renderer-macos renderer-gbm"
    exit 0
}

# Release tags must not inherit path filters from a previous tag target.
if [[ ${GITHUB_REF_TYPE:-} == tag ]]; then full; fi
shared=$all
case "$GITHUB_EVENT_NAME" in
    pull_request)
        base=HEAD^1
        case "$GITHUB_BASE_REF" in
            android/*) shared='linux android' ;;
            viewer/*) shared=linux ;;
        esac
        ;;
    push)
        base=$BEFORE
        if [[ ! $base =~ ^[0-9a-f]{40}$ || $base =~ ^0+$ ]]; then full; fi
        git cat-file -e "$base^{commit}" 2>/dev/null || git fetch --depth=1 origin "$base" || full
        ;;
    *) full ;;
esac

files=$(mktemp)
trap 'rm -f "$files"' EXIT
# Include both sides of a rename, including moves between host implementations.
git diff --no-renames --name-only -z "$base" HEAD > "$files" || full
[[ -s $files ]] || full

targets=' '
while IFS= read -r -d '' path; do
    case "$path" in
        *.md|docs/*|website/*) continue ;;
        .github/workflows/platforms.yml|scripts/ci-platforms.sh|.github/workflows/ext.yml|go.mod|go.sum|ext/go.mod|ext/go.sum|ext/go.work) full ;;
        .github/workflows/ci.yml) hosts=$all ;;
        .github/workflows/android.yml|android/*|scripts/android/*) hosts=android ;;
        tools/androidprobe/*) hosts='linux android' ;;
        .github/workflows/linux16k.yml|scripts/linux16k/*) hosts=linux ;;
        scripts/codesign-exec.sh|entitlements.plist|pkg/sentry/platform/hvf/*|scripts/gpu/*) hosts='darwin renderer-macos' ;;
        pkg/sentry/platform/whpx/*) hosts=windows ;;
        ext/workers/gpu-renderer/*_linux.c|ext/workers/gpu-renderer/*_linux_test.c) hosts=renderer-gbm ;;
        ext/workers/gpu-renderer/*_darwin.c|ext/workers/gpu-renderer/patches/*) hosts='darwin renderer-macos' ;;
        ext/workers/gpu-renderer/*) hosts='darwin renderer-macos renderer-gbm' ;;
        *)
            # Only Go's exact GOOS suffixes narrow the host set. In particular,
            # pkg/abi/linux and syscalls/linux describe the guest on every host.
            if [[ ${path##*/} =~ ^.+_(darwin|windows|linux|android)(_(amd64|arm64))?(_test)?\.(go|s)$ ]]; then
                hosts=${BASH_REMATCH[1]}
                # Android also includes files selected by the linux build tag.
                if [[ $hosts == linux ]]; then hosts='linux android'; fi
            else
                hosts=$shared
            fi
            case "$path" in
                ext/extensions/gpu/*)
                    if [[ $hosts == *darwin* ]]; then hosts+=' renderer-macos'; fi
                    ;;
            esac
            ;;
    esac
    for host in $hosts; do
        if [[ $targets != *" $host "* ]]; then targets+="$host "; fi
    done
done < "$files"
echo "targets=${targets:1}"
