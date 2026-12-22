#!/usr/bin/env bash
# Prepare only the working tree. The workflow publishes refs after validation.
set -euo pipefail

version=${1:-}
check=(go run -trimpath -buildvcs=false -ldflags=-buildid= ./tools/upstream -mode=versioncheck)
if [[ -z $version ]]; then
    history=$("${check[@]}")
    version=$(awk '{for (i=1; i<=NF; i++) if ($i ~ /^next_same_minor=/) print substr($i,17)}' <<< "$history")
    if [[ -z $version || $version == exhausted ]]; then
        echo 'No patch available. Specify the next minor version.' >&2
        exit 1
    fi
fi
[[ $version == v* ]] || version=v$version
"${check[@]}" -tag "$version" >&2
for tag in "$version" "ext/$version"; do
    if git show-ref --verify --quiet "refs/tags/$tag"; then
        echo "Tag already exists: $tag" >&2
        exit 1
    fi
done

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
awk -v tag="$version" -v date="$(date -u +%F)" '
    /^## / {
        if ($0 == "## [Unreleased]") {
            if (sections != 0) exit 1
            print "## [" tag "] - " date
            unreleased=1
            sections++
            next
        }
        if (index($0, "## [" tag "]") == 1) exit 1
        sections++
    }
    sections == 1 && !/^#/ && /[^[:space:]]/ { notes=1 }
    { print }
    END { if (!unreleased || !notes) exit 1 }
' CHANGELOG.md > "$tmp" || {
    echo 'Expected one nonempty leading ## [Unreleased] section and no duplicate release.' >&2
    exit 1
}
cat "$tmp" > CHANGELOG.md
printf '%s\n' "$version"
