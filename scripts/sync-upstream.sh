#!/usr/bin/env bash
# Synchronize the fork with google/gvisor (docs/architecture.md section 2.3).
#
# Runs tools/upstream -mode=sync (defaulting to -strategy=archive -timeout=10m),
# regenerates packages listed in tools/gostateify/packages.txt, runs go mod tidy
# when go.mod or go.sum changed, refreshes runtime and viewer notices
# and docs/tier2-index.md, and verifies stateify drift, licenses, doccheck, all
# five host targets, android/arm64, and gVisor static analyzers.
#
# Leading script options:
#   --skip-lint                  Skip scripts/gvisorlint.sh (CI runs it in parallel).
#   --skip-tests                 Skip fast domain contract tests.
#   --upstream-bin=<path>        Reuse a pre-built tools/upstream binary.
#   --upstream-bin <path>        Space-separated form of --upstream-bin.
#
# All remaining arguments pass through to tools/upstream -mode=sync, for example
# -release=release-20261225.0, -resolved=/path/to/resolve.json, -ref=<sha>, or -offline.
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$script_dir/.." && pwd)
readonly script_dir repo_root

if ! command -v go >/dev/null 2>&1; then
  printf 'required command not found: go\n' >&2
  exit 127
fi

resolve_path_abs() {
  local raw="$1"
  if [[ "$raw" == /* ]]; then
    printf '%s\n' "$raw"
    return
  fi
  local dir base
  dir=$(dirname -- "$raw")
  base=$(basename -- "$raw")
  printf '%s/%s\n' "$(cd -- "$dir" && pwd)" "$base"
}

skip_lint=false
skip_tests=false
upstream_bin=""
sync_args=()
has_strategy=false
has_timeout=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-lint)
      skip_lint=true
      shift
      ;;
    --skip-tests)
      skip_tests=true
      shift
      ;;
    --upstream-bin=*)
      upstream_bin="${1#--upstream-bin=}"
      if [[ -z "$upstream_bin" ]]; then
        printf 'error: --upstream-bin requires a non-empty path\n' >&2
        exit 2
      fi
      upstream_bin=$(resolve_path_abs "$upstream_bin")
      shift
      ;;
    --upstream-bin)
      if [[ $# -lt 2 || -z "$2" ]]; then
        printf 'error: --upstream-bin requires a path argument\n' >&2
        exit 2
      fi
      upstream_bin=$(resolve_path_abs "$2")
      shift 2
      ;;
    -strategy=*|--strategy=*|-strategy|--strategy)
      has_strategy=true
      sync_args+=("$1")
      shift
      ;;
    -timeout=*|--timeout=*|-timeout|--timeout)
      has_timeout=true
      sync_args+=("$1")
      shift
      ;;
    *)
      sync_args+=("$1")
      shift
      ;;
  esac
done

go_privacy_flags=(-trimpath -buildvcs=false "-ldflags=-buildid=")

run_upstream() {
  if [[ -n "$upstream_bin" ]]; then
    "$upstream_bin" "$@"
  else
    go run "${go_privacy_flags[@]}" ./tools/upstream "$@"
  fi
}

cmd_args=(-mode=sync -root=. -max-ratio=0.05 -regen-stateify)
if [[ "$has_strategy" != true ]]; then
  cmd_args+=("-strategy=archive")
fi
if [[ "$has_timeout" != true ]]; then
  cmd_args+=("-timeout=10m")
fi
if [[ ${#sync_args[@]} -gt 0 ]]; then
  cmd_args+=("${sync_args[@]}")
fi

cd -- "$repo_root"
run_upstream "${cmd_args[@]}"

if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if ! git diff --quiet -- go.mod go.sum; then
    GOFLAGS= go mod tidy
  fi
fi

# Refresh derived license notices and Tier 2 index, then verify all static gates.
go run "${go_privacy_flags[@]}" ./tools/licenses -o pkg/rungvx/licenses/THIRD_PARTY_LICENSES.txt
go run "${go_privacy_flags[@]}" ./tools/licenses -viewer -o cmd/gvx-viewer/THIRD_PARTY_LICENSES.txt
go run "${go_privacy_flags[@]}" ./tools/licenses -check

"$script_dir/gostateify.sh" -check
run_upstream -mode=index -root=.
run_upstream -mode=index -check
run_upstream -mode=doccheck

targets=(linux/amd64 linux/arm64 darwin/arm64 windows/amd64 windows/arm64)
for target in "${targets[@]}"; do
  printf 'building %s\n' "$target"
  GOOS=${target%/*} GOARCH=${target#*/} go build "${go_privacy_flags[@]}" ./...
done

printf 'building android/arm64\n'
GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build "${go_privacy_flags[@]}" ./...

if [[ -f "$repo_root/ext/go.mod" ]]; then
  ext_gowork="off"
  if [[ -f "$repo_root/ext/go.work" ]]; then
    ext_gowork="$repo_root/ext/go.work"
  fi
  for target in "${targets[@]}" android/arm64; do
    printf 'building ext %s (ext_all)\n' "$target"
    GOWORK="$ext_gowork" GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go -C ext build "${go_privacy_flags[@]}" -tags ext_all ./...
  done
  for target in linux/amd64 linux/arm64; do
    printf 'building ext %s (ext_all,nvproxy)\n' "$target"
    GOWORK="$ext_gowork" GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go -C ext build "${go_privacy_flags[@]}" -tags ext_all,nvproxy ./...
  done
fi

run_contract_test() {
  local pkg="$1"
  local pattern="$2"
  local out=""
  local status=0
  set +e
  out=$(go test -count=1 "$pkg" -run "$pattern" 2>&1)
  status=$?
  set -e
  printf '%s\n' "$out"
  if [[ "$status" -ne 0 ]]; then
    return "$status"
  fi
  if grep -Eq '(testing: warning: no tests to run|\[(no test files|no tests to run)\])' <<< "$out"; then
    printf 'error: contract test %s (%s) matched no tests\n' "$pkg" "$pattern" >&2
    return 1
  fi
}

if [[ "$skip_tests" != true ]]; then
  run_contract_test ./pkg/sentry/fsimpl/fsutilx '^TestVFSOptionStructParity$'
  run_contract_test ./pkg/sentry/fsimpl/sys '^TestNodeCPUsAreTheCPUsOfTheMachine$'
  run_contract_test ./pkg/sentry/socket/netfilter '^TestRawDefaultTablesMarshalMatchesDefaultLinuxTables$'
  run_contract_test ./pkg/sentry/socket/netfilter '^TestRestoredRawStackConvertNetstackToBinary$'
  run_contract_test ./pkg/sentry/socket/netfilter '^TestMarshalTargetForWireNegativeCases$'
  run_contract_test ./pkg/sentry/socket/netfilter '^TestIPTablesWithStandardMatchersAndTargetsSurvivesSaveLoad$'
  run_contract_test ./pkg/sentry/socket/netstack '^TestRestoredRootAndChildStacksHaveWrappedLinuxIPTables$'
  run_contract_test ./pkg/sentry/socket/netstack '^TestRestoredStackCreatorUsesWrappedLinuxIPTables$'
  if [[ "$(uname -s)" == "Linux" ]]; then
    run_contract_test ./pkg/gvx '^TestSeccompFilterConfigOptionsParity$'
    run_contract_test ./pkg/gvx '^TestHostFilesystemRulesAllow'
    run_contract_test ./pkg/gvx '^TestEmbedderRulesAllow'
    run_contract_test ./pkg/gvx '^TestExtensionSeccompRulesPinRecvMsgAndForbidSendMsg$'
    run_contract_test ./pkg/gvx '^TestKVMDeferredMmapSeccompRuleOrder$'
  fi
fi

if [[ "$skip_lint" != true ]]; then
  "$script_dir/gvisorlint.sh"
fi
