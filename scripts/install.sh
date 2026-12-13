#!/bin/sh
set -eu

REPO="gfire-sigs/gvx"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/.local/bin}"

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    fail "required command not found: $1"
  fi
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp

os_raw=$(uname -s)
arch_raw=$(uname -m)

case "$os_raw" in
  Darwin) os="darwin" ;;
  Linux) os="linux" ;;
  *) fail "unsupported operating system: $os_raw" ;;
esac

case "$arch_raw" in
  arm64|aarch64) arch="arm64" ;;
  x86_64|amd64) arch="amd64" ;;
  *) fail "unsupported architecture: $arch_raw" ;;
esac

if [ "$os" = "darwin" ] && [ "$arch" = "amd64" ]; then
  fail "Intel Macs (darwin/amd64) are unsupported; Apple Silicon (arm64) is required"
fi

target="${os}-${arch}"

if [ -n "${VERSION:-}" ]; then
  version="$VERSION"
else
  release_json=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest") ||
    fail "failed to query latest release from GitHub"
  version=$(printf '%s\n' "$release_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if [ -z "$version" ]; then
    fail "could not determine latest release tag"
  fi
fi

archive="rungvx-${version}-${target}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${version}"

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/gvx-install.XXXXXX")
cleanup() {
  status=$?
  trap - EXIT
  rm -rf -- "$tmp_dir" || true
  exit "$status"
}
trap cleanup EXIT

printf 'Downloading %s (%s)...\n' "$archive" "$version"
curl -fsSL -o "${tmp_dir}/${archive}" "${base_url}/${archive}" ||
  fail "failed to download ${base_url}/${archive}"

if curl -fsSL -o "${tmp_dir}/SHA256SUMS" "${base_url}/SHA256SUMS" 2>/dev/null; then
  expected=$(awk -v f="$archive" '$2 == f || $2 == ("*" f) { print $1; exit }' "${tmp_dir}/SHA256SUMS")
  if [ -n "$expected" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      actual=$(sha256sum "${tmp_dir}/${archive}" | awk '{ print $1 }')
    elif command -v shasum >/dev/null 2>&1; then
      actual=$(shasum -a 256 "${tmp_dir}/${archive}" | awk '{ print $1 }')
    else
      actual=""
    fi
    if [ -n "$actual" ] && [ "$actual" != "$expected" ]; then
      fail "checksum mismatch for ${archive}: got ${actual}, want ${expected}"
    fi
  fi
fi

tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
bin_src="${tmp_dir}/rungvx-${version}-${target}/rungvx"
if [ ! -f "$bin_src" ]; then
  fail "expected binary not found in archive: rungvx-${version}-${target}/rungvx"
fi

mkdir -p -- "$INSTALL_DIR"
cp -- "$bin_src" "${INSTALL_DIR}/rungvx"
chmod 0755 "${INSTALL_DIR}/rungvx"

if [ "$os" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "${INSTALL_DIR}/rungvx" 2>/dev/null || true
fi

printf 'Installed rungvx %s to %s/rungvx\n' "$version" "$INSTALL_DIR"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) printf 'Add %s to your PATH: export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR" ;;
esac
