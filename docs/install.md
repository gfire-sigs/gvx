# Installation and Verification

Install `rungvx` with the one-line installer, download a release archive manually, or build from source with Go 1.27.5 or newer.

## Quick Install

The installer scripts detect your OS and architecture, verify `SHA256SUMS`, and clear OS download quarantine flags automatically.

**macOS and Linux:**

```sh
curl -fsSL https://raw.githubusercontent.com/gfire-sigs/gvx/main/scripts/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/gfire-sigs/gvx/main/scripts/install.ps1 | iex
```

Set `VERSION` (for example `VERSION=v0.40.10002026120704`) or `INSTALL_DIR` before running either script to pin a release or target directory.

## Manual Download

Download a release archive from [GitHub Releases](https://github.com/gfire-sigs/gvx/releases/latest) if you prefer not to run an install script.

1. Download the archive for your host (`darwin-arm64`, `darwin-arm64-ext` for macOS GPU extensions, `linux-amd64`, `linux-arm64`, `linux-arm64v8.2`, `windows-amd64`, or `windows-arm64`).
2. Extract the archive and clear the OS quarantine flag (`xattr -d com.apple.quarantine ./rungvx` on macOS, or `Unblock-File .\rungvx.exe` on Windows).
3. Run `./rungvx version` to verify the binary.

## Install with Go

Requires Go 1.27.5 or newer.

> [!IMPORTANT]
> On macOS, sign any binary built with `go install` or `go build` using [`entitlements.plist`](../entitlements.plist) so `Hypervisor.framework` can create a VM:
> `curl -fsSLO https://raw.githubusercontent.com/gfire-sigs/gvx/main/entitlements.plist && codesign --sign - --entitlements entitlements.plist --force "$(go env GOPATH)/bin/rungvx"`

```sh
CGO_ENABLED=0 go install z.gfire.dev/gvx/cmd/rungvx@latest
```

## Platform Requirements

| Host OS | Requirements |
| :--- | :--- |
| **macOS** (`darwin/arm64`) | Apple Silicon required (Intel Macs unsupported). Clear quarantine with `xattr -d com.apple.quarantine ./rungvx` on downloads. |
| **Windows** (`windows/amd64`, `windows/arm64`) | Windows 10 2004+ (`amd64`) or Windows 11 24H2 Build `26100.3915+` (`arm64`). Enable WHP (`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`), restart, then run `Unblock-File`. |
| **Linux** (`linux/amd64`, `linux/arm64`) | No root privileges, kernel modules, or hypervisor devices required. Supports 4 KiB and 16 KiB host pages. |

## Verify Release Signatures and Attestations

Release workflows publish `SHA256SUMS`, keyless Cosign signatures, and GitHub build provenance attestations (`--deny-self-hosted-runners`).

<details>
<summary>Optional: verify SHA256SUMS, Cosign signatures, and GitHub build provenance</summary>

```sh
curl -fsSLO "https://github.com/gfire-sigs/gvx/releases/download/${VERSION}/SHA256SUMS"
curl -fsSLO "https://github.com/gfire-sigs/gvx/releases/download/${VERSION}/SHA256SUMS.sigstore.json"
curl -fsSLO "https://github.com/gfire-sigs/gvx/releases/download/${VERSION}/rungvx-${VERSION}.sigstore.json"

shasum -a 256 -c SHA256SUMS --ignore-missing

cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/gfire-sigs/gvx/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS

gh attestation verify "${ARCHIVE}" \
  --bundle "rungvx-${VERSION}.sigstore.json" \
  --repo gfire-sigs/gvx \
  --signer-workflow gfire-sigs/gvx/.github/workflows/release.yml \
  --source-ref "refs/tags/${VERSION}" --deny-self-hosted-runners
```

</details>
