# Installation and Verification

Install `rungvx` from a prebuilt release archive or compile it from source with Go 1.27.5 or newer.

## Prebuilt Binary (macOS and Linux)

Download the latest release from [GitHub Releases](https://github.com/gfire-sigs/gvx/releases). Replace `darwin-arm64` with `darwin-arm64-ext` (for macOS GPU extensions), `linux-amd64`, `linux-arm64`, or `linux-arm64v8.2`.

```sh
VERSION=$(curl -fsSL https://api.github.com/repos/gfire-sigs/gvx/releases/latest | sed -n 's/.*"tag_name": "\([^"]*\)".*/\1/p')
TARGET=darwin-arm64
ARCHIVE="rungvx-${VERSION}-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/gfire-sigs/gvx/releases/download/${VERSION}/${ARCHIVE}"
tar -xzf "${ARCHIVE}"
mv "rungvx-${VERSION}-${TARGET}/rungvx" ./rungvx
xattr -d com.apple.quarantine ./rungvx 2>/dev/null || true
./rungvx version
```

## Prebuilt Binary (Windows PowerShell)

Replace `windows-amd64` with `windows-arm64` on ARM64 Windows.

```powershell
$Version = (Invoke-RestMethod https://api.github.com/repos/gfire-sigs/gvx/releases/latest).tag_name
$Target = "windows-amd64"
$Archive = "rungvx-$Version-$Target.zip"
Invoke-WebRequest "https://github.com/gfire-sigs/gvx/releases/download/$Version/$Archive" -OutFile $Archive
Expand-Archive -Path $Archive -DestinationPath . -Force
Unblock-File ".\rungvx-$Version-$Target\rungvx.exe"
.\rungvx-$Version-$Target\rungvx.exe version
```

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

## Verify Release Checksums and Attestations

Release workflows publish `SHA256SUMS`, keyless Cosign signatures, and GitHub build provenance attestations (`--deny-self-hosted-runners`).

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
