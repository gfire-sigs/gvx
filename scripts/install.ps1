$ErrorActionPreference = 'Stop'

$Repo = 'gfire-sigs/gvx'
$InstallDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'gvx\bin' }

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($Arch.ToUpperInvariant()) {
  'AMD64' { $Target = 'windows-amd64' }
  'ARM64' { $Target = 'windows-arm64' }
  default { throw "Unsupported Windows architecture: $Arch" }
}

if ($env:VERSION) {
  $Version = $env:VERSION
} else {
  $Release = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest"
  $Version = $Release.tag_name
  if (-not $Version) {
    throw 'Could not determine latest release tag.'
  }
}

$Archive = "rungvx-$Version-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gvx-install-" + [System.Guid]::NewGuid().ToString('N'))

New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
try {
  $ArchivePath = Join-Path $TempDir $Archive
  Write-Host "Downloading $Archive ($Version)..."
  Invoke-WebRequest "$BaseUrl/$Archive" -OutFile $ArchivePath

  $SumsPath = Join-Path $TempDir 'SHA256SUMS'
  try {
    Invoke-WebRequest "$BaseUrl/SHA256SUMS" -OutFile $SumsPath
    $Match = Get-Content $SumsPath | Where-Object { $_ -match "^([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($Archive))$" } | Select-Object -First 1
    if ($Match -and ($Match -match '^([0-9a-fA-F]{64})')) {
      $Expected = $Matches[1].ToLowerInvariant()
      $Actual = (Get-FileHash $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($Actual -ne $Expected) {
        throw "Checksum mismatch for ${Archive}: got $Actual, want $Expected"
      }
    }
  } catch {
    if ($_.Exception.Message -like 'Checksum mismatch*') {
      throw
    }
  }

  $ExtractDir = Join-Path $TempDir 'extract'
  Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
  $BinSrc = Join-Path $ExtractDir "rungvx-$Version-$Target\rungvx.exe"
  if (-not (Test-Path $BinSrc)) {
    throw "Expected binary not found in archive: rungvx-$Version-$Target\rungvx.exe"
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $BinDest = Join-Path $InstallDir 'rungvx.exe'
  Copy-Item -Path $BinSrc -Destination $BinDest -Force
  Unblock-File -Path $BinDest

  Write-Host "Installed rungvx $Version to $BinDest"
  $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if ($UserPath -notlike "*$InstallDir*") {
    $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to your User PATH. Restart your terminal if needed."
  }
} finally {
  Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
