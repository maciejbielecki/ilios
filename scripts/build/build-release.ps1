<#
.SYNOPSIS
  Builds an ILIOS release for Windows: web UI, ilios-server, ilios-agent, staged
  into dist\windows-<arch>\ with LICENSE, example configs, install/ops scripts,
  SHA256SUMS, plus a portable zip.

.DESCRIPTION
  The web UI is built in a scratch copy (<OutDir>\.work\web) so that the
  developer's web\node_modules and web\dist are never touched.

  Output:
    dist\windows-x86_64\                      staged tree (portable layout)
      ilios-server.exe, ilios-agent.exe
      web\                                    built UI (served by the server)
      config\server.example.toml, config\agent.toml.example
      install\install-*.ps1, uninstall-*.ps1  Windows installers (need Administrator)
      ops\IliosOps.psm1, backup.ps1, restore.ps1, upgrade-server.ps1, publish-agent-update.ps1
      LICENSE, SHA256SUMS
    dist\ilios-<version>-windows-x86_64.zip   portable zip of the tree above
    dist\ilios-<version>-windows-x86_64.zip.sha256

.EXAMPLE
  pwsh scripts/build/build-release.ps1
  pwsh scripts/build/build-release.ps1 -Target x86_64-pc-windows-msvc
  pwsh scripts/build/build-release.ps1 -WebDist web\dist      # reuse an already built UI
#>
[CmdletBinding()]
param(
    # Rust target triple; empty = the host toolchain (x86_64-pc-windows-gnu in the reference setup).
    [string] $Target = "",
    # Output root (default: <repo>\dist).
    [string] $OutDir = "",
    # Use this already built UI directory instead of building web\ (must contain index.html).
    [string] $WebDist = "",
    # Do not create the zip.
    [switch] $NoArchive,
    # Pass --locked to cargo (default on; use -Locked:$false during development).
    [bool] $Locked = $true
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
if (-not $OutDir) { $OutDir = Join-Path $repo "dist" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

function Get-WorkspaceVersion {
    $inPkg = $false
    foreach ($line in Get-Content (Join-Path $repo "Cargo.toml")) {
        if ($line -match '^\s*\[workspace\.package\]') { $inPkg = $true; continue }
        if ($line -match '^\s*\[') { $inPkg = $false }
        if ($inPkg -and $line -match '^\s*version\s*=\s*"([^"]+)"') { return $Matches[1] }
    }
    throw "version not found in [workspace.package] of Cargo.toml"
}

function Invoke-Native([string] $What, [scriptblock] $Block) {
    Write-Host "==> $What"
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

$version = Get-WorkspaceVersion
$arch = if ($Target) { ($Target -split '-')[0] } else {
    switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
        "X64" { "x86_64" } "Arm64" { "aarch64" } default { throw "unsupported architecture" }
    }
}
$name = "windows-$arch"
$stage = Join-Path $OutDir $name
Write-Host "ILIOS $version -> $stage"

# ---------------------------------------------------------------- 1. web UI
if ($WebDist) {
    $webOut = (Resolve-Path $WebDist).Path
    if (-not (Test-Path (Join-Path $webOut "index.html"))) { throw "$webOut has no index.html" }
} else {
    $work = Join-Path $OutDir ".work\web"
    New-Item -ItemType Directory -Force $work | Out-Null
    # Mirror web\ without node_modules / dist (robocopy exit codes < 8 mean success).
    robocopy (Join-Path $repo "web") $work /MIR /XD node_modules dist /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy web -> $work failed ($LASTEXITCODE)" }
    Push-Location $work
    try {
        Invoke-Native "npm ci (scratch copy)" { npm ci --no-audit --no-fund }
        Invoke-Native "npm run build" { npm run build }
    } finally { Pop-Location }
    $webOut = Join-Path $work "dist"
}

# ---------------------------------------------------------------- 1b. third-party licence texts
# Verbatim licence/notice files of every shipped crate and bundled npm package (offline: cargo
# metadata + the npm ci copy). Fails the build if a package's sources cannot be found.
$licWeb = if ($WebDist) { Join-Path $repo "web" } else { $work }
$licences = Join-Path $OutDir ".work\THIRD-PARTY-LICENSES.txt"
# The licence file covers the Windows and Linux builds: make sure every platform's crate sources are in the registry.
Invoke-Native "cargo fetch --locked" { cargo fetch --locked }
Invoke-Native "third-party licence texts" { node (Join-Path $repo "scripts\build\gen-third-party-licenses.mjs") --out $licences --web $licWeb }

# ---------------------------------------------------------------- 2. Rust
$cargoArgs = @("build", "--release", "-p", "ilios-server", "-p", "ilios-agent")
if ($Locked) { $cargoArgs += "--locked" }
if ($Target) { $cargoArgs += @("--target", $Target) }
Invoke-Native "cargo $($cargoArgs -join ' ')" { cargo @cargoArgs }
$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $repo "target" }
$binDir = if ($Target) { Join-Path $targetDir "$Target\release" } else { Join-Path $targetDir "release" }

# ---------------------------------------------------------------- 3. stage
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
foreach ($d in "config", "install", "ops") { New-Item -ItemType Directory -Force (Join-Path $stage $d) | Out-Null }
Copy-Item (Join-Path $binDir "ilios-server.exe") $stage
Copy-Item (Join-Path $binDir "ilios-agent.exe") $stage
Copy-Item -Recurse $webOut (Join-Path $stage "web")
Copy-Item (Join-Path $repo "LICENSE"), (Join-Path $repo "THIRD-PARTY-NOTICES.md"), $licences $stage
Copy-Item (Join-Path $repo "crates\ilios-server\config\server.example.toml") (Join-Path $stage "config")
Copy-Item (Join-Path $repo "crates\ilios-agent\dist\agent.toml.example") (Join-Path $stage "config")
Get-ChildItem (Join-Path $repo "packaging\windows") -Filter "*.ps1" | Copy-Item -Destination (Join-Path $stage "install")
foreach ($f in "IliosOps.psm1", "backup.ps1", "restore.ps1", "upgrade-server.ps1", "publish-agent-update.ps1") {
    Copy-Item (Join-Path $repo "scripts\ops\$f") (Join-Path $stage "ops")
}

# Sanity: the binaries run and report the expected version.
$v = & (Join-Path $stage "ilios-server.exe") version
if ($v -notmatch [regex]::Escape($version)) { throw "ilios-server version mismatch: $v" }
$v2 = & (Join-Path $stage "ilios-agent.exe") version
if ($v2 -notmatch [regex]::Escape($version)) { throw "ilios-agent version mismatch: $v2" }
Write-Host "    $v"
Write-Host "    $v2"

# ---------------------------------------------------------------- 4. checksums
$sums = Get-ChildItem -Recurse -File $stage | Where-Object { $_.Name -ne "SHA256SUMS" } | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stage.Length + 1) -replace '\\', '/'
    "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower(), $rel
}
[System.IO.File]::WriteAllText((Join-Path $stage "SHA256SUMS"), (($sums -join "`n") + "`n"))

# ---------------------------------------------------------------- 5. archive
if (-not $NoArchive) {
    $zip = Join-Path $OutDir "ilios-$version-$name.zip"
    if (Test-Path $zip) { Remove-Item -Force $zip }
    # Top-level folder inside the zip: ilios-<version>-windows-<arch>\
    $tmpRoot = Join-Path $OutDir ".work\zip"
    if (Test-Path $tmpRoot) { Remove-Item -Recurse -Force $tmpRoot }
    $inner = Join-Path $tmpRoot "ilios-$version-$name"
    New-Item -ItemType Directory -Force $tmpRoot | Out-Null
    Copy-Item -Recurse $stage $inner
    Compress-Archive -Path $inner -DestinationPath $zip -CompressionLevel Optimal
    Remove-Item -Recurse -Force $tmpRoot
    $h = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
    [System.IO.File]::WriteAllText("$zip.sha256", "$h  $(Split-Path -Leaf $zip)`n")
}

# ---------------------------------------------------------------- 6. report
Write-Host ""
Write-Host "Release staged in $stage"
foreach ($f in "ilios-server.exe", "ilios-agent.exe") {
    "{0,-20} {1,8:N1} MiB" -f $f, ((Get-Item (Join-Path $stage $f)).Length / 1MB) | Write-Host
}
"{0,-20} {1,8:N1} MiB" -f "web\", ((Get-ChildItem -Recurse -File (Join-Path $stage "web") | Measure-Object Length -Sum).Sum / 1MB) | Write-Host
if (-not $NoArchive) { "{0,-20} {1,8:N1} MiB" -f (Split-Path -Leaf $zip), ((Get-Item $zip).Length / 1MB) | Write-Host }
