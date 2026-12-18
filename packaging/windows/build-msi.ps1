<#
.SYNOPSIS
  Builds ilios-agent-<v>-x64.msi and ilios-server-<v>-x64.msi with WiX v5 from a
  Windows release folder produced by scripts/build/build-release.ps1.

.DESCRIPTION
  WiX: uses `wix` from PATH, otherwise installs the WiX .NET tool (version
  -WixVersion, default 5.0.2, MS-RL licensed, no EULA acceptance needed) from
  nuget.org into <repo>\dist\.tools\wix with `dotnet tool install --tool-path`
  (no elevation). The Firewall and Util extensions (same version, nuget.org) are
  cached in that tool folder as well.
  Requires the .NET SDK (dotnet 6+).

.EXAMPLE
  pwsh packaging/windows/build-msi.ps1
  pwsh packaging/windows/build-msi.ps1 -Release dist\windows-x86_64 -OutDir dist\packages
#>
[CmdletBinding()]
param(
    [string] $Release = "",
    [string] $OutDir = "",
    [string] $WixVersion = "5.0.2"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
if (-not $Release) { $Release = Join-Path $repo "dist\windows-x86_64" }
if (-not $OutDir) { $OutDir = Join-Path $repo "dist\packages" }
$Release = (Resolve-Path $Release).Path
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

# ------------------------------------------------------------------ WiX toolset
$tools = Join-Path $repo "dist\.tools\wix"
$wix = (Get-Command wix -ErrorAction SilentlyContinue)?.Source
if (-not $wix) {
    $wix = Join-Path $tools "wix.exe"
    if (-not (Test-Path $wix)) {
        if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw "neither wix nor the .NET SDK (dotnet) is available" }
        Write-Host "==> dotnet tool install wix $WixVersion (nuget.org) -> $tools"
        & dotnet tool install wix --version $WixVersion --tool-path $tools
        if ($LASTEXITCODE -ne 0) { throw "dotnet tool install wix failed" }
    }
}
$wixV = (& $wix --version) -replace '\+.*$', ''
Write-Host "==> WiX $wixV ($wix)"
$major = [int]($wixV.Split('.')[0])
New-Item -ItemType Directory -Force $tools | Out-Null
Push-Location $tools   # extensions are cached in <cwd>\.wix\extensions
try {
    $extList = & $wix extension list 2>$null
    foreach ($ext in "WixToolset.Firewall.wixext", "WixToolset.Util.wixext") {
        if (-not ($extList -match [regex]::Escape($ext))) {
            & $wix extension add "$ext/$wixV"
            if ($LASTEXITCODE -ne 0) { throw "wix extension add $ext/$wixV failed" }
        }
    }

    # -------------------------------------------------------------- inputs
    $agentExe = Join-Path $Release "ilios-agent.exe"
    $serverExe = Join-Path $Release "ilios-server.exe"
    foreach ($f in $agentExe, $serverExe, (Join-Path $Release "web\index.html"), (Join-Path $Release "LICENSE"), (Join-Path $Release "THIRD-PARTY-NOTICES.md"), (Join-Path $Release "THIRD-PARTY-LICENSES.txt")) {
        if (-not (Test-Path $f)) { throw "$f not found - build the release first (scripts/build/build-release.ps1)" }
    }
    $version = ((& $serverExe version) -split ' ')[1]
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "MSI needs a numeric x.y.z version, got '$version'" }

    # SID of the virtual account NT SERVICE\ilios-agent: S-1-5-80- + SHA-1(UTF-16LE(UPPER(name))) as 5 LE uint32.
    $sha = [System.Security.Cryptography.SHA1]::HashData([System.Text.Encoding]::Unicode.GetBytes("ILIOS-AGENT"))
    $serviceSid = "S-1-5-80-" + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($sha, $_ * 4) }) -join "-")
    Write-Host "==> NT SERVICE\ilios-agent = $serviceSid"

    $gen = Join-Path $OutDir ".msi-work"
    New-Item -ItemType Directory -Force $gen | Out-Null
    $agentToml = Join-Path $gen "agent.toml"
    $t = (Get-Content -Raw (Join-Path $Release "config\agent.toml.example")) -replace '(?m)^package = "binary"', 'package = "msi"'
    if ($t -notmatch '(?m)^package = "msi"') { throw "could not set update.package = msi" }
    [System.IO.File]::WriteAllText($agentToml, $t.Replace("`r`n", "`n"))
    $serverToml = Join-Path $gen "server.example.toml"
    $s = (Get-Content -Raw (Join-Path $Release "config\server.example.toml")) -replace '(?m)^static_dir = "web/dist"', "static_dir = 'C:\Program Files\ILIOS\web'"
    if ($s -notmatch "(?m)^static_dir = 'C:\\Program Files\\ILIOS\\web'") { throw "could not set static_dir" }
    # The service manager discards stdout: the MSI's example logs to the folder the MSI creates.
    $s = $s -replace '(?m)^file = ""', "file = 'C:\ProgramData\ILIOS\server\logs\ilios-server.log'"
    if ($s -notmatch "(?m)^file = 'C:\\ProgramData\\ILIOS\\server\\logs\\ilios-server.log'") { throw "could not set logging.file" }
    [System.IO.File]::WriteAllText($serverToml, $s.Replace("`r`n", "`n"))

    $common = @("-arch", "x64", "-d", "Version=$version", "-d", "SourceDir=$Release", "-d", "LicenseFile=$(Join-Path $Release 'LICENSE')",
        "-d", "NoticesFile=$(Join-Path $Release 'THIRD-PARTY-NOTICES.md')",
        "-d", "LicensesFile=$(Join-Path $Release 'THIRD-PARTY-LICENSES.txt')",
        "-ext", "WixToolset.Util.wixext")

    $agentMsi = Join-Path $OutDir "ilios-agent-$version-x64.msi"
    Write-Host "==> $agentMsi"
    & $wix build @common -d "AgentToml=$agentToml" -d "ServiceSid=$serviceSid" -o $agentMsi (Join-Path $PSScriptRoot "wix\ilios-agent.wxs")
    if ($LASTEXITCODE -ne 0) { throw "wix build (agent) failed" }

    $serverMsi = Join-Path $OutDir "ilios-server-$version-x64.msi"
    Write-Host "==> $serverMsi"
    & $wix build @common -d "ExampleToml=$serverToml" -ext WixToolset.Firewall.wixext -o $serverMsi (Join-Path $PSScriptRoot "wix\ilios-server.wxs")
    if ($LASTEXITCODE -ne 0) { throw "wix build (server) failed" }
    Remove-Item -Recurse -Force $gen
    Get-ChildItem $OutDir -Filter "*.wixpdb" | Remove-Item -Force

    $sums = Get-ChildItem $OutDir -Filter "*.msi" | Sort-Object Name | ForEach-Object { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower(), $_.Name }
    [System.IO.File]::WriteAllText((Join-Path $OutDir "SHA256SUMS-msi.txt"), (($sums -join "`n") + "`n"))
    Get-ChildItem $OutDir -Filter "*.msi" | ForEach-Object { "{0,-36} {1,8:N1} MiB" -f $_.Name, ($_.Length / 1MB) } | Write-Host
} finally {
    Pop-Location
}
