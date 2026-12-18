<#
.SYNOPSIS
  Removes the ILIOS server installed by install-server.ps1. REQUIRES Administrator
  (except -WhatIf).

.DESCRIPTION
  Default: stops and deletes the service, removes the firewall rule and the
  program files; KEEPS %ProgramData%\ILIOS\server (config + data: master key,
  CA, update key). -RemoveData also deletes that folder - enrolled agents must
  then be re-enrolled and encrypted secrets in the database become unreadable.
  The PostgreSQL database is never touched.

.EXAMPLE
  pwsh .\uninstall-server.ps1 -WhatIf
  pwsh .\uninstall-server.ps1
  pwsh .\uninstall-server.ps1 -RemoveData
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles "ILIOS"),
    [switch] $RemoveData
)
$ErrorActionPreference = "Stop"
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    if ($WhatIfPreference) { Write-Host "NOTE: not elevated - a real run requires Administrator. Showing the plan only." }
    else { throw "uninstall-server.ps1 must run in an elevated PowerShell (Run as Administrator). Use -WhatIf for a dry run." }
}
$exe = Join-Path $InstallDir "ilios-server.exe"
$cfgDir = Join-Path $env:ProgramData "ILIOS\server"

if (Get-Service ilios-server -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess("ilios-server", "stop and delete the service")) {
        if (Test-Path $exe) { & $exe service uninstall } else { Stop-Service ilios-server -ErrorAction SilentlyContinue; & sc.exe delete ilios-server | Out-Null }
        for ($i = 0; $i -lt 30 -and (Get-Service ilios-server -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
    }
} else { Write-Host "==> no ilios-server service registered" }

if ((Get-NetFirewallRule -Name "ILIOS-Server" -ErrorAction SilentlyContinue) -and $PSCmdlet.ShouldProcess("Windows Firewall", "remove rule ILIOS-Server")) {
    Remove-NetFirewallRule -Name "ILIOS-Server"
}
if ($PSCmdlet.ShouldProcess($InstallDir, "remove ilios-server.exe and web\")) {
    Remove-Item -Force -ErrorAction SilentlyContinue $exe, "$exe.prev"
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $InstallDir "web"), (Join-Path $InstallDir "web.prev")
    if ((Test-Path $InstallDir) -and -not (Get-ChildItem -Force $InstallDir)) { Remove-Item -Force $InstallDir }
}
if ($RemoveData) {
    if ($PSCmdlet.ShouldProcess($cfgDir, "DELETE configuration and data (master key, CA, update key)")) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $cfgDir
        $root = Join-Path $env:ProgramData "ILIOS"
        if ((Test-Path $root) -and -not (Get-ChildItem -Force $root)) { Remove-Item -Force $root }
    }
} else {
    Write-Host "==> kept $cfgDir (configuration + key material). Delete it with -RemoveData after taking a backup."
}
