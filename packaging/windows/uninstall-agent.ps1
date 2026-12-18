<#
.SYNOPSIS
  Removes the ILIOS agent installed by install-agent.ps1 (or the MSI's files if
  run after msiexec /x). REQUIRES Administrator (except -WhatIf).

.DESCRIPTION
  Default: stops and deletes ilios-agent + ilios-agent-helper and removes
  ilios-agent.exe; KEEPS %ProgramData%\ILIOS\agent (agent.toml, identity,
  buffered events, logs). -RemoveData deletes that folder too.
  Revoke the agent on the server as well (UI: Agents -> Revoke).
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
    else { throw "uninstall-agent.ps1 must run in an elevated PowerShell (Run as Administrator). Use -WhatIf for a dry run." }
}
$exe = Join-Path $InstallDir "ilios-agent.exe"
$agentDir = Join-Path $env:ProgramData "ILIOS\agent"

if ((Get-Service ilios-agent, ilios-agent-helper -ErrorAction SilentlyContinue) -and
    $PSCmdlet.ShouldProcess("ilios-agent, ilios-agent-helper", "stop and delete services")) {
    if (Test-Path $exe) { & $exe service uninstall }
    else { foreach ($s in "ilios-agent", "ilios-agent-helper") { Stop-Service $s -ErrorAction SilentlyContinue; & sc.exe delete $s | Out-Null } }
    for ($i = 0; $i -lt 30 -and (Get-Service ilios-agent, ilios-agent-helper -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
}
if ($PSCmdlet.ShouldProcess($exe, "remove")) {
    Remove-Item -Force -ErrorAction SilentlyContinue $exe, "$exe.old"
    if ((Test-Path $InstallDir) -and -not (Get-ChildItem -Force $InstallDir)) { Remove-Item -Force $InstallDir }
}
if ($RemoveData) {
    if ($PSCmdlet.ShouldProcess($agentDir, "DELETE agent.toml, identity, buffer and logs")) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $agentDir
        $root = Join-Path $env:ProgramData "ILIOS"
        if ((Test-Path $root) -and -not (Get-ChildItem -Force $root)) { Remove-Item -Force $root }
    }
} else {
    Write-Host "==> kept $agentDir (config, identity, buffered events). Delete it with -RemoveData."
}
