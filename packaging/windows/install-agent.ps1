<#
.SYNOPSIS
  Installs and enrolls the ILIOS agent as Windows services. REQUIRES AN ELEVATED
  PowerShell (Administrator), except with -WhatIf, which only prints the plan.

.DESCRIPTION
  * copies ilios-agent.exe to %ProgramFiles%\ILIOS
  * %ProgramData%\ILIOS\agent\agent.toml (from the example; kept if present),
    folder ACL: SYSTEM + Administrators full, NT SERVICE\ilios-agent read;
    logs\ writable by NT SERVICE\ilios-agent (the services write logs\agent.log and logs\helper.log;
    ilios-agent service install does not create that folder)
  * registers both services through the binary itself (ilios-agent.exe service install):
      ilios-agent-helper  LocalSystem, privileged collectors, no network
      ilios-agent         NT SERVICE\ilios-agent (virtual account), network + identity
    and restricts state\ to SYSTEM, Administrators and NT SERVICE\ilios-agent
  * enrolls with the bundle: -BundleFile is passed through as ilios-agent.exe enroll --bundle-file <path>,
    -Bundle is piped to enroll --bundle-stdin (never on the command line, where it would be
    visible in process listings), then re-applies
    the state\ ACL so the service account can read the identity written by the
    elevated enrollment
  * starts both services (unless -NoStart or not enrolled)

.EXAMPLE
  pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -WhatIf
  pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -Name web-01
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $From = (Split-Path -Parent $PSScriptRoot),
    [string] $InstallDir = (Join-Path $env:ProgramFiles "ILIOS"),
    [string] $Bundle = "",
    [string] $BundleFile = "",
    [string] $Name = "",
    [switch] $NoEnroll,
    [switch] $NoStart
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    if ($WhatIfPreference) { Write-Host "NOTE: not elevated - a real run requires Administrator. Showing the plan only." }
    else { throw "install-agent.ps1 must run in an elevated PowerShell (Run as Administrator). Use -WhatIf for a dry run." }
}
if ($Bundle -and $BundleFile) { throw "use either -Bundle or -BundleFile, not both" }
if ($BundleFile) {
    if (-not (Test-Path -PathType Leaf $BundleFile)) { throw "bundle file $BundleFile not found" }
    $BundleFile = (Resolve-Path $BundleFile).Path
}
if (-not $NoEnroll -and -not $BundleFile -and -not $Bundle.Trim().StartsWith("ILIOS1")) { throw "an enrollment bundle is required: -BundleFile <file> (preferred) or -Bundle ILIOS1... (or -NoEnroll)" }

$srcExe = Join-Path $From "ilios-agent.exe"
if (-not (Test-Path $srcExe)) { throw "$srcExe not found (use -From <release folder>)" }
$srcCfg = Join-Path $From "config\agent.toml.example"
$exe = Join-Path $InstallDir "ilios-agent.exe"
$agentDir = Join-Path $env:ProgramData "ILIOS\agent"
$stateDir = Join-Path $agentDir "state"
$logDir = Join-Path $agentDir "logs"
$cfg = Join-Path $agentDir "agent.toml"
$svcAccount = "NT SERVICE\ilios-agent"

function Invoke-Icacls([string[]] $Arguments) {
    $null = & icacls.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "icacls $($Arguments -join ' ') failed" }
}

# 1. stop running services before replacing the binary
foreach ($s in "ilios-agent", "ilios-agent-helper") {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne "Stopped" -and $PSCmdlet.ShouldProcess($s, "stop service")) { Stop-Service $s }
}
if ($PSCmdlet.ShouldProcess($InstallDir, "copy ilios-agent.exe")) {
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Copy-Item -Force $srcExe $exe
}

# 2. config folder + agent.toml
if ($PSCmdlet.ShouldProcess($agentDir, "create; ACL SYSTEM + Administrators full (inheritance removed); write agent.toml if missing")) {
    New-Item -ItemType Directory -Force $agentDir, $logDir | Out-Null
    Invoke-Icacls @($agentDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F")
    if (-not (Test-Path $cfg)) {
        if (-not (Test-Path $srcCfg)) { throw "$srcCfg not found (run from the release folder or pass -From)" }
        $text = Get-Content -Raw $srcCfg
        [System.IO.File]::WriteAllText($cfg, $text.Replace("`r`n", "`n"))
    }
}

# 3. services (the binary creates both, sets failure actions and the state\ ACL)
if (-not (Get-Service ilios-agent -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess("ilios-agent, ilios-agent-helper", "register services: `"$exe`" service install")) {
        & $exe service install
        if ($LASTEXITCODE -ne 0) { throw "ilios-agent service install failed" }
    }
} else { Write-Host "==> services already registered" }

# The virtual account exists once the service does: config read, logs write.
if ($PSCmdlet.ShouldProcess($agentDir, "grant $svcAccount read on agent.toml and modify on logs\")) {
    Invoke-Icacls @($cfg, "/grant", "$($svcAccount):R")
    Invoke-Icacls @($logDir, "/grant", "$($svcAccount):(OI)(CI)M")
}

# 4. enrollment (as Administrator), then hand the identity to the service account
$enrolled = Test-Path (Join-Path $stateDir "identity.json")
$how = if ($BundleFile) { "--bundle-file '$BundleFile'" } else { "the bundle on stdin (--bundle-stdin)" }
if (-not $NoEnroll) {
    if ($enrolled) {
        Write-Host "==> already enrolled ($stateDir\identity.json); use 'ilios-agent enroll --force' to re-enroll"
    } elseif ($PSCmdlet.ShouldProcess("ilios-agent", "enroll with $how$(if ($Name) { " as $Name" })")) {
        $a = if ($BundleFile) { @("enroll", "--bundle-file", $BundleFile) } else { @("enroll", "--bundle-stdin") }
        if ($Name) { $a += @("--name", $Name) }
        if ($BundleFile) { & $exe @a } else { $Bundle.Trim() | & $exe @a }
        if ($LASTEXITCODE -ne 0) { throw "enrollment failed" }
        $enrolled = $true
    }
}
$Bundle = $null
if ($PSCmdlet.ShouldProcess($stateDir, "ACL SYSTEM + Administrators full, $svcAccount modify; reset children to inherit")) {
    New-Item -ItemType Directory -Force $stateDir | Out-Null
    Invoke-Icacls @($stateDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "$($svcAccount):(OI)(CI)M")
    if (Get-ChildItem -Force $stateDir) { Invoke-Icacls @((Join-Path $stateDir "*"), "/reset", "/T", "/C", "/Q") }
}

# 5. start
if (-not $NoStart) {
    if (-not $enrolled -and -not $WhatIfPreference) {
        Write-Host "==> not enrolled: services registered but not started (enroll, then: ilios-agent service start)"
    } elseif ($PSCmdlet.ShouldProcess("ilios-agent-helper, ilios-agent", "start services")) {
        & $exe service start
        if ($LASTEXITCODE -ne 0) { throw "service start failed" }
        Start-Sleep 5
        Get-Service ilios-agent-helper, ilios-agent | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host
        & $exe status
    }
}
