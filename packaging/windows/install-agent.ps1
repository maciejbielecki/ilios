<#
.SYNOPSIS
  Installs and enrolls the ILIOS agent as Windows services. REQUIRES AN ELEVATED
  PowerShell (Administrator), except with -WhatIf, which only prints the plan.

.DESCRIPTION
  * copies ilios-agent.exe to %ProgramFiles%\ILIOS
  * %ProgramData%\ILIOS\agent\agent.toml (from the example; kept if present),
    folder ACL: SYSTEM + Administrators full, NT SERVICE\ilios-agent read;
    logs\ writable by NT SERVICE\ilios-agent (the service writes logs\agent.log;
    ilios-agent service install does not create that folder),
    state-helper\ (the privileged helper's own folder) SYSTEM + Administrators only
  * registers both services through the binary itself (ilios-agent.exe service install):
      ilios-agent-helper  LocalSystem, privileged collectors, no network
      ilios-agent         NT SERVICE\ilios-agent (virtual account), network + identity
    and restricts state\ to SYSTEM, Administrators and NT SERVICE\ilios-agent
  * enrolls with the bundle: -BundleFile is passed through as ilios-agent.exe enroll --bundle-file <path>,
    -Bundle is piped to enroll --bundle-stdin (never on the command line, where it would be
    visible in process listings), then re-applies
    the state\ ACL so the service account can read the identity written by the
    elevated enrollment
  * a computer that is enrolled already keeps its identity and the bundle is not used; -Force
    enrolls with the bundle anyway and replaces the identity (after the agent was revoked or
    deleted in the console)
  * starts both services (unless -NoStart or not enrolled)

.EXAMPLE
  pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -WhatIf
  pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -Name web-01
  pwsh .\install\install-agent.ps1 -BundleFile .\bundle.txt -Force
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $From = (Split-Path -Parent $PSScriptRoot),
    [string] $InstallDir = (Join-Path $env:ProgramFiles "ILIOS"),
    [string] $Bundle = "",
    [string] $BundleFile = "",
    [string] $Name = "",
    # Enroll with the bundle although this computer is enrolled already: replaces its identity
    # (needed after the agent was revoked or deleted in the console).
    [switch] $Force,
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
$helperDir = Join-Path $agentDir "state-helper"
$logDir = Join-Path $agentDir "logs"
$cfg = Join-Path $agentDir "agent.toml"
$svcAccount = "NT SERVICE\ilios-agent"

function Invoke-Icacls([string[]] $Arguments) {
    $null = & icacls.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "icacls $($Arguments -join ' ') failed" }
}

# Let everything below $Folder inherit its permissions. Not `icacls /reset /T`: the service account
# can write there, and a junction or hard link it left would give it access to files elsewhere.
function Reset-ChildAcl([string] $Folder) {
    foreach ($item in Get-ChildItem -LiteralPath $Folder -Force) {
        if ($item.LinkType -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Write-Warning "$($item.FullName) is a link, which the agent never creates: its permissions are left alone"
            continue
        }
        Invoke-Icacls @($item.FullName, "/reset", "/L", "/Q")
        if ($item.PSIsContainer) { Reset-ChildAcl $item.FullName }
    }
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


# %ProgramData% lets every user create folders: refuse one that somebody prepared before this installation.
function Assert-AdminOwned([string[]] $Paths) {
    foreach ($p in $Paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $item = Get-Item -LiteralPath $p -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$p is a link or junction: remove it and run this script again" }
        $owner = (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value
        $ok = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        if ($ok -notcontains $owner) {
            throw "$p belongs to $owner, not to Administrators: an ordinary user may have prepared it. Move it away and run this script again; or check its content and take it over with: icacls `"$p`" /setowner *S-1-5-32-544 /T"
        }
    }
}

# 2. config folder + agent.toml
Assert-AdminOwned (Split-Path $agentDir), $agentDir, $cfg, $stateDir, $helperDir, $logDir
if ($PSCmdlet.ShouldProcess($agentDir, "create; ACL SYSTEM + Administrators full (inheritance removed); write agent.toml if missing")) {
    New-Item -ItemType Directory -Force $agentDir, $logDir, $helperDir | Out-Null
    Invoke-Icacls @($agentDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F")
    Invoke-Icacls @($helperDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F")
    Invoke-Icacls @($agentDir, "/setowner", "*S-1-5-32-544")
    if (Test-Path $cfg) { Invoke-Icacls @($cfg, "/setowner", "*S-1-5-32-544") }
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
# Without elevation (-WhatIf) the state folder of an installed agent cannot be read.
$enrolled = try { Test-Path (Join-Path $stateDir "identity.json") -ErrorAction Stop } catch {
    Write-Host "==> cannot look into $stateDir without elevation: assuming this computer is enrolled"; $true
}
$bundleIgnored = $false
$how = if ($BundleFile) { "--bundle-file '$BundleFile'" } else { "the bundle on stdin (--bundle-stdin)" }
if (-not $NoEnroll) {
    $haveBundle = [bool]($Bundle -or $BundleFile)
    if ($enrolled -and -not ($Force -and $haveBundle)) {
        Write-Host "==> already enrolled ($stateDir\identity.json): the identity is kept$(if ($haveBundle) { ' and the bundle was NOT used' })"
        $bundleIgnored = $haveBundle
    } elseif ($PSCmdlet.ShouldProcess("ilios-agent", "enroll with $how$(if ($Name) { " as $Name" })$(if ($enrolled) { ', replacing the existing identity' })")) {
        $a = if ($BundleFile) { @("enroll", "--bundle-file", $BundleFile) } else { @("enroll", "--bundle-stdin") }
        if ($enrolled) {
            # The running agent holds the old identity: stop it, replace the identity, start again below.
            Stop-Service ilios-agent, ilios-agent-helper -Force -ErrorAction SilentlyContinue
            $a += "--force"
        }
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
    Reset-ChildAcl $stateDir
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
# Last, so it is not lost above the status: a bundle was given but not used.
if ($bundleIgnored) {
    Write-Host ""
    Write-Warning "THE BUNDLE WAS NOT USED: this computer already has an ILIOS identity, and it was kept."
    Write-Warning "If the status above says 'not connected' (the agent was revoked or deleted in the console, or the server was reinstalled), run the same command again with -Force at the end to connect it with the bundle."
}
