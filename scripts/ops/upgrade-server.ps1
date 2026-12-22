<#
.SYNOPSIS
  Upgrade (or roll back) an ILIOS server installed by install-server.ps1. Needs Administrator.

.DESCRIPTION
  Upgrade: preflight (new binary runs and accepts the config, a backup is
  possible and has enough space) -> stop service ->
  backup (ops\backup.ps1; pass the -Pg* options for pg_dump) -> keep current
  ilios-server.exe and web\ as *.prev -> copy the new ones -> start service
  (database migrations run at start) -> wait for /health/ready. If the new
  version does not become ready, the previous binary/UI are put back and started.
  A failure at any step before that starts the old version again.
  -NoEventData and -SkipSpaceCheck are passed to ops\backup.ps1.

  Rollback (-Rollback): put back ilios-server.exe.prev / web.prev. Migrations are
  forward-only; if the newer version already migrated the database, also restore
  the pre-upgrade backup into an EMPTY database (-RestoreDb <archive>, which runs
  restore.ps1 -DatabaseOnly).

  MSI installs: back up with ops\backup.ps1, then run the new MSI (major upgrade).

.EXAMPLE
  pwsh ops\upgrade-server.ps1 -From C:\Temp\ilios-0.2.0-windows-x86_64 -BackupDir D:\backups -PgWslDistro Ubuntu
  pwsh ops\upgrade-server.ps1 -Rollback
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $From = "",
    [string] $BackupDir = (Join-Path $env:ProgramData "ILIOS\backups"),
    [switch] $Rollback,
    [string] $RestoreDb = "",
    [string] $InstallDir = (Join-Path $env:ProgramFiles "ILIOS"),
    [string] $Config = (Join-Path $env:ProgramData "ILIOS\server\server.toml"),
    [string] $PgBin = "",
    [string] $PgWslDistro = "",
    [string] $PgDocker = "",
    [switch] $NoEventData,
    [switch] $SkipSpaceCheck
)
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "IliosOps.psm1") -Force
if (-not $WhatIfPreference -and -not (Test-IliosElevated)) { throw "run this from an elevated PowerShell (Administrator)" }

$exe = Join-Path $InstallDir "ilios-server.exe"
$web = Join-Path $InstallDir "web"
$pgArgs = @{ PgBin = $PgBin; PgWslDistro = $PgWslDistro; PgDocker = $PgDocker }

# Readiness = `ilios-server healthcheck` of the binary now in place (GET /health/ready on the
# configured bind address, trusting exactly the server's own certificate): exit 0 only on
# 200 {"status":"ok"}, i.e. the database is reachable and every migration of that binary is applied.
function Wait-Ready {
    $why = ""
    for ($i = 0; $i -lt 60; $i++) {
        $why = (& $exe --config $Config healthcheck --timeout-secs 3 2>&1) -join " "
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep 1
    }
    Write-Warning "not ready within 60 s: $why"
    return $false
}

function Restore-Previous {
    if (-not (Test-Path "$exe.prev")) { throw "no $exe.prev to roll back to" }
    Stop-Service ilios-server -ErrorAction SilentlyContinue
    Move-Item -Force "$exe.prev" $exe
    if (Test-Path "$web.prev") { if (Test-Path $web) { Remove-Item -Recurse -Force $web }; Move-Item "$web.prev" $web }
    Write-Host "==> previous version restored: $(& $exe version)"
}

if ($Rollback) {
    if ($PSCmdlet.ShouldProcess($exe, "roll back to $exe.prev")) {
        Restore-Previous
        if ($RestoreDb) { & (Join-Path $PSScriptRoot "restore.ps1") $RestoreDb -Config $Config -DatabaseOnly @pgArgs }
        Start-Service ilios-server
        if (Wait-Ready) { Write-Host "==> ready after rollback" } else { throw "not ready after rollback; check the log in the Windows Event Viewer / service output and restore the backup with -RestoreDb" }
    }
    return
}

if (-not $From) { throw "-From <release dir> is required" }
$newExe = Join-Path $From "ilios-server.exe"
if (-not (Test-Path $newExe)) { throw "$newExe not found" }
$oldV = & $exe version; $newV = & $newExe version
Write-Host "==> current: $oldV"; Write-Host "==> new:     $newV"
& $newExe --config $Config config check | Out-Null
if ($LASTEXITCODE -ne 0) { throw "the new version rejects $Config" }
if (-not $PSCmdlet.ShouldProcess($exe, "upgrade $oldV -> $newV")) { return }

$backupArgs = @{ Config = $Config; OutDir = $BackupDir; ServerExe = $exe; NoEventData = $NoEventData; SkipSpaceCheck = $SkipSpaceCheck } + $pgArgs
# before the server is stopped
& (Join-Path $PSScriptRoot "backup.ps1") @backupArgs -CheckOnly

$wasRunning = (Get-Service ilios-server).Status -eq "Running"
# Whatever fails between the stop and the start of the new version must not leave the server down.
$installing = $false
try {
    Stop-Service ilios-server
    Write-Host "==> stopped; taking a backup"
    & (Join-Path $PSScriptRoot "backup.ps1") @backupArgs

    if (Test-Path "$web.prev") { Remove-Item -Recurse -Force "$web.prev" }
    Copy-Item -Recurse $web "$web.prev"
    Copy-Item -Force $exe "$exe.prev"
    $installing = $true
    Copy-Item -Force $newExe $exe
    Remove-Item -Recurse -Force $web
    Copy-Item -Recurse (Join-Path $From "web") $web
} catch {
    $cause = $_
    Write-Warning "upgrade FAILED before the new version was started: $cause"
    if ($installing) { Restore-Previous }
    if ($wasRunning) {
        Start-Service ilios-server
        if (Wait-Ready) { Write-Warning "$oldV is running again" } else { Write-Warning "$oldV does not become ready; see the server log" }
    }
    throw $cause
}
# as for a new installation: a server that ends unexpectedly is started again
& "$env:SystemRoot\System32\sc.exe" failure ilios-server reset= 86400 actions= restart/10000/restart/10000/restart/10000 | Out-Null
Write-Host "==> installed $newV; starting (database migrations run now)"
Start-Service ilios-server
if (Wait-Ready) {
    Write-Host "==> upgrade complete: $newV is ready (previous binary kept as $exe.prev)"
    if (-not $wasRunning) { Stop-Service ilios-server }
} else {
    Write-Warning "upgrade FAILED - rolling back the binary"
    Restore-Previous
    Start-Service ilios-server
    if (Wait-Ready) { throw "rolled back to $oldV, which is running. The pre-upgrade backup is in $BackupDir" }
    throw "the previous version does not start either (probably migrated schema): recreate an empty database and run: upgrade-server.ps1 -Rollback -RestoreDb <archive from $BackupDir>"
}
