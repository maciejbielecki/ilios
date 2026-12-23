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

  Rollback (-Rollback): put back ilios-server.exe.prev / web.prev; they stay, so it
  can be repeated. Migrations are forward-only; if the newer version already migrated
  the database, also restore the pre-upgrade backup into an EMPTY database
  (-RestoreDb <archive>, which runs restore.ps1 -DatabaseOnly). A failed upgrade
  prints the commands (see also docs/install/UPGRADE.md).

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
    $ErrorActionPreference = "Continue" # Windows PowerShell 5.1 makes an exception of what a program writes to stderr
    $why = ""
    for ($i = 0; $i -lt 60; $i++) {
        $why = (& $exe --config $Config healthcheck --timeout-secs 3 2>&1) -join " "
        if ($LASTEXITCODE -eq 0) { return $true }
        Start-Sleep 1
    }
    Write-Warning "not ready within 60 s: $why"
    return $false
}

# Start-Service reports a service that ends while starting as an error, which would end this script
# before the previous version is put back. Here it means "not ready", like a failed healthcheck.
function Start-Server {
    try { Start-Service ilios-server -ErrorAction Stop }
    catch { Write-Warning "the service does not start: $($_.Exception.Message)"; return $false }
    return Wait-Ready
}

# The *.prev files stay, so that this can be repeated.
function Restore-Previous {
    if (-not (Test-Path "$exe.prev")) { throw "there is no $exe.prev to go back to" }
    # Windows may be about to start a server that failed once more: the file is in use then
    for ($i = 1; ; $i++) {
        try {
            Stop-Service ilios-server -ErrorAction SilentlyContinue
            # first away with the other version: a full disk may be the reason for being here
            if (Test-Path $exe) { Remove-Item -Force $exe }
            Copy-Item -Force "$exe.prev" $exe
            break
        } catch {
            if ($i -ge 10) { throw }
            Start-Sleep 3
        }
    }
    if (Test-Path "$web.prev") {
        try {
            if (Test-Path $web) { Remove-Item -Recurse -Force $web }
            Copy-Item -Recurse "$web.prev" $web
        } catch { Write-Warning "the previous UI could not be put back: $_" }
    }
    Write-Host "==> previous version in place: $(& $exe version)"
}

# The commands that bring back the database of before the upgrade.
function Get-Recovery([string] $Archive) {
    $name = "ilios"; $user = "ilios"
    if ([string](Get-IliosTomlValue $Config "database" "url") -match '^postgres(ql)?://(?<u>[\w-]+)[^/]*/(?<n>[\w-]+)') { $name = $Matches.n; $user = $Matches.u }
    $q = { param($v) "'" + ($v -replace "'", "''") + "'" }
    $more = ""
    if ($InstallDir -ne (Join-Path $env:ProgramFiles "ILIOS")) { $more += " -InstallDir $(& $q $InstallDir)" }
    if ($Config -ne (Join-Path $env:ProgramData "ILIOS\server\server.toml")) { $more += " -Config $(& $q $Config)" }
    foreach ($k in "PgBin", "PgWslDistro", "PgDocker") { if ($pgArgs[$k]) { $more += " -$k $(& $q $pgArgs[$k])" } }
    $a = if ($Archive) { & $q $Archive } else { "<archive from before the upgrade>" }
    return @"
Bring back the database of before the upgrade. The present one is kept under another name.
1. Stop-Service ilios-server
2. In psql, as a PostgreSQL administrator (for example postgres):
     ALTER DATABASE "$name" RENAME TO "${name}_failed_$((Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmss"))";
     CREATE DATABASE "$name" OWNER "$user" ENCODING 'UTF8' TEMPLATE template0;
3. & $(& $q $PSCommandPath) -Rollback -RestoreDb $a$more
Step 3 can be repeated until it succeeds.
"@
}

if ($Rollback) {
    if ($PSCmdlet.ShouldProcess($exe, "roll back to $exe.prev")) {
        if (-not (Test-Path "$exe.prev")) { throw "there is no $exe.prev to go back to; nothing was changed (restore.ps1 -DatabaseOnly restores just a database)" }
        $restore = Join-Path $PSScriptRoot "restore.ps1"
        if ($RestoreDb) {
            try { & $restore $RestoreDb -Config $Config -DatabaseOnly -CheckOnly @pgArgs }
            catch { throw "$_`nNothing was changed.`n$(Get-Recovery $RestoreDb)" }
        }
        Restore-Previous
        if ($RestoreDb) {
            try { & $restore $RestoreDb -Config $Config -DatabaseOnly @pgArgs }
            catch { throw "the database was not restored; the server is stopped. Repeat the command when the cause is gone: $_" }
            # The restored audit log ends earlier than the mark in the data directory. Versions without
            # that mark do not have the command.
            $ErrorActionPreference = "Continue"
            & $exe admin accept-audit-tail --help 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                & $exe --config $Config admin accept-audit-tail
                if ($LASTEXITCODE -ne 0) { Write-Warning "the earlier end of the audit log was not accepted; run: & `"$exe`" --config `"$Config`" admin accept-audit-tail" }
            }
        }
        if (Start-Server) { Write-Host "==> ready after rollback"; return }
        $hint = if ($RestoreDb) { "" } else { "`n" + (Get-Recovery) }
        throw "not ready after rollback; see the server log (ProgramData\ILIOS\server\logs)$hint"
    }
    return
}

if (-not $From) { throw "-From <release dir> is required" }
$newExe = Join-Path $From "ilios-server.exe"
$newWeb = Join-Path $From "web"
if (-not (Test-Path $newExe)) { throw "$newExe not found" }
if (-not (Test-Path (Join-Path $newWeb "index.html"))) { throw "$newWeb\index.html not found" }
$oldV = & $exe version; $newV = & $newExe version
Write-Host "==> current: $oldV"; Write-Host "==> new:     $newV"
& $newExe --config $Config config check | Out-Null
if ($LASTEXITCODE -ne 0) { throw "the new version rejects $Config" }
if (-not $PSCmdlet.ShouldProcess($exe, "upgrade $oldV -> $newV")) { return }

$backupArgs = @{ Config = $Config; OutDir = $BackupDir; ServerExe = $exe; NoEventData = $NoEventData; SkipSpaceCheck = $SkipSpaceCheck } + $pgArgs
# before the server is stopped
& (Join-Path $PSScriptRoot "backup.ps1") @backupArgs -CheckOnly

$wasRunning = (Get-Service ilios-server).Status -eq "Running"
$leftovers = "$exe.new", "$exe.prev.new", "$web.new", "$web.prev.new"
function Remove-Leftovers { foreach ($f in $leftovers) { if (Test-Path $f) { Remove-Item -Recurse -Force $f } } }
# Whatever fails between the stop and the start of the new version must not leave the server down.
$replacing = $false
try {
    Stop-Service ilios-server
    Write-Host "==> stopped; taking a backup"
    & (Join-Path $PSScriptRoot "backup.ps1") @backupArgs
    $archive = Get-ChildItem $BackupDir -Filter "ilios-backup-*.tar.gz" -File | Sort-Object LastWriteTimeUtc | Select-Object -Last 1

    # everything that needs space comes first, next to the files in use
    Remove-Leftovers
    Copy-Item $exe "$exe.prev.new"
    Copy-Item -Recurse $web "$web.prev.new"
    Copy-Item $newExe "$exe.new"
    Copy-Item -Recurse $newWeb "$web.new"
    # the version to go back to
    if (Test-Path "$web.prev") { Remove-Item -Recurse -Force "$web.prev" }
    Move-Item "$web.prev.new" "$web.prev"
    Move-Item -Force "$exe.prev.new" "$exe.prev"
    $replacing = $true
    Move-Item -Force "$exe.new" $exe
    Remove-Item -Recurse -Force $web
    Move-Item "$web.new" $web
    $inPlace = & $exe version
    if ("$inPlace" -ne "$newV") { throw "$exe is $inPlace, not $newV" }
} catch {
    $cause = $_
    Write-Warning "upgrade FAILED before the new version was started: $cause"
    if ($replacing) { try { Restore-Previous } catch { Write-Warning "the previous version could not be put back: $_" } }
    try { Remove-Leftovers } catch { Write-Warning "$_" }
    if ($wasRunning) {
        if (Start-Server) { Write-Warning "$(& $exe version) is running again" } else { Write-Warning "$oldV does not become ready; see the server log" }
    }
    throw $cause
}
# As for a new installation: a server that ends unexpectedly is started again. Not a reason to stop here.
& "$env:SystemRoot\System32\sc.exe" failure ilios-server reset= 86400 actions= restart/10000/restart/10000/restart/10000 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "the recovery actions of the service were not set (sc.exe exit $LASTEXITCODE)" }
& "$env:SystemRoot\System32\sc.exe" failureflag ilios-server 1 | Out-Null
Write-Host "==> installed $newV; starting (database migrations run now)"
if (Start-Server) {
    Write-Host "==> upgrade complete: $newV is ready (previous binary kept as $exe.prev)"
    if (-not $wasRunning) { Stop-Service ilios-server }
} else {
    Write-Warning "upgrade FAILED - going back to $oldV"
    Restore-Previous
    if (Start-Server) { throw "rolled back to $oldV, which is running. The pre-upgrade backup is $($archive.FullName)" }
    Stop-Service ilios-server -ErrorAction SilentlyContinue
    throw "$oldV does not start either: the new version has probably migrated the database.`n$(Get-Recovery $archive.FullName)"
}
