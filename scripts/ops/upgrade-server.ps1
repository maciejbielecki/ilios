<#
.SYNOPSIS
  Upgrade (or roll back) an ILIOS server installed by install-server.ps1. Needs Administrator.

.DESCRIPTION
  Upgrade: preflight (new binary runs and accepts the config) -> stop service ->
  backup (ops\backup.ps1; pass the -Pg* options for pg_dump) -> keep current
  ilios-server.exe and web\ as *.prev -> copy the new ones -> start service
  (database migrations run at start) -> wait for /health/ready. If the new
  version does not become ready, the previous binary/UI are put back and started.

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
    [string] $PgDocker = ""
)
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "IliosOps.psm1") -Force
if (-not $WhatIfPreference -and -not (Test-IliosElevated)) { throw "run this from an elevated PowerShell (Administrator)" }

$exe = Join-Path $InstallDir "ilios-server.exe"
$web = Join-Path $InstallDir "web"
$bind = Get-IliosTomlValue $Config "http" "bind"
$port = if ($bind -match ':(\d+)$') { $Matches[1] } else { "8443" }
$pgArgs = @{ PgBin = $PgBin; PgWslDistro = $PgWslDistro; PgDocker = $PgDocker }

function Wait-Ready {
    for ($i = 0; $i -lt 60; $i++) {
        # Loopback readiness probe only; -k because the internal CA is not in the Windows trust store.
        # 200 + JSON {"status":"ok",...} only when the database is reachable and migrated (503 otherwise).
        $body = (& curl.exe -skf "https://127.0.0.1:$port/health/ready" 2>$null) -join ""
        if ($LASTEXITCODE -eq 0 -and $body -match '"status":"ok"') { return $true }
        Start-Sleep 1
    }
    return $false
}

function Restore-Previous {
    if (-not (Test-Path "$exe.prev")) { throw "no $exe.prev to roll back to" }
    Stop-Service ilios-server -ErrorAction SilentlyContinue
    Move-Item -Force "$exe.prev" $exe
    if (Test-Path "$web.prev") { Remove-Item -Recurse -Force $web; Move-Item "$web.prev" $web }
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

$wasRunning = (Get-Service ilios-server).Status -eq "Running"
Stop-Service ilios-server
Write-Host "==> stopped; taking a backup"
& (Join-Path $PSScriptRoot "backup.ps1") -Config $Config -OutDir $BackupDir -ServerExe $exe @pgArgs

Copy-Item -Force $exe "$exe.prev"
if (Test-Path "$web.prev") { Remove-Item -Recurse -Force "$web.prev" }
Copy-Item -Recurse $web "$web.prev"
Copy-Item -Force $newExe $exe
Remove-Item -Recurse -Force $web
Copy-Item -Recurse (Join-Path $From "web") $web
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
