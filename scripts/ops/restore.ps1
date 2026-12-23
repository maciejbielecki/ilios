<#
.SYNOPSIS
  ILIOS server restore (Windows) from an archive made by backup.ps1 / backup.sh.

.DESCRIPTION
  Preconditions (checked): the ilios-server service is not running; the target
  database exists and is EMPTY; the target data directory is empty or missing.

  Steps: verify SHA256SUMS -> pg_restore --no-owner --single-transaction ->
  copy data\ into the data directory with a protected ACL (SYSTEM +
  Administrators, plus -DataDirAccount when the server does not run as
  LocalSystem) -> optionally restore config\server.toml (-RestoreConfig).
  Then start the server: it runs pending migrations and must decrypt its
  CA/update keys with the restored master key (it refuses to start otherwise).

  PostgreSQL client tools: see backup.ps1 (-PgBin / -PgWslDistro / -PgDocker).

    -WorkDir <dir>   where the archive is unpacked (default: a folder next to the archive;
                     it needs the unpacked size)
    -CheckOnly       only check that the target database can be reached and is empty

.EXAMPLE
  pwsh ops\restore.ps1 D:\backups\ilios-backup-host-20261217T120000Z.tar.gz -PgWslDistro Ubuntu
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)] [string] $Archive,
    [string] $Config = (Join-Path $env:ProgramData "ILIOS\server\server.toml"),
    [string] $DbUrl = "",
    [string] $DataDir = "",
    [string[]] $DataDirAccount = @(),
    [switch] $RestoreConfig,
    [switch] $DatabaseOnly,
    [switch] $CheckOnly,
    [string] $WorkDir = "",
    [string] $PgBin = "",
    [string] $PgWslDistro = "",
    [string] $PgDocker = ""
)
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "IliosOps.psm1") -Force
$Archive = (Resolve-Path $Archive).Path

# The connection data and tools for the target database, which must be empty.
function Get-EmptyTarget {
    $p = Resolve-IliosServerPaths -Config $Config -DbUrl $DbUrl -DataDir $DataDir
    if (-not $p.DbUrl) { throw "no database URL (-DbUrl, ILIOS_DATABASE__URL or $Config)" }
    $db = Split-IliosDbUrl $p.DbUrl
    $tool = Get-IliosPgTool -PgBin $PgBin -WslDistro $PgWslDistro -Docker $PgDocker
    $count = (Invoke-IliosPg -Tool $tool -Program psql -Arguments @("-X", "-At", "--no-password", "--dbname=$($db.Url)",
        "-c", "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'") -Password $db.Password) | Select-Object -First 1
    if ("$count".Trim() -ne "0") { throw "target database is not empty ($count tables in schema public); restore needs an empty database" }
    return [pscustomobject]@{ DataDir = $p.DataDir; Db = $db; Tool = $tool }
}
if ($CheckOnly) {
    $t = Get-EmptyTarget
    Write-Host "==> the database $(($t.Db.Url -split '/')[-1]) is empty and can be restored"
    return
}

$svc = Get-Service ilios-server -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped") { throw "the ilios-server service is $($svc.Status): Stop-Service ilios-server" }

if (-not $DatabaseOnly -and -not $DataDirAccount -and -not (Test-IliosElevated)) {
    throw "run this elevated: the data directory will be readable by SYSTEM and Administrators only (or name the account that runs the server with -DataDirAccount)"
}

if (-not $WorkDir) { $WorkDir = Split-Path $Archive }
$work = Join-Path $WorkDir (".ilios-restore-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $work | Out-Null
Set-IliosPrivateAcl -Path $work -Container -ExtraAccounts @("*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
try {
    Write-Host "==> unpacking and verifying $Archive"
    & "$env:SystemRoot\System32\tar.exe" -C $work -xzf $Archive
    if ($LASTEXITCODE -ne 0) { throw "tar failed" }
    $b = (Get-ChildItem -Directory $work | Select-Object -First 1).FullName
    foreach ($f in "manifest.json", "SHA256SUMS", "database.dump") {
        if (-not (Test-Path (Join-Path $b $f))) { throw "not an ILIOS backup archive (missing $f)" }
    }
    $manifest = Get-Content (Join-Path $b "manifest.json") -Raw | ConvertFrom-Json
    if ($manifest.format -ne "ilios-backup/1") { throw "unsupported backup format $($manifest.format)" }
    $n = Test-IliosSha256Sums $b
    Write-Host "    checksums OK ($n files; made on $($manifest.os) host $($manifest.host) at $($manifest.created_at))"

    if ($RestoreConfig -and (Test-Path (Join-Path $b "config\server.toml"))) {
        if (Test-Path $Config) { Copy-Item $Config "$Config.pre-restore" -Force }
        New-Item -ItemType Directory -Force (Split-Path $Config) | Out-Null
        Copy-Item (Join-Path $b "config\server.toml") $Config -Force
        Set-IliosPrivateAcl -Path $Config -ExtraAccounts $DataDirAccount
        Write-Host "==> restored $Config (previous file kept as server.toml.pre-restore). Check data_dir/static_dir paths if the backup came from another OS."
    }

    $p = Get-EmptyTarget
    $db = $p.Db; $tool = $p.Tool
    if (-not $DatabaseOnly -and (Test-Path $p.DataDir) -and (Get-ChildItem -Force $p.DataDir | Select-Object -First 1)) {
        throw "data directory $($p.DataDir) is not empty; move it away first (or -DatabaseOnly)"
    }

    Write-Host "==> pg_restore ($($tool.Mode)) into $(($db.Url -split '/')[-1])"
    Invoke-IliosPg -Tool $tool -Program pg_restore -Arguments @("--no-owner", "--no-acl", "--exit-on-error", "--single-transaction",
        "--no-password", "--dbname=$($db.Url)") -Password $db.Password -InFile (Join-Path $b "database.dump") | Out-Null

    # The server keeps a mark of the newest audit entry outside the database. A restored database may end
    # before it, which looks like deleted entries until somebody confirms the restore.
    $acceptTail = "    BEFORE the first start confirm that the audit log ends earlier now (recorded in the audit log):`n" +
        "    & `"$env:ProgramFiles\ILIOS\ilios-server.exe`" --config `"$Config`" admin accept-audit-tail"
    if ($DatabaseOnly) { Write-Host "==> database restored; data directory unchanged (-DatabaseOnly)"; Write-Host $acceptTail; return }
    Write-Host "==> data directory $($p.DataDir)"
    New-Item -ItemType Directory -Force $p.DataDir | Out-Null
    Get-ChildItem -Force (Join-Path $b "data") | Copy-Item -Destination $p.DataDir -Recurse -Force
    Set-IliosPrivateAcl -Path $p.DataDir -Container -ExtraAccounts $DataDirAccount
    Write-Host "==> restore complete."
    Write-Host $acceptTail
    Write-Host "    Then start the server (Start-Service ilios-server) and check: & `"$env:ProgramFiles\ILIOS\ilios-server.exe`" --config `"$Config`" healthcheck --timeout-secs 30 (prints ready);"
    Write-Host "    the CA fingerprint in the log / GET /api/v1/pki/ca must match the one from before."
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
