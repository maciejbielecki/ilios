<#
.SYNOPSIS
  ILIOS server backup (Windows): PostgreSQL dump (custom format) + the server
  data directory + the configuration, in one timestamped .tar.gz with a manifest
  and SHA-256 checksums. Same format as backup.sh (restorable on either OS).

.DESCRIPTION
  !!! The archive contains KEY MATERIAL: the master key (decrypts every secret
  !!! in the database), the agent CA and update-signing keys (encrypted under the
  !!! master key) and the database password. Store it like a private key.
  !!! The archive file gets an ACL for SYSTEM, Administrators and the current user only.

  pg_dump is usually not installed on a Windows server host. The script looks
  for it on PATH and in %ProgramFiles%\PostgreSQL\<ver>\bin; otherwise use
    -PgBin <dir>              a directory with pg_dump.exe (client tools only are enough)
    -PgWslDistro <distro>     run pg_dump inside WSL (the URL is resolved inside WSL)
    -PgDocker <container>     run pg_dump inside a container (URL resolved inside it)
  The client must be at least as new as the PostgreSQL server.

  Run elevated for a real installation (the data directory is readable only by
  SYSTEM and Administrators). For a consistent pair stop the service first
  (Stop-Service ilios-server); the dump itself is always consistent.

.EXAMPLE
  pwsh ops\backup.ps1 -OutDir D:\backups
  pwsh ops\backup.ps1 -OutDir D:\backups -PgWslDistro Ubuntu
#>
[CmdletBinding()]
param(
    [string] $Config = (Join-Path $env:ProgramData "ILIOS\server\server.toml"),
    [string] $OutDir = (Get-Location).Path,
    [string] $DbUrl = "",
    [string] $DataDir = "",
    [string] $ServerExe = "",
    [string] $PgBin = "",
    [string] $PgWslDistro = "",
    [string] $PgDocker = ""
)
$ErrorActionPreference = "Stop"
Import-Module (Join-Path $PSScriptRoot "IliosOps.psm1") -Force

$p = Resolve-IliosServerPaths -Config $Config -DbUrl $DbUrl -DataDir $DataDir
if (-not $p.DbUrl) { throw "no database URL (-DbUrl, ILIOS_DATABASE__URL or [database] url in $Config)" }
if (-not (Test-Path $p.DataDir)) { throw "data directory $($p.DataDir) does not exist" }
$masterIncluded = Test-Path (Join-Path $p.DataDir "master.key")
if (-not $masterIncluded) {
    if ($env:ILIOS_MASTER_KEY) { Write-Warning "the master key comes from ILIOS_MASTER_KEY and is NOT in this backup; keep it separately." }
    else { throw "$($p.DataDir)\master.key not found - is this the server's data_dir?" }
}
$db = Split-IliosDbUrl $p.DbUrl
$tool = Get-IliosPgTool -PgBin $PgBin -WslDistro $PgWslDistro -Docker $PgDocker

New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$ts = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$name = "ilios-backup-$($env:COMPUTERNAME.ToLower())-$ts"
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("ilios-backup-" + [guid]::NewGuid().ToString("N"))
$b = Join-Path $work $name
New-Item -ItemType Directory -Force (Join-Path $b "config"), (Join-Path $b "data") | Out-Null
Set-IliosPrivateAcl -Path $work -Container -ExtraAccounts @("*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
try {
    Write-Host "==> pg_dump ($($tool.Mode))"
    $dump = Join-Path $b "database.dump"
    Invoke-IliosPg -Tool $tool -Program pg_dump -Arguments @("--format=custom", "--compress=6", "--no-password", "--dbname=$($db.Url)") -Password $db.Password -OutFile $dump | Out-Null
    if ((Get-Item $dump).Length -eq 0) { throw "pg_dump produced an empty file" }
    $pgv = (Invoke-IliosPg -Tool $tool -Program pg_dump -Arguments @("--version")) | Select-Object -First 1

    Write-Host "==> data directory $($p.DataDir)"
    Get-ChildItem -Force $p.DataDir | Copy-Item -Destination (Join-Path $b "data") -Recurse -Force
    if (Test-Path $Config) { Copy-Item $Config (Join-Path $b "config\server.toml") }

    $serverVersion = "unknown"
    $exe = if ($ServerExe) { $ServerExe } else { Join-Path $env:ProgramFiles "ILIOS\ilios-server.exe" }
    if (Test-Path $exe) { $serverVersion = (& $exe version) | Select-Object -First 1 }
    $dbName = ($db.Url -split '/')[-1] -replace '\?.*$', ''

    Write-IliosSha256Sums $b
    $manifest = [ordered]@{
        format = "ilios-backup/1"
        created_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        host = $env:COMPUTERNAME
        os = "windows"
        server_version = "$serverVersion"
        pg_dump_version = "$pgv"
        database_name = $dbName
        data_dir = $p.DataDir
        master_key_included = $masterIncluded
        contains_key_material = $true
        files = "see SHA256SUMS"
    }
    # Same key layout/spacing as backup.sh, so restore.sh's format check matches.
    $json = ($manifest | ConvertTo-Json) -replace '":\s+', '": '
    [System.IO.File]::WriteAllText((Join-Path $b "manifest.json"), $json + "`n")

    $archive = Join-Path $OutDir "$name.tar.gz"
    # Private before the first byte is written; New-Item also refuses a file somebody put there.
    New-Item -ItemType File $archive | Out-Null
    Set-IliosPrivateAcl -Path $archive -ExtraAccounts @("*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    & "$env:SystemRoot\System32\tar.exe" -C $work -czf $archive $name
    if ($LASTEXITCODE -ne 0) { throw "tar failed" }
    Set-IliosPrivateAcl -Path $archive -ExtraAccounts @("*" + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    $h = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLower()
    [System.IO.File]::WriteAllText("$archive.sha256", "$h  $name.tar.gz`n")
    Write-Host ("==> {0} ({1:N1} MiB)" -f $archive, ((Get-Item $archive).Length / 1MB))
    Write-Warning "this archive contains the master key and the database password. Encrypt it and store it off-host."
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
