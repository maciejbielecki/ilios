<#
.SYNOPSIS
  Installs the ILIOS management server as a Windows service. REQUIRES AN ELEVATED
  PowerShell (Administrator), except with -WhatIf, which only prints the plan.

.DESCRIPTION
  * copies ilios-server.exe and the web UI to %ProgramFiles%\ILIOS
  * %ProgramData%\ILIOS\server\ (config), ...\server\data\ (master key, CA,
    TLS, update key, plugins) and ...\server\logs\ with a protected ACL: SYSTEM + Administrators only
  * server.toml sets [logging] file = ...\server\logs\ilios-server.log: the service manager
    discards stdout, so this file is the only log of the service (rotated at 10 MiB, 5 kept)
  * writes server.toml (only if it does not exist yet; needs -DbUrl)
  * registers the service through the binary itself
    (ilios-server.exe --config <server.toml> service install: automatic start, LocalSystem)
  * inbound firewall rule "ILIOS Server" for the HTTPS and gRPC ports, bound to the program
  * starts the service and waits until `ilios-server healthcheck` reports ready (unless -NoStart)

  Run from the release folder (ilios-<version>-windows-x86_64\install\) or pass -From.
  PostgreSQL is not installed by this script: create a database and a role first.

.EXAMPLE
  # dry run, no elevation needed
  pwsh .\install\install-server.ps1 -DbUrl "postgres://ilios:SECRET@127.0.0.1:5432/ilios" -Hostname ilios.example.org -WhatIf
  # real install (elevated)
  pwsh .\install\install-server.ps1 -DbUrl "postgres://ilios:SECRET@127.0.0.1:5432/ilios" -Hostname ilios.example.org
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $From = (Split-Path -Parent $PSScriptRoot),
    [string] $InstallDir = (Join-Path $env:ProgramFiles "ILIOS"),
    [string] $DbUrl = "",
    [string[]] $Hostname = @(),
    [ValidateRange(1, 65535)] [int] $HttpPort = 8443,
    [ValidateRange(1, 65535)] [int] $GrpcPort = 8444,
    [ValidateSet("Domain", "Private", "Public")] [string[]] $FirewallProfile = @("Domain", "Private"),
    [switch] $NoFirewall,
    [switch] $NoStart
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    if ($WhatIfPreference) { Write-Host "NOTE: not elevated - a real run requires Administrator. Showing the plan only." }
    else { throw "install-server.ps1 must run in an elevated PowerShell (Run as Administrator). Use -WhatIf for a dry run." }
}

$srcExe = Join-Path $From "ilios-server.exe"
$srcWeb = Join-Path $From "web"
if (-not (Test-Path $srcExe)) { throw "$srcExe not found (use -From <release folder>)" }
if (-not (Test-Path (Join-Path $srcWeb "index.html"))) { throw "$srcWeb\index.html not found" }

$exe = Join-Path $InstallDir "ilios-server.exe"
$web = Join-Path $InstallDir "web"
$cfgDir = Join-Path $env:ProgramData "ILIOS\server"
$dataDir = Join-Path $cfgDir "data"
$logDir = Join-Path $cfgDir "logs"
$cfg = Join-Path $cfgDir "server.toml"

function Set-PrivateAcl([string] $Path, [switch] $Container) {
    $inh = if ($Container) { "(OI)(CI)" } else { "" }
    $null = & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:$($inh)F" /grant:r "*S-1-5-32-544:$($inh)F"
    if ($LASTEXITCODE -ne 0) { throw "icacls $Path failed" }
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
Assert-AdminOwned (Split-Path $cfgDir), $cfgDir, $cfg, $dataDir, $logDir

# 1. program files
$svc = Get-Service ilios-server -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne "Stopped" -and $PSCmdlet.ShouldProcess("ilios-server", "stop service for the file update")) {
    Stop-Service ilios-server
}
if ($PSCmdlet.ShouldProcess($InstallDir, "copy ilios-server.exe and web\")) {
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Copy-Item -Force $srcExe $exe
    if (Test-Path $web) { Remove-Item -Recurse -Force $web }
    Copy-Item -Recurse $srcWeb $web
}

# 2. config + data directories (SYSTEM + Administrators only)
if ($PSCmdlet.ShouldProcess($cfgDir, "create (with data\ and logs\) with ACL SYSTEM + Administrators (full), inheritance removed")) {
    New-Item -ItemType Directory -Force $dataDir, $logDir | Out-Null
    Set-PrivateAcl $cfgDir -Container
    foreach ($p in $cfgDir, $cfg) {
        if (Test-Path $p) { $null = & icacls.exe $p /setowner "*S-1-5-32-544"; if ($LASTEXITCODE -ne 0) { throw "icacls $p failed" } }
    }
}

# 3. server.toml (never overwritten)
if (Test-Path $cfg) {
    Write-Host "==> keeping existing $cfg"
} else {
    if (-not $DbUrl) {
        if ($WhatIfPreference) { $DbUrl = "postgres://ilios:CHANGE-ME@127.0.0.1:5432/ilios" }
        else { throw "no $cfg yet: pass -DbUrl postgres://user:password@host:5432/dbname" }
    }
    # @(...) keeps a single name an array: without it "localhost"[-1] is the letter "t",
    # and the agent address written below became https://t:<port>.
    $names = @(@("localhost") + $Hostname | Select-Object -Unique)
    $primary = $names[-1]
    $hn = ($names | ForEach-Object { "`"$_`"" }) -join ", "
    $toml = @"
# ILIOS server configuration - written by install-server.ps1 on $((Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")).
# Reference: ilios-server config example. Check: ilios-server --config "$cfg" config check
# Contains the database password: the folder is restricted to SYSTEM and Administrators.

[server]
data_dir = '$dataDir'
# Names/IPs agents and browsers use; they become the certificate SANs.
hostnames = [$hn]
# Embedded in enrollment bundles: the address agents connect to.
public_grpc_url = "https://$($primary):$GrpcPort"

[database]
url = "$DbUrl"
max_connections = 20

[http]
bind = "0.0.0.0:$HttpPort"
tls = "internal"
static_dir = '$web'

[grpc]
bind = "0.0.0.0:$GrpcPort"

[logging]
level = "info"
format = "text"
# The service manager discards stdout: this file is the service log (rotated at 10 MiB, 5 kept).
file = '$logDir\ilios-server.log'
"@
    if ($PSCmdlet.ShouldProcess($cfg, "write server configuration")) {
        [System.IO.File]::WriteAllText($cfg, $toml.Replace("`r`n", "`n"))
        Set-PrivateAcl $cfg
    } else {
        Write-Host ($toml -replace '(postgres://[^:]+:)[^@]+@', '$1****@')
    }
}
if (-not $WhatIfPreference) {
    & $exe --config $cfg config check | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "configuration check failed: `"$exe`" --config `"$cfg`" config check" }
}

# 4. service (registered by the binary: automatic start, LocalSystem)
if (-not (Get-Service ilios-server -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess("ilios-server", "register service: `"$exe`" --config `"$cfg`" service install")) {
        & $exe --config $cfg service install
        if ($LASTEXITCODE -ne 0) { throw "service install failed" }
    }
} else { Write-Host "==> service ilios-server already registered" }
# After a reboot PostgreSQL may not accept connections yet: start later than the ordinary services,
# restart after 10 s when the server fails, and also when it ends with an error instead of crashing.
if ($PSCmdlet.ShouldProcess("ilios-server", "delayed automatic start; restart after a failure")) {
    foreach ($a in @("config", "ilios-server", "start=", "delayed-auto"),
        @("failure", "ilios-server", "reset=", "86400", "actions=", "restart/10000/restart/10000/restart/10000"),
        @("failureflag", "ilios-server", "1")) {
        $null = & sc.exe @a
        if ($LASTEXITCODE -ne 0) { throw "sc.exe $($a -join ' ') failed" }
    }
}

# 5. firewall
if (-not $NoFirewall -and $PSCmdlet.ShouldProcess("Windows Firewall", "allow inbound TCP $HttpPort,$GrpcPort for $exe (profiles: $($FirewallProfile -join ','))")) {
    Get-NetFirewallRule -Name "ILIOS-Server" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name "ILIOS-Server" -DisplayName "ILIOS Server (HTTPS $HttpPort, agent gRPC $GrpcPort)" `
        -Direction Inbound -Action Allow -Protocol TCP -LocalPort $HttpPort, $GrpcPort -Program $exe `
        -Profile $FirewallProfile | Out-Null
}

# 6. start + readiness
if (-not $NoStart -and $PSCmdlet.ShouldProcess("ilios-server", "start service and wait until ilios-server healthcheck reports ready")) {
    # The service manager only says "cannot start": the reason is in the service log.
    $logTail = {
        $f = Join-Path $logDir "ilios-server.log"
        if (Test-Path $f) { "Last lines of ${f}:`n" + ((Get-Content $f -Tail 15) -join "`n") } else { "$f does not exist yet." }
    }
    try { Start-Service ilios-server -ErrorAction Stop }
    catch {
        throw ("the ilios-server service did not start ($($_.Exception.Message)).`n$(& $logTail)`n" +
            "A frequent cause is a database that is not reachable at the [database] url in $cfg. " +
            "Fix the cause, then run: Start-Service ilios-server")
    }
    $port = if ((Select-String -Path $cfg -Pattern '^bind = "[^"]*:(\d+)"' | Select-Object -First 1) -match ':(\d+)"') { $Matches[1] } else { $HttpPort }
    $ok = $false; $why = ""
    for ($i = 0; $i -lt 60 -and -not $ok; $i++) {
        # `ilios-server healthcheck`: GET /health/ready on the configured bind address, trusting exactly
        # the server's own certificate; exit 0 only on 200 {"status":"ok"} (database reachable and migrated).
        $why = (& $exe --config $cfg healthcheck --timeout-secs 3 2>&1) -join " "
        $ok = ($LASTEXITCODE -eq 0)
        if (-not $ok) { Start-Sleep 1 }
    }
    if (-not $ok) { throw "ilios-server did not become ready within 60 s ($why; service status: $((Get-Service ilios-server).Status)).`n$(& $logTail)" }
    Write-Host "==> ilios-server is running and ready on https://localhost:$port/"
    Write-Host "    Next: GET /api/v1/pki/ca (compare the fingerprint), open the UI, create the first administrator."
    Write-Host "    BACK UP $dataDir (master key, CA, update key): ops\backup.ps1"
}
