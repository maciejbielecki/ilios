<#
.SYNOPSIS
  Installs the Windows MSIs for real: install, failed update, update, uninstall.

.DESCRIPTION
  For a throwaway computer (the CI runner): needs Administrator and a local
  PostgreSQL, and refuses to run where ILIOS is installed or was configured.

    1. install the previous server and agent (-Previous), enroll the agent
    2. update the server while the database is down: must fail, say why, and
       leave the previous version in place; then update it for real
    3. update the agent with an unreadable configuration: the same
    4. update the agent for real: both services run, same identity, and the
       main service does not claim administrator rights
    5. uninstall: services gone, configuration and identity kept

  Without -Previous the new MSIs are installed directly and the update steps
  are skipped.

.EXAMPLE
  pwsh scripts/e2e/windows-msi.ps1 -New dist\packages -Previous previous -PgService postgresql-x64-17
  (the PostgreSQL administrator's password in ILIOS_E2E_PG_PASSWORD)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $New,
    [string] $Previous = "",
    [Parameter(Mandatory)] [string] $PgService,
    [int] $PgPort = 5432,
    [string] $WorkDir = (Join-Path ([IO.Path]::GetTempPath()) "ilios-msi-e2e")
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$bin = Join-Path $env:ProgramFiles "ILIOS"
$data = Join-Path $env:ProgramData "ILIOS"
$reason = Join-Path $data "setup-error.txt"
$base = "https://localhost:8443"
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "needs Administrator" }
if ((Test-Path $bin) -or (Test-Path $data) -or (Get-Service "ilios-*" -ErrorAction SilentlyContinue)) {
    throw "ILIOS is or was installed on this computer; this test is for a throwaway one"
}
if (-not $env:ILIOS_E2E_PG_PASSWORD) { throw "set ILIOS_E2E_PG_PASSWORD" }
New-Item -ItemType Directory -Force $WorkDir | Out-Null

function Step([string] $Text) { Write-Host "==> $Text" -ForegroundColor Cyan }
function Assert([bool] $Ok, [string] $What) {
    if (-not $Ok) { throw "FAILED: $What" }
    Write-Host "    ok: $What"
}
function Get-Msi([string] $Dir, [string] $Name) {
    $m = @(Get-ChildItem (Join-Path $Dir "ilios-$Name-*-x64.msi"))
    if ($m.Count -ne 1) { throw "expected one ilios-$Name MSI in $Dir, found $($m.Count)" }
    $m[0].FullName
}
function Invoke-Msi([string] $Verb, [string] $Msi, [string[]] $Properties = @()) {
    $log = Join-Path $WorkDir "$([IO.Path]::GetFileNameWithoutExtension($Msi))-$(Get-Date -Format HHmmss).log"
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList (@($Verb, "`"$Msi`"", "/qn", "/norestart", "/l*", "`"$log`"") + $Properties)
    Write-Host "    msiexec $Verb $(Split-Path $Msi -Leaf): exit $($p.ExitCode) ($log)"
    $p.ExitCode
}
function Get-Hash([string] $Exe) { (Get-FileHash (Join-Path $bin $Exe)).Hash }
function Get-Reason { if (Test-Path $reason) { (Get-Content -Raw $reason).Trim() } else { "" } }
function Wait-Until([string] $What, [int] $Seconds, [scriptblock] $Condition) {
    $end = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $end) { throw "FAILED: $What (not within $Seconds s)" }
        Start-Sleep 1
    }
    Write-Host "    ok: $What"
}
function Test-Running([string[]] $Names) {
    foreach ($n in $Names) { $s = Get-Service $n -ErrorAction SilentlyContinue; if (-not $s -or $s.Status -ne "Running") { return $false } }
    $true
}
function Test-Health { "$(& curl.exe -ks -m 3 "$base/health")" -match '"status":"ok"' }
function Get-Agents {
    $raw = & curl.exe -sS --ssl-no-revoke --cacert "$WorkDir\client\ca.pem" -b "$WorkDir\client\cookies.txt" "$base/api/v1/agents"
    $j = $raw | ConvertFrom-Json
    if ($j.PSObject.Properties["data"]) { $j = $j.data }
    if ($j.PSObject.Properties["items"]) { $j = $j.items }
    , @($j)
}
$agentServices = "ilios-agent-helper", "ilios-agent"
$first = if ($Previous) { $Previous } else { $New }

Step "install the server ($first)"
$code = Invoke-Msi "/i" (Get-Msi $first "server") @("DB_ADMIN_PASSWORD=$env:ILIOS_E2E_PG_PASSWORD", "DB_PORT=$PgPort", "SERVER_ADDRESS=localhost")
Assert ($code -eq 0) "server installed $(Get-Reason)"
Wait-Until "server answers" 60 { Test-Health }

Step "enroll and install the agent ($first)"
& (Join-Path $PSScriptRoot "bootstrap.ps1") -BaseUrl $base -OutDir "$WorkDir\client" | Where-Object { $_ -notmatch "bundle_written" } | ForEach-Object { Write-Host "    $_" }
$code = Invoke-Msi "/i" (Get-Msi $first "agent") @("ENROLL_BUNDLE_FILE=`"$WorkDir\client\bundle.txt`"")
Assert ($code -eq 0) "agent installed $(Get-Reason)"
Assert (Test-Running $agentServices) "both agent services run"
Assert ((Get-CimInstance Win32_Service -Filter "Name='ilios-agent'").StartName -eq "NT SERVICE\ilios-agent") "main service runs under its own account"
Wait-Until "server knows the agent" 60 { @(Get-Agents).Count -eq 1 }
$agentId = @(Get-Agents)[0].id

if ($Previous) {
    Step "a server update that fails: the database is down"
    $old = Get-Hash "ilios-server.exe"
    Stop-Service $PgService -Force
    $begun = Get-Date
    $code = Invoke-Msi "/i" (Get-Msi $New "server")
    $why = Get-Reason
    $took = [int]((Get-Date) - $begun).TotalSeconds
    Start-Service $PgService
    Write-Host "    the installer took $took s"
    Write-Host ($why -replace '(?m)^', '      | ')
    Assert ($code -eq 1603) "the update is refused"
    Assert ($why -match "does not answer at localhost:$PgPort") "the reason names the database address"
    Assert ((Get-Hash "ilios-server.exe") -eq $old) "the previous server program is back"
    Assert ([bool](Get-Service ilios-server -ErrorAction SilentlyContinue)) "the previous server service is back"
    if (-not (Test-Running "ilios-server")) { Start-Service ilios-server }
    Wait-Until "the previous server answers" 60 { Test-Health }

    Step "update the server"
    $code = Invoke-Msi "/i" (Get-Msi $New "server")
    Assert ($code -eq 0) "server updated $(Get-Reason)"
    Assert ((Get-Hash "ilios-server.exe") -ne $old) "the new server program is in place"
    Wait-Until "the new server answers" 60 { Test-Health }

    Step "an agent update that fails: the configuration cannot be read"
    $old = Get-Hash "ilios-agent.exe"
    $toml = Join-Path $data "agent\agent.toml"
    $good = [IO.File]::ReadAllText($toml)
    [IO.File]::WriteAllText($toml, "$good`nthis is not a setting`n")   # in place: keeps the permissions
    $code = Invoke-Msi "/i" (Get-Msi $New "agent")
    $why = Get-Reason
    [IO.File]::WriteAllText($toml, $good)
    Write-Host ($why -replace '(?m)^', '      | ')
    Assert ($code -eq 1603) "the update is refused"
    Assert ($why -match "agent\.toml") "the reason names the configuration file"
    Assert ((Get-Hash "ilios-agent.exe") -eq $old) "the previous agent program is back"
    foreach ($s in $agentServices) {
        Assert ([bool](Get-Service $s -ErrorAction SilentlyContinue)) "the previous service $s is back"
        if (-not (Test-Running $s)) { Start-Service $s }
    }
    Assert (Test-Running $agentServices) "the previous agent runs again"

    Step "update the agent"
    $code = Invoke-Msi "/i" (Get-Msi $New "agent")
    Assert ($code -eq 0) "agent updated $(Get-Reason)"
    Assert ((Get-Hash "ilios-agent.exe") -ne $old) "the new agent program is in place"
    Assert (Test-Running $agentServices) "both agent services run"
}

Step "the agent as the server sees it"
$version = (Split-Path (Get-Msi $New "agent") -Leaf) -replace '^ilios-agent-(.+)-x64\.msi$', '$1'
Wait-Until "agent $version is connected, with a separate helper" 90 {
    $a = @(Get-Agents)
    $a.Count -eq 1 -and $a[0].online -and $a[0].agent_version -eq $version -and $a[0].privilege_separated
}
# The server shows the level of both services together, and the helper has full rights. The log has that of the main service.
$start = Select-String -Path "$data\agent\logs\agent.log" -Pattern "agent starting version=" | Select-Object -Last 1
Assert ($start -and $start.Line -match "privilege=" -and $start.Line -notmatch "privilege=Full") "the main service does not claim administrator rights"
$rights = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\ilios-agent").PSObject.Properties["RequiredPrivileges"]
Assert ($rights -and "$($rights.Value)" -eq "SeChangeNotifyPrivilege") "the main service has no right to act as other users"
Assert (@(Get-Agents)[0].id -eq $agentId) "it kept its identity"
Assert (-not (Test-Path $reason)) "no failure reason is left behind"

Step "recovery settings and the helper's folder"
foreach ($s in $agentServices + "ilios-server") {
    $k = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$s"
    Assert ($k.PSObject.Properties["FailureActionsOnNonCrashFailures"] -and $k.FailureActionsOnNonCrashFailures -eq 1) "$s is restarted also when it ends with an error"
}
Assert ($k.PSObject.Properties["DelayedAutostart"] -and $k.DelayedAutostart -eq 1) "the server starts delayed, after the database"
$acl = Get-Acl "$data\agent\state-helper"
$sids = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
Assert ($acl.AreAccessRulesProtected -and ($sids -join " ") -eq "S-1-5-18 S-1-5-32-544") "only SYSTEM and Administrators may enter state-helper ($sids)"

Step "uninstall"
Assert ((Invoke-Msi "/x" (Get-Msi $New "agent")) -eq 0) "agent uninstalled"
Assert ((Invoke-Msi "/x" (Get-Msi $New "server")) -eq 0) "server uninstalled"
Assert (-not (Get-Service "ilios-*" -ErrorAction SilentlyContinue)) "the services are gone"
Assert ((Test-Path "$data\agent\agent.toml") -and (Test-Path "$data\server\server.toml")) "the configuration is kept"
Write-Host "`nall steps passed" -ForegroundColor Green
