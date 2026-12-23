<#
.SYNOPSIS
  Tests of scripts/ops/upgrade-server.ps1, backup.ps1 and restore.ps1 without administrator rights,
  without a service and without a database.

.DESCRIPTION
  Every case has its own folder with copies of the scripts and stand-ins: small programs for
  ilios-server.exe and the PostgreSQL tools (compiled with the csc.exe that is part of Windows), and
  functions for Start-Service, Stop-Service, Get-Service and sc.exe. A function comes before a cmdlet of
  the same name, so nothing here reaches a service of this computer; the test checks that first.

    powershell scripts\test\ops-windows.ps1 [-Ops <folder with the scripts to test>]
#>
[CmdletBinding()]
param([string] $Ops = "")
$ErrorActionPreference = "Stop"
if (-not $Ops) { $Ops = Join-Path $PSScriptRoot "..\ops" }
$Ops = (Resolve-Path $Ops).Path
$csc = Join-Path $env:SystemRoot "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$top = Join-Path ([IO.Path]::GetTempPath()) ("ilios-ops-test-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $top | Out-Null
$script:failed = 0; $script:n = 0

# ---- stand-ins. The state: running = version of the running server, db = "empty" or the schema version
$source = @'
using System; using System.IO;
static class P {
  static readonly string V = "@V@";
  static string S(string f) { return Path.Combine(Environment.GetEnvironmentVariable("OPS_TEST_STATE"), f); }
  static string Read(string f) { return File.Exists(S(f)) ? File.ReadAllText(S(f)).Trim() : ""; }
  static int Main(string[] a) {
    string me = Path.GetFileNameWithoutExtension(System.Reflection.Assembly.GetExecutingAssembly().Location), all = string.Join(" ", a);
    if (me == "psql") { Console.WriteLine(all.Contains("pg_tables") ? (Read("db") == "empty" ? "0" : "5") : "100"); return 0; }
    if (me == "pg_dump") {
      foreach (string x in a) if (x.StartsWith("--file=")) File.WriteAllText(x.Substring(7), Read("db"));
      if (all == "--version") Console.WriteLine("pg_dump 18");
      return 0;
    }
    if (me == "pg_restore") {
      if (File.Exists(S("pg_restore-breaks"))) { Console.Error.WriteLine("connection lost"); return 1; }
      File.WriteAllText(S("db"), File.ReadAllText(a[a.Length - 1])); return 0;
    }
    if (all == "version") { Console.WriteLine("ilios-server " + V); return 0; }
    if (all.EndsWith("config check")) return 0;
    if (all.Contains("healthcheck")) { if (Read("running") == V) return 0; Console.Error.WriteLine("connection refused"); return 1; }
    if (all.EndsWith("accept-audit-tail --help")) return File.Exists(S("no-tail")) ? 2 : 0;
    if (all.EndsWith("accept-audit-tail")) { File.AppendAllText(S("tail-accepted"), "x"); return 0; }
    if (all == "start-service") {
      if (V == "2" && File.Exists(S("new-breaks-early"))) return 1;
      string db = Read("db");
      if (db != "empty" && int.Parse(db) > int.Parse(V)) return 1; // migrations are forward-only
      File.WriteAllText(S("db"), V);
      if (V == "2" && File.Exists(S("new-breaks-late"))) return 1;
      File.WriteAllText(S("running"), V); return 0;
    }
    return 2;
  }
}
'@
foreach ($v in "1", "2") {
    $cs = Join-Path $top "server$v.cs"
    [IO.File]::WriteAllText($cs, $source.Replace("@V@", $v))
    & $csc /nologo "/out:$top\server$v.exe" $cs
    if ($LASTEXITCODE -ne 0) { throw "csc failed" }
}

function global:Invoke-TestFailure([string] $What) {
    if ($global:OpsTest.FailAt -le 0) { return }
    $global:OpsTest.Calls++
    if ($global:OpsTest.Calls -eq $global:OpsTest.FailAt) { throw "There is not enough space on the disk ($What)" }
}
function global:Get-Service { [CmdletBinding()] param([string] $Name)
    [pscustomobject]@{ Name = $Name; Status = if (Test-Path "$env:OPS_TEST_STATE\running") { "Running" } else { "Stopped" } } }
function global:Stop-Service { [CmdletBinding()] param([string] $Name)
    if ("$ErrorActionPreference" -ne "SilentlyContinue") { Invoke-TestFailure "Stop-Service" }
    if (Test-Path "$env:OPS_TEST_STATE\running") { [IO.File]::Delete("$env:OPS_TEST_STATE\running") } }
# As the cmdlet does it (DoStartService in Service.cs of PowerShell): a service that ends while starting
# is a non-terminating error, which $ErrorActionPreference = "Stop" makes a terminating one.
function global:Start-Service { [CmdletBinding()] param([string] $Name)
    if (Test-Path "$env:OPS_TEST_STATE\running") { return }
    & $global:OpsTest.Exe start-service
    if ($LASTEXITCODE -ne 0) { Write-Error "Service '$Name' cannot be started" } }
function global:Start-Sleep { param($Seconds) }
foreach ($c in "Copy-Item", "Move-Item") {
    # passes everything on to the real cmdlet, unless this call is to fail
    $proxy = [Management.Automation.ProxyCommand]::Create([Management.Automation.CommandMetadata](Get-Command $c -CommandType Cmdlet))
    if ($proxy -notmatch "(?m)^begin\s*\{") { throw "unexpected proxy for $c" }
    Set-Item "function:global:$c" ([scriptblock]::Create(($proxy -replace "(?m)^begin\s*\{", "begin {`n    Invoke-TestFailure '$c'")))
}
foreach ($c in "Get-Service", "Stop-Service", "Start-Service", "Copy-Item", "Move-Item") {
    if ((Get-Command $c).CommandType -ne "Function") { throw "$c is not replaced: stopping before anything is touched" }
}

function New-Fixture {
    $script:n++
    $script:root = Join-Path $top $script:n
    $env:OPS_TEST_STATE = Join-Path $root "state"
    foreach ($d in "state", "ops", "app\web", "new\web", "data", "backups", "pg") { New-Item -ItemType Directory (Join-Path $root $d) | Out-Null }
    foreach ($f in "upgrade-server.ps1", "backup.ps1", "restore.ps1", "IliosOps.psm1") {
        $t = [IO.File]::ReadAllText((Join-Path $Ops $f))
        # sc.exe is called by its path, so it cannot be replaced by a function
        $t = $t.Replace('& "$env:SystemRoot\System32\sc.exe"', "& cmd.exe /c exit 0 ;#")
        if ($f -eq "IliosOps.psm1") {
            $t = $t.Replace("Export-ModuleMember", "function Test-IliosElevated { return `$true }`r`nExport-ModuleMember")
        } elseif ($t -match '& .*\bsc(\.exe)?"? ') { throw "sc.exe is still in $f" }
        $t = $t.Replace('$i -lt 60', '$i -lt 3') # fewer attempts for a server that does not get ready
        [IO.File]::WriteAllText((Join-Path $root "ops\$f"), $t)
    }
    [IO.File]::Copy("$top\server1.exe", "$root\app\ilios-server.exe"); [IO.File]::Copy("$top\server2.exe", "$root\new\ilios-server.exe")
    foreach ($t in "psql", "pg_dump", "pg_restore") { [IO.File]::Copy("$top\server1.exe", "$root\pg\$t.exe") }
    [IO.File]::WriteAllText("$root\app\web\index.html", "ui1"); [IO.File]::WriteAllText("$root\new\web\index.html", "ui2")
    [IO.File]::WriteAllText("$root\data\master.key", "key")
    [IO.File]::WriteAllText("$root\server.toml", "[server]`ndata_dir = '$root\data'`n[database]`nurl = `"postgres://ilios:pw@127.0.0.1:5432/ilios`"`n")
    Set-State "running" "1"; Set-State "db" "1"
    $global:OpsTest = @{ Exe = "$root\app\ilios-server.exe"; FailAt = 0; Calls = 0 }
}
function Set-State([string] $Name, [string] $Value = "x") { [IO.File]::WriteAllText((Join-Path $env:OPS_TEST_STATE $Name), $Value) }
function Clear-State([string] $Name) { [IO.File]::Delete((Join-Path $env:OPS_TEST_STATE $Name)) }
function Invoke-Script([scriptblock] $What) {
    $script:ok = $true; $script:out = ""
    try { $script:out = (& $What *>&1 | Out-String) } catch { $script:ok = $false; $script:out += "$_" }
}
function Invoke-Upgrade {
    Invoke-Script { & "$root\ops\upgrade-server.ps1" -From "$root\new" -BackupDir "$root\backups" -InstallDir "$root\app" -Config "$root\server.toml" -PgBin "$root\pg" }
}
function Invoke-Rollback([string] $Archive = "") {
    Invoke-Script { & "$root\ops\upgrade-server.ps1" -Rollback -RestoreDb $Archive -InstallDir "$root\app" -Config "$root\server.toml" -PgBin "$root\pg" }
}
function Get-State {
    $r = Join-Path $env:OPS_TEST_STATE "running"
    $e = "$root\app\ilios-server.exe"; $w = "$root\app\web\index.html"
    "{0} {1} {2} {3} {4}" -f $(if ($ok) { "ok" } else { "error" }), $(if (Test-Path $r) { [IO.File]::ReadAllText($r) } else { "down" }),
        $(if (Test-Path $e) { (& $e version) -replace ".* " } else { "none" }), $(if (Test-Path $w) { [IO.File]::ReadAllText($w) } else { "none" }),
        [IO.File]::ReadAllText((Join-Path $env:OPS_TEST_STATE "db"))
}
function Test-That([string] $What, [bool] $Good, [string] $Detail = "") {
    if ($Good) { Write-Host "ok   $What" } else { $script:failed++; Write-Host "FAIL $What $Detail"; Write-Host ($script:out -replace "(?m)^", "     | ") }
}
function Assert-State([string] $What, [string] $Expected) { $s = Get-State; Test-That $What ($s -eq $Expected) ": '$s' instead of '$Expected'" }

$old = "1 1 ui1 1"; $new = "2 2 ui2 2"
try {
    New-Fixture
    Invoke-Upgrade; Assert-State "upgrade" "ok $new"
    Invoke-Rollback; Assert-State "rollback onto a migrated database fails, and says how to go on" "error down 1 ui1 2"
    Test-That "the command to go on" ($out -match "-Rollback -RestoreDb")

    New-Fixture; Set-State "new-breaks-early"
    Invoke-Upgrade; Assert-State "the new version ends while starting: the old one runs again" "error $old"
    Invoke-Rollback; Assert-State "a rollback after that changes nothing" "ok $old"

    New-Fixture; Set-State "new-breaks-late"
    Invoke-Upgrade; Assert-State "the new version fails after the migration: the old one cannot run" "error down 1 ui1 2"
    # exactly the command that was printed
    $cmd = if ($out -match "(?m)^3\. (.*-Rollback .*?)\r?$") { [scriptblock]::Create($Matches[1]) } else { { throw "no command was printed" } }
    Invoke-Script $cmd; Assert-State "printed command, database not emptied yet: refused, nothing changed" "error down 1 ui1 2"
    Test-That "the reason" ($out -match "not empty")
    Set-State "db" "empty"; Set-State "pg_restore-breaks"
    Invoke-Script $cmd; Assert-State "printed command, the restore fails" "error down 1 ui1 empty"
    Clear-State "pg_restore-breaks"
    Invoke-Script $cmd; Assert-State "printed command, second try" "ok $old"
    Test-That "the end of the audit log was accepted" ((Test-Path "$env:OPS_TEST_STATE\tail-accepted") -and [IO.File]::ReadAllText("$env:OPS_TEST_STATE\tail-accepted") -eq "x")
    Invoke-Script $cmd; Assert-State "printed command once more: refused, the server keeps running" "error $old"
    Test-That "nothing left next to the archive" (-not (Get-ChildItem -Force "$root\backups" | Where-Object Name -notlike "ilios-backup-*.tar.gz*"))
    Clear-State "new-breaks-late"
    Invoke-Upgrade; Assert-State "the next upgrade works" "ok $new"

    New-Fixture; Set-State "no-tail"
    Invoke-Upgrade; Set-State "db" "empty"
    Invoke-Rollback (Get-ChildItem "$root\backups\*.tar.gz").FullName; Assert-State "back to a version without accept-audit-tail" "ok $old"

    New-Fixture; Clear-State "running"
    Invoke-Upgrade; Assert-State "a server that was stopped stays stopped" "ok down 2 ui2 2"

    New-Fixture
    Invoke-Rollback; Assert-State "rollback without a previous version changes nothing" "error $old"

    # each copy, move and stop of the upgrade fails once
    New-Fixture; $OpsTest.FailAt = 100000; Invoke-Upgrade; $count = $OpsTest.Calls
    Test-That "calls are counted ($count)" ($count -ge 8)
    $bad = 0
    for ($i = 1; $i -le $count; $i++) {
        New-Fixture; [IO.File]::WriteAllText("$root\app\ilios-server.exe.prev", "of the upgrade before; must never come back")
        $OpsTest.FailAt = $i; Invoke-Upgrade
        $s = Get-State
        if ($s -ne "error $old") { $bad++; Test-That "call $i of $count fails" $false ": '$s'" }
    }
    Test-That "upgrade with each of $count calls failing: the old version runs" ($bad -eq 0)

    # a failed archive
    New-Fixture
    $f = "$root\ops\backup.ps1"
    [IO.File]::WriteAllText($f, [IO.File]::ReadAllText($f).Replace('& "$env:SystemRoot\System32\tar.exe" -C $work -czf', '& $env:OPS_TEST_TAR'))
    $env:OPS_TEST_TAR = "$root\tar.cmd"
    [IO.File]::WriteAllText($env:OPS_TEST_TAR, "@echo part> %1`r`n@exit /b 1`r`n")
    Invoke-Script { & "$root\ops\backup.ps1" -Config "$root\server.toml" -OutDir "$root\backups" -PgBin "$root\pg" }
    Test-That "a full disk leaves no archive" (-not $ok -and $out -match "tar failed" -and -not (Get-ChildItem -Force "$root\backups"))
} finally {
    foreach ($c in "Get-Service", "Stop-Service", "Start-Service", "Start-Sleep", "Copy-Item", "Move-Item", "Invoke-TestFailure") { Remove-Item "function:global:$c" -ErrorAction SilentlyContinue }
    Remove-Item env:OPS_TEST_STATE, env:OPS_TEST_TAR -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $top -ErrorAction SilentlyContinue
}
if ($failed) { Write-Host "$failed check(s) failed"; exit 1 }
Write-Host "all checks passed"
