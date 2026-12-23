<#
.SYNOPSIS
  Watches a throwaway computer while windows-msi.ps1 runs on it.

.DESCRIPTION
  A CI runner that loses its network or runs out of memory, disk or processor
  time is given up together with its log, and nobody learns why. This script
  writes a line about all four every few seconds. When one of them stays bad it
  records the busiest processes, stops the ILIOS services and the installers,
  and records whether that helped: the test then fails with a log.

  Outside GitHub Actions it only writes; it never stops anything there.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $LogFile,
    [int] $Minutes = 30,
    [int] $Every = 5
)
$ErrorActionPreference = "Continue"
(Get-Process -Id $PID).PriorityClass = "High"
New-Item -ItemType Directory -Force (Split-Path $LogFile) | Out-Null

function Write-Line([string] $Text) { Add-Content -Path $LogFile -Value "$(Get-Date -Format HH:mm:ss) $Text" -Encoding utf8 }
function Test-Network {
    $c = [Net.Sockets.TcpClient]::new()
    try { $c.ConnectAsync("github.com", 443).Wait(4000) -and $c.Connected } catch { $false } finally { $c.Dispose() }
}
function Get-Load {
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{
        MemoryMB = [int]($os.FreePhysicalMemory / 1KB)
        CommitMB = [int]($os.FreeVirtualMemory / 1KB)
        DiskGB   = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
        Cpu      = [int](Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average
        Network  = Test-Network
    }
}
function Write-Processes {
    $all = Get-Process | Where-Object Id -ne 0
    $row = { "{0} ({1}): {2:N0} MB, {3:N0} s, {4} handles" -f $_.Name, $_.Id, ($_.WorkingSet64 / 1MB), $_.CPU, $_.HandleCount }
    Write-Line "most memory: $(($all | Sort-Object WorkingSet64 -Descending | Select-Object -First 6 | ForEach-Object $row) -join '; ')"
    Write-Line "most processor time: $(($all | Sort-Object CPU -Descending | Select-Object -First 6 | ForEach-Object $row) -join '; ')"
    Write-Line "services: $((Get-Service 'ilios*', 'postgresql*' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', ')"
}

$bad = @{ network = 0; memory = 0; disk = 0; processor = 0 }
$limit = @{ network = 3; memory = 2; disk = 1; processor = [int](180 / $Every) }
$end = (Get-Date).AddMinutes($Minutes)
$n = 0
while ((Get-Date) -lt $end) {
    $l = Get-Load
    Write-Line "memory $($l.MemoryMB) MB free, commit $($l.CommitMB) MB free, disk $($l.DiskGB) GB free, processor $($l.Cpu) %, network $($l.Network)"
    if ($n++ % 12 -eq 0) { Write-Processes }
    $now = @{ network = -not $l.Network; memory = $l.MemoryMB -lt 500 -or $l.CommitMB -lt 500; disk = $l.DiskGB -lt 2; processor = $l.Cpu -ge 98 }
    foreach ($k in $now.Keys) { $bad[$k] = if ($now[$k]) { $bad[$k] + 1 } else { 0 } }
    $why = @($bad.Keys | Where-Object { $bad[$_] -ge $limit[$_] })
    if ($why) {
        Write-Line "TROUBLE: $($why -join ', ')"
        Write-Processes
        if ($env:GITHUB_ACTIONS -ne "true") { Write-Line "not a CI runner: nothing is stopped"; break }
        Get-Process ilios*, msiexec -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        # Or the service manager starts them again.
        Get-Service ilios* -ErrorAction SilentlyContinue | ForEach-Object { sc.exe config $_.Name start= disabled | Out-Null }
        Start-Sleep 10
        Get-Process ilios*, msiexec -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        $l = Get-Load
        Write-Line "after stopping ILIOS: memory $($l.MemoryMB) MB free, disk $($l.DiskGB) GB free, processor $($l.Cpu) %, network $($l.Network)"
        break
    }
    Start-Sleep $Every
}
Write-Line "end of watch"
