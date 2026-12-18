# Read-only acceptance snapshot of a running ILIOS server (after scripts/e2e/bootstrap.ps1).
#   pwsh scripts/e2e/acceptance.ps1 -BaseUrl https://localhost:9443 -Dir data/e2e/win/client
# Prints what the server itself reports; exits with the number of failed checks.
param(
  [Parameter(Mandatory)][string]$BaseUrl,
  [Parameter(Mandatory)][string]$Dir,
  [int]$EventWindowMinutes = 10
)
$ErrorActionPreference = 'Stop'
$apiScript = Join-Path $PSScriptRoot 'api.ps1'
$ca = Join-Path (Resolve-Path $Dir).Path 'ca.pem'
function Api([string]$Path) {
  $out = & $apiScript -BaseUrl $BaseUrl -Dir $Dir GET $Path
  $code = [int](($out | Select-Object -Last 1) -replace '\D', '')
  $text = ($out | Select-Object -SkipLast 1) -join "`n"
  $obj = $null
  if ($text) { try { $obj = $text | ConvertFrom-Json -DateKind String -AsHashtable } catch { $obj = $text } }
  [pscustomobject]@{ Code = $code; Body = $obj }
}
function Items($b) { if ($null -eq $b) { @() } elseif ($b -is [System.Collections.IDictionary] -and $b.Contains('items')) { @($b['items']) } else { @($b) } }
$script:failed = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
  '{0} {1}{2}' -f ($(if ($Ok) { '[ok]  ' } else { '[FAIL]' })), $Name, $(if ($Detail) { " — $Detail" } else { '' })
  if (-not $Ok) { $script:failed++ }
}
function Probe([string]$Path) {
  $r = & curl.exe -sS --ssl-no-revoke --cacert $ca -o NUL -w '%{http_code} %{content_type}' "$BaseUrl$Path"
  "$r"
}

"server: $BaseUrl"
$p = Probe '/health/ready';      Check 'root readiness probe is JSON 200' ($p -like '200 application/json*') $p
$p = Probe '/api/v1/health/ready'; Check 'API readiness probe is JSON 200' ($p -like '200 application/json*') $p
$p = Probe '/health/readyz';     Check 'mistyped probe path is 404, not the UI' ($p -like '404*') $p
$p = Probe '/';                  Check 'web UI is served' ($p -like '200 text/html*') $p

$agents = Items (Api '/agents?limit=200').Body
foreach ($a in $agents) { "    agent {0,-22} os={1,-8} online={2} version={3}" -f $a.name, $a.os_family, $a.online, $a.agent_version }
foreach ($os in 'windows', 'linux') {
  $on = @($agents | Where-Object { $_.os_family -eq $os -and $_.online })
  if (@($agents | Where-Object os_family -eq $os).Count -gt 0) { Check "$os agent online" ($on.Count -ge 1) "$($on.Count) online" }
}
foreach ($a in @($agents | Where-Object online)) {
  $d = (Api "/agents/$($a.id)").Body
  $mods = @($d.modules)
  $caps = @($mods | ForEach-Object { @($_.capabilities) }) | Where-Object { $_ }
  $by = $caps | Group-Object { $_.status } | ForEach-Object { "$($_.Name)=$($_.Count)" }
  "    {0}: {1} modules; capabilities: {2}" -f $a.name, $mods.Count, ($by -join ', ')
  Check "$($a.name) reports modules with capabilities" ($mods.Count -gt 0 -and @($caps).Count -gt 0)
}

$from = (Get-Date).ToUniversalTime().AddMinutes(-$EventWindowMinutes).ToString('yyyy-MM-ddTHH:mm:ssZ')
foreach ($os in ($agents | ForEach-Object os_family | Select-Object -Unique)) {
  $ev = Items (Api "/events?limit=500&from=$from&os=$os").Body
  $recent = @($ev | Where-Object { $_.timestamp -ge $from -or $_.observed_at -ge $from })
  $mods = ($ev | ForEach-Object { $_.module } | Group-Object | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
  Check "$os telemetry ingested in the last $EventWindowMinutes min" ($ev.Count -gt 0) "$($ev.Count) events (first 500): $mods"
}

$ps = (Api '/pipeline/stats').Body
Check 'detection engine loaded its rules' ($ps.rules.loaded -ge 50 -and @($ps.rules.rejected).Count -eq 0) "loaded=$($ps.rules.loaded) evaluated=$($ps.engine.events_processed) detections=$($ps.detections.total) shed=$($ps.queue.events_shed)"
$inc = Items (Api '/incidents?limit=100').Body
Check 'incidents exist' ($inc.Count -gt 0) (($inc | Group-Object { $_.status } | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')
$ai = (Api '/ai/status').Body
"    AI: enabled=$($ai.enabled) local_only=$($ai.local_only) providers=$($ai.providers.total) (local $($ai.providers.local)) analyses_24h=$($ai.analyses_24h | ConvertTo-Json -Compress)"
$verified = @($inc | Where-Object { $_.ai_status -in 'verified', 'analyzed', 'disputed' })
Check 'at least one incident carries an AI analysis' ($verified.Count -ge 1) "$($verified.Count) incident(s)"
$del = Items (Api '/notifications/deliveries?limit=100').Body
$sent = @($del | Where-Object { $_.status -eq 'sent' })
Check 'at least one notification was delivered' ($sent.Count -ge 1) "$($sent.Count) sent of $($del.Count) listed"
$mods = Items (Api '/modules').Body
"    server modules: $($mods.Count); not switchable: " + ((@($mods | Where-Object { -not $_.toggle_supported }) | ForEach-Object id) -join ', ')
$audit = Items (Api '/audit?limit=5').Body
Check 'audit log has entries' ($audit.Count -gt 0)
"`nfailed checks: $script:failed"
exit $script:failed
