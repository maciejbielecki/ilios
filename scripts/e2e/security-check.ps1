# Live check of the authorization controls of a running ILIOS server (after scripts/e2e/bootstrap.ps1):
# four-eyes approval of remediation, admin-only agent updates, admin-only AI egress, the address check
# for "local" LLM providers, and the `healthcheck` subcommand.
#   pwsh scripts/e2e/security-check.ps1 -BaseUrl https://localhost:9443 -Dir data/e2e/win/client `
#        [-ServerExe data/e2e/win/bin/ilios-server.exe -ServerConfig data/e2e/win/server.toml]
# Creates a test operator (credentials in <Dir>/operator.json), two short-lived providers and three
# remediation proposals on the newest incident; providers are deleted again, proposals end rejected
# or approved-as-manual-task (nothing is executed on any host). Exit code = number of failed checks.
param(
  [Parameter(Mandatory)][string]$BaseUrl,
  [Parameter(Mandatory)][string]$Dir,
  [string]$ServerExe,
  [string]$ServerConfig
)
$ErrorActionPreference = 'Stop'
$Dir = (Resolve-Path $Dir).Path
$ca = Join-Path $Dir 'ca.pem'
$opDir = Join-Path $Dir 'operator'
New-Item -ItemType Directory -Force $opDir | Out-Null

function Call([string]$Who, [string]$Method, [string]$Path, $Body = $null, [string[]]$Extra = @()) {
  $d = if ($Who -eq 'admin') { $Dir } else { $opDir }
  $jar = Join-Path $d 'cookies.txt'
  $a = @('-sS', '--ssl-no-revoke', '--cacert', $ca, '-X', $Method, '-b', $jar, '-c', $jar, '-w', "`n%{http_code}")
  $csrf = Join-Path $d 'csrf.txt'
  if (Test-Path $csrf) { $a += @('-H', "X-CSRF-Token: $(Get-Content $csrf -Raw)") }
  $tmp = $null
  if ($null -ne $Body) {
    $tmp = New-TemporaryFile
    ($Body | ConvertTo-Json -Depth 12 -Compress) | Set-Content $tmp -Encoding utf8NoBOM -NoNewline
    $a += @('-H', 'Content-Type: application/json', '--data-binary', "@$tmp")
  }
  $raw = & curl.exe @a @Extra "$BaseUrl/api/v1$Path"
  if ($tmp) { Remove-Item $tmp -Force }
  $lines = @(($raw -join "`n") -split "`n")
  $text = ($lines[0..([Math]::Max(0, $lines.Count - 2))] -join "`n")
  $json = $null
  if ($text.Trim().StartsWith('{') -or $text.Trim().StartsWith('[')) { $json = $text | ConvertFrom-Json -DateKind String }
  [pscustomobject]@{ Code = [int]$lines[-1]; Text = $text; Json = $json }
}
function Items($j) { if ($null -eq $j) { @() } elseif ($j -is [array]) { $j } elseif ($null -ne $j.items) { @($j.items) } else { @($j) } }
function ErrCode($r) { if ($r.Json.error.code) { $r.Json.error.code } elseif ($r.Json.code) { $r.Json.code } else { '' } }
$script:failed = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
  '{0} {1}{2}' -f ($(if ($Ok) { '[ok]  ' } else { '[FAIL]' })), $Name, $(if ($Detail) { " — $Detail" } else { '' })
  if (-not $Ok) { $script:failed++ }
}

"server: $BaseUrl"

# --- test operator -----------------------------------------------------------------------------
$opFile = Join-Path $Dir 'operator.json'
if (-not (Test-Path $opFile)) {
  $bytes = [byte[]]::new(18); [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
  $op = @{ username = "e2e-operator-$([Guid]::NewGuid().ToString('N').Substring(0, 6))"; password = 'Bb2!' + [Convert]::ToBase64String($bytes) }
  # creating users needs a password confirmation from the last 10 minutes
  $adm = Get-Content (Join-Path $Dir 'admin.json') -Raw | ConvertFrom-Json
  $r = Call admin POST '/auth/confirm' @{ password = $adm.password }
  if ($r.Code -ne 200) { throw "admin confirmation failed: $($r.Code) $($r.Text)" }
  $r = Call admin POST '/users' @{ username = $op.username; password = $op.password; role = 'operator'; must_change_password = $false }
  if ($r.Code -ne 201) { throw "cannot create the test operator: $($r.Code) $($r.Text)" }
  $op | ConvertTo-Json | Set-Content $opFile -Encoding utf8NoBOM
}
$op = Get-Content $opFile -Raw | ConvertFrom-Json
Remove-Item (Join-Path $opDir 'csrf.txt') -ErrorAction SilentlyContinue
$r = Call operator POST '/auth/login' @{ username = $op.username; password = $op.password }
if ($r.Code -ne 200) { throw "operator login failed: $($r.Code) $($r.Text)" }
$r.Json.csrf_token | Set-Content (Join-Path $opDir 'csrf.txt') -Encoding ascii -NoNewline

$meA = (Call admin GET '/auth/me').Json; $meO = (Call operator GET '/auth/me').Json
$pa = @($meA.permissions); $po = @($meO.permissions)
Check 'admin holds updates:manage, ai:egress, remediation:approve' (($pa -contains 'updates:manage') -and ($pa -contains 'ai:egress') -and ($pa -contains 'remediation:approve'))
Check 'operator holds none of them' (-not (($po -contains 'updates:manage') -or ($po -contains 'ai:egress') -or ($po -contains 'remediation:approve'))) "operator has $($po.Count) permissions"

# --- agent updates -----------------------------------------------------------------------------
$blob = New-TemporaryFile; 'not a real agent binary' | Set-Content $blob -Encoding ascii
$r = Call operator POST '/agent-updates' $null @('-F', "file=@$blob;filename=ilios-agent-test.bin", '--form-string', 'version=99.0.0', '--form-string', 'os=linux', '--form-string', 'arch=x86_64', '--form-string', 'kind=binary')
Remove-Item $blob -Force
Check 'operator cannot publish an agent update' ($r.Code -eq 403) "HTTP $($r.Code) $(ErrCode $r)"
$r = Call operator DELETE "/agent-updates/$([Guid]::NewGuid())"
Check 'operator cannot remove an agent update' ($r.Code -eq 403) "HTTP $($r.Code)"
$r = Call operator GET '/agent-updates'
Check 'operator can still list agent updates' ($r.Code -eq 200) "HTTP $($r.Code)"

# --- AI egress ---------------------------------------------------------------------------------
$pol = (Call admin GET '/ai/policy').Json
$flipped = $pol | ConvertTo-Json -Depth 12 | ConvertFrom-Json; $flipped.local_only = -not $pol.local_only
$r = Call operator PUT '/ai/policy' $flipped
$fields = @($r.Json.error.details.fields) + @($r.Json.details.fields) | Where-Object { $_ }
Check 'operator cannot change local-only mode' ($r.Code -eq 403 -and ($fields -contains 'local_only')) "HTTP $($r.Code), refused fields: $($fields -join ', ')"
$after = (Call admin GET '/ai/policy').Json
Check 'local-only mode is unchanged afterwards' ($after.local_only -eq $pol.local_only) "local_only=$($after.local_only)"
$r = Call operator PUT '/ai/policy' $pol
Check 'operator can still save the policy with egress fields unchanged' ($r.Code -eq 200) "HTTP $($r.Code) $(ErrCode $r)"

$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 6)
$r = Call operator POST '/ai/providers' @{ name = "sec-public-$suffix"; kind = 'openai_compatible'; base_url = 'https://203.0.113.10/v1'; is_local = $true }
Check 'a provider with a public address cannot be marked local' ($r.Code -eq 422) "HTTP $($r.Code): $("$($r.Text)".Substring(0, [Math]::Min(170, "$($r.Text)".Length)))"
if ($r.Code -eq 201) { [void](Call admin DELETE "/ai/providers/$($r.Json.id)") }
$r = Call operator POST '/ai/providers' @{ name = "sec-loopback-$suffix"; kind = 'openai_compatible'; base_url = 'http://127.0.0.1:18180/v1'; is_local = $true }
Check 'a loopback provider can be marked local by an operator' ($r.Code -eq 201 -and $r.Json.is_local -eq $true -and $r.Json.trusted_endpoint -eq $false) "HTTP $($r.Code)"
$loop = $r.Json.id
if ($loop) {
  $r = Call operator PATCH "/ai/providers/$loop" @{ trusted_endpoint = $true }
  Check 'operator cannot set trusted_endpoint' ($r.Code -eq 403) "HTTP $($r.Code) $(ErrCode $r)"
  $r = Call operator PATCH "/ai/providers/$loop" @{ base_url = 'https://203.0.113.10/v1' }
  Check 'a local provider cannot be repointed to a public address' ($r.Code -eq 422) "HTTP $($r.Code)"
  [void](Call admin DELETE "/ai/providers/$loop")
}
$r = Call admin POST '/ai/providers' @{ name = "sec-trusted-$suffix"; kind = 'openai_compatible'; base_url = 'https://203.0.113.10/v1'; is_local = $true; trusted_endpoint = $true }
Check 'an administrator can trust an endpoint outside the private ranges' ($r.Code -eq 201 -and $r.Json.trusted_endpoint -eq $true) "HTTP $($r.Code)"
$trusted = $r.Json.id
if ($trusted) {
  $r = Call operator PATCH "/ai/providers/$trusted" @{ base_url = 'https://203.0.113.11/v1' }
  $now = (Call admin GET "/ai/providers/$trusted").Json
  Check 'an operator changing the URL of a trusted provider does not keep the trust' (($r.Code -eq 422) -or ($now.trusted_endpoint -eq $false)) "PATCH HTTP $($r.Code); trusted_endpoint=$($now.trusted_endpoint) is_local=$($now.is_local)"
  [void](Call admin DELETE "/ai/providers/$trusted")
}

# --- remediation four-eyes ---------------------------------------------------------------------
$rs = Call operator GET '/remediation/settings'
Check 'the four-eyes rule is on and readable without admin rights' ($rs.Code -eq 200 -and $rs.Json.require_distinct_approver -eq $true) "HTTP $($rs.Code)"
$inc = Items (Call admin GET '/incidents?limit=1').Json | Select-Object -First 1
$cat = @(Items (Call admin GET '/remediation/catalog').Json)
# A manual task that needs no agent: approving it only produces instructions for a person.
$act = $cat | Where-Object { $_.action_type -eq 'rotate_credentials' -and $_.executor -eq 'manual' -and -not $_.requires_agent } | Select-Object -First 1
$params = @{ account = 'security-check-test-account' }
if (-not $inc -or -not $act) {
  Check 'an incident and the manual rotate_credentials action are available for the four-eyes check' $false "incident=$([bool]$inc) action=$([bool]$act)"
} else {
  "    using incident $($inc.ref) and manual action '$($act.action_type)' (nothing is executed on a host)"
  $mine = Call admin POST "/incidents/$($inc.id)/remediations" @{ action_type = $act.action_type; params = $params; rationale = 'security-check: own proposal' }
  Check 'admin can propose' ($mine.Code -eq 201 -and $mine.Json.status -eq 'proposed') "HTTP $($mine.Code) status=$($mine.Json.status)"
  if ($mine.Json.status -eq 'proposed') {
    $r = Call admin POST "/remediations/$($mine.Json.id)/approve" @{ note = 'security-check' }
    Check 'approving one''s own proposal is refused' ($r.Code -eq 409 -and (ErrCode $r) -eq 'self_approval_forbidden') "HTTP $($r.Code) $(ErrCode $r)"
    $row = Items (Call admin GET "/incidents/$($inc.id)/remediations?limit=100").Json | Where-Object id -eq $mine.Json.id
    Check 'the refused proposal is still only proposed' ($row.status -eq 'proposed') "status=$($row.status)"
    $r = Call admin POST "/remediations/$($mine.Json.id)/reject" @{ note = 'security-check: withdrawn' }
    Check 'withdrawing one''s own proposal works' ($r.Code -eq 200) "HTTP $($r.Code) status=$($r.Json.status)"
  }
  $theirs = Call operator POST "/incidents/$($inc.id)/remediations" @{ action_type = $act.action_type; params = $params; rationale = 'security-check: operator proposal' }
  Check 'operator can propose' ($theirs.Code -eq 201 -and $theirs.Json.status -eq 'proposed') "HTTP $($theirs.Code) status=$($theirs.Json.status)"
  if ($theirs.Json.status -eq 'proposed') {
    $r = Call operator POST "/remediations/$($theirs.Json.id)/approve" @{ note = 'security-check' }
    Check 'operator cannot approve' ($r.Code -eq 403) "HTTP $($r.Code)"
    $r = Call admin POST "/remediations/$($theirs.Json.id)/approve" @{ note = 'security-check: second person' }
    Check 'a different person can approve' ($r.Code -eq 200 -and $r.Json.status -eq 'approved') "HTTP $($r.Code) status=$($r.Json.status)"
  }
  $audit = Items (Call admin GET '/audit?limit=50').Json
  $denied = @($audit | Where-Object { $_.action -eq 'remediation.approve' -and $_.outcome -eq 'denied' })
  Check 'the refused approval is in the audit log' ($denied.Count -ge 1) "$($denied.Count) denied entr$(if ($denied.Count -eq 1) { 'y' } else { 'ies' }) in the last 50"
}

# --- healthcheck -------------------------------------------------------------------------------
if ($ServerExe -and $ServerConfig) {
  $out = & $ServerExe --config $ServerConfig healthcheck 2>&1; $code = $LASTEXITCODE
  Check 'ilios-server healthcheck reports ready' ($code -eq 0 -and "$out" -match 'ready') "exit ${code}: $out"
}

"`nfailed checks: $script:failed"
exit $script:failed
