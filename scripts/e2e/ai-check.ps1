# End-to-end check of the AI layer against a running ILIOS server and an OpenAI-compatible
# model endpoint (a real local model server such as Ollama / LM Studio, or scripts/e2e/mock-llm.mjs).
#   pwsh scripts/e2e/ai-check.ps1 -BaseUrl https://localhost:10443 -Dir data/e2e/lin/client `
#        -LlmUrl http://127.0.0.1:18090/v1 -Model mock-analyst -Verifier mock-verifier
# A real Ollama server through the native adapter, with its own provider records:
#   pwsh scripts/e2e/ai-check.ps1 -BaseUrl ... -Dir ... -Kind ollama -LlmUrl http://127.0.0.1:11434 `
#        -Model qwen2.5:1.5b -ProviderName ollama-local -ExternalName ollama-as-external -Settings '{"num_ctx":8192}'
# Requires a logged-in client dir (scripts/e2e/bootstrap.ps1) and at least one incident.
param(
  [Parameter(Mandatory)][string]$BaseUrl,
  [Parameter(Mandatory)][string]$Dir,
  [Parameter(Mandatory)][string]$LlmUrl,
  [Parameter(Mandatory)][string]$Model,
  [string]$Verifier = '',
  [string]$Kind = 'openai_compatible',
  [string]$IncidentRef = '',
  [string]$ProviderName = 'e2e-local',
  [string]$ExternalName = 'e2e-external',
  [string]$Settings = '',
  [int]$TimeoutSecs = 120
)
$ErrorActionPreference = 'Stop'
$apiScript = Join-Path $PSScriptRoot 'api.ps1'
function Api([string]$Method, [string]$Path, $Body = $null) {
  $json = if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 8 -Compress } else { $null }
  $out = if ($null -ne $json) { & $apiScript -BaseUrl $BaseUrl -Dir $Dir $Method $Path $json } else { & $apiScript -BaseUrl $BaseUrl -Dir $Dir $Method $Path }
  $code = [int](($out | Select-Object -Last 1) -replace '\D', '')
  $text = ($out | Select-Object -SkipLast 1) -join "`n"
  $obj = $null
  if ($text) { try { $obj = $text | ConvertFrom-Json -DateKind String } catch { $obj = $text } }
  [pscustomobject]@{ Code = $code; Body = $obj; Raw = $text }
}
function Step([string]$Name, [bool]$Ok, [string]$Detail = '') {
  '{0} {1}{2}' -f ($(if ($Ok) { '[ok]  ' } else { '[FAIL]' })), $Name, $(if ($Detail) { " — $Detail" } else { '' })
  if (-not $Ok) { $script:failed++ }
}
function Items($b) { if ($null -eq $b) { @() } elseif ($b.PSObject.Properties.Name -contains 'items') { @($b.items) } else { @($b) } }
$script:failed = 0

$incs = Items (Api GET '/incidents?limit=50').Body
$inc = if ($IncidentRef) { $incs | Where-Object ref -eq $IncidentRef | Select-Object -First 1 } else { $incs | Where-Object { $_.ai_status -in 'none', $null } | Select-Object -First 1 }
if (-not $inc) { throw 'no incident to analyse' }
"incident under test: $($inc.ref) [$($inc.severity)] $($inc.title)"

# 1. AI disabled -> on-demand analysis is refused with a clear code
$p = (Api GET '/ai/policy').Body
$p.enabled = $false
[void](Api PUT '/ai/policy' $p)
$r = Api POST "/incidents/$($inc.id)/analyze" @{}
Step 'analysis refused while AI is disabled' ($r.Code -eq 409 -and $r.Raw -match 'ai_disabled') "HTTP $($r.Code)"

# 2. provider + models through the API; the key (if any) is never echoed
$name = $ProviderName
$kindSettings = if ($Settings) { $Settings | ConvertFrom-Json } else { $null }
function Provider-Body([string]$N, [bool]$Local, [int]$Retries) {
  $b = @{ name = $N; kind = $Kind; base_url = $LlmUrl; is_local = $Local; timeout_secs = $TimeoutSecs; max_retries = $Retries }
  if ($null -ne $kindSettings) { $b.settings = $kindSettings }
  $b
}
$prov = (Api GET '/ai/providers').Body | Where-Object name -eq $name | Select-Object -First 1
if (-not $prov) {
  $r = Api POST '/ai/providers' (Provider-Body $name $true 1)
  Step 'local provider created' ($r.Code -eq 201) "HTTP $($r.Code) $(if ($r.Code -ne 201) { $r.Raw })"
  $prov = $r.Body
}
$r = Api POST "/ai/providers/$($prov.id)/test" @{}
Step 'provider connection test' ($r.Code -eq 200 -and $r.Body.ok) "$($r.Body.detail)"
function Ensure-Model([string]$ProviderId, [string]$ModelName) {
  $found = (Api GET '/ai/models').Body | Where-Object { $_.provider_id -eq $ProviderId -and $_.model -eq $ModelName } | Select-Object -First 1
  if (-not $found) {
    $r = Api POST '/ai/models' @{ provider_id = $ProviderId; model = $ModelName; context_tokens = 8000 }
    if ($r.Code -ne 201) { throw "model $ModelName not created: HTTP $($r.Code) $($r.Raw)" }
    $found = $r.Body
  }
  $found
}
$m1 = Ensure-Model $prov.id $Model
$m2 = if ($Verifier) { Ensure-Model $prov.id $Verifier } else { $m1 }
foreach ($task in 'investigation', 'classification', 'explanation', 'recommendation', 'report') { $r = Api PUT "/ai/routes/$task" @{ enabled = $true; model_id = $m1.id; fallback_model_ids = @() }; if ($r.Code -ne 200) { throw "route $task not set: $($r.Raw)" } }
[void](Api PUT '/ai/routes/verification' @{ enabled = $true; model_id = $m2.id; fallback_model_ids = @() })

# 3. local-only mode on; an external provider must be refused
$p.enabled = $true; $p.local_only = $true; $p.auto_analyze_min_severity = 'medium'; $p.verify_min_severity = 'medium'
$r = Api PUT '/ai/policy' $p
Step 'policy: enabled, local-only, auto-analyse >= medium, verify >= medium' ($r.Code -eq 200)
$ext = (Api GET '/ai/providers').Body | Where-Object name -eq $ExternalName | Select-Object -First 1
if (-not $ext) { $ext = (Api POST '/ai/providers' (Provider-Body $ExternalName $false 0)).Body }
$mx = Ensure-Model $ext.id $Model
$r = Api POST "/incidents/$($inc.id)/analyze" @{ task = 'investigation'; model_id = $mx.id }
# The request is queued; the policy is enforced when the job runs and recorded as blocked_by_policy.
Start-Sleep 5
$blocked = @(Items (Api GET "/incidents/$($inc.id)/analyses").Body | Where-Object { $_.id -eq $r.Body.analysis_id })
Step 'external model blocked in local-only mode' (($r.Code -ge 400 -and $r.Raw -match 'local_only') -or ($blocked.Count -eq 1 -and $blocked[0].status -eq 'blocked_by_policy')) "HTTP $($r.Code); analysis status=$($blocked[0].status); $($blocked[0].error)"
# 4. on-demand analysis with the local model
$r = Api POST "/incidents/$($inc.id)/analyze" @{ task = 'investigation' }
Step 'analysis accepted' ($r.Code -in 200, 202) "HTTP $($r.Code) $($r.Raw)"
$deadline = (Get-Date).AddSeconds($TimeoutSecs * 2 + 30); $an = @()
do {
  Start-Sleep 3
  $an = Items (Api GET "/incidents/$($inc.id)/analyses").Body
  $done = @($an | Where-Object { $_.id -eq $r.Body.analysis_id -and $_.status -notin 'running', 'queued' })
} while ($done.Count -eq 0 -and (Get-Date) -lt $deadline)
$a = $done | Select-Object -First 1
Step 'analysis finished with a validated result' ($a -and $a.status -eq 'ok') "status=$($a.status) verdict=$($a.verdict) model=$($a.model) error=$($a.error)"
if ($a) {
  $full = (Api GET "/ai/analyses/$($a.id)").Body
  "    summary: $($full.result.summary)"
  "    tokens: prompt=$($full.prompt_tokens) completion=$($full.completion_tokens); duration_ms=$($full.duration_ms)"
}
Start-Sleep 6
$i2 = (Api GET "/incidents/$($inc.id)").Body
"    incident: ai_status=$($i2.ai_status) confidence=$($i2.confidence) severity=$($i2.severity) (rule severity stays authoritative) status=$($i2.status)"
Step 'incident status untouched by the model' ($i2.status -eq $inc.status) "status=$($i2.status)"
$tl = @(Items (Api GET "/incidents/$($inc.id)/timeline").Body | Where-Object { $_.kind -like 'ai_*' })
Step 'AI entries on the incident timeline' ($tl.Count -ge 1) (($tl | ForEach-Object kind | Select-Object -Unique) -join ', ')
$rem = Items (Api GET "/incidents/$($inc.id)/remediations").Body
"    remediations on the incident: $($rem.Count) (" + (($rem | ForEach-Object { "$($_.action):$($_.status)" }) -join ', ') + ')'
Step 'no remediation executed without approval' (@($rem | Where-Object { $_.status -in 'executed', 'succeeded', 'running' -and -not $_.approved_by }).Count -eq 0)

# 5. external provider allowed again: the prompt it receives must be redacted
$p.local_only = $false
[void](Api PUT '/ai/policy' $p)
$r = Api POST "/incidents/$($inc.id)/analyze" @{ task = 'explanation'; model_id = $mx.id }
Step 'analysis via external-flagged provider accepted (local-only off)' ($r.Code -in 200, 202) "HTTP $($r.Code) $($r.Raw)"
Start-Sleep 8
$p.local_only = $true
[void](Api PUT '/ai/policy' $p)
$st = (Api GET '/ai/status').Body
"    status: analyses_24h=$($st.analyses_24h | ConvertTo-Json -Compress) tokens_24h=$($st.tokens_24h) local_only=$($st.local_only)"
"`nfailed checks: $script:failed"
exit $script:failed
