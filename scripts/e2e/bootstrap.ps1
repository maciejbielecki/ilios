# Bootstraps a fresh ILIOS server for an end-to-end run:
#   first admin (random password, stored in <OutDir>/admin.json), login, one system,
#   one enrollment token. Writes ca.pem, cookies.txt, csrf.txt and bundle.txt to <OutDir>.
# Usage: pwsh scripts/e2e/bootstrap.ps1 -BaseUrl https://localhost:9443 -OutDir data/e2e/win/client
param(
    [Parameter(Mandatory)] [string] $BaseUrl,
    [Parameter(Mandatory)] [string] $OutDir,
    [string] $SystemName = "e2e",
    [int] $MaxUses = 10
)
$ErrorActionPreference = "Stop"
# Reads optional properties of the answers; a caller in strict mode (windows-msi.ps1) would pass that mode on.
Set-StrictMode -Off
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$ca = Join-Path $OutDir "ca.pem"
$jar = Join-Path $OutDir "cookies.txt"
$api = "$BaseUrl/api/v1"

function Invoke-Api([string] $Method, [string] $Path, $Body = $null, [switch] $Insecure) {
    $a = @("-sS", "--ssl-no-revoke", "-X", $Method, "-b", $jar, "-c", $jar, "-w", "`n%{http_code}")
    if ($Insecure) { $a += "-k" } else { $a += @("--cacert", $ca) }
    if (Test-Path (Join-Path $OutDir "csrf.txt")) { $a += @("-H", "X-CSRF-Token: $(Get-Content (Join-Path $OutDir 'csrf.txt') -Raw)") }
    if ($null -ne $Body) {
        $tmp = New-TemporaryFile
        ($Body | ConvertTo-Json -Depth 10 -Compress) | Set-Content $tmp -Encoding utf8NoBOM -NoNewline
        $a += @("-H", "Content-Type: application/json", "--data-binary", "@$tmp")
    }
    $raw = & curl.exe @a "$api$Path"
    if ($null -ne $Body) { Remove-Item $tmp -Force }
    $lines = @($raw -split "`n")
    $code = [int]$lines[-1]
    $text = ($lines[0..($lines.Count - 2)] -join "`n")
    $json = $null
    if ($text.Trim().StartsWith("{") -or $text.Trim().StartsWith("[")) { $json = $text | ConvertFrom-Json }
    [pscustomobject]@{ Code = $code; Text = $text; Json = $json }
}

# 1. CA certificate. The first fetch cannot be verified by definition; the fingerprint
#    printed here must be compared with the one in the server's start-up log.
$r = Invoke-Api GET "/pki/ca" -Insecure
if ($r.Code -ne 200) { throw "GET /pki/ca -> $($r.Code) $($r.Text)" }
$pem = $r.Json.ca_pem
$pem | Set-Content $ca -Encoding ascii
$der = [Convert]::FromBase64String((($pem -split "`n") | Where-Object { $_ -notmatch "^-----" -and $_.Trim() }) -join "")
$fp = ([System.Security.Cryptography.SHA256]::HashData($der) | ForEach-Object { $_.ToString("x2") }) -join ""
"ca_fingerprint=$fp"

# 2. First admin (only on a fresh server).
$adminFile = Join-Path $OutDir "admin.json"
$st = Invoke-Api GET "/setup/status"
$needs = if ($null -ne $st.Json.data) { $st.Json.data.needs_setup } else { $st.Json.needs_setup }
if ($needs) {
    $bytes = [byte[]]::new(18); [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $admin = @{ username = "e2e-admin"; password = "Aa1!" + [Convert]::ToBase64String($bytes) }
    $admin | ConvertTo-Json | Set-Content $adminFile -Encoding utf8NoBOM
    $r = Invoke-Api POST "/setup" $admin
    "setup=$($r.Code)"
    if ($r.Code -ne 201) { throw "setup failed: $($r.Text)" }
}
$admin = Get-Content $adminFile -Raw | ConvertFrom-Json

# 3. Login.
$r = Invoke-Api POST "/auth/login" @{ username = $admin.username; password = $admin.password }
"login=$($r.Code)"
if ($r.Code -ne 200) { throw "login failed: $($r.Text)" }
$d = if ($null -ne $r.Json.data) { $r.Json.data } else { $r.Json }
$d.csrf_token | Set-Content (Join-Path $OutDir "csrf.txt") -Encoding ascii -NoNewline

# 4. System (reuse by name).
$r = Invoke-Api GET "/systems"
$items = if ($null -ne $r.Json.data) { $r.Json.data } else { $r.Json }
if ($null -ne $items.items) { $items = $items.items }
$sys = @($items) | Where-Object { $_.name -eq $SystemName } | Select-Object -First 1
if (-not $sys) {
    $r = Invoke-Api POST "/systems" @{ name = $SystemName; description = "End-to-end verification"; environment = "test"; criticality = 2 }
    "create_system=$($r.Code)"
    if ($r.Code -ge 300) { throw "system: $($r.Text)" }
    $sys = if ($null -ne $r.Json.data) { $r.Json.data } else { $r.Json }
}
"system_id=$($sys.id)"
$sys.id | Set-Content (Join-Path $OutDir "system_id.txt") -Encoding ascii -NoNewline

# 5. Enrollment token.
$r = Invoke-Api POST "/enrollment-tokens" @{ system_id = $sys.id; name = "e2e"; max_uses = $MaxUses; expires_in_hours = 24 }
"create_token=$($r.Code)"
if ($r.Code -ge 300) { throw "token: $($r.Text)" }
$d = if ($null -ne $r.Json.data) { $r.Json.data } else { $r.Json }
$d.bundle | Set-Content (Join-Path $OutDir "bundle.txt") -Encoding ascii -NoNewline
"bundle_written=$(Join-Path $OutDir 'bundle.txt') (length $($d.bundle.Length))"
