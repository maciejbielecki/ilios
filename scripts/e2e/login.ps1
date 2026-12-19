# Logs in again as the admin created by bootstrap.ps1 and refreshes cookies.txt and csrf.txt in <Dir>.
# Use it when the session stored by bootstrap.ps1 has expired; it creates nothing on the server.
# Usage: pwsh scripts/e2e/login.ps1 -BaseUrl https://localhost:9443 -Dir data/e2e/win/client
param(
    [Parameter(Mandatory)] [string] $BaseUrl,
    [Parameter(Mandatory)] [string] $Dir
)
$ErrorActionPreference = "Stop"
$Dir = (Resolve-Path $Dir).Path
$admin = Get-Content (Join-Path $Dir "admin.json") -Raw | ConvertFrom-Json
$jar = Join-Path $Dir "cookies.txt"
$tmp = New-TemporaryFile
try {
    @{ username = $admin.username; password = $admin.password } | ConvertTo-Json -Compress | Set-Content $tmp -Encoding utf8NoBOM -NoNewline
    $raw = & curl.exe -sS --ssl-no-revoke --cacert (Join-Path $Dir "ca.pem") -X POST -c $jar `
        -H "Content-Type: application/json" --data-binary "@$tmp" -w "`n%{http_code}" "$BaseUrl/api/v1/auth/login"
} finally {
    Remove-Item $tmp -Force
}
$lines = @($raw -split "`n")
$code = [int]$lines[-1]
if ($code -ne 200) { throw "login failed: HTTP $code" }
$json = ($lines[0..($lines.Count - 2)] -join "`n") | ConvertFrom-Json
$d = if ($null -ne $json.data) { $json.data } else { $json }
$d.csrf_token | Set-Content (Join-Path $Dir "csrf.txt") -Encoding ascii -NoNewline
"login=$code"
