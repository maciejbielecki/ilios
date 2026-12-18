# Authenticated GET/POST/PATCH/DELETE against an ILIOS server bootstrapped with bootstrap.ps1.
# Usage: pwsh scripts/e2e/api.ps1 -BaseUrl https://localhost:9443 -Dir data/e2e/win/client GET "/agents"
#        pwsh scripts/e2e/api.ps1 -BaseUrl ... -Dir ... POST "/systems" '{"name":"x"}'
param(
    [Parameter(Mandatory)] [string] $BaseUrl,
    [Parameter(Mandatory)] [string] $Dir,
    [Parameter(Mandatory, Position = 0)] [string] $Method,
    [Parameter(Mandatory, Position = 1)] [string] $Path,
    [Parameter(Position = 2)] [string] $Body
)
$Dir = (Resolve-Path $Dir).Path
$a = @("-sS", "--ssl-no-revoke", "--cacert", (Join-Path $Dir "ca.pem"), "-X", $Method,
    "-b", (Join-Path $Dir "cookies.txt"), "-c", (Join-Path $Dir "cookies.txt"),
    "-H", "X-CSRF-Token: $(Get-Content (Join-Path $Dir 'csrf.txt') -Raw)", "-w", "`nHTTP %{http_code}`n")
if ($Body) {
    $tmp = New-TemporaryFile
    $Body | Set-Content $tmp -Encoding utf8NoBOM -NoNewline
    $a += @("-H", "Content-Type: application/json", "--data-binary", "@$tmp")
}
& curl.exe @a "$BaseUrl/api/v1$Path"
if ($Body) { Remove-Item $tmp -Force }
