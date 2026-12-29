<#
.SYNOPSIS
  Publish a signed agent update through the server API (POST /api/v1/agent-updates).

.DESCRIPTION
  The server hashes the upload (SHA-256), signs it with its Ed25519 update key
  and stores it in <data_dir>\updates; agents verify both against the key they
  pinned at enrollment. The API token (permission updates:manage) is read from
  $env:ILIOS_API_TOKEN only. Exits 0 only if the server's SHA-256 equals the local one.

.EXAMPLE
  $env:ILIOS_API_TOKEN = "ilios_pat_..."
  pwsh scripts/ops/publish-agent-update.ps1 -Server https://ilios.example.org:8443 -CaFile ca.pem `
      -File dist\windows-x86_64\ilios-agent.exe -Version 0.1.1 -Os windows -Arch x86_64 -Package binary
#>
param(
    [Parameter(Mandatory)] [string] $Server,
    [Parameter(Mandatory)] [string] $CaFile,
    [Parameter(Mandatory)] [string] $File,
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [ValidateSet("windows", "linux")] [string] $Os,
    [Parameter(Mandatory)] [ValidateSet("x86_64", "aarch64")] [string] $Arch,
    [Parameter(Mandatory)] [ValidateSet("binary", "deb", "rpm", "msi")] [string] $Package,
    [string] $Notes = ""
)
$ErrorActionPreference = "Stop"
if (-not $env:ILIOS_API_TOKEN) { throw "set `$env:ILIOS_API_TOKEN (API token whose scopes name updates:manage)" }
$File = (Resolve-Path $File).Path
$CaFile = (Resolve-Path $CaFile).Path
$local = (Get-FileHash -Algorithm SHA256 $File).Hash.ToLower()

# curl.exe (Windows 10+). The header goes through a file so the token is not on the command line.
$hdr = New-TemporaryFile
$resp = New-TemporaryFile
try {
    [System.IO.File]::WriteAllText($hdr, "Authorization: Bearer $($env:ILIOS_API_TOKEN)`n")
    # --ssl-no-revoke: the internal CA publishes no CRL/OCSP; chain + name checks still apply.
    $code = & curl.exe -sS --ssl-no-revoke --cacert $CaFile -H "@$hdr" -o $resp -w "%{http_code}" `
        --form-string "version=$Version" --form-string "os=$Os" --form-string "arch=$Arch" `
        --form-string "package=$Package" --form-string "release_notes=$Notes" `
        -F "file=@$File;type=application/octet-stream" "$($Server.TrimEnd('/'))/api/v1/agent-updates"
    $body = Get-Content $resp -Raw
    if ($code -notin "200", "201") { throw "server answered ${code}: $body" }
    $json = $body | ConvertFrom-Json
    $rec = if ($null -ne $json.PSObject.Properties["data"]) { $json.data } else { $json }
    Write-Host "published: $body"
    if ($rec.sha256 -ne $local) { throw "SHA-256 mismatch: local $local, server $($rec.sha256)" }
    Write-Host "OK: server stored and signed $File (sha256 $local)"
} finally {
    Remove-Item -Force $hdr, $resp -ErrorAction SilentlyContinue
}
