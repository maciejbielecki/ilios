# Rebuild the example plugin and refresh the test fixture used by
# crates/ilios-plugin/tests.
#
#   pwsh crates/ilios-plugin/guest/build.ps1
#
# Requires the wasm32-unknown-unknown target (rustup target add wasm32-unknown-unknown).
$ErrorActionPreference = 'Stop'
$guest = $PSScriptRoot
$fixture = Join-Path $guest '..\tests\fixtures\exec_from_dir'

Push-Location $guest
try {
    cargo build --release --target wasm32-unknown-unknown
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally {
    Pop-Location
}

New-Item -ItemType Directory -Force $fixture | Out-Null
Copy-Item (Join-Path $guest 'target\wasm32-unknown-unknown\release\ilios_example_exec_from_dir.wasm') (Join-Path $fixture 'exec_from_dir.wasm') -Force
Copy-Item (Join-Path $guest 'manifest.json') (Join-Path $fixture 'manifest.json') -Force
Copy-Item (Join-Path $guest 'README.md') (Join-Path $fixture 'README.md') -Force
Get-ChildItem $fixture | Format-Table Name, Length
