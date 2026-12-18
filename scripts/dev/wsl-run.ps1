# Run an arbitrary shell command inside the WSL "Ubuntu" distro from the repo root.
#
#   pwsh scripts/dev/wsl-run.ps1 "systemctl status postgresql --no-pager"
#
# The command is passed through a temp script file to avoid quoting problems.
param([Parameter(Mandatory = $true, Position = 0)][string]$Command)

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$drive = $repo.Substring(0, 1).ToLower()
$wslRepo = "/mnt/$drive" + ($repo.Substring(2) -replace '\\', '/')
$tmp = Join-Path $env:TEMP ("ilios-wsl-" + [guid]::NewGuid().ToString('N') + ".sh")
$body = "#!/bin/bash`nexport PATH=`"/root/.cargo/bin:`$PATH`"`nexport CARGO_TARGET_DIR=/root/ilios-target`ncd '$wslRepo'`n$Command`n"
[System.IO.File]::WriteAllText($tmp, ($body -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding $false))
$tdrive = $tmp.Substring(0, 1).ToLower()
$wslTmp = "/mnt/$tdrive" + ($tmp.Substring(2) -replace '\\', '/')
wsl -d Ubuntu -- bash $wslTmp
$code = $LASTEXITCODE
Remove-Item $tmp -ErrorAction SilentlyContinue
exit $code
