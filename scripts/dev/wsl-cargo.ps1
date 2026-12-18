# Run cargo for the Linux target inside the WSL "Ubuntu" distro.
#
#   pwsh scripts/dev/wsl-cargo.ps1 check -p ilios-platform-linux
#   pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-core
#
# The Linux build uses its own target directory on the WSL ext4 filesystem
# (/root/ilios-target) so it never fights with the Windows build in ./target.
$CargoArgs = $args

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$drive = $repo.Substring(0, 1).ToLower()
$wslPath = "/mnt/$drive" + ($repo.Substring(2) -replace '\\', '/')
$quoted = ($CargoArgs | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" }) -join ' '
$cmd = "cd '$wslPath' && CARGO_TARGET_DIR=/root/ilios-target CARGO_TERM_COLOR=never /root/.cargo/bin/cargo $quoted"
wsl -d Ubuntu -- bash -lc $cmd
exit $LASTEXITCODE
