# Shared helpers for the ILIOS Windows operations scripts (backup.ps1, restore.ps1,
# upgrade-server.ps1). Not meant to be used directly.

Set-StrictMode -Version Latest

function Get-IliosTomlValue {
    <# Minimal reader for the flat `key = "value"` lines ILIOS configs use. #>
    param([string] $Path, [string] $Section, [string] $Key)
    if (-not (Test-Path $Path)) { return $null }
    $sec = ""
    foreach ($line in Get-Content $Path) {
        if ($line -match '^\s*\[([^\]]+)\]') { $sec = $Matches[1].Trim(); continue }
        if ($sec -eq $Section -and $line -match "^\s*$([regex]::Escape($Key))\s*=\s*(.+?)\s*(#.*)?$") {
            $v = $Matches[1].Trim()
            if ($v -match '^"(.*)"$' -or $v -match "^'(.*)'$") { $v = $Matches[1] }
            return ($v -replace '\\\\', '\')
        }
    }
    return $null
}

function Resolve-IliosServerPaths {
    <# Database URL and data dir with the same precedence as the server: explicit > env > config > default. #>
    param([string] $Config, [string] $DbUrl, [string] $DataDir)
    if (-not $DbUrl) { $DbUrl = $env:ILIOS_DATABASE__URL }
    if (-not $DbUrl) { $DbUrl = Get-IliosTomlValue $Config "database" "url" }
    if (-not $DataDir) { $DataDir = $env:ILIOS_SERVER__DATA_DIR }
    if (-not $DataDir) { $DataDir = Get-IliosTomlValue $Config "server" "data_dir" }
    if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData "ILIOS\server\data" }
    [pscustomobject]@{ DbUrl = $DbUrl; DataDir = $DataDir }
}

function Split-IliosDbUrl {
    <# The URL without its password, and the password. Command lines are readable by other users. #>
    param([Parameter(Mandatory)] [string] $DbUrl)
    $pw = $null
    if ($DbUrl -match '^(?<scheme>[a-z]+://)(?<auth>[^/?]*)(?<tail>.*)$') {
        $scheme = $Matches.scheme; $auth = $Matches.auth; $tail = $Matches.tail
        if ($auth -match '^(?<user>[^:]*):(?<pw>.*)@(?<host>[^@]*)$') { $pw = $Matches.pw; $auth = "$($Matches.user)@$($Matches.host)" }
        if ($tail -match '[?&]password=(?<pw>[^&]*)') {
            $pw = $Matches.pw
            $tail = $tail -replace '([?&])password=[^&]*&', '$1' -replace '[?&]password=[^&]*$', ''
        }
        $DbUrl = "$scheme$auth$tail"
    }
    [pscustomobject]@{ Url = $DbUrl; Password = if ($pw) { [uri]::UnescapeDataString($pw) } else { $null } }
}

function Get-IliosPgTool {
    <#
      Decide how PostgreSQL client tools are run.
        -Docker <container>  : inside a container (URL is resolved inside the container)
        -WslDistro <name>    : inside a WSL distro (URL is resolved inside WSL)
        -PgBin <dir>         : native pg_dump.exe / pg_restore.exe / psql.exe in <dir>
        (none)               : PATH, then %ProgramFiles%\PostgreSQL\<newest>\bin
    #>
    param([string] $PgBin, [string] $WslDistro, [string] $Docker)
    if ($Docker) { return [pscustomobject]@{ Mode = "docker"; Target = $Docker } }
    if ($WslDistro) { return [pscustomobject]@{ Mode = "wsl"; Target = $WslDistro } }
    if ($PgBin) {
        if (-not (Test-Path (Join-Path $PgBin "pg_dump.exe"))) { throw "pg_dump.exe not found in $PgBin" }
        return [pscustomobject]@{ Mode = "native"; Target = (Resolve-Path $PgBin).Path }
    }
    $cmd = Get-Command pg_dump.exe -ErrorAction SilentlyContinue
    if ($cmd) { return [pscustomobject]@{ Mode = "native"; Target = (Split-Path $cmd.Source) } }
    $cand = Get-ChildItem (Join-Path $env:ProgramFiles "PostgreSQL\*\bin\pg_dump.exe") -ErrorAction SilentlyContinue |
        Sort-Object { [int](($_.FullName -split '\\')[-3] -replace '\D', '') } -Descending | Select-Object -First 1
    if ($cand) { return [pscustomobject]@{ Mode = "native"; Target = $cand.DirectoryName } }
    throw ("PostgreSQL client tools (pg_dump/pg_restore/psql) not found. Install them (e.g. the PostgreSQL " +
        "Windows installer, 'Command Line Tools' only) or use -PgBin <dir>, -PgWslDistro <distro> or -PgDocker <container>.")
}

function ConvertTo-IliosWslPath([string] $Distro, [string] $WinPath) {
    $p = (& wsl.exe -d $Distro -- wslpath -a ($WinPath -replace '\\', '/')) | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or -not $p) { throw "wslpath failed for $WinPath" }
    return $p.Trim()
}

function Invoke-IliosPg {
    <#
      Run a PostgreSQL client tool. -InFile / -OutFile are Windows paths that are
      mapped into WSL or copied in/out of the container. Returns stdout lines.
      -Password goes to the tool in the environment variable PGPASSWORD.
    #>
    param(
        [Parameter(Mandatory)] $Tool,
        [Parameter(Mandatory)] [ValidateSet("pg_dump", "pg_restore", "psql")] [string] $Program,
        [string[]] $Arguments = @(),
        [string] $OutFile,
        [string] $InFile,
        [string] $Password
    )
    $a = @($Arguments)
    $oldPw = $env:PGPASSWORD; $oldWslEnv = $env:WSLENV
    if ($Password) {
        $env:PGPASSWORD = $Password
        $env:WSLENV = (@($oldWslEnv, "PGPASSWORD/u") | Where-Object { $_ }) -join ":"
    }
    try {
    switch ($Tool.Mode) {
        "native" {
            if ($OutFile) { $a += "--file=$OutFile" }
            if ($InFile) { $a += $InFile }
            $out = & (Join-Path $Tool.Target "$Program.exe") @a
        }
        "wsl" {
            if ($OutFile) {
                New-Item -ItemType File -Force $OutFile | Out-Null
                $a += "--file=$(ConvertTo-IliosWslPath $Tool.Target $OutFile)"
            }
            if ($InFile) { $a += (ConvertTo-IliosWslPath $Tool.Target $InFile) }
            $out = & wsl.exe -d $Tool.Target -- $Program @a
        }
        "docker" {
            $tmp = "/tmp/ilios-ops-$([guid]::NewGuid().ToString('N'))"
            if ($InFile) {
                & docker cp $InFile "$($Tool.Target):$tmp" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "docker cp into $($Tool.Target) failed" }
                $a += $tmp
            }
            if ($OutFile) { $a += "--file=$tmp" }
            $out = & docker exec -e PGPASSWORD $Tool.Target $Program @a
            $code = $LASTEXITCODE
            if ($OutFile -and $code -eq 0) {
                & docker cp "$($Tool.Target):$tmp" $OutFile | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "docker cp out of $($Tool.Target) failed" }
            }
            & docker exec $Tool.Target rm -f $tmp | Out-Null
            $global:LASTEXITCODE = $code
        }
    }
    } finally {
        $env:PGPASSWORD = $oldPw; $env:WSLENV = $oldWslEnv
    }
    if ($LASTEXITCODE -ne 0) { throw "$Program failed (exit $LASTEXITCODE)" }
    return $out
}

function Write-IliosSha256Sums([string] $Root) {
    $root = (Resolve-Path $Root).Path
    $lines = Get-ChildItem -Recurse -File $root | Where-Object { $_.Name -ne "SHA256SUMS" } |
        ForEach-Object { $_.FullName.Substring($root.Length + 1) -replace '\\', '/' } |
        Sort-Object -CaseSensitive |
        ForEach-Object { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 (Join-Path $root $_)).Hash.ToLower(), $_ }
    [System.IO.File]::WriteAllText((Join-Path $root "SHA256SUMS"), (($lines -join "`n") + "`n"))
}

function Test-IliosSha256Sums([string] $Root) {
    $root = (Resolve-Path $Root).Path
    $bad = @()
    $n = 0
    foreach ($line in Get-Content (Join-Path $root "SHA256SUMS")) {
        if (-not $line.Trim()) { continue }
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw "malformed SHA256SUMS line: $line" }
        $h = $Matches[1]; $rel = $Matches[2]; $n++
        $p = Join-Path $root ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $p)) { $bad += "$rel (missing)"; continue }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() -ne $h) { $bad += $rel }
    }
    if ($bad) { throw "checksum mismatch: $($bad -join ', ')" }
    return $n
}

function Set-IliosPrivateAcl {
    <# Protected DACL: SYSTEM + Administrators full control, plus optional extra accounts. #>
    param([string] $Path, [string[]] $ExtraAccounts = @(), [switch] $Container)
    $inh = if ($Container) { "(OI)(CI)" } else { "" }
    $a = @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:$($inh)F", "/grant:r", "*S-1-5-32-544:$($inh)F")
    foreach ($acc in $ExtraAccounts) { $a += @("/grant:r", "$($acc):$($inh)F") }
    $null = & "$env:SystemRoot\System32\icacls.exe" @a
    if ($LASTEXITCODE -ne 0) { throw "icacls $Path failed ($LASTEXITCODE)" }
    if ($Container) {
        # Children written before get the inherited DACL (removes explicit/protected ACEs).
        $null = & "$env:SystemRoot\System32\icacls.exe" (Join-Path $Path "*") /reset /T /C /Q
    }
}

function Test-IliosElevated {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Export-ModuleMember -Function Get-IliosTomlValue, Resolve-IliosServerPaths, Split-IliosDbUrl, Get-IliosPgTool, Invoke-IliosPg,
    Write-IliosSha256Sums, Test-IliosSha256Sums, Set-IliosPrivateAcl, Test-IliosElevated, ConvertTo-IliosWslPath
