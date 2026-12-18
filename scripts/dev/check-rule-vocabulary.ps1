# Cross-checks the built-in detection rules against the collectors:
# every `action` (and `tags` value) a rule's `detect` section matches on must appear as a
# string literal somewhere in a collector/agent crate, otherwise the rule can never fire on
# real telemetry. Heuristic (string-literal search), so a hit is necessary, not sufficient.
#   pwsh scripts/dev/check-rule-vocabulary.ps1
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$emitters = 'ilios-collectors', 'ilios-platform-linux', 'ilios-platform-windows', 'ilios-agent'
$lits = @{}
foreach ($c in $emitters) {
    Get-ChildItem "$repo\crates\$c\src" -Recurse -Filter *.rs | ForEach-Object {
        $crate = $c
        foreach ($m in [regex]::Matches((Get-Content $_.FullName -Raw), '"([a-z][a-z0-9]*(?:[_.][a-z0-9]+)*)"')) {
            $v = $m.Groups[1].Value
            if (-not $lits.ContainsKey($v)) { $lits[$v] = [System.Collections.Generic.HashSet[string]]::new() }
            [void]$lits[$v].Add($crate)
        }
    }
}
$rows = @()
foreach ($f in Get-ChildItem "$repo\crates\ilios-detect\rules\builtin" -Recurse -File -Include *.yml, *.yaml) {
    $text = Get-Content $f.FullName -Raw
    $start = $text.IndexOf("`ndetect:")
    if ($start -lt 0) { continue }
    $end = $text.IndexOf("`ntests:", $start)
    $detect = if ($end -gt 0) { $text.Substring($start, $end - $start) } else { $text.Substring($start) }
    foreach ($key in 'action', 'tags') {
        foreach ($m in [regex]::Matches($detect, "(?m)^\s*(?:-\s*)?$key\s*:\s*(.+)$")) {
            $raw = $m.Groups[1].Value.Trim()
            $vals = if ($raw.StartsWith('[')) { $raw.Trim('[', ']') -split ',' } else { @($raw) }
            foreach ($v in $vals) {
                $v = $v.Trim().Trim('"', "'")
                if ($v -notmatch '^[a-z][a-z0-9_.]*$') { continue }
                $rows += [pscustomobject]@{ rule = $f.BaseName; key = $key; value = $v; emitted_by = if ($lits.ContainsKey($v)) { ($lits[$v] | Sort-Object) -join ',' } else { '' } }
            }
        }
        # block lists:  action:\n  - a\n  - b
        foreach ($m in [regex]::Matches($detect, "(?m)^(\s*)(?:-\s*)?$key\s*:\s*\r?\n((?:\1\s+-\s*.+\r?\n?)+)")) {
            foreach ($line in ($m.Groups[2].Value -split "`n")) {
                $v = ($line -replace '^\s*-\s*', '').Trim().Trim('"', "'")
                if ($v -notmatch '^[a-z][a-z0-9_.]*$') { continue }
                $rows += [pscustomobject]@{ rule = $f.BaseName; key = $key; value = $v; emitted_by = if ($lits.ContainsKey($v)) { ($lits[$v] | Sort-Object) -join ',' } else { '' } }
            }
        }
    }
}
$rows = $rows | Sort-Object rule, key, value -Unique
"rules scanned: $(($rows | Select-Object -ExpandProperty rule -Unique).Count); distinct (rule,key,value) references: $($rows.Count)"
"--- references no collector crate contains as a literal ---"
$rows | Where-Object { -not $_.emitted_by } | Format-Table -AutoSize | Out-String -Width 200
"--- actions and who can emit them ---"
$rows | Where-Object key -eq 'action' | Group-Object value | ForEach-Object { [pscustomobject]@{ action = $_.Name; rules = $_.Count; emitted_by = $_.Group[0].emitted_by } } | Sort-Object action | Format-Table -AutoSize | Out-String -Width 200
