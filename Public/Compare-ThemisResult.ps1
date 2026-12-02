function Compare-ThemisResult {
    <#
    .SYNOPSIS
        Compares two runs of the same policy and returns the rules whose compliance changed.

    .DESCRIPTION
        Pass the results of an earlier run (for example the Enforce run, or an audit saved as JSON) and those of
        a later audit. Each rule whose IsCompliant differs is returned with ID, Type, Name, Change ('Drifted' when
        it was compliant and no longer is, 'Fixed' when it was not and now is), Before and After (the status in
        each run) and Reason (from the later run). Rules that are only in one of the runs are reported with Change
        'Added' or 'Removed'. Use it to see what someone or something changed after you applied a policy.

    .PARAMETER Reference
        Results of the earlier run.

    .PARAMETER Difference
        Results of the later run.

    .EXAMPLE
        $applied = Invoke-ThemisPolicy -PolicyPath .\baseline.json -Mode Enforce
        Compare-ThemisResult -Reference $applied -Difference (Invoke-ThemisPolicy -PolicyPath .\baseline.json) |
            Where-Object Change -eq 'Drifted'

        Lists the rules that were applied and have since been changed back.
    .PARAMETER Path
        Writes the changes to this file as an HTML page instead of returning them. The values are encoded.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject], [object[]], [System.IO.FileInfo])]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Reference,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Difference,

        [string]$Path
    )

    $changes = [System.Collections.Generic.List[object]]::new()
    $before = @{}
    foreach ($r in @($Reference | Where-Object { $_ })) { $before["$($r.ID)"] = $r }
    $seen = @{}
    foreach ($r in @($Difference | Where-Object { $_ })) {
        $id = "$($r.ID)"
        $seen[$id] = $true
        $old = $before[$id]
        $change = $null
        if (-not $old) { $change = 'Added' }
        elseif ([bool]$old.IsCompliant -and -not [bool]$r.IsCompliant) { $change = 'Drifted' }
        elseif (-not [bool]$old.IsCompliant -and [bool]$r.IsCompliant) { $change = 'Fixed' }
        if ($change) {
            $changes.Add([pscustomobject]@{ ID = $id; Type = $r.Type; Name = $r.Name; Change = $change; Before = $(if ($old) { $old.Status }); After = $r.Status; Reason = $r.Reason })
        }
    }
    foreach ($id in $before.Keys | Sort-Object) {
        if ($seen.ContainsKey($id)) { continue }
        $old = $before[$id]
        $changes.Add([pscustomobject]@{ ID = $id; Type = $old.Type; Name = $old.Name; Change = 'Removed'; Before = $old.Status; After = $null; Reason = '' })
    }
    if (-not $Path) { return @($changes) }
    Set-Content -LiteralPath $Path -Value (ConvertTo-ThemisComparisonHtml -Changes @($changes)) -Encoding UTF8
    Get-Item -LiteralPath $Path
}

function ConvertTo-ThemisComparisonHtml {
    <#
    .SYNOPSIS
        The HTML page of the changes between two runs. Every value is encoded.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][object[]]$Changes)

    $encode = { param($value) [System.Net.WebUtility]::HtmlEncode("$value") }
    $count = @{}
    foreach ($c in $Changes) { $count[$c.Change] = 1 + [int]$count[$c.Change] }
    $summary = (@('Drifted', 'Fixed', 'Added', 'Removed') | ForEach-Object { "$([int]$count[$_]) $_" }) -join ', '
    $rows = foreach ($c in $Changes) {
        $class = switch ($c.Change) { 'Drifted' { 'drifted' } 'Fixed' { 'fixed' } default { '' } }
        "<tr class='$class'><td>$(& $encode $c.ID)</td><td>$(& $encode $c.Name)</td><td>$(& $encode $c.Change)</td><td>$(& $encode $c.Before)</td><td>$(& $encode $c.After)</td><td>$(& $encode $c.Reason)</td></tr>"
    }
    return @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ThemisRules comparison</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:6px;text-align:left}tr.drifted td{color:#cf222e}tr.fixed td{color:#1a7f37}</style>
</head><body>
<h1>ThemisRules comparison</h1>
<p>$summary</p>
<table><thead><tr><th>ID</th><th>Name</th><th>Change</th><th>Before</th><th>After</th><th>Reason</th></tr></thead>
<tbody>
$($rows -join "`n")
</tbody></table></body></html>
"@
}
