function Get-ThemisBaseline {
    <#
    .SYNOPSIS
        Lists the baselines shipped with ThemisRules.

    .DESCRIPTION
        Returns one object per baseline in the module's Baselines folder, with its Name (to use
        with Invoke-ThemisPolicy -Baseline), Title, Version, Description, AppliesTo, Path and the
        number of rules per hardening level. A baseline is a normal policy file: copy it and
        edit the copy to adapt it.

    .PARAMETER Name
        Return only the baseline with this name. Wildcards are allowed.

    .PARAMETER MacroLevel
        Return the rules of the baseline instead of the summary: every rule whose level is L1 up to this one,
        the same selection as Invoke-ThemisPolicy -MacroLevel (rules without a level are always included).
        Each object has Baseline, Section, Type, ID, Name, MacroLevel, Severity and Rule, the whole rule as
        it is in the file. For exactly one level, filter the result with Where-Object.

    .EXAMPLE
        Get-ThemisBaseline | Format-Table Name, Version, Rules, L1, L2, L3

        Lists the baselines and how many rules each level has.

    .EXAMPLE
        Copy-Item (Get-ThemisBaseline -Name Windows-Workstation).Path .\my-baseline.json

        Copies a baseline to adapt it.

    .EXAMPLE
        Get-ThemisBaseline -Name Windows-Workstation -MacroLevel L1 | Format-Table Section, ID, Name

        Lists the rules of the workstation baseline up to level L1.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [SupportsWildcards()]
        [string]$Name = '*',

        [ValidatePattern('^L[1-5]$')]
        [string]$MacroLevel
    )

    $folder = Join-Path (Split-Path $PSScriptRoot -Parent) 'Baselines'
    foreach ($file in Get-ChildItem -Path $folder -Filter '*.json' -File | Where-Object BaseName -Like $Name | Sort-Object BaseName) {
        $policy = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($PSBoundParameters.ContainsKey('MacroLevel')) {
            $limit = [int]$MacroLevel.Substring(1)
            foreach ($section in @($policy.PSObject.Properties | Where-Object Name -Like '*Rules')) {
                foreach ($rule in @($section.Value)) {
                    # Same rule as Invoke-ThemisPolicy: no level means always, a level that is not L1-L5 is skipped.
                    $level = 0
                    if ($rule.MacroLevel -match '^L([1-5])$') { $level = [int]$Matches[1] }
                    elseif ($rule.MacroLevel) { continue }
                    if ($level -le $limit) {
                        [PSCustomObject]@{
                            Baseline   = $file.BaseName
                            Section    = $section.Name
                            Type       = $section.Name -replace 'Rules$', ''
                            ID         = $rule.ID
                            Name       = $rule.Name
                            MacroLevel = $rule.MacroLevel
                            Severity   = $rule.Severity
                            Rule       = $rule
                        }
                    }
                }
            }
            continue
        }
        $rules = @($policy.PSObject.Properties | Where-Object Name -Like '*Rules' | ForEach-Object { $_.Value })
        $levels = @{}
        foreach ($level in 'L1', 'L2', 'L3', 'L4', 'L5') { $levels[$level] = @($rules | Where-Object MacroLevel -EQ $level).Count }

        [PSCustomObject]@{
            Name        = $file.BaseName
            Title       = $policy.Meta.Name
            Version     = $policy.Meta.Version
            Description = $policy.Meta.Description
            AppliesTo   = $policy.Meta.AppliesTo
            Rules       = $rules.Count
            L1          = $levels.L1
            L2          = $levels.L2
            L3          = $levels.L3
            Path        = $file.FullName
        }
    }
}
