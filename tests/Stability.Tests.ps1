# The rules of the shipped baseline are a contract: other tools refer to them by ID and rely on their values.
# tests/Data/baseline-rules.json holds, for every rule, its MacroLevel and its technical content (everything but
# name, description, caution and sources). A test fails when a rule disappears, changes its level or changes any
# value, so such a change is made on purpose: update the snapshot in the same commit, and add a line under Changed
# in the CHANGELOG saying what changed and why. New rules are allowed without touching the snapshot.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
    $script:module = Get-Module ThemisRules
    $path = (Get-ThemisBaseline -Name Windows-Workstation).Path
    $policy = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $descriptive = 'Name', 'Description', 'Caution', 'References'
    $script:current = @{}
    $script:ruleCount = 0
    $script:withoutSource = @()
    foreach ($section in $policy.PSObject.Properties) {
        if ($section.Name -eq 'Meta') { continue }
        foreach ($rule in @($section.Value)) {
            $script:ruleCount++
            $technical = [pscustomobject]@{}
            foreach ($p in $rule.PSObject.Properties) {
                if ($p.Name -notin $descriptive) { $technical | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }
            }
            $canon = & $script:module { param($v) ConvertTo-ThemisCanonicalText $v } $technical
            $script:current["$($rule.ID)"] = [pscustomobject]@{ MacroLevel = "$($rule.MacroLevel)"; Rule = $canon }
            if (-not @($rule.References | Where-Object { $_ }).Count) { $script:withoutSource += "$($rule.ID)" }
        }
    }
    $snapshot = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Data/baseline-rules.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:known = @{}
    foreach ($entry in $snapshot.Rules.PSObject.Properties) { $script:known[$entry.Name] = $entry.Value }
}

Describe 'Windows workstation baseline: stable rules' -Tag 'CrossPlatform' {
    It 'has no duplicate IDs' {
        $script:current.Count | Should -Be $script:ruleCount
    }

    It 'keeps every rule of the snapshot' {
        @($script:known.Keys | Where-Object { -not $script:current.ContainsKey($_) }) | Should -BeNullOrEmpty
    }

    It 'keeps the MacroLevel of every rule of the snapshot' {
        $changed = @($script:known.Keys | Where-Object { $script:current.ContainsKey($_) -and $script:current[$_].MacroLevel -cne $script:known[$_].MacroLevel } |
                ForEach-Object { "$_ $($script:known[$_].MacroLevel) -> $($script:current[$_].MacroLevel)" })
        $changed | Should -BeNullOrEmpty
    }

    It 'keeps the values of every rule of the snapshot' {
        $changed = @($script:known.Keys | Where-Object { $script:current.ContainsKey($_) -and $script:current[$_].Rule -cne $script:known[$_].Rule })
        $changed | Should -BeNullOrEmpty
    }

    It 'names the source of every rule' {
        $script:withoutSource | Should -BeNullOrEmpty
    }
}
