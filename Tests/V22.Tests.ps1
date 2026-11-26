# ThemisRules 2.2: rules of a shipped baseline up to a hardening level.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1') -Force
    $script:path = (Get-ThemisBaseline -Name Windows-Workstation).Path
    $script:policy = Get-Content -LiteralPath $script:path -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:allRules = @($script:policy.PSObject.Properties | Where-Object Name -Like '*Rules' | ForEach-Object { $_.Value })
}

Describe 'Get-ThemisBaseline -MacroLevel' {
    It 'returns the rules up to the level, with the rules that have no level' {
        $expected = @($script:allRules | Where-Object { -not $_.MacroLevel -or $_.MacroLevel -eq 'L1' }).Count
        $rules = @(Get-ThemisBaseline -Name Windows-Workstation -MacroLevel L1)
        $rules.Count | Should -Be $expected
        @($rules | Where-Object { $_.MacroLevel -and $_.MacroLevel -ne 'L1' }).Count | Should -Be 0
    }

    It 'includes the lower levels when a higher one is asked, and everything at L3' {
        $expectedL2 = @($script:allRules | Where-Object { -not $_.MacroLevel -or $_.MacroLevel -in 'L1', 'L2' }).Count
        @(Get-ThemisBaseline -Name Windows-Workstation -MacroLevel L2).Count | Should -Be $expectedL2
        @(Get-ThemisBaseline -Name Windows-Workstation -MacroLevel L3).Count | Should -Be $script:allRules.Count
    }

    It 'gives the baseline, section, type, ID and the whole rule' {
        $one = Get-ThemisBaseline -Name Windows-Workstation -MacroLevel L1 | Where-Object ID -EQ 'WIN-UAC-001'
        $one.Baseline | Should -Be 'Windows-Workstation'
        $one.Section | Should -Be 'RegistryRules'
        $one.Type | Should -Be 'Registry'
        $one.Rule.ValueName | Should -Be 'EnableLUA'
    }

    It 'keeps the summary when no level is given' {
        $summary = Get-ThemisBaseline -Name Windows-Workstation
        $summary.Name | Should -Be 'Windows-Workstation'
        $summary.Rules | Should -Be $script:allRules.Count
        $summary.PSObject.Properties.Name | Should -Contain 'L1'
    }

    It 'refuses a level that is not L1 to L5' {
        { Get-ThemisBaseline -Name Windows-Workstation -MacroLevel L9 } | Should -Throw
    }
}
