# The shipped Windows workstation baseline: levels, the WIN-NET-007 policy key, and version 2.0 rules.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
    $script:path = (Get-ThemisBaseline -Name Windows-Workstation).Path
    $script:policy = Get-Content -LiteralPath $script:path -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:allRules = @($script:policy.PSObject.Properties | Where-Object Name -Like '*Rules' | ForEach-Object { $_.Value })
}

Describe 'Workstation baseline 2.0' -Tag 'Windows' {
    It 'passes Test-ThemisPolicy, and its new rules have a description' {
        $path = (Get-ThemisBaseline -Name Windows-Workstation).Path
        @(Test-ThemisPolicy -Path $path).Count | Should -Be 0
        $policy = Get-Content $path -Raw | ConvertFrom-Json
        $all = @($policy.RegistryRules) + @($policy.CheckRules)
        foreach ($id in 'WIN-PRT-001', 'WIN-KRB-001', 'WIN-CRED-010', 'WIN-CRED-012', 'WIN-SYS-003', 'WIN-DEF-010') {
            ($all | Where-Object ID -EQ $id).Description | Should -Not -BeNullOrEmpty -Because $id
        }
        @($policy.RegistryRules | Where-Object Severity -EQ 'Critical').Count | Should -BeGreaterThan 0
    }
}

Describe 'Get-ThemisBaseline -MacroLevel' -Tag 'Windows' {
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

Describe 'WIN-NET-007 reads the policy that Microsoft documents' -Tag 'Windows' {
    It 'checks EnableAuthRateLimiter in the Lanman Server policy key, with 1 as the default' {
        $rule = @($script:policy.RegistryRules) | Where-Object ID -EQ 'WIN-NET-007'
        $rule.Path | Should -Be 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer'
        $rule.ValueName | Should -Be 'EnableAuthRateLimiter'
        $rule.Default | Should -Be 1
    }

    It 'takes a missing policy key as the Windows default, and a policy that disables the limiter as non-compliant' -Skip:(-not $IsWindows) {
        $path = 'TestRegistry:\ThemisNetRateLimiter'
        Remove-Item -Path $path -Recurse -ErrorAction SilentlyContinue
        $rule = @{ ID = 'WIN-NET-007'; Name = 'Rate limiter'; Path = $path; ValueName = 'EnableAuthRateLimiter'; Value = 1; Type = 'DWord'; Default = 1 }
        (Invoke-ThemisRule -Type Registry -Rule $rule).Status | Should -Be 'Compliant'

        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'EnableAuthRateLimiter' -Value 0 -PropertyType DWord | Out-Null
        (Invoke-ThemisRule -Type Registry -Rule $rule).Status | Should -Be 'Non-Compliant'
        Remove-Item -Path $path -Recurse -ErrorAction SilentlyContinue
    }
}
