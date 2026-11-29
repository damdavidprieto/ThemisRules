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

Describe 'WIN-NET-007 reads the policy that Microsoft documents' {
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

Describe 'Export-ThemisReport -GroupBy' {
    It 'writes a header row per group, in order, with its count of compliant rules' {
        $results = @(
            [pscustomobject]@{ Policy = 'Test'; ID = 'A1'; Type = 'Registry'; Name = 'a'; MacroLevel = 'L1'; Severity = 'Medium'; Status = 'Compliant'; Reason = 'ok'; IsCompliant = $true; Category = 'Beta' }
            [pscustomobject]@{ Policy = 'Test'; ID = 'A2'; Type = 'Registry'; Name = 'b'; MacroLevel = 'L1'; Severity = 'Medium'; Status = 'Non-Compliant'; Reason = 'no'; IsCompliant = $false; Category = 'Alfa' }
            [pscustomobject]@{ Policy = 'Test'; ID = 'A3'; Type = 'Registry'; Name = 'c'; MacroLevel = 'L1'; Severity = 'Medium'; Status = 'Compliant'; Reason = 'ok'; IsCompliant = $true; Category = 'Alfa' }
        )
        $path = Join-Path $TestDrive 'grouped.html'
        $results | Export-ThemisReport -Path $path -GroupBy Category | Out-Null
        $html = Get-Content -LiteralPath $path -Raw
        $alfa = $html.IndexOf('Alfa: ')
        $beta = $html.IndexOf('Beta: ')
        $alfa | Should -BeGreaterThan -1
        $beta | Should -BeGreaterThan $alfa
        $html | Should -Match 'Alfa: 1 of 2 rules'
        $html | Should -Match 'Beta: 1 of 1 rules'
    }
}

Describe 'AppLocker: Exe enabled without an Appx collection' -Skip:(-not $IsWindows) {
    It 'warns in the reason and changes nothing in audit mode' {
        Mock -ModuleName ThemisRules Get-ThemisAppLockerPolicyXml { '<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled" /></AppLockerPolicy>' }
        $r = Invoke-ThemisRule -Type AppLocker -Rule @{ ID = 'EXE-W'; Name = 'exe'; Collection = 'Exe'; Mode = 'Enabled' } -Mode Audit
        $r.Reason | Should -Match 'no Appx'
    }
}

Describe 'DependsOn on a rule outside the batch' -Skip:(-not $IsWindows) {
    It 'reads the external rule now and uses its state; without its definition the rule is Skipped' {
        $path = 'TestRegistry:\ThemisExternal'
        Remove-Item -Path $path -Recurse -ErrorAction SilentlyContinue
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Gate' -Value 1 -PropertyType DWord | Out-Null
        $dependent = @{ ID = 'DEP'; Name = 'dependent'; Path = $path; ValueName = 'Gate'; Value = 1; Type = 'DWord'; DependsOn = @('EXT') }
        $external = @{ EXT = @{ Type = 'Registry'; Rule = @{ ID = 'EXT'; Name = 'gate'; Path = $path; ValueName = 'Gate'; Value = 1; Type = 'DWord' } } }
        (Invoke-ThemisRule -Type Registry -Rule $dependent -Dependencies $external).Status | Should -Be 'Compliant'
        (Invoke-ThemisRule -Type Registry -Rule $dependent).Status | Should -Be 'Skipped'
        Remove-Item -Path $path -Recurse -ErrorAction SilentlyContinue
    }
}

Describe 'Restore-ThemisBackup -RuleId' -Skip:(-not $IsWindows) {
    It 'restores only the named rules and leaves the others as Enforce set them' {
        Mock -ModuleName ThemisRules Test-ThemisElevated { $false }
        $key = 'TestRegistry:\ThemisRestoreOne'
        Remove-Item -Path $key -Recurse -ErrorAction SilentlyContinue
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -Path $key -Name 'A' -Value 0 -PropertyType DWord | Out-Null
        New-ItemProperty -Path $key -Name 'B' -Value 0 -PropertyType DWord | Out-Null
        $policy = Join-Path $TestDrive 'one.json'
        $content = @{ Meta = @{ Name = 'one'; Version = '1.0.0' }; RegistryRules = @(
            @{ ID = 'R1'; Name = 'a'; Path = $key; ValueName = 'A'; Value = 1; Type = 'DWord' },
            @{ ID = 'R2'; Name = 'b'; Path = $key; ValueName = 'B'; Value = 1; Type = 'DWord' }) }
        $content | ConvertTo-Json -Depth 8 | Set-Content -Path $policy
        $run = Invoke-ThemisPolicy -PolicyPath $policy -Mode Enforce -Confirm:$false -BackupPath (Join-Path $TestDrive 'backups')
        $backup = @($run | Where-Object Backup)[0].Backup
        Restore-ThemisBackup -Path $backup -RuleId 'R1' -Confirm:$false | Out-Null
        (Get-ItemProperty -Path $key).A | Should -Be 0
        (Get-ItemProperty -Path $key).B | Should -Be 1
        Remove-Item -Path $key -Recurse -ErrorAction SilentlyContinue
    }
}

Describe 'DeviceInstall rules (audit only)' -Skip:(-not $IsWindows) {
    It 'counts as covered a device of a fixed class or with an allowed hardware ID, and nothing else' {
        InModuleScope ThemisRules {
            $devices = @(
                [pscustomobject]@{ InstanceId = 'ACPI\SYS'; FriendlyName = 'system'; ClassGuid = '{4d36e97d-e325-11ce-bfc1-08002be10318}'; HardwareID = @() }
                [pscustomobject]@{ InstanceId = 'PCI\1'; FriendlyName = 'nic'; ClassGuid = '{00000000-0000-0000-0000-000000000000}'; HardwareID = @('PCI\VEN_8086&DEV_1') }
                [pscustomobject]@{ InstanceId = 'USB\2'; FriendlyName = 'stick'; ClassGuid = '{00000000-0000-0000-0000-000000000000}'; HardwareID = @('USB\VID_1') }
            )
            $left = @(Get-ThemisUncoveredDevice -Devices $devices -AllowedIds @('PCI\VEN_8086'))
            $left.Count | Should -Be 1
            $left[0].InstanceId | Should -Be 'USB\2'
        }
    }

    It 'reports Non-Compliant in audit, and Manual in Enforce, when a present device is not covered' {
        Mock -ModuleName ThemisRules Get-ThemisDeviceInstallState { @{ AllowDeviceIDsOn = 1; DenyUnspecified = 1; AllowedIds = @('PCI\VEN_8086') } }
        Mock -ModuleName ThemisRules Get-ThemisPresentDevice { @([pscustomobject]@{ InstanceId = 'USB\2'; FriendlyName = 'stick'; ClassGuid = '{00000000-0000-0000-0000-000000000000}'; HardwareID = @('USB\VID_1') }) }
        $rule = @{ ID = 'DEV-1'; Name = 'devices'; AllowDeviceIds = @('PCI\VEN_8086') }
        $audit = Invoke-ThemisRule -Type DeviceInstall -Rule $rule -Mode Audit
        $audit.Status | Should -Be 'Non-Compliant'
        $audit.Reason | Should -Match 'stick'
        (Invoke-ThemisRule -Type DeviceInstall -Rule $rule -Mode Enforce).Status | Should -Be 'Manual'
    }
}

Describe 'BitLocker shell value: unknown is not off' {
    It 'maps on and off values, and treats any other value as unknown' {
        InModuleScope ThemisRules {
            ConvertTo-ThemisBitLockerShellState -Value 1 | Should -BeTrue
            ConvertTo-ThemisBitLockerShellState -Value 3 | Should -BeTrue
            ConvertTo-ThemisBitLockerShellState -Value 6 | Should -BeTrue
            ConvertTo-ThemisBitLockerShellState -Value 2 | Should -BeFalse
            ConvertTo-ThemisBitLockerShellState -Value 5 | Should -BeFalse
            ConvertTo-ThemisBitLockerShellState -Value 0 | Should -BeNullOrEmpty
            ConvertTo-ThemisBitLockerShellState -Value 9 | Should -BeNullOrEmpty
            ConvertTo-ThemisBitLockerShellState -Value 'x' | Should -BeNullOrEmpty
            ConvertTo-ThemisBitLockerShellState -Value $null | Should -BeNullOrEmpty
        }
    }

    It 'a check on an unknown BitLocker fact is Unknown, not a failure' {
        $rule = @{ ID = 'BL-1'; Name = 'bitlocker'; Fact = 'BitLockerSystemDrive'; Expected = $true }
        (Invoke-ThemisRule -Type Check -Rule $rule -Facts @{ BitLockerSystemDrive = $null } -Mode Audit).Status | Should -Be 'Unknown'
    }
}
