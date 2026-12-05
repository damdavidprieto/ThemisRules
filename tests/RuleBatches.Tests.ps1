# Rule batches, DependsOn across batches, and exceptions.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
    $script:onWindows = [bool]$IsWindows
}

Describe 'Rule batches' -Skip:(-not $IsWindows) -Tag 'Windows' {
    BeforeEach {
        New-Item -Path 'TestRegistry:\Batch' -Force | Out-Null
        New-ItemProperty -Path 'TestRegistry:\Batch' -Name 'A' -Value 1 -PropertyType DWord | Out-Null
        Mock -ModuleName ThemisRules Read-ThemisOSFact { @{ OSBuild = 26100 } }
    }

    It 'evaluates the rules of the pipeline, in order, with DependsOn between them' {
        $items = @(
            @{ Type = 'Registry'; Rule = @{ ID = 'B1'; Name = 'A'; Path = 'TestRegistry:\Batch'; ValueName = 'A'; Value = 2; Type = 'DWord' } }
            [pscustomobject]@{ Type = 'Registry'; Rule = @{ ID = 'B2'; Name = 'B'; Path = 'TestRegistry:\Batch'; ValueName = 'B'; Value = 1; Type = 'DWord'; DependsOn = @('B1') } }
        )
        $audit = @($items | Invoke-ThemisRule)
        $audit.ID | Should -Be @('B1', 'B2')
        $audit[0].Status | Should -Be 'Non-Compliant'
        $audit[1].Status | Should -Not -Be 'Skipped'
        $enforce = @($items | Invoke-ThemisRule -Mode Enforce)
        $enforce[0].Status | Should -Be 'Fixed'
        $enforce[1].Status | Should -Be 'Fixed'
        (Get-ItemProperty 'TestRegistry:\Batch').B | Should -Be 1
    }

    It 'reads the facts once for the whole pipeline, and again on the next call' {
        $items = 1..3 | ForEach-Object { @{ Type = 'Check'; Rule = @{ ID = "C$_"; Name = 'Build'; Fact = 'OSBuild'; Expected = 26100 } } }
        @($items | Invoke-ThemisRule).Status | Should -Be @('Compliant', 'Compliant', 'Compliant')
        Should -Invoke -ModuleName ThemisRules Read-ThemisOSFact -Times 1 -Exactly
        $null = $items | Invoke-ThemisRule
        Should -Invoke -ModuleName ThemisRules Read-ThemisOSFact -Times 2 -Exactly
    }

    It 'refuses an item without Type and Rule' {
        { @{ Rule = @{ ID = 'X' } } | Invoke-ThemisRule } | Should -Throw '*Type and Rule*'
    }
}

Describe 'Exceptions' -Skip:(-not $IsWindows) -Tag 'Windows' {
    BeforeAll {
        $script:policy = Join-Path $TestDrive 'exceptions-policy.json'
        @{
            Meta          = @{ Name = 'Exceptions'; Version = '1.0.0' }
            RegistryRules = @(
                @{ ID = 'E1'; Name = 'A is 2'; Path = 'TestRegistry:\Exc'; ValueName = 'A'; Value = 2; Type = 'DWord' }
                @{ ID = 'E2'; Name = 'B is 2'; Path = 'TestRegistry:\Exc'; ValueName = 'B'; Value = 2; Type = 'DWord' }
            )
        } | ConvertTo-Json -Depth 6 | Set-Content -Path $script:policy
    }
    BeforeEach {
        New-Item -Path 'TestRegistry:\Exc' -Force | Out-Null
        New-ItemProperty -Path 'TestRegistry:\Exc' -Name 'A' -Value 1 -PropertyType DWord | Out-Null
        New-ItemProperty -Path 'TestRegistry:\Exc' -Name 'B' -Value 1 -PropertyType DWord | Out-Null
    }

    It 'marks an accepted deviation Excepted, and Enforce leaves it as it is' {
        $exceptions = @(@{ ID = 'E1'; Reason = 'Needed by the backup software'; Owner = 'IT'; Until = (Get-Date).AddDays(30).ToString('yyyy-MM-dd') })
        $r = Invoke-ThemisPolicy -PolicyPath $script:policy -Mode Enforce -Exceptions $exceptions -NoBackup
        $e1 = $r | Where-Object ID -EQ 'E1'
        $e1.Status | Should -Be 'Excepted'
        $e1.Reason | Should -Match 'by IT until .*Needed by the backup software'
        $e1.Exception.Owner | Should -Be 'IT'
        ($r | Where-Object ID -EQ 'E2').Status | Should -Be 'Fixed'
        (Get-ItemProperty 'TestRegistry:\Exc').A | Should -Be 1
    }

    It 'reads exceptions from a file, ignores expired ones with a warning, and warns about unknown IDs' {
        $file = Join-Path $TestDrive 'exceptions.json'
        @{ Exceptions = @(
                @{ ID = 'E1'; Reason = 'Old'; Until = '2020-01-01' }
                @{ ID = 'E9'; Reason = 'Not in the policy' }
            ) } | ConvertTo-Json -Depth 4 | Set-Content -Path $file
        $r = Invoke-ThemisPolicy -PolicyPath $script:policy -Exceptions $file -WarningVariable warned -WarningAction SilentlyContinue
        ($r | Where-Object ID -EQ 'E1').Status | Should -Be 'Non-Compliant'
        "$warned" | Should -Match 'E1 expired'
        "$warned" | Should -Match 'E9 names a rule the policy does not have'
    }

    It 'keeps a compliant rule Compliant, and refuses an exception without a reason' {
        Set-ItemProperty -Path 'TestRegistry:\Exc' -Name 'A' -Value 2
        (Invoke-ThemisPolicy -PolicyPath $script:policy -Exceptions @(@{ ID = 'E1'; Reason = 'x' }) | Where-Object ID -EQ 'E1').Status | Should -Be 'Compliant'
        { Invoke-ThemisPolicy -PolicyPath $script:policy -Exceptions @(@{ ID = 'E1' }) } | Should -Throw '*ID and a Reason*'
        { Invoke-ThemisPolicy -PolicyPath $script:policy -Exceptions @(@{ ID = 'E1'; Reason = 'x'; Until = 'tomorrow' }) } | Should -Throw '*not a date*'
    }
}

Describe 'Rule batches as the engine of another tool' -Skip:(-not $IsWindows) -Tag 'Windows' {
    BeforeEach {
        New-Item -Path 'TestRegistry:\Engine' -Force | Out-Null
        New-ItemProperty -Path 'TestRegistry:\Engine' -Name 'A' -Value 1 -PropertyType DWord | Out-Null
        New-ItemProperty -Path 'TestRegistry:\Engine' -Name 'B' -Value 1 -PropertyType DWord | Out-Null
    }

    It 'gives each result as soon as its rule is done, with its own restore rules and the tag of its item' {
        $log = [System.Collections.Generic.List[string]]::new()
        $mine = @(@{ Id = 'MY-1'; Value = 'A' }, @{ Id = 'MY-2'; Value = 'B' })
        $results = & {
            foreach ($m in $mine) {
                $log.Add("in $($m.Id)")
                @{ Type = 'Registry'; Rule = @{ ID = $m.Id; Name = $m.Value; Path = 'TestRegistry:\Engine'; ValueName = $m.Value; Value = 2; Type = 'DWord' }; Tag = $m }
            }
        } | Invoke-ThemisRule -Mode Enforce | ForEach-Object { $log.Add("out $($_.Tag.Id)"); $_ }
        @($log) | Should -Be @('in MY-1', 'out MY-1', 'in MY-2', 'out MY-2')
        $results[1].Tag.Value | Should -Be 'B'
        # Undo only the first change.
        $null = Invoke-ThemisRule -Type Registry -Rule $results[0].Previous[0] -Mode Enforce
        (Get-ItemProperty 'TestRegistry:\Engine').A | Should -Be 1
        (Get-ItemProperty 'TestRegistry:\Engine').B | Should -Be 2
    }
}

Describe 'DependsOn on a rule outside the batch' -Skip:(-not $IsWindows) -Tag 'Windows' {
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
