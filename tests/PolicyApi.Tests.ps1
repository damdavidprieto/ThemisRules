BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')

    function New-PolicyFile {
        param([string]$Path, [hashtable]$Content)
        $Content | ConvertTo-Json -Depth 8 | Set-Content -Path $Path
        $Path
    }

    function New-CompareResult {
        param([string]$ID, [string]$Status, [bool]$Compliant, $Exception = $null, [string]$Timestamp = '2026-12-05 10:00:00')
        [pscustomobject]@{ ID = $ID; Type = 'Check'; Name = "Rule $ID"; Status = $Status; IsCompliant = $Compliant; Reason = "reason $ID"; Timestamp = $Timestamp; Exception = $Exception }
    }
}

Describe 'Policies in memory (Invoke-ThemisPolicy -InputObject)' -Tag 'Windows', 'Slow' {
    BeforeAll {
        $script:policy = @{
            Meta       = @{ Name = 'Memory check'; Version = '1.0.0' }
            CheckRules = @(
                @{ ID = 'K1'; Name = 'Secure Boot'; Fact = 'SecureBootOn'; Expected = $true }
                @{ ID = 'K2'; Name = 'BitLocker'; Fact = 'BitLockerSystemDrive'; Expected = $true }
                @{ ID = 'K3'; Name = 'Only on old Windows'; Fact = 'UefiFirmware'; Expected = $true; AppliesIf = @{ OSBuild = @{ lt = 22000 } } }
            )
        }
        $script:facts = @{ SecureBootOn = $true; BitLockerSystemDrive = $false; OSBuild = 26100; UefiFirmware = $true }
    }

    It 'audits a policy object the way its JSON file is audited' {
        $file = New-PolicyFile -Path (Join-Path $TestDrive 'memory.json') -Content $script:policy
        $fromFile = @(Invoke-ThemisPolicy -PolicyPath $file -Facts $script:facts -NoFactCollection)
        $inMemory = @(Invoke-ThemisPolicy -InputObject $script:policy -Facts $script:facts -NoFactCollection)
        ($inMemory | ForEach-Object { "$($_.ID)=$($_.Status)" }) | Should -Be ($fromFile | ForEach-Object { "$($_.ID)=$($_.Status)" })
        $inMemory.Status | Should -Be @('Compliant', 'Manual', 'NotApplicable')
        $inMemory[0].Policy | Should -Be 'Memory check'
        $inMemory[0].PolicyPath | Should -Be '(in memory)'
    }

    It 'names an in-memory policy without Meta.Name' {
        $unnamed = @{ CheckRules = @(@{ ID = 'N1'; Name = 'Secure Boot'; Fact = 'SecureBootOn'; Expected = $true }) }
        $r = Invoke-ThemisPolicy -InputObject $unnamed -Facts @{ SecureBootOn = $true } -NoFactCollection
        $r.Policy | Should -Be 'In-memory policy'
        $r.Status | Should -Be 'Compliant'
    }

    It 'refuses an in-memory policy that -Strict finds problems in, and runs nothing' {
        $typo = @{ Meta = @{ Name = 'Typo'; Version = '1.0.0' }; RegistryRules = @(@{ ID = 'S1'; Name = 'x'; Path = 'HKCU:\Software\x'; ValueName = 'v'; Vaule = 1; Type = 'DWord' }) }
        $r = Invoke-ThemisPolicy -InputObject $typo -Strict -NoFactCollection -ErrorVariable err -ErrorAction SilentlyContinue
        $r | Should -BeNullOrEmpty
        "$err" | Should -Match 'problem'
    }

    It 'applies DependsOn inside the in-memory policy: a rule whose dependency does not apply is Skipped' {
        $dependent = @{ Meta = @{ Name = 'Dependencies'; Version = '1.0.0' }; CheckRules = @(
                @{ ID = 'D1'; Name = 'Only old Windows'; Fact = 'UefiFirmware'; Expected = $true; AppliesIf = @{ OSBuild = @{ lt = 22000 } } }
                @{ ID = 'D2'; Name = 'Needs D1'; Fact = 'SecureBootOn'; Expected = $true; DependsOn = @('D1') }
            ) }
        $r = Invoke-ThemisPolicy -InputObject $dependent -Facts @{ OSBuild = 26100; SecureBootOn = $true; UefiFirmware = $true } -NoFactCollection
        ($r | Where-Object ID -EQ 'D2').Status | Should -Be 'Skipped'
        ($r | Where-Object ID -EQ 'D2').ReasonCode | Should -Be 'Skipped.Dependency'
    }

    It 'takes an accepted deviation given as an object, with its owner and last day' {
        $exception = [pscustomobject]@{ ID = 'K2'; Reason = 'Kept open for the lab machine'; Owner = 'IT'; Until = [datetime]'2099-12-31' }
        $r = Invoke-ThemisPolicy -InputObject $script:policy -Facts $script:facts -NoFactCollection -Exceptions @($exception)
        $k2 = $r | Where-Object ID -EQ 'K2'
        $k2.Status | Should -Be 'Excepted'
        $k2.Reason | Should -Match 'Kept open for the lab machine'
        $k2.Exception.Owner | Should -Be 'IT'
        $k2.Exception.Until | Should -Be '2099-12-31'
        $k2.ReasonCode | Should -Be 'Excepted'
        $k2.ReasonData.Code | Should -Be 'Manual'
    }

    It 'ignores an exception whose last day has passed, with a warning, so the rule counts again' {
        $old = [pscustomobject]@{ ID = 'K2'; Reason = 'Old'; Until = '2000-01-01' }
        $r = Invoke-ThemisPolicy -InputObject $script:policy -Facts $script:facts -NoFactCollection -Exceptions @($old) -WarningVariable warn -WarningAction SilentlyContinue
        ($r | Where-Object ID -EQ 'K2').Status | Should -Be 'Manual'
        "$warn" | Should -Match 'expired'
    }

    It 'reads an exception date given as a date object, not only as text' {
        $map = InModuleScope ThemisRules { Get-ThemisExceptionMap -Exceptions @([pscustomobject]@{ ID = 'X'; Reason = 'Kept'; Until = [datetime]'2099-06-30' }) }
        $map['X'].Until | Should -Be '2099-06-30'
    }

    It 'calls OnProgress before each rule with the rule, its position and the total' {
        $seen = [System.Collections.Generic.List[string]]::new()
        $r = Invoke-ThemisPolicy -InputObject $script:policy -Facts $script:facts -NoFactCollection -OnProgress { param($Rule, $Index, $Total) $seen.Add("$($Rule.ID) $Index/$Total") }
        $seen | Should -Be @('K1 1/3', 'K2 2/3', 'K3 3/3')
        $r.Count | Should -Be 3
    }

    It 'does not add what OnProgress outputs to the results' {
        $r = Invoke-ThemisPolicy -InputObject $script:policy -Facts $script:facts -NoFactCollection -OnProgress { param($Rule, $Index, $Total) 'ignored' }
        $r.Count | Should -Be 3
    }
}

Describe 'Reason codes of the results' -Tag 'Windows', 'Slow' {
    It 'gives the code of each status, with the values behind it' {
        $check = @{ ID = 'R1'; Name = 'Secure Boot'; Fact = 'SecureBootOn'; Expected = $true }
        $ok = Invoke-ThemisRule -Type Check -Rule $check -Facts @{ SecureBootOn = $true } -NoFactCollection
        $ok.ReasonCode | Should -Be 'Compliant'
        $ok.ReasonData.Expected | Should -BeTrue
        $ok.ReasonData.Fact | Should -Be 'SecureBootOn'
        $manual = Invoke-ThemisRule -Type Check -Rule $check -Facts @{ SecureBootOn = $false } -NoFactCollection
        $manual.ReasonCode | Should -Be 'Manual'
        $manual.ReasonData.Actual | Should -BeFalse
        $unknown = Invoke-ThemisRule -Type Check -Rule $check -NoFactCollection
        $unknown.ReasonCode | Should -Be 'Unknown'
    }

    It 'gives NotApplicable.Condition with the fact, the value asked and the value read' {
        $rule = @{ ID = 'R2'; Name = 'Old Windows'; Fact = 'UefiFirmware'; Expected = $true; AppliesIf = @{ OSBuild = @{ lt = 22000 } } }
        $r = Invoke-ThemisRule -Type Check -Rule $rule -Facts @{ OSBuild = 26100; UefiFirmware = $true } -NoFactCollection
        $r.Status | Should -Be 'NotApplicable'
        $r.ReasonCode | Should -Be 'NotApplicable.Condition'
        $r.ReasonData.Fact | Should -Be 'OSBuild'
        $r.ReasonData.Actual | Should -Be 26100
    }

    It 'gives NonCompliant with the value read and the value asked, for a registry value that differs' -Skip:(-not $IsWindows) {
        New-Item -Path 'TestRegistry:\ThemisReasons' -Force | Out-Null
        New-ItemProperty -Path 'TestRegistry:\ThemisReasons' -Name 'Level' -Value 1 -PropertyType DWord -Force | Out-Null
        $r = Invoke-ThemisRule -Type Registry -Rule @{ ID = 'G1'; Name = 'Level'; Path = 'TestRegistry:\ThemisReasons'; ValueName = 'Level'; Value = 2; Type = 'DWord' }
        $r.Status | Should -Be 'Non-Compliant'
        $r.ReasonCode | Should -Be 'NonCompliant'
        $r.ReasonData.Actual | Should -Be 1
        $r.ReasonData.Expected | Should -Be 2
        Remove-Item -Path 'TestRegistry:\ThemisReasons' -Recurse -ErrorAction SilentlyContinue
    }
}

Describe 'Export-ThemisReport -ReasonLabels' -Tag 'Windows', 'Slow' {
    BeforeAll {
        $script:reportResults = @(
            [pscustomobject]@{ Policy = 'Labels'; ID = 'K1'; Type = 'Check'; Name = 'Secure Boot'; MacroLevel = $null; Severity = 'High'; Status = 'Compliant'; IsCompliant = $true; Reason = 'SecureBootOn is True.'; ReasonCode = 'Compliant'; ReasonData = [ordered]@{ Expected = $true; Actual = $true } }
            [pscustomobject]@{ Policy = 'Labels'; ID = 'K2'; Type = 'Check'; Name = 'BitLocker'; MacroLevel = $null; Severity = 'High'; Status = 'Manual'; IsCompliant = $false; Reason = 'BitLockerSystemDrive is False; required: True. Fix it by hand.'; ReasonCode = 'Manual'; ReasonData = [ordered]@{ Fact = 'BitLockerSystemDrive'; Expected = $true; Actual = $false } }
        )
    }

    It 'shows the label of a reason code, with its values filled in, in the HTML report' {
        $file = Join-Path $TestDrive 'labels.html'
        Export-ThemisReport -InputObject $script:reportResults -Path $file -ReasonLabels @{ Manual = 'Revisar {Fact}: el valor es {Actual} y debe ser {Expected}' } | Out-Null
        $html = Get-Content -LiteralPath $file -Raw
        $html | Should -Match 'Revisar BitLockerSystemDrive: el valor es False y debe ser True'
        $html | Should -Not -Match 'Fix it by hand'
        $html | Should -Match 'SecureBootOn is True'
    }

    It 'keeps the English reason in the JSON report' {
        $file = Join-Path $TestDrive 'labels.json'
        Export-ThemisReport -InputObject $script:reportResults -Path $file -ReasonLabels @{ Manual = 'Revisar' } | Out-Null
        $json = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        ($json.Results | Where-Object ID -EQ 'K2').Reason | Should -Match 'Fix it by hand'
        ($json.Results | Where-Object ID -EQ 'K2').ReasonCode | Should -Be 'Manual'
    }

    It 'shows the label in the CSV report, and the reason data as JSON text' {
        $file = Join-Path $TestDrive 'labels.csv'
        Export-ThemisReport -InputObject $script:reportResults -Path $file -ReasonLabels @{ Manual = 'Revisar {Fact}' } | Out-Null
        $csv = Import-Csv -LiteralPath $file
        ($csv | Where-Object ID -EQ 'K2').Reason | Should -Be 'Revisar BitLockerSystemDrive'
        ($csv | Where-Object ID -EQ 'K2').ReasonData | Should -Match '"Fact":"BitLockerSystemDrive"'
    }
}

Describe 'Backup metadata (-BackupMeta)' -Skip:(-not $IsWindows) -Tag 'Windows', 'Slow' {
    BeforeEach {
        New-Item -Path 'TestRegistry:\ThemisMeta' -Force | Out-Null
        New-ItemProperty -Path 'TestRegistry:\ThemisMeta' -Name 'Level' -Value 7 -PropertyType DWord -Force | Out-Null
        Mock -ModuleName ThemisRules Test-ThemisTrustedPath { $true }
        $script:metaPolicy = @{ Meta = @{ Name = 'Meta test'; Version = '1.0.0' }; RegistryRules = @(@{ ID = 'M1'; Name = 'Level'; Path = 'TestRegistry:\ThemisMeta'; ValueName = 'Level'; Value = 1; Type = 'DWord' }) }
        $script:metaFile = New-PolicyFile -Path (Join-Path $TestDrive ('meta-' + [guid]::NewGuid().ToString('N') + '.json')) -Content $script:metaPolicy
        $script:metaFolder = Join-Path $TestDrive ('metabackups-' + [guid]::NewGuid().ToString('N'))
    }

    AfterEach {
        Remove-Item -Path 'TestRegistry:\ThemisMeta' -Recurse -ErrorAction SilentlyContinue
    }

    It 'saves the caller data in the backup, shows it in Get-ThemisBackup and gives the backup a content hash' {
        $r = Invoke-ThemisPolicy -PolicyPath $script:metaFile -Mode Enforce -BackupPath $script:metaFolder -BackupMeta @{ Label = 'Antes'; Level = 'L1' } -Confirm:$false
        $r[0].Status | Should -Be 'Fixed'
        $backup = Get-Content -LiteralPath $r[0].Backup -Raw | ConvertFrom-Json
        $backup.Meta.Custom.Label | Should -Be 'Antes'
        $backup.Meta.ContentHash | Should -Not -BeNullOrEmpty
        $listed = Get-ThemisBackup -Path $script:metaFolder
        $listed.Custom.Label | Should -Be 'Antes'
        $listed.Custom.Level | Should -Be 'L1'
    }

    It 'refuses to restore a backup whose caller data was edited' {
        $r = Invoke-ThemisPolicy -PolicyPath $script:metaFile -Mode Enforce -BackupPath $script:metaFolder -BackupMeta @{ Label = 'Antes' } -Confirm:$false
        $backup = Get-Content -LiteralPath $r[0].Backup -Raw | ConvertFrom-Json
        $backup.Meta.Custom.Label = 'Editado'
        $backup | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $r[0].Backup -Encoding UTF8
        Restore-ThemisBackup -Path $r[0].Backup -Confirm:$false -ErrorVariable err -ErrorAction SilentlyContinue | Out-Null
        "$err" | Should -Match 'changed after Themis saved it'
        (Get-ItemProperty -Path 'TestRegistry:\ThemisMeta').Level | Should -Be 1
    }

    It 'backs up a policy built in memory after each changed rule, and leaves an Excepted rule as it is' {
        $memory = @{ Meta = @{ Name = 'Memory enforce'; Version = '1.0.0' }; RegistryRules = @(
                @{ ID = 'M2'; Name = 'Level'; Path = 'TestRegistry:\ThemisMeta'; ValueName = 'Level'; Value = 1; Type = 'DWord' }
                @{ ID = 'M3'; Name = 'Level again'; Path = 'TestRegistry:\ThemisMeta'; ValueName = 'Level'; Value = 2; Type = 'DWord' }
            ) }
        $exception = [pscustomobject]@{ ID = 'M3'; Reason = 'Kept for the test'; Owner = 'IT' }
        $r = @(Invoke-ThemisPolicy -InputObject $memory -Mode Enforce -BackupPath $script:metaFolder -Exceptions @($exception) -Confirm:$false)
        $r.Status | Should -Be @('Fixed', 'Excepted')
        (Get-ItemProperty -Path 'TestRegistry:\ThemisMeta').Level | Should -Be 1
        $backup = Get-Content -LiteralPath $r[0].Backup -Raw | ConvertFrom-Json
        @($backup.RegistryRules).ID | Should -Be @('M2')
    }

    It 'with -WhatIf, a policy built in memory is only audited: nothing changes and no backup is written' {
        $preview = @{ Meta = @{ Name = 'Preview'; Version = '1.0.0' }; RegistryRules = @(@{ ID = 'W1'; Name = 'Level'; Path = 'TestRegistry:\ThemisMeta'; ValueName = 'Level'; Value = 1; Type = 'DWord' }) }
        $r = @(Invoke-ThemisPolicy -InputObject $preview -Mode Enforce -WhatIf -BackupPath $script:metaFolder)
        $r.Status | Should -Be 'Non-Compliant'
        (Get-ItemProperty -Path 'TestRegistry:\ThemisMeta').Level | Should -Be 7
        Test-Path -LiteralPath $script:metaFolder | Should -BeFalse
    }

    It 'refuses caller data that is neither a hashtable nor an object' {
        $r = Invoke-ThemisPolicy -PolicyPath $script:metaFile -Mode Enforce -BackupPath $script:metaFolder -BackupMeta 'just text' -Confirm:$false -ErrorVariable err -ErrorAction SilentlyContinue
        $r | Should -BeNullOrEmpty
        "$err" | Should -Match 'hashtable or an object'
        (Get-ItemProperty -Path 'TestRegistry:\ThemisMeta').Level | Should -Be 7
    }
}

Describe 'Restoring scheduled tasks and root certificates from a backup' -Tag 'Windows', 'Slow' {
    BeforeAll {
        # A throwaway self-signed certificate, made only to have real certificate bytes; it is never installed.
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Themis Restore Test Root', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $cert = $req.CreateSelfSigned([datetimeoffset]::Now, [datetimeoffset]::Now.AddDays(1))
        $script:raw = [Convert]::ToBase64String($cert.RawData)
        $script:thumb = $cert.Thumbprint
    }

    BeforeEach {
        Mock -ModuleName ThemisRules Test-ThemisElevated { $true }
        Mock -ModuleName ThemisRules Test-ThemisTrustedPath { $true }
        $script:task = [pscustomobject]@{ State = 'Ready'; Xml = '<Task>definition</Task>' }
        Mock -ModuleName ThemisRules Get-ThemisScheduledTaskState { $script:task }
        Mock -ModuleName ThemisRules Set-ThemisScheduledTaskState {
            switch ($Ensure) {
                'Absent' { $script:task = $null }
                'Present' { $script:task = [pscustomobject]@{ State = 'Ready'; Xml = $Xml } }
                'Disabled' { $script:task.State = 'Disabled' }
                'Enabled' { $script:task.State = 'Ready' }
            }
        }
        $script:cert = [pscustomobject]@{ Subject = 'CN=Themis Restore Test Root'; RawData = $script:raw }
        Mock -ModuleName ThemisRules Get-ThemisRootCertificate { $script:cert }
        Mock -ModuleName ThemisRules Set-ThemisRootCertificate {
            $script:cert = if ($Ensure -eq 'Absent') { $null } else { [pscustomobject]@{ Subject = 'CN=Themis Restore Test Root'; RawData = $RawData } }
        }
    }

    It 'removes both, and a restore puts back the same task definition and the same certificate' {
        $policy = New-PolicyFile -Path (Join-Path $TestDrive 'restore-policy.json') -Content @{
            Meta                 = @{ Name = 'Restore test'; Version = '1.0.0' }
            ScheduledTaskRules   = @(@{ ID = 'T1'; Name = 'updater'; TaskPath = '\Vendor\'; TaskName = 'Updater'; Ensure = 'Absent' })
            RootCertificateRules = @(@{ ID = 'C1'; Name = 'root'; Thumbprint = $script:thumb; Ensure = 'Absent' })
        }
        $folder = Join-Path $TestDrive ('restore-' + [guid]::NewGuid().ToString('N'))
        # The session is elevated in this test, so the default backup folder would be the protected one under ProgramData,
        # which a test without administrator rights cannot set up. The default is the test folder instead.
        $script:defaultBackupFolder = $folder
        Mock -ModuleName ThemisRules Get-ThemisBackupFolder { $script:defaultBackupFolder }
        $results = @(Invoke-ThemisPolicy -PolicyPath $policy -Mode Enforce -BackupPath $folder -Confirm:$false)
        $results.Status | Should -Be @('Fixed', 'Fixed')
        $script:task | Should -BeNullOrEmpty
        $script:cert | Should -BeNullOrEmpty
        Restore-ThemisBackup -Path $results[0].Backup -Confirm:$false | Out-Null
        $script:task.Xml | Should -Be '<Task>definition</Task>'
        $script:cert.RawData | Should -Be $script:raw
    }
}

Describe 'Compare-ThemisResult' -Tag 'Windows', 'Slow' {
    BeforeAll {
        $script:expiredOn = [pscustomobject]@{ ID = 'E1'; Reason = 'temporary'; Owner = 'IT'; Until = '2026-12-04' }
        $script:validUntil = [pscustomobject]@{ ID = 'E1'; Reason = 'temporary'; Owner = 'IT'; Until = '2099-12-31' }
    }

    It 'reports Drifted for a rule that was compliant and no longer is' {
        $c = @(Compare-ThemisResult -Reference @(New-CompareResult 'A' 'Compliant' $true) -Difference @(New-CompareResult 'A' 'Non-Compliant' $false))
        $c.Change | Should -Be 'Drifted'
        $c.Before | Should -Be 'Compliant'
        $c.After | Should -Be 'Non-Compliant'
    }

    It 'reports Fixed for a rule that was not compliant and now is' {
        $c = @(Compare-ThemisResult -Reference @(New-CompareResult 'A' 'Non-Compliant' $false) -Difference @(New-CompareResult 'A' 'Compliant' $true))
        $c.Change | Should -Be 'Fixed'
    }

    It 'reports Added for a rule only in the later run, and Removed for one only in the earlier run' {
        $c = @(Compare-ThemisResult -Reference @(New-CompareResult 'OLD' 'Compliant' $true) -Difference @(New-CompareResult 'NEW' 'Compliant' $true))
        ($c | Where-Object ID -EQ 'NEW').Change | Should -Be 'Added'
        ($c | Where-Object ID -EQ 'OLD').Change | Should -Be 'Removed'
    }

    It 'reports ExceptionExpired when the last day of the exception is before the later run, with the exception' {
        $c = @(Compare-ThemisResult -Reference @(New-CompareResult 'E1' 'Excepted' $false $script:expiredOn) -Difference @(New-CompareResult 'E1' 'Non-Compliant' $false))
        $c.Change | Should -Be 'ExceptionExpired'
        $c.Before | Should -Be 'Excepted'
        $c.Exception.Until | Should -Be '2026-12-04'
        $c.Exception.Owner | Should -Be 'IT'
    }

    It 'reports ExceptionRemoved when the exception is gone before its last day' {
        $c = @(Compare-ThemisResult -Reference @(New-CompareResult 'E1' 'Excepted' $false $script:validUntil) -Difference @(New-CompareResult 'E1' 'Non-Compliant' $false))
        $c.Change | Should -Be 'ExceptionRemoved'
    }

    It 'counts the whole last day of an exception as valid' {
        $until = [pscustomobject]@{ ID = 'E1'; Reason = 'x'; Owner = 'IT'; Until = '2026-12-05' }
        $sameDay = @(Compare-ThemisResult -Reference @(New-CompareResult 'E1' 'Excepted' $false $until) -Difference @(New-CompareResult 'E1' 'Non-Compliant' $false -Timestamp '2026-12-05 23:59:59'))
        $sameDay.Change | Should -Be 'ExceptionRemoved'
        $nextDay = @(Compare-ThemisResult -Reference @(New-CompareResult 'E1' 'Excepted' $false $until) -Difference @(New-CompareResult 'E1' 'Non-Compliant' $false -Timestamp '2026-12-06 00:00:00'))
        $nextDay.Change | Should -Be 'ExceptionExpired'
    }

    It 'reports nothing when nothing changed, accepted deviations included' {
        @(Compare-ThemisResult -Reference @(New-CompareResult 'A' 'Compliant' $true) -Difference @(New-CompareResult 'A' 'Compliant' $true)).Count | Should -Be 0
        @(Compare-ThemisResult -Reference @(New-CompareResult 'E1' 'Excepted' $false $script:validUntil) -Difference @(New-CompareResult 'E1' 'Excepted' $false $script:validUntil)).Count | Should -Be 0
    }

    It 'counts the new kinds of change in the HTML page' {
        $file = Join-Path $TestDrive 'compare-expired.html'
        Compare-ThemisResult -Reference @(New-CompareResult 'E1' 'Excepted' $false $script:expiredOn) -Difference @(New-CompareResult 'E1' 'Non-Compliant' $false) -Path $file | Out-Null
        Get-Content -LiteralPath $file -Raw | Should -Match '1 ExceptionExpired'
    }
}

Describe 'Reading the fact sources in parallel' -Skip:(-not $IsWindows) -Tag 'Windows', 'Slow' {
    It 'reads the same values as reading one by one, and caches each source once' {
        $outcome = InModuleScope ThemisRules {
            $sources = @('OS', 'Console', 'Firmware', 'DeviceGuard', 'Drivers', 'Disks', 'Services')
            $script:ThemisRunCache = @{}
            $script:ThemisParallelFactReads = $true
            Initialize-ThemisFactCache -Sources $sources
            $cached = @($sources | Where-Object { $script:ThemisRunCache.ContainsKey("Facts:$_") })
            $parallel = @{}
            foreach ($source in $sources) { $parallel[$source] = ConvertTo-Json -InputObject (Read-ThemisFactSource -Source $source) -Depth 8 -Compress }

            $script:ThemisRunCache = @{}
            $script:ThemisParallelFactReads = $false
            $serial = @{}
            foreach ($source in $sources) { $serial[$source] = ConvertTo-Json -InputObject (Read-ThemisFactSource -Source $source) -Depth 8 -Compress }
            $script:ThemisParallelFactReads = $true
            [pscustomobject]@{ Cached = $cached; Parallel = $parallel; Serial = $serial }
        }
        $outcome.Cached.Count | Should -Be 7
        foreach ($source in $outcome.Serial.Keys) { $outcome.Parallel[$source] | Should -Be $outcome.Serial[$source] }
    }

    It 'does not cache a source that fails in the background, and the failure is raised when that source is read' {
        $outcome = InModuleScope ThemisRules {
            $script:ThemisRunCache = @{}
            $script:ThemisParallelFactReads = $true
            # Updates is one of the slow sources: with it, the others are read in the background.
            Initialize-ThemisFactCache -Sources @('NoSuchSource', 'Firmware', 'Updates')
            $threw = try { Read-ThemisFactSource -Source 'NoSuchSource'; $false } catch { $true }
            [pscustomobject]@{
                FailedCached   = $script:ThemisRunCache.ContainsKey('Facts:NoSuchSource')
                FirmwareCached = $script:ThemisRunCache.ContainsKey('Facts:Firmware')
                UpdatesCached  = $script:ThemisRunCache.ContainsKey('Facts:Updates')
                Threw          = $threw
            }
        }
        $outcome.FailedCached | Should -BeFalse
        $outcome.FirmwareCached | Should -BeTrue
        $outcome.UpdatesCached | Should -BeTrue
        $outcome.Threw | Should -BeTrue
    }
}
