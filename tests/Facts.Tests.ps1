# Facts about the machine: the built-in readers, their helpers, the signature cache and the service program.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
    $script:onWindows = [bool]$IsWindows
    # Several tests here mock the readers. A background runspace runs the real readers, so the parallel reads are off in this file.
    InModuleScope ThemisRules { $script:ThemisParallelFactReads = $false }
}

Describe 'Get-ThemisFact' -Tag 'Windows', 'Slow' {
    It 'lists every built-in fact with its source and description' {
        $list = @(Get-ThemisFact -ListAvailable)
        $list.Count | Should -BeGreaterThan 35
        $list.Name | Should -Contain 'SecureBootOn'
        @($list | Where-Object { -not $_.Description -or -not $_.Source }).Count | Should -Be 0
    }

    It 'reads only the facts asked for, and refuses an unknown one' {
        Mock -ModuleName ThemisRules Read-ThemisOSFact { @{ OSBuild = 26100; OSName = 'Windows 11 Pro' } }
        Mock -ModuleName ThemisRules Read-ThemisFirmwareFact { @{ SecureBootOn = $true } }
        $f = Get-ThemisFact -Name OSBuild, OSName
        $f.OSBuild | Should -Be 26100
        @($f.PSObject.Properties).Count | Should -Be 2
        if ($script:onWindows) { Should -Invoke -ModuleName ThemisRules Read-ThemisOSFact -Times 1 -Exactly }
        Should -Invoke -ModuleName ThemisRules Read-ThemisFirmwareFact -Times 0 -Exactly
        { Get-ThemisFact -Name NoSuchFact } | Should -Throw '*Unknown fact*'
    }

    It 'reads the real machine without failing (every fact is a value or $null)' -Skip:(-not $IsWindows) {
        $f = Get-ThemisFact -Name OSBuild, IsElevated, SecureBootOn, HvciRunning, DefenderMode, UpdatesRecent, HasPrinters
        $f.OSBuild | Should -BeGreaterThan 10000
        $f.IsElevated | Should -BeOfType [bool]
        foreach ($name in 'SecureBootOn', 'HvciRunning', 'UpdatesRecent', 'HasPrinters') {
            if ($null -ne $f.$name) { $f.$name | Should -BeOfType [bool] }
        }
    }
}

Describe 'Fact helpers' -Tag 'Windows', 'Slow' {
    It 'decodes the state of an antivirus' {
        InModuleScope ThemisRules {
            $on = ConvertFrom-ThemisAntivirusState -Name 'AV' -ProductState 0x61100
            $on.Enabled | Should -BeTrue
            $on.UpToDate | Should -BeTrue
            $old = ConvertFrom-ThemisAntivirusState -Name 'AV' -ProductState 0x61110
            $old.UpToDate | Should -BeFalse
            (ConvertFrom-ThemisAntivirusState -Name 'AV' -ProductState 0x60100).Enabled | Should -BeFalse
        }
    }

    It 'finds the newest security update, or the newest update when none is marked' {
        InModuleScope ThemisRules {
            $fixes = @(
                [pscustomobject]@{ Description = 'Security Update'; InstalledOn = [datetime]'2026-10-01' }
                [pscustomobject]@{ Description = 'Update'; InstalledOn = [datetime]'2026-11-01' }
                [pscustomobject]@{ Description = 'Security Update'; InstalledOn = [datetime]'2026-10-20' }
            )
            Get-ThemisLastSecurityUpdate -Fixes $fixes | Should -Be ([datetime]'2026-10-20')
            Get-ThemisLastSecurityUpdate -Fixes @($fixes[1]) | Should -Be ([datetime]'2026-11-01')
            Get-ThemisLastSecurityUpdate -Fixes @() | Should -BeNullOrEmpty
        }
    }

    It 'recognizes drivers that give direct access to hardware, and the program of a service' {
        InModuleScope ThemisRules {
            Test-ThemisHwAccessDriver '\??\C:\Windows\System32\drivers\RTCore64.sys' | Should -BeTrue
            Test-ThemisHwAccessDriver 'C:\Windows\System32\drivers\tcpip.sys' | Should -BeFalse
            Get-ThemisServiceProgram '"C:\Program Files\App\svc.exe" -run' | Should -Be 'C:\Program Files\App\svc.exe'
            Get-ThemisServiceProgram 'C:\App\svc.exe /k' | Should -Be 'C:\App\svc.exe'
        }
    }
}

Describe 'Facts read by the rules' -Tag 'Windows', 'Slow' {
    BeforeEach {
        Mock -ModuleName ThemisRules Read-ThemisFirmwareFact { @{ SecureBootOn = $true; UefiFirmware = $true } }
        Mock -ModuleName ThemisRules Read-ThemisOSFact { @{ OSBuild = 26100 } }
    }

    It 'reads a built-in fact a Check rule uses, unless the caller gives it or -NoFactCollection is set' -Skip:(-not $IsWindows) {
        $rule = @{ ID = 'CK'; Name = 'Secure Boot'; Fact = 'SecureBootOn'; Expected = $true }
        (Invoke-ThemisRule -Type Check -Rule $rule).Status | Should -Be 'Compliant'
        (Invoke-ThemisRule -Type Check -Rule $rule -Facts @{ SecureBootOn = $false }).Status | Should -Be 'Manual'
        (Invoke-ThemisRule -Type Check -Rule $rule -NoFactCollection).Status | Should -Be 'Unknown'
        Should -Invoke -ModuleName ThemisRules Read-ThemisOSFact -Times 0 -Exactly
    }

    It 'uses them in AppliesIf, and a policy reads each source once' -Skip:(-not $IsWindows) {
        $policy = Join-Path $TestDrive 'facts.json'
        @{
            Meta       = @{ Name = 'Facts'; Version = '1.0.0' }
            CheckRules = @(
                @{ ID = 'C1'; Name = 'Secure Boot'; Fact = 'SecureBootOn'; Expected = $true }
                @{ ID = 'C2'; Name = 'UEFI'; Fact = 'UefiFirmware'; Expected = $true; AppliesIf = @{ OSBuild = @{ ge = 22000 } } }
                @{ ID = 'C3'; Name = 'Old Windows only'; Fact = 'UefiFirmware'; Expected = $true; AppliesIf = @{ OSBuild = @{ lt = 22000 } } }
            )
        } | ConvertTo-Json -Depth 6 | Set-Content -Path $policy
        $r = Invoke-ThemisPolicy -PolicyPath $policy
        ($r | Where-Object ID -EQ 'C1').Status | Should -Be 'Compliant'
        ($r | Where-Object ID -EQ 'C2').Status | Should -Be 'Compliant'
        ($r | Where-Object ID -EQ 'C3').Status | Should -Be 'NotApplicable'
        Should -Invoke -ModuleName ThemisRules Read-ThemisFirmwareFact -Times 1 -Exactly
        Should -Invoke -ModuleName ThemisRules Read-ThemisOSFact -Times 1 -Exactly
    }
}

Describe 'Antivirus facts' -Tag 'Windows', 'Slow' {
    It 'lists every antivirus as an object and gives a documented Defender mode' {
        Mock -ModuleName ThemisRules Get-CimInstance {
            @([pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x60100 }, [pscustomobject]@{ displayName = 'Other AV'; productState = 0x61100 })
        } -ParameterFilter { $Namespace -eq 'root/SecurityCenter2' }
        $f = InModuleScope ThemisRules { Read-ThemisAntivirusFact }
        @($f.AntivirusProducts).Count | Should -Be 2
        ($f.AntivirusProducts | Where-Object Name -EQ 'Other AV').Enabled | Should -BeTrue
        ($f.AntivirusProducts | Where-Object Name -EQ 'Windows Defender').Enabled | Should -BeFalse
        $f.DefenderMode | Should -Be 'Passive'
        $f.ThirdPartyAntivirus | Should -Be 'Other AV'
    }

    It 'maps every running mode of Get-MpComputerStatus to Active, Passive, Off, EDR Block or Unknown' {
        Mock -ModuleName ThemisRules Get-CimInstance { @() } -ParameterFilter { $Namespace -eq 'root/SecurityCenter2' }
        foreach ($case in @(@('Normal', 'Active'), @('Passive Mode', 'Passive'), @('SxS Passive Mode', 'Passive'), @('EDR Block Mode', 'EDR Block'), @('Not running', 'Off'), @('Something new', 'Unknown'))) {
            $script:mode = $case[0]
            Mock -ModuleName ThemisRules Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = $script:mode; AntivirusEnabled = $true } }
            (InModuleScope ThemisRules { Read-ThemisAntivirusFact }).DefenderMode | Should -Be $case[1] -Because $case[0]
        }
    }
}

Describe 'Console user, drivers and root certificates' -Tag 'Windows', 'Slow' {
    It 'tells whether the account at the screen is an administrator when it is not the one of the session' -Skip:(-not $IsWindows) {
        Mock -ModuleName ThemisRules Get-CimInstance { [pscustomobject]@{ UserName = 'NT AUTHORITY\SYSTEM' } } -ParameterFilter { $ClassName -eq 'Win32_ComputerSystem' }
        Mock -ModuleName ThemisRules Get-ThemisLocalGroupMemberSid { , @('S-1-5-18') }
        $f = InModuleScope ThemisRules { $script:ThemisRunCache = @{}; Read-ThemisConsoleFact }
        $f.ConsoleUser | Should -Be 'NT AUTHORITY\SYSTEM'
        $f.ConsoleUserSid | Should -Be 'S-1-5-18'
        $f.ConsoleUserIsAdministrator | Should -BeTrue
        Mock -ModuleName ThemisRules Get-ThemisLocalGroupMemberSid { , @('S-1-5-32-544') }
        (InModuleScope ThemisRules { Read-ThemisConsoleFact }).ConsoleUserIsAdministrator | Should -BeFalse
    }

    It 'names the drivers that give direct access to hardware' {
        Mock -ModuleName ThemisRules Get-CimInstance {
            @([pscustomobject]@{ Name = 'RTCore64'; DisplayName = 'MSI Afterburner driver'; PathName = '\??\C:\Tools\RTCore64.sys' }, [pscustomobject]@{ Name = 'tcpip'; DisplayName = 'TCP/IP'; PathName = 'C:\Windows\System32\drivers\tcpip.sys' })
        } -ParameterFilter { $ClassName -eq 'Win32_SystemDriver' }
        $f = InModuleScope ThemisRules { Read-ThemisDriversFact }
        $f.HwAccessDrivers | Should -Be 'RTCore64.sys (MSI Afterburner driver)'
        $f.HwAccessDriverList[0].Path | Should -Be 'C:\Tools\RTCore64.sys'
        $f.NoHwAccessDrivers | Should -BeFalse
    }

    It 'recognizes antivirus roots, and never removes one' {
        InModuleScope ThemisRules {
            Test-ThemisAntivirusRoot 'CN=Bitdefender Personal CA.Net-Defender, OU=IDS, O=Bitdefender' | Should -BeTrue
            Test-ThemisAntivirusRoot 'CN=Fiddler Root' | Should -BeFalse
        }
        Mock -ModuleName ThemisRules Test-ThemisElevated { $true }
        Mock -ModuleName ThemisRules Get-ThemisRootCertificate { [pscustomobject]@{ Subject = 'CN=Bitdefender Personal CA.Net-Defender, O=Bitdefender'; RawData = 'AA==' } }
        Mock -ModuleName ThemisRules Set-ThemisRootCertificate { }
        $r = Invoke-ThemisRule -Type RootCertificate -Rule @{ ID = 'RC'; Name = 'x'; Thumbprint = ('A' * 40); Store = 'LocalMachine'; Ensure = 'Absent' } -Mode Enforce
        $r.Status | Should -Be 'Manual'
        $r.Reason | Should -Match 'antivirus'
        Should -Invoke -ModuleName ThemisRules Set-ThemisRootCertificate -Times 0 -Exactly
    }
}

Describe 'Get-ThemisServiceProgram' -Tag 'Windows', 'Slow' {
    It 'returns the program of <Line>' -TestCases @(
        @{ Line = '"C:\Program Files\App\svc.exe" -run'; Expected = 'C:\Program Files\App\svc.exe' }
        @{ Line = 'C:\Program Files\App\svc.exe -run'; Expected = 'C:\Program Files\App\svc.exe' }
        @{ Line = 'C:\App\svc -k netsvcs'; Expected = 'C:\App\svc' }
    ) {
        Get-ThemisServiceProgram $Line | Should -Be $Expected
    }

    It 'takes service objects from the pipeline' {
        @([pscustomobject]@{ PathName = 'C:\A\a.exe /x' }, [pscustomobject]@{ PathName = '"C:\B\b.exe"' }) | Get-ThemisServiceProgram | Should -Be @('C:\A\a.exe', 'C:\B\b.exe')
    }
}

Describe 'Signature cache' -Tag 'Windows', 'Slow' {
    BeforeEach {
        InModuleScope ThemisRules { $script:ThemisSignatureCache = @{ 'c:\app\svc.exe|100|638000000000000000' = 'Valid'; 'c:\app\bad.exe|5|638000000000000001' = 'NotSigned' } }
        $script:file = Join-Path $TestDrive 'signatures.json'
    }

    It 'saves the checked signatures and reads them back in another session' {
        Mock -ModuleName ThemisRules Test-ThemisElevated { $false }
        (Export-ThemisSignatureCache -Path $script:file).FullName | Should -Be $script:file
        InModuleScope ThemisRules { $script:ThemisSignatureCache = @{} }
        Import-ThemisSignatureCache -Path $script:file | Should -Be 2
        (InModuleScope ThemisRules { $script:ThemisSignatureCache['c:\app\svc.exe|100|638000000000000000'] }) | Should -Be 'Valid'
        Import-ThemisSignatureCache -Path (Join-Path $TestDrive 'none.json') | Should -Be 0
    }

    It 'is refused in an elevated session when users without elevation could change it, and when it is not a cache' {
        $null = Export-ThemisSignatureCache -Path $script:file
        Mock -ModuleName ThemisRules Test-ThemisElevated { $true }
        Mock -ModuleName ThemisRules Test-ThemisTrustedPath { $false }
        { Import-ThemisSignatureCache -Path $script:file } | Should -Throw '*does not trust it*'
        Mock -ModuleName ThemisRules Test-ThemisElevated { $false }
        Set-Content -Path $script:file -Value '{"Entries":{}}'
        { Import-ThemisSignatureCache -Path $script:file } | Should -Throw '*not a signature cache*'
    }
}

Describe 'BitLocker fact' -Tag 'Windows', 'Slow' {
    It 'trusts the BitLocker volume over the shell value, which can say off in an elevated session of another account' {
        InModuleScope ThemisRules {
            Resolve-ThemisBitLockerState -ShellState $false -Volume ([pscustomobject]@{ ProtectionStatus = 'On' }) | Should -BeTrue
            Resolve-ThemisBitLockerState -ShellState $true -Volume ([pscustomobject]@{ ProtectionStatus = 'Off' }) | Should -BeFalse
        }
    }

    It 'keeps the shell value when the volume could not be read' {
        InModuleScope ThemisRules {
            Resolve-ThemisBitLockerState -ShellState $true -Volume $null | Should -BeTrue
            Resolve-ThemisBitLockerState -ShellState $null -Volume $null | Should -BeNullOrEmpty
        }
    }
}

Describe 'BitLocker shell value: unknown is not off' -Tag 'Windows', 'Slow' {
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
