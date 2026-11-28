# ThemisRules 2.1.1: BitLockerSystemDrive from BitLocker itself when the session is elevated.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1') -Force
}

Describe 'BitLocker fact' {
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
