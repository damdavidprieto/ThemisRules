# Facts of the computer itself (3.4.0): DeviceModel, LastBootTime, Volumes and KeyboardDevices, read with simulated CIM and shell.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
}

Describe 'System facts in the catalog' -Tag 'Windows' {
    It 'lists each one with its own source and description' {
        $facts = Get-ThemisFact -ListAvailable
        ($facts | Where-Object Name -EQ 'DeviceModel').Source | Should -Be 'OS'
        ($facts | Where-Object Name -EQ 'LastBootTime').Source | Should -Be 'Boot'
        ($facts | Where-Object Name -EQ 'Volumes').Source | Should -Be 'Volumes'
        ($facts | Where-Object Name -EQ 'KeyboardDevices').Source | Should -Be 'Keyboards'
        ($facts | Where-Object Name -EQ 'Volumes').Description | Should -Match 'BitLocker'
    }
}

Describe 'DeviceModel fact' -Tag 'Windows' {
    It 'is the manufacturer and the model of Win32_ComputerSystem, trimmed' {
        Mock -ModuleName ThemisRules Get-CimInstance { [pscustomobject]@{ Manufacturer = 'LENOVO '; Model = '  20XW   Laptop '; PartOfDomain = $false } }
        $value = InModuleScope ThemisRules { (Read-ThemisOSFact).DeviceModel }
        $value | Should -Be 'LENOVO 20XW Laptop'
    }

    It 'is null when the manufacturer and the model are empty' {
        Mock -ModuleName ThemisRules Get-CimInstance { [pscustomobject]@{ Manufacturer = ' '; Model = ''; PartOfDomain = $false } }
        $value = InModuleScope ThemisRules { (Read-ThemisOSFact).DeviceModel }
        $value | Should -BeNullOrEmpty
    }

    It 'is null when the computer system cannot be read' {
        Mock -ModuleName ThemisRules Get-CimInstance { throw 'Access denied' }
        $value = InModuleScope ThemisRules { (Read-ThemisOSFact).DeviceModel }
        $value | Should -BeNullOrEmpty
    }
}

Describe 'LastBootTime fact' -Tag 'Windows' {
    It 'is the last boot time of Win32_OperatingSystem' {
        Mock -ModuleName ThemisRules Get-CimInstance { [pscustomobject]@{ LastBootUpTime = [datetime]'2026-12-01T08:30:00' } }
        $value = InModuleScope ThemisRules { (Read-ThemisBootFact).LastBootTime }
        $value | Should -BeOfType ([datetime])
        $value | Should -Be ([datetime]'2026-12-01T08:30:00')
    }

    It 'is null when the operating system cannot be read' {
        Mock -ModuleName ThemisRules Get-CimInstance { throw 'Access denied' }
        $value = InModuleScope ThemisRules { (Read-ThemisBootFact).LastBootTime }
        $value | Should -BeNullOrEmpty
    }
}

Describe 'KeyboardDevices fact' -Tag 'Windows' {
    It 'lists each connected keyboard with its name and device ID' {
        Mock -ModuleName ThemisRules Get-CimInstance { @(
                [pscustomobject]@{ Name = 'HID Keyboard Device'; DeviceID = 'HID\VID_046D&PID_C31C\1' }
                [pscustomobject]@{ Name = 'Standard PS/2 Keyboard'; DeviceID = 'ACPI\PNP0303\2' }
            ) }
        $keyboards = @((InModuleScope ThemisRules { Read-ThemisKeyboardFact }).KeyboardDevices)
        $keyboards.Count | Should -Be 2
        $keyboards[0].Name | Should -Be 'HID Keyboard Device'
        $keyboards[1].DeviceID | Should -Be 'ACPI\PNP0303\2'
    }

    It 'is an empty list when no keyboard is connected' {
        Mock -ModuleName ThemisRules Get-CimInstance { @() }
        $facts = InModuleScope ThemisRules { Read-ThemisKeyboardFact }
        ($null -eq $facts.KeyboardDevices) | Should -BeFalse -Because 'an empty list is an answer, not a failure'
        @($facts.KeyboardDevices).Count | Should -Be 0
    }

    It 'is null when the devices cannot be read' {
        Mock -ModuleName ThemisRules Get-CimInstance { throw 'Access denied' }
        $keyboards = (InModuleScope ThemisRules { Read-ThemisKeyboardFact }).KeyboardDevices
        $keyboards | Should -BeNullOrEmpty
        $keyboards | Should -Be $null
    }
}

Describe 'Volumes fact without elevation' -Tag 'Windows' {
    BeforeEach {
        Mock -ModuleName ThemisRules Test-ThemisElevated { $false }
        Mock -ModuleName ThemisRules Get-CimInstance {
            @(
                [pscustomobject]@{ DriveLetter = 'C:'; DeviceID = '\\?\Volume{1}\'; FileSystem = 'NTFS'; BootVolume = $true }
                [pscustomobject]@{ DriveLetter = 'E:'; DeviceID = '\\?\Volume{2}\'; FileSystem = 'exFAT'; BootVolume = $false }
                [pscustomobject]@{ DriveLetter = 'F:'; DeviceID = '\\?\Volume{3}\'; FileSystem = 'NTFS'; BootVolume = $false }
                [pscustomobject]@{ DriveLetter = $null; DeviceID = '\\?\Volume{4}\'; FileSystem = 'FAT32'; BootVolume = $false }
            )
        } -ParameterFilter { $ClassName -eq 'Win32_Volume' }
        Mock -ModuleName ThemisRules Get-ThemisVolumeShellProtection {
            if ($Root -eq 'C:\') { return 1 }
            if ($Root -eq 'E:\') { return 2 }
            return $null
        }
    }

    It 'reads the protection of each volume from Explorer, and skips volumes without a letter' {
        $volumes = @((InModuleScope ThemisRules { Read-ThemisVolumesFact }).Volumes)
        $volumes.Count | Should -Be 3
        ($volumes | Where-Object DriveLetter -EQ 'C:').Encrypted | Should -BeTrue
        ($volumes | Where-Object DriveLetter -EQ 'E:').Encrypted | Should -BeFalse
    }

    It 'is null for a volume that Explorer does not answer for' {
        $volumes = @((InModuleScope ThemisRules { Read-ThemisVolumesFact }).Volumes)
        ($volumes | Where-Object DriveLetter -EQ 'F:').Encrypted | Should -BeNullOrEmpty
    }

    It 'gives the device, the file system and whether it is the Windows volume' {
        $volumes = @((InModuleScope ThemisRules { Read-ThemisVolumesFact }).Volumes)
        $system = $volumes | Where-Object DriveLetter -EQ 'C:'
        $system.DeviceID | Should -Be '\\?\Volume{1}\'
        $system.FileSystem | Should -Be 'NTFS'
        $system.IsSystem | Should -BeTrue
        ($volumes | Where-Object DriveLetter -EQ 'E:').IsSystem | Should -BeFalse
    }
}

Describe 'Volumes fact with elevation' -Tag 'Windows' {
    BeforeEach {
        Mock -ModuleName ThemisRules Test-ThemisElevated { $true }
        Mock -ModuleName ThemisRules Get-CimInstance {
            @([pscustomobject]@{ DriveLetter = 'C:'; DeviceID = '\\?\Volume{1}\'; FileSystem = 'NTFS'; BootVolume = $true }
              [pscustomobject]@{ DriveLetter = 'E:'; DeviceID = '\\?\Volume{2}\'; FileSystem = 'NTFS'; BootVolume = $false })
        } -ParameterFilter { $ClassName -eq 'Win32_Volume' }
        Mock -ModuleName ThemisRules Get-CimInstance {
            @([pscustomobject]@{ DriveLetter = 'C:'; ProtectionStatus = 1 }
              [pscustomobject]@{ DriveLetter = 'E:'; ProtectionStatus = 0 })
        } -ParameterFilter { $ClassName -eq 'Win32_EncryptableVolume' }
        Mock -ModuleName ThemisRules Get-ThemisVolumeShellProtection { 1 }
    }

    It 'reads the protection from Win32_EncryptableVolume and does not ask Explorer' {
        $volumes = @((InModuleScope ThemisRules { Read-ThemisVolumesFact }).Volumes)
        ($volumes | Where-Object DriveLetter -EQ 'C:').Encrypted | Should -BeTrue
        ($volumes | Where-Object DriveLetter -EQ 'E:').Encrypted | Should -BeFalse
        Should -Invoke -ModuleName ThemisRules Get-ThemisVolumeShellProtection -Times 0 -Exactly
    }
}

Describe 'Volumes fact failures' -Tag 'Windows' {
    It 'is null when the volumes cannot be read' {
        Mock -ModuleName ThemisRules Get-CimInstance { throw 'Access denied' }
        $volumes = (InModuleScope ThemisRules { Read-ThemisVolumesFact }).Volumes
        $volumes | Should -BeNullOrEmpty
        $volumes | Should -Be $null
    }

    It 'is an empty list when no volume has a letter' {
        Mock -ModuleName ThemisRules Test-ThemisElevated { $false }
        Mock -ModuleName ThemisRules Get-CimInstance { @([pscustomobject]@{ DriveLetter = $null; DeviceID = 'x'; FileSystem = ''; BootVolume = $false }) }
        $volumes = (InModuleScope ThemisRules { Read-ThemisVolumesFact }).Volumes
        @($volumes).Count | Should -Be 0
    }
}
