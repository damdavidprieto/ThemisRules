# PhysicalDisks fact: a stable Id, the slot of an external disk, the volumes, and no serial numbers.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1') -Force
}

Describe 'PhysicalDisks fact' {
    It 'gives the same 16-character Id to a disk in two slots, and the slot from the device path' {
        InModuleScope ThemisRules {
            $one = @(ConvertTo-ThemisPhysicalDisk -Disks @([pscustomobject]@{ Model = 'Cofre'; Size = 1000; Bus = 'USB'; Guid = '{11111111-2222-3333-4444-555555555555}'; Signature = ''; PnpId = 'USBSTOR\DISK&VEN_X&PROD_Y\B530&00000001'; Virtual = $false; Volumes = @('E: COFRE') }))
            $two = @(ConvertTo-ThemisPhysicalDisk -Disks @([pscustomobject]@{ Model = 'Cofre'; Size = 1000; Bus = 'USB'; Guid = '{11111111-2222-3333-4444-555555555555}'; Signature = ''; PnpId = 'USBSTOR\DISK&VEN_X&PROD_Y\B530&00000002'; Virtual = $false; Volumes = @('F: DATOS') }))
            $one[0].Id | Should -Match '^[0-9A-F]{16}$'
            $one[0].Id | Should -Be $two[0].Id
            $one[0].Slot | Should -Be 2
            $two[0].Slot | Should -Be 3
        }
    }

    It 'leaves out virtual disks and keeps no serial numbers' {
        InModuleScope ThemisRules {
            $out = @(ConvertTo-ThemisPhysicalDisk -Disks @([pscustomobject]@{ Model = 'Microsoft Virtual Disk'; Size = 10; Bus = 'File Backed Virtual'; Guid = '{9}'; Signature = ''; PnpId = ''; Virtual = $true; Volumes = @() }))
            $out.Count | Should -Be 0
            $disk = @(ConvertTo-ThemisPhysicalDisk -Disks @([pscustomobject]@{ Model = 'Disco'; Size = 5; Bus = 'SATA'; Guid = '{7}'; Signature = ''; PnpId = ''; Virtual = $false; Volumes = @() }))
            $disk[0].PSObject.Properties.Name | Should -Not -Contain 'SerialNumber'
            $disk[0].Slot | Should -BeNullOrEmpty
            $disk[0].External | Should -BeFalse
        }
    }

    It 'identifies a disk without GUID by its MBR signature, and without either by no Id' {
        InModuleScope ThemisRules {
            Get-ThemisDiskId -Guid '' -Signature '123456' | Should -Match '^[0-9A-F]{16}$'
            Get-ThemisDiskId -Guid '' -Signature '' | Should -BeNullOrEmpty
        }
    }

    It 'joins the volumes of a disk in one text' {
        InModuleScope ThemisRules {
            $disk = @(ConvertTo-ThemisPhysicalDisk -Disks @([pscustomobject]@{ Model = 'Disco'; Size = 5; Bus = 'SATA'; Guid = '{8}'; Signature = ''; PnpId = ''; Virtual = $false; Volumes = @('C:', 'D: DATOS') }))
            $disk[0].Volumes | Should -Be 'C:, D: DATOS'
        }
    }
}

Describe 'PhysicalDisks fact on two disks of one enclosure' {
    It 'gives the two external disks the slots 1 and 2, matched by disk number and index' {
        Mock -ModuleName ThemisRules Get-Disk {
            @([pscustomobject]@{ Number = 1; FriendlyName = 'USB3.0 DEVICE'; Size = 1000; BusType = 'USB'; Guid = '{AAAA0001}'; Signature = 0 },
              [pscustomobject]@{ Number = 2; FriendlyName = 'USB3.0 DEVICE'; Size = 1000; BusType = 'USB'; Guid = '{AAAA0002}'; Signature = 0 })
        }
        Mock -ModuleName ThemisRules Get-CimInstance {
            if ($ClassName -eq 'Win32_DiskDrive') {
                @([pscustomobject]@{ Index = 2; PNPDeviceID = 'SCSI\DISK&VEN_USB3.0\7&32A9A645&0&000001'; Model = 'USB3.0'; Size = 1000; InterfaceType = 'USB'; Signature = 0 },
                  [pscustomobject]@{ Index = 1; PNPDeviceID = 'SCSI\DISK&VEN_USB3.0\7&32A9A645&0&000000'; Model = 'USB3.0'; Size = 1000; InterfaceType = 'USB'; Signature = 0 })
            }
        }
        Mock -ModuleName ThemisRules Get-CimAssociatedInstance { @() }
        $facts = InModuleScope ThemisRules { Read-ThemisDiskFact }
        $disks = @($facts.PhysicalDisks | Sort-Object Slot)
        $disks.Count | Should -Be 2
        $disks[0].Slot | Should -Be 1
        $disks[1].Slot | Should -Be 2
        $disks[0].External | Should -BeTrue
        $disks[0].Id | Should -Not -Be $disks[1].Id
    }
}
