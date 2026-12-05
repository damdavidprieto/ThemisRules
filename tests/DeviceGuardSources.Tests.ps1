# DeviceGuard facts: the DMA and Thunderbolt facts have their own sources, so the others do not pay for them.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
}

Describe 'Fact sources of the DeviceGuard family' -Tag 'Windows' {
    It 'reads the DMA and Thunderbolt facts from their own sources' {
        InModuleScope ThemisRules {
            $script:ThemisFactCatalog.KernelDmaProtection.Source | Should -Be 'DmaGuard'
            $script:ThemisFactCatalog.HasDmaPorts.Source | Should -Be 'Thunderbolt'
            $script:ThemisFactCatalog.HvciRunning.Source | Should -Be 'DeviceGuard'
        }
    }

    It 'keeps the DMA fact out of the DeviceGuard reader' {
        Mock -ModuleName ThemisRules Get-CimInstance { $null }
        $keys = InModuleScope ThemisRules { @((Read-ThemisDeviceGuardFact).Keys) }
        $keys | Should -Not -Contain 'KernelDmaProtection'
        $keys | Should -Not -Contain 'HasDmaPorts'
        $keys | Should -Contain 'HvciRunning'
    }
}

Describe 'Kernel stack protection fact (KernelStackProtection)' -Tag 'Windows' {
    It 'is a Device Guard fact, listed with its description' {
        $fact = Get-ThemisFact -ListAvailable | Where-Object Name -EQ 'KernelStackProtection'
        $fact.Source | Should -Be 'DeviceGuard'
        $fact.Description | Should -Match 'stack protection'
    }

    It 'is true when the kernel stack protection service (5) is running' {
        Mock -ModuleName ThemisRules Get-CimInstance { [pscustomobject]@{ SecurityServicesRunning = @(1, 2, 5); VirtualizationBasedSecurityStatus = 2; AvailableSecurityProperties = @(1, 2, 5) } }
        $value = InModuleScope ThemisRules { (Read-ThemisDeviceGuardFact).KernelStackProtection }
        $value | Should -BeTrue
    }

    It 'is false when the service is not running, and the other facts come from the same read' {
        Mock -ModuleName ThemisRules Get-CimInstance { [pscustomobject]@{ SecurityServicesRunning = @(1, 2); VirtualizationBasedSecurityStatus = 2; AvailableSecurityProperties = @(1) } }
        $facts = InModuleScope ThemisRules { Read-ThemisDeviceGuardFact }
        $facts.KernelStackProtection | Should -BeFalse
        $facts.HvciRunning | Should -BeTrue
        Should -Invoke -ModuleName ThemisRules Get-CimInstance -Times 1 -Exactly
    }

    It 'is null when the Device Guard instance cannot be read' {
        Mock -ModuleName ThemisRules Get-CimInstance { throw 'Access denied' }
        $value = InModuleScope ThemisRules { (Read-ThemisDeviceGuardFact).KernelStackProtection }
        $value | Should -BeNullOrEmpty
    }
}
