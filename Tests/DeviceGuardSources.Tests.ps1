# DeviceGuard facts: the DMA and Thunderbolt facts have their own sources, so the others do not pay for them.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1') -Force
}

Describe 'Fact sources of the DeviceGuard family' {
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