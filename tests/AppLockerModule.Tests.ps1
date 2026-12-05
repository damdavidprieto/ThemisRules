# The AppLocker module is loaded once, with -SkipEditionCheck, so PowerShell 7 does not start it in a Windows PowerShell session.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
}

Describe 'AppLocker module loading' -Tag 'Windows', 'Slow' {
    It 'imports the module with -SkipEditionCheck when it is not loaded yet' {
        Mock -ModuleName ThemisRules Get-Module { $null }
        Mock -ModuleName ThemisRules Import-Module { }
        InModuleScope ThemisRules { Import-ThemisAppLockerModule }
        Should -Invoke -ModuleName ThemisRules Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'AppLocker' -and $SkipEditionCheck }
    }

    It 'does not import it again when it is already loaded' {
        Mock -ModuleName ThemisRules Get-Module { [pscustomobject]@{ Name = 'AppLocker' } }
        Mock -ModuleName ThemisRules Import-Module { }
        InModuleScope ThemisRules { Import-ThemisAppLockerModule }
        Should -Invoke -ModuleName ThemisRules Import-Module -Times 0 -Exactly
    }
}
