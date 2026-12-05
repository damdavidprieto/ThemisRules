# ServiceCheck rules: states, the rule outcomes, and that Enforce never changes a service.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
}

Describe 'ServiceCheck rules' -Tag 'CrossPlatform' {
    It 'is Compliant when the service matches every field' {
        Mock -ModuleName ThemisRules Get-ThemisServiceCheckState { @{ Installed = $true; StartMode = 'Auto'; Running = $true; HasRecovery = $true; Signer = 'Microsoft Corporation' } }
        $r = Invoke-ThemisRule -Type ServiceCheck -Rule @{ ID = 'SC-1'; Name = 'Dnscache'; StartMode = 'Auto'; Running = $true; Recovery = $true; Signer = 'Microsoft' } -Mode Audit
        $r.Status | Should -Be 'Compliant'
        $r.IsCompliant | Should -BeTrue
        $r.Actual | Should -Match 'StartMode=Auto'
    }

    It 'is Non-Compliant with the current value in plain text' {
        Mock -ModuleName ThemisRules Get-ThemisServiceCheckState { @{ Installed = $true; StartMode = 'Manual'; Running = $true; HasRecovery = $true; Signer = 'Microsoft Corporation' } }
        $r = Invoke-ThemisRule -Type ServiceCheck -Rule @{ ID = 'SC-2'; Name = 'Dnscache'; StartMode = 'Auto' } -Mode Audit
        $r.Status | Should -Be 'Non-Compliant'
        $r.Reason | Should -Match 'start mode is Manual'
    }

    It 'is NotApplicable when the service is not installed and AppliesIfInstalled is set' {
        Mock -ModuleName ThemisRules Get-ThemisServiceCheckState { @{ Installed = $false; StartMode = $null; Running = $null; HasRecovery = $null; Signer = $null } }
        $r = Invoke-ThemisRule -Type ServiceCheck -Rule @{ ID = 'SC-3'; Name = 'Spooler'; AppliesIfInstalled = $true; StartMode = 'Auto' } -Mode Audit
        $r.Status | Should -Be 'NotApplicable'
        $r.IsCompliant | Should -BeTrue
    }

    It 'is Non-Compliant when the service is missing and the rule does not say it may be missing' {
        Mock -ModuleName ThemisRules Get-ThemisServiceCheckState { @{ Installed = $false; StartMode = $null; Running = $null; HasRecovery = $null; Signer = $null } }
        (Invoke-ThemisRule -Type ServiceCheck -Rule @{ ID = 'SC-4'; Name = 'Spooler'; StartMode = 'Auto' } -Mode Audit).Status | Should -Be 'Non-Compliant'
    }

    It 'is Unknown, not Non-Compliant, when a value cannot be read' {
        Mock -ModuleName ThemisRules Get-ThemisServiceCheckState { @{ Installed = $true; StartMode = 'Auto'; Running = $true; HasRecovery = $true; Signer = $null } }
        $r = Invoke-ThemisRule -Type ServiceCheck -Rule @{ ID = 'SC-5'; Name = 'Dnscache'; Signer = 'Microsoft' } -Mode Audit
        $r.Status | Should -Be 'Unknown'
    }

    It 'never changes the service: a non-compliant rule in Enforce is Manual' {
        Mock -ModuleName ThemisRules Get-ThemisServiceCheckState { @{ Installed = $true; StartMode = 'Manual'; Running = $true; HasRecovery = $true; Signer = 'Microsoft Corporation' } }
        (Invoke-ThemisRule -Type ServiceCheck -Rule @{ ID = 'SC-6'; Name = 'Dnscache'; StartMode = 'Auto' } -Mode Enforce).Status | Should -Be 'Manual'
    }

    It 'takes the program out of a service command line' {
        InModuleScope ThemisRules {
            Get-ThemisServiceExecutable -PathName '"C:\Program Files\App\app.exe" -service' | Should -Be 'C:\Program Files\App\app.exe'
            Get-ThemisServiceExecutable -PathName 'C:\Windows\system32\svchost.exe -k netsvcs' | Should -Be 'C:\Windows\system32\svchost.exe'
        }
    }
}
