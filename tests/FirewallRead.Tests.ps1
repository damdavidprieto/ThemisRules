# Reading the ThemisRules firewall rules: one CIM query per run, and the program through CIM.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
}

Describe 'Reading ThemisRules firewall rules' -Tag 'Windows' {
    BeforeEach {
        InModuleScope ThemisRules { $script:ThemisRunCache = @{} }
        Mock -ModuleName ThemisRules Get-CimInstance {
            if ($ClassName -eq 'MSFT_NetApplicationFilter') {
                @([pscustomobject]@{ AppPath = '%SystemRoot%\system32\mshta.exe' })
            }
            else {
                @([pscustomobject]@{ DisplayName = 'Bloquear mshta'; RuleGroup = 'ThemisRules'; InstanceID = '{3500cbfc}'; Direction = 'Outbound'; Action = 'Block'; Enabled = 'True' },
                  [pscustomobject]@{ DisplayName = 'Regla de Windows'; RuleGroup = 'Windows'; InstanceID = '{1111}'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True' })
            }
        }
    }

    It 'gives the rule of the ThemisRules group with its program, and reads the group once per run' {
        InModuleScope ThemisRules {
            $first = Get-ThemisFirewallRule -DisplayName 'Bloquear mshta'
            $second = Get-ThemisFirewallRule -DisplayName 'Bloquear mshta'
            $first.Direction | Should -Be 'Outbound'
            $first.Action | Should -Be 'Block'
            $first.Enabled | Should -BeTrue
            $first.Program | Should -Be '%SystemRoot%\system32\mshta.exe'
            $second.Program | Should -Be $first.Program
        }
        Should -Invoke -ModuleName ThemisRules Get-CimInstance -Times 1 -Exactly -ParameterFilter { $ClassName -eq 'MSFT_NetFirewallRule' }
    }

    It 'leaves out rules of other groups and gives nothing for a rule that is missing' {
        InModuleScope ThemisRules {
            Get-ThemisFirewallRule -DisplayName 'Regla de Windows' | Should -BeNullOrEmpty
            Get-ThemisFirewallRule -DisplayName 'No existe' | Should -BeNullOrEmpty
        }
    }
}

Describe 'Firewall values from CIM' -Tag 'Windows' {
    It 'gives the names of the numbers CIM uses, and keeps text as it is' {
        InModuleScope ThemisRules {
            ConvertTo-ThemisFirewallValue -Value ([uint16]2) -Names @{ '1' = 'Inbound'; '2' = 'Outbound' } | Should -Be 'Outbound'
            ConvertTo-ThemisFirewallValue -Value ([uint16]4) -Names @{ '2' = 'Allow'; '4' = 'Block' } | Should -Be 'Block'
            ConvertTo-ThemisFirewallValue -Value 'Allow' -Names @{ '2' = 'Allow' } | Should -Be 'Allow'
        }
    }
}
