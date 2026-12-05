# Reports: severity scores, other languages, and grouping.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../ThemisRules.psd1')
}

Describe 'Severity, references and scores' -Tag 'Windows' {
    It 'adds Severity (Medium when not given) and References to the results, and warns about an unknown severity' -Skip:(-not $IsWindows) {
        New-Item -Path 'TestRegistry:\Sev' -Force | Out-Null
        $r = Invoke-ThemisRule -Type Registry -Rule @{ ID = 'S1'; Name = 'x'; Path = 'TestRegistry:\Sev'; ValueName = 'X'; Value = 1; Type = 'DWord'; Severity = 'High'; References = @('CIS 1.1.1') }
        $r.Severity | Should -Be 'High'
        $r.References | Should -Be @('CIS 1.1.1')
        (Invoke-ThemisRule -Type Registry -Rule @{ ID = 'S2'; Name = 'x'; Path = 'TestRegistry:\Sev'; ValueName = 'X'; Value = 1; Type = 'DWord' }).Severity | Should -Be 'Medium'
        $odd = Invoke-ThemisRule -Type Registry -Rule @{ ID = 'S3'; Name = 'x'; Path = 'TestRegistry:\Sev'; ValueName = 'X'; Value = 1; Type = 'DWord'; Severity = 'Huge' } -WarningVariable warned -WarningAction SilentlyContinue
        $odd.Severity | Should -Be 'Medium'
        "$warned" | Should -Match 'unknown Severity'
    }

    It 'checks Severity in Test-ThemisPolicy and accepts References on any rule' {
        $policy = Join-Path $TestDrive 'severity.json'
        @{
            Meta         = @{ Name = 'Severity'; Version = '1.0.0' }
            ServiceRules = @(
                @{ ID = 'V1'; Name = 'RemoteRegistry'; StartupType = 'Disabled'; Severity = 'High'; References = @('CIS 5.1') }
                @{ ID = 'V2'; Name = 'Spooler'; StartupType = 'Disabled'; Severity = 'Urgent' }
            )
        } | ConvertTo-Json -Depth 6 | Set-Content -Path $policy
        $problems = @(Test-ThemisPolicy -Path $policy)
        $problems.Count | Should -Be 1
        $problems[0].ID | Should -Be 'V2'
        $problems[0].Problem | Should -Match 'Severity'
    }

    It 'weighs the score by severity and leaves exceptions out of it' {
        $results = @(
            [pscustomobject]@{ Policy = 'P'; ID = 'A'; Severity = 'Critical'; Status = 'Non-Compliant'; IsCompliant = $false }
            [pscustomobject]@{ Policy = 'P'; ID = 'B'; Severity = 'Low'; Status = 'Compliant'; IsCompliant = $true }
            [pscustomobject]@{ Policy = 'P'; ID = 'C'; Severity = 'Medium'; Status = 'Compliant'; IsCompliant = $true }
            [pscustomobject]@{ Policy = 'P'; ID = 'D'; Severity = 'High'; Status = 'Excepted'; IsCompliant = $false }
        )
        $file = $results | Export-ThemisReport -Path (Join-Path $TestDrive 'score.json')
        $summary = (Get-Content $file.FullName -Raw | ConvertFrom-Json).Summary
        $summary.Excepted | Should -Be 1
        $summary.Score | Should -Be 66.7
        # Compliant weight 1 + 2 out of 4 + 1 + 2.
        $summary.WeightedScore | Should -Be 42.9
        $summary.NonCompliantBySeverity.Critical | Should -Be 1
        $html = $results | Export-ThemisReport -Path (Join-Path $TestDrive 'score.html')
        Get-Content $html.FullName -Raw | Should -Match 'Weighted by severity: <strong>42.9%'
    }
}

Describe 'Reports in another language' -Tag 'Windows' {
    BeforeAll {
        $script:results = @(
            [pscustomobject]@{ Policy = 'P'; ID = 'A'; Type = 'Registry'; Name = 'Uno'; Severity = 'High'; Status = 'Non-Compliant'; IsCompliant = $false; Reason = 'mal'; Category = '<b>Red</b>' }
            [pscustomobject]@{ Policy = 'P'; ID = 'B'; Type = 'Service'; Name = 'Dos'; Severity = 'Low'; Status = 'Compliant'; IsCompliant = $true; Reason = 'bien'; Category = 'Sistema' }
        )
    }

    It 'uses the title, language, labels, value labels and columns given, and encodes all of them' {
        $file = $script:results | Export-ThemisReport -Path (Join-Path $TestDrive 'es.html') -Title 'Informe <de> seguridad' -Language es `
            -Columns ID, Category, Name, Status -Labels @{ Compliance = 'Cumplimiento'; Of = 'de'; Rules = 'reglas'; Category = 'Zona'; Status = 'Estado' } `
            -ValueLabels @{ Compliant = 'Cumple'; 'Non-Compliant' = 'No cumple'; High = 'Alta' }
        $html = Get-Content $file.FullName -Raw -Encoding UTF8
        $html | Should -Match '<html lang="es">'
        $html | Should -Match '<title>Informe &lt;de&gt; seguridad</title>'
        $html | Should -Match 'Cumplimiento: <strong>50%</strong> \(1 de 2 reglas\)'
        $html | Should -Match '<th>ID</th><th>Zona</th><th>Name</th><th>Estado</th>'
        $html | Should -Match '<td>&lt;b&gt;Red&lt;/b&gt;</td>'
        $html | Should -Match '<td>No cumple</td>'
        $html | Should -Match '1 Alta'
        $html | Should -Match 'td:nth-child\(4\)\{color'
        $html | Should -Not -Match '<b>Red'
    }

    It 'keeps the English report by default' {
        $html = Get-Content ($script:results | Export-ThemisReport -Path (Join-Path $TestDrive 'en.html')).FullName -Raw
        $html | Should -Match '<html lang="en"><head><meta charset="utf-8"><title>ThemisRules report</title>'
        $html | Should -Match '<th>ID</th><th>Type</th><th>Name</th><th>Level</th><th>Severity</th><th>Status</th><th>Reason</th>'
    }
}

Describe 'Export-ThemisReport -GroupBy' -Tag 'Windows' {
    It 'writes a header row per group, in order, with its count of compliant rules' {
        $results = @(
            [pscustomobject]@{ Policy = 'Test'; ID = 'A1'; Type = 'Registry'; Name = 'a'; MacroLevel = 'L1'; Severity = 'Medium'; Status = 'Compliant'; Reason = 'ok'; IsCompliant = $true; Category = 'Beta' }
            [pscustomobject]@{ Policy = 'Test'; ID = 'A2'; Type = 'Registry'; Name = 'b'; MacroLevel = 'L1'; Severity = 'Medium'; Status = 'Non-Compliant'; Reason = 'no'; IsCompliant = $false; Category = 'Alfa' }
            [pscustomobject]@{ Policy = 'Test'; ID = 'A3'; Type = 'Registry'; Name = 'c'; MacroLevel = 'L1'; Severity = 'Medium'; Status = 'Compliant'; Reason = 'ok'; IsCompliant = $true; Category = 'Alfa' }
        )
        $path = Join-Path $TestDrive 'grouped.html'
        $results | Export-ThemisReport -Path $path -GroupBy Category | Out-Null
        $html = Get-Content -LiteralPath $path -Raw
        $alfa = $html.IndexOf('Alfa: ')
        $beta = $html.IndexOf('Beta: ')
        $alfa | Should -BeGreaterThan -1
        $beta | Should -BeGreaterThan $alfa
        $html | Should -Match 'Alfa: 1 of 2 rules'
        $html | Should -Match 'Beta: 1 of 1 rules'
    }
}

Describe 'Compare-ThemisResult -Path' -Tag 'Windows' {
    It 'writes the changes as an HTML page with the values encoded' {
        $before = @([pscustomobject]@{ ID = 'A'; Type = 'Registry'; Name = 'a <b>'; Status = 'Compliant'; IsCompliant = $true; Reason = 'ok' })
        $after = @([pscustomobject]@{ ID = 'A'; Type = 'Registry'; Name = 'a <b>'; Status = 'Non-Compliant'; IsCompliant = $false; Reason = 'changed & lost' })
        $file = Join-Path $TestDrive 'changes.html'
        $result = Compare-ThemisResult -Reference $before -Difference $after -Path $file
        $result.Name | Should -Be 'changes.html'
        $html = Get-Content -LiteralPath $file -Raw
        $html | Should -Match '1 Drifted'
        $html | Should -Match 'a &lt;b&gt;'
        $html | Should -Match 'changed &amp; lost'
    }
}
