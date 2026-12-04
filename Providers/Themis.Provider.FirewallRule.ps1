# ThemisRules FirewallRule provider: one Windows Firewall rule for a program, owned by ThemisRules.
#
#   DisplayName  Name of the rule. Themis only touches rules in its own group (ThemisRules), so a rule of
#                Windows or of another program with the same name is never changed or removed.
#   Program      Path of the program; environment variables such as %SystemRoot% are allowed.
#   Direction    Outbound (default) or Inbound.
#   Action       Block (default) or Allow.
#   Ensure       Present (default) or Absent.
# For example, blocking outbound connections of mshta.exe or wscript.exe stops a script from downloading the rest
# of an attack. Changing firewall rules needs an elevated session.

$script:ThemisFirewallGroup = 'ThemisRules'

function Get-ThemisFirewallRuleList {
    <#
    .SYNOPSIS
        The rules of the ThemisRules group, read once per run with one CIM query. Get-NetFirewallRule takes about half a
        second on every call, however it filters, so the rules of a run are read together. Set-ThemisFirewallRule forgets them.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()
    if (-not $script:ThemisRunCache.ContainsKey('FirewallRuleList')) {
        $script:ThemisRunCache['FirewallRuleList'] = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetFirewallRule -Filter "RuleGroup='$script:ThemisFirewallGroup'" -ErrorAction Stop |
                Where-Object { $_.RuleGroup -eq $script:ThemisFirewallGroup })
    }
    return $script:ThemisRunCache['FirewallRuleList']
}

function ConvertTo-ThemisFirewallValue {
    <#
    .SYNOPSIS
        The name of a firewall rule value from CIM: a number is looked up in the names, text is kept as it is.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param($Value, [hashtable]$Names)
    $text = "$Value"
    if ($Names.ContainsKey($text)) { return $Names[$text] }
    return $text
}

function Get-ThemisFirewallRule {
    <#
    .SYNOPSIS
        The ThemisRules firewall rule with that name ({ Direction; Action; Program; Enabled }), or $null. Separate so the tests can mock it.
    .DESCRIPTION
        The rule is looked up in the run's list. Its program comes from the application filter, read through CIM by the rule's instance ID (the cmdlet only when CIM does not give one filter).
        A rule that is missing reads no program at all.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$DisplayName)

    $rule = Get-ThemisFirewallRuleList | Where-Object { $_.DisplayName -eq $DisplayName } | Select-Object -First 1
    if (-not $rule) { return $null }
    # The program: the application filter with the rule's instance ID, read through CIM (the cmdlet takes over a second).
    # The cmdlet is the fallback for a rule whose filter CIM does not give as exactly one.
    $id = "$($rule.InstanceID)" -replace "'", "\'"
    $filters = @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetApplicationFilter -Filter "InstanceID='$id'" -ErrorAction SilentlyContinue)
    if ($filters.Count -eq 1) { $program = "$($filters[0].AppPath)" }
    else { $app = $rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue; $program = "$($app.Program)" }

    # CIM gives some rules their values as numbers and others as text: the same names as the cmdlet shows.
    $direction = ConvertTo-ThemisFirewallValue -Value $rule.Direction -Names @{ '1' = 'Inbound'; '2' = 'Outbound' }
    $action = ConvertTo-ThemisFirewallValue -Value $rule.Action -Names @{ '2' = 'Allow'; '4' = 'Block' }
    return [pscustomobject]@{ Direction = $direction; Action = $action; Program = $program; Enabled = "$($rule.Enabled)" -in 'True', '1' }
}

function Set-ThemisFirewallRule {
    <#
    .SYNOPSIS
        Creates (replacing any ThemisRules rule with the same name) or removes a ThemisRules firewall rule.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [Parameter(Mandatory = $true)][ValidateSet('Present', 'Absent')][string]$Ensure,
        [string]$Program,
        [string]$Direction = 'Outbound',
        [string]$Action = 'Block'
    )

    if (-not $PSCmdlet.ShouldProcess($DisplayName, "Make the firewall rule $Ensure")) { return }
    Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue | Where-Object Group -EQ $script:ThemisFirewallGroup | Remove-NetFirewallRule -ErrorAction Stop
    $script:ThemisRunCache.Remove('FirewallRuleList')
    if ($Ensure -eq 'Present') {
        $null = New-NetFirewallRule -DisplayName $DisplayName -Group $script:ThemisFirewallGroup -Program $Program -Direction $Direction -Action $Action -Profile Any -Enabled True -ErrorAction Stop
    }
}

function Invoke-ThemisFirewallRuleRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory = $true)][PSCustomObject]$Rule, [Parameter(Mandatory = $true)][string]$Mode)

    $result = New-ThemisProviderResult
    $name = "$($Rule.DisplayName)"
    $ensure = if ($Rule.Ensure) { "$($Rule.Ensure)" } else { 'Present' }
    $direction = if ($Rule.Direction) { "$($Rule.Direction)" } else { 'Outbound' }
    $action = if ($Rule.Action) { "$($Rule.Action)" } else { 'Block' }
    $program = "$($Rule.Program)"
    $problem = $null
    if ($name -notmatch '^[\w .,()+-]{1,200}$') { $problem = "DisplayName must be a plain name: '$name'." }
    elseif ($ensure -notin 'Present', 'Absent') { $problem = "Ensure must be Present or Absent: '$ensure'." }
    elseif ($direction -notin 'Outbound', 'Inbound') { $problem = "Direction must be Outbound or Inbound: '$direction'." }
    elseif ($action -notin 'Block', 'Allow') { $problem = "Action must be Block or Allow: '$action'." }
    elseif ($ensure -eq 'Present' -and $program -notmatch '^(%\w+%|[A-Za-z]:)\\[^"<>|*?]+\.exe$') { $problem = "Program must be the full path of an .exe (environment variables allowed): '$program'." }
    if ($problem) { $result.Status = 'Error'; $result.Reason = $problem; return $result }

    try {
        $current = Get-ThemisFirewallRule -DisplayName $name
        $result.Actual = if ($current) { "$($current.Action) $($current.Direction) $($current.Program)" } else { 'Missing' }
        $result.Data = @{ Exists = [bool]$current; Rule = $current }
        $same = $current -and $current.Enabled -and $current.Direction -eq $direction -and $current.Action -eq $action -and
            [string]::Equals([Environment]::ExpandEnvironmentVariables($current.Program), [Environment]::ExpandEnvironmentVariables($program), 'OrdinalIgnoreCase')
        $compliant = if ($ensure -eq 'Present') { [bool]$same } else { -not $current }
        if ($compliant) {
            $result.Status = 'Compliant'
            $result.IsCompliant = $true
            $result.Reason = if ($ensure -eq 'Present') { "Firewall rule '$name' is in place ($action $direction for $program)." } else { "There is no ThemisRules firewall rule '$name'." }
            return $result
        }
        $result.Status = 'Non-Compliant'
        $result.Reason = if ($ensure -eq 'Present') { "Firewall rule '$name' $(if ($current) { 'is different' } else { 'is missing' }); required: $action $direction for $program." } else { "Firewall rule '$name' exists; required: none." }
        if ($Mode -ne 'Enforce') { return $result }
        if (-not (Test-ThemisElevated)) {
            $result.Status = 'NeedsElevation'
            $result.Reason = 'Changing firewall rules requires an elevated session (Run as administrator).'
            return $result
        }

        Set-ThemisFirewallRule -DisplayName $name -Ensure $ensure -Program $program -Direction $direction -Action $action -Confirm:$false
        $after = Get-ThemisFirewallRule -DisplayName $name
        $ok = if ($ensure -eq 'Present') { $after -and $after.Action -eq $action -and $after.Direction -eq $direction } else { -not $after }
        if (-not $ok) {
            $result.Status = 'EnforceFailed'
            $result.Reason = "Firewall rule '$name' did not change."
            return $result
        }
        $result.Previous = if ($current) { [ordered]@{ DisplayName = $name; Ensure = 'Present'; Program = $current.Program; Direction = $current.Direction; Action = $current.Action } }
        else { [ordered]@{ DisplayName = $name; Ensure = 'Absent' } }
        $result.Status = 'Fixed'
        $result.IsCompliant = $true
        $result.Reason = if ($ensure -eq 'Present') { "Firewall rule '$name' now does $action $direction for $program." } else { "Firewall rule '$name' removed." }
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }
    return $result
}
