# ThemisRules UserRights provider: User Rights Assignment of the local security policy (secedit).
#
# Principals are SIDs only (for example S-1-5-32-544 for Administrators): names depend on the
# Windows language and could not be validated. Comparison:
#   Equal     the right is held by exactly these principals (an empty list means nobody)
#   Includes  these principals must hold the right (others may too), e.g. deny rights
#   Excludes  none of these principals may hold the right
# On domain-joined machines Group Policy usually defines user rights and overrides local changes.

function Get-ThemisUserRightProblem {
    <#
    .SYNOPSIS
        Why a user right rule cannot be evaluated, or $null when it can.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][string]$Right, [Parameter(Mandatory = $true)][string]$Comparison, [string[]]$Wanted)

    if ($Right -notmatch '^Se[A-Za-z]+(Privilege|Right)$') {
        return "Right must be a user right constant such as SeDebugPrivilege or SeNetworkLogonRight: '$Right'."
    }
    if ($Comparison -notin 'Equal', 'Includes', 'Excludes') {
        return "Comparison must be Equal, Includes or Excludes: '$Comparison'."
    }
    $badSid = @($Wanted | Where-Object { $_ -notmatch '^S-1-[0-9]+(-[0-9]+)+$' })
    if ($badSid) {
        return "Principals must be SIDs such as S-1-5-32-544, not names: '$($badSid -join "', '")'."
    }
    return $null
}

function Get-ThemisUserRightDetail {
    <#
    .SYNOPSIS
        What is wrong with a right, in words: the missing principals, the extra ones, or the ones that must not hold it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Right,
        [Parameter(Mandatory = $true)][string]$Comparison,
        [string[]]$Missing,
        [string[]]$Extra,
        [string[]]$Present
    )

    $details = @()
    if ($Comparison -ne 'Excludes' -and $Missing) { $details += "missing $($Missing -join ', ')" }
    if ($Comparison -eq 'Equal' -and $Extra) { $details += "not allowed $($Extra -join ', ')" }
    if ($Comparison -eq 'Excludes' -and $Present) { $details += "must not include $($Present -join ', ')" }
    return "${Right}: $($details -join '; ')."
}

function Get-ThemisUserRightTarget {
    <#
    .SYNOPSIS
        The principals the right must be given to, for a comparison, so that Enforce makes the rule comply.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)][string]$Comparison,
        [string[]]$Wanted,
        [string[]]$Current,
        [string[]]$Missing
    )

    switch ($Comparison) {
        'Equal' { $Wanted }
        'Includes' { @($Current) + $Missing }
        'Excludes' { $Current | Where-Object { $_ -notin $Wanted } }
    }
}

function Invoke-ThemisUserRightsRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $result = New-ThemisProviderResult
    $right = "$($Rule.Right)"
    $comparison = if ($Rule.Comparison) { "$($Rule.Comparison)" } else { 'Equal' }
    $wanted = @($Rule.Principals | Where-Object { "$_" } | ForEach-Object { "$_".ToUpperInvariant() })
    $problem = Get-ThemisUserRightProblem -Right $right -Comparison $comparison -Wanted $wanted
    if ($problem) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason $problem
        return $result
    }
    if (-not (Test-ThemisElevated)) {
        Set-ThemisProviderStatus -Result $result -Status 'NeedsElevation' -Reason 'Reading user rights requires an elevated session (Run as administrator).'
        return $result
    }

    try {
        $rights = Get-ThemisUserRight
        $current = @(if ($rights.ContainsKey($right)) { $rights[$right] })
        $result.Actual = if ($current) { $current -join ', ' } else { '(nobody)' }

        $missing = @($wanted | Where-Object { $_ -notin $current })
        $extra = @($current | Where-Object { $_ -notin $wanted })
        $present = @($wanted | Where-Object { $_ -in $current })
        $compliant = switch ($comparison) {
            'Equal' { $missing.Count -eq 0 -and $extra.Count -eq 0 }
            'Includes' { $missing.Count -eq 0 }
            'Excludes' { $present.Count -eq 0 }
        }
        $expected = if ($wanted) { $wanted -join ', ' } else { 'nobody' }

        if ($compliant) {
            Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason "$right ($comparison $expected) is met."
            $result.IsCompliant = $true
            return $result
        }

        Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason (Get-ThemisUserRightDetail -Right $right -Comparison $comparison -Missing $missing -Extra $extra -Present $present)
        if ($Mode -eq 'Enforce') {
            $target = @(Get-ThemisUserRightTarget -Comparison $comparison -Wanted $wanted -Current $current -Missing $missing | Sort-Object -Unique)
            Set-ThemisUserRight -Right $right -Principals $target -Confirm:$false
            # Recorded once the change is made (a failed write changes nothing), before the read-back.
            $result.Previous = [ordered]@{ Right = $right; Principals = @($current); Comparison = 'Equal' }

            $after = @((Get-ThemisUserRight)[$right])
            if ((@($after | Sort-Object) -join ',') -eq ($target -join ',')) {
                Set-ThemisProviderStatus -Result $result -Status 'Fixed'
                $result.IsCompliant = $true
                $result.Reason = "$right assigned to $(if ($target) { $target -join ', ' } else { 'nobody' })."
                $result.Actual = if ($after) { $after -join ', ' } else { '(nobody)' }
            }
            else {
                Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "$right is still assigned to $($after -join ', '); a domain Group Policy may override it."
            }
        }
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }

    return $result
}
