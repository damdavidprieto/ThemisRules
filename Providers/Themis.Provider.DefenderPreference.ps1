# ThemisRules DefenderPreference provider: a Microsoft Defender Antivirus setting, or one attack surface reduction
# rule, read and changed with Get-MpPreference and Set-MpPreference.
#
#   Setting    A setting from the list below, such as PUAProtection or EnableNetworkProtection.
#   Value      The value it must have (a number, or true/false); Comparison works as in other rules.
# or
#   AsrRule    The GUID of an attack surface reduction rule.
#   AsrAction  Block (default), Audit, Warn, Disabled, or Absent (restore rules: the rule was not configured).
#
# Unlike the policy keys in the registry, these are the settings Defender really uses: a change that Tamper
# Protection or a Group Policy undoes is EnforceFailed instead of looking applied. When Defender is not the active
# antivirus (another one is), the rule is NotApplicable. Changing settings needs an elevated session.

# Settings that can be read and changed, and the values each one takes.
$script:ThemisDefenderSettings = @{
    DisableRealtimeMonitoring      = 'Bool'
    DisableBehaviorMonitoring      = 'Bool'
    DisableIOAVProtection          = 'Bool'
    DisableScriptScanning          = 'Bool'
    DisableRemovableDriveScanning  = 'Bool'
    DisableEmailScanning           = 'Bool'
    DisableArchiveScanning         = 'Bool'
    DisableBlockAtFirstSeen        = 'Bool'
    PUAProtection                  = '0-2'
    MAPSReporting                  = '0-2'
    SubmitSamplesConsent           = '0-3'
    EnableNetworkProtection        = '0-2'
    EnableControlledFolderAccess   = '0-6'
    CloudBlockLevel                = '0-6'
    CloudExtendedTimeout           = '0-50'
    SignatureUpdateInterval        = '0-24'
}
$script:ThemisAsrActions = @{ Disabled = 0; Block = 1; Audit = 2; Warn = 6 }

function Get-ThemisMpPreference {
    <#
    .SYNOPSIS
        Get-MpPreference, or $null when Defender is not available. Separate so the tests can mock it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'Only called when the Defender module exists.')]
    [CmdletBinding()]
    param()
    if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { return $null }
    return Get-MpPreference -ErrorAction Stop
}

function Set-ThemisMpPreference {
    <#
    .SYNOPSIS
        Changes one Defender setting, or one attack surface reduction rule (Action $null removes it).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'Only called when the Defender module exists.')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Setting, $Value, [string]$AsrRule, $AsrAction)
    if ($AsrRule) {
        if (-not $PSCmdlet.ShouldProcess($AsrRule, 'Set attack surface reduction rule')) { return }
        if ($null -eq $AsrAction) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $AsrRule -ErrorAction Stop }
        else { Add-MpPreference -AttackSurfaceReductionRules_Ids $AsrRule -AttackSurfaceReductionRules_Actions ([int]$AsrAction) -ErrorAction Stop }
        return
    }
    if (-not $PSCmdlet.ShouldProcess($Setting, "Set Defender setting to $Value")) { return }
    $arguments = @{ $Setting = $Value; ErrorAction = 'Stop' }
    Set-MpPreference @arguments
}

function Get-ThemisAsrAction {
    <#
    .SYNOPSIS
        The action (0, 1, 2 or 6) of an attack surface reduction rule in a preference object, or $null when it is not configured.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param($Preference, [Parameter(Mandatory = $true)][string]$Id)
    $ids = @($Preference.AttackSurfaceReductionRules_Ids)
    $actions = @($Preference.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        if ([string]::Equals("$($ids[$i])", $Id, 'OrdinalIgnoreCase')) { return [int]$actions[$i] }
    }
    return $null
}

function Get-ThemisDefenderRuleTarget {
    <#
    .SYNOPSIS
        The value a Defender rule wants, or the reason the rule cannot be evaluated (Problem).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory = $true)]$Rule)

    $asr = "$($Rule.AsrRule)"
    $setting = "$($Rule.Setting)"
    if ($asr) {
        if ($asr -notmatch '^[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$') {
            return [pscustomobject]@{ Problem = "AsrRule must be the GUID of an attack surface reduction rule: '$asr'."; Wanted = $null }
        }
        $actionName = if ($Rule.AsrAction) { "$($Rule.AsrAction)" } else { 'Block' }
        if ($actionName -eq 'Absent') { return [pscustomobject]@{ Problem = $null; Wanted = $null } }
        if ($script:ThemisAsrActions.ContainsKey($actionName)) { return [pscustomobject]@{ Problem = $null; Wanted = $script:ThemisAsrActions[$actionName] } }
        return [pscustomobject]@{ Problem = "AsrAction must be Block, Audit, Warn, Disabled or Absent: '$actionName'."; Wanted = $null }
    }
    if (-not $script:ThemisDefenderSettings.ContainsKey($setting)) {
        return [pscustomobject]@{ Problem = "Setting must be one of $((@($script:ThemisDefenderSettings.Keys) | Sort-Object) -join ', '): '$setting'."; Wanted = $null }
    }
    if ($script:ThemisDefenderSettings[$setting] -eq 'Bool') {
        if ("$($Rule.Value)" -notin 'True', 'False', '1', '0') { return [pscustomobject]@{ Problem = "$setting takes true or false: '$($Rule.Value)'."; Wanted = $null } }
        return [pscustomobject]@{ Problem = $null; Wanted = ("$($Rule.Value)" -in 'True', '1') }
    }
    $min, $max = $script:ThemisDefenderSettings[$setting] -split '-'
    $number = 0
    if (-not [int]::TryParse("$($Rule.Value)", [ref]$number) -or $number -lt [int]$min -or $number -gt [int]$max) {
        return [pscustomobject]@{ Problem = "$setting takes a whole number from $min to $max`: '$($Rule.Value)'."; Wanted = $null }
    }
    return [pscustomobject]@{ Problem = $null; Wanted = $number }
}

function Get-ThemisDefenderState {
    <#
    .SYNOPSIS
        What Defender has now for a rule: the value read (Current and Actual), the data to report, whether it
        complies (Compliant), and how to say it (Label and Want).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)]$Preference,
        [AllowNull()]$Wanted
    )

    $asr = "$($Rule.AsrRule)"
    $setting = "$($Rule.Setting)"
    if ($asr) {
        $current = Get-ThemisAsrAction -Preference $Preference -Id $asr
        $name = @($script:ThemisAsrActions.Keys | Where-Object { $script:ThemisAsrActions[$_] -eq $current }) | Select-Object -First 1
        $want = if ($null -eq $Wanted) { 'not configured' } else { "$($Rule.AsrAction)" }
        if (-not $want -or $want -eq '') { $want = 'Block' }
        return @{
            Current   = $current
            Actual    = if ($null -eq $current) { 'NotConfigured' } else { $name }
            Data      = @{ AsrRule = $asr; Action = $current }
            Compliant = ($current -eq $Wanted)
            Label     = "Attack surface reduction rule $asr"
            Want      = $want
        }
    }

    $current = $Preference.$setting
    $isBool = $script:ThemisDefenderSettings[$setting] -eq 'Bool'
    if ($isBool) { $current = [bool]$current } elseif ($null -ne $current) { $current = [int]$current }
    $compliant = if ($isBool) { $current -eq $Wanted }
    else { (Test-ThemisValue -Actual $current -Rule ([pscustomobject]@{ Value = $Wanted; Comparison = $Rule.Comparison; Min = $Rule.Min; Max = $Rule.Max })).Match }
    return @{
        Current   = $current
        Actual    = $current
        Data      = @{ Setting = $setting; Value = $current }
        Compliant = $compliant
        Label     = "Defender setting $setting"
        Want      = "$Wanted"
    }
}

function Invoke-ThemisDefenderChange {
    <#
    .SYNOPSIS
        Enforce: sets the Defender setting, or the attack surface reduction rule, to the wanted value.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Called by the provider only in Enforce mode, after the engine has asked ShouldProcess.')]
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Rule, [AllowNull()]$Wanted)

    $asr = "$($Rule.AsrRule)"
    if ($asr) { Set-ThemisMpPreference -AsrRule $asr -AsrAction $Wanted -Confirm:$false }
    else { Set-ThemisMpPreference -Setting "$($Rule.Setting)" -Value $Wanted -Confirm:$false }
}

function Invoke-ThemisDefenderPreferenceRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $result = New-ThemisProviderResult
    $asr = "$($Rule.AsrRule)"
    $target = Get-ThemisDefenderRuleTarget -Rule $Rule
    if ($target.Problem) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason $target.Problem
        return $result
    }
    $wanted = $target.Wanted

    try {
        # With another antivirus as the main one, Defender's settings do nothing.
        $defender = (Read-ThemisFactSource -Source 'Antivirus').DefenderActive
        if ($defender -eq $false) {
            Set-ThemisProviderStatus -Result $result -Status 'NotApplicable' -Reason 'Microsoft Defender is not the active antivirus on this machine.'
            $result.IsCompliant = $true
            return $result
        }
        $preference = Get-ThemisMpPreference
        if ($null -eq $preference) {
            Set-ThemisProviderStatus -Result $result -Status 'NotApplicable' -Reason 'Microsoft Defender Antivirus is not available on this machine.'
            $result.IsCompliant = $true
            return $result
        }

        $state = Get-ThemisDefenderState -Rule $Rule -Preference $preference -Wanted $wanted
        $result.Actual = $state.Actual
        $result.Data = $state.Data
        if ($state.Compliant) {
            Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason "$($state.Label) is $($result.Actual)."
            $result.IsCompliant = $true
            return $result
        }
        Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason "$($state.Label) is $($result.Actual); required: $($state.Want)."
        if ($Mode -ne 'Enforce') { return $result }
        if (-not (Test-ThemisElevated)) {
            Set-ThemisProviderStatus -Result $result -Status 'NeedsElevation' -Reason 'Changing Defender settings requires an elevated session (Run as administrator).'
            return $result
        }

        Invoke-ThemisDefenderChange -Rule $Rule -Wanted $wanted
        $after = Get-ThemisMpPreference
        $now = if ($asr) { Get-ThemisAsrAction -Preference $after -Id $asr } else { $after."$($Rule.Setting)" }
        if ($null -ne $now -and -not $asr) { $now = if ($script:ThemisDefenderSettings["$($Rule.Setting)"] -eq 'Bool') { [bool]$now } else { [int]$now } }
        if ($now -ne $wanted) {
            Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "$($state.Label) did not change: Tamper Protection or a Group Policy may keep it."
            return $result
        }

        $result.Previous = if ($asr) {
            $back = if ($null -eq $state.Current) { 'Absent' } else { @($script:ThemisAsrActions.Keys | Where-Object { $script:ThemisAsrActions[$_] -eq $state.Current }) | Select-Object -First 1 }
            [ordered]@{ AsrRule = $asr; AsrAction = $back }
        }
        else { [ordered]@{ Setting = "$($Rule.Setting)"; Value = $state.Current } }
        $result.Actual = if ($asr) { $state.Want } else { $wanted }
        Set-ThemisProviderStatus -Result $result -Status 'Fixed'
        $result.IsCompliant = $true
        $result.Reason = "$($state.Label) is now $($state.Want)."
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }
    return $result
}
