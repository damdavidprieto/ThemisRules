# Themis Service Provider
# Handles 'Service' type rules.
# Actions supported: State (Running/Stopped), StartupType (Automatic/Manual/Disabled), Action = Absent.
# AllowStricter = $true accepts a startup type stricter than StartupType (Disabled meets Manual).
# Enforcing StartupType = Disabled also stops the service, unless the rule sets State.

$script:ThemisStartupRank = @{ Disabled = 0; Manual = 1; Automatic = 2; AutomaticDelayedStart = 2; Boot = 2; System = 2 }

function Test-ThemisStartupType {
    <#
    .SYNOPSIS
        Whether a service's startup type meets the rule (exactly, or stricter with AllowStricter).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Actual, [string]$Wanted, [bool]$AllowStricter)

    # PowerShell accepts unambiguous abbreviations such as 'Auto' for enum values; so does this check.
    $names = 'Disabled', 'Manual', 'Automatic', 'AutomaticDelayedStart', 'Boot', 'System'
    $resolved = @($names | Where-Object { $_ -eq $Wanted })
    if (-not $resolved) { $resolved = @($names | Where-Object { $_ -like "$Wanted*" }) }
    if ($resolved.Count -ne 1) { throw "Unknown StartupType '$Wanted'. Use Automatic, Manual or Disabled." }
    $Wanted = $resolved[0]
    if ($AllowStricter) { return $script:ThemisStartupRank[$Actual] -le $script:ThemisStartupRank[$Wanted] }
    return $Actual -eq $Wanted
}

function Set-ThemisServiceStartup {
    <#
    .SYNOPSIS
        Sets a startup type with Set-Service, or with sc.exe for protected services that refuse it.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$StartupType)

    if (-not $PSCmdlet.ShouldProcess($Name, "Set startup type to $StartupType")) { return }
    try { Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop }
    catch {
        $mode = switch -Wildcard ($StartupType) { 'Disabled' { 'disabled' } 'Manual' { 'demand' } 'Auto*' { 'auto' } default { throw } }
        $output = & (Get-ThemisSystemTool 'sc.exe') config $Name start= $mode 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Windows refused to change the service ${Name}: $output" }
    }
}

function Set-ThemisMissingServiceResult {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes only the result object it is given; changes nothing on the system.')]
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][System.Collections.Specialized.OrderedDictionary]$Result, [Parameter(Mandatory = $true)]$Rule)

    # A service that is not installed cannot run: rules that only want it absent, stopped or disabled are met.
    $wantsRunning = $Rule.State -eq 'Running' -or ($Rule.StartupType -and $Rule.StartupType -ne 'Disabled')
    $Result.Actual = 'Missing'
    $Result.Data = @{ Missing = $true }
    if ($Rule.Action -eq 'Absent' -or -not $wantsRunning) {
        Set-ThemisProviderStatus -Result $Result -Status 'Compliant' -Reason 'Service is not installed.'
        $Result.IsCompliant = $true
        return
    }
    # Installing a service is not something Themis does: the rule fails.
    Set-ThemisProviderStatus -Result $Result -Status 'MissingService' -Reason "Required service '$($Rule.Name)' not installed."
}

function Invoke-ThemisServiceChange {
    <#
    .SYNOPSIS
        Checks the startup type and the state of a service and, in Enforce mode, sets them. Each reason and the
        Changed flag are written to -Change as they happen, so a failure halfway still reports what was changed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Service,
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][bool]$AllowStricter,
        [Parameter(Mandatory = $true)][hashtable]$Change
    )

    if ($Rule.StartupType -and -not (Test-ThemisStartupType -Actual "$($Service.StartType)" -Wanted "$($Rule.StartupType)" -AllowStricter $AllowStricter)) {
        $Change.Reasons.Add("Startup mismatch (Expected: $($Rule.StartupType), Actual: $($Service.StartType)).")
        if ($Mode -eq 'Enforce') {
            $Change.Changed = $true
            Set-ThemisServiceStartup -Name $Service.Name -StartupType "$($Rule.StartupType)" -Confirm:$false
            $Change.Reasons.Add("[Fixed] Startup type set to $($Rule.StartupType).")
            # A disabled service that keeps running is still exposed: stop it, unless the rule says otherwise.
            if ("$($Rule.StartupType)" -eq 'Disabled' -and -not $Rule.State -and "$($Service.Status)" -eq 'Running') {
                Stop-Service -Name $Service.Name -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if ($Rule.State -and $Service.Status -ne $Rule.State) {
        $Change.Reasons.Add("State mismatch (Expected: $($Rule.State), Actual: $($Service.Status)).")
        if ($Mode -eq 'Enforce') {
            if ($Rule.State -notin 'Running', 'Stopped') { throw "Unsupported service State '$($Rule.State)'. Use Running or Stopped." }
            $Change.Changed = $true
            if ($Rule.State -eq 'Running') { Start-Service -Name $Service.Name -ErrorAction Stop }
            else { Stop-Service -Name $Service.Name -Force -ErrorAction Stop }
            $Change.Reasons.Add("[Fixed] Service state changed to $($Rule.State).")
        }
    }
}

function Set-ThemisServiceOutcome {
    <#
    .SYNOPSIS
        The status, reason and restore rule of a service once its checks are done. Enforce reads the service again
        instead of assuming the change worked.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes only the result object it is given; the service changes were made before, by Invoke-ThemisServiceChange.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Collections.Specialized.OrderedDictionary]$Result,
        [Parameter(Mandatory = $true)]$Service,
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][hashtable]$Change,
        [Parameter(Mandatory = $true)][System.Collections.Specialized.OrderedDictionary]$Previous,
        [Parameter(Mandatory = $true)][bool]$AllowStricter
    )

    if ($Change.Reasons.Count -eq 0) {
        Set-ThemisProviderStatus -Result $Result -Status 'Compliant' -Reason 'Service matches configuration.'
        $Result.IsCompliant = $true
        return
    }
    if ($Mode -ne 'Enforce') {
        Set-ThemisProviderStatus -Result $Result -Status 'Non-Compliant'
        $Result.IsCompliant = $false
        $Result.Reason = $Change.Reasons -join ' '
        return
    }
    if ($Rule.Action -eq 'Absent') {
        Set-ThemisProviderStatus -Result $Result -Status 'Fixed'
        $Result.IsCompliant = $true
        $Change.Reasons.Add('A deleted service cannot be restored from a backup.')
    }
    else {
        if ($Change.Changed -and $Previous.Count -gt 1) { $Result.Previous = $Previous }
        $Service.Refresh()
        $startupOk = -not $Rule.StartupType -or (Test-ThemisStartupType -Actual "$($Service.StartType)" -Wanted "$($Rule.StartupType)" -AllowStricter $AllowStricter)
        $stateOk = -not $Rule.State -or $Service.Status -eq $Rule.State
        if ($startupOk -and $stateOk) {
            Set-ThemisProviderStatus -Result $Result -Status 'Fixed'
            $Result.IsCompliant = $true
        }
        else {
            Set-ThemisProviderStatus -Result $Result -Status 'EnforceFailed'
            $Result.IsCompliant = $false
            $Change.Reasons.Add("After the change the service is $($Service.Status) ($($Service.StartType)).")
        }
    }
    $Result.Reason = $Change.Reasons -join ' '
}

function Invoke-ThemisServiceRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $result = New-ThemisProviderResult

    # Get-Service treats the name as a wildcard pattern: a rule named "*" would match every
    # service and, with Action = Absent in Enforce mode, delete them. Only exact names are allowed.
    if ([string]::IsNullOrWhiteSpace($Rule.Name) -or [System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters($Rule.Name)) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Service rule needs an exact service name without wildcards: '$($Rule.Name)'."
        return $result
    }

    try {
        $svc = Get-Service -Name $Rule.Name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $svc) {
            Set-ThemisMissingServiceResult -Result $result -Rule $Rule
            return $result
        }

        $result.Actual = "$($svc.Status) ($($svc.StartType))"
        $result.Data = @{ Missing = $false; Status = "$($svc.Status)"; StartType = "$($svc.StartType)" }
        $allowStricter = [bool]$Rule.AllowStricter

        # What to restore. Only states and startup types a rule can express are recorded; a deleted
        # service cannot be brought back, so Action = Absent leaves nothing to restore.
        $previous = [ordered]@{ Name = $svc.Name }
        if ("$($svc.Status)" -in 'Running', 'Stopped') { $previous.State = "$($svc.Status)" }
        if ("$($svc.StartType)" -in 'Automatic', 'Manual', 'Disabled') { $previous.StartupType = "$($svc.StartType)" }

        $change = @{ Changed = $false; Reasons = [System.Collections.Generic.List[string]]::new() }
        try {
            Invoke-ThemisServiceChange -Service $svc -Rule $Rule -Mode $Mode -AllowStricter $allowStricter -Change $change
        }
        catch {
            # Part of the rule may already be applied (for example the startup type changed but the
            # service did not start): keep what to restore, so the backup can undo that part.
            if ($change.Changed -and $previous.Count -gt 1) { $result.Previous = $previous }
            $result.Status = if ($change.Changed) { 'EnforceFailed' } else { 'Error' }
            $result.Reason = (@($change.Reasons) + "Failed: $($_.Exception.Message)") -join ' '
            $svc.Refresh()
            $result.Actual = "$($svc.Status) ($($svc.StartType))"
            return $result
        }

        # Check Action: Absent (Removal)
        if ($Rule.Action -eq 'Absent') {
            $change.Reasons.Add('Service exists but should be absent.')
            if ($Mode -eq 'Enforce') {
                Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
                $null = & (Get-ThemisSystemTool 'sc.exe') delete $svc.Name
                if ($LASTEXITCODE -ne 0) { throw "sc.exe delete '$($svc.Name)' failed with exit code $LASTEXITCODE." }
                $change.Reasons.Add('[Fixed] Service deleted via SC.')
            }
        }

        Set-ThemisServiceOutcome -Result $result -Service $svc -Rule $Rule -Mode $Mode -Change $change -Previous $previous -AllowStricter $allowStricter

        # Refresh Actual if changed
        if ($Rule.Action -ne 'Absent' -or $Mode -ne 'Enforce') {
            $svc.Refresh()
            $result.Actual = "$($svc.Status) ($($svc.StartType))"
            $result.Data = @{ Missing = $false; Status = "$($svc.Status)"; StartType = "$($svc.StartType)" }
        }
        else { $result.Actual = 'Deleted' }
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }

    return $result
}
