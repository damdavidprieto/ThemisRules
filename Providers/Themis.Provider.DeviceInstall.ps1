# DeviceInstall rules: the Windows device installation restriction (HKLM Policies DeviceInstall Restrictions).
# This version is audit only. Enforce reports Manual and changes nothing until the device list is approved.
# A present device that the list does not cover keeps working, but it would not be installed again.

$script:ThemisDeviceInstallPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'

function Get-ThemisAllowedSetupClass {
    <#
    .SYNOPSIS
        The setup classes that are always allowed: the buses and the internal hardware Windows needs.
    .DESCRIPTION
        A fixed list, not configurable, so a mistyped value cannot leave internal hardware uninstalled. The GUIDs
        are checked against the setup classes of SetupAPI before a release.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    return [string[]]@(
        '{4d36e966-e325-11ce-bfc1-08002be10318}'  # Computer
        '{4d36e967-e325-11ce-bfc1-08002be10318}'  # DiskDrive
        '{4d36e968-e325-11ce-bfc1-08002be10318}'  # Display
        '{4d36e96a-e325-11ce-bfc1-08002be10318}'  # HDC (IDE and SATA controllers)
        '{4d36e96b-e325-11ce-bfc1-08002be10318}'  # Keyboard
        '{4d36e96f-e325-11ce-bfc1-08002be10318}'  # Mouse
        '{4d36e972-e325-11ce-bfc1-08002be10318}'  # Net
        '{4d36e97b-e325-11ce-bfc1-08002be10318}'  # SCSIAdapter
        '{4d36e97d-e325-11ce-bfc1-08002be10318}'  # System
        '{36fc9e60-c465-11cf-8056-444553540000}'  # USB
        '{745a17a0-74d3-11d0-b6fe-00a0c90f57da}'  # HIDClass
        '{50127dc3-0f36-415e-a6cc-4cb3be910b65}'  # Processor
        '{4d36e96e-e325-11ce-bfc1-08002be10318}'  # Monitor (verified on a test machine)
        '{71a27cdd-812a-11d0-bec7-08002be2092f}'  # Volume (verified on a test machine)
        '{4d36e96c-e325-11ce-bfc1-08002be10318}'  # MEDIA (verified on a test machine)
        '{72631e54-78a4-11d0-bcf7-00aa00b7b32a}'  # Battery (not verified)
        '{d94ee5d8-d189-4994-83d2-f68d7d41b0e6}'  # SecurityDevices (TPM; verified on a test machine)
        '{53d29ef7-377c-4d14-864b-eb3a85769359}'  # Biometric (not verified)
    )
}

function Get-ThemisDeviceInstallState {
    <#
    .SYNOPSIS
        The device installation restriction as it is set now: its two switches and the allowed hardware IDs.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([string]$PolicyPath = $script:ThemisDeviceInstallPolicy)

    $state = @{ AllowDeviceIDsOn = $null; DenyUnspecified = $null; AllowedIds = @() }
    $root = Get-ItemProperty -LiteralPath $PolicyPath -ErrorAction SilentlyContinue
    if ($root) {
        $state.AllowDeviceIDsOn = $root.AllowDeviceIDs
        $state.DenyUnspecified = $root.DenyUnspecified
    }
    $list = Get-ItemProperty -LiteralPath ($PolicyPath + '\AllowDeviceIDs') -ErrorAction SilentlyContinue
    if ($list) {
        $state.AllowedIds = @($list.PSObject.Properties | Where-Object { $_.Name -match '^[0-9]+$' } | ForEach-Object { "$($_.Value)" })
    }
    return $state
}

function Get-ThemisPresentDevice {
    <#
    .SYNOPSIS
        The devices present in this machine that work now (status OK).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param()

    return @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { "$($_.Status)" -eq 'OK' })
}

function Get-ThemisUncoveredDevice {
    <#
    .SYNOPSIS
        The present devices that the list would not cover: neither their setup class is fixed-allowed nor one of
        their hardware IDs starts with an allowed ID.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [AllowEmptyCollection()][object[]]$Devices,
        [AllowEmptyCollection()][string[]]$AllowedIds
    )

    $classes = Get-ThemisAllowedSetupClass
    foreach ($device in @($Devices)) {
        if ("$($device.ClassGuid)".ToLowerInvariant() -in $classes) { continue }
        $covered = $false
        foreach ($hardware in @($device.HardwareID)) {
            foreach ($id in @($AllowedIds)) {
                if ("$hardware".StartsWith("$id", [StringComparison]::OrdinalIgnoreCase)) { $covered = $true }
            }
        }
        if (-not $covered) { $device }
    }
}

function Set-ThemisDeviceInstallRestriction {
    <#
    .SYNOPSIS
        Writes the restriction through the registry provider, rule by rule, so each change has its own undo record.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Called by the provider only in Enforce mode, after the engine has asked ShouldProcess.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Result,
        [Parameter(Mandatory = $true)][string]$PolicyPath,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Allowed,
        [Parameter(Mandatory = $true)][bool]$Denying
    )

    $parts = [System.Collections.Generic.List[object]]::new()
    if ($Denying) { $parts.Add(@{ ID = 'DeviceInstall'; Name = 'DenyUnspecified'; Path = $PolicyPath; ValueName = 'DenyUnspecified'; Value = 1; Type = 'DWord' }) }
    $parts.Add(@{ ID = 'DeviceInstall'; Name = 'AllowDeviceIDs'; Path = $PolicyPath; ValueName = 'AllowDeviceIDs'; Value = 1; Type = 'DWord' })
    $number = 0
    foreach ($id in $Allowed) {
        $number++
        $parts.Add(@{ ID = 'DeviceInstall'; Name = "Allowed hardware ID $number"; Path = "$PolicyPath\AllowDeviceIDs"; ValueName = "$number"; Value = $id; Type = 'String' })
    }

    $previous = [System.Collections.Generic.List[object]]::new()
    $failed = [System.Collections.Generic.List[string]]::new()
    foreach ($part in $parts) {
        $outcome = Invoke-ThemisRule -Type Registry -Rule ([pscustomobject]$part) -Mode Enforce
        foreach ($item in @($outcome.Previous)) {
            if (-not $item) { continue }
            $restore = [ordered]@{ _Section = 'RegistryRules' }
            foreach ($key in $item.Keys) { $restore[$key] = $item[$key] }
            $previous.Add($restore)
        }
        if (-not $outcome.IsCompliant) { $failed.Add("$($part.Name): $($outcome.Status) $($outcome.Reason)") }
    }
    $Result.Previous = @($previous)
    if ($failed.Count) {
        Set-ThemisProviderStatus -Result $Result -Status 'EnforceFailed' -Reason ('Not set: ' + ($failed -join '; '))
    }
    else {
        Set-ThemisProviderStatus -Result $Result -Status 'Fixed' -Reason 'The device installation restriction is set and every present device is covered.'
        $Result.IsCompliant = $true
    }
}

function Invoke-ThemisDeviceInstallRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $result = New-ThemisProviderResult
    $allowed = @($Rule.AllowDeviceIds | Where-Object { $_ } | ForEach-Object { "$_" })
    if (-not $allowed.Count -or @($allowed | Where-Object { $_ -match '[*? ]' }).Count) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason 'AllowDeviceIds needs one or more hardware IDs, without wildcards or spaces (such as PCI\VEN_8086).'
        return $result
    }
    $denyUnspecified = if ($null -ne $Rule.DenyUnspecified) { [bool]$Rule.DenyUnspecified } else { $true }
    $policyPath = if ($Rule.PolicyPath) { "$($Rule.PolicyPath)" } else { $script:ThemisDeviceInstallPolicy }

    try {
        $state = Get-ThemisDeviceInstallState -PolicyPath $policyPath
        $missingIds = @($allowed | Where-Object { $_ -notin $state.AllowedIds })
        $configured = ($state.AllowDeviceIDsOn -eq 1) -and (-not $denyUnspecified -or $state.DenyUnspecified -eq 1) -and ($missingIds.Count -eq 0)
        $devices = @(Get-ThemisPresentDevice)
        $uncovered = @(Get-ThemisUncoveredDevice -Devices $devices -AllowedIds $allowed)
        $examples = @($uncovered | Select-Object -First 10 | ForEach-Object { "$($_.FriendlyName) [$($_.InstanceId)]" })
        $result.Actual = "$($uncovered.Count) of $($devices.Count) present devices not covered"
        $result.Data = @{ Configured = $configured; Present = $devices.Count; NotCovered = $uncovered.Count; Examples = $examples; MissingIds = $missingIds }

        if ($configured -and $uncovered.Count -eq 0) {
            Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason 'The restriction is set and every present device is covered.'
            $result.IsCompliant = $true
            return $result
        }
        $reason = ''
        if (-not $configured) { $reason = 'The device installation restriction is not set as the rule says.' }
        if ($uncovered.Count) { $reason += " $($uncovered.Count) present device(s) would not be covered by the list: $($examples -join '; ')." }
        $reason = $reason.Trim()
        if ($Mode -eq 'Enforce') {
            if ($uncovered.Count) {
                Set-ThemisProviderStatus -Result $result -Status 'Manual' -Reason ($reason + ' Not written: the list does not cover every present device. Change the list, then run Enforce again.').Trim()
                return $result
            }
            Set-ThemisDeviceInstallRestriction -Result $result -PolicyPath $policyPath -Allowed $allowed -Denying $denyUnspecified
            return $result
        }
        Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason $reason
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }
    return $result
}
