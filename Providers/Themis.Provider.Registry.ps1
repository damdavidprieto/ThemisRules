# Themis Registry Provider
# Handles 'Registry' type rules for Themis Engine.
#
#   Path         Key (HKLM:\..., HKCU:\..., Registry::...). A '*' in the last segment matches every
#                subkey with that pattern, and each of them must comply.
#   ValueName    Value name.
#   Value        Required value. Type: DWord, QWord, String (default), ExpandString, MultiString or Binary.
#   Comparison   Equal (default), AtLeast, AtMost, Between (Min/Max) or In (Value is a list).
#   WriteValue   What Enforce writes when it differs from Value (needed for Between and In).
#   Default      Value Windows uses when the value is missing: a missing value is compliant if it meets the rule.
#   Ensure       Absent: the value must not exist. With MatchValue, only that value is removed.
# DWORD and QWORD values are compared as unsigned numbers (0xFFFFFFFF is 4294967295, not -1).

function Test-ThemisRegistryPath {
    [CmdletBinding()]
    [OutputType([bool])]
    # True when Path resolves to the Registry provider (HKLM:, HKCU:, Registry::..., or any
    # PSDrive backed by it). File system, environment and other providers are rejected.
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        $provider = $null
        $drive = $null
        $null = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
        return ($null -ne $provider -and $provider.Name -eq 'Registry')
    }
    catch {
        return $false
    }
}

function Resolve-ThemisRegistryKey {
    <#
    .SYNOPSIS
        The keys a rule path refers to: the path itself, or every subkey matching a '*' in the last segment.
    #>
    [CmdletBinding()]
    [OutputType([string[]], [string])]
    param([Parameter(Mandatory = $true)][string]$Path)

    if ($Path -notmatch '\*') { return $Path }
    $parent = Split-Path -Path $Path -Parent
    $leaf = Split-Path -Path $Path -Leaf
    if ($parent -match '\*') { throw "Only the last segment of a registry path can contain '*': $Path" }
    # Subkey names are enumerated without opening each subkey, so one that cannot be read is
    # still listed (and reported) instead of being skipped silently.
    $key = Get-Item -LiteralPath $parent -ErrorAction SilentlyContinue
    if (-not $key) { return }
    try { $names = $key.GetSubKeyNames() } finally { $key.Close() }
    return ($names | Where-Object { $_ -like $leaf } | ForEach-Object { Join-Path $parent $_ })
}

function Get-ThemisRegistryState {
    <#
    .SYNOPSIS
        Reads one value: @{ Path; KeyExists; Exists; Value; Kind; Readable }.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$ValueName)

    $state = [ordered]@{ Path = $Path; KeyExists = $false; Exists = $false; Value = $null; Kind = $null; Readable = $true }
    $err = $null
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue -ErrorVariable err
    if (-not $key) {
        if (@($err | Where-Object { $_.Exception -is [System.Security.SecurityException] -or $_.Exception -is [System.UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' }).Count) {
            $state.Readable = $false
        }
        return $state
    }
    $state.KeyExists = $true
    try {
        if ($key.GetValueNames() -contains $ValueName) {
            $state.Exists = $true
            $value = $key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $state.Kind = [string]$key.GetValueKind($ValueName)
            # .NET returns DWORD and QWORD as signed numbers; compare them as Windows shows them.
            if ($state.Kind -eq 'DWord' -and $value -is [int] -and $value -lt 0) { $value = [int64]$value + 4294967296 }
            if ($state.Kind -eq 'QWord' -and $value -is [long] -and $value -lt 0) { $value = [decimal]$value + [decimal]18446744073709551616 }
            $state.Value = $value
        }
    }
    catch [System.Security.SecurityException], [System.UnauthorizedAccessException] { $state.Readable = $false }
    finally { $key.Close() }
    return $state
}

function Test-ThemisRegistryState {
    <#
    .SYNOPSIS
        Whether one value meets the rule: @{ Match; Expected }.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory = $true)]$Rule, [Parameter(Mandatory = $true)]$State)

    if ($Rule.Ensure -eq 'Absent') {
        if (-not $State.Exists) { return @{ Match = $true; Expected = 'absent' } }
        if ($Rule.PSObject.Properties['MatchValue']) {
            $same = (Test-ThemisValue -Actual $State.Value -Rule ([pscustomobject]@{ Value = $Rule.MatchValue })).Match
            return @{ Match = -not $same; Expected = "absent or not $($Rule.MatchValue)" }
        }
        return @{ Match = $false; Expected = 'absent' }
    }
    if (-not $State.Exists) {
        if ($null -ne $Rule.Default) {
            $check = Test-ThemisValue -Actual $Rule.Default -Rule $Rule
            return @{ Match = $check.Match; Expected = $check.Expected; ByDefault = $true }
        }
        return @{ Match = $false; Expected = "$($Rule.Value)" }
    }
    if ($Rule.Type -eq 'MultiString') {
        $expected = (@($Rule.Value) | Sort-Object) -join ','
        return @{ Match = ((@($State.Value) | Sort-Object) -join ',') -eq $expected; Expected = $expected }
    }
    return (Test-ThemisValue -Actual $State.Value -Rule $Rule)
}

function ConvertTo-ThemisRegistryData {
    <#
    .SYNOPSIS
        Converts a value from a policy to the .NET type the registry expects for a value kind.
    #>
    [CmdletBinding()]
    [OutputType([int], [long], [string[]], [byte[]], [string])]
    param($Value, [string]$Kind)

    switch ($Kind) {
        'DWord' { $n = [decimal]"$Value"; if ($n -gt [int]::MaxValue) { $n -= 4294967296 }; return [int]$n }
        'QWord' { $n = [decimal]"$Value"; if ($n -gt [long]::MaxValue) { $n -= [decimal]18446744073709551616 }; return [long]$n }
        'MultiString' { return [string[]]@($Value) }
        'Binary' { return [byte[]]@($Value) }
        default { return [string]$Value }
    }
}

function Get-ThemisRegistryRuleProblem {
    <#
    .SYNOPSIS
        Why a registry rule cannot be evaluated, or $null when it can.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)]$Rule, [Parameter(Mandatory = $true)][string]$Mode)

    # Registry rules may only touch the registry. Without this check a policy could point
    # Path at the file system and Enforce would create files or change file attributes.
    if (-not (Test-ThemisRegistryPath -Path $Rule.Path)) {
        return "Path is not a registry path: '$($Rule.Path)'. Use a registry drive such as HKLM: or HKCU:."
    }
    if ([string]::IsNullOrWhiteSpace($Rule.ValueName)) { return 'Registry rule has no ValueName.' }
    if ("$($Rule.Comparison)" -in 'Between', 'In' -and $Rule.Ensure -ne 'Absent' -and $null -eq $Rule.WriteValue -and $Mode -eq 'Enforce') {
        return "A $($Rule.Comparison) rule needs WriteValue: the value Enforce writes."
    }
    return $null
}

function Get-ThemisRegistryNonCompliance {
    <#
    .SYNOPSIS
        Status and Reason of a registry rule that does not comply, from its first failing key.
    .DESCRIPTION
        A single key keeps the historical statuses for a missing key or value.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)]$First,
        [Parameter(Mandatory = $true)][hashtable]$Checks,
        [bool]$Wildcard
    )

    if ($Rule.Ensure -eq 'Absent') {
        return @{ Status = 'Non-Compliant'; Reason = "Value '$($Rule.ValueName)' should not exist but is $($First.Value)." }
    }
    if (-not $Wildcard -and -not $First.KeyExists) {
        return @{ Status = 'MissingKey'; Reason = "Key path not found: $($Rule.Path)" }
    }
    if (-not $Wildcard -and -not $First.Exists) {
        return @{ Status = 'MissingValue'; Reason = "Value '$($Rule.ValueName)' not found." }
    }
    $where = if ($Wildcard) { " in $($First.Path)" } else { '' }
    return @{ Status = 'Non-Compliant'; Reason = "Expected $($Checks[$First.Path].Expected) but found '$($First.Value)'$where." }
}

function Invoke-ThemisRegistryChange {
    <#
    .SYNOPSIS
        Enforce: writes or removes the value of every key that fails, recording how to undo each change as it is made.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'New-ItemProperty -PropertyType is a dynamic parameter of the Registry provider; the compatibility profiles only list static parameters.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Failing,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Previous,
        [Parameter()][AllowNull()]$Target,
        [Parameter(Mandatory = $true)][string]$Kind
    )

    foreach ($s in $Failing) {
        $undo = if ($s.Exists) { [ordered]@{ Path = $s.Path; ValueName = $Rule.ValueName; Value = $s.Value; Type = $s.Kind } }
        else { [ordered]@{ Path = $s.Path; ValueName = $Rule.ValueName; Ensure = 'Absent'; RemoveKeyIfEmpty = -not $s.KeyExists } }
        # A key created for the value is a change even if writing the value then fails.
        if (-not $s.KeyExists -and $Rule.Ensure -ne 'Absent') { New-Item -Path $s.Path -Force -ErrorAction Stop | Out-Null; $Previous.Add($undo); $undo = $null }

        if ($Rule.Ensure -eq 'Absent') {
            Remove-ItemProperty -LiteralPath $s.Path -Name $Rule.ValueName -Force -ErrorAction Stop
            if ($Rule.RemoveKeyIfEmpty) {
                $item = Get-Item -LiteralPath $s.Path -ErrorAction SilentlyContinue
                if ($item -and $item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) { Remove-Item -LiteralPath $s.Path -Force -ErrorAction Stop }
            }
        }
        else {
            New-ItemProperty -LiteralPath $s.Path -Name $Rule.ValueName -Value (ConvertTo-ThemisRegistryData -Value $Target -Kind $Kind) -PropertyType $Kind -Force -ErrorAction Stop | Out-Null
        }
        if ($undo) { $Previous.Add($undo) }
    }
}

function Get-ThemisRegistryComplianceReason {
    <#
    .SYNOPSIS
        The reason a registry rule complies: the value, the default that meets the rule, or how many keys comply.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Readable,
        [Parameter(Mandatory = $true)][hashtable]$Checks,
        [bool]$Wildcard
    )

    $first = $Checks[$Readable[0].Path]
    if ($Rule.Ensure -eq 'Absent') { return "Value '$($Rule.ValueName)' is not set." }
    if ($first.ByDefault) { return "Not set; the Windows default ($($Rule.Default)) meets the rule." }
    if ($Wildcard) { return "Every matching key complies (required: $($first.Expected))." }
    return "Value is $($Readable[0].Value) (required: $($first.Expected))."
}

function Invoke-ThemisRegistryRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode # Audit, Enforce
    )

    $result = New-ThemisProviderResult
    $problem = Get-ThemisRegistryRuleProblem -Rule $Rule -Mode $Mode
    if ($problem) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason $problem
        return $result
    }

    try {
        $keys = @(Resolve-ThemisRegistryKey -Path $Rule.Path)
        if ($keys.Count -eq 0) {
            Set-ThemisProviderStatus -Result $result -Status 'NotApplicable' -Reason "No key matches $($Rule.Path)."
            $result.IsCompliant = $true
            $result.Data = @{ Keys = @() }
            return $result
        }
        $wildcard = $Rule.Path -match '\*'
        $states = @($keys | ForEach-Object { Get-ThemisRegistryState -Path $_ -ValueName $Rule.ValueName })
        $readable = @($states | Where-Object { $_.Readable })
        $checks = @{}
        foreach ($s in $readable) { $checks[$s.Path] = Test-ThemisRegistryState -Rule $Rule -State $s }
        $failing = @($readable | Where-Object { -not $checks[$_.Path].Match })
        $result.Data = @{ Keys = $states }

        if ($readable.Count -lt $states.Count -and $failing.Count -eq 0) {
            # Some keys cannot be read and none of the readable ones fails: the result is unknown.
            $unknown = if (Test-ThemisElevated) { 'Error' } else { 'NeedsElevation' }
            Set-ThemisProviderStatus -Result $result -Status $unknown -Reason "Cannot read $(@($states | Where-Object { -not $_.Readable } | ForEach-Object Path) -join ', ')."
            return $result
        }

        # What the report shows: the value of a single key, or how many keys comply.
        if (-not $wildcard) {
            $single = $states[0]
            $result.Actual = if ($single.Exists) { $single.Value } elseif ($checks[$single.Path].ByDefault) { "(default) $($Rule.Default)" } else { $null }
        }
        else { $result.Actual = "$($readable.Count - $failing.Count) of $($states.Count) keys comply" }

        if ($failing.Count -eq 0) {
            Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason (Get-ThemisRegistryComplianceReason -Rule $Rule -Readable $readable -Checks $checks -Wildcard $wildcard)
            $result.IsCompliant = $true
            return $result
        }

        $outcome = Get-ThemisRegistryNonCompliance -Rule $Rule -First $failing[0] -Checks $checks -Wildcard $wildcard
        Set-ThemisProviderStatus -Result $result -Status $outcome.Status -Reason $outcome.Reason
        if ($Mode -ne 'Enforce') { return $result }

        # ENFORCEMENT: every key that fails is changed. What to restore is recorded as soon as each key
        # changes, so a failure halfway still returns how to undo the keys already changed.
        $previous = [System.Collections.Generic.List[object]]::new()
        $result.Previous = $previous
        $kind = if ($Rule.Type) { "$($Rule.Type)" } else { 'String' }
        $target = if ($null -ne $Rule.WriteValue) { $Rule.WriteValue } else { $Rule.Value }
        try {
            Invoke-ThemisRegistryChange -Rule $Rule -Failing $failing -Previous $previous -Target $target -Kind $kind
        }
        catch {
            Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "Failed to set value: $_"
            return $result
        }

        # Read back instead of assuming the change worked (Group Policy can put values back).
        $after = @($keys | ForEach-Object { Get-ThemisRegistryState -Path $_ -ValueName $Rule.ValueName })
        $result.Data = @{ Keys = $after }
        $stillFailing = @($after | Where-Object { -not $_.Readable -or -not (Test-ThemisRegistryState -Rule $Rule -State $_).Match })
        if ($stillFailing.Count) {
            Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "The value was written but reads back as '$($stillFailing[0].Value)' in $($stillFailing[0].Path)."
            return $result
        }
        Set-ThemisProviderStatus -Result $result -Status 'Fixed'
        $result.IsCompliant = $true
        $result.Reason = if ($Rule.Ensure -eq 'Absent') { "Value '$($Rule.ValueName)' removed." } else { "Value set to $target." }
        $result.Actual = if ($wildcard) { "$($after.Count) of $($after.Count) keys comply" } elseif ($after[0].Exists) { $after[0].Value } else { $null }
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }

    return $result
}
