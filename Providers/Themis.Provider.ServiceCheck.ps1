# ServiceCheck rules: checks a Windows service without changing it. Needs no administrator rights and works as a
# local service account. A value that cannot be read is Unknown, never Non-Compliant. Enforce never changes it.

function Get-ThemisServiceExecutable {
    <#
    .SYNOPSIS
        The program a service command line starts: the quoted path, or the first word that ends in .exe.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$PathName)

    if ($PathName -match '^\s*"([^"]+)"') { return $Matches[1] }
    if ($PathName -match '^\s*(\S+?\.exe)') { return $Matches[1] }
    return $null
}

function Get-ThemisServiceCheckState {
    <#
    .SYNOPSIS
        What the machine says about a service now: whether it is installed, its start mode, whether it runs, whether it
        has failure (restart) actions, and the publisher of its signed program. A value that cannot be read is $null.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory = $true)][string]$Name)

    $state = @{ Installed = $false; StartMode = $null; Running = $null; HasRecovery = $null; Signer = $null }
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $service) { return $state }
    $state.Installed = $true
    $state.Running = "$($service.Status)" -eq 'Running'

    $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($Name.Replace("'", "''"))'" -ErrorAction SilentlyContinue
    if ($cim) {
        $state.StartMode = switch ("$($cim.StartMode)") { 'Auto' { 'Auto' } 'Manual' { 'Manual' } 'Disabled' { 'Disabled' } default { $null } }
        $exe = Get-ThemisServiceExecutable -PathName "$($cim.PathName)"
        if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
            $signature = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue
            if ($signature -and $signature.SignerCertificate) {
                $subject = "$($signature.SignerCertificate.Subject)"
                $common = [regex]::Match($subject, 'CN=([^,]+)')
                $state.Signer = if ($common.Success) { $common.Groups[1].Value.Trim() } else { $subject }
            }
        }
    }

    $key = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction SilentlyContinue
    if ($key) { $state.HasRecovery = $null -ne $key.GetValue('FailureActions') }
    return $state
}

function Invoke-ThemisServiceCheckRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $result = New-ThemisProviderResult
    $name = "$($Rule.Name)"
    if (-not $name -or $name -match '[*?]') {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason 'Name must be an exact service name, without wildcards.'
        return $result
    }
    $startMode = if ($Rule.StartMode) { "$($Rule.StartMode)" } else { $null }
    if ($startMode -and $startMode -notin 'Auto', 'Manual', 'Disabled') {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "StartMode must be Auto, Manual or Disabled: '$startMode'."
        return $result
    }

    try {
        $state = Get-ThemisServiceCheckState -Name $name
        if (-not $state.Installed) {
            if ($Rule.AppliesIfInstalled) {
                Set-ThemisProviderStatus -Result $result -Status 'NotApplicable' -Reason "$name is not installed."
                $result.IsCompliant = $true
                return $result
            }
            Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason "$name is not installed."
            return $result
        }

        $problems = [System.Collections.Generic.List[string]]::new()
        $unknown = [System.Collections.Generic.List[string]]::new()
        $seen = [System.Collections.Generic.List[string]]::new()

        if ($startMode) {
            $seen.Add("StartMode=$($state.StartMode)")
            if ($null -eq $state.StartMode) { $unknown.Add('start mode') }
            elseif ($state.StartMode -ne $startMode) { $problems.Add("start mode is $($state.StartMode), required $startMode") }
        }
        if ($null -ne $Rule.Running) {
            $seen.Add("Running=$($state.Running)")
            if ($null -eq $state.Running) { $unknown.Add('running state') }
            elseif ([bool]$state.Running -ne [bool]$Rule.Running) { $problems.Add("running is $($state.Running), required $([bool]$Rule.Running)") }
        }
        if ($null -ne $Rule.Recovery) {
            $seen.Add("Recovery=$($state.HasRecovery)")
            if ($null -eq $state.HasRecovery) { $unknown.Add('failure actions') }
            elseif ([bool]$state.HasRecovery -ne [bool]$Rule.Recovery) { $problems.Add("failure actions are $($state.HasRecovery), required $([bool]$Rule.Recovery)") }
        }
        if ($Rule.Signer) {
            $seen.Add("Signer=$($state.Signer)")
            if (-not $state.Signer) { $unknown.Add('publisher') }
            elseif ($state.Signer -notmatch [regex]::Escape("$($Rule.Signer)")) { $problems.Add("publisher is '$($state.Signer)', required '$($Rule.Signer)'") }
        }
        $actual = $seen -join '; '
        $result.Actual = $actual
        $result.Data = @{ Installed = $true; Current = $actual }

        if ($problems.Count) {
            $reason = "$name does not match: $($problems -join '; ')."
            if ($Mode -eq 'Enforce') { Set-ThemisProviderStatus -Result $result -Status 'Manual' -Reason ($reason + ' Check only: Themis does not change services of this kind.') ; return $result }
            Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason $reason
            return $result
        }
        if ($unknown.Count) {
            Set-ThemisProviderStatus -Result $result -Status 'Unknown' -Reason "${name}: could not read $($unknown -join ', ') without more rights."
            return $result
        }
        Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason "$name matches the rule: $actual."
        $result.IsCompliant = $true
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }
    return $result
}
