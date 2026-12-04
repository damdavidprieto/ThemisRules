# ThemisRules AppLocker provider: one AppLocker rule collection of the local policy.
#
#   Collection       Exe, Script, Msi, Dll or Appx.
#   Mode             AuditOnly (log what would be blocked), Enabled (block) or NotConfigured.
#   DefaultRules     Include the standard allow rules (default $true): everyone may run what is in the Windows
#                    and Program Files folders, administrators may run anything. Everything else, such as programs
#                    and scripts in Downloads, Temp or inside a .zip, is not allowed.
#   AllowPublishers  Publishers allowed anywhere, as AppLocker writes them (Get-AppLockerFileInformation shows
#                    them), for example 'O=ANTHROPIC, PBC, L=SAN FRANCISCO, S=CALIFORNIA, C=US'.
#   AllowPaths       Extra folders or files allowed, such as '%PROGRAMDATA%\MyTool\*'. Use only folders that users
#                    cannot write to, or the rule allows whatever they put there.
#   AllowPathExceptions  Paths that the AllowPaths rules do not cover, such as '%OSDRIVE%\Users\*\Downloads\*'. With
#                    them, a broad allowed folder can leave out the places where downloads and temporary files land.
#   RestoreXml       Restore rules only: the exact collection to put back ('' = no collection).
# Themis owns the rules whose name starts with 'Themis: ' and leaves the others in the collection as they are.
# Start with AuditOnly: Windows logs in Microsoft-Windows-AppLocker/* what would have been blocked, without blocking
# it. AppLocker only acts while the Application Identity service (AppIDSvc) runs. Changing the policy needs an
# elevated session.

$script:ThemisAppLockerPrefix = 'Themis: '

function Import-ThemisAppLockerModule {
    <#
    .SYNOPSIS
        Loads the AppLocker module into this session, once. Without -SkipEditionCheck PowerShell 7 starts the module in a
        Windows PowerShell session, which takes over a second; loaded this way it takes a tenth of a second.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'The AppLocker module ships with Windows client editions; the provider only runs there.')]
    [CmdletBinding()]
    param()
    if (-not (Get-Module -Name AppLocker)) { Import-Module -Name AppLocker -SkipEditionCheck -WarningAction SilentlyContinue -ErrorAction Stop }
}
function Get-ThemisAppLockerPolicyXml {
    <#
    .SYNOPSIS
        The local AppLocker policy as XML text. Separate so the tests can mock it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'The AppLocker module ships with Windows client editions; the provider only runs there.')]
    [CmdletBinding()]
    [OutputType([string])]
    param()
    Import-ThemisAppLockerModule
    return "$(Get-AppLockerPolicy -Local -Xml -ErrorAction Stop)"
}

function Set-ThemisAppLockerPolicyXml {
    <#
    .SYNOPSIS
        Replaces the local AppLocker policy with the given XML.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'The AppLocker module ships with Windows client editions; the provider only runs there.')]
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Xml)

    if (-not $PSCmdlet.ShouldProcess('local AppLocker policy', 'Replace')) { return }
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ("themis-applocker-{0}.xml" -f [guid]::NewGuid().ToString('N'))
    try {
        [System.IO.File]::WriteAllText($file, $Xml, (New-Object System.Text.UTF8Encoding($false)))
        Import-ThemisAppLockerModule
        Set-AppLockerPolicy -XmlPolicy $file -ErrorAction Stop
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

function Get-ThemisAppIdServiceStatus {
    <#
    .SYNOPSIS
        Status of the Application Identity service, which AppLocker needs. Separate so the tests can mock it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return "$((Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue).Status)"
}

function Get-ThemisAppLockerId {
    <#
    .SYNOPSIS
        A rule Id derived from the rule itself: a changed rule gets a new Id, so comparing Ids compares rules.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][string]$Text)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { return ([guid]::new($md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)))).ToString() }
    finally { $md5.Dispose() }
}

function Get-ThemisAppLockerRuleSet {
    <#
    .SYNOPSIS
        The rules Themis wants in a collection, as XML elements (strings), for a rule definition.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory = $true)][string]$Collection, [bool]$DefaultRules = $true, [string[]]$AllowPublishers = @(), [string[]]$AllowPaths = @(), [string[]]$AllowPathExceptions = @())

    $enc = { param($s) [System.Security.SecurityElement]::Escape("$s") }
    $rules = [System.Collections.Generic.List[string]]::new()
    $pathRule = {
        param($name, $sid, $path, [string[]]$except = @())
        # The exceptions are part of the Id: changing them changes the rule.
        $id = Get-ThemisAppLockerId ("$Collection|path|$sid|$path" + $(if ($except.Count) { "|except|$($except -join '|')" }))
        $exceptXml = ''
        if ($except.Count) {
            $conditions = foreach ($x in $except) { '<FilePathCondition Path="{0}" />' -f (& $enc $x) }
            $exceptXml = '<Exceptions>{0}</Exceptions>' -f ($conditions -join '')
        }
        $rules.Add("<FilePathRule Id=`"$id`" Name=`"$(& $enc ($script:ThemisAppLockerPrefix + $name))`" Description=`"`" UserOrGroupSid=`"$sid`" Action=`"Allow`"><Conditions><FilePathCondition Path=`"$(& $enc $path)`" /></Conditions>$exceptXml</FilePathRule>")
    }
    $publisherRule = {
        param($name, $sid, $publisher)
        $id = Get-ThemisAppLockerId "$Collection|publisher|$sid|$publisher"
        $rules.Add("<FilePublisherRule Id=`"$id`" Name=`"$(& $enc ($script:ThemisAppLockerPrefix + $name))`" Description=`"`" UserOrGroupSid=`"$sid`" Action=`"Allow`"><Conditions><FilePublisherCondition PublisherName=`"$(& $enc $publisher)`" ProductName=`"*`" BinaryName=`"*`"><BinaryVersionRange LowSection=`"*`" HighSection=`"*`" /></FilePublisherCondition></Conditions></FilePublisherRule>")
    }
    if ($DefaultRules) {
        switch ($Collection) {
            'Msi' {
                & $pathRule 'Windows Installer folder' 'S-1-1-0' '%WINDIR%\Installer\*'
                & $pathRule 'Administrators' 'S-1-5-32-544' '*.*'
            }
            'Appx' { & $publisherRule 'Signed packaged apps' 'S-1-1-0' '*' }
            default {
                & $pathRule 'Windows folder' 'S-1-1-0' '%WINDIR%\*'
                & $pathRule 'Program Files' 'S-1-1-0' '%PROGRAMFILES%\*'
                & $pathRule 'Administrators' 'S-1-5-32-544' '*'
            }
        }
    }
    foreach ($p in @($AllowPublishers | Where-Object { $_ })) { & $publisherRule "Publisher $p" 'S-1-1-0' $p }
    $except = @($AllowPathExceptions | Where-Object { $_ })
    foreach ($p in @($AllowPaths | Where-Object { $_ })) { & $pathRule "Path $p" 'S-1-1-0' $p $except }
    return @($rules)
}

function Get-ThemisAppLockerProblem {
    <#
    .SYNOPSIS
        Why an AppLocker rule cannot be evaluated, or $null when it can.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Collection,
        [Parameter(Mandatory = $true)][string]$WantedMode,
        [Parameter(Mandatory = $true)][bool]$IsRestore,
        [Parameter(Mandatory = $true)]$Rule
    )

    if ($Collection -notin 'Exe', 'Script', 'Msi', 'Dll', 'Appx') { return "Collection must be Exe, Script, Msi, Dll or Appx: '$Collection'." }
    if (-not $IsRestore -and $WantedMode -notin 'AuditOnly', 'Enabled', 'NotConfigured') { return "Mode must be AuditOnly, Enabled or NotConfigured: '$WantedMode'." }
    if ($IsRestore -and $Rule.RestoreXml -and "$($Rule.RestoreXml)" -notmatch "^<RuleCollection Type=`"$Collection`"") { return "RestoreXml must be a RuleCollection of type $Collection." }
    return $null
}

function Test-ThemisAppLockerCompliance {
    <#
    .SYNOPSIS
        Whether a rule collection, as it is now, is what the rule asks for: the saved XML (restore rules), or its
        mode with Themis' own rules as wanted.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)][bool]$IsRestore,
        $Node,
        [string]$CurrentMode,
        [string]$CurrentXml,
        [string]$WantedMode,
        [string]$RestoreXml,
        [AllowEmptyCollection()][string[]]$Wanted
    )

    if ($IsRestore) { return (($CurrentXml -replace '\s+', ' ') -eq ($RestoreXml -replace '\s+', ' ')) }
    if ($WantedMode -eq 'NotConfigured') { return ($CurrentMode -eq 'NotConfigured') }
    $haveIds = @(if ($Node) { @($Node.ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } | ForEach-Object { $_.GetAttribute('Id') }) })
    $wantIds = @($Wanted | ForEach-Object { ([xml]$_).DocumentElement.GetAttribute('Id') })
    $ownIds = @(if ($Node) { @($Node.ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] -and $_.GetAttribute('Name').StartsWith($script:ThemisAppLockerPrefix) } | ForEach-Object { $_.GetAttribute('Id') }) })
    return ($CurrentMode -eq $WantedMode -and -not @($wantIds | Where-Object { $haveIds -notcontains $_ }).Count -and -not @($ownIds | Where-Object { $wantIds -notcontains $_ }).Count)
}

function Set-ThemisAppLockerCollection {
    <#
    .SYNOPSIS
        Replaces one rule collection in the AppLocker policy document: the rules of others as they are, Themis' own
        rules as wanted, or the saved collection for a restore rule. The caller writes the document.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes only the XML document it is given; the caller writes the policy after asking ShouldProcess.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][xml]$Doc,
        $Node,
        [Parameter(Mandatory = $true)][string]$Collection,
        [Parameter(Mandatory = $true)][string]$WantedMode,
        [AllowEmptyCollection()][string[]]$Wanted,
        [Parameter(Mandatory = $true)][bool]$IsRestore,
        [string]$RestoreXml
    )

    if ($Node) { $null = $Doc.DocumentElement.RemoveChild($Node) }
    if ($IsRestore) {
        if ($RestoreXml) {
            $fragment = $Doc.CreateDocumentFragment(); $fragment.InnerXml = $RestoreXml
            $null = $Doc.DocumentElement.AppendChild($fragment)
        }
        return
    }
    if ($WantedMode -eq 'NotConfigured') { return }
    $new = $Doc.CreateElement('RuleCollection')
    $new.SetAttribute('Type', $Collection)
    $new.SetAttribute('EnforcementMode', $WantedMode)
    if ($Node) { foreach ($child in @($Node.ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] -and -not $_.GetAttribute('Name').StartsWith($script:ThemisAppLockerPrefix) })) { $null = $new.AppendChild($Doc.ImportNode($child, $true)) } }
    foreach ($r in $Wanted) { $fragment = $Doc.CreateDocumentFragment(); $fragment.InnerXml = $r; $null = $new.AppendChild($fragment) }
    $null = $Doc.DocumentElement.AppendChild($new)
}

function Invoke-ThemisAppLockerRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory = $true)][PSCustomObject]$Rule, [Parameter(Mandatory = $true)][string]$Mode)

    $result = New-ThemisProviderResult
    $collection = "$($Rule.Collection)"
    $isRestore = $null -ne $Rule.PSObject.Properties['RestoreXml']
    $wantedMode = if ($Rule.Mode) { "$($Rule.Mode)" } else { 'AuditOnly' }
    $problem = Get-ThemisAppLockerProblem -Collection $collection -WantedMode $wantedMode -IsRestore $isRestore -Rule $Rule
    if ($problem) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason $problem
        return $result
    }

    try {
        $doc = [xml](Get-ThemisAppLockerPolicyXml)
        if (-not $doc.DocumentElement) { $doc = [xml]'<AppLockerPolicy Version="1" />' }
        $node = @($doc.DocumentElement.ChildNodes | Where-Object { $_.LocalName -eq 'RuleCollection' -and $_.GetAttribute('Type') -eq $collection }) | Select-Object -First 1
        $currentMode = if ($node) { "$($node.GetAttribute('EnforcementMode'))" } else { 'NotConfigured' }
        $currentXml = if ($node) { $node.OuterXml } else { '' }
        $service = Get-ThemisAppIdServiceStatus
        $result.Actual = $currentMode
        $result.Data = @{ Mode = $currentMode; Rules = @(if ($node) { @($node.ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } | ForEach-Object { $_.GetAttribute('Name') }) }); ServiceStatus = $service }
        $serviceNote = if ($service -ne 'Running') { " AppLocker only acts while the Application Identity service (AppIDSvc) runs; it is $(if ($service) { $service } else { 'missing' })." } else { '' }
        # Exe enabled without a packaged-apps collection: Themis only warns; the Appx collection is managed by its own rule.
        if ($collection -eq 'Exe' -and $wantedMode -eq 'Enabled') {
            $appxNode = @($doc.DocumentElement.ChildNodes | Where-Object { $_.LocalName -eq 'RuleCollection' -and $_.GetAttribute('Type') -eq 'Appx' }) | Select-Object -First 1
            if (-not $appxNode -or "$($appxNode.GetAttribute('EnforcementMode'))" -eq 'NotConfigured') {
                $serviceNote += ' Warning: Exe is Enabled but no Appx (packaged apps) collection is configured. Themis does not write it; add it with an AppLockerRules entry for Appx.'
            }
        }

        $wanted = if ($isRestore) { $null }
        else { @(Get-ThemisAppLockerRuleSet -Collection $collection -DefaultRules ($null -eq $Rule.DefaultRules -or [bool]$Rule.DefaultRules) -AllowPublishers @($Rule.AllowPublishers) -AllowPaths @($Rule.AllowPaths) -AllowPathExceptions @($Rule.AllowPathExceptions)) }
        $compliant = Test-ThemisAppLockerCompliance -IsRestore $isRestore -Node $node -CurrentMode $currentMode -CurrentXml $currentXml -WantedMode $wantedMode -RestoreXml "$($Rule.RestoreXml)" -Wanted $wanted
        if ($compliant) {
            Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason "AppLocker $collection rules are $currentMode.$serviceNote"
            $result.IsCompliant = $true
            return $result
        }
        Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason $(if ($isRestore) { "AppLocker $collection rules differ from the saved ones." } else { "AppLocker $collection rules are $currentMode; required: $wantedMode with the Themis rules.$serviceNote" })
        if ($Mode -ne 'Enforce') { return $result }
        if (-not (Test-ThemisElevated)) {
            Set-ThemisProviderStatus -Result $result -Status 'NeedsElevation' -Reason 'Changing the AppLocker policy requires an elevated session (Run as administrator).'
            return $result
        }

        Set-ThemisAppLockerCollection -Doc $doc -Node $node -Collection $collection -WantedMode $wantedMode -Wanted $wanted -IsRestore $isRestore -RestoreXml "$($Rule.RestoreXml)"
        Set-ThemisAppLockerPolicyXml -Xml $doc.OuterXml -Confirm:$false

        $after = [xml](Get-ThemisAppLockerPolicyXml)
        $afterNode = @($after.DocumentElement.ChildNodes | Where-Object { $_.LocalName -eq 'RuleCollection' -and $_.GetAttribute('Type') -eq $collection }) | Select-Object -First 1
        $afterMode = if ($afterNode) { "$($afterNode.GetAttribute('EnforcementMode'))" } else { 'NotConfigured' }
        $expectedMode = if ($isRestore) { if ($Rule.RestoreXml) { ([xml]"$($Rule.RestoreXml)").DocumentElement.GetAttribute('EnforcementMode') } else { 'NotConfigured' } } else { $wantedMode }
        if ($afterMode -ne $expectedMode) {
            Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "AppLocker $collection rules are still $afterMode."
            return $result
        }
        $result.Actual = $afterMode
        $result.Previous = [ordered]@{ Collection = $collection; RestoreXml = $currentXml }
        Set-ThemisProviderStatus -Result $result -Status 'Fixed'
        $result.IsCompliant = $true
        $result.Reason = "AppLocker $collection rules are now $afterMode.$serviceNote"
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }
    return $result
}
