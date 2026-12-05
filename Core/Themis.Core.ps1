# ThemisRules policy engine core.
# Compliance auditing and enforcement for Windows, driven by JSON policies.
#
# Discovers the rule providers loaded from Providers/ and dispatches rules to them.
#
# David Prieto

# Provider registry: rule type (e.g. "Registry") -> command that evaluates it.
$script:ProviderCache = @{}

function Initialize-ThemisProviders {
    <#
    .SYNOPSIS
        Registers the Invoke-Themis<Type>Rule provider functions of this module.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Private function; registers several providers.')]
    [CmdletBinding()]
    param()

    # Providers are the Invoke-Themis<Type>Rule functions dot-sourced from Providers/*.ps1.
    # Only functions defined by this module count: a function with a matching name defined
    # elsewhere in the session must not be able to register itself as a provider.
    $script:ProviderCache = @{}
    $thisModule = $ExecutionContext.SessionState.Module
    foreach ($command in Get-Command -Name 'Invoke-Themis*Rule' -CommandType Function) {
        if ($null -eq $thisModule -or $command.ScriptBlock.Module -ne $thisModule) { continue }
        if ($command.Name -match '^Invoke-Themis(.+)Rule$') {
            $script:ProviderCache[$matches[1]] = $command.Name
            Write-Verbose "[Themis] Registered Provider: $($matches[1]) -> $($command.Name)"
        }
    }
}

function Invoke-ThemisPolicy {
    <#
    .SYNOPSIS
        Checks a JSON policy or a shipped baseline against this machine and, in Enforce mode, applies it.

    .DESCRIPTION
        Reads the policy (a file, or a baseline shipped with the module: see Get-ThemisBaseline)
        and evaluates every rule with the provider for its section: RegistryRules, ServiceRules,
        ProcessRules, AuditPolicyRules, SecurityPolicyRules, UserRightsRules and FirewallProfileRules.
        It returns one result per rule
        with Timestamp, Policy, PolicyPath, ID, Type, Name, MacroLevel, Status, IsCompliant,
        Reason and Actual. Status is Compliant, Non-Compliant, Fixed, Missing*, EnforceFailed
        or Error.
        Audit mode (the default) only reads. Enforce mode changes the system to match the
        policy: it writes registry values, starts, stops, reconfigures or deletes services and
        stops processes. Enforce supports -WhatIf and -Confirm: rules you decline, or all rules
        with -WhatIf, are only audited. Run Enforce elevated for HKLM keys and services.
        Before changing anything, Enforce records the previous values: when at least one rule is
        changed, it saves them as a backup policy (see Get-ThemisBackup) and adds its path to the
        results in the Backup property. The backup is updated after every changed rule, so if the
        run stops halfway the values changed so far can still be restored; a value is also kept
        when its change fails partway. Restore-ThemisBackup puts the old values back. Stopped
        processes and deleted services cannot be restored.
        A policy runs with your permissions: only use policies from a source you trust.
        Sections without a provider are skipped with a warning.
        A rule with AppliesIf is NotApplicable when its conditions on -Facts are not met, and a rule
        with DependsOn is Skipped when a rule it depends on (evaluated earlier) is not applicable,
        failed, or in Enforce mode is still not compliant.
        The built-in facts that the rules use (see Get-ThemisFact) and -Facts does not give are read from the
        machine, once per run; -NoFactCollection turns that off.
        A rule named in -Exceptions that does not comply is Excepted, and Enforce leaves it as it is.
        Every result also has Severity (Low, Medium, High or Critical; Medium when the rule does not say),
        References, Exception, and ReasonCode and ReasonData: a stable code for why the rule has its status, and the
        values behind it. The README lists the codes.

    .PARAMETER PolicyPath
        Path to the policy JSON file.

    .PARAMETER Baseline
        Name of a baseline shipped with the module, such as Windows-Workstation. Get-ThemisBaseline
        lists them.

    .PARAMETER Mode
        Audit (check only, the default) or Enforce (apply the policy).

    .PARAMETER MacroLevel
        Evaluate only rules up to this hardening level, L1 to L5. Rules without a level are
        always evaluated; rules with a level that is not L1 to L5 are skipped with a warning.

    .PARAMETER BackupPath
        Folder for the backups that Enforce writes. Defaults to ThemisRules\Backups under
        %ProgramData% in an elevated session (a folder only administrators can change) and under
        %LOCALAPPDATA% (or ~/.local/share) otherwise.

    .PARAMETER NoBackup
        Do not write a backup in Enforce mode.

    .PARAMETER Facts
        Facts about the machine (a hashtable or an object), used by the AppliesIf conditions of the
        rules and by Check rules, for example @{ HasPrinters = $false; OSBuild = 26100 }. They win over
        the facts Themis reads itself.

    .PARAMETER NoFactCollection
        Do not read built-in facts from the machine: a fact that -Facts does not give is not given.

    .PARAMETER Exceptions
        Accepted deviations: a JSON file, or objects, with ID and Reason, and optionally Until (yyyy-MM-dd, the last
        day it is valid) and Owner. A rule with a valid exception that does not comply is Excepted instead of
        Non-Compliant, and Enforce does not change it. Expired exceptions are ignored with a warning.

    .PARAMETER InputObject
        A policy built in memory: a hashtable or an object with the same sections as the JSON file (Meta, ServiceRules...).
        It is read the way its JSON would be, so DependsOn, Exceptions and the backups work the same. Use Test-ThemisPolicy
        -InputObject to check it first.

    .PARAMETER BackupMeta
        Your own data (a hashtable or an object, such as @{ Label = 'Before update'; Level = 'L1' }) saved inside the
        backup of an Enforce run under Meta.Custom. It is part of the backup's ContentHash, shown by Get-ThemisBackup as
        Custom, and nothing else reads it.

    .PARAMETER OnProgress
        A script block called before each rule, with the rule, its position (1 to the total) and the total:
        param($Rule, $Index, $Total). A user interface can show the progress with it; its output is not added to the results.

    .PARAMETER Strict
        Check the policy first with Test-ThemisPolicy and refuse to run it if it has problems, such as an
        unknown field (usually a typo) or a missing required field.

    .PARAMETER RollbackOnFailure
        In Enforce mode, apply the policy whole or not at all: if a change fails, undo the changes made in this
        run, newest first, and stop. The results of the undone rules get RolledBack = $true.

    .EXAMPLE
        Invoke-ThemisPolicy -Baseline Windows-Workstation -MacroLevel L1

        Audits this machine against the L1 rules of the shipped workstation baseline. Run it
        elevated: audit and security policy rules need administrator rights.

    .EXAMPLE
        Invoke-ThemisPolicy -PolicyPath .\baseline.json

        Audits every rule of your own policy file and returns the results.

    .EXAMPLE
        Invoke-ThemisPolicy -PolicyPath .\baseline.json -Mode Enforce -MacroLevel L1 -WhatIf

        Shows which L1 rules would be enforced, and audits them without changing anything.

    .EXAMPLE
        Invoke-ThemisPolicy -PolicyPath .\baseline.json | Where-Object { -not $_.IsCompliant } | Export-ThemisReport -Path .\gaps.html

        Saves the rules that do not comply as an HTML report.

    .EXAMPLE
        Invoke-ThemisPolicy -Baseline Windows-Workstation -Exceptions .\exceptions.json

        Audits the baseline; the rules listed in exceptions.json that do not comply are Excepted.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject[]], [object[]])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Path')]
        [string]$PolicyPath,

        [Parameter(Mandatory = $true, ParameterSetName = 'Baseline')]
        [ArgumentCompleter({
                param($commandName, $parameterName, $wordToComplete)
                $null = $commandName, $parameterName
                Get-ChildItem -Path (Join-Path (Split-Path (Get-Module ThemisRules).Path) 'Baselines') -Filter '*.json' |
                    Where-Object BaseName -Like "$wordToComplete*" | ForEach-Object BaseName
            })]
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string]$Baseline,

        [Parameter(Mandatory = $true, ParameterSetName = 'Object')]
        [object]$InputObject,

        [ValidateSet('Audit', 'Enforce')]
        [string]$Mode = 'Audit',

        [ValidatePattern('^L[1-5]$')]
        [string]$MacroLevel = $null,

        [string]$BackupPath = (Get-ThemisBackupFolder),

        [switch]$NoBackup,

        [object]$Facts = @{},

        [switch]$Strict,

        [switch]$RollbackOnFailure,

        [switch]$NoFactCollection,

        [object]$Exceptions,

        [object]$BackupMeta,

        [scriptblock]$OnProgress
    )

    # 1. Initialize
    if ($script:ProviderCache.Count -eq 0) { Initialize-ThemisProviders }
    $script:ThemisRunCache = @{}
    $inMemory = $PSCmdlet.ParameterSetName -eq 'Object'
    if ($null -ne $BackupMeta -and $BackupMeta -isnot [System.Collections.IDictionary] -and $BackupMeta -isnot [pscustomobject]) {
        Write-Error '[Themis] -BackupMeta takes a hashtable or an object.'
        return $null
    }
    # Saved as JSON, the same form the backup file has.
    $custom = if ($null -ne $BackupMeta) { $BackupMeta | ConvertTo-Json -Depth 10 | ConvertFrom-Json } else { $null }

    if ($PSCmdlet.ParameterSetName -eq 'Baseline') {
        $PolicyPath = Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) 'Baselines') "$Baseline.json"
        if (-not (Test-Path -LiteralPath $PolicyPath -PathType Leaf)) {
            $available = (Get-ThemisBaseline).Name -join ', '
            Write-Error "[Themis] Baseline '$Baseline' not found. Available baselines: $available"
            return $null
        }
    }

    if ($inMemory) {
        $PolicyPath = '(in memory)'
    }
    elseif (-not (Test-Path -LiteralPath $PolicyPath -PathType Leaf)) {
        Write-Error "[Themis] Policy not found: $PolicyPath"
        return $null
    }

    if ($Strict) {
        $problem = if ($inMemory) { Get-ThemisPolicyStrictProblem -InputObject $InputObject } else { Get-ThemisPolicyStrictProblem -Path $PolicyPath }
        if ($problem) {
            Write-Error $problem
            return $null
        }
    }

    # An object in memory is read as its JSON would be, so both give the same rules.
    # -Encoding UTF8: the file is written as UTF-8, so it reads the same wherever it is opened.
    $policy = if ($inMemory) { $InputObject | ConvertTo-Json -Depth 20 | ConvertFrom-Json }
    else { Get-Content -LiteralPath $PolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json }
    if ($policy.Meta -and $null -ne $policy.Meta.SchemaVersion -and "$($policy.Meta.SchemaVersion)" -ne '1') {
        Write-Error "[Themis] $PolicyPath uses SchemaVersion $($policy.Meta.SchemaVersion); this version reads SchemaVersion 1."
        return
    }
    $policyName = if ($policy.Meta.Name) { $policy.Meta.Name } elseif ($inMemory) { 'In-memory policy' } else { [System.IO.Path]::GetFileNameWithoutExtension($PolicyPath) }
    $policyVersion = if ($policy.Meta.Version) { $policy.Meta.Version } else { "1.0.0" }

    Write-Verbose "Loaded Policy: $policyName v$policyVersion"
    if ($MacroLevel) {
        Write-Verbose "Filtering by MacroLevel: $MacroLevel"
    }

    # 2. The rules of the providers, filtered by MacroLevel
    $allRules = @(Get-ThemisPolicyRule -Policy $policy -PolicyPath $PolicyPath -PolicyName $policyName -MacroLevel $MacroLevel)
    Write-Verbose "Total rules after filtering: $($allRules.Count)"
    $Facts = Resolve-ThemisFact -Facts $Facts -Rules $allRules -NoCollection:$NoFactCollection
    $exceptionMap = Get-ThemisExceptionMap -Exceptions $Exceptions -RuleIds @($allRules | ForEach-Object { "$($_.ID)" })
    $backupRules = [System.Collections.Generic.List[object]]::new()
    $prior = @{}

    # 3. Execution
    $run = New-ThemisPolicyRun -Prior $prior -BackupRules $backupRules -Facts $Facts -PolicyName $policyName -PolicyPath $PolicyPath -BackupPath $BackupPath -NoBackup:$NoBackup -RollbackOnFailure:$RollbackOnFailure -BackupMeta $custom

    $index = 0
    foreach ($rule in $allRules) {
        $type = $rule._ProviderType
        $index++
        if ($OnProgress) { $null = & $OnProgress $rule $index $allRules.Count }

        Write-Verbose "Processing Rule: $($rule.ID) ($type)"

        # Enforce changes the system: each rule asks ShouldProcess, and is only audited when
        # declined or when -WhatIf is used.
        $ruleMode = $Mode
        $exception = $exceptionMap["$($rule.ID)"]
        # An accepted deviation is left as it is.
        if ($exception) { $ruleMode = 'Audit' }
        elseif ($Mode -eq 'Enforce' -and -not $PSCmdlet.ShouldProcess("$type rule $($rule.ID) ($($rule.Name))", 'Enforce')) {
            $ruleMode = 'Audit'
        }

        if (Invoke-ThemisPolicyStep -Rule $rule -RuleMode $ruleMode -Exception $exception -Run $run) { break }
    }

    # 4. The backup of the values Enforce changed was written as each rule ran (see above).
    if ($run.BackupFile) {
        Write-Verbose "Previous values saved to $($run.BackupFile). Restore them with Restore-ThemisBackup -Path '$($run.BackupFile)'."
    }

    return @($run.Results)
}

function Get-ThemisPolicyStrictProblem {
    <#
    .SYNOPSIS
        The error that -Strict reports for a policy with problems, or $null when the policy is valid.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Path')][string]$Path,
        [Parameter(Mandatory = $true, ParameterSetName = 'Object')][object]$InputObject
    )

    $problems = if ($PSCmdlet.ParameterSetName -eq 'Object') { @(Test-ThemisPolicy -InputObject $InputObject) } else { @(Test-ThemisPolicy -Path $Path) }
    if (-not $problems.Count) { return $null }
    return ("[Themis] The policy has $($problems.Count) problem(s) and -Strict is set; nothing was run. " +
        (@($problems | Select-Object -First 5 | ForEach-Object { "$($_.Section) $($_.ID): $($_.Problem)" }) -join ' | '))
}

function New-ThemisPolicyRun {
    <#
    .SYNOPSIS
        The state of one policy run, shared by its rules: the prior results, the results, the backup and the options.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory state object; changes nothing on the system.')]
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $true)][hashtable]$Prior,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$BackupRules,
        $Facts,
        [Parameter(Mandatory = $true)][string]$PolicyName,
        [Parameter(Mandatory = $true)][string]$PolicyPath,
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [switch]$NoBackup,
        [switch]$RollbackOnFailure,
        $BackupMeta
    )

    return @{
        Prior             = $Prior
        Results           = [System.Collections.Generic.List[object]]::new()
        BackupRules       = $BackupRules
        BackupFile        = $null
        Facts             = $Facts
        PolicyName        = $PolicyName
        PolicyPath        = $PolicyPath
        BackupPath        = $BackupPath
        NoBackup          = [bool]$NoBackup
        RollbackOnFailure = [bool]$RollbackOnFailure
        BackupMeta        = $BackupMeta
    }
}

function Invoke-ThemisPolicyStep {
    <#
    .SYNOPSIS
        Runs one rule of a policy run: evaluates it (or applies it in Enforce mode), records its result and restore
        rules, saves the backup, and undoes the run when asked (-RollbackOnFailure). Returns $true when the run must stop.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][string]$RuleMode,
        $Exception,
        [Parameter(Mandatory = $true)][hashtable]$Run
    )

    $type = $Rule._ProviderType
    try {
        $res = Invoke-ThemisRuleCore -Type $type -Rule $Rule -Mode $RuleMode -Facts $Run.Facts -Prior $Run.Prior
        $res = ConvertTo-ThemisExceptedResult -Result $res -Exception $Exception
        $Run.Prior["$($Rule.ID)"] = $res

        $obj = New-ThemisPolicyResult -Rule $Rule -Type $type -Result $res
        $Run.Results.Add($obj)
        Add-ThemisBackupEntry -Rule $Rule -Type $type -Result $res -Entry $obj -Backups $Run.BackupRules

        if (@($res.Previous).Count -and -not $Run.NoBackup) {
            # The backup is written after every change, not at the end: if the run stops
            # halfway (error, Ctrl+C, power cut), the values changed so far can still be restored.
            $Run.BackupFile = Save-ThemisBackup -Folder $Run.BackupPath -PolicyName $Run.PolicyName -PolicyPath $Run.PolicyPath -Entries $Run.BackupRules -File $Run.BackupFile -Custom $Run.BackupMeta -Confirm:$false
            foreach ($entry in $Run.BackupRules) { $entry.Result.Backup = $Run.BackupFile }
        }

        # -RollbackOnFailure: a policy is applied whole or not at all. When a change fails, the ones made in
        # this run are put back, newest first, and the remaining rules are not run.
        if ($Run.RollbackOnFailure -and $RuleMode -eq 'Enforce' -and $res.Status -in 'EnforceFailed', 'Error') {
            Write-Warning "[Themis] $($Rule.ID) failed ($($res.Status)); undoing the $($Run.BackupRules.Count) change(s) made in this run."
            Invoke-ThemisPolicyRollback -Entries $Run.BackupRules -Facts $Run.Facts
            return $true
        }
    }
    catch {
        Write-Error "Dispatch Error ($type / $($Rule.ID)): $_"
    }
    return $false
}

function Get-ThemisPolicyRule {
    <#
    .SYNOPSIS
        The rules of a policy that have a provider, filtered by MacroLevel, each with its provider type and policy name.
    .DESCRIPTION
        Rules without a level are always included. A level that is not L1 to L5 is a mistake in the policy: with
        -MacroLevel the rule is skipped with a warning instead of being applied at a level nobody chose.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory = $true)]$Policy,
        [Parameter(Mandatory = $true)][string]$PolicyPath,
        [Parameter(Mandatory = $true)][string]$PolicyName,
        [string]$MacroLevel
    )

    $rules = [System.Collections.Generic.List[object]]::new()
    $targetLevel = if ($MacroLevel) { [int]($MacroLevel -replace 'L', '') } else { 999 }

    # Iterate known provider types in the JSON
    foreach ($prop in $Policy.PSObject.Properties) {
        if ($prop.Name -match "(.+)Rules") {
            $type = $matches[1] # "Registry" from "RegistryRules"

            if (-not $script:ProviderCache.ContainsKey($type)) {
                Write-Warning "[Themis] No provider for '$($prop.Name)'; its rules are skipped."
            }
            else {
                foreach ($rule in $prop.Value) {
                    # MacroLevel filter. Rules without a level are always evaluated, as documented.
                    # A level that is not L1-L5 is a mistake in the policy: with -MacroLevel the rule
                    # is skipped with a warning instead of being applied at a level nobody chose.
                    $ruleLevel = 0
                    if ($rule.MacroLevel) {
                        if ("$($rule.MacroLevel)" -match '^L([1-5])$') { $ruleLevel = [int]$matches[1] }
                        elseif ($MacroLevel) {
                            Write-Warning "[Themis] Rule $($rule.ID) has an invalid MacroLevel '$($rule.MacroLevel)' (use L1-L5); it is skipped."
                            continue
                        }
                    }

                    # Only include rules <= target level
                    if ($ruleLevel -le $targetLevel) {
                        # Inject Type and Metadata into Rule Object
                        $rule | Add-Member -MemberType NoteProperty -Name "_ProviderType" -Value $type -Force
                        $rule | Add-Member -MemberType NoteProperty -Name "_PolicyName" -Value $PolicyName -Force
                        $rule | Add-Member -MemberType NoteProperty -Name "_PolicyPath" -Value $PolicyPath -Force
                        $rules.Add($rule)
                    }
                    else {
                        Write-Verbose "Skipping rule $($rule.ID) (Level: $($rule.MacroLevel), Target: $MacroLevel)"
                    }
                }
            }
        }
    }
    return @($rules)
}

function New-ThemisPolicyResult {
    <#
    .SYNOPSIS
        The result object of one rule in a policy run.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an object in memory; changes nothing on the system.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][string]$Type,
        [Parameter(Mandatory = $true)]$Result
    )

    # Enrich Result with Enhanced Metadata
    return [PSCustomObject]@{
        Timestamp       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        Policy          = $Rule._PolicyName
        PolicyPath      = $Rule._PolicyPath
        ID              = $Rule.ID
        Type            = $Type
        Name            = $Rule.Name
        MacroLevel      = $Rule.MacroLevel
        Severity        = Get-ThemisSeverity -Rule $Rule
        References      = @($Rule.References | Where-Object { $_ })
        Status          = $Result.Status
        IsCompliant     = $Result.IsCompliant
        Reason          = $Result.Reason
        ReasonCode      = $Result.ReasonCode
        ReasonData      = $Result.ReasonData
        Actual          = $Result.Actual
        Restorable      = $Result.Restorable
        RequiresRestart = $Result.RequiresRestart
        Verified        = $Result.Verified
        Exception       = $Result.Exception
        Backup          = $null
    }
}

function Add-ThemisBackupEntry {
    <#
    .SYNOPSIS
        Records the restore rules of one changed rule, with the result they belong to, in the backup of the run.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Adds to an in-memory list; changes nothing on the system.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Rule,
        [Parameter(Mandatory = $true)][string]$Type,
        [Parameter(Mandatory = $true)]$Result,
        [Parameter(Mandatory = $true)]$Entry,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Backups
    )

    foreach ($previous in $Result.Previous) {
        $restore = [ordered]@{ ID = $Rule.ID }
        if (-not $previous.Contains('Name')) { $restore.Name = "Restore: $($Rule.Name)" }
        foreach ($key in $previous.Keys) { $restore[$key] = $previous[$key] }
        $section = if ($restore.Contains('_Section')) { $restore['_Section'] } else { "${Type}Rules" }
        $restore.Remove('_Section')
        $Backups.Add([pscustomobject]@{ Section = $section; Rule = $restore; Result = $Entry })
    }
}

function Invoke-ThemisPolicyRollback {
    <#
    .SYNOPSIS
        Puts back the changes of a run, newest first (-RollbackOnFailure), and marks each result RolledBack.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Entries,
        $Facts
    )

    $undo = @($Entries)
    [array]::Reverse($undo)
    foreach ($entry in $undo) {
        $back = Invoke-ThemisRuleCore -Type ($entry.Section -replace 'Rules$', '') -Rule ([pscustomobject]$entry.Rule) -Mode 'Enforce' -Facts $Facts
        $entry.Result | Add-Member -NotePropertyName RolledBack -NotePropertyValue ($back.Status -in 'Fixed', 'Compliant') -Force
        if ($back.Status -notin 'Fixed', 'Compliant') { Write-Warning "[Themis] Could not undo $($entry.Rule.ID): $($back.Reason)" }
    }
}
