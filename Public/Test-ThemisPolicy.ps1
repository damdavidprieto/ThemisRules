# Fields that every rule may have, whatever its type.
$script:ThemisCommonRuleFields = 'ID', 'Name', 'MacroLevel', 'Description', 'AppliesIf', 'DependsOn', 'RequiresRestart', 'Severity', 'References', 'Caution'

function Test-ThemisPolicy {
    <#
    .SYNOPSIS
        Checks a policy file against the policy schema and returns every problem found.

    .DESCRIPTION
        Reports, one object per problem (Section, ID, Problem): sections that no provider handles, rules without
        a required field, and fields that the schema does not know. An unknown field is usually a typo, such as
        "Vaule" for "Value": without this check the rule would run without it and do something else than meant.
        Fields starting with "_" are ignored (the engine adds them), and so are the fields every rule may have (ID,
        Name, MacroLevel, Description, AppliesIf, DependsOn, RequiresRestart, Severity, References and Caution). A Severity
        other than Low, Medium, High or Critical is a problem too. Returns nothing when the policy is valid.
        Invoke-ThemisPolicy -Strict runs it first and refuses a policy with problems.

    .PARAMETER Path
        The policy file.

    .PARAMETER InputObject
        The policy as an object or hashtable in memory, as ConvertFrom-Json returns it or as you would write it to
        a file, so a tool that builds policies does not need a temporary file.

    .EXAMPLE
        Test-ThemisPolicy -Path .\baseline.json

        Lists the problems of the policy, if any.

    .EXAMPLE
        Test-ThemisPolicy -InputObject @{ Meta = @{ Name = 'Mine'; Version = '1.0.0' }; ServiceRules = @($rule) }

        Checks a policy built in memory.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Path')]
        [string]$Path,

        [Parameter(Mandatory = $true, ParameterSetName = 'Object')]
        [object]$InputObject
    )

    if ($PSCmdlet.ParameterSetName -eq 'Object') {
        # Through JSON, so a hashtable is checked exactly as the same policy read from a file would be.
        $policy = $InputObject | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    }
    else {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Policy not found: $Path" }
        $policy = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    $schemaFile = Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) 'Schema') 'ThemisPolicy.schema.json'
    $schema = Get-Content -LiteralPath $schemaFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($script:ProviderCache.Count -eq 0) { Initialize-ThemisProviders }

    if ($policy.Meta -and $null -ne $policy.Meta.SchemaVersion -and "$($policy.Meta.SchemaVersion)" -ne '1') {
        [pscustomobject]@{ Section = 'Meta'; ID = $null; Problem = "SchemaVersion $($policy.Meta.SchemaVersion) is not supported: this version of ThemisRules reads SchemaVersion 1." }
    }
    foreach ($section in $policy.PSObject.Properties) {
        if ($section.Name -eq 'Meta') { continue }
        if ($section.Name -notmatch '^(.+)Rules$' -or -not $script:ProviderCache.ContainsKey($Matches[1])) {
            [pscustomobject]@{ Section = $section.Name; ID = $null; Problem = 'No provider handles this section: its rules would be skipped.' }
            continue
        }
        $definition = $schema.properties.($section.Name)
        $known = @(); $required = @()
        if ($definition -and $definition.items) {
            $known = @($definition.items.properties.PSObject.Properties.Name)
            $required = @($definition.items.required)
        }
        foreach ($rule in @($section.Value)) {
            $id = "$($rule.ID)"
            if ($rule.Severity -and "$($rule.Severity)" -notin 'Low', 'Medium', 'High', 'Critical') {
                [pscustomobject]@{ Section = $section.Name; ID = $id; Problem = "Severity must be Low, Medium, High or Critical: '$($rule.Severity)'." }
            }
            foreach ($field in $required) {
                # An empty list is a valid value (UserRights: nobody holds the right); a missing field is not.
                if ($null -eq $rule.PSObject.Properties[$field] -or ($null -eq $rule.$field)) {
                    [pscustomobject]@{ Section = $section.Name; ID = $id; Problem = "Required field $field is missing." }
                }
            }
            if (-not $known.Count) { continue }
            foreach ($field in $rule.PSObject.Properties.Name) {
                if ($field.StartsWith('_') -or $field -in $known -or $field -in $script:ThemisCommonRuleFields) { continue }
                $hint = @($known | Where-Object { [string]::Equals($_, $field, 'OrdinalIgnoreCase') -or (Get-ThemisEditDistance $_ $field) -le 2 }) | Select-Object -First 1
                [pscustomobject]@{ Section = $section.Name; ID = $id; Problem = "Unknown field $field$(if ($hint) { " (did you mean ${hint}?)" })." }
            }
        }
    }
}
