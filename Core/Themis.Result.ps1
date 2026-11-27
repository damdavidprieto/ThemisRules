# ThemisRules: the steps every provider takes on its result.
#
# A provider returns one ordered dictionary with Status, IsCompliant, Reason and Actual, and Data, Previous or
# RequiresRestart when it has them. These helpers make the common steps the same in every provider. They change the
# dictionary in place and return nothing: a provider still returns the result itself.

function New-ThemisProviderResult {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an object in memory; changes nothing on the system.')]
    <#
    .SYNOPSIS
        A new provider result: Unknown and not compliant until the provider sets its status.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()

    return [ordered]@{ Status = 'Unknown'; IsCompliant = $false; Reason = ''; Actual = $null }
}

function Set-ThemisProviderStatus {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes only the result object it is given; changes nothing on the system.')]
    <#
    .SYNOPSIS
        Sets the Status of a provider result and, when given, its Reason. IsCompliant is left as it is.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.Specialized.OrderedDictionary]$Result,

        [Parameter(Mandatory = $true)]
        [string]$Status,

        [string]$Reason
    )

    $Result.Status = $Status
    if ($PSBoundParameters.ContainsKey('Reason')) { $Result.Reason = $Reason }
}
