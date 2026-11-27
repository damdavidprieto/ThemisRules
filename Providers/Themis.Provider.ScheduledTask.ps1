# ThemisRules ScheduledTask provider: whether a scheduled task exists and is enabled.
#
#   TaskPath   Folder of the task, starting and ending with "\" (default "\").
#   TaskName   Name of the task.
#   Ensure     Disabled (default), Enabled, Absent or Present.
#   Xml        Task definition, for Present (restore rules carry it).
# Disabled is met by a task that does not exist. Removing a task records its definition, so the restore rule
# registers it again exactly as it was. A scheduled task is how malware runs again after a restart; this lets a
# caller disable or remove one and still undo it.

function Get-ThemisScheduledTaskState {
    <#
    .SYNOPSIS
        Whether a task exists, its state and its XML definition, or $null when it does not exist. Separate so the tests can mock it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$TaskPath, [Parameter(Mandatory = $true)][string]$TaskName)

    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) { return $null }
    $xml = Export-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    return [pscustomobject]@{ State = "$($task.State)"; Xml = "$xml" }
}

function Set-ThemisScheduledTaskState {
    <#
    .SYNOPSIS
        Disables, enables, removes or registers (from XML) a task.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$TaskPath,
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][ValidateSet('Disabled', 'Enabled', 'Absent', 'Present')][string]$Ensure,
        [string]$Xml
    )

    if (-not $PSCmdlet.ShouldProcess("$TaskPath$TaskName", "Make the task $Ensure")) { return }
    switch ($Ensure) {
        'Disabled' { $null = Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop }
        'Enabled' { $null = Enable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop }
        'Absent' { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction Stop }
        'Present' { $null = Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Xml $Xml -Force -ErrorAction Stop }
    }
}

function Get-ThemisScheduledTaskProblem {
    <#
    .SYNOPSIS
        Why a scheduled task rule cannot be evaluated, or $null when it can.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Ensure,
        [Parameter(Mandatory = $true)]$Rule
    )

    if ($Path -notmatch '^\\([^\\/:*?"<>|]+\\)*$' -or $Name -notmatch '^[^\\/:*?"<>|]+$') {
        return "TaskPath must start and end with '\' and TaskName must be a plain name: '$Path' '$Name'."
    }
    if ($Ensure -notin 'Disabled', 'Enabled', 'Absent', 'Present') {
        return "Ensure must be Disabled, Enabled, Absent or Present: '$Ensure'."
    }
    if ($Ensure -eq 'Present' -and -not $Rule.Xml) { return 'Ensure Present needs the task definition in Xml.' }
    return $null
}

function Test-ThemisScheduledTaskEnsure {
    <#
    .SYNOPSIS
        Whether a task, as it is now (Task, or $null when missing; State), meets Ensure.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)][string]$Ensure, $Task, [string]$State)

    switch ($Ensure) {
        'Disabled' { return (-not $Task -or $State -eq 'Disabled') }
        'Enabled' { return ([bool]$Task -and $State -ne 'Disabled') }
        'Absent' { return (-not $Task) }
        'Present' { return [bool]$Task }
    }
}

function Get-ThemisScheduledTaskPrevious {
    <#
    .SYNOPSIS
        How to put a task back: its old state, or its whole definition when the task was removed.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param($Task, [Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Ensure, [string]$State)

    if (-not $Task) { return [ordered]@{ TaskPath = $Path; TaskName = $Name; Ensure = 'Absent' } }
    if ($Ensure -eq 'Absent') { return [ordered]@{ TaskPath = $Path; TaskName = $Name; Ensure = 'Present'; Xml = $Task.Xml } }
    if ($State -eq 'Disabled') { return [ordered]@{ TaskPath = $Path; TaskName = $Name; Ensure = 'Disabled' } }
    return [ordered]@{ TaskPath = $Path; TaskName = $Name; Ensure = 'Enabled' }
}

function Invoke-ThemisScheduledTaskChange {
    <#
    .SYNOPSIS
        Enforce: applies Ensure to a task. Returns 'NeedsElevation' when Windows refuses for lack of rights; other
        errors are thrown.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Called by the provider only in Enforce mode, after the engine has asked ShouldProcess.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Ensure,
        [string]$Xml
    )

    try {
        Set-ThemisScheduledTaskState -TaskPath $Path -TaskName $Name -Ensure $Ensure -Xml $Xml -Confirm:$false
        return 'Changed'
    }
    catch [System.UnauthorizedAccessException] { return 'NeedsElevation' }
    catch {
        if ("$($_.Exception.Message)" -match 'Access is denied|Acceso denegado|0x80070005') { return 'NeedsElevation' }
        throw
    }
}

function Invoke-ThemisScheduledTaskRule {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Rule,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $result = New-ThemisProviderResult
    $path = if ($Rule.TaskPath) { "$($Rule.TaskPath)" } else { '\' }
    $name = "$($Rule.TaskName)"
    $ensure = if ($Rule.Ensure) { "$($Rule.Ensure)" } else { 'Disabled' }
    $problem = Get-ThemisScheduledTaskProblem -Path $path -Name $name -Ensure $ensure -Rule $Rule
    if ($problem) {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason $problem
        return $result
    }
    $full = "$path$name"

    try {
        $task = Get-ThemisScheduledTaskState -TaskPath $path -TaskName $name
        $state = if ($task) { $task.State } else { 'Missing' }
        $result.Actual = $state
        $result.Data = @{ State = $state }
        if (Test-ThemisScheduledTaskEnsure -Ensure $ensure -Task $task -State $state) {
            Set-ThemisProviderStatus -Result $result -Status 'Compliant' -Reason $(if ($task) { "$full is $state." } else { "$full does not exist." })
            $result.IsCompliant = $true
            return $result
        }
        Set-ThemisProviderStatus -Result $result -Status 'Non-Compliant' -Reason $(if ($task) { "$full is $state; required: $ensure." } else { "$full does not exist; required: $ensure." })
        if ($Mode -ne 'Enforce') { return $result }
        if (-not $task -and $ensure -eq 'Enabled') {
            Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "$full does not exist, so it cannot be enabled."
            return $result
        }

        if ((Invoke-ThemisScheduledTaskChange -Path $path -Name $name -Ensure $ensure -Xml "$($Rule.Xml)") -eq 'NeedsElevation') {
            Set-ThemisProviderStatus -Result $result -Status 'NeedsElevation' -Reason "Changing $full requires an elevated session (Run as administrator)."
            return $result
        }

        $after = Get-ThemisScheduledTaskState -TaskPath $path -TaskName $name
        $afterState = if ($after) { $after.State } else { 'Missing' }
        $result.Actual = $afterState
        $result.Data = @{ State = $afterState }
        if (-not (Test-ThemisScheduledTaskEnsure -Ensure $ensure -Task $after -State $afterState)) {
            Set-ThemisProviderStatus -Result $result -Status 'EnforceFailed' -Reason "$full is still $afterState."
            return $result
        }
        $result.Previous = Get-ThemisScheduledTaskPrevious -Task $task -Path $path -Name $name -Ensure $ensure -State $state
        Set-ThemisProviderStatus -Result $result -Status 'Fixed'
        $result.IsCompliant = $true
        $result.Reason = "$full is now $(if ($after) { $afterState } else { 'removed' })."
    }
    catch {
        Set-ThemisProviderStatus -Result $result -Status 'Error' -Reason "Provider Error: $_"
    }
    return $result
}
