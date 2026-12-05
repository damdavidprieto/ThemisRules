function Get-ThemisBackupFolder {
    <#
    .SYNOPSIS
        Default folder for Enforce backups.
    .DESCRIPTION
        Elevated sessions on Windows use ThemisRules\Backups under %ProgramData%, a folder that only
        administrators and SYSTEM can change: a backup is restored as administrator, so a program
        running without elevation must not be able to edit it. Other sessions use ThemisRules\Backups
        under %LOCALAPPDATA% (or ~/.local/share); their changes are limited to what that user can
        already do.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ((Test-ThemisElevated) -and $env:ProgramData) {
        return (Join-Path (Join-Path $env:ProgramData 'ThemisRules') 'Backups')
    }
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local/share' }
    return (Join-Path (Join-Path $base 'ThemisRules') 'Backups')
}

function Initialize-ThemisBackupFolder {
    <#
    .SYNOPSIS
        Creates the backup folder. When elevated on Windows, it is owned by Administrators and only
        SYSTEM and Administrators can change it (inherited permissions are removed).
    .DESCRIPTION
        Only the default elevated folder, under %ProgramData%\ThemisRules, is protected. The
        protection is applied every time, also when the folder already exists: any user can create
        folders in %ProgramData%, so a folder made beforehand by someone else is taken over instead
        of trusted. The ThemisRules folder above it gets the same protection.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Folder)

    if (-not $PSCmdlet.ShouldProcess($Folder, 'Create backup folder')) { return }
    $null = [System.IO.Directory]::CreateDirectory($Folder)
    # Only the default elevated folder is protected. A folder given with -BackupPath keeps its
    # permissions: changing them could lock its owner out of their own folder.
    if (-not (Test-ThemisElevated) -or -not $env:ProgramData) { return }
    $root = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramData 'ThemisRules'))
    $full = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\')
    if ($full -ine $root -and -not $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { return }

    $targets = @($root)
    if ($full -ine $root) { $targets += $full }
    foreach ($dir in $targets) {
        $security = New-Object System.Security.AccessControl.DirectorySecurity
        $security.SetSecurityDescriptorSddlForm('O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        Set-Acl -LiteralPath $dir -AclObject $security -ErrorAction Stop
    }
}

function Test-ThemisTrustedPath {
    <#
    .SYNOPSIS
        True when only SYSTEM, Administrators and TrustedInstaller can change the file or folder.
    .DESCRIPTION
        Checks the owner and every allow entry that grants write, delete, permission or ownership
        rights. Used before restoring a backup as administrator: a file that a program running
        without elevation can edit must not decide what an elevated session writes. Inherit-only
        entries do not apply to the object itself and are ignored. Always true off Windows.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not $IsWindows) { return $true }
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes,
    # Delete, ChangePermissions, TakeOwnership, GenericAll and GenericWrite.
    $writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin $trusted) { return $false }
        foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ("$($ace.AccessControlType)" -ne 'Allow') { continue }
            if ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            if (([int64]$ace.FileSystemRights -band $writeMask) -and $ace.IdentityReference.Value -notin $trusted) { return $false }
        }
        return $true
    }
    catch {
        return $false
    }
}

function Save-ThemisBackup {
    <#
    .SYNOPSIS
        Writes the previous values recorded by Enforce as a policy file and returns its path.
    .DESCRIPTION
        Called after every changed rule with all the entries recorded so far. The first call picks a
        new file name (time to the millisecond plus a random suffix, so two runs never share a file);
        later calls of the same run pass it in -File and replace its content. The file is written
        under a temporary name and then moved into place, so it is never left half written.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$PolicyName,
        [Parameter(Mandatory = $true)][string]$PolicyPath,
        [Parameter(Mandatory = $true)][object[]]$Entries,
        [string]$File,
        # Data of the caller, kept under Meta.Custom and part of the ContentHash (see Invoke-ThemisPolicy -BackupMeta).
        $Custom
    )

    $stamp = Get-Date
    if (-not $File) {
        Initialize-ThemisBackupFolder -Folder $Folder -Confirm:$false
        $safeName = ($PolicyName -replace '[^A-Za-z0-9._-]+', '-').Trim('-')
        $suffix = [guid]::NewGuid().ToString('N').Substring(0, 6)
        $File = Join-Path $Folder ("{0}-{1}-{2}.json" -f $stamp.ToString('yyyyMMdd-HHmmss-fff'), $suffix, $safeName)
    }

    $backup = [ordered]@{
        Meta = [ordered]@{
            Name         = "Backup before enforcing $PolicyName"
            Version      = '1.0.0'
            Created      = $stamp.ToString('yyyy-MM-dd HH:mm:ss')
            SourcePolicy = $PolicyPath
            Description  = 'Values that Invoke-ThemisPolicy -Mode Enforce changed, as they were before. Apply it with Restore-ThemisBackup to put them back.'
        }
    }
    if ($null -ne $Custom) { $backup.Meta['Custom'] = $Custom }
    foreach ($group in $Entries | Group-Object Section) {
        $backup[$group.Name] = @($group.Group | ForEach-Object { $_.Rule })
    }
    # Hash of the restore rules: Restore-ThemisBackup refuses a backup whose content no longer matches it, also
    # when it was copied to another folder.
    $backup.Meta.ContentHash = Get-ThemisBackupHash -Backup ([pscustomobject]$backup)

    if ($PSCmdlet.ShouldProcess($File, 'Save backup of previous values')) {
        $temp = "$File.tmp"
        $backup | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $temp -Encoding UTF8
        Move-Item -LiteralPath $temp -Destination $File -Force
    }
    return $File
}

function ConvertTo-ThemisCanonicalText {
    <#
    .SYNOPSIS
        A text form of a value that is the same in every run and after a JSON round trip.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) { return '"' + $Value.Replace('\', '\\').Replace('"', '\"') + '"' }
    if ($Value -is [System.Collections.IDictionary]) {
        return '{' + ((@($Value.Keys | ForEach-Object { "$_" } | Sort-Object) | ForEach-Object { "$_=$(ConvertTo-ThemisCanonicalText $Value[$_])" }) -join ',') + '}'
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        return '{' + ((@($Value.PSObject.Properties.Name | Sort-Object) | ForEach-Object { "$_=$(ConvertTo-ThemisCanonicalText $Value.$_)" }) -join ',') + '}'
    }
    if ($Value -is [System.Collections.IEnumerable]) { return '[' + ((@($Value) | ForEach-Object { ConvertTo-ThemisCanonicalText $_ }) -join ',') + ']' }
    if ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal]) { return ([decimal]$Value).ToString([cultureinfo]::InvariantCulture) }
    return ([string]$Value)
}

function Get-ThemisBackupHash {
    <#
    .SYNOPSIS
        SHA-256 of the restore rules of a backup (every section but Meta), in a form that does not depend on JSON formatting.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)]$Backup)
    $parts = @(foreach ($name in @($Backup.PSObject.Properties.Name | Where-Object { $_ -ne 'Meta' } | Sort-Object)) {
            "$name=$(ConvertTo-ThemisCanonicalText @($Backup.$name))"
        })
    # The caller's data (Meta.Custom), when there is some: a backup without it keeps the hash it always had.
    $meta = $Backup.Meta
    $custom = if ($meta -is [System.Collections.IDictionary]) { $meta['Custom'] } elseif ($meta) { $meta.Custom } else { $null }
    if ($null -ne $custom) { $parts += "Meta.Custom=$(ConvertTo-ThemisCanonicalText $custom)" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($parts -join "`n"))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
