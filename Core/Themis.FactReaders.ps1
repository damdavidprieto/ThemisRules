# ThemisRules: the readers of the built-in facts about this machine. Core/Themis.Fact.ps1 lists them.

function Read-ThemisOSFact {
    <#
    .SYNOPSIS
        Facts about Windows, the session and the computer.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $cv = Invoke-ThemisSafe { Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop }
    $build = Invoke-ThemisSafe { [int]$cv.CurrentBuild }
    $name = Invoke-ThemisSafe { "$($cv.ProductName)" }
    # ProductName still says Windows 10 on Windows 11.
    if ($name -and $build -ge 22000) { $name = $name -replace 'Windows 10', 'Windows 11' }
    $cs = Invoke-ThemisSafe { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop }
    # By SID, so it does not depend on the language; deny-only groups count: the account is still an administrator.
    $admin = Invoke-ThemisSafe {
        $rows = & (Get-ThemisSystemTool 'whoami.exe') /groups /fo csv /nh | ConvertFrom-Csv -Header 'Name', 'Type', 'Sid', 'Attributes'
        [bool]@($rows | Where-Object Sid -EQ 'S-1-5-32-544').Count
    }
    return @{
        OSBuild             = $build
        OSName              = $name
        DisplayVersion      = Invoke-ThemisSafe { "$($cv.DisplayVersion)" }
        IsElevated          = Test-ThemisElevated
        UserIsAdministrator = $admin
        DomainJoined        = Invoke-ThemisSafe { [bool]$cs.PartOfDomain }
        IsLaptop            = Invoke-ThemisSafe { [bool]@(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop).Count }
        # The same Win32_ComputerSystem instance as DomainJoined: one query for both.
        DeviceModel         = Invoke-ThemisSafe { $text = "$($cs.Manufacturer) $($cs.Model)" -replace '\s+', ' '; $text = $text.Trim(); if ($text) { $text } }
    }
}

function Read-ThemisBootFact {
    <#
    .SYNOPSIS
        The LastBootTime fact, from Win32_OperatingSystem.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    # CIM returns the boot time already in local time.
    return @{ LastBootTime = Invoke-ThemisSafe { (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } }
}

function Read-ThemisKeyboardFact {
    <#
    .SYNOPSIS
        The KeyboardDevices fact: the keyboards connected now. An empty list when there are none, $null when they cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $keyboards = $null
    try {
        $keyboards = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass='Keyboard'" -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ Name = "$($_.Name)"; DeviceID = "$($_.DeviceID)" }
            })
    }
    catch { $keyboards = $null }
    return @{ KeyboardDevices = $keyboards }
}

function Get-ThemisVolumeShellProtection {
    <#
    .SYNOPSIS
        BitLocker protection of a volume as Explorer shows it: 1 when on. Works without elevation, for the account of the session only.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Root)
    try {
        $shell = New-Object -ComObject Shell.Application
        return $shell.NameSpace($Root).Self.ExtendedProperty('System.Volume.BitLockerProtection')
    }
    catch { return $null }
}

function Read-ThemisVolumesFact {
    <#
    .SYNOPSIS
        The Volumes fact: the volumes with a drive letter, and whether BitLocker protection is on.
    .DESCRIPTION
        Elevated, Win32_EncryptableVolume answers for every volume. Without elevation it does not, so each volume is asked
        to Explorer, which only knows the account of the session: a volume it does not answer for is $null.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $volumes = $null
    try {
        $volumes = @(Get-CimInstance -ClassName Win32_Volume -Property DriveLetter, DeviceID, FileSystem, BootVolume -ErrorAction Stop | Where-Object DriveLetter)
    }
    catch { return @{ Volumes = $null } }

    # Elevated: the protection status of every encryptable volume, read once.
    $protected = @{}
    $answered = $false
    if (Test-ThemisElevated) {
        try {
            $rows = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Property DriveLetter, ProtectionStatus -ErrorAction Stop)
            foreach ($row in $rows) { $protected["$($row.DriveLetter)"] = ($row.ProtectionStatus -eq 1) }
            $answered = $true
        }
        catch { $answered = $false }
    }

    $result = foreach ($volume in $volumes) {
        $letter = "$($volume.DriveLetter)"
        if ($answered) { $encrypted = [bool]$protected[$letter] }
        else {
            $value = Get-ThemisVolumeShellProtection -Root "$letter\"
            $encrypted = if ($null -eq $value) { $null } else { $value -eq 1 }
        }
        [pscustomobject]@{
            DriveLetter = $letter; DeviceID = "$($volume.DeviceID)"; FileSystem = "$($volume.FileSystem)"
            IsSystem = [bool]$volume.BootVolume; Encrypted = $encrypted
        }
    }
    return @{ Volumes = @($result) }
}

function Read-ThemisFirmwareFact {
    <#
    .SYNOPSIS
        Facts about the firmware, Secure Boot and the TPM.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $secureBoot = Invoke-ThemisSafe { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) }
    if ($null -eq $secureBoot) {
        # Without elevation Confirm-SecureBootUEFI fails: the registry has the same state.
        $secureBoot = Invoke-ThemisSafe { [bool](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled' -ErrorAction Stop) }
    }
    $certs = Invoke-ThemisSafe { "$(Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing' -Name 'UEFICA2023Status' -ErrorAction Stop)" }
    # Without elevation Get-Tpm can answer that there is no TPM instead of failing: it is only asked as administrator.
    $tpm = $null
    if (Test-ThemisElevated) { $tpm = Invoke-ThemisSafe { [bool](Get-Tpm -ErrorAction Stop).TpmPresent } }
    if ($null -eq $tpm) {
        # The TPM driver is found by service or ACPI ID, which do not depend on the language.
        $tpm = Invoke-ThemisSafe { [bool]@(Get-CimInstance -ClassName Win32_PnPEntity -Filter "Service='TPM' OR PNPDeviceID LIKE '%MSFT0101%' OR PNPDeviceID LIKE '%PNP0C31%'" -ErrorAction Stop).Count }
    }
    $uefi = $null
    if ($env:firmware_type) { $uefi = $env:firmware_type -eq 'UEFI' }
    return @{
        UefiFirmware           = $uefi
        SecureBootOn           = $secureBoot
        SecureBootCertsUpdated = $(if ($certs) { $certs -eq 'Updated' } else { $null })
        TpmPresent             = $tpm
    }
}

function Read-ThemisDeviceGuardFact {
    <#
    .SYNOPSIS
        Facts about virtualization-based security, memory integrity, Credential Guard and kernel stack protection
        (Win32_DeviceGuard). One read of the instance gives all of them.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $dg = Invoke-ThemisSafe { Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop }
    $running = @(Invoke-ThemisSafe { @($dg.SecurityServicesRunning) } @())
    return @{
        VbsCapable             = $(if ($dg) { @($dg.AvailableSecurityProperties) -contains 1 } else { $null })
        VbsRunning             = $(if ($dg) { [int]$dg.VirtualizationBasedSecurityStatus -eq 2 } else { $null })
        HvciRunning            = $(if ($dg) { $running -contains 2 } else { $null })
        CredentialGuardRunning = $(if ($dg) { $running -contains 1 } else { $null })
        KernelStackProtection  = $(if ($dg) { $running -contains 5 } else { $null })
    }
}

function Read-ThemisDmaGuardFact {
    <#
    .SYNOPSIS
        Kernel DMA protection. It needs a small compiled helper, which takes about a second in a new process, so it is
        read on its own: the facts that do not need it do not pay for it.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    # SystemDmaGuardPolicyInformation (202): the same query System Information uses.
    $dma = Invoke-ThemisSafe {
        if (-not ('ThemisRules.DmaGuard' -as [type])) {
            Add-Type -Namespace ThemisRules -Name DmaGuard -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtQuerySystemInformation(int infoClass, byte[] buffer, int length, out int returned);'
        }
        $buffer = New-Object byte[] 1
        $returned = 0
        if (('ThemisRules.DmaGuard' -as [type])::NtQuerySystemInformation(202, $buffer, 1, [ref]$returned) -ne 0) { return $null }
        [bool]$buffer[0]
    }
    return @{ KernelDmaProtection = $dma }
}

function Read-ThemisThunderboltFact {
    <#
    .SYNOPSIS
        The machine has Thunderbolt or USB4 ports, from the PnP devices with those names.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    return @{ HasDmaPorts = Invoke-ThemisSafe { [bool]@(Get-CimInstance -ClassName Win32_PnPEntity -Filter "Name LIKE '%Thunderbolt%' OR Name LIKE '%USB4%'" -ErrorAction Stop).Count } }
}
function Resolve-ThemisBitLockerState {
    <#
    .SYNOPSIS
        BitLockerSystemDrive from the shell value and, when it could be read, from the BitLocker volume, which wins:
        an elevated session of another account (UAC with the credentials of an administrator account) gets a shell
        value that says off for a drive that is on.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param($ShellState, $Volume)
    if ($Volume) { return "$($Volume.ProtectionStatus)" -eq 'On' }
    return $ShellState
}

function ConvertTo-ThemisBitLockerShellState {
    <#
    .SYNOPSIS
        The BitLocker state of the system drive from its shell value: $true on, $false off, $null when the value does not say.
    .DESCRIPTION
        1 (on), 3 (encrypting) and 6 (on and locked) mean on; 2 (off) and 5 (suspended) mean off. Any other value, or none, is
        unknown: a check on it reports Unknown instead of a failure.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param($Value)

    if ($null -eq $Value) { return $null }
    $number = 0
    if (-not [int]::TryParse("$Value", [ref]$number)) { return $null }
    if ($number -in 1, 3, 6) { return $true }
    if ($number -in 2, 5) { return $false }
    return $null
}

function Read-ThemisBitLockerFact {
    <#
    .SYNOPSIS
        Facts about BitLocker on the system drive.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'Get-BitLockerVolume is only called when it exists; a missing module leaves the fact $null.')]
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    # The shell property is instant and works without elevation; Get-BitLockerVolume takes seconds and needs it.
    $state = Invoke-ThemisSafe {
        $shell = New-Object -ComObject Shell.Application
        $value = $shell.NameSpace(17).ParseName($env:SystemDrive).ExtendedProperty('System.Volume.BitLockerProtection')
        # 1 on, 3 encrypting, 6 on and locked; 2 off, 5 suspended. Any other value does not say: unknown, not off.
        ConvertTo-ThemisBitLockerShellState -Value $value
    }
    $volume = $null
    if (Test-ThemisElevated) { $volume = Invoke-ThemisSafe { Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop } }
    $state = Resolve-ThemisBitLockerState -ShellState $state -Volume $volume
    $pin = $null
    if ($volume -and "$($volume.ProtectionStatus)" -eq 'On') {
        $pin = [bool]@($volume.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -in 'TpmPin', 'TpmPinStartupKey', 'TpmStartupKey' }).Count
    }
    return @{ BitLockerSystemDrive = $state; BitLockerStartupPin = $pin }
}

function ConvertFrom-ThemisAntivirusState {
    <#
    .SYNOPSIS
        Decodes productState of a Windows Security antivirus: the second byte 0x10/0x11 means on, the third 0x00 up to date.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][long]$ProductState)
    $hex = '{0:X6}' -f $ProductState
    $hex = $hex.Substring($hex.Length - 6)
    $enabled = $hex.Substring(2, 2) -in '10', '11'
    $upToDate = $hex.Substring(4, 2) -eq '00'
    return [pscustomobject]@{
        Name = $Name; Enabled = $enabled; UpToDate = $upToDate
        Text = "${Name}: $(if ($enabled) { 'on' } else { 'off' }), $(if ($upToDate) { 'up to date' } else { 'out of date' })"
    }
}

function Read-ThemisAntivirusFact {
    <#
    .SYNOPSIS
        Facts about the antivirus products registered in Windows Security.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $products = @(Invoke-ThemisSafe { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntivirusProduct -ErrorAction Stop } @())
    $states = @($products | Where-Object displayName | ForEach-Object { ConvertFrom-ThemisAntivirusState -Name "$($_.displayName)" -ProductState ([long]$_.productState) })
    $defender = @($states | Where-Object { $_.Name -match 'Windows Defender|Microsoft Defender' }) | Select-Object -First 1
    $facts = @{
        AntivirusHealthy    = $(if ($states.Count) { [bool]@($states | Where-Object { $_.Enabled -and $_.UpToDate }).Count } else { $null })
        AntivirusStatus     = (@($states | ForEach-Object Text) -join '; ')
        AntivirusProducts   = @($states | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $_.Enabled; UpToDate = $_.UpToDate } })
        ThirdPartyAntivirus = (@($states | Where-Object { $_.Name -notmatch 'Windows Defender|Microsoft Defender' } | ForEach-Object Name | Select-Object -Unique) -join ', ')
        DefenderActive      = $null
        DefenderMode        = $null
    }
    if ($states.Count) {
        # With another antivirus as the main one, Defender is passive: Windows Security already says so, without the
        # seconds Get-MpComputerStatus takes.
        $facts.DefenderActive = [bool]($defender -and $defender.Enabled)
        $facts.DefenderMode = if (-not $defender) { 'Off' } elseif ($defender.Enabled) { 'Active' } else { 'Passive' }
    }
    else {
        # Windows Server has no Windows Security list.
        $mp = Invoke-ThemisSafe { Get-MpComputerStatus -ErrorAction Stop }
        if ($mp) {
            $facts.DefenderActive = [bool]("$($mp.AMRunningMode)" -eq 'Normal' -and $mp.AntivirusEnabled)
            # Always one of the documented values, whatever text this version of Defender uses.
            $facts.DefenderMode = switch -Regex ("$($mp.AMRunningMode)") { '^Normal$' { 'Active' } 'EDR Block' { 'EDR Block' } 'Passive' { 'Passive' } '^Not running$|^$' { 'Off' } default { 'Unknown' } }
        }
    }
    return $facts
}

function Get-ThemisLastSecurityUpdate {
    <#
    .SYNOPSIS
        Date of the newest security update in a list of Win32_QuickFixEngineering entries, or $null.
    .DESCRIPTION
        The description is always in English. When no entry is marked as a security update (Windows removes the ones a
        newer update replaces), the newest update of any kind is used, rather than raising a false alarm.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([object[]]$Fixes)
    $dated = @($Fixes | Where-Object { $_ -and $_.InstalledOn })
    $security = @($dated | Where-Object { "$($_.Description)" -match 'Security' })
    $from = if ($security.Count) { $security } else { $dated }
    $newest = $from | Sort-Object { [datetime]$_.InstalledOn } -Descending | Select-Object -First 1
    if ($newest) { return [datetime]$newest.InstalledOn }
    return $null
}

function Read-ThemisUpdatesFact {
    <#
    .SYNOPSIS
        Facts about installed security updates.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $last = Get-ThemisLastSecurityUpdate -Fixes @(Invoke-ThemisSafe { Get-CimInstance -ClassName Win32_QuickFixEngineering -Property InstalledOn, Description -ErrorAction Stop } @())
    $days = if ($last) { [int]((Get-Date) - $last).TotalDays } else { $null }
    # There is at least one security update a month: more than 40 days means updates are stuck.
    return @{ LastSecurityUpdateDays = $days; UpdatesRecent = $(if ($null -ne $days) { $days -le 40 } else { $null }) }
}

function Read-ThemisSmartAppControlFact {
    <#
    .SYNOPSIS
        Facts about Smart App Control (Windows 11 22H2 and later).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $value = Invoke-ThemisSafe { [int](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState' -ErrorAction Stop) }
    $state = switch ($value) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation' } default { $null } }
    return @{ SmartAppControlState = $state; SmartAppControlOn = $(if ($null -ne $value) { $value -eq 1 } else { $null }) }
}

function Read-ThemisAccountsFact {
    <#
    .SYNOPSIS
        Facts about local accounts. Win32_UserAccount works without elevation.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $users = @(Invoke-ThemisSafe { Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop } @())
    $without = @($users | Where-Object { -not $_.Disabled -and -not $_.PasswordRequired } | ForEach-Object Name)
    return @{
        AllAccountsHavePassword = $(if ($users.Count) { $without.Count -eq 0 } else { $null })
        AccountsWithoutPassword = $without -join ', '
    }
}

function Read-ThemisDnsFact {
    <#
    .SYNOPSIS
        Facts about the DNS servers and DNS over HTTPS.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    # The DNS classes are read as CIM: the DnsClient cmdlets load a slow module in every new process.
    $templates = @(Invoke-ThemisSafe { Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_DnsClientDohServerAddress -ErrorAction Stop | ForEach-Object ServerAddress } @())
    $servers = @(Invoke-ThemisSafe { Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_DNSClientServerAddress -Filter 'AddressFamily=2' -ErrorAction Stop | ForEach-Object ServerAddresses } @() | Where-Object { $_ } | Select-Object -Unique)
    return @{
        DnsServers   = $servers -join ', '
        DnsEncrypted = $(if ($servers.Count) { -not @($servers | Where-Object { $templates -notcontains $_ }).Count } else { $null })
    }
}

function Read-ThemisDevicesFact {
    <#
    .SYNOPSIS
        Facts about printers, radios, cameras, microphones and shared folders.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $virtual = 'PDF|XPS|OneNote|Fax|Send To|Microsoft Print'
    # One CIM query for every device class: Get-PnpDevice is several times slower.
    $pnp = @(Invoke-ThemisSafe { Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass='Bluetooth' OR PNPClass='Camera' OR PNPClass='Image' OR PNPClass='AudioEndpoint'" -ErrorAction Stop } @() | Where-Object { $_.Status -eq 'OK' })
    return @{
        # From the registry: Win32_Printer fails while the Print Spooler is stopped.
        HasPrinters   = Invoke-ThemisSafe {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers'
            # The key only exists once a printer has been installed.
            if (-not (Test-Path -LiteralPath $key)) { return $false }
            [bool]@(Get-ChildItem -LiteralPath $key -ErrorAction Stop | Where-Object { $_.PSChildName -notmatch $virtual }).Count
        }
        HasBluetooth  = [bool]@($pnp | Where-Object PNPClass -EQ 'Bluetooth').Count
        HasCamera     = [bool]@($pnp | Where-Object { $_.PNPClass -in 'Camera', 'Image' }).Count
        # Capture endpoints (microphones) have IDs SWD\MMDEVAPI\{0.0.1.*}.
        HasMicrophone = [bool]@($pnp | Where-Object { $_.PNPClass -eq 'AudioEndpoint' -and $_.DeviceID -like 'SWD\MMDEVAPI\{0.0.1.*' }).Count
        # CIM instead of Get-NetAdapter, which loads a slow module in every new process: the same physical adapters.
        HasWifi       = Invoke-ThemisSafe { [bool]@(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetAdapter -Filter 'HardwareInterface=True' -ErrorAction Stop | Where-Object { $_.NdisPhysicalMedium -eq 9 -or $_.InterfaceDescription -match 'Wireless|Wi-?Fi|802\.11' }).Count }
        HasSmbShares  = Invoke-ThemisSafe { [bool]@(Get-CimInstance -ClassName Win32_Share -ErrorAction Stop | Where-Object { $_.Type -eq 0 -and $_.Name -notmatch '\$$' }).Count }
    }
}

function Test-ThemisHwAccessDriver {
    <#
    .SYNOPSIS
        True when a driver path names a driver known to give direct access to hardware.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Path)
    if (-not $Path) { return $false }
    return [System.IO.Path]::GetFileName(($Path -replace '^\\\?\?\\', '')) -match $script:ThemisHwAccessDriverPattern
}

function Read-ThemisDriversFact {
    <#
    .SYNOPSIS
        Facts about loaded drivers.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $drivers = @(Invoke-ThemisSafe { Get-CimInstance -ClassName Win32_SystemDriver -Filter "State='Running'" -ErrorAction Stop } @())
    $found = @($drivers | Where-Object { Test-ThemisHwAccessDriver $_.PathName } | ForEach-Object {
            $path = $_.PathName -replace '^\\\?\?\\', ''
            [pscustomobject]@{ File = [System.IO.Path]::GetFileName($path); Name = "$($_.Name)"; DisplayName = "$($_.DisplayName)"; Path = $path }
        } | Sort-Object File -Unique)
    # "file (name shown by Windows)", as in the driver list of System Information.
    $text = @($found | ForEach-Object { if ($_.DisplayName -and $_.DisplayName -ne $_.Name) { "$($_.File) ($($_.DisplayName))" } else { $_.File } })
    return @{ HwAccessDrivers = $text -join ', '; HwAccessDriverList = $found; NoHwAccessDrivers = $(if ($drivers.Count) { $found.Count -eq 0 } else { $null }) }
}

# Signatures already checked, by path, size and modification time: checking them takes seconds. Export-ThemisSignatureCache
# and Import-ThemisSignatureCache keep them between sessions.
$script:ThemisSignatureCache = @{}

function Read-ThemisServicesFact {
    <#
    .SYNOPSIS
        Facts about the programs that services run as SYSTEM.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $services = @(Invoke-ThemisSafe { Get-CimInstance -ClassName Win32_Service -Filter "StartName='LocalSystem'" -ErrorAction Stop } @())
    $windows = "$env:SystemRoot\"
    $unsigned = @(foreach ($service in $services) {
            $exe = Get-ThemisServiceProgram $service.PathName
            if (-not $exe -or $exe.StartsWith($windows, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
            $item = Get-Item -LiteralPath $exe -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            $key = '{0}|{1}|{2}' -f $exe.ToLowerInvariant(), $item.Length, $item.LastWriteTimeUtc.Ticks
            if (-not $script:ThemisSignatureCache.ContainsKey($key)) {
                $script:ThemisSignatureCache[$key] = "$(Invoke-ThemisSafe { (Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop).Status } 'Unknown')"
            }
            if ($script:ThemisSignatureCache[$key] -ne 'Valid') { "$($service.Name) ($exe)" }
        })
    return @{ UnsignedSystemServices = $unsigned -join ', '; SystemServicesSigned = $(if ($services.Count) { $unsigned.Count -eq 0 } else { $null }) }
}

function Read-ThemisConsoleFact {
    <#
    .SYNOPSIS
        Facts about the account signed in at the screen.
    .DESCRIPTION
        An elevated session can belong to another administrator account (Run as administrator with other
        credentials): rules about "your account" are about the one at the screen.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $user = Invoke-ThemisSafe { "$((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName)" }
    $facts = @{ ConsoleUser = $user; ConsoleUserSid = $null; ConsoleUserIsAdministrator = $null }
    if (-not $user) { return $facts }
    $sid = Invoke-ThemisSafe { (New-Object System.Security.Principal.NTAccount($user)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    $facts.ConsoleUserSid = $sid
    if (-not $sid) { return $facts }
    if ($sid -eq [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
        # The account of this session: its token says it, nested groups included.
        $facts.ConsoleUserIsAdministrator = (Read-ThemisFactSource -Source 'OS').UserIsAdministrator
    }
    else {
        $members = Invoke-ThemisSafe { Get-ThemisLocalGroupMemberSid -Group 'S-1-5-32-544' }
        if ($null -ne $members) { $facts.ConsoleUserIsAdministrator = @($members) -contains $sid }
    }
    return $facts
}

# The few certificates Windows itself keeps in the Root store; public authorities come from Windows Update into AuthRoot.
# Anything else in Root was added by a person or a program.
$script:ThemisBuiltinRoots = @(
    '0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8', '06F1AA330B927B753A40E68CDF22E34BCBEF3352', '18F7C1FCC3090203FD5BAA2F861A754976C8DD25',
    '245C97DF7514E7CF2DF8BE72AE957B9E04741E85', '31F9FC8BA3805986B721EA7295C65B3A44534274', '3B1EFD3A66EA28B16697394703A72CA340A05BD5',
    '7F88CD7223F3C813818C994614A89C99FA3B5247', '8F43288AD272F3103B6FB1428485EA3014C0BCFE', '92B46C76E13054E104F230517E6E504D43AB10B5',
    'A43489159A520F0D93D032CCAF37E7FE20A8B419', 'BE36A4562FB2EE05DBB3D32323ADF445084ED656', 'CDD4EEAE6000AC7F40C3802C171E30148030C072',
    'DF3C24F9BFD666761B268073FE06D1CC8D4F82A4', '73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74', 'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2'
)
# Antivirus products add their own root to inspect encrypted web traffic. Themis reports it, and never removes it.
$script:ThemisAntivirusRootPattern = '(?i)Bitdefender|Kaspersky|ESET|Avast|AVG |Norton|Symantec Endpoint|McAfee|Sophos|Trend Micro|Avira|F-Secure|Malwarebytes|Panda|G DATA|Webroot|Emsisoft'
$script:ThemisHyperVCertOid = '1.3.6.1.4.1.311.62.1.1.1'

function Test-ThemisAntivirusRoot {
    <#
    .SYNOPSIS
        True when a certificate subject names an antivirus product.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Subject)
    return [bool]($Subject -match $script:ThemisAntivirusRootPattern)
}

function Test-ThemisHyperVRootCertificate {
    <#
    .SYNOPSIS
        True for the self-signed certificate Hyper-V puts in the Root store of the machine for connections to virtual machines.
    .DESCRIPTION
        Recognized by everything at once: machine store, issuer and subject equal to the computer name, the Hyper-V
        extension, server authentication only, not a certificate authority, and Hyper-V installed.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param($Certificate, [string]$Store, [string]$ComputerName = $env:COMPUTERNAME, [bool]$HyperVInstalled)
    if (-not $Certificate -or -not $HyperVInstalled -or $Store -ne 'LocalMachine' -or -not $ComputerName) { return $false }
    $cn = "CN=$ComputerName"
    if ($Certificate.Subject -ne $cn -or $Certificate.Issuer -ne $cn) { return $false }
    $extensions = @($Certificate.Extensions)
    if (-not @($extensions | Where-Object { $_.Oid.Value -eq $script:ThemisHyperVCertOid }).Count) { return $false }
    $eku = @($extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($eku.Count -ne 1) { return $false }
    $uses = @($eku[0].EnhancedKeyUsages | ForEach-Object Value)
    if ($uses.Count -ne 1 -or $uses[0] -ne '1.3.6.1.5.5.7.3.1') { return $false }
    foreach ($constraint in @($extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })) { if ($constraint.CertificateAuthority) { return $false } }
    return $true
}

function Read-ThemisRootCertificatesFact {
    <#
    .SYNOPSIS
        Root certificates added outside those of Windows. Only reads: an antivirus root is reported, never removed.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    $hyperV = [bool](Get-Service -Name vmms -ErrorAction SilentlyContinue)
    $found = foreach ($store in 'LocalMachine', 'CurrentUser') {
        $hive = if ($store -eq 'LocalMachine') { 'HKLM' } else { 'HKCU' }
        # The registry store itself: Cert:\...\Root also shows what Group Policy and the enterprise stores add.
        $thumbs = @(Invoke-ThemisSafe { Get-ChildItem -LiteralPath "${hive}:\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates" -ErrorAction Stop | ForEach-Object PSChildName } @())
        foreach ($thumb in $thumbs) {
            if ($thumb -in $script:ThemisBuiltinRoots) { continue }
            $cert = Get-Item -LiteralPath "Cert:\$store\Root\$thumb" -ErrorAction SilentlyContinue
            if (-not $cert) { continue }
            if (Test-ThemisHyperVRootCertificate -Certificate $cert -Store $store -HyperVInstalled $hyperV) { continue }
            $name = (($cert.Subject -split ',\s*(?=[A-Z]+=)') | Where-Object { $_ -match '^(CN|OU|O|E)=' } | Select-Object -First 1) -replace '^(CN|OU|O|E)=', ''
            [pscustomobject]@{ Store = $store; Thumbprint = $thumb; Name = $name; Subject = $cert.Subject; NotAfter = $cert.NotAfter; Antivirus = (Test-ThemisAntivirusRoot -Subject $cert.Subject) }
        }
    }
    $found = @($found)
    return @{ AddedRootCertificates = $found; NoAddedRootCerts = (@($found | Where-Object { -not $_.Antivirus }).Count -eq 0) }
}

function Get-ThemisDiskId {
    <#
    .SYNOPSIS
        A stable identifier of a disk: 16 hex characters of the SHA-256 of its GPT disk GUID, or of its MBR signature.
        It does not depend on the slot, the port or the serial number.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$Guid, [string]$Signature)

    $source = if ($Guid) { "guid:$Guid" } elseif ($Signature) { "signature:$Signature" } else { $null }
    if (-not $source) { return $null }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($source)) } finally { $sha.Dispose() }
    return -join ($hash[0..7] | ForEach-Object { $_.ToString('X2') })
}

function ConvertTo-ThemisPhysicalDisk {
    <#
    .SYNOPSIS
        The physical disks as the facts report them: Id, Model, Size, Bus, External, Slot and Volumes. Virtual disks
        are left out, and no serial number is kept.
    .DESCRIPTION
        Each input has Model, Size, Bus, Guid, Signature, PnpId, Virtual and Volumes. External is the USB or IEEE 1394
        bus. Slot is the number at the end of the device path (&00000N) plus one, for external disks only.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowEmptyCollection()][object[]]$Disks)

    foreach ($disk in @($Disks)) {
        if ($disk.Virtual) { continue }
        $external = "$($disk.Bus)" -in 'USB', '7', '1394'
        $slot = $null
        if ($external) {
            $match = [regex]::Match("$($disk.PnpId)", '&(\d+)$')
            if ($match.Success) { $slot = [int]$match.Groups[1].Value + 1 }
        }
        [pscustomobject]@{
            Id       = Get-ThemisDiskId -Guid "$($disk.Guid)" -Signature "$($disk.Signature)"
            Model    = "$($disk.Model)"
            Size     = [long]$disk.Size
            Bus      = "$($disk.Bus)"
            External = $external
            Slot     = $slot
            Volumes  = (@($disk.Volumes) | Where-Object { $_ }) -join ', '
        }
    }
}

function ConvertTo-ThemisBusName {
    <#
    .SYNOPSIS
        The bus of a disk as Get-Disk names it, from the BusType number of the MSFT_Disk class.
    .DESCRIPTION
        A number Windows does not name is kept as text, so it never matches a bus the facts test for.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param($BusType)
    $names = @{
        0 = 'Unknown'; 1 = 'SCSI'; 2 = 'ATAPI'; 3 = 'ATA'; 4 = '1394'; 5 = 'SSA'; 6 = 'Fibre Channel'; 7 = 'USB'; 8 = 'RAID'
        9 = 'iSCSI'; 10 = 'SAS'; 11 = 'SATA'; 12 = 'SD'; 13 = 'MMC'; 14 = 'Virtual'; 15 = 'File Backed Virtual'
        16 = 'Storage Spaces'; 17 = 'NVMe'; 18 = 'SCM'; 19 = 'UFS'
    }
    $number = 0
    if ([int]::TryParse("$BusType", [ref]$number) -and $names.ContainsKey($number)) { return $names[$number] }
    return "$BusType"
}

function Get-ThemisDiskVolumeMap {
    <#
    .SYNOPSIS
        The volumes of every disk, by disk number, as "E: COFRE" (letter and label). Three queries in one CIM session.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory = $true)]$Session)
    $diskOf = @{}
    foreach ($partition in @(Get-CimInstance -CimSession $Session -ClassName Win32_DiskPartition -Property DeviceID, DiskIndex -ErrorAction Stop)) {
        $diskOf["$($partition.DeviceID)"] = [int]$partition.DiskIndex
    }
    $label = @{}
    foreach ($logical in @(Get-CimInstance -CimSession $Session -ClassName Win32_LogicalDisk -Property DeviceID, VolumeName -ErrorAction Stop)) {
        $label["$($logical.DeviceID)"] = "$($logical.DeviceID) $($logical.VolumeName)".Trim()
    }
    $volumes = @{}
    foreach ($link in @(Get-CimInstance -CimSession $Session -ClassName Win32_LogicalDiskToPartition -ErrorAction Stop)) {
        $number = $diskOf["$($link.Antecedent.DeviceID)"]
        $text = $label["$($link.Dependent.DeviceID)"]
        if ($null -eq $number -or -not $text) { continue }
        if (-not $volumes.ContainsKey($number)) { $volumes[$number] = @() }
        $volumes[$number] += $text
    }
    return $volumes
}

function Read-ThemisDiskFact {
    <#
    .SYNOPSIS
        The PhysicalDisks fact, from the storage classes in one CIM session. When that fails, the Win32 disk drive class.
    .DESCRIPTION
        Get-Disk and Get-Partition load a slow module in every new process (about a second and a half). The same data is in
        the CIM classes they read, which take a few tens of milliseconds.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $raw = @()
    $session = $null
    try {
        $session = New-CimSession -ErrorAction Stop
        $drives = @(Get-CimInstance -CimSession $session -ClassName Win32_DiskDrive -Property Index, PNPDeviceID -ErrorAction Stop)
        $volumes = Get-ThemisDiskVolumeMap -Session $session
        $raw = @(Get-CimInstance -CimSession $session -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_Disk -ErrorAction Stop | ForEach-Object {
                # The device path (the slot) comes from Win32_DiskDrive with the same index as the disk number.
                $number = [int]$_.Number
                $drive = $drives | Where-Object { [int]$_.Index -eq $number } | Select-Object -First 1
                $bus = ConvertTo-ThemisBusName -BusType $_.BusType
                [pscustomobject]@{
                    Model = $_.FriendlyName; Size = $_.Size; Bus = $bus; Guid = "$($_.Guid)"; Signature = "$($_.Signature)"
                    PnpId = "$($drive.PNPDeviceID)"; Virtual = ($bus -in 'File Backed Virtual', 'Virtual'); Volumes = @($volumes[$number])
                }
            })
    }
    catch {
        $raw = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{
                    Model = $_.Model; Size = $_.Size; Bus = "$($_.InterfaceType)"; Guid = ''; Signature = "$($_.Signature)"
                    PnpId = "$($_.PNPDeviceID)"; Virtual = ("$($_.Model)" -match 'Virtual Disk'); Volumes = @()
                }
            })
    }
    finally {
        if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue }
    }
    return @{ PhysicalDisks = @(ConvertTo-ThemisPhysicalDisk -Disks $raw) }
}
