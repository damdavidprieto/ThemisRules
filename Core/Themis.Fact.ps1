# ThemisRules: facts about this machine, for AppliesIf conditions and Check rules.
#
# A fact is a value that describes the machine (OSBuild, SecureBootOn, BitLockerSystemDrive...). The caller can
# pass facts with -Facts; any built-in fact that a rule uses and the caller did not give is read here, once per
# run, and only the sources that are needed are read. Every reader only reads: nothing here changes the machine.
# A fact that cannot be read (no permission, not supported) is $null, which a Check rule reports as Unknown.
#
# Facts come from sources: one reader per source, so related facts share one query. The readers are separate
# functions so the tests can replace them.

$script:ThemisFactCatalog = [ordered]@{
    OSBuild                 = @{ Source = 'OS'; Description = 'Windows build number, such as 26100.' }
    OSName                  = @{ Source = 'OS'; Description = 'Windows edition, such as Windows 11 Pro.' }
    DisplayVersion          = @{ Source = 'OS'; Description = 'Windows version, such as 24H2.' }
    IsElevated              = @{ Source = 'OS'; Description = 'The session runs as administrator.' }
    UserIsAdministrator     = @{ Source = 'OS'; Description = 'The account of the session is a member of Administrators, elevated or not.' }
    DomainJoined            = @{ Source = 'OS'; Description = 'The machine is joined to a domain.' }
    ConsoleUser             = @{ Source = 'Console'; Description = 'The account signed in at the screen (not always the one running an elevated session).' }
    ConsoleUserSid          = @{ Source = 'Console'; Description = 'SID of that account.' }
    ConsoleUserIsAdministrator = @{ Source = 'Console'; Description = 'That account is a member of Administrators (direct membership when it is not the account of this session).' }
    IsLaptop                = @{ Source = 'OS'; Description = 'The machine has a battery.' }
    UefiFirmware            = @{ Source = 'Firmware'; Description = 'The machine started with UEFI firmware (not legacy BIOS).' }
    SecureBootOn            = @{ Source = 'Firmware'; Description = 'Secure Boot is on.' }
    SecureBootCertsUpdated  = @{ Source = 'Firmware'; Description = 'Secure Boot uses the 2023 certificates (UEFICA2023Status is Updated).' }
    TpmPresent              = @{ Source = 'Firmware'; Description = 'The machine has a TPM.' }
    VbsCapable              = @{ Source = 'DeviceGuard'; Description = 'The hardware supports virtualization-based security.' }
    VbsRunning              = @{ Source = 'DeviceGuard'; Description = 'Virtualization-based security is running.' }
    HvciRunning             = @{ Source = 'DeviceGuard'; Description = 'Memory integrity (hypervisor-protected code integrity) is running.' }
    CredentialGuardRunning  = @{ Source = 'DeviceGuard'; Description = 'Credential Guard is running.' }
    KernelDmaProtection     = @{ Source = 'DmaGuard'; Description = 'Kernel DMA protection is on (Thunderbolt and USB4 devices cannot read memory freely).' }
    HasDmaPorts             = @{ Source = 'Thunderbolt'; Description = 'The machine has Thunderbolt or USB4 ports.' }
    BitLockerSystemDrive    = @{ Source = 'BitLocker'; Description = 'The system drive is protected by BitLocker.' }
    BitLockerStartupPin     = @{ Source = 'BitLocker'; Description = 'BitLocker asks for a PIN or a startup key at boot (needs elevation).' }
    AntivirusHealthy        = @{ Source = 'Antivirus'; Description = 'An antivirus registered in Windows Security is on and up to date.' }
    AntivirusStatus         = @{ Source = 'Antivirus'; Description = 'State of every registered antivirus, as text.' }
    AntivirusProducts       = @{ Source = 'Antivirus'; Description = 'Every registered antivirus, as objects with Name, Enabled and UpToDate.' }
    ThirdPartyAntivirus     = @{ Source = 'Antivirus'; Description = 'Registered antivirus products other than Microsoft Defender.' }
    DefenderActive          = @{ Source = 'Antivirus'; Description = 'Microsoft Defender Antivirus is the active antivirus.' }
    DefenderMode            = @{ Source = 'Antivirus'; Description = 'Active, Passive, Off, EDR Block or Unknown ($null when it cannot be read).' }
    LastSecurityUpdateDays  = @{ Source = 'Updates'; Description = 'Days since the newest installed security update.' }
    UpdatesRecent           = @{ Source = 'Updates'; Description = 'A security update was installed in the last 40 days.' }
    SmartAppControlState    = @{ Source = 'SmartAppControl'; Description = 'On, Evaluation or Off.' }
    SmartAppControlOn       = @{ Source = 'SmartAppControl'; Description = 'Smart App Control is on.' }
    AllAccountsHavePassword = @{ Source = 'Accounts'; Description = 'Every enabled local account requires a password.' }
    AccountsWithoutPassword = @{ Source = 'Accounts'; Description = 'Enabled local accounts that do not require a password.' }
    DnsServers              = @{ Source = 'Dns'; Description = 'Configured IPv4 DNS servers.' }
    DnsEncrypted            = @{ Source = 'Dns'; Description = 'Every configured DNS server has a DNS over HTTPS template.' }
    HasPrinters             = @{ Source = 'Devices'; Description = 'A physical or network printer is installed (not PDF, XPS or OneNote).' }
    HasBluetooth            = @{ Source = 'Devices'; Description = 'A Bluetooth adapter is present.' }
    HasCamera               = @{ Source = 'Devices'; Description = 'A camera is present.' }
    HasMicrophone           = @{ Source = 'Devices'; Description = 'A microphone is present.' }
    HasWifi                 = @{ Source = 'Devices'; Description = 'A Wi-Fi adapter is present.' }
    HasSmbShares            = @{ Source = 'Devices'; Description = 'The machine shares folders (other than the administrative shares).' }
    HwAccessDrivers         = @{ Source = 'Drivers'; Description = 'Loaded drivers known to give direct access to hardware (memory, ports, CPU registers).' }
    HwAccessDriverList      = @{ Source = 'Drivers'; Description = 'Those drivers, as objects with File, Name, DisplayName and Path.' }
    NoHwAccessDrivers       = @{ Source = 'Drivers'; Description = 'None of those drivers is loaded.' }
    UnsignedSystemServices  = @{ Source = 'Services'; Description = 'Services that run as SYSTEM a program outside Windows without a valid signature.' }
    SystemServicesSigned    = @{ Source = 'Services'; Description = 'Every service that runs as SYSTEM runs a signed program.' }
    AddedRootCertificates   = @{ Source = 'RootCertificates'; Description = 'Root certificates added by a person or a program, outside those of Windows, as objects with Store, Thumbprint, Name, Subject, NotAfter and Antivirus.' }
    NoAddedRootCerts        = @{ Source = 'RootCertificates'; Description = 'No root certificate was added, apart from those of an antivirus.' }
    PhysicalDisks           = @{ Source = 'Disks'; Description = 'Physical disks without virtual ones, as objects with Id (a hash of the disk GUID or MBR signature), Model, Size, Bus, External, Slot and Volumes. No serial numbers.' }
}

# Drivers of tuning and monitoring tools that read and write physical memory, ports or CPU registers from the kernel.
# They are signed, which is why malware loads them to switch off security software.
$script:ThemisHwAccessDriverPattern = '^(gdrv\d*|amdryzenmasterdriver|winring0(x64|_\d+_\d+_\d+)?|rtcore(32|64)|asio\d?|asrdrv\d+|glckio\d*|eneio64|eneio|inpoutx?64|inpout32|cpuz\d+_x64|hwrwdrv|ntiolib(_x64)?|msio(32|64)|atillk64|iqvw64e|dbutil_\d+_\d+|piddrv64|phymemx?64)\.sys$'

function Invoke-ThemisSafe {
    <#
    .SYNOPSIS
        Runs a reader and returns its value, or -Default when it fails or returns nothing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][scriptblock]$Block, $Default = $null)
    try { $value = & $Block; if ($null -eq $value) { return $Default } return $value }
    catch { return $Default }
}

function Read-ThemisFactSource {
    <#
    .SYNOPSIS
        Reads one source of facts (cached for the run) and returns its facts.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory = $true)][string]$Source)
    $key = "Facts:$Source"
    if ($script:ThemisRunCache.ContainsKey($key)) { return $script:ThemisRunCache[$key] }
    $facts = @{}
    if ($IsWindows) {
        $facts = switch ($Source) {
            'OS' { Read-ThemisOSFact }
            'Firmware' { Read-ThemisFirmwareFact }
            'DeviceGuard' { Read-ThemisDeviceGuardFact }
            'DmaGuard' { Read-ThemisDmaGuardFact }
            'Thunderbolt' { Read-ThemisThunderboltFact }
            'BitLocker' { Read-ThemisBitLockerFact }
            'Antivirus' { Read-ThemisAntivirusFact }
            'Updates' { Read-ThemisUpdatesFact }
            'SmartAppControl' { Read-ThemisSmartAppControlFact }
            'Accounts' { Read-ThemisAccountsFact }
            'Dns' { Read-ThemisDnsFact }
            'Devices' { Read-ThemisDevicesFact }
            'Drivers' { Read-ThemisDriversFact }
            'Services' { Read-ThemisServicesFact }
            'Console' { Read-ThemisConsoleFact }
            'RootCertificates' { Read-ThemisRootCertificatesFact }
            'Disks' { Read-ThemisDiskFact }
            default { throw "Unknown fact source '$Source'." }
        }
        if ($facts -isnot [hashtable]) { $facts = @($facts | Where-Object { $_ -is [hashtable] }) | Select-Object -Last 1 }
        if ($null -eq $facts) { $facts = @{} }
    }
    $script:ThemisRunCache[$key] = $facts
    return $facts
}

function Get-ThemisFactName {
    <#
    .SYNOPSIS
        Names of the facts the rules use: their AppliesIf conditions and the Fact of Check rules.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([object[]]$Rules)
    $names = foreach ($rule in @($Rules | Where-Object { $_ })) {
        $conditions = $rule.AppliesIf
        if ($conditions -is [System.Collections.IDictionary]) { $conditions.Keys }
        elseif ($conditions) { $conditions.PSObject.Properties.Name }
        if ($rule.Fact) { "$($rule.Fact)" }
    }
    return [string[]]@($names | Where-Object { $_ } | Select-Object -Unique)
}

function Resolve-ThemisFact {
    <#
    .SYNOPSIS
        The facts for a run: those the caller gave, plus the built-in facts the rules use and the caller did not give.
    .DESCRIPTION
        Facts given by the caller always win. Only the sources of the missing facts are read, once per run.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param($Facts, [object[]]$Rules, [switch]$NoCollection)
    $merged = @{}
    if ($Facts -is [System.Collections.IDictionary]) { foreach ($k in $Facts.Keys) { $merged["$k"] = $Facts[$k] } }
    elseif ($Facts) { foreach ($p in $Facts.PSObject.Properties) { $merged[$p.Name] = $p.Value } }
    if ($NoCollection) { return $merged }
    foreach ($name in Get-ThemisFactName -Rules $Rules) {
        if ($merged.ContainsKey($name) -or -not $script:ThemisFactCatalog.Contains($name)) { continue }
        $source = Read-ThemisFactSource -Source $script:ThemisFactCatalog[$name].Source
        $merged[$name] = $source[$name]
    }
    return $merged
}
