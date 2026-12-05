# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.4.1] - 2026-12-05

No change to the commands, their parameters or their results. Tooling, repository layout and documentation only.

### Changed
- Folders in lowercase: `tests/` (was `Tests/`) and `examples/` (was `Examples/`).
- `build.ps1` takes `-SkipBuild`, `-TestTag`, `-ExcludeTag` and `-TestResultPath` (NUnit XML). It prints the ten slowest tests and fails when one takes more than 10 seconds.
- The tests are tagged `CrossPlatform`, `Windows` or `Slow`. The Slow tests run in pull requests and in a nightly job, not on every push to `main`.
- Each test file imports the module once, in `BeforeAll`, without `-Force`.
- CI: the same skeleton as the other modules (concurrency, timeouts, pinned test tools in the cache). It has three jobs, all on Windows: `test`, `package-check` (the package holds only runtime files and exports the commands the manifest lists) and `install-check` (install from a local repository, the commands load without `Import-Module`).
- `.github/`: issue templates (bug, feature, security, with the private advisory link), pull request template, code of conduct, and monthly grouped Dependabot updates.
- The manifest sets `RequireLicenseAcceptance = $false`.
- README: download badge, what the module does not do, and a comparison with other Gallery modules, without download figures and without claims about the others that were not checked.

## [3.4.0] - 2026-12-05

### Added
- `DeviceModel` fact (string, `$null` when empty or unreadable; no elevation needed): the manufacturer and the model of the computer, trimmed. It is read from the same Win32_ComputerSystem instance as `DomainJoined`, so that query is not repeated.
- `LastBootTime` fact (`[datetime]`, local time, `$null` when unreadable; no elevation needed): when the computer last started, from Win32_OperatingSystem.
- `Volumes` fact: the volumes with a drive letter, each one an object with `DriveLetter` (`E:`), `DeviceID`, `FileSystem`, `IsSystem` (the Windows volume, `Win32_Volume.BootVolume`) and `Encrypted` (BitLocker protection on). Elevated, the protection comes from Win32_EncryptableVolume. Without elevation it comes from Explorer, which only answers for the account of the session: a volume it does not answer for is `$null`. A volume without a drive letter is left out.
- `KeyboardDevices` fact: the connected keyboards (Win32_PnPEntity of class Keyboard), each one an object with `Name` and `DeviceID`. An empty list when there is none, `$null` when they cannot be read.
- Minor version: four new facts, backward compatible.

## [3.3.0] - 2026-12-05

### Added
- `KernelStackProtection` fact (boolean, `$null` when it cannot be read; no elevation needed): kernel-mode hardware-enforced stack protection is running. It is read from the same Device Guard instance as `VbsRunning`, `HvciRunning` and `CredentialGuardRunning`, so the instance is read once. Minor version: a new fact, backward compatible.

## [3.2.0] - 2026-12-05

### Added
- `Invoke-ThemisPolicy -InputObject`: a policy built in memory (a hashtable or an object with the sections of the JSON file). It is read the way its JSON would be, so `-Strict`, `DependsOn`, exceptions and backups work the same. Without `Meta.Name` it is named `In-memory policy`, and its path is `(in memory)`.
- `ReasonCode` and `ReasonData` on the results of `Invoke-ThemisPolicy` and `Invoke-ThemisRule`: a stable code for why a rule has its status, and the values behind it (`Actual`, `Expected`, `ID`, `Name`, and more for some codes). `Reason` is unchanged. The codes are documented in the README.
- `Export-ThemisReport -ReasonLabels`: the text of each reason code in your language, for the HTML and CSV reports, with `{Name}` placeholders for the values of `ReasonData`. The JSON report keeps the English reasons.
- `Invoke-ThemisPolicy -BackupMeta`: your own data, saved in the backup under `Meta.Custom`. `Get-ThemisBackup` shows it as `Custom`, and it is part of `Meta.ContentHash`, so an edited copy is refused. Backups without it keep the hash they had.
- `Invoke-ThemisPolicy -OnProgress`: a script block called before each rule with the rule, its position and the total.
- `Compare-ThemisResult` reports `ExceptionExpired` (an accepted deviation ended because its last day had passed) and `ExceptionRemoved` (it was taken out before its last day). Each change has an `Exception` property with the deviation.

### Changed
- The fact sources are read at the same time: the slowest pending one (Services, then Updates) in the calling process, the others in up to four background runspaces. Starting a runspace costs about half a second, so a run whose facts are all quick reads them one by one. Each source is still read once per run, and the values are the same, compared byte for byte. Reading every fact in a new process (`pwsh -NoProfile`, `Get-ThemisFact`, five runs each) went from a median of 6.0 s (range 5.7 to 6.8 s) to a median of 2.7 s (range 2.7 to 2.9 s). The L1 baseline audit does not change (between 2.4 and 2.9 s in both versions, three runs each): its rules read one operating system fact, so their time is in the providers.
- The results of the L1 baseline audit are the same as before: IDs, statuses, compliance and reasons.
- CSV reports write objects (the reason data, the exception) as JSON text, not as their type name.
- The results of `Compare-ThemisResult` have an `Exception` property.
- FirewallRule reads the ThemisRules rules once per run, in one CIM query, and reads each program through CIM (about 0.9 s instead of 3.4 to 4.1 s for a two-rule audit in a new process). The cmdlets stay as the fallback.
- Facts: the DMA fact (KernelDmaProtection) and the Thunderbolt fact (HasDmaPorts) have their own sources, so reading the other virtualization facts no longer compiles the DMA helper (about a second in a new process).
- UpdatesRecent and LastSecurityUpdateDays read only the update fields they use.
- AppLocker: the module is loaded with -SkipEditionCheck, so PowerShell 7 does not start it in a Windows PowerShell session. The AppLocker audit in a new process drops from about 1.4 s to 0.25 s; the policy XML is the same.

### Fixed
- An exception whose `Until` is a date object, not text, was refused with an error. Both are read now.

## [3.1.2] - 2026-12-04

### Changed
- Faster facts in a new process (measured cold, `pwsh -NoProfile`): `PhysicalDisks` goes from about 2.1 s to 0.3 s, and reading every fact from about 8.5 s to 6.5 s. The slow cmdlets are replaced by the CIM classes they read, with the same results: `Get-Disk` by `MSFT_Disk` (the bus is named as before), `Get-DnsClientServerAddress` by `MSFT_DNSClientServerAddress`, and `Get-NetAdapter -Physical` by `MSFT_NetAdapter`. The disk volumes come from three queries in one CIM session, not one association query per partition.

## [3.1.1] - 2026-12-04

### Fixed
- `PhysicalDisks`: the slot of an external disk is read from the device path of the same disk (Win32_DiskDrive with the disk number), so two disks in one enclosure get slots 1 and 2. Each disk is an object, not a hashtable.

## [3.1.0] - 2026-12-04

### Added
- `ServiceCheckRules` (check only, never changes a service): checks a service by its exact name: `StartMode` (Auto, Manual or Disabled), `Running`, `Recovery` (it has failure actions), `Signer` (the publisher of its signed program), and `AppliesIfInstalled`. It works without administrator rights, as a local service. A value that cannot be read is Unknown, never Non-Compliant. The current values are in the result as plain text.
- `PhysicalDisks` fact: the physical disks without virtual ones, each with `Id` (16 hex characters, a hash of the disk GUID or of the MBR signature, stable across slots and reboots), `Model`, `Size`, `Bus`, `External` (USB or IEEE 1394), `Slot` (external disks, from the device path) and `Volumes`. No serial numbers.

### Changed
- Internal: the fact readers move to `Core/Themis.FactReaders.ps1`; the device restriction Enforce and the policy version check are unchanged.

## [3.0.0] - 2026-11-29

### Added
- `Get-ThemisBaseline -MacroLevel L1` (L1 to L5): the rules of the Windows workstation baseline up to that level, one object per rule with its ID, section, name, level, severity and source. The selection is the one of `Invoke-ThemisPolicy -MacroLevel`.
- Every rule of the baseline names its source in `References`; the stability test fails for a rule without one.
- `DeviceInstallRules` Enforce: writes the restriction through the registry provider when every present device is covered, and records how to undo it; otherwise it writes nothing and reports Manual. An optional `PolicyPath` names where to write (for tests).
- `DeviceInstallRules` (audit only): the Windows device installation restriction. A present device that the list would not cover is reported; Enforce reports Manual and changes nothing until the device list is approved. The setup classes it always allows are a fixed list.
- `Restore-ThemisBackup -RuleId <id>`: puts back only the named rules of a backup; the others keep the values Enforce set.
- `Invoke-ThemisRule -Dependencies`: a rule can depend on a rule outside the call. Its definition is given by ID; it is read now, in audit mode, and its state is used (instead of making the dependent rule Skipped).
- AppLocker: a rule that enables Exe reports a warning in its reason when no Appx (packaged apps) collection is configured. Themis never writes the Appx collection.
- `Export-ThemisReport -GroupBy <property>`: the HTML report sorts the rows by that property and puts a header row before each group with its count of compliant rules (for a level or a category you added to the results).

### Changed
- `Meta.SchemaVersion` (1): the policy format a file follows. A newer file is refused by this version.
- **Breaking:** Windows PowerShell 5.1 is no longer supported. The module targets PowerShell 7 (`PowerShellVersion` 7.0, `CompatiblePSEditions` Core); the CI runs only PowerShell 7. The version number is for the maintainer to decide.
- **Stable rules** are in `Tests/Data/baseline-rules.json` (it was `baseline-ids.json`). It keeps each rule's MacroLevel and its values, not only its ID and level: a change to a value fails the stability test until the list is updated in the same commit. The fields `Name`, `Description`, `Caution` and `References` are not part of it.
- **`WIN-NET-007`** (SMB failed-logon delay) reads and writes `HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer\EnableAuthRateLimiter`, where the Policy CSP `LanmanServer/EnableAuthRateLimiter` documents the policy (1 is the default; Windows 11 24H2 and later). It checked `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, which the documentation gives only for the delay: a policy that disables the limiter was not seen. The value is still 1.
- **References checked** against Microsoft Learn and the CIS benchmark: `WIN-DEF-008` (value 2 kept: Advanced membership, CIS 1.5.3), `WIN-DEF-009` (value 1 kept: the Policy CSP default, send safe samples), `WIN-CRED-012` (value 1 kept: the recommended settings of Microsoft Learn) and `WIN-MAL-007` (value 0 kept: no Microsoft or CIS item was found, so it is a hardening choice). The other rules still name their setting in the Microsoft Security Baseline; those names were not checked one by one.
- Every `.ps1` and `.psm1` file starts with a UTF-8 byte order mark, so Windows PowerShell 5.1 reads accented text correctly.
- Internal: the long functions of the engine and of the providers are split into named steps. No result changes.
- README: Enforce rule by rule (what Enforce does with each status), the `Manual` status, the facts added in 2.1, the service signature cache, the report options, and the exports of 2.1 that were not documented (`Get-ThemisProvider`, `Get-ThemisServiceProgram`, `Export-ThemisSignatureCache`, `Import-ThemisSignatureCache`).

## [2.1.1] - 2026-11-28

### Fixed
- `BitLockerSystemDrive` comes from `Get-BitLockerVolume` whenever the session is elevated. An elevated session of another account (UAC with the credentials of an administrator account) got a shell value that said off for a drive that is on, and the fact was `false`.

## [2.1.0] - 2026-11-26

### Added
- **`Caution`** on rules: what the rule can break when it is enforced. The Windows workstation baseline marks the rules that can cut off remote administration or network access (WIN-UAC-005, WIN-CRED-002, WIN-NET-*, WIN-RDP-001, WIN-WRM-*, WIN-SVC-001, WIN-FW-001/006/011, WIN-URA-017, and at L2 WIN-URA-025 to 027 and WIN-ACC-011).
- **Stable rule IDs.** `Tests/Data/baseline-ids.json` lists the ID and MacroLevel of every baseline rule. A test fails when an ID disappears or changes its level, so such a change is made on purpose: update the list in the same commit and add a line under Changed. New IDs need no change there.
- `AntivirusProducts` fact: every registered antivirus as `{ Name, Enabled, UpToDate }`. `DefenderMode` is always
  `Active`, `Passive`, `Off`, `EDR Block` or `Unknown` (`$null` when it cannot be read).
- `ConsoleUser`, `ConsoleUserSid` and `ConsoleUserIsAdministrator`: the account at the screen, also when an elevated
  session belongs to another account (direct membership of Administrators in that case).
- `HwAccessDriverList` (`File`, `Name`, `DisplayName`, `Path`); `HwAccessDrivers` now shows "file (display name)".
- `AddedRootCertificates` and `NoAddedRootCerts`: root certificates added outside those of Windows, with the ones of
  an antivirus marked (`Antivirus`) and Hyper-V's own left out.
- `Export-ThemisSignatureCache` and `Import-ThemisSignatureCache`: keep the checked service signatures between
  sessions; an elevated session refuses a file that users without elevation could change.
- `Get-ThemisServiceProgram`: the program of a service command line, now public.
- `Export-ThemisReport -Title -Language -Labels -ValueLabels -Columns`: HTML reports in another language, with
  columns of your own; every value is still encoded.
- `Invoke-ThemisRule` batches pass through a `Tag` per item, and the help shows how to use them as the engine of
  another tool (progress per rule, restore rules per rule, `DependsOn`).
- `Test-ThemisPolicy -InputObject`: checks a policy in memory.

### Changed
- `RootCertificateRules` never removes the root of an antivirus: Enforce reports it as `Manual`.

## [2.0.0] - 2026-11-26

### Added
- **Facts about the machine.** `Get-ThemisFact` reads 42 facts (Secure Boot and its 2023 certificates, TPM,
  BitLocker and its PIN, virtualization-based security, memory integrity, Credential Guard, kernel DMA protection,
  the antivirus and Defender's mode, the last security update, Smart App Control, local accounts without a password,
  DNS over HTTPS, devices, drivers that give direct access to hardware, unsigned services running as SYSTEM...).
  `Invoke-ThemisPolicy` and `Invoke-ThemisRule` read the ones their `AppliesIf` conditions and Check rules use and
  `-Facts` does not give, once per run; `-NoFactCollection` turns it off.
- **Rule batches.** `Invoke-ThemisRule` takes several rules from the pipeline (objects with `Type` and `Rule`):
  one read of the security policy, the audit policy and the facts, and `DependsOn` between them.
- **`DefenderPreferenceRules`**: Microsoft Defender settings and attack surface reduction rules through
  `Get-MpPreference` and `Set-MpPreference`; a change that Tamper Protection or a policy keeps is `EnforceFailed`.
- **`DnsOverHttpsRules`**: the DNS over HTTPS template of a DNS server.
- **Exceptions**: `Invoke-ThemisPolicy -Exceptions` (a file or objects with ID, Reason, Until and Owner). A rule
  with a valid exception that does not comply is `Excepted`, and Enforce does not change it.
- **`Severity` and `References`** on every rule and result. `Export-ThemisReport` adds `WeightedScore`,
  `Excepted` and `NonCompliantBySeverity`, and leaves exceptions out of the scores. `Test-ThemisPolicy` checks
  `Severity`.
- **Workstation baseline 2.0.0** (164 rules): printer driver installation for administrators only, Redirection
  Guard and RPC over TCP for printing, AES-only Kerberos, memory integrity and a check that Credential Guard
  runs (L2, only where the hardware supports it), NTLM auditing, no MPR notifications, sudo off, the SMB
  failed-logon delay, Defender cloud protection, samples and network protection; and a severity for the rules
  whose failure exposes the most.

### Removed
- The alias `Get-ThemisProviders`. Use `Get-ThemisProvider`.

### Changed
- A Check rule on a built-in fact that `-Facts` does not give is now evaluated with the value Themis reads, instead
  of being `Unknown`. Pass `-NoFactCollection` for the old behaviour.

## [1.9.0] - 2026-11-23

### Added
- **`AppLockerRules` `AllowPathExceptions`**: paths that the `AllowPaths` rules do not cover, written as AppLocker
  exceptions. A broad allowed folder such as `%OSDRIVE%\Users\*` can leave out Downloads and Temp. The exceptions
  are part of the rule Id, so changing them is a new rule.

## [1.8.0] - 2026-11-22

### Added
- **`AppLockerRules`**: one AppLocker rule collection (`Exe`, `Script`, `Msi`, `Dll`, `Appx`) in `AuditOnly`,
  `Enabled` or `NotConfigured` mode, with the standard allow rules, allowed publishers and allowed paths. Themis
  owns the rules named `Themis: ...` and keeps the others; restore rules put back the exact collection.
- **`ScheduledTaskRules`**: disable, enable or remove a scheduled task; removing records its definition so it can
  be registered again.
- **`FirewallRuleRules`**: a firewall rule for one program (for example, block outbound for `mshta.exe`), in the
  `ThemisRules` group only.
- **`RootCertificateRules`**: remove (or add back) a trusted root certificate, recording the certificate itself.
- **`FileSignatureRules`**: a file must have a valid signature, optionally from one publisher (audit only).
- **`Verified`** and **`RequiresRestart`** in every result of a changed rule: the change is read again after
  Enforce, and the provider (or the rule) says whether it needs a restart.
- **`Invoke-ThemisPolicy -RollbackOnFailure`**: a policy is applied whole or not at all.
- **`Test-ThemisPolicy`** and **`Invoke-ThemisPolicy -Strict`**: unknown fields (with a hint), missing required
  fields and sections without a provider.
- **`Compare-ThemisResult`**: rules that drifted or were fixed between two runs.
- Backups record **`Meta.ContentHash`**, and `Restore-ThemisBackup` refuses a backup edited after it was saved.
## [1.7.0] - 2026-11-22

### Added
- **`Restorable`** in the results of `Invoke-ThemisRule` and `Invoke-ThemisPolicy`: `True` when Enforce
  returned restore rules, `False` when it changed the system and the provider returned none (with a warning),
  `` when nothing changed. A caller that keeps its own history can tell the user a change cannot be
  undone instead of finding out when it tries.

## [1.6.0] - 2026-11-22

### Added
- **`EventLogRules`**: maximum size of an event log. A log that is too small overwrites its oldest events, so the
  trace of an attack can be gone before anyone looks (the PowerShell logs default to 15 MB). Enforce needs
  elevation and returns the exact old size as the restore rule.

## [1.5.0] - 2026-11-22

### Added
- **`LocalGroupMemberRules`**: direct membership of an account in a local group, by SID so rules do not
  depend on the Windows language. Reading works without elevation; Enforce needs it and returns the
  opposite membership as the restore rule. For example, adding an account to Event Log Readers
  (`S-1-5-32-573`) lets a tool running without elevation read the Security log.

### Fixed
- A provider whose commands also write to the pipeline (a COM method returning `$null`, for example) no longer
  loses its result: `Invoke-ThemisRule` takes the provider's dictionary, so the status and the restore rules
  of a change that did happen are kept.

## [1.4.0] - 2026-11-22

ThemisRules can now be the engine of a hardening tool that keeps its own history and user interface,
such as Cassiel.

### Added
- **`Invoke-ThemisRule`**: evaluates or applies a single rule and returns, besides the usual result,
  `Data` (what was read, as structured values), `Previous` (restore rules for what Enforce changed) and
  `Condition` (the AppliesIf condition that was not met). It saves no backup: the caller keeps `Previous`.
  `-KeepReadCache` reuses the exported security and audit policy across calls of one audit.
- **`-Facts`, `AppliesIf` and `DependsOn`**: rules can depend on facts about the machine (values or
  numeric comparisons) and on earlier rules. New statuses `NotApplicable` and `Skipped`.
- **`FeatureRules`** (Windows optional features), **`SecureFolderRules`** (a folder with exact
  permissions; undoing removes it only if empty) and **`CheckRules`** (manual actions, status `Manual`).
- **Registry**: a `*` in the last path segment checks every matching subkey; `Comparison = In`;
  `WriteValue`; `Ensure = Absent` with `MatchValue`; `ExpandString` values kept unexpanded; undoing a
  change removes the key it created when it is left empty.
- **Services**: `AllowStricter` (Disabled meets Manual); protected services are changed with `sc.exe`
  when `Set-Service` is refused.
- **Firewall**: `AllowInboundRules`, `AllowLocalFirewallRules` and `AllowUnicastResponseToMulticast`.
- Status `NeedsElevation` for values that can only be read as administrator.

### Changed
- Audit policy, security policy and user rights rules report `NeedsElevation` instead of `Error`
  without elevation, and so do optional features and unreadable registry keys.
- DWORD and QWORD registry values are compared as unsigned numbers: `0xFFFFFFFF` is 4294967295, not -1.
- Enforcing a service `StartupType` of `Disabled` also stops the service, unless the rule sets `State`.
- Firewall backups record the local setting, so one that was `NotConfigured` goes back to that.
- Registry rules are read back after Enforce: a value that Group Policy puts back is `EnforceFailed`.
- Previous values (backups) cover exactly what changed: a write that fails changes nothing and adds
  nothing to undo, and a registry rule that fails halfway returns the keys it did change.

### Security
- **Windows tools are called by full path.** `auditpol`, `secedit` and `sc` were run by bare name, so
  PowerShell looked in the current folder and the `PATH` first; in an elevated session a program planted
  there with the same name would have run as administrator. They now run from the System32 folder.
- **Backups cannot be edited without elevation.** Elevated runs save backups under
  `%ProgramData%\ThemisRules\Backups`, owned by Administrators and changeable only by SYSTEM and
  Administrators; a folder created there beforehand by another user is taken over. In an elevated
  session `Restore-ThemisBackup` refuses a backup that users without elevation could change, because
  restoring it writes its values as administrator. `-WhatIf` still previews any backup. Backups made
  before this version are in `%LOCALAPPDATA%`; review one and copy it to the new folder to restore it
  elevated.

### Fixed
- **A run that stops halfway can be undone.** The backup was written once, after every rule had run, so
  an error, Ctrl+C or a power cut lost the previous values of what had already changed. It is now
  updated after every changed rule, written to a temporary file and moved into place.
- **Partly applied changes are kept in the backup.** Providers record the previous value before
  changing anything. A service whose startup type changed but that then failed to start reported an
  error and kept nothing to restore; it now reports `EnforceFailed` and its old startup type and state
  are in the backup.
- **Service rules are checked after Enforce.** The provider assumed every change worked; it now reads
  the service again and reports `EnforceFailed` when it is not as the rule requires.
- **`-MacroLevel` skipped rules without a level**, although the help says they are always evaluated.
  They are now evaluated; a rule whose level is not L1 to L5 is skipped with a warning.
- **Two runs in the same second wrote the same backup file.** Names now include milliseconds and a
  random suffix.

## [1.3.0] - 2026-11-14

### Security
- **CSV injection.** `Export-ThemisReport -Format Csv` wrote values such as `=HYPERLINK(...)` as they
  were, and a spreadsheet would run them as formulas. Values that start with `=`, `+`, `-`, `@`, a tab or a
  carriage return now get a leading apostrophe.
- **Core Windows processes.** A process rule could name `lsass`, `winlogon`, `csrss`, `services` and
  similar, and Enforce would stop them. These names are now refused in every mode.
- **Registry rules could write outside the registry.** `Path` was passed straight to `New-Item` and
  `Set-ItemProperty`, so a policy could point it at the file system and `Enforce` would create files or
  change file attributes. Paths must now resolve to the registry provider and are used literally.
- **Wildcards in service and process names.** `Get-Service`, `Get-Process` and `Stop-Process` treat
  names as patterns, so a rule named `*` with `"Action": "Absent"` or `"State": "Absent"` would delete
  every service or stop every process in `Enforce` mode. Names with wildcard characters are now rejected.
- **Provider spoofing.** Any function in the session named `Invoke-Themis*Rule` was registered as a
  provider. Only the module's own providers are registered now.
- `Enforce` reported `Fixed` when starting or stopping a service, stopping a process or deleting a
  service had failed. Failures are now reported as `Error` or `EnforceFailed`.

### Added
- **Windows workstation baseline** (`Baselines/Windows-Workstation.json`): 150 rules in levels L1 (111),
  L2 (36) and L3 (3), covering User Account Control, credential protection, SMB and name resolution,
  Remote Desktop and WinRM, malware entry points, logging, advanced audit policy, password and lockout
  policy, user rights assignment, Microsoft Defender and attack surface reduction, Windows Firewall
  profiles, services and diagnostic data. Run it with
  `Invoke-ThemisPolicy -Baseline Windows-Workstation`; `Get-ThemisBaseline` lists the shipped baselines.
- **Undo**: Enforce records the previous value of every rule it changes and saves them as a backup
  policy. `Get-ThemisBackup` lists the backups and `Restore-ThemisBackup` puts the values back
  (stopped processes and deleted services excepted). `-BackupPath` and `-NoBackup` control it.
- **User rights assignment**: `UserRightsRules` check and set who holds each right, by SID (independent
  of the Windows language), with `Equal`, `Includes` and `Excludes`.
- **New rule types**: `AuditPolicyRules` (advanced audit policy subcategories by GUID, independent of
  the Windows language), `SecurityPolicyRules` (password, lockout and account settings of the local
  security policy) and `FirewallProfileRules` (Domain, Private and Public profile settings).
- **Comparisons**: numeric rules accept `Comparison` = `AtLeast`, `AtMost` or `Between` (with `Min` and
  `Max`), for settings such as minimum password length or event log size.
- Registry rules accept `Default`, the value Windows uses when the setting is not present; when it
  meets the rule, a missing value is compliant instead of reported.
- `Invoke-ThemisPolicy -Mode Enforce` supports `-WhatIf` and `-Confirm`: declined rules, or all rules with
  `-WhatIf`, are only audited.
- `New-ThemisPolicy -Force`; without it an existing file is not replaced. It also supports `-WhatIf`.

### Fixed
- **The module exported no functions.** 1.2.0 imported its engine and providers as separate global
  modules, so `Invoke-ThemisPolicy` did not belong to ThemisRules and the manifest filtered everything
  out. All files are now loaded into the module's own scope and it exports `Invoke-ThemisPolicy`,
  `Export-ThemisReport`, `Get-ThemisProviders` and `New-ThemisPolicy`.
- `Export-ThemisReport` was listed in the manifest but did not exist. Added: JSON, CSV and HTML
  reports with a compliance score.
- `Get-ThemisProviders` guessed providers from a hard-coded list; it now reads the registered ones.
- Rule sections with no provider are reported with a warning instead of being skipped silently.
- Metadata: author, copyright (MIT, matching `LICENSE`), project and license URLs. The 1.2.0 package
  pointed to a GitHub organisation that does not exist.

### Changed
- Minimum version: Windows PowerShell 5.1. Works on PowerShell 7.
- Pester tests for the manifest, auditing, `-MacroLevel` filtering, enforcement (on Pester's
  temporary `TestRegistry:` drive) and reports. CI runs them on PowerShell 7 and Windows
  PowerShell 5.1 and installs the built package with `Install-Module`.
- `build.ps1` builds `output/ThemisRules` with only the module files; the `Publish` workflow
  publishes that folder. Removed `ThemisRules.nuspec` and `Tools/publish_module.ps1`, which took
  the Gallery API key as a parameter and published the repository root.
- README describes the providers that exist (Registry, Service, Process).
- Enforce reads registry, audit policy, security policy and firewall values back after changing them;
  if Group Policy keeps the old value the rule is `EnforceFailed` instead of `Fixed`.
- A service that is not installed now meets rules that want it stopped or disabled.
- `Get-ThemisProviders` is now `Get-ThemisProvider` (singular noun); the old name remains as an alias.
- Policies are read as UTF-8 on Windows PowerShell 5.1.
- `New-ThemisPolicy` no longer adds an empty `WMIRules` section, which has no provider and made every
  new policy print a warning. `WMIRules` was also removed from the schema.
- Example policies: `FullStack_Policy.json` is now `Workstation_Baseline.json` and no longer deletes the
  DiagTrack service (it stops and disables it); `Gaming_Optimization.json` no longer has `WMIRules` and
  `ScriptRules` sections, which no provider handles. The tests audit both examples.
- Every exported command has complete help with examples.
- `Invoke-ThemisPolicy -Parallel` is removed: it never did anything. Scripts that pass it get a parameter error.
- Build and CI follow the structure of the Sampler module template: `PSScriptAnalyzerSettings.psd1`
  (Windows PowerShell 5.1 and PowerShell 7 compatibility rules), QA tests for help, analyzer,
  changelog and manifest, and a `Publish` workflow that also creates the GitHub release.

## [1.2.0] - 2026-02-08

### Added
- `-MacroLevel` filtering (L1-L5) in `Invoke-ThemisPolicy`.
- Policy name, path and timestamp in each result.

### Fixed
- Provider loading in some PowerShell environments, registry path validation, rules without
  `MacroLevel`, null references in result processing.

## [1.1.0] - 2026-02-01

- First release on the PowerShell Gallery: provider architecture with Registry, Service and Process rules.
