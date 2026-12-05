<#
.SYNOPSIS
    Builds ThemisRules into output/ThemisRules, ready to install or publish.

.DESCRIPTION
    Runs PSScriptAnalyzer with PSScriptAnalyzerSettings.psd1 and the Pester tests, then copies
    only the files the module needs at runtime into output/ThemisRules and validates the
    result. Publish that folder, never the repository root, so tests, docs and .git never reach
    the PowerShell Gallery.

    The tests are tagged CrossPlatform (fast, no system access), Windows (need Windows) or Slow
    (more than about 2 seconds, or disk, registry or network). The Slow tests run in pull requests
    and in the nightly job; use -ExcludeTag Slow for a quick local run.

.PARAMETER InstallDependencies
    Install Pester 5 and PSScriptAnalyzer for the current user first.

.PARAMETER SkipAnalysis
    Do not run PSScriptAnalyzer.

.PARAMETER SkipTests
    Do not run the Pester tests.

.PARAMETER SkipBuild
    Do not copy the package to output/ThemisRules.

.PARAMETER TestTag
    Run only the tests with at least one of these tags.

.PARAMETER ExcludeTag
    Skip the tests with any of these tags.

.PARAMETER TestResultPath
    Write the test results as NUnit XML to this path (for CI).

.EXAMPLE
    ./build.ps1 -InstallDependencies

.EXAMPLE
    ./build.ps1 -ExcludeTag Slow

.EXAMPLE
    ./build.ps1 -SkipTests
#>
[CmdletBinding()]
param(
    [switch]$InstallDependencies,
    [switch]$SkipAnalysis,
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [string[]]$TestTag,
    [string[]]$ExcludeTag,
    [string]$TestResultPath
)

$ErrorActionPreference = 'Stop'
$moduleName = 'ThemisRules'
$testsPath = Join-Path $PSScriptRoot 'tests'
$outputDir = Join-Path $PSScriptRoot "output/$moduleName"
# The whole local run should take less than this; the CI jobs less than 90 seconds each.
$budgetSeconds = 60
# No single test may take longer than this.
$maxTestSeconds = 10
$started = [System.Diagnostics.Stopwatch]::StartNew()

# Files and folders the module needs at runtime.
$runtimeItems = @(
    "$moduleName.psd1"
    "$moduleName.psm1"
    'LICENSE'
    'README.md'
    'Core'
    'Providers'
    'Public'
    'Baselines'
    'Schema'
)

if ($InstallDependencies) {
    Install-Module Pester -MinimumVersion 5.0.0 -MaximumVersion 5.99.99 -Force -SkipPublisherCheck -Scope CurrentUser
    Install-Module PSScriptAnalyzer -Force -SkipPublisherCheck -Scope CurrentUser
}

if (-not $SkipAnalysis) {
    Write-Host 'Running PSScriptAnalyzer...' -ForegroundColor Cyan
    $settings = Join-Path $PSScriptRoot 'PSScriptAnalyzerSettings.psd1'
    $sources = $runtimeItems | ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Get-ChildItem -Recurse -Include '*.ps1', '*.psm1', '*.psd1' -File
    # PSScriptAnalyzer 1.2x sometimes throws a NullReferenceException while it loads its rules
    # (the message depends on the Windows language). The same call succeeds when repeated, so
    # each file gets up to three attempts; a third failure is reported.
    $issues = foreach ($source in $sources) {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try { Invoke-ScriptAnalyzer -Path $source.FullName -Settings $settings -ErrorAction Stop; break }
            catch { if ($attempt -eq 3) { throw }; Write-Verbose "Retrying $($source.Name): $($_.Exception.Message)"; Start-Sleep -Seconds 1 }
        }
    }
    if ($issues) {
        $issues | Format-Table RuleName, Severity, ScriptName, Line, Message -AutoSize -Wrap | Out-Host
        throw "PSScriptAnalyzer found $(@($issues).Count) issue(s)."
    }
}

if (-not $SkipTests) {
    Write-Host 'Running Pester tests...' -ForegroundColor Cyan
    $config = New-PesterConfiguration
    $config.Run.Path = $testsPath
    $config.Run.PassThru = $true
    $config.Output.Verbosity = 'Normal'
    if ($TestTag) { $config.Filter.Tag = $TestTag }
    if ($ExcludeTag) { $config.Filter.ExcludeTag = $ExcludeTag }
    if ($TestResultPath) {
        New-Item -ItemType Directory -Path (Split-Path $TestResultPath -Parent) -Force | Out-Null
        $config.TestResult.Enabled = $true
        $config.TestResult.OutputPath = $TestResultPath
        $config.TestResult.OutputFormat = 'NUnitXml'
    }
    $result = Invoke-Pester -Configuration $config

    $slowest = @($result.Tests | Sort-Object { $_.Duration.TotalMilliseconds } -Descending | Select-Object -First 10)
    if ($slowest) {
        Write-Host 'Ten slowest tests:' -ForegroundColor Cyan
        $slowest | ForEach-Object { '{0,8:N0} ms  {1}' -f $_.Duration.TotalMilliseconds, $_.ExpandedPath } | Out-Host
    }
    $tooSlow = @($result.Tests | Where-Object { $_.Duration.TotalSeconds -gt $maxTestSeconds })
    if ($tooSlow) {
        throw "$($tooSlow.Count) test(s) took more than $maxTestSeconds s: $(($tooSlow | ForEach-Object ExpandedPath) -join '; ')"
    }
    if ($result.FailedCount -gt 0) {
        throw "$($result.FailedCount) test(s) failed."
    }
    Write-Host ("Tests took {0:N1} s (local budget {1} s)." -f $started.Elapsed.TotalSeconds, $budgetSeconds) -ForegroundColor Cyan
}

if ($SkipBuild) {
    Write-Host 'Skipped the package (-SkipBuild).' -ForegroundColor Yellow
    return
}

Write-Host "Building $outputDir..." -ForegroundColor Cyan
if (Test-Path $outputDir) { Remove-Item $outputDir -Recurse -Force }
New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

foreach ($item in $runtimeItems) {
    $source = Join-Path $PSScriptRoot $item
    $destination = Join-Path $outputDir $item
    New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
    Copy-Item -Path $source -Destination $destination -Recurse -Force
}

$manifest = Test-ModuleManifest -Path (Join-Path $outputDir "$moduleName.psd1")
$forbidden = '.git', '.github', 'tests', 'docs', 'examples', 'logs', 'output', 'user'
$unexpected = @(Get-ChildItem $outputDir -Force | Where-Object { $_.Name -in $forbidden }) +
    @(Get-ChildItem $outputDir -Recurse -Force -File | Where-Object { $_.Extension -in '.log', '.nupkg' })
if ($unexpected) {
    throw "Build output contains files that must not be published: $($unexpected.FullName -join ', ')"
}

Write-Host "Built $moduleName $($manifest.Version) in $outputDir" -ForegroundColor Green
