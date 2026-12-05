# Contributing

Thanks for helping improve ThemisRules. Issues and pull requests are welcome. For security problems,
use the private channel in [SECURITY.md](../SECURITY.md) instead of an issue.

## Setting up

```powershell
git clone https://github.com/damdavidprieto/ThemisRules.git
cd ThemisRules
.\build.ps1 -InstallDependencies   # Pester 5 and PSScriptAnalyzer, first time only
.\build.ps1                        # analysis, tests and package
```

`build.ps1` must pass on PowerShell 7 before a pull request is merged;
CI checks both. ThemisRules manages the Windows registry and services, so its tests that touch the
system only run on Windows (enforcement tests use Pester's temporary `TestRegistry:` drive).

## Making a change

- **New command:** add it to `Public/`, then to `FunctionsToExport` in `ThemisRules.psd1`
  and to `Export-ModuleMember` in `ThemisRules.psm1`. The QA tests fail if the lists differ. Use an
  approved verb (`Get-Verb`) and a singular noun; keep an alias when renaming.
- **Help:** every exported command needs comment-based help with a synopsis, a description, an
  example and a description for each parameter (`tests/QA/Module.Tests.ps1` checks it).
- **Analyzer:** the code must have no findings with `PSScriptAnalyzerSettings.psd1`. If a rule does not
  apply, suppress it on that function with `SuppressMessageAttribute` and a justification.
- **Baselines:** rules in `Baselines/` need an ID, a level and, when it is not obvious, a `Description`
  of why the setting matters. Only add `Default` when the Windows default is documented. The tests
  audit every baseline on the CI runner (elevated) and check the audit subcategory GUIDs exist.
- **New rule type:** add a provider `Invoke-Themis<Type>Rule` in `Providers/` that takes `-Rule` and
  `-Mode` and returns Status, IsCompliant, Reason and Actual. Validate every value from the policy
  before it is used (paths, names, wildcards, allowed keys): policies run with administrator rights.
  Keep calls to system tools (auditpol, secedit, cmdlets) in small wrappers in `Core/Themis.Common.ps1`
  so the tests can mock them. Add the
  section to `Schema/ThemisPolicy.schema.json` and the README.
- **Encoding:** read and write files with `-Encoding UTF8`, and save source files that contain
  non-ASCII characters as UTF-8 with BOM.
- **Tests:** add or update tests in `tests/`. The example policies in `examples/` are audited by the
  tests, so they may only use sections that have a provider.
- **Changelog:** describe the change under `## [Unreleased]` in `CHANGELOG.md`.

## Releasing

The `Publish` workflow runs in the `psgallery` environment, which only accepts `v*` tags and holds
three secrets:

| Secret | Contents |
|---|---|
| `PSGALLERY_API_KEY` | A PowerShell Gallery API key scoped to this package only |
| `CODE_SIGNING_PFX_BASE64` | The code signing certificate (.pfx), base64-encoded: `[Convert]::ToBase64String([IO.File]::ReadAllBytes('cert.pfx'))` |
| `CODE_SIGNING_PFX_PASSWORD` | The password of that .pfx |

1. Move the `Unreleased` entries in `CHANGELOG.md` under the new version and update `ModuleVersion`
   in the manifest.
2. Push a tag `v<version>`. The workflow checks that the tag matches the manifest, runs the build,
   signs every `.ps1`, `.psm1` and `.psd1` (and fails unless every signature is valid), publishes
   `output/ThemisRules` to the PowerShell Gallery and creates the GitHub release.

## Test tags

Every test file is tagged `CrossPlatform` (no system access), `Windows` (needs Windows) or `Slow` (more than about
two seconds, or disk, registry or network). Tag new `Describe` blocks the same way. Use `./build.ps1 -ExcludeTag Slow` for a
quick local run. A single test must take less than 10 seconds: `build.ps1` fails otherwise.
