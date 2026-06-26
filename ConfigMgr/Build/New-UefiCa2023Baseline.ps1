<#
.SYNOPSIS
    Builds the "UEFI CA 2023 - Secure Boot Rollout" Configuration Baseline and its 18
    script-based Configuration Items directly in ConfigMgr.

.DESCRIPTION
    Reads the per-step folders under -StepsPath and, for each, creates a Windows OS
    Configuration Item scoped to Windows 10/11 client platforms. Each CI uses a real
    per-step description, a script setting whose compliance rule is "the script value
    Equals 'Compliant'", the matching Discovery.ps1 as the discovery script, and
    (where present) Remediation.ps1 as the remediation script. The CIs are added to the
    Configuration Baseline directly in the site.

    The builder uses supported ConfigurationManager cmdlets to add each script setting
    and value rule to the CI. It no longer mutates SDMPackageXML directly.

    Re-running is an idempotent IN-PLACE UPDATE: an existing CI's script setting is updated
    with Set-CMComplianceSettingScript and its description with Set-CMConfigurationItem. That
    bumps the CI to a NEW REVISION while PRESERVING its CI_ID and compliance history. Because
    the baselines reference their member CIs as "always use the latest revision", deployed
    clients pick up the new script content on the next evaluation with no baseline edits and
    no history reset - so shipping a script revision is just: re-sign, then re-run the builder.

    STEP 8 (AvailableUpdates) is the cert-update enrollment driver CI: its Discovery
    reports enrollment state and its Remediation runs WinCsFlags /apply behind the
    fail-closed entry-safety gate. (Setting.md remains as the AvailableUpdates reference.)

    Author: Eden Nelson (https://github.com/EdenNelson)

.PARAMETER SiteCode
    Three-character ConfigMgr site code (e.g. 'PS1').

.PARAMETER ProviderMachineName
    SMS Provider / site server FQDN. Defaults to the local computer.

.PARAMETER BaselineName
    Name for the Configuration Baseline.

.PARAMETER StepsPath
    Path to the Steps folder. Defaults to ..\Steps relative to this script.

.PARAMETER ScaffoldOnly
    Create empty CI shells + the baseline and write console-authoring steps, without
    attempting SDMPackageXML script injection. Useful for a guaranteed, hands-on path.

.EXAMPLE
    .\New-UefiCa2023Baseline.ps1 -SiteCode PS1 -WhatIf

.EXAMPLE
    .\New-UefiCa2023Baseline.ps1 -SiteCode PS1 -ProviderMachineName cm01.contoso.com
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9]{3}$')]
    [string]$SiteCode,

    [Parameter()]
    [string]$ProviderMachineName = $env:COMPUTERNAME,

    [Parameter()]
    [string]$BaselineName = 'UEFI CA 2023 - Secure Boot Rollout',

    [Parameter()]
    [string]$StepsPath = (Join-Path $PSScriptRoot '..\Steps'),

    [Parameter()]
    [switch]$ScaffoldOnly
)

$ErrorActionPreference = 'Stop'
$ProjectPrefix = $BaselineName

# ---------------------------------------------------------------------------
# CI manifest — ordered. Each entry maps a step folder to a CI. STEP 08 is the
# cert-update enrollment driver (Discovery + Remediation: WinCsFlags /apply, gated).
# Remediation.ps1 is auto-attached per step where present (07, 08, 14, 15, 17).
# ---------------------------------------------------------------------------
$CIManifest = @(
    @{ Step = 1;  Folder = 'STEP-01-PatchableBuild';             Name = 'STEP 01: Patchable Windows build'; Description = 'Tests whether this Windows 10/11 client is on a supported build and at the July 8 2025 or later servicing floor. Noncompliant values identify UnsupportedOS or PatchRequired. Fix by upgrading to a supported Windows 10/11 release or installing the required cumulative update; this CI does not patch or reboot.' }
    @{ Step = 2;  Folder = 'STEP-02-UefiBooted';                 Name = 'STEP 02: UEFI booted'; Description = 'Tests whether the device booted in native UEFI mode. Noncompliant values mean the device is using legacy BIOS/CSM or firmware mode could not be verified. Fix by converting or rebuilding the device for UEFI boot and validating firmware inventory; there is no safe client remediation.' }
    @{ Step = 3;  Folder = 'STEP-03-SecureBootEnabled';          Name = 'STEP 03: Secure Boot enabled'; Description = 'Tests whether Secure Boot is enabled. Noncompliant values mean Secure Boot is disabled or cannot be read. Fix in firmware or platform management after validating boot files and recovery readiness; this CI does not change firmware settings.' }
    @{ Step = 4;  Folder = 'STEP-04-DeviceEligible';             Name = 'STEP 04: Device eligible for mitigations'; Description = 'Tests built-in eligibility blockers such as unsupported architecture, blocked virtualization, or firmware-class exceptions. Noncompliant values identify the blocker. Fix by moving the device to supported Windows 10/11 client hardware or applying the required OEM/firmware guidance; no automatic remediation is available.' }
    @{ Step = 5;  Folder = 'STEP-05-NoIncompatibleBootSoftware'; Name = 'STEP 05: No incompatible boot software'; Description = 'Tests for known incompatible boot or full-disk-encryption software that can block or break Secure Boot CA 2023 rollout. Noncompliant values name the detected product. Fix by upgrading, replacing, or removing that software before continuing; remediation is intentionally manual.' }
    @{ Step = 6;  Folder = 'STEP-06-UpdateReadiness';            Name = 'STEP 06: Update readiness'; Description = 'Pre-flight readiness for Secure Boot servicing, reported as two independent settings so the failing rule names the cause: a pending OS reboot that could stall servicing, and EFI System Partition free space. See each setting for the specific finding and fix. Report-only; this CI never reboots.'; Settings = @(
        @{ SettingName = 'Pending reboot'; DiscoveryFile = 'Discovery.PendingReboot.ps1'; RuleLabel = 'No pending OS reboot'; Description = 'Tests for a pre-existing OS pending-reboot (CBS / Windows Update / PendingFileRenameOperations) that can stall the Secure-Boot-Update servicing task before it starts. RebootRequired means an OS reboot is pending - reboot through normal maintenance; this CI never reboots. Distinct from STEP 18 (a servicing reboot to finish an applied change).' }
        @{ SettingName = 'ESP free space'; DiscoveryFile = 'Discovery.EspHeadroom.ps1'; RuleLabel = 'ESP free space'; Description = 'Tests EFI System Partition free space (the boot manager update writes here). "Blocked: ESP low free space" means the ESP is below the required threshold - free or repair ESP space. Returns Compliant when the ESP cannot be determined, so it never false-flags.' }
    ) }
    @{ Step = 7;  Folder = 'STEP-07-SecureBootUpdateTask';       Name = 'STEP 07: Secure-Boot-Update task enabled'; Description = 'Tests whether the Microsoft Secure-Boot-Update scheduled task exists and can run. Noncompliant values report TaskMissing or TaskDisabled. Remediation enables or recreates the task without rebooting; if it still fails, repair the Windows servicing task registration.' }
    @{ Step = 8;  Folder = 'STEP-08-AvailableUpdates';           Name = 'STEP 08: Cert-update enrollment (driver)'; Description = 'Tests whether UEFI CA 2023 enrollment has started through UEFICA2023Status. NotEnrolled means the managed cert update has not begun. Remediation runs WinCsFlags /apply only after prerequisite gates pass; follow any Skipped reason, and reboot only when later CIs report RebootRequired.' }
    @{ Step = 9;  Folder = 'STEP-09-KEK2023';                    Name = 'STEP 09: KEK 2023 updated'; Description = 'Tests the firmware KEK variable for Microsoft Corporation KEK 2K CA 2023. NotUpdated means the first rollout stage has not reached firmware. Fix by completing STEP 08 enrollment, ensuring the servicing task runs, and rebooting if a reboot is pending; persistent failure may need OEM firmware support.' }
    @{ Step = 10; Folder = 'STEP-10-DB-WindowsUEFICA2023';       Name = 'STEP 10: DB updated (Windows UEFI CA 2023)'; Description = 'Tests the firmware DB variable for Windows UEFI CA 2023. NotUpdated means updated Windows boot trust is not present. Fix by completing enrollment and servicing task execution, then reboot when RebootRequired is reported; investigate OS servicing or firmware if it remains missing.' }
    @{ Step = 11; Folder = 'STEP-11-DB-MicrosoftUEFICA2023';     Name = 'STEP 11: DB updated 3P (Microsoft UEFI CA 2023)'; Description = 'Tests third-party UEFI CA transition when the device trusts Microsoft Corporation UEFI CA 2011. NotUpdated means Microsoft UEFI CA 2023 is missing from DB. Fix through the STEP 08 rollout path and reboot if pending; confirm device firmware and third-party boot requirements before revocation.' }
    @{ Step = 12; Folder = 'STEP-12-DB-OptionROM2023';           Name = 'STEP 12: Option ROM 3P (Microsoft Option ROM UEFI CA 2023)'; Description = 'Tests whether Microsoft Option ROM UEFI CA 2023 is present when third-party Option ROM trust is needed. NotUpdated means Option ROM trust has not migrated. Fix through enrollment, servicing task execution, and any required reboot; investigate firmware or adapter Option ROM dependencies if blocked.' }
    @{ Step = 13; Folder = 'STEP-13-ServicingComplete';          Name = 'STEP 13: Servicing complete'; Description = 'Tests whether the first Secure Boot CA 2023 servicing stage completed and is not merely waiting on a stale event. Pending or NotStarted values mean the update has not finished. If the value says RebootRequired, reboot the device; otherwise complete enrollment/task execution and review servicing events.' }
    @{ Step = 14; Folder = 'STEP-14-BitLockerKeySafeguarded';    Name = 'STEP 14: BitLocker recovery key safeguarded'; Description = 'Tests whether a BitLocker-protected OS drive has a RecoveryPassword protector before irreversible revocation. RecoveryKeyMissing means recovery is not locally available. Remediation adds a recovery-password protector and attempts AD DS/Entra escrow; confirm escrow server-side before revocation.' }
    @{ Step = 15; Folder = 'STEP-15-RevocationApplied';          Name = 'STEP 15: Revocation applied'; Description = 'Tests whether DBX contains Windows Production PCA 2011, proving revocation is applied. NotRevoked means the irreversible stage is not complete. Remediation stages AvailableUpdates=0x280 only after all prior gates pass; if RebootRequired is returned, reboot to finalize the revocation/SVN stage.' }
    @{ Step = 16; Folder = 'STEP-16-SVNApplied';                 Name = 'STEP 16: SVN applied'; Description = 'Tests whether the Secure Version Number anti-rollback stage was recorded. NotApplied means SVN has not completed. Fix by allowing STEP 15 remediation to stage 0x280, running the servicing task, and rebooting if RebootRequired is reported; persistent gaps require event/firmware review.' }
    @{ Step = 17; Folder = 'STEP-17-NoBlockingErrors';           Name = 'STEP 17: No blocking errors or progress stalls'; Description = 'Tests Secure Boot servicing blocker signals such as MissingKEK, KnownIssue, FirmwareError, Backoff, or HighConfidenceOptOut. Remediation clears HighConfidenceOptOut only when entry gates pass. Other blockers require OEM firmware, servicing repair, or manual triage before continuing.' }
    @{ Step = 18; Folder = 'STEP-18-RebootStatus';               Name = 'STEP 18: Reboot status'; Description = 'Tests for current Secure Boot servicing reboot-required events newer than the last boot. RebootRequired means firmware changes are staged but not finalized. Fix by rebooting the device through your normal maintenance process; this baseline never initiates a reboot.' }
)

# ---------------------------------------------------------------------------
# Resolve step scripts and validate they exist before touching the site.
# ---------------------------------------------------------------------------
$StepsPath = (Resolve-Path $StepsPath).Path
foreach ($ci in $CIManifest) {
    $folder    = Join-Path $StepsPath $ci.Folder
    $ci.CIName = "$ProjectPrefix - $($ci.Name)"
    if ($ci.Settings) {
        # Multi-setting CI: one setting (+ value rule) per sub-check, so the FAILING RULE itself
        # names the cause in the compliance report (the report surfaces the rule, not the returned
        # token - design invariant #3). STEP 06 uses this to separate pending-reboot from ESP space.
        $ci.SettingSpecs = @(foreach ($s in $ci.Settings) {
            $disco = Join-Path $folder $s.DiscoveryFile
            if (-not (Test-Path $disco)) { throw "Discovery script not found for $($ci.Name) / $($s.SettingName): $disco" }
            @{
                SettingName     = $s.SettingName
                Description     = $s.Description
                DiscoveryPath   = $disco
                RemediationPath = $null
                RuleName        = "$($ci.Name): $($s.RuleLabel) - Equals Compliant"
            }
        })
    } else {
        $disco = Join-Path $folder 'Discovery.ps1'
        if (-not (Test-Path $disco)) { throw "Discovery script not found for $($ci.Name): $disco" }
        $rem = Join-Path $folder 'Remediation.ps1'
        $ci.SettingSpecs = @(@{
            SettingName     = 'Compliance value'
            Description     = $ci.Description
            DiscoveryPath   = $disco
            RemediationPath = if (Test-Path $rem) { $rem } else { $null }
            RuleName        = "$($ci.Name) - Equals Compliant"
        })
    }
}

# ---------------------------------------------------------------------------
# Reboot-variant CI (the ONLY new CI). Lives outside Steps\ so the main-baseline
# sweep never picks it up; it is added to the reboot baseline only. Discovery flags a
# pending finalize reboot; Remediation requests a ConfigMgr-coordinated restart.
# ---------------------------------------------------------------------------
$RebootFolder = Join-Path $PSScriptRoot '..\RebootVariant\CoordinatedReboot'
$RebootCI = @{
    Step            = 99
    Name            = 'Coordinated reboot (finalize, maintenance window)'
    Description     = 'Reboot-variant CI only. When a staged Secure Boot stage is waiting on a restart to finalize (UEFICA2023Status present and a fresh 1800/1801 servicing reboot pending), remediation requests a ConfigMgr-coordinated restart via the client Reboot Coordinator. It honors the maintenance window (deploy with Allow remediation outside MW = Off) and defers if a deployment is installing. Never a forced reboot.'
    DiscoveryPath   = (Join-Path $RebootFolder 'Discovery.ps1')
    RemediationPath = (Join-Path $RebootFolder 'Remediation.ps1')
}
$RebootCI.CIName = "$ProjectPrefix - $($RebootCI.Name)"
foreach ($p in @($RebootCI.DiscoveryPath, $RebootCI.RemediationPath)) {
    if (-not (Test-Path $p)) { throw "Reboot-variant script not found: $p" }
}
$RebootCI.SettingSpecs = @(@{
    SettingName     = 'Compliance value'
    Description     = $RebootCI.Description
    DiscoveryPath   = $RebootCI.DiscoveryPath
    RemediationPath = $RebootCI.RemediationPath
    RuleName        = "$($RebootCI.Name) - Equals Compliant"
})

# Baseline names. CIs are SHARED across these baselines; only the reboot CI is reboot-only,
# and Ship Readiness reuses just the action-required steps.
$MainBaselineName   = $BaselineName
$RebootBaselineName = "$BaselineName (Reboot - Maintenance Window)"
$ShipBaselineName   = "$BaselineName (Ship Readiness)"
$AllBaselineNames   = @($MainBaselineName, $RebootBaselineName, $ShipBaselineName)
$ShipReadinessSteps = @(1, 2, 3, 4, 5, 6, 18)

# ---------------------------------------------------------------------------
# Add ONE ConfigMgr-supported PowerShell script setting + its "Equals Compliant" value
# rule, from a setting spec (SettingName, Description, DiscoveryPath, RemediationPath, RuleName).
# A CI may have several such settings (e.g. STEP 06), each its own independently-reported rule.
# ---------------------------------------------------------------------------
function Add-UefiCaScriptSetting {
    param(
        [Parameter(Mandatory)][object]$ConfigurationItem,
        [Parameter(Mandatory)][hashtable]$Spec
    )

    $params = @{
        InputObject              = $ConfigurationItem
        Name                     = $Spec.SettingName
        Description              = $Spec.Description
        DataType                 = 'String'
        DiscoveryScriptLanguage  = 'PowerShell'
        DiscoveryScriptFile      = $Spec.DiscoveryPath
        Is64Bit                  = $true
        ValueRule                = $true
        RuleName                 = $Spec.RuleName
        RuleDescription          = "Compliant when the discovery script returns 'Compliant'. See the setting description for what is tested and how to fix a non-compliant result."
        ExpectedValue            = @('Compliant')
        ExpressionOperator       = 'IsEquals'
        NoncomplianceSeverity    = 'Warning'
        ReportNoncompliance      = $true
        ErrorAction              = 'Stop'
    }

    if ($Spec.RemediationPath) {
        $params.Remediate                 = $true
        $params.RemediationScriptLanguage = 'PowerShell'
        $params.RemediationScriptFile     = $Spec.RemediationPath
    }

    Add-CMComplianceSettingScript @params | Out-Null
}

# ---------------------------------------------------------------------------
# Update ONE existing script setting IN PLACE (supported cmdlet) from a setting spec.
# Set-CMComplianceSettingScript replaces the discovery (and remediation) script of the named
# setting, creating a new CI revision while keeping the same CI_ID and the existing value rule
# (the rule references the setting, so it is preserved). If the setting does not exist yet,
# fall back to Add-UefiCaScriptSetting to create it - rule and all.
# ---------------------------------------------------------------------------
function Set-UefiCaScriptSetting {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)][object]$ConfigurationItem,
        [Parameter(Mandatory)][hashtable]$Spec
    )

    $params = @{
        InputObject             = $ConfigurationItem
        SettingName             = $Spec.SettingName
        Description             = $Spec.Description
        DiscoveryScriptLanguage = 'PowerShell'
        DiscoveryScriptFile     = $Spec.DiscoveryPath
        Is64Bit                 = $true
        ErrorAction             = 'Stop'
    }

    if ($Spec.RemediationPath) {
        $params.RemediationScriptLanguage = 'PowerShell'
        $params.RemediationScriptFile     = $Spec.RemediationPath
    }

    try {
        Set-CMComplianceSettingScript @params | Out-Null
    } catch {
        Write-Warning "    In-place update of setting '$($Spec.SettingName)' failed; adding it instead: $_"
        Add-UefiCaScriptSetting -ConfigurationItem $ConfigurationItem -Spec $Spec
    }
}

# ---------------------------------------------------------------------------
# Create a fresh CI with its supported platforms and ALL of its script settings.
# Used for brand-new CIs and when an existing CI's setting STRUCTURE changed (ConfigMgr
# cannot restructure a CI's settings in place, so that one CI is rebuilt). Returns the CI_ID.
# ---------------------------------------------------------------------------
function New-UefiCaCiWithSettings {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '')]
    param(
        [Parameter(Mandatory)][hashtable]$Ci,
        [Parameter(Mandatory)][object[]]$SupportedPlatform,
        [switch]$NoScript
    )

    $newCi = New-CMConfigurationItem -CreationType WindowsOS -Name $Ci.CIName -Description $Ci.Description
    $newCi = Set-UefiCaSupportedPlatform -ConfigurationItem $newCi -SupportedPlatform $SupportedPlatform
    Write-Host '    Supported platforms set: Windows 10/11 clients only' -ForegroundColor Green

    if (-not $NoScript) {
        foreach ($spec in $Ci.SettingSpecs) {
            try {
                Add-UefiCaScriptSetting -ConfigurationItem $newCi -Spec $spec
                Write-Host "    Setting + value rule added: $($spec.SettingName)" -ForegroundColor Green
            } catch {
                Write-Warning "    Setting creation failed ($($spec.SettingName)) for $($Ci.CIName): $_"
                Write-Warning '    Attach the script via Console-Authoring-Steps.md.'
            }
        }
    }

    return $newCi.CI_ID
}

# ---------------------------------------------------------------------------
# Restrict generated Windows OS CIs to Windows 10 and Windows 11 clients.
# ---------------------------------------------------------------------------
function Get-UefiCaSupportedPlatform {
    $wanted = @(
        @{ OSName = 'Win NT'; OSPlatform = 'x64';   OSMinVersion = '10.00.0000.0';  OSMaxVersion = '10.00.19999.9999'; DisplayText = 'Windows 10 x64 clients' },
        @{ OSName = 'Win NT'; OSPlatform = 'I386';  OSMinVersion = '10.00.0000.0';  OSMaxVersion = '10.00.19999.9999'; DisplayText = 'Windows 10 x86 clients' },
        @{ OSName = 'Win NT'; OSPlatform = 'ARM64'; OSMinVersion = '10.00.0000.0';  OSMaxVersion = '10.00.19999.9999'; DisplayText = 'Windows 10 ARM64 clients' },
        @{ OSName = 'Win NT'; OSPlatform = 'x64';   OSMinVersion = '10.00.22000.0'; OSMaxVersion = '10.00.99999.9999'; DisplayText = 'Windows 11 x64 clients' },
        @{ OSName = 'Win NT'; OSPlatform = 'ARM64'; OSMinVersion = '10.00.22000.0'; OSMaxVersion = '10.00.99999.9999'; DisplayText = 'Windows 11 ARM64 clients' }
    )

    $allPlatforms = @(Get-CMSupportedPlatform -Fast)
    foreach ($item in $wanted) {
        $platform = @(
            $allPlatforms | Where-Object {
                $_.OSName -eq $item.OSName -and
                $_.OSPlatform -eq $item.OSPlatform -and
                $_.OSMinVersion -eq $item.OSMinVersion -and
                $_.OSMaxVersion -eq $item.OSMaxVersion
            } | Select-Object -First 1
        )
        if (-not $platform) {
            throw "Required ConfigMgr supported platform not found: $($item.DisplayText) [$($item.OSPlatform) $($item.OSMinVersion)-$($item.OSMaxVersion)]"
        }
        $platform[0]
    }
}

function Set-UefiCaSupportedPlatform {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)][object]$ConfigurationItem,
        [Parameter(Mandatory)][object[]]$SupportedPlatform
    )

    $null = Set-CMCISupportedPlatform -InputObject $ConfigurationItem `
        -DefineVersionManually `
        -VersionMajor 10 `
        -VersionMinor 0 `
        -VersionBuild 0 `
        -ServicePackMajor 0 `
        -ServicePackMinor 0 `
        -ErrorAction Stop

    $freshCi = Get-CMConfigurationItem -Name $ConfigurationItem.LocalizedDisplayName -Fast -ErrorAction Stop
    $null = Set-CMCISupportedPlatform -InputObject $freshCi -AddSupportedPlatform $SupportedPlatform -ErrorAction Stop

    Get-CMConfigurationItem -Name $ConfigurationItem.LocalizedDisplayName -Fast -ErrorAction Stop
}

# ---------------------------------------------------------------------------
# Console-authoring manifest (the guaranteed fallback).
# ---------------------------------------------------------------------------
function Write-ConsoleAuthoringStep {
    param([array]$Items)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine('# UEFI CA 2023 baseline - console authoring steps')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('For each Configuration Item below: Settings > New > Setting type **Script**,')
    [void]$md.AppendLine('Data type **String**, paste the Discovery script, set **Run scripts by using the')
    [void]$md.AppendLine('logged on user credentials = No** and **Run as 64-bit = Yes**. Add a Compliance')
    [void]$md.AppendLine('Rule: the value returned **Equals** `Compliant`. Where a remediation script is')
    [void]$md.AppendLine('listed, paste it and tick **Run the specified remediation script when this setting')
    [void]$md.AppendLine('is noncompliant**. Enable remediation ONLY on the steps that list a Remediation script below.')
    [void]$md.AppendLine('Supported platforms: select Windows 10 and Windows 11 client platforms only.')
    [void]$md.AppendLine('')
    foreach ($i in $Items) {
        [void]$md.AppendLine("## $($i.CIName)")
        [void]$md.AppendLine("- Description: $($i.Description)")
        foreach ($s in $i.SettingSpecs) {
            [void]$md.AppendLine("- Setting **$($s.SettingName)**")
            [void]$md.AppendLine("  - Discovery: ``$($s.DiscoveryPath)``")
            if ($s.RemediationPath) { [void]$md.AppendLine("  - Remediation: ``$($s.RemediationPath)`` (enable remediation)") }
            else { [void]$md.AppendLine('  - Remediation: none (report-only)') }
            [void]$md.AppendLine("  - Rule: ``$($s.RuleName)`` -> value Equals ``Compliant``")
        }
        [void]$md.AppendLine('')
    }
    $out = Join-Path $PSScriptRoot 'Console-Authoring-Steps.md'
    $md.ToString() | Out-File -FilePath $out -Encoding UTF8 -Force
    Write-Host "Wrote console authoring steps: $out" -ForegroundColor Cyan
}

# ---------------------------------------------------------------------------
# Connect to the ConfigMgr site.
# ---------------------------------------------------------------------------
function Connect-CMSite {
    if (-not (Get-Module ConfigurationManager)) {
        Import-Module (Join-Path (Split-Path $env:SMS_ADMIN_UI_PATH) 'ConfigurationManager.psd1') -ErrorAction Stop
    }
    if (-not (Get-PSDrive -Name $SiteCode -PSProvider CMSite -ErrorAction SilentlyContinue)) {
        New-PSDrive -Name $SiteCode -PSProvider CMSite -Root $ProviderMachineName -ErrorAction Stop | Out-Null
    }
}

# ---------------------------------------------------------------------------
# Create or update a Configuration Baseline and set its member CIs.
# ---------------------------------------------------------------------------
function Set-UefiCaBaseline {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Description,
        [int[]]$CIIds
    )
    if (-not $PSCmdlet.ShouldProcess($Name, 'Create/update Configuration Baseline')) { return }
    $bl = Get-CMBaseline -Name $Name -ErrorAction SilentlyContinue
    if (-not $bl) { $null = New-CMBaseline -Name $Name -Description $Description }

    if ($CIIds.Count -eq 0) {
        Write-Warning "  Baseline '$Name' has no CIs to add."
        return
    }

    # Set membership idempotently: reset the OS CI members, then add exactly the manifest's CIs.
    # With in-place CI updates the CI_IDs are now STABLE across rebuilds, so a plain re-add would try
    # to add CIs that are already members; clearing first makes every re-run deterministic and avoids
    # duplicate-member errors. This bumps only the BASELINE revision - member CI revisions and per-CI
    # compliance history are unaffected, and members are still tracked at their latest revision.
    try {
        if ($bl) { $null = Set-CMBaseline -Name $Name -ClearOSConfigurationItem -ErrorAction Stop }
        $null = Set-CMBaseline -Name $Name -AddOSConfigurationItem $CIIds -ErrorAction Stop
    } catch {
        Write-Warning "  Baseline '$Name' membership update FAILED ($($CIIds.Count) CIs): $_"
        return
    }
    Write-Host "  Baseline ready: $Name ($($CIIds.Count) CIs)" -ForegroundColor Green
}

# ===========================================================================
# MAIN
# ===========================================================================
Write-Host "Building baseline '$BaselineName' from $StepsPath" -ForegroundColor Cyan

# Always emit the authoring manifest so a hands-on path is available.
Write-ConsoleAuthoringStep -Items (@($CIManifest) + $RebootCI)

try {
    Connect-CMSite
} catch {
    Write-Warning "Could not connect to the ConfigMgr site: $_"
    Write-Warning 'Console-Authoring-Steps.md has been written; author the CIs manually or re-run on the site server.'
    return
}

Push-Location "$($SiteCode):\"
try {
    $supportedPlatforms = @(Get-UefiCaSupportedPlatform)
    Write-Host '  Supported platforms resolved: Windows 10/11 clients only' -ForegroundColor Green

    # Create/upsert every CI ONCE: the 18 step CIs plus the single reboot-variant CI. CIs are
    # shared across baselines, so they are composed (not duplicated) into the baselines below.
    $allCis = @($CIManifest) + $RebootCI
    foreach ($ci in $allCis) {
        if ($PSCmdlet.ShouldProcess($ci.CIName, 'Create or update Configuration Item')) {
            Write-Host "  Creating/updating CI: $($ci.CIName)" -ForegroundColor Yellow

            # Idempotent IN-PLACE upsert. If the CI already exists AND its setting STRUCTURE still
            # matches (every desired setting name is present), update its description and each setting's
            # script in place (Set-CMConfigurationItem + Set-CMComplianceSettingScript): a new revision
            # with the SAME CI_ID, value rules, supported platforms, and per-CI compliance history, so
            # the baselines (which track the latest revision) need no edit. If the structure CHANGED
            # (e.g. STEP 06 going from one setting to two), ConfigMgr cannot restructure settings in
            # place, so that one CI is detached from every baseline, removed, and recreated. Fetch the
            # full CI (not -Fast) so the Set cmdlets and the structure check can read its definition.
            $existing = Get-CMConfigurationItem -Name $ci.CIName -ErrorAction SilentlyContinue

            $structureMatches = $false
            if ($existing) {
                $xml = [string]$existing.SDMPackageXML
                $structureMatches = $true
                foreach ($spec in $ci.SettingSpecs) {
                    if ($xml -notmatch [regex]::Escape($spec.SettingName)) { $structureMatches = $false; break }
                }
            }

            if ($existing -and $structureMatches) {
                Write-Host '    Exists - updating in place (new revision; CI_ID + history preserved)' -ForegroundColor Yellow
                try {
                    $null = Set-CMConfigurationItem -InputObject $existing -Description $ci.Description -ErrorAction Stop
                } catch {
                    Write-Warning "    Could not update CI description: $_"
                }

                if (-not $ScaffoldOnly) {
                    # Re-fetch after the description revision so each setting update acts on the current object.
                    $existing = Get-CMConfigurationItem -Name $ci.CIName -ErrorAction Stop
                    foreach ($spec in $ci.SettingSpecs) {
                        try {
                            Set-UefiCaScriptSetting -ConfigurationItem $existing -Spec $spec
                            Write-Host "    Setting updated in place: $($spec.SettingName)" -ForegroundColor Green
                        } catch {
                            Write-Warning "    Setting update failed ($($spec.SettingName)) for $($ci.CIName): $_"
                        }
                    }
                }

                $ci.CreatedCIId = $existing.CI_ID
            } elseif ($existing) {
                # Setting structure changed: ConfigMgr can't restructure in place. Detach from every
                # baseline this CI may belong to, remove it, and recreate it with the new settings.
                Write-Host '    Exists but setting structure changed - detach + recreate' -ForegroundColor Yellow
                foreach ($bn in $AllBaselineNames) {
                    try { Set-CMBaseline -Name $bn -RemoveOSConfigurationItem $existing.CI_ID -ErrorAction SilentlyContinue | Out-Null } catch { $null = $_ }
                }
                try {
                    Remove-CMConfigurationItem -Id $existing.CI_ID -Force -ErrorAction Stop
                    $ci.CreatedCIId = New-UefiCaCiWithSettings -Ci $ci -SupportedPlatform $supportedPlatforms -NoScript:$ScaffoldOnly
                } catch {
                    Write-Warning "    Could not remove existing CI to restructure - keeping current version: $_"
                    $ci.CreatedCIId = $existing.CI_ID
                }
            } else {
                $ci.CreatedCIId = New-UefiCaCiWithSettings -Ci $ci -SupportedPlatform $supportedPlatforms -NoScript:$ScaffoldOnly
            }
        }
    }

    # ----- Compose the three baselines from the shared CIs -----
    # Main = 18 steps. Reboot = 18 steps + reboot CI. Ship Readiness = only the steps whose
    # non-compliance means a person must act (01-06, 18), so an in-flight device still reads green.
    $stepIdByStep = @{}
    foreach ($ci in $CIManifest) { if ($ci.CreatedCIId) { $stepIdByStep[$ci.Step] = $ci.CreatedCIId } }

    $mainIds   = @($CIManifest | ForEach-Object { $_.CreatedCIId } | Where-Object { $_ })
    $rebootIds = @(@($mainIds) + $RebootCI.CreatedCIId | Where-Object { $_ })
    $shipIds   = @($ShipReadinessSteps | ForEach-Object { $stepIdByStep[$_] } | Where-Object { $_ })

    Set-UefiCaBaseline -Name $MainBaselineName -CIIds $mainIds `
        -Description 'UEFI CA 2023 / CVE-2023-24932 Secure Boot rollout baseline for Windows 10/11 clients. Each CI reports a single Current Value token explaining compliance, the required fix, or reboot-required state; no CI initiates a reboot. Deploy remediation ON with Allow remediation outside the maintenance window = ON (this baseline never reboots).'

    Set-UefiCaBaseline -Name $RebootBaselineName -CIIds $rebootIds `
        -Description 'UEFI CA 2023 reboot variant (Windows 10/11 clients). Same checks as the main baseline plus one coordinated-reboot CI that finalizes a staged Secure Boot stage by requesting a ConfigMgr-coordinated restart. Deploy remediation ON with Allow remediation outside the maintenance window = OFF so restarts land only inside the window.'

    Set-UefiCaBaseline -Name $ShipBaselineName -CIIds $shipIds `
        -Description 'UEFI CA 2023 ship-readiness (red/green) gate for the help desk. Compliant = GREEN = safe to release (orchestration finishes the rollout in the field). Non-Compliant = RED = a person must act. Reuses only the steps where non-compliant means action is required (01-06, 18). Report-only.'
} finally {
    Pop-Location
}

Write-Host 'Done.' -ForegroundColor Cyan

# SIG # Begin signature block
# MIIfQQYJKoZIhvcNAQcCoIIfMjCCHy4CAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUfHRuRRu5rIwkv7Z+vwo6n2Vk
# o5CgghlvMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
# AQwFADBlMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYD
# VQQLExB3d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtEaWdpQ2VydCBBc3N1cmVk
# IElEIFJvb3QgQ0EwHhcNMjIwODAxMDAwMDAwWhcNMzExMTA5MjM1OTU5WjBiMQsw
# CQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cu
# ZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQw
# ggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAiMGkz
# 7MKnJS7JIT3yithZwuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnnyyhHS
# 5F/WBTxSD1Ifxp4VpX6+n6lXFllVcq9ok3DCsrp1mWpzMpTREEQQLt+C8weE5nQ7
# bXHiLQwb7iDVySAdYyktzuxeTsiT+CFhmzTrBcZe7FsavOvJz82sNEBfsXpm7nfI
# SKhmV1efVFiODCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4DatpGYQJB5w3jH
# trHEtWoYOAMQjdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsDdV14
# Ztk6MUSaM0C/CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1ZXUJ2
# h4mXaXpI8OCiEhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS00mFt
# 6zPZxd9LBADMfRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hkpjPR
# iQfhvbfmQ6QYuKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4mrLZBdd56rF+NP8m800ER
# ElvlEFDrMcXKchYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVfnSD8oR7FwI+isX4K
# Jpn15GkvmB0t9dmpsh3lGwIDAQABo4IBOjCCATYwDwYDVR0TAQH/BAUwAwEB/zAd
# BgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wHwYDVR0jBBgwFoAUReuir/SS
# y4IxLVGLp6chnfNtyA8wDgYDVR0PAQH/BAQDAgGGMHkGCCsGAQUFBwEBBG0wazAk
# BggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEMGCCsGAQUFBzAC
# hjdodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRBc3N1cmVkSURS
# b290Q0EuY3J0MEUGA1UdHwQ+MDwwOqA4oDaGNGh0dHA6Ly9jcmwzLmRpZ2ljZXJ0
# LmNvbS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcmwwEQYDVR0gBAowCDAGBgRV
# HSAAMA0GCSqGSIb3DQEBDAUAA4IBAQBwoL9DXFXnOF+go3QbPbYW1/e/Vwe9mqyh
# hyzshV6pGrsi+IcaaVQi7aSId229GhT0E0p6Ly23OO/0/4C5+KH38nLeJLxSA8hO
# 0Cre+i1Wz/n096wwepqLsl7Uz9FDRJtDIeuWcqFItJnLnU+nBgMTdydE1Od/6Fmo
# 8L8vC6bp8jQ87PcDx4eo0kxAGTVGamlUsLihVo7spNU96LHc/RzY9HdaXFSMb++h
# UD38dglohJ9vytsgjTVgHAIDyyCwrFigDkBjxZgiwbJZ9VVrzyerbHbObyMt9H5x
# aiNrIv8SuFQtJ37YOtnwtoeW/VvRXKwYw02fc7cBqZ9Xql4o4rmUMIIGMTCCBRmg
# AwIBAgITXQAAAkSPdub9u4IuqwADAAACRDANBgkqhkiG9w0BAQsFADBaMRMwEQYK
# CZImiZPyLGQBGRYDb3JnMRswGQYKCZImiZPyLGQBGRYLY2FzY2FkZXRlY2gxFTAT
# BgoJkiaJk/IsZAEZFgVpbnRyYTEPMA0GA1UEAxMGQ1RBLUNBMB4XDTE3MDMyNzE4
# NDEwMFoXDTI3MDMyNTE4NDEwMFowbjETMBEGCgmSJomT8ixkARkWA29yZzEbMBkG
# CgmSJomT8ixkARkWC2Nhc2NhZGV0ZWNoMRUwEwYKCZImiZPyLGQBGRYFaW50cmEx
# DTALBgNVBAsTBE1FU0QxFDASBgNVBAMTC0VkZW4gTmVsc29uMIIBIjANBgkqhkiG
# 9w0BAQEFAAOCAQ8AMIIBCgKCAQEA6t55EHD8rTEtKnmrfoxUKjVUM9Eu6/4lcnLF
# JFaXAAGFp6HKkZoQFNgVvd4pfMYXvYV1mq/Z1PxYeACmjOjVxLwtUCx3N2GX439a
# FtvxRX+Kc1SJ223NfPPq86dgzVupascWtmFB6srs79ifLXH6yqEYPiQlnfXDf2Bk
# omx0HcPLcqKpplsRToyLWOCGDkvovii2E+cGlaSPHE6Rekyz7NioJHeqw/n7DgFx
# R+zHK0ekIr5It9WST6vo1eOvVSIxEA4IsVFt0KNuMt4QhwvP0msZevIklGx9AE8P
# tomk9EfPUtGH0C23BuGzN5XsqaJoLclNjle4MXlMrrkZMCvkPwIDAQABo4IC2jCC
# AtYwPAYJKwYBBAGCNxUHBC8wLQYlKwYBBAGCNxUIgdubPYHF4BGB8Y8AhveZM9Lr
# aYEKuqx8h6nAfQIBZAIBAjATBgNVHSUEDDAKBggrBgEFBQcDAzAOBgNVHQ8BAf8E
# BAMCB4AwGwYJKwYBBAGCNxUKBA4wDDAKBggrBgEFBQcDAzAdBgNVHQ4EFgQU1/Ep
# Gs3xdVYJkUujLTWDc1kWxcYwHwYDVR0jBBgwFoAURbUVcNI0zRtVrM0lx4fqlrvC
# JZ8wggERBgNVHR8EggEIMIIBBDCCAQCggf2ggfqGgb9sZGFwOi8vL0NOPUNUQS1D
# QSgyKSxDTj1DVEEtREMtMDEsQ049Q0RQLENOPVB1YmxpYyUyMEtleSUyMFNlcnZp
# Y2VzLENOPVNlcnZpY2VzLENOPUNvbmZpZ3VyYXRpb24sREM9aW50cmEsREM9Y2Fz
# Y2FkZXRlY2gsREM9b3JnP2NlcnRpZmljYXRlUmV2b2NhdGlvbkxpc3Q/YmFzZT9v
# YmplY3RDbGFzcz1jUkxEaXN0cmlidXRpb25Qb2ludIY2aHR0cDovL2N0YWNybC5j
# YXNjYWRldGVjaC5vcmcvQ2VydEVucm9sbC9DVEEtQ0EoMikuY3JsMIHFBggrBgEF
# BQcBAQSBuDCBtTCBsgYIKwYBBQUHMAKGgaVsZGFwOi8vL0NOPUNUQS1DQSxDTj1B
# SUEsQ049UHVibGljJTIwS2V5JTIwU2VydmljZXMsQ049U2VydmljZXMsQ049Q29u
# ZmlndXJhdGlvbixEQz1pbnRyYSxEQz1jYXNjYWRldGVjaCxEQz1vcmc/Y0FDZXJ0
# aWZpY2F0ZT9iYXNlP29iamVjdENsYXNzPWNlcnRpZmljYXRpb25BdXRob3JpdHkw
# NwYDVR0RBDAwLqAsBgorBgEEAYI3FAIDoB4MHG5lbHNvbkBpbnRyYS5jYXNjYWRl
# dGVjaC5vcmcwDQYJKoZIhvcNAQELBQADggEBADqKPu55+4xpvtgMmdeU1pdFYz83
# yntNhvlf2ikI+ASsqvoVi1XDXeKcZak6lxdO7NTZ1R7IKMyQWsM3/JUGTCpgaeSJ
# wTfa7C/uDCvLXKLvsbURoQWG2bPMzno30Oy4yUKASg6Y46ibMgsIrQHnNjMhphF0
# gIhjKqI+XS44avQjH+78SAoI+ET0JB2qdojlg76VUpfBrfhcuSVzRuRFUFwX8taI
# 2bHRTAa6XXsFXTJsHua5gvmtF9zSvr5A+h+JJmWXNhpg579bpytyrIztoDJ2Jzhk
# rhJl0QPZ7klj2yRcSFLGc59qfhX1kDYM8/cJxRaXRyBByr5Gl7Zg87N3+uQwgga0
# MIIEnKADAgECAhANx6xXBf8hmS5AQyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJ
# BgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5k
# aWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAe
# Fw0yNTA1MDcwMDAwMDBaFw0zODAxMTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcw
# FQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3Rl
# ZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0G
# CSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRR
# F51NrY0NlLWZloMsVO1DahGPNRcybEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wui
# m5bap+0lgloM2zX4kftn5B1IpYzTqpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBd
# Jkf77S2uPoCj7GH8BLuxBG5AvftBdsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSk
# qTtF2hfQz3zQSku2Ws3IfDReb6e3mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s8
# 0FiocSk1VYLZlDwFt+cVFBURJg6zMUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhg
# aTzVyhYn4p0+8y9oHRaQT/aofEnS5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAe
# SpQl92QOMeRxykvq6gbylsXQskBBBnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeO
# reGPRdtBx3yGOP+rx3rKWDEJlIqLXvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/e
# hb//Wx+5kMqIMRvUBDx6z1ev+7psNOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZ
# bI4OLu9BMIFm1UUl9VnePs6BaaeEWvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uA
# iynM7Bu2ayBjUwIDAQABo4IBXTCCAVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNV
# HQ4EFgQU729TSunkBnx6yuKQVvYv1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM
# 3y5nP+e6mK4cD08wDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMI
# MHcGCCsGAQUFBwEBBGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNl
# cnQuY29tMEEGCCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20v
# RGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRw
# Oi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAg
# BgNVHSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQAD
# ggIBABfO+xaAHP4HPRF2cTC9vgvItTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFd
# leMM0lBryPTQM2qEJPe36zwbSI/mS83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV
# 6hqWGd3rLAUt6vJy9lMDPjTLxLgXf9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HA
# BBgr0UdqirZ7bowe9Vj2AIMD8liyrukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfe
# Qh35k5zOCPmSNq1UH410ANVko43+Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAv
# BAKqMVuqte69M9J6A47OvgRaPs+2ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvz
# ZiiyfTPjLbnFRsjsYg39OlV8cipDoq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3
# ZRDUphPvSRmMThi0vw9vODRzW6AxnJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIU
# sWTjd6xpR6oaQf/DJbg3s6KCLPAlZ66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHf
# MR2ZyJ/+xhCx9yHbxtl5TPau1j/1MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbI
# iOWCnb5WqxL3/BAPvIXKUjPSxyZsq8WhbaM2tszWkPZPubdcMIIG7TCCBNWgAwIB
# AgIQCoDvGEuN8QWC0cR2p5V0aDANBgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJV
# UzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRy
# dXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4X
# DTI1MDYwNDAwMDAwMFoXDTM2MDkwMzIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYg
# UlNBNDA5NiBUaW1lc3RhbXAgUmVzcG9uZGVyIDIwMjUgMTCCAiIwDQYJKoZIhvcN
# AQEBBQADggIPADCCAgoCggIBANBGrC0Sxp7Q6q5gVrMrV7pvUf+GcAoB38o3zBlC
# MGMyqJnfFNZx+wvA69HFTBdwbHwBSOeLpvPnZ8ZN+vo8dE2/pPvOx/Vj8TchTySA
# 2R4QKpVD7dvNZh6wW2R6kSu9RJt/4QhguSssp3qome7MrxVyfQO9sMx6ZAWjFDYO
# zDi8SOhPUWlLnh00Cll8pjrUcCV3K3E0zz09ldQ//nBZZREr4h/GI6Dxb2UoyrN0
# ijtUDVHRXdmncOOMA3CoB/iUSROUINDT98oksouTMYFOnHoRh6+86Ltc5zjPKHW5
# KqCvpSduSwhwUmotuQhcg9tw2YD3w6ySSSu+3qU8DD+nigNJFmt6LAHvH3KSuNLo
# ZLc1Hf2JNMVL4Q1OpbybpMe46YceNA0LfNsnqcnpJeItK/DhKbPxTTuGoX7wJNdo
# RORVbPR1VVnDuSeHVZlc4seAO+6d2sC26/PQPdP51ho1zBp+xUIZkpSFA8vWdoUo
# HLWnqWU3dCCyFG1roSrgHjSHlq8xymLnjCbSLZ49kPmk8iyyizNDIXj//cOgrY7r
# lRyTlaCCfw7aSUROwnu7zER6EaJ+AliL7ojTdS5PWPsWeupWs7NpChUk555K096V
# 1hE0yZIXe+giAwW00aHzrDchIc2bQhpp0IoKRR7YufAkprxMiXAJQ1XCmnCfgPf8
# +3mnAgMBAAGjggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBTkO/zyMe39
# /dfzkXFjGVBDz2GM6DAfBgNVHSMEGDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAO
# BgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUF
# BwEBBIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20w
# XQYIKwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2Vy
# dFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBf
# BgNVHR8EWDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNl
# cnRUcnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmww
# IAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUA
# A4ICAQBlKq3xHCcEua5gQezRCESeY0ByIfjk9iJP2zWLpQq1b4URGnwWBdEZD9gB
# q9fNaNmFj6Eh8/YmRDfxT7C0k8FUFqNh+tshgb4O6Lgjg8K8elC4+oWCqnU/ML9l
# Ffim8/9yJmZSe2F8AQ/UdKFOtj7YMTmqPO9mzskgiC3QYIUP2S3HQvHG1FDu+WUq
# W4daIqToXFE/JQ/EABgfZXLWU0ziTN6R3ygQBHMUBaB5bdrPbF6MRYs03h4obEMn
# xYOX8VBRKe1uNnzQVTeLni2nHkX/QqvXnNb+YkDFkxUGtMTaiLR9wjxUxu2hECZp
# qyU1d0IbX6Wq8/gVutDojBIFeRlqAcuEVT0cKsb+zJNEsuEB7O7/cuvTQasnM9AW
# cIQfVjnzrvwiCZ85EE8LUkqRhoS3Y50OHgaY7T/lwd6UArb+BOVAkg2oOvol/DJg
# ddJ35XTxfUlQ+8Hggt8l2Yv7roancJIFcbojBcxlRcGG0LIhp6GvReQGgMgYxQbV
# 1S3CrWqZzBt1R9xJgKf47CdxVRd/ndUlQ05oxYy2zRWVFjF7mcr4C34Mj3ocCVcc
# AvlKV9jEnstrniLvUxxVZE/rptb7IRE2lskKPIJgbaP5t2nGj/ULLi49xTcBZU8a
# tufk+EMF/cWuiC7POGT75qaL6vdCvHlshtjdNXOCIUjsarfNZzGCBTwwggU4AgEB
# MHEwWjETMBEGCgmSJomT8ixkARkWA29yZzEbMBkGCgmSJomT8ixkARkWC2Nhc2Nh
# ZGV0ZWNoMRUwEwYKCZImiZPyLGQBGRYFaW50cmExDzANBgNVBAMTBkNUQS1DQQIT
# XQAAAkSPdub9u4IuqwADAAACRDAJBgUrDgMCGgUAoHgwGAYKKwYBBAGCNwIBDDEK
# MAigAoAAoQKAADAZBgkqhkiG9w0BCQMxDAYKKwYBBAGCNwIBBDAcBgorBgEEAYI3
# AgELMQ4wDAYKKwYBBAGCNwIBFTAjBgkqhkiG9w0BCQQxFgQUCk9q4suTbffdjATd
# RGxf6JYtleswDQYJKoZIhvcNAQEBBQAEggEA2uc0CDe6b/Yha6qXkl7skp7oFy78
# VqSEoEYDVCDbgEYUot2ple/w7fvsmOMnKHnqpFnUDR/Z4bR+9vBg2T7yu95RzRjI
# HI18AecqJwQMnsucbzDu+krgLQ8q7GP8Y61r3MMPlbhKFwhCNSCY90G2K53ktWkU
# k5cXGoSLsHdtEfCuSdGz5cNuNzMwW+Ysosmt1XdUdslbVBSKM88To0wEhGaN7qhY
# +gGpGmanc6dKEBf95dIz+3qJEU2xtUOGI84en5US28lsrEjuJ05I1ig0c3nFzBnI
# XrzinKsv6Syg+buoJHFvAkTU7lSXdr0u790/qRHidNkLb4NVyekUdJ+X7KGCAyYw
# ggMiBgkqhkiG9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYD
# VQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBH
# NCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAqA7xhLjfEF
# gtHEdqeVdGgwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcN
# AQcBMBwGCSqGSIb3DQEJBTEPFw0yNjA2MjYxOTMxMzlaMC8GCSqGSIb3DQEJBDEi
# BCBtx1n9VrZmgyLNYIMX8Vbfmcv0fsZwudQEl+eZAFXfqzANBgkqhkiG9w0BAQEF
# AASCAgAPIyhayQvYoDyGmWZK7P4yCFTDQ4NLXqL+576JeNLnWe7bm4+xV89Rl3eE
# iL8VdwkvX1JpdyaLQbETIBlslhXVCvjbJrK0OrcONEvMplDRaTXNyfHstzWaseNE
# UVvDOlEu/tWj9ySeDByEZy5vsoc4xriVocqMf48lcwxtbEQRLYdb3bDLHQaQQCSj
# G5b86bhS55GvR9ug9iAQiOBiXud86pvPVPtb/4OdGbPdC2ibV3CU5MStNeMVdGey
# FyG1bj/iVL5/pHXx7VWNJIs57bo2h30vexI/6GndfZZKgCUl9wsgqOgTcLiGTNFz
# AK/h/bSwUtWCj4lJdTj4DY57xNuq3QQztHSfhwRhWooyKLozyFhAQ/zU7jnV1qr0
# /Wph1iAIeqYiCauvBYJhZbIAUrlCK/1n0mU/Irc8azGfgpWbyILfcSkIzalYImQg
# gNe4N5AHPSJWqZfbenT5SGMLGQzGPVqJuC96GtOxdubT1vSmccyJuz3/h6NhNc6I
# zd88PT9f1LP/7ZUraAlqTkGdDrX1MZ734mk4dTDNhoxz9fxFiaoIm83B/BURGKft
# P+4B0f6Y/J7frvHW43ggkiaT3TE2UtLMN+l3tjDZ8kqssPn/3R8pSLlxnNBDWBGj
# /p3L9KL6iyar3OkZ0oDqN5Vm/amcoirsUNg5RTOKHSKA8m6Hxw==
# SIG # End signature block
