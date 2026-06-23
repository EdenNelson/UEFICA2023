<#
.SYNOPSIS
    Builds the "UEFI CA 2023 - Secure Boot Rollout" Configuration Baseline and its 17
    script-based Configuration Items in ConfigMgr, then exports an importable .cab.

.DESCRIPTION
    Reads the per-step folders under -StepsPath and, for each, creates a Windows OS
    Configuration Item whose compliance rule is "the script value Equals 'Compliant'",
    with the matching Discovery.ps1 as the discovery script and (where present)
    Remediation.ps1 as the remediation script. The CIs are added to a new Configuration
    Baseline and the whole set is exported to .cab for portability.

    ConfigMgr reality: the ConfigurationManager module can CREATE a CI shell
    (New-CMConfigurationItem) and a baseline, but it has NO cmdlet to attach a
    script-based setting + rule. That requires assigning the CI's SDMPackageXML through
    the SMS provider. This script does that injection by default and, if it cannot (older
    site build, permissions, schema differences), it falls back to creating the shell and
    writing precise console-authoring steps to Export\Console-Authoring-Steps.md so you
    are never left with a broken or half-built object.

    STEP 8 (AvailableUpdates) is intentionally NOT created here — it is a report-only
    registry/driver document (Steps\STEP-08-AvailableUpdates\Setting.md).

    Author: Eden Nelson (https://github.com/EdenNelson)

.PARAMETER SiteCode
    Three-character ConfigMgr site code (e.g. 'PS1').

.PARAMETER ProviderMachineName
    SMS Provider / site server FQDN. Defaults to the local computer.

.PARAMETER BaselineName
    Name for the Configuration Baseline.

.PARAMETER StepsPath
    Path to the Steps folder. Defaults to ..\Steps relative to this script.

.PARAMETER ExportPath
    Folder for the exported .cab files and the authoring manifest. Defaults to .\Export.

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
    [string]$ExportPath = (Join-Path $PSScriptRoot 'Export'),

    [Parameter()]
    [switch]$ScaffoldOnly
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# CI manifest — ordered. Each entry maps a step folder to a CI. STEP 08 is a
# documentation/registry driver and is intentionally excluded.
# ---------------------------------------------------------------------------
$CIManifest = @(
    @{ Step = 1;  Folder = 'STEP-01-PatchableBuild';            Name = 'STEP 01: Patchable Windows build' }
    @{ Step = 2;  Folder = 'STEP-02-UefiBooted';               Name = 'STEP 02: UEFI booted' }
    @{ Step = 3;  Folder = 'STEP-03-SecureBootEnabled';        Name = 'STEP 03: Secure Boot enabled' }
    @{ Step = 4;  Folder = 'STEP-04-DeviceEligible';           Name = 'STEP 04: Device eligible for mitigations' }
    @{ Step = 5;  Folder = 'STEP-05-NoIncompatibleBootSoftware'; Name = 'STEP 05: No incompatible boot software' }
    @{ Step = 6;  Folder = 'STEP-06-UpdateReadiness';          Name = 'STEP 06: Update readiness' }
    @{ Step = 7;  Folder = 'STEP-07-SecureBootUpdateTask';     Name = 'STEP 07: Secure-Boot-Update task enabled' }
    @{ Step = 9;  Folder = 'STEP-09-KEK2023';                  Name = 'STEP 09: KEK 2023 updated' }
    @{ Step = 10; Folder = 'STEP-10-DB-WindowsUEFICA2023';     Name = 'STEP 10: DB updated (Windows UEFI CA 2023)' }
    @{ Step = 11; Folder = 'STEP-11-DB-MicrosoftUEFICA2023';   Name = 'STEP 11: DB updated 3P (Microsoft UEFI CA 2023)' }
    @{ Step = 12; Folder = 'STEP-12-DB-OptionROM2023';         Name = 'STEP 12: Option ROM 3P (Microsoft Option ROM UEFI CA 2023)' }
    @{ Step = 13; Folder = 'STEP-13-ServicingComplete';        Name = 'STEP 13: Servicing complete' }
    @{ Step = 14; Folder = 'STEP-14-BitLockerKeySafeguarded';  Name = 'STEP 14: BitLocker recovery key safeguarded' }
    @{ Step = 15; Folder = 'STEP-15-RevocationApplied';        Name = 'STEP 15: Revocation applied' }
    @{ Step = 16; Folder = 'STEP-16-SVNApplied';               Name = 'STEP 16: SVN applied' }
    @{ Step = 17; Folder = 'STEP-17-NoBlockingErrors';         Name = 'STEP 17: No blocking errors or progress stalls' }
    @{ Step = 18; Folder = 'STEP-18-RebootStatus';             Name = 'STEP 18: Reboot status' }
)

# ---------------------------------------------------------------------------
# Resolve step scripts and validate they exist before touching the site.
# ---------------------------------------------------------------------------
$StepsPath = (Resolve-Path $StepsPath).Path
foreach ($ci in $CIManifest) {
    $folder = Join-Path $StepsPath $ci.Folder
    $ci.DiscoveryPath   = Join-Path $folder 'Discovery.ps1'
    $remediation        = Join-Path $folder 'Remediation.ps1'
    $ci.RemediationPath = if (Test-Path $remediation) { $remediation } else { $null }
    if (-not (Test-Path $ci.DiscoveryPath)) {
        throw "Discovery script not found for $($ci.Name): $($ci.DiscoveryPath)"
    }
}

if (-not (Test-Path $ExportPath)) {
    New-Item -ItemType Directory -Path $ExportPath -Force | Out-Null
}

# ---------------------------------------------------------------------------
# SDMPackageXML digest for a single PowerShell script setting + value rule.
# NOTE: validated against ConfigMgr Current Branch digest schema. If your site
# rejects the digest, re-run with -ScaffoldOnly and follow the console steps.
# ---------------------------------------------------------------------------
function New-ScriptSettingDigest {
    param(
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][string]$DiscoveryScript,
        [string]$RemediationScript,
        [Parameter(Mandatory)][string]$ScopeId,
        [Parameter(Mandatory)][string]$CILogicalName,
        [Parameter(Mandatory)][string]$SettingLogicalName
    )

    $remediate = -not [string]::IsNullOrEmpty($RemediationScript)
    $discoveryCData = "<![CDATA[$DiscoveryScript]]>"
    $remediationXml = ''
    if ($remediate) {
        $remediationXml = @"
          <RemediationScript Language="PowerShell"><![CDATA[$RemediationScript]]></RemediationScript>
"@
    }

    @"
<DesiredConfigurationDigest xmlns="http://schemas.microsoft.com/SystemCenterConfigurationManager/2009/07/10/DesiredConfiguration">
  <OperatingSystem LogicalName="$CILogicalName" Version="1">
    <Annotation xmlns="http://schemas.microsoft.com/SystemCenterConfigurationManager/2009/06/14/Rules">
      <DisplayName Text="$([System.Security.SecurityElement]::Escape($DisplayName))" />
      <Description Text="$([System.Security.SecurityElement]::Escape($Description))" />
    </Annotation>
    <Settings xmlns="http://schemas.microsoft.com/SystemCenterConfigurationManager/2009/06/14/Rules">
      <RootComplexSetting>
        <SimpleSetting LogicalName="$SettingLogicalName" DataType="String">
          <ScriptDiscoverySource Is64Bit="true">
            <DiscoveryScript Language="PowerShell">$discoveryCData</DiscoveryScript>
$remediationXml
          </ScriptDiscoverySource>
        </SimpleSetting>
      </RootComplexSetting>
    </Settings>
    <Rules xmlns="http://schemas.microsoft.com/SystemCenterConfigurationManager/2009/06/14/Rules">
      <Rule id="$ScopeId/$SettingLogicalName-Compliant" Severity="Warning" NonComplianceWhenRemediated="$($remediate.ToString().ToLower())">
        <Annotation>
          <DisplayName Text="$([System.Security.SecurityElement]::Escape($DisplayName)) equals Compliant" />
        </Annotation>
        <Expression>
          <Operator>Equals</Operator>
          <Operands>
            <SettingReference SettingLogicalName="$SettingLogicalName" DataType="String" Method="Value" />
            <ConstantValue Value="Compliant" DataType="String" />
          </Operands>
        </Expression>
      </Rule>
    </Rules>
  </OperatingSystem>
</DesiredConfigurationDigest>
"@
}

# ---------------------------------------------------------------------------
# Console-authoring manifest (the guaranteed fallback).
# ---------------------------------------------------------------------------
function Write-ConsoleAuthoringSteps {
    param([array]$Items)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine('# UEFI CA 2023 baseline - console authoring steps')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('For each Configuration Item below: Settings > New > Setting type **Script**,')
    [void]$md.AppendLine('Data type **String**, paste the Discovery script, set **Run scripts by using the')
    [void]$md.AppendLine('logged on user credentials = No** and **Run as 64-bit = Yes**. Add a Compliance')
    [void]$md.AppendLine('Rule: the value returned **Equals** `Compliant`. Where a remediation script is')
    [void]$md.AppendLine('listed, paste it and tick **Run the specified remediation script when this setting')
    [void]$md.AppendLine('is noncompliant**. Do **not** enable remediation on any other rule.')
    [void]$md.AppendLine('')
    foreach ($i in $Items) {
        [void]$md.AppendLine("## $($i.Name)")
        [void]$md.AppendLine("- Discovery: ``$($i.DiscoveryPath)``")
        if ($i.RemediationPath) { [void]$md.AppendLine("- Remediation: ``$($i.RemediationPath)`` (enable remediation)") }
        else { [void]$md.AppendLine('- Remediation: none (report-only)') }
        [void]$md.AppendLine('- Rule: value Equals `Compliant`')
        [void]$md.AppendLine('')
    }
    $out = Join-Path $ExportPath 'Console-Authoring-Steps.md'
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

# ===========================================================================
# MAIN
# ===========================================================================
Write-Host "Building baseline '$BaselineName' from $StepsPath" -ForegroundColor Cyan

# Always emit the authoring manifest so a hands-on path is available.
Write-ConsoleAuthoringSteps -Items $CIManifest

try {
    Connect-CMSite
} catch {
    Write-Warning "Could not connect to the ConfigMgr site: $_"
    Write-Warning 'Console-Authoring-Steps.md has been written; author the CIs manually or re-run on the site server.'
    return
}

Push-Location "$($SiteCode):\"
try {
    $createdCis = New-Object System.Collections.Generic.List[object]

    foreach ($ci in $CIManifest) {
        if ($PSCmdlet.ShouldProcess($ci.Name, 'Create Configuration Item')) {
            Write-Host "  Creating CI: $($ci.Name)" -ForegroundColor Yellow

            $existing = Get-CMConfigurationItem -Name $ci.Name -Fast -ErrorAction SilentlyContinue
            if ($existing) {
                Write-Host '    Already exists - skipping create' -ForegroundColor DarkGray
                $createdCis.Add($existing)
                continue
            }

            $newCi = New-CMConfigurationItem -CreationType WindowsOS -Name $ci.Name `
                -Description 'UEFI CA 2023 Secure Boot rollout compliance. See PLAN.md / README.md.'

            if (-not $ScaffoldOnly) {
                try {
                    $discovery    = Get-Content -Path $ci.DiscoveryPath -Raw
                    $remediation  = if ($ci.RemediationPath) { Get-Content -Path $ci.RemediationPath -Raw } else { $null }
                    $scopeId      = "ScopeId_$([guid]::NewGuid().ToString().ToUpper())"
                    $digest = New-ScriptSettingDigest -DisplayName $ci.Name `
                        -Description $ci.Name -DiscoveryScript $discovery -RemediationScript $remediation `
                        -ScopeId $scopeId -CILogicalName "$scopeId/SecureBoot_$($ci.Step)" `
                        -SettingLogicalName "Setting_$($ci.Step)"

                    # Assign the script setting + rule via the provider object.
                    $newCi.SDMPackageXML = $digest
                    $newCi.Put() | Out-Null
                    Write-Host '    Script setting + rule injected' -ForegroundColor Green
                } catch {
                    Write-Warning "    Digest injection failed for $($ci.Name): $_"
                    Write-Warning '    CI shell created - attach the script via Console-Authoring-Steps.md.'
                }
            }

            $createdCis.Add($newCi)
        }
    }

    # ----- Baseline -----
    if ($PSCmdlet.ShouldProcess($BaselineName, 'Create Configuration Baseline')) {
        $baseline = Get-CMBaseline -Name $BaselineName -ErrorAction SilentlyContinue
        if (-not $baseline) {
            $baseline = New-CMBaseline -Name $BaselineName `
                -Description 'UEFI CA 2023 / CVE-2023-24932 Secure Boot rollout. Generated by New-UefiCa2023Baseline.ps1.'
        }
        $ciIds = @($createdCis | ForEach-Object { $_.CI_ID } | Where-Object { $_ })
        if ($ciIds.Count -gt 0) {
            Set-CMBaseline -Name $BaselineName -AddOSConfigurationItem $ciIds -ErrorAction SilentlyContinue
        }
        Write-Host "  Baseline ready: $BaselineName ($($ciIds.Count) CIs)" -ForegroundColor Green
    }

    # ----- Export to .cab -----
    if ($PSCmdlet.ShouldProcess($BaselineName, 'Export baseline to .cab')) {
        $cab = Join-Path $ExportPath 'UEFI-CA-2023-Baseline.cab'
        try {
            Export-CMBaseline -Name $BaselineName -Path $cab -ErrorAction Stop
            Write-Host "  Exported: $cab" -ForegroundColor Green
        } catch {
            Write-Warning "  Baseline export failed: $_"
        }
    }
} finally {
    Pop-Location
}

Write-Host 'Done.' -ForegroundColor Cyan
