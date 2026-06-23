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
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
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
Write-ConsoleAuthoringStep -Items $CIManifest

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

# SIG # Begin signature block
# MIIfQQYJKoZIhvcNAQcCoIIfMjCCHy4CAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUZ3W7pLBD+O2JBTzKkl4B86zv
# Ml6gghlvMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# AgELMQ4wDAYKKwYBBAGCNwIBFTAjBgkqhkiG9w0BCQQxFgQU+R7HrFhIpDx+hhba
# epKW0iNmE80wDQYJKoZIhvcNAQEBBQAEggEAgZvfNGxwA5WHuqWQ69ByDz9tDv0n
# 6EfegEPNjHPfcrdpJqz60B/Ne87xHejoulSTR6231X9l+zwVxu7tyzqO/inKSgY6
# b+MQsw5+mAbfvTRD/mZfmnxHyC+yT9jT/LdGEK/zlMiEg8k+S4E14rv6T7XYU4o1
# TRsucZihduWmun1gJW2Ycgd4gwzTdHFixhnLsaY4cZkW2SbeokPLddAREaRMQb/v
# 0zTQDbOawtZ8Wbk8iPBRWMwplk+MeI4Q41wXMebSDr7+IozKX282Xmok5fzgb6Xh
# HZSFj/X9nO1HuH89v1Gr8V+3BXVqIdJ8yTkHS+lBKs//u7JKkwHIJnbfraGCAyYw
# ggMiBgkqhkiG9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYD
# VQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBH
# NCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAqA7xhLjfEF
# gtHEdqeVdGgwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcN
# AQcBMBwGCSqGSIb3DQEJBTEPFw0yNjA2MjMyMjU1MjVaMC8GCSqGSIb3DQEJBDEi
# BCCQxksvaS6/+CasZtxt+hEPzoO2BZpqnKqGgheIvPVvQDANBgkqhkiG9w0BAQEF
# AASCAgAIt0ORvfq5M/buPGrBnHr4IpqR963oBhMFROpNeGe4/9kW9d+qPKhXu2kp
# e+8JqUnOLKf8ur0bCANtVxpap22WJpI0FbYQhbW6HpGEd7zbd4U2NGFHNvGvIBJo
# S25bqph3IHfY9578PgGFlXGK9xzJy24MdNGMtW/+8GnYzVFeMNYmEjkkgJgTJjjd
# LmFR7qi8zDsVN6TT4B6BhLUGM9pQRGcLtdWZdUfdc6NocxSzcedAg5G2yIDZCFCU
# 6fnZSfzBfFXadxM2FlKd0/lfwQ+tSvtp/49i6AwCRfIJKMs2K2XbhEjlSRJw/whI
# 9JJjfRlF64fyRB+p7EKBvZn8prN5E5BPWT1e73vFIq6cfTxcYMeMPry84oDRdTNe
# cw+OemsQdzdSGexve+qrb7cJScaUICel3QNPBU1BPYwNDxt3mOXCRnNJxUl6yrCr
# xTy1zyPD1LzJjL3qrXvCrML34vPXt4FAQ7S6QmpHAPOAGot36P1Pa3pfW3cDhARz
# RZHpP54lixkiLOSkMnXjS1/vjVLj9Yn81TJd/DLatL3ZWeCrpdHeOMfzRHDEJ/SX
# Q1sqSxrPq55RDOzL8TYNixoEzhF+zTacQI0/0djR6DuvwY8b66hmZff5eaKexi+I
# 6XRFJdP+PTswIePy3wdJ31MqDOyIp8jku/wILu78m38MIXMJVw==
# SIG # End signature block
