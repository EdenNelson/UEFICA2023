<#
.SYNOPSIS
    Authoring reference for the UEFI CA 2023 ConfigMgr Configuration Items.

.DESCRIPTION
    This module is an AUTHORING REFERENCE ONLY. ConfigMgr stores each discovery /
    remediation script inside the Configuration Item and runs it standalone on the
    endpoint, so the CI scripts CANNOT dot-source this module at runtime. The helper
    functions below are the canonical implementations that get INLINED into each
    Steps\STEP-NN-*\Discovery.ps1 / Remediation.ps1.

    Keep this file and the inlined copies in sync.

    Author: Eden Nelson (https://github.com/EdenNelson)

    Registry paths per https://aka.ms/securebootplaybook and KB5025885:
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\DeviceAttributes
#>

# ---------------------------------------------------------------------------
# Compliance output convention
# ---------------------------------------------------------------------------
# Every Discovery.ps1 writes EXACTLY ONE line to stdout and the CI rule is
# "value Equals 'Compliant'". Non-compliant states return a short descriptive
# token so the reason shows up as the setting's Current Value in the report.
$script:COMPLIANT = 'Compliant'

function Write-ComplianceResult {
    <#
        Emits the single compliance line and nothing else. Always the LAST thing a
        discovery script does. Guarantees a single trimmed line with no stray output.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )
    # Collapse any accidental newlines/whitespace into a single clean token.
    $clean = ($Value -replace '\s+', ' ').Trim()
    if ([string]::IsNullOrWhiteSpace($clean)) { $clean = 'Unknown' }
    Write-Output $clean
}

# ---------------------------------------------------------------------------
# 64-bit re-launch guard
# ---------------------------------------------------------------------------
function Test-Need64BitRelaunch {
    <#
        True when running as a 32-bit process on a 64-bit OS. The SecureBoot cmdlets
        (Get-SecureBootUEFI / Confirm-SecureBootUEFI) require the native 64-bit host.
    #>
    return (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem)
}

function Invoke-In64Bit {
    <#
        Re-runs a scriptblock in native 64-bit PowerShell via the sysnative redirector
        and relays its single line of stdout. Used by cert-reading steps (9-12, 15).

        Pattern to inline at the TOP of those discovery scripts:

            $logic = { ...detection that ends with Write-Output of a single token... }
            if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
                $sn = "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe"
                if (Test-Path $sn) {
                    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($logic.ToString()))
                    & $sn -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc
                    exit $LASTEXITCODE
                }
            }
            & $logic
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [scriptblock]$ScriptBlock
    )
    if (Test-Need64BitRelaunch) {
        $sysnative = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path $sysnative) {
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ScriptBlock.ToString()))
            & $sysnative -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded
            return
        }
    }
    & $ScriptBlock
}

# ---------------------------------------------------------------------------
# Registry helpers
# ---------------------------------------------------------------------------
function Get-RegValue {
    <#
        Reads a single registry value, returning $null if the key/value is absent.
        HKLM\SYSTEM is NOT WOW64-redirected, so these reads are safe from a 32-bit host.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    try {
        return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

$script:SB_ROOT       = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
$script:SB_STATE      = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
$script:SB_SERVICING  = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
$script:SB_DEVICEATTR = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\DeviceAttributes'

# AvailableUpdates bitmask groups (KB5025885 / MS "Secure Boot troubleshooting guide" worked
# progression 0x5944 -> 0x5904 -> 0x5104 -> 0x4104 -> 0x4100 -> 0x4000). The Secure-Boot-Update
# task clears each operation's bit as it applies it; 0x4000 is a NON-clearing "completed"
# sentinel (never outstanding work). The cert/KEK adds apply in-place with no reboot; only the
# boot-manager (0x100) and the revoke/SVN stage finalize on a restart.
$script:SB_AU_DONE_SENTINEL = 0x4000   # "completed" modifier; never counts as pending work
$script:SB_AU_CERT_BITS     = 0x1844   # KEK 0x4 | WinUEFICA2023 0x40 | OptionROM 0x800 | MSUEFICA2023 0x1000
$script:SB_AU_BOOTMGR_BIT   = 0x100    # 2023-signed boot manager -> ESP (finalizes only on reboot)

# ---------------------------------------------------------------------------
# Shared state probes (used by the self-handled Not-Applicable convention)
# ---------------------------------------------------------------------------
function Test-SecureBootEnabledByRegistry {
    <#
        Reads UEFISecureBootEnabled (1 = on) without the 64-bit-only cmdlet, so it is
        safe from any host. Returns $true / $false / $null (not present / legacy BIOS).
    #>
    $v = Get-RegValue -Path $script:SB_STATE -Name 'UEFISecureBootEnabled'
    if ($null -eq $v) { return $null }
    return [bool]$v
}

function Get-FirmwareType {
    <#
        Returns 'UEFI', 'BIOS', or 'Unknown' via the kernel32 GetFirmwareType API.
        Works from a 32-bit host. FirmwareType enum: 1 = BIOS, 2 = UEFI.
    #>
    try {
        if (-not ('UefiCa2023.Firmware' -as [type])) {
            Add-Type -Namespace 'UefiCa2023' -Name 'Firmware' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetFirmwareType(ref uint FirmwareType);
public static uint Type() { uint t = 0; GetFirmwareType(ref t); return t; }
'@ -ErrorAction Stop
        }
        switch ([UefiCa2023.Firmware]::Type()) {
            1 { return 'BIOS' }
            2 { return 'UEFI' }
            default { return 'Unknown' }
        }
    } catch {
        return 'Unknown'
    }
}

function Get-UefiVariableText {
    <#
        Returns the ASCII text of a UEFI Secure Boot variable ('db','kek','dbx') so the
        caller can match certificate friendly names. REQUIRES the 64-bit host and admin.
        Returns $null when unavailable (legacy BIOS, access denied, 32-bit host).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('db', 'kek', 'dbx')][string]$Variable
    )
    try {
        $bytes = (Get-SecureBootUEFI $Variable -ErrorAction Stop).bytes
        return [System.Text.Encoding]::ASCII.GetString($bytes)
    } catch {
        return $null
    }
}

function Test-EventPresent {
    <#
        Returns $true if at least one matching event exists in the System log.
        Used for the KB5025885 success/diagnostic events.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int[]]$Id,
        [int]$MaxEvents = 50
    )
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $Id } -MaxEvents $MaxEvents -ErrorAction Stop)
        return ($events.Count -gt 0)
    } catch {
        return $false
    }
}

# ---------------------------------------------------------------------------
# Servicing-stage reboot readiness (canonical; inlined into STEP-18 and the
# reboot-variant CoordinatedReboot CI)
# ---------------------------------------------------------------------------
function Test-SecureBootServicingStarted {
    <#
        True when the UEFI CA 2023 rollout has begun on this device (the servicing
        status value exists). Precondition for the finalize-reboot probe: nothing is
        staged to finalize until the rollout has started.
    #>
    return -not [string]::IsNullOrWhiteSpace([string](Get-RegValue -Path $script:SB_SERVICING -Name 'UEFICA2023Status'))
}

function Test-SecureBootRebootEventFresh {
    <#
        True when the Secure-Boot-Update task has logged a reboot-required event
        (1800 "a reboot is required before installing the Secure Boot update" /
        1801 "certificates updated but not yet applied to firmware") AFTER the last
        boot. This is the AUTHORITATIVE "the task has done its pass and is waiting on
        a restart" signal - a historical event already satisfied by a restart does
        NOT count (the STEP-18 freshness guard).
    #>
    $lastBoot = $null
    try { $lastBoot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { $null = $_ }
    $ev = $null
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(1800, 1801) } -MaxEvents 50 -ErrorAction Stop) |
            Sort-Object TimeCreated -Descending | Select-Object -First 1
    } catch { $null = $_ }
    return [bool]($ev -and ($null -eq $lastBoot -or $ev.TimeCreated -gt $lastBoot))
}

function Test-SecureBootBootManagerStaged {
    <#
        True when AvailableUpdates shows the Secure-Boot-Update task has applied the
        cert/KEK additions IN-PLACE (those bits cleared) and STAGED the 2023-signed
        boot manager, which only finalizes on a restart (the classic
        AvailableUpdates = 0x4100). TASK-COMPLETION-GATED: a freshly seeded 0x5944
        still has the cert bits set, so this stays FALSE until the task has done its
        pass - it never asks for a reboot prematurely. Catches the finalize case
        where the 1800 event has aged out of the System log.
    #>
    $au = Get-RegValue -Path $script:SB_ROOT -Name 'AvailableUpdates'
    if ($null -eq $au) { return $false }
    $au = [int]$au
    return ((($au -band $script:SB_AU_CERT_BITS) -eq 0) -and (($au -band $script:SB_AU_BOOTMGR_BIT) -ne 0))
}

function Test-SecureBootFinalizeRebootPending {
    <#
        Canonical predicate: a Secure Boot servicing reboot is pending to FINALIZE a
        stage the Secure-Boot-Update task has ALREADY processed. TRUE only when the
        rollout has started AND (the task logged a fresh reboot-required event OR the
        boot manager is staged after the certs applied). NEVER true before the task
        has done its pass, so it honors "don't request a reboot until the Microsoft
        task is done." Build-agnostic (registry + event log only; no Get-SecureBootSVN),
        read-only, safe from a 32-bit host.
    #>
    if (-not (Test-SecureBootServicingStarted)) { return $false }
    return ((Test-SecureBootRebootEventFresh) -or (Test-SecureBootBootManagerStaged))
}

# ---------------------------------------------------------------------------
# Prerequisite gate (canonical source for the remediation drivers)
# ---------------------------------------------------------------------------
function Get-RolloutGateBlock {
    <#
        FAIL-CLOSED prerequisite gate for the remediation drivers. Returns '' when the
        device is safe to advance, else a short blocking reason ("STEPn: ...").

        Entry-safety chain {1-7,14} is always checked - the gate for STEP-08 enrollment
        (WinCsFlags /apply) and STEP-17 (clear HighConfidenceOptOut). With -ThroughRevocation
        it ALSO requires the certs to be present {9-13} - the gate for STEP-15's irreversible
        0x280 revocation write (revocation must follow verified enrollment).

        This is the CANONICAL logic; the CI Remediation.ps1 scripts inline a self-contained
        copy (they cannot import this module at runtime). Keep them in sync. -ThroughRevocation
        reads UEFI variables, so callers must run in the native 64-bit host.
    #>
    [CmdletBinding()]
    param([switch]$ThroughRevocation)

    if ($true -ne (Test-SecureBootEnabledByRegistry)) { return 'STEP3: Secure Boot not enabled' }
    if ((Get-FirmwareType) -ne 'UEFI') { return 'STEP2: not UEFI-booted' }

    $floor = @{ '19045' = 6093; '22621' = 5624; '22631' = 5624; '26100' = 4652; '26200' = 0 }
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [string](Get-RegValue -Path $cv -Name 'CurrentBuildNumber'); $ubr = [int](Get-RegValue -Path $cv -Name 'UBR')
    if (-not $floor.ContainsKey($build)) { return "STEP1: unsupported/unknown build $build" }
    if ($ubr -lt $floor[$build]) { return "STEP1: $build.$ubr below patch floor" }

    if ("$env:PROCESSOR_ARCHITECTURE" -match 'ARM') {
        if ([int](Get-RegValue -Path $script:SB_ROOT -Name 'SkipDeviceCheck') -ne 1) { return 'STEP4: Arm64 firmware issue' }
    } elseif (-not [Environment]::Is64BitOperatingSystem) { return 'STEP4: 32-bit OS unsupported' }
    # (STEP 5 incompatible-software list, STEP 6 readiness, STEP 7 task, STEP 14 BitLocker recovery
    #  key, STEP 20 current key escrowed to the CM recovery service / MBAM (CCM\BLM\Escrowed ledger),
    #  and -ThroughRevocation cert checks 9-13 are inlined in the CI scripts; see those for the
    #  authoritative product list, ESP threshold, and cert friendly names.)
    if ($ThroughRevocation) {
        $kek = Get-UefiVariableText -Variable 'kek'
        if ($null -eq $kek -or $kek -notmatch 'Microsoft Corporation KEK 2K CA 2023') { return 'STEP9: KEK 2023 not present' }
        $db = Get-UefiVariableText -Variable 'db'
        if ($null -eq $db -or $db -notmatch 'Windows UEFI CA 2023') { return 'STEP10: Windows UEFI CA 2023 not in DB' }
        if ($db -match 'Microsoft Corporation UEFI CA 2011') {
            if ($db -notmatch 'Microsoft UEFI CA 2023') { return 'STEP11: Microsoft UEFI CA 2023 not in DB' }
            if ($db -notmatch 'Microsoft Option ROM UEFI CA 2023') { return 'STEP12: Option ROM 2023 not in DB' }
        }
        if ([string](Get-RegValue -Path $script:SB_SERVICING -Name 'UEFICA2023Status') -ne 'Updated') { return 'STEP13: stage 1 (0x5944) not complete' }
    }
    return ''
}

Export-ModuleMember -Function Write-ComplianceResult, Test-Need64BitRelaunch, Invoke-In64Bit,
    Get-RegValue, Test-SecureBootEnabledByRegistry, Get-FirmwareType, Get-UefiVariableText, Test-EventPresent,
    Test-SecureBootServicingStarted, Test-SecureBootRebootEventFresh, Test-SecureBootBootManagerStaged,
    Test-SecureBootFinalizeRebootPending, Get-RolloutGateBlock

# SIG # Begin signature block
# MIIfQQYJKoZIhvcNAQcCoIIfMjCCHy4CAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUkZBmBNBXZvCBWCNpPGGiWMuC
# JTGgghlvMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# AgELMQ4wDAYKKwYBBAGCNwIBFTAjBgkqhkiG9w0BCQQxFgQU86PE4NCCzYW8TqPS
# CKVvnhUYhaEwDQYJKoZIhvcNAQEBBQAEggEA0mOsSe8t8DmCI/oNf3i6s/qfUR5j
# gXiKZV35812gKJ+t8TtJXW1Jbp6mqKu1qrlt1a+rw70NPB3ZToT9PfjR7pGL6cfd
# KcHDY+ol/j6Rj2OQqPUbVNpkHZLx0SFaW66byTd+8CgieXUlBc5GMMBXXa3nUVl/
# jJ5WtTKbPNAK3TbCzGOHXojvqsMy/FKTzdvNcPFCft+Vx6eN2aHAaunkqwzerjM8
# YBNxHP/RgaAncWEeinfByptKzWP4gRrcvDEr0/zA0Hl0cmVr6nyKrO0f5uqF++tX
# myP3R+BDr1vqDtFp/vkYbrxRFGyvBbfVaPBym8ZPgmLulZophcN756FinaGCAyYw
# ggMiBgkqhkiG9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYD
# VQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBH
# NCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAqA7xhLjfEF
# gtHEdqeVdGgwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcN
# AQcBMBwGCSqGSIb3DQEJBTEPFw0yNjA2MzAxNjA0MjZaMC8GCSqGSIb3DQEJBDEi
# BCCDV2pKpXzCfxI2FJEx9wZRe9igiOoCjzEWyGZIAdP/XzANBgkqhkiG9w0BAQEF
# AASCAgDETR3USumKpIGXjQ2ybUTDvHCbTnhPyq7QdZKhCXsTrpmnERFOjjHxPU22
# Z4MFwyXFkX46oERLtrfLl6M+CyBZt0t0KB8r2BZkKajOjpMtPBYcYF5L70qz9dfJ
# Y6MA5pA07WT+yavFh/PhYnO6DijEttXrw1ANt4ggqZU2EFEzOkqrzjsPNVWX0Sc7
# q3+dTuNbuFaEj9cRMQzQxYsUoVXN59FLNdy2HTjSuJUhwymD3g5x/cZ71aMbczr3
# FV4Ws2AjZrBabjGNcbIXd3iWe23Nr1Nr6cbHuubPs85cAo1zmRLD1Q1KeNHXt+R6
# nIVQV+rJM0YWPhIu9JJ50/LNjXm5eZSK2x6R+hjjBzEjvlZGURM9xhfdmUZAkTD1
# Av9jpR2oO/U69Bs6RX8OiSRXckDOpMI/O4jPGDwztGsH0mnlpJvHP/QK4KDpp6ot
# 273RQu7garEFmNDn8DRG9vneQjvt2wQ0M0/JG9hz1fsRqDIz2LLJ5wdfnTOXJQFo
# 5et39f51Ec3TbwMvNEelNOD77FZWCukPgKklD+CujHe2+jS83Ltvx+PzJMYnAlCQ
# lJbn5L5N3M1RtVdyYVkUzNcQcRFn6PlOVaQJiVFR3biB+CPN1WuDFvTrstqYH4Xr
# j6ElOV67/yogyoAGgVp47XTSR+/mjKrbTXgrIPSmN8PE+/J4gA==
# SIG # End signature block
