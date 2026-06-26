<#
.SYNOPSIS
    STEP 8: Cert-update driver - remediation (enroll via WinCsFlags /apply, no reboot).

.DESCRIPTION
    Drives the Secure Boot CA 2023 rollout by running:
        WinCsFlags.exe /apply --key F33E0C8E002
    ...but ONLY when the full entry-safety chain is verified compliant against LIVE device
    state. FAIL-CLOSED: any prerequisite that cannot be positively confirmed BLOCKS
    enrollment. Enrolling commits the device to Microsoft's managed progression, which
    eventually applies the IRREVERSIBLE DBX revocation - so this gate is the safety boundary.

    Gate (all must pass): STEP 1 patchable build, 2 UEFI, 3 Secure Boot on, 4 eligible,
    5 no incompatible boot software, 6 readiness, 7 servicing task enabled, 14 BitLocker
    recovery key present. STEPs 9-16 are OUTCOMES of this driver, not gate inputs (Microsoft's
    interlock applies the stages in order once enrolled).

    NEVER reboots (the reboot to apply is surfaced by STEP 18). Idempotent: re-running when
    already enrolled, when WinCsFlags is absent, or when the gate blocks is a safe no-op.
    Self-contained and 32-bit safe (the gate uses no Get-SecureBootUEFI). Runs as SYSTEM.

    Emits ONE line; exit 0 = handled (applied / already enrolled / no-op / gate-blocked),
    exit 1 = WinCsFlags returned a real error.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$WinCsKey = 'F33E0C8E002'
$sbRoot   = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Test-ProductInstalled {
    param([string]$NamePattern)
    foreach ($p in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        try {
            if (Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like $NamePattern }) { return $true }
        } catch { $null = $_ }
    }
    return $false
}

# ---- Entry-safety gate. Returns '' when ready to enroll, else the blocking reason. -------
# Fail-closed: every branch that cannot positively confirm compliance returns a block string.
function Get-GateBlock {

    # STEP 3: Secure Boot must be ON (if off / absent, the rollout is N/A - do not enroll).
    $sb = Get-RegValue -Path "$sbRoot\State" -Name 'UEFISecureBootEnabled'
    if ($null -eq $sb -or [int]$sb -ne 1) { return 'STEP3: Secure Boot not enabled' }

    # STEP 2: native UEFI firmware (kernel32 GetFirmwareType; 2 = UEFI).
    try {
        if (-not ('UefiCa2023.FwGate' -as [type])) {
            Add-Type -Namespace 'UefiCa2023' -Name 'FwGate' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetFirmwareType(ref uint FirmwareType);
public static uint Type() { uint t = 0; GetFirmwareType(ref t); return t; }
'@ -ErrorAction Stop
        }
        if ([UefiCa2023.FwGate]::Type() -ne 2) { return 'STEP2: not UEFI-booted' }
    } catch { return 'STEP2: firmware type unverifiable' }

    # STEP 1: supported build at/above the July 8 2025 CU floor (KB5025885 servicing logic).
    $floor = @{ '19045' = 6093; '22621' = 5624; '22631' = 5624; '26100' = 4652; '26200' = 0 }
    $cv    = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [string](Get-RegValue -Path $cv -Name 'CurrentBuildNumber')
    $ubr   = [int](Get-RegValue -Path $cv -Name 'UBR')
    if (-not $floor.ContainsKey($build)) { return "STEP1: unsupported/unknown build $build" }
    if ($ubr -lt $floor[$build]) { return "STEP1: $build.$ubr below patch floor $build.$($floor[$build])" }

    # STEP 4: device eligibility (Arm64 firmware issue / 32-bit OS / VMware VM).
    $arch = "$env:PROCESSOR_ARCHITECTURE"
    if ($arch -match 'ARM') {
        if ([int](Get-RegValue -Path $sbRoot -Name 'SkipDeviceCheck') -ne 1) { return 'STEP4: Arm64 firmware issue (no SkipDeviceCheck)' }
    } elseif (-not [Environment]::Is64BitOperatingSystem) {
        return 'STEP4: 32-bit OS unsupported'
    } else {
        try {
            if ("$((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Manufacturer)" -match 'VMware') { return 'STEP4: VMware VM blocked' }
        } catch { return 'STEP4: manufacturer unverifiable' }
    }

    # STEP 5: no incompatible boot software (third-party FDE family).
    $fde = @(
        @{ Name = 'Symantec Endpoint Encryption';        Svc = 'EEDService'; Patterns = @('*Symantec Endpoint Encryption*') }
        @{ Name = 'McAfee/Trellix Drive Encryption';     Svc = $null;        Patterns = @('*McAfee Drive Encryption*', '*Trellix*Drive Encryption*') }
        @{ Name = 'Sophos SafeGuard';                     Svc = $null;        Patterns = @('*SafeGuard Enterprise*', '*Sophos SafeGuard*') }
        @{ Name = 'Dell Encryption / Data Protection';    Svc = $null;        Patterns = @('*Dell Encryption*', '*Dell Data Protection*') }
        @{ Name = 'Check Point Full Disk Encryption';     Svc = $null;        Patterns = @('*Check Point*Full Disk Encryption*', '*Check Point Endpoint Security*') }
        @{ Name = 'WinMagic SecureDoc';                   Svc = $null;        Patterns = @('*SecureDoc*') }
        @{ Name = 'ESET Full Disk Encryption';            Svc = $null;        Patterns = @('*ESET Full Disk Encryption*') }
        @{ Name = 'VeraCrypt/TrueCrypt system encryption';Svc = $null;        Patterns = @('*VeraCrypt*', '*TrueCrypt*') }
    )
    foreach ($prod in $fde) {
        $present = $false
        if ($prod.Svc) { try { if (Get-Service -Name $prod.Svc -ErrorAction Stop) { $present = $true } } catch { $null = $_ } }
        if (-not $present) { foreach ($pat in $prod.Patterns) { if (Test-ProductInstalled -NamePattern $pat) { $present = $true; break } } }
        if ($present) { return "STEP5: $($prod.Name) present" }
    }

    # STEP 6: readiness - no pre-existing pending reboot, ESP has headroom.
    $pendReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    try {
        $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop
        if ($sm.PendingFileRenameOperations) { $pendReboot = $true }
    } catch { $null = $_ }
    if ($pendReboot) { return 'STEP6: OS reboot pending (resolve before enrolling)' }

    try {
        $esp = Get-Partition -ErrorAction Stop | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' } | Select-Object -First 1
        if ($esp) {
            $vol = $esp | Get-Volume -ErrorAction Stop
            if ($null -ne $vol -and $null -ne $vol.SizeRemaining -and [math]::Round($vol.SizeRemaining / 1MB, 0) -lt 50) {
                return 'STEP6: ESP low on free space (< 50 MB)'
            }
        }
    } catch { $null = $_ }   # ESP unreadable -> do not block on it (STEP 6 discovery does not either)

    # STEP 7: Secure-Boot-Update servicing task present and enabled.
    try {
        $csv = schtasks.exe /Query /TN '\Microsoft\Windows\PI\Secure-Boot-Update' /FO CSV 2>&1
        if ($LASTEXITCODE -ne 0) { return 'STEP7: servicing task missing' }
        $status = "$(($csv | ConvertFrom-Csv).Status)"
        if ($status -ne 'Ready' -and $status -ne 'Running') { return "STEP7: servicing task not enabled ($status)" }
    } catch { return 'STEP7: servicing task query failed' }

    # STEP 14: if the OS drive is BitLocker-protected, a RecoveryPassword protector must exist.
    try {
        $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        if ($null -ne $vol -and "$($vol.ProtectionStatus)" -ne 'Off' -and "$($vol.VolumeStatus)" -ne 'FullyDecrypted') {
            if (@($vol.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -eq 'RecoveryPassword' }).Count -eq 0) {
                return 'STEP14: BitLocker on without a RecoveryPassword protector'
            }
        }
    } catch { $null = $_ }   # BitLocker absent -> no recovery risk -> not a block

    return ''   # entire entry-safety chain is green
}

# ---- Already enrolled? (durable signal: servicing has set its status) --------------------
$status = [string](Get-RegValue -Path "$sbRoot\Servicing" -Name 'UEFICA2023Status')
if (-not [string]::IsNullOrWhiteSpace($status)) {
    Write-Output "No action: cert update already initiated (UEFICA2023Status=$status)"
    exit 0
}

# ---- Gate ---------------------------------------------------------------------------------
$block = Get-GateBlock
if ($block) {
    Write-Output "Skipped: prerequisite not met - $block"
    exit 0
}

# ---- Microsoft requirement: WinCsFlags.exe must be present to enroll ----------------------
$winCs = $null
foreach ($p in @("$env:SystemRoot\System32\WinCsFlags.exe", "$env:SystemRoot\SysWOW64\WinCsFlags.exe")) {
    if (Test-Path $p) { $winCs = $p; break }
}
if (-not $winCs) {
    Write-Output 'Skipped: WinCsFlags.exe not present (cannot enroll on this build)'
    exit 0
}

# ---- Enroll: WinCsFlags /apply (no reboot; STEP 18 surfaces the restart) ------------------
$out = & $winCs /apply --key $WinCsKey 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Output ("Failed: WinCsFlags /apply $WinCsKey exit $LASTEXITCODE - $(($out -join ' ') -replace '\s+', ' ')".Trim())
    exit 1
}

Write-Output "Applied: WinCsFlags /apply $WinCsKey (reboot required to take effect)"
exit 0

# SIG # Begin signature block
# MIIfQQYJKoZIhvcNAQcCoIIfMjCCHy4CAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUsh6Xk2co3Tpns8ZBHBzNmvdt
# 7d6gghlvMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# AgELMQ4wDAYKKwYBBAGCNwIBFTAjBgkqhkiG9w0BCQQxFgQUFwjfW7gHGbWnzWIp
# Lo1gCycPXHAwDQYJKoZIhvcNAQEBBQAEggEAASRPIbs0daB9/TCMDJcdYikOikLD
# H7Y4LIfzLQi5hWEiMKeL8WRbBUnS5daF2hFaKEnC/oES7KivoqfCYIEPln+hhOIX
# rt/TJUirA4QmMpCGY1EG2ORZMuHGjrYsiSoV0nYQGpuxBbYy7XHMOqe7LFDIm0CO
# 64qm5IjA2Qvy4cqTeEy5Wn5ijvwoP+zyzhM05Ob1BfaWX7aDzaX8eGetSoqPa8+k
# uVPjDuWInN4SwcUPAGmVQ0cVJDofjVpVbUNcJl9kx6j9EoHjs6H2e4nwgSf70GP+
# P8v4HVlrlfC+0xrcwg4R9PRSnivsbRLPv5qkb2DH2vIvFMPiqhCDlOMfY6GCAyYw
# ggMiBgkqhkiG9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYD
# VQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBH
# NCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAqA7xhLjfEF
# gtHEdqeVdGgwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcN
# AQcBMBwGCSqGSIb3DQEJBTEPFw0yNjA2MjYxOTMxNDBaMC8GCSqGSIb3DQEJBDEi
# BCCHDedOuvrPTu65z2JmqZpIzON8oBJSP+HzHG3YiXd3pTANBgkqhkiG9w0BAQEF
# AASCAgBDokC9OPVWlh+b9lcYhCkkid0X/kazfuOtDQRdDT86+LSCZ+34sTiOAZHV
# QhW9EZ+TbyaBGEhca4AI9s/JupKLzrmoPCIZ+Rf6l2uo5EpPAlxR5o4lJuGn20sf
# jnq9Fp5KUHgNaENQXTBAq61Qk1RTmOEQM4bAyBZlhSx/fBUNta4bM0mJXkiHPr+v
# AdqW6qdzseyzgrfe0edmDN0Ea+rGbQDgKW0z3aht7KBHpTtUEl0RJB3nK+Yj/YSH
# u3Ix/plvrQB9f1sM0YZ4SrWAI2az8hvx8up+8/cB/OJJ3221ypTvJAIIMFH8pI4M
# z+CoGI+sKwFiyxV/WgPMPQlbAUyEYJ/EqCVgIKAVOoeDowerUxJdVDKVk0Yl7eZK
# Q0wYrXZ/fsbPf3lG3+d8mlChYgK3Q9vWm64KzgnR54J8RKBs+Udb6K4y4oNUhV3g
# u/iQPBqdI7KXxlkvuezABaKPcPmn5GJPuJkCTt2WNtFoAhAdMQ7f4SZWPvCs4NJ2
# HOuV0VnghnxUM4NY3H6k4RW94DSBQQS8HV3ifTlIEWnB4oXhKGPoTeQRZtEkuq/6
# qBKaBZ1BxxJizeXX7M5wnY3vGHrxibEfn13WZiEewc1t6FjBzFG+1vyeyEcaeEl+
# 1XDd1LrleEPw0yAJbxsKgM020bZQPIw2zknrqP/g1EaN2lZkZw==
# SIG # End signature block
