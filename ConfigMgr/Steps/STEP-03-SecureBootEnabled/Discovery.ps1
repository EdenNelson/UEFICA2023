<#
.SYNOPSIS
    STEP 3: Secure Boot enabled (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Confirms Secure Boot is enabled. Reads UEFISecureBootEnabled from the registry
    (1 = enabled) instead of Confirm-SecureBootUEFI, so it works from the 32-bit
    ConfigMgr host. HKLM\SYSTEM is not WOW64-redirected, so the read is reliable.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> Secure Boot enabled (or legacy BIOS, which STEP 2 owns)
      SecureBootDisabled   -> UEFI device with Secure Boot turned off in firmware
    Report-only. A disabled state must be corrected in firmware (not remediable in-OS,
    and never via a forced reboot here).

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

$state = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'

if ($null -eq $state) {
    # No State key => legacy BIOS / Secure Boot not present. STEP 2 reports the real
    # finding; treat as Compliant here to avoid duplicate non-compliance noise.
    $result = 'Compliant'
} elseif ([int]$state -eq 1) {
    $result = 'Compliant'
} else {
    $result = 'SecureBootDisabled: enable Secure Boot in UEFI firmware'
}

Write-Output (($result -replace '\s+', ' ').Trim())
