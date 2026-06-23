<#
.SYNOPSIS
    STEP 14: BitLocker recovery key safeguarded (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Pre-revocation safety gate. KB5025885 warns that applying the mitigations can send a
    device into BitLocker recovery. This CI flags devices where the OS drive is BitLocker
    protected but has NO recovery password protector — the genuine risk case — so a
    recovery key can be created/escrowed before STEP 15 (revocation) is enforced.

    Note: confirming the key is actually ESCROWED to AD / Entra ID / Intune is a
    server-side check; this client CI confirms a recovery protector exists locally.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> BitLocker off, or a recovery password protector exists
      RecoveryKeyMissing   -> BitLocker protected with no recovery password protector
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$osDrive = "$env:SystemDrive"

try {
    $vol = Get-BitLockerVolume -MountPoint $osDrive -ErrorAction Stop
} catch {
    # BitLocker feature/cmdlets absent => not in use => no recovery risk from revocation.
    Write-Output 'Compliant'
    return
}

if ($null -eq $vol -or
    "$($vol.ProtectionStatus)" -eq 'Off' -or
    "$($vol.VolumeStatus)" -eq 'FullyDecrypted') {
    Write-Output 'Compliant'
    return
}

$hasRecoveryPassword = @($vol.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -eq 'RecoveryPassword' }).Count -gt 0

if ($hasRecoveryPassword) {
    $result = 'Compliant'
} else {
    $result = 'RecoveryKeyMissing: BitLocker protected with no recovery password protector - create/escrow a recovery key before revocation'
}

Write-Output (($result -replace '\s+', ' ').Trim())
