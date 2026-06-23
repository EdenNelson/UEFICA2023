<#
.SYNOPSIS
    STEP 9: KEK 2023 updated (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Verifies the 2023 Key Exchange Key is present in firmware:
    'Microsoft Corporation KEK 2K CA 2023' in the UEFI KEK variable. Required on all
    Secure Boot devices.

    Reads the UEFI KEK with Get-SecureBootUEFI, which requires the native 64-bit host;
    the script re-launches itself in 64-bit PowerShell when the ConfigMgr client runs
    it 32-bit.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant     -> KEK 2023 present (or Secure Boot off, which STEP 3 owns)
      NotUpdated    -> KEK 2023 not present yet (reboot-gated; driven outside this baseline)
      NeedsReview   -> could not read the UEFI KEK
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$logic = {
    function Get-RegValue { param($P, $N) try { (Get-ItemProperty -Path $P -Name $N -ErrorAction Stop).$N } catch { $null } }
    function Get-UefiText { param($V) try { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI $V -ErrorAction Stop).bytes) } catch { $null } }

    $sb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    if ($null -eq $sb -or [int]$sb -ne 1) { Write-Output 'Compliant'; return }

    $kek = Get-UefiText 'kek'
    if ($null -eq $kek) { Write-Output 'NeedsReview: unable to read UEFI KEK variable'; return }

    if ($kek -match 'Microsoft Corporation KEK 2K CA 2023') {
        Write-Output 'Compliant'
    } else {
        Write-Output 'NotUpdated: KEK 2023 (Microsoft Corporation KEK 2K CA 2023) not present'
    }
}

# --- 64-bit relaunch guard (Get-SecureBootUEFI requires the native host) -----
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    $sysnative = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $sysnative) {
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($logic.ToString()))
        & $sysnative -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded
        exit $LASTEXITCODE
    }
}
& $logic
