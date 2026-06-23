<#
.SYNOPSIS
    STEP 10: DB updated with Windows UEFI CA 2023 (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Verifies the first-party 2023 signing certificate is present in the Secure Boot
    signature database (DB): 'Windows UEFI CA 2023'. Required on all Secure Boot
    devices. Corroborated by success event 1036.

    Reads the UEFI DB with Get-SecureBootUEFI (native 64-bit host required); the script
    re-launches itself in 64-bit PowerShell when ConfigMgr runs it 32-bit.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant     -> Windows UEFI CA 2023 present (or Secure Boot off, STEP 3 owns)
      NotUpdated    -> not present yet (reboot-gated; driven outside this baseline)
      NeedsReview   -> could not read the UEFI DB
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$logic = {
    function Get-RegValue { param($P, $N) try { (Get-ItemProperty -Path $P -Name $N -ErrorAction Stop).$N } catch { $null } }
    function Get-UefiText { param($V) try { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI $V -ErrorAction Stop).bytes) } catch { $null } }

    $sb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    if ($null -eq $sb -or [int]$sb -ne 1) { Write-Output 'Compliant'; return }

    $db = Get-UefiText 'db'
    if ($null -eq $db) { Write-Output 'NeedsReview: unable to read UEFI DB variable'; return }

    if ($db -match 'Windows UEFI CA 2023') {
        Write-Output 'Compliant'
    } else {
        Write-Output 'NotUpdated: DB certificate Windows UEFI CA 2023 not present'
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
