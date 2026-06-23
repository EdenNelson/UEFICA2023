<#
.SYNOPSIS
    STEP 15: Revocation applied (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Verifies mitigation #3 (the IRREVERSIBLE revocation): 'Microsoft Windows Production
    PCA 2011' has been added to the Secure Boot Forbidden Signature Database (DBX),
    which untrusts every boot manager signed by the 2011 certificate. Corroborated by
    success event 1037.

    Reads the UEFI DBX with Get-SecureBootUEFI (native 64-bit host required); re-launches
    in 64-bit PowerShell when ConfigMgr runs it 32-bit.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> 2011 PCA present in DBX (or Secure Boot off, STEP 3 owns)
      RebootRequired: ...  -> revocation applied this session, reboot pending (1800/1801)
      NotRevoked: ...      -> not yet revoked (expected until you enforce revocation)
      NeedsReview          -> could not read the UEFI DBX
    Report-only. NEVER initiates the revocation and never reboots.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$logic = {
    function Get-RegValue { param($P, $N) try { (Get-ItemProperty -Path $P -Name $N -ErrorAction Stop).$N } catch { $null } }
    function Get-UefiText { param($V) try { [System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI $V -ErrorAction Stop).bytes) } catch { $null } }
    function Test-EventPresent { param($Id) try { ((@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $Id } -MaxEvents 50 -ErrorAction Stop)).Count -gt 0) } catch { $false } }

    $sb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    if ($null -eq $sb -or [int]$sb -ne 1) { Write-Output 'Compliant'; return }

    $dbx = Get-UefiText 'dbx'
    if ($null -eq $dbx) { Write-Output 'NeedsReview: unable to read UEFI DBX variable'; return }

    if ($dbx -match 'Microsoft Windows Production PCA 2011') {
        Write-Output 'Compliant'
    } elseif (Test-EventPresent @(1800, 1801)) {
        Write-Output 'RebootRequired: revocation pending a reboot to finalize'
    } else {
        Write-Output 'NotRevoked: Windows Production PCA 2011 not yet present in DBX'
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
