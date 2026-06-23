<#
.SYNOPSIS
    STEP 12: Third-party Option ROM UEFI CA 2023 in DB (conditional, discovery).

.DESCRIPTION
    CONDITIONAL CI. Only applies to devices that trust the third-party 2011 CA
    ('Microsoft Corporation UEFI CA 2011' present in DB) — typically devices with
    add-in hardware Option ROMs (some GPUs, NICs, RAID/storage controllers). Those
    devices must also receive 'Microsoft Option ROM UEFI CA 2023'. Devices without the
    2011 third-party CA report Compliant (Not Applicable).

    Reads the UEFI DB with Get-SecureBootUEFI (native 64-bit host required); re-launches
    in 64-bit PowerShell when ConfigMgr runs it 32-bit.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant     -> Option ROM 2023 CA present, OR 3P not trusted (N/A), OR SB off
      NotUpdated    -> 2011 3P CA present but Microsoft Option ROM UEFI CA 2023 missing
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

    if ($db -notmatch 'Microsoft Corporation UEFI CA 2011') { Write-Output 'Compliant'; return }

    if ($db -match 'Microsoft Option ROM UEFI CA 2023') {
        Write-Output 'Compliant'
    } else {
        Write-Output 'NotUpdated: third-party DB certificate Microsoft Option ROM UEFI CA 2023 not present'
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
