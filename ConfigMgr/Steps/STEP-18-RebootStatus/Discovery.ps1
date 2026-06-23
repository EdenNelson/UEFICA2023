<#
.SYNOPSIS
    STEP 18: Reboot status (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Reports when the Secure Boot servicing has signaled that a reboot is needed to apply
    a pending update (events 1800/1801). To avoid false positives from historical events,
    the reboot is only considered PENDING when the most recent 1800/1801 occurred AFTER
    the last boot (i.e. it has not yet been satisfied by a restart).

    This baseline NEVER reboots; it only reports the need so it surfaces in the compliance
    report as the setting's Current Value.

    Event-based (no 64-bit relaunch needed).

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> no Secure Boot reboot pending (or Secure Boot off, STEP 3 owns)
      RebootRequired: ...  -> a Secure Boot servicing reboot is pending since last boot
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

$sb = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
if ($null -eq $sb -or [int]$sb -ne 1) {
    Write-Output 'Compliant'
    return
}

$lastBoot = $null
try { $lastBoot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime } catch { }

$latestRebootEvent = $null
try {
    $latestRebootEvent = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(1800, 1801) } -MaxEvents 50 -ErrorAction Stop) |
        Sort-Object TimeCreated -Descending | Select-Object -First 1
} catch { }

if ($latestRebootEvent -and ($null -eq $lastBoot -or $latestRebootEvent.TimeCreated -gt $lastBoot)) {
    $result = 'RebootRequired: a Secure Boot servicing reboot is pending to finalize the update'
} else {
    $result = 'Compliant'
}

Write-Output (($result -replace '\s+', ' ').Trim())
