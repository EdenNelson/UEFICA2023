<#
.SYNOPSIS
    STEP 16: SVN applied (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Verifies mitigation #4: the Secure Version Number (SVN) anti-rollback update has been
    applied to firmware, recorded by success event 1042 ("The DBX is updated with the
    latest SVN to block older Boot Manager"). The 2023 boot manager self-checks its SVN
    against firmware and refuses to run if older, preventing rollback.

    Event-based (no 64-bit relaunch needed).

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> SVN event 1042 recorded (or Secure Boot off, STEP 3 owns)
      RebootRequired: ...  -> SVN stage pending a reboot (events 1800/1801)
      NotApplied: ...      -> SVN event 1042 not recorded (expected until enforced)
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)

.NOTES
    Best-effort: detection relies on event 1042, which can age out of the System log on
    long-lived devices. The SVN firmware update is documented by Microsoft as optional.
#>

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Test-EventPresent {
    param([int[]]$Id)
    try { return ((@(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $Id } -MaxEvents 50 -ErrorAction Stop)).Count -gt 0) }
    catch { return $false }
}

$sb = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
if ($null -eq $sb -or [int]$sb -ne 1) {
    Write-Output 'Compliant'
    return
}

if (Test-EventPresent -Id @(1042)) {
    $result = 'Compliant'
} elseif (Test-EventPresent -Id @(1800, 1801)) {
    $result = 'RebootRequired: SVN update pending a reboot to finalize'
} else {
    $result = 'NotApplied: SVN update (event 1042) not recorded'
}

Write-Output (($result -replace '\s+', ' ').Trim())
