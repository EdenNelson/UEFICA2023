<#
.SYNOPSIS
    STEP 13: Servicing complete (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Confirms the DB + boot manager mitigation (#1 + #2) is fully applied:
    HKLM\...\SecureBoot\Servicing\UEFICA2023Status = 'Updated' (boot manager update is
    corroborated by success event 1799). When not yet complete, distinguishes a
    reboot-pending state (events 1800/1801) from in-progress or not-started.

    Registry + event based, so no 64-bit relaunch is required.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> UEFICA2023Status = Updated (or Secure Boot off, STEP 3 owns)
      RebootRequired: ...  -> applied but a reboot is needed to finish (events 1800/1801)
      Pending: ...         -> servicing in progress
      NotStarted: ...      -> status not set yet
    Report-only (never reboots).

    Author: Eden Nelson (https://github.com/EdenNelson)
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

$status = [string](Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing' -Name 'UEFICA2023Status')

if ($status -eq 'Updated') {
    $result = 'Compliant'
} elseif (Test-EventPresent -Id @(1800, 1801)) {
    $result = 'RebootRequired: reboot needed to complete DB/boot manager servicing'
} elseif (-not [string]::IsNullOrWhiteSpace($status)) {
    $result = "Pending: UEFICA2023Status=$status"
} else {
    $result = 'NotStarted: UEFICA2023Status not set (rollout not yet applied)'
}

Write-Output (($result -replace '\s+', ' ').Trim())
