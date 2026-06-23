<#
.SYNOPSIS
    STEP 6: Update readiness (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Catches environment conditions that can stop the Secure-Boot-Update servicing task
    from making progress BEFORE it starts:
      - A pre-existing OS pending-reboot (CBS / Windows Update / PendingFileRenameOperations).
      - Low free space on the EFI System Partition (the boot manager update writes here).

    This is distinct from STEP 18, which reports the Secure Boot servicing asking for a
    reboot to FINISH an applied change (events 1800/1801).

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> ready (no blocking pending reboot, ESP has headroom)
      RebootRequired: ...  -> an OS reboot is pending and may stall servicing
      Blocked: ESP ...     -> EFI System Partition is low on free space
    Report-only (never reboots).

    Author: Eden Nelson (https://github.com/EdenNelson)

.NOTES
    CONFIGURABLE: $MinEspFreeMB free-space threshold for the EFI System Partition.
#>

$MinEspFreeMB = 50

function Test-PendingReboot {
    $cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $wu  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    $pfro = $false
    try {
        $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop
        if ($sm.PendingFileRenameOperations) { $pfro = $true }
    } catch { }
    return ($cbs -or $wu -or $pfro)
}

function Get-EspFreeMB {
    # EFI System Partition GPT type GUID. Returns $null when it can't be determined
    # (so we don't false-flag); returns free MB otherwise.
    try {
        $esp = Get-Partition -ErrorAction Stop |
            Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' } |
            Select-Object -First 1
        if (-not $esp) { return $null }
        $vol = $esp | Get-Volume -ErrorAction Stop
        if ($null -eq $vol -or $null -eq $vol.SizeRemaining) { return $null }
        return [math]::Round($vol.SizeRemaining / 1MB, 0)
    } catch {
        return $null
    }
}

$issues = New-Object System.Collections.Generic.List[string]

if (Test-PendingReboot) {
    $issues.Add('RebootRequired: OS reboot pending (CBS/WindowsUpdate/PendingFileRenameOperations) may stall servicing')
}

$espFree = Get-EspFreeMB
if ($null -ne $espFree -and $espFree -lt $MinEspFreeMB) {
    $issues.Add("Blocked: ESP low free space ($espFree MB < $MinEspFreeMB MB)")
}

$result = if ($issues.Count -eq 0) { 'Compliant' } else { ($issues -join '; ') }

Write-Output (($result -replace '\s+', ' ').Trim())
