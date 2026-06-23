<#
.SYNOPSIS
    STEP 17: No blocking errors or progress stalls (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Surfaces conditions that stop a device from progressing through the rollout, so it
    doesn't sit silently non-compliant:
      - Missing OEM PK-signed KEK            (event 1803)
      - Device-class known issue, e.g. HP Sure Start  (event 1802, SkipReason KI_<n>)
      - Firmware returned an error applying the update (events 1795 / 1796)
      - Update retry backoff                 (Servicing\DeviceAttributes\CanAttemptUpdateAfter in the future)
      - High-confidence auto-path opted out   (SecureBoot\HighConfidenceOptOut = 1)

    Firmware error events 1795/1796 are suppressed once UEFICA2023Status = 'Updated'
    (they would be historical from the DB/boot-manager stage).

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant            -> no blocking errors or stalls detected
      <reason>; <reason>   -> one or more blockers, semicolon-separated
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Get-LatestEvent {
    param([int[]]$Id)
    try {
        return @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $Id } -MaxEvents 50 -ErrorAction Stop) |
            Sort-Object TimeCreated -Descending | Select-Object -First 1
    } catch { return $null }
}

$sbRoot      = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
$sbServicing = "$sbRoot\Servicing"
$sbDevAttr   = "$sbServicing\DeviceAttributes"

$sb = Get-RegValue -Path "$sbRoot\State" -Name 'UEFISecureBootEnabled'
if ($null -eq $sb -or [int]$sb -ne 1) {
    Write-Output 'Compliant'
    return
}

$status = [string](Get-RegValue -Path $sbServicing -Name 'UEFICA2023Status')
$issues = New-Object System.Collections.Generic.List[string]

# Missing OEM PK-signed KEK (blocks the whole chain).
if (Get-LatestEvent -Id @(1803)) {
    $issues.Add('MissingKEK: OEM PK-signed KEK not available (event 1803)')
}

# Device-class known issue (e.g. HP Sure Start) — capture KI_<n> from SkipReason.
$ev1802 = Get-LatestEvent -Id @(1802)
if ($ev1802) {
    $ki = if ("$($ev1802.Message)" -match 'SkipReason:\s*(KI_\d+)') { $matches[1] } else { 'KI_unknown' }
    $issues.Add("KnownIssue: $ki blocking mitigation (event 1802)")
}

# Firmware update errors — only relevant while the DB/boot-manager stage is incomplete.
if ($status -ne 'Updated') {
    if (Get-LatestEvent -Id @(1795)) { $issues.Add('FirmwareError: firmware returned an error applying the update (event 1795)') }
    if (Get-LatestEvent -Id @(1796)) { $issues.Add('FirmwareError: error code logged applying the update (event 1796)') }
}

# Retry backoff — CanAttemptUpdateAfter is a FILETIME (REG_BINARY or REG_QWORD).
$cau = Get-RegValue -Path $sbDevAttr -Name 'CanAttemptUpdateAfter'
if ($cau) {
    try {
        $dt = $null
        if ($cau -is [byte[]] -and $cau.Length -ge 8) {
            $dt = [DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($cau, 0))
        } elseif ($cau -is [int64] -or $cau -is [long] -or $cau -is [int]) {
            $dt = [DateTime]::FromFileTimeUtc([int64]$cau)
        }
        if ($dt -and $dt -gt (Get-Date).ToUniversalTime()) {
            $issues.Add("Backoff: update retry deferred until $($dt.ToString('u'))")
        }
    } catch { }
}

# Opted out of the automatic high-confidence DB path.
if ([int](Get-RegValue -Path $sbRoot -Name 'HighConfidenceOptOut') -eq 1) {
    $issues.Add('OptedOut: HighConfidenceOptOut=1 (automatic high-confidence DB path disabled)')
}

$result = if ($issues.Count -eq 0) { 'Compliant' } else { ($issues -join '; ') }

Write-Output (($result -replace '\s+', ' ').Trim())
