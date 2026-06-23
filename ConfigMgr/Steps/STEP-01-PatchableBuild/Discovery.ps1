<#
.SYNOPSIS
    STEP 1: Patchable Windows build (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Verifies the device runs a supported, still-serviced Windows client release at or
    above the minimum build revision (UBR) that delivers the Secure Boot CA 2023
    servicing logic. KB5025885 requires the July 8, 2025 monthly security update (or
    later) on supported versions.

    Emits ONE line for the ConfigMgr script setting; rule = value Equals 'Compliant'.
      Compliant                          -> supported release at/above baseline
      UnsupportedOS: <ver>               -> release not in scope / out of servicing
      PatchRequired: <details>           -> supported release below the patch baseline
    Report-only (no remediation; patching is handled by your update channel).

    Author: Eden Nelson (https://github.com/EdenNelson)

.NOTES
    CONFIGURABLE: set MinUbr per release to your serviced baseline before production.
    Build numbers are fixed per release; the revision (UBR) is your patch level.
#>

# --- Configurable: supported client builds -> minimum UBR --------------------
# Defaults are 0 (any revision passes) so this never false-flags out of the box.
# CONFIRM and raise MinUbr to your July 8, 2025 (or later) cumulative update level.
$SupportedBuilds = @{
    '19045' = @{ Name = 'Windows 10 22H2'; MinUbr = 0 }
    '22621' = @{ Name = 'Windows 11 22H2'; MinUbr = 0 }
    '22631' = @{ Name = 'Windows 11 23H2'; MinUbr = 0 }
    '26100' = @{ Name = 'Windows 11 24H2'; MinUbr = 0 }
    '26200' = @{ Name = 'Windows 11 25H2'; MinUbr = 0 }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

$cv    = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [string](Get-RegValue -Path $cv -Name 'CurrentBuildNumber')
$ubr   = [int](Get-RegValue -Path $cv -Name 'UBR')
$disp  = [string](Get-RegValue -Path $cv -Name 'DisplayVersion')

$result = 'Compliant'
if ([string]::IsNullOrWhiteSpace($build) -or -not $SupportedBuilds.ContainsKey($build)) {
    $verLabel = if ($disp) { "$build $disp" } else { $build }
    $result = "UnsupportedOS: $verLabel"
} else {
    $info = $SupportedBuilds[$build]
    if ($ubr -lt [int]$info.MinUbr) {
        $result = "PatchRequired: $($info.Name) $build.$ubr below baseline $build.$($info.MinUbr)"
    }
}

Write-Output (($result -replace '\s+', ' ').Trim())
