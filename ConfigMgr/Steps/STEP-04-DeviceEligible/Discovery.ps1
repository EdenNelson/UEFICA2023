<#
.SYNOPSIS
    STEP 4: Device eligible for mitigations (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Surfaces device classes that KB5025885 documents as unable to apply the Secure Boot
    mitigations, so they don't sit silently non-compliant. Combined into one CI that
    reports the specific block reason:
      - Arm64 / Qualcomm: blocked by a known UEFI firmware issue. The non-Qualcomm Arm64
        workaround is SecureBoot\SkipDeviceCheck = 1 (or an OEM firmware fix).
      - 32-bit (x86) Windows: Secure Boot variable verification is unsupported.
      - VMware x86 VM: fails to boot after mitigations per KB5025885.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant         -> no known eligibility block
      Blocked: <reason> -> device class cannot apply the mitigations yet
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)

.NOTES
    CONFIGURABLE: extend the manufacturer / VM checks as your fleet requires.
#>

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

$arch  = "$env:PROCESSOR_ARCHITECTURE"
$is64  = [Environment]::Is64BitOperatingSystem
$skip  = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot' -Name 'SkipDeviceCheck'

$manufacturer = ''
try { $manufacturer = "$((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Manufacturer)" } catch { }

$result = 'Compliant'

if ($arch -eq 'ARM64' -or $arch -match 'ARM') {
    if ([int]$skip -eq 1) {
        $result = 'Compliant'
    } else {
        $result = 'Blocked: Arm64/Qualcomm firmware issue (apply OEM firmware fix or set SecureBoot\SkipDeviceCheck=1 on non-Qualcomm Arm64)'
    }
} elseif (-not $is64) {
    $result = 'Blocked: 32-bit (x86) Windows OS (Secure Boot variable verification unsupported)'
} elseif ($manufacturer -match 'VMware') {
    $result = 'Blocked: VMware x86 VM (fails to boot after mitigations per KB5025885)'
}

Write-Output (($result -replace '\s+', ' ').Trim())
