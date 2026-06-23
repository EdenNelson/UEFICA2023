<#
.SYNOPSIS
    STEP 2: UEFI booted (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Confirms the device booted in native UEFI mode (not legacy BIOS / CSM). Secure Boot
    and the CA 2023 mitigations require UEFI; a legacy-BIOS device can never comply.

    Uses the kernel32 GetFirmwareType API, which works from the 32-bit ConfigMgr host.
    FirmwareType enum: 1 = BIOS, 2 = UEFI.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant                          -> firmware type is UEFI
      Blocked: Legacy BIOS               -> CSM/BIOS boot; not eligible for Secure Boot
      NeedsReview: firmware type unknown -> API could not determine the type
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

function Get-FirmwareType {
    try {
        if (-not ('UefiCa2023.Firmware' -as [type])) {
            Add-Type -Namespace 'UefiCa2023' -Name 'Firmware' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetFirmwareType(ref uint FirmwareType);
public static uint Type() { uint t = 0; GetFirmwareType(ref t); return t; }
'@ -ErrorAction Stop
        }
        switch ([UefiCa2023.Firmware]::Type()) {
            1 { return 'BIOS' }
            2 { return 'UEFI' }
            default { return 'Unknown' }
        }
    } catch {
        return 'Unknown'
    }
}

switch (Get-FirmwareType) {
    'UEFI'  { $result = 'Compliant' }
    'BIOS'  { $result = 'Blocked: Legacy BIOS boot (UEFI required for Secure Boot mitigations)' }
    default { $result = 'NeedsReview: firmware type could not be determined' }
}

Write-Output (($result -replace '\s+', ' ').Trim())
