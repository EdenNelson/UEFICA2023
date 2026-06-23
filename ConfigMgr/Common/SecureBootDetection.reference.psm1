<#
.SYNOPSIS
    Authoring reference for the UEFI CA 2023 ConfigMgr Configuration Items.

.DESCRIPTION
    This module is an AUTHORING REFERENCE ONLY. ConfigMgr stores each discovery /
    remediation script inside the Configuration Item and runs it standalone on the
    endpoint, so the CI scripts CANNOT dot-source this module at runtime. The helper
    functions below are the canonical implementations that get INLINED into each
    Steps\STEP-NN-*\Discovery.ps1 / Remediation.ps1.

    Keep this file and the inlined copies in sync.

    Author: Eden Nelson (https://github.com/EdenNelson)

    Registry paths per https://aka.ms/securebootplaybook and KB5025885:
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing
      HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\DeviceAttributes
#>

# ---------------------------------------------------------------------------
# Compliance output convention
# ---------------------------------------------------------------------------
# Every Discovery.ps1 writes EXACTLY ONE line to stdout and the CI rule is
# "value Equals 'Compliant'". Non-compliant states return a short descriptive
# token so the reason shows up as the setting's Current Value in the report.
$script:COMPLIANT = 'Compliant'

function Write-ComplianceResult {
    <#
        Emits the single compliance line and nothing else. Always the LAST thing a
        discovery script does. Guarantees a single trimmed line with no stray output.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Value
    )
    # Collapse any accidental newlines/whitespace into a single clean token.
    $clean = ($Value -replace '\s+', ' ').Trim()
    if ([string]::IsNullOrWhiteSpace($clean)) { $clean = 'Unknown' }
    Write-Output $clean
}

# ---------------------------------------------------------------------------
# 64-bit re-launch guard
# ---------------------------------------------------------------------------
function Test-Need64BitRelaunch {
    <#
        True when running as a 32-bit process on a 64-bit OS. The SecureBoot cmdlets
        (Get-SecureBootUEFI / Confirm-SecureBootUEFI) require the native 64-bit host.
    #>
    return (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem)
}

function Invoke-In64Bit {
    <#
        Re-runs a scriptblock in native 64-bit PowerShell via the sysnative redirector
        and relays its single line of stdout. Used by cert-reading steps (9-12, 15).

        Pattern to inline at the TOP of those discovery scripts:

            $logic = { ...detection that ends with Write-Output of a single token... }
            if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
                $sn = "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe"
                if (Test-Path $sn) {
                    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($logic.ToString()))
                    & $sn -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc
                    exit $LASTEXITCODE
                }
            }
            & $logic
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [scriptblock]$ScriptBlock
    )
    if (Test-Need64BitRelaunch) {
        $sysnative = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path $sysnative) {
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ScriptBlock.ToString()))
            & $sysnative -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded
            return
        }
    }
    & $ScriptBlock
}

# ---------------------------------------------------------------------------
# Registry helpers
# ---------------------------------------------------------------------------
function Get-RegValue {
    <#
        Reads a single registry value, returning $null if the key/value is absent.
        HKLM\SYSTEM is NOT WOW64-redirected, so these reads are safe from a 32-bit host.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name
    )
    try {
        return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

$script:SB_ROOT       = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
$script:SB_STATE      = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
$script:SB_SERVICING  = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
$script:SB_DEVICEATTR = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\DeviceAttributes'

# ---------------------------------------------------------------------------
# Shared state probes (used by the self-handled Not-Applicable convention)
# ---------------------------------------------------------------------------
function Test-SecureBootEnabledByRegistry {
    <#
        Reads UEFISecureBootEnabled (1 = on) without the 64-bit-only cmdlet, so it is
        safe from any host. Returns $true / $false / $null (not present / legacy BIOS).
    #>
    $v = Get-RegValue -Path $script:SB_STATE -Name 'UEFISecureBootEnabled'
    if ($null -eq $v) { return $null }
    return [bool]$v
}

function Get-FirmwareType {
    <#
        Returns 'UEFI', 'BIOS', or 'Unknown' via the kernel32 GetFirmwareType API.
        Works from a 32-bit host. FirmwareType enum: 1 = BIOS, 2 = UEFI.
    #>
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

function Get-UefiVariableText {
    <#
        Returns the ASCII text of a UEFI Secure Boot variable ('db','kek','dbx') so the
        caller can match certificate friendly names. REQUIRES the 64-bit host and admin.
        Returns $null when unavailable (legacy BIOS, access denied, 32-bit host).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('db', 'kek', 'dbx')][string]$Variable
    )
    try {
        $bytes = (Get-SecureBootUEFI $Variable -ErrorAction Stop).bytes
        return [System.Text.Encoding]::ASCII.GetString($bytes)
    } catch {
        return $null
    }
}

function Test-EventPresent {
    <#
        Returns $true if at least one matching event exists in the System log.
        Used for the KB5025885 success/diagnostic events.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int[]]$Id,
        [int]$MaxEvents = 50
    )
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $Id } -MaxEvents $MaxEvents -ErrorAction Stop)
        return ($events.Count -gt 0)
    } catch {
        return $false
    }
}

Export-ModuleMember -Function Write-ComplianceResult, Test-Need64BitRelaunch, Invoke-In64Bit,
    Get-RegValue, Test-SecureBootEnabledByRegistry, Get-FirmwareType, Get-UefiVariableText, Test-EventPresent
