<#
.SYNOPSIS
    STEP 5: No incompatible boot software (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Detects software that KB5025885 / Microsoft document as blocking the Secure Boot
    mitigations (boot-path hooking full-disk encryption, etc.). Symantec Endpoint
    Encryption is the named blocker; the $Incompatible list is extensible.

    Emits ONE line; rule = value Equals 'Compliant'.
      Compliant         -> none of the known-incompatible products detected
      Blocked: <name>   -> an incompatible product is installed
    Report-only.

    Author: Eden Nelson (https://github.com/EdenNelson)

.NOTES
    CONFIGURABLE: add entries to $Incompatible for other products in your environment.
#>

function Test-ProductInstalled {
    param([string]$NamePattern)
    $uninstallPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($p in $uninstallPaths) {
        try {
            $hit = Get-ItemProperty -Path $p -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -like $NamePattern }
            if ($hit) { return $true }
        } catch { }
    }
    return $false
}

function Test-ServicePresent {
    param([string]$ServiceName)
    try { return [bool](Get-Service -Name $ServiceName -ErrorAction Stop) } catch { return $false }
}

# Extensible list of incompatible products. Test returns $true when present.
$Incompatible = @(
    @{
        Name = 'Symantec Endpoint Encryption'
        Test = { (Test-ServicePresent -ServiceName 'EEDService') -or (Test-ProductInstalled -NamePattern '*Symantec Endpoint Encryption*') }
    }
)

$result = 'Compliant'
foreach ($product in $Incompatible) {
    $present = $false
    try { $present = [bool](& $product.Test) } catch { $present = $false }
    if ($present) {
        $result = "Blocked: $($product.Name) installed (incompatible with Secure Boot mitigations)"
        break
    }
}

Write-Output (($result -replace '\s+', ' ').Trim())
