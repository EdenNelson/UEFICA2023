<#
.SYNOPSIS
    STEP 7: Secure-Boot-Update scheduled task enabled (UEFI CA 2023 baseline, discovery).

.DESCRIPTION
    Confirms the Windows servicing task that applies the Secure Boot CA 2023 updates,
    \Microsoft\Windows\PI\Secure-Boot-Update, exists and is enabled. If this task is
    disabled or deleted, the device cannot progress through the rollout.

    Uses schtasks.exe for reliable detection from the ConfigMgr host.

    Emits ONE line; rule = value Equals 'Compliant'. THIS IS THE ONLY REMEDIABLE STEP
    (see Remediation.ps1 — enable/create the task; never reboots).
      Compliant      -> task present and enabled (Ready/Running)
      TaskDisabled   -> task present but disabled
      TaskMissing    -> task not found
    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$taskName = '\Microsoft\Windows\PI\Secure-Boot-Update'

$result = 'TaskMissing'
try {
    $csv = schtasks.exe /Query /TN $taskName /FO CSV 2>&1
    if ($LASTEXITCODE -eq 0) {
        $data = $csv | ConvertFrom-Csv
        $status = "$($data.Status)"
        if ($status -eq 'Ready' -or $status -eq 'Running') {
            $result = 'Compliant'
        } elseif ($status -eq 'Disabled') {
            $result = 'TaskDisabled: Secure-Boot-Update task is disabled'
        } else {
            $result = "TaskState: $status"
        }
    } else {
        $result = 'TaskMissing: Secure-Boot-Update task not found'
    }
} catch {
    $result = 'TaskMissing: Secure-Boot-Update task query failed'
}

Write-Output (($result -replace '\s+', ' ').Trim())
