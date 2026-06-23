<#
.SYNOPSIS
    STEP 7: Secure-Boot-Update scheduled task — remediation (enable/create, no reboot).

.DESCRIPTION
    The ONLY active remediation in this baseline. Ensures the Windows servicing task
    \Microsoft\Windows\PI\Secure-Boot-Update is present and enabled:
      - If the task is disabled, enables it.
      - If the task was deleted, recreates it from the stock definition (ComHandler
        SBServicing, runs as LocalSystem on a boot trigger, repeating every 12 hours).

    This NEVER reboots and never writes AvailableUpdates. The task itself applies
    whatever rollout stage AvailableUpdates already specifies, at its next run + reboot.

    Runs as SYSTEM under the ConfigMgr remediation context. Requires no parameters.

    Author: Eden Nelson (https://github.com/EdenNelson)
#>

$taskName = '\Microsoft\Windows\PI\Secure-Boot-Update'

# Single-quoted here-string: the $(@...) resource refs must stay literal.
$taskXml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.6" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2012-02-07T16:39:20</Date>
    <SecurityDescriptor>O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;LS)</SecurityDescriptor>
    <Source>$(@%SystemRoot%\system32\TpmTasks.dll,-601)</Source>
    <Author>$(@%SystemRoot%\system32\TpmTasks.dll,-600)</Author>
    <Description>$(@%SystemRoot%\system32\TpmTasks.dll,-604)</Description>
    <URI>\Microsoft\Windows\PI\Secure-Boot-Update</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="LocalSystem">
      <UserId>S-1-5-18</UserId>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <StartWhenAvailable>true</StartWhenAvailable>
    <IdleSettings>
      <StopOnIdleEnd>true</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>
  </Settings>
  <Triggers>
    <BootTrigger>
      <Delay>PT5M</Delay>
      <Repetition>
        <Interval>PT12H</Interval>
      </Repetition>
    </BootTrigger>
  </Triggers>
  <Actions Context="LocalSystem">
    <ComHandler>
      <ClassId>{5014B7C8-934E-4262-9816-887FA745A6C4}</ClassId>
      <Data><![CDATA[SBServicing]]></Data>
    </ComHandler>
  </Actions>
</Task>
'@

# Does the task exist?
$null = schtasks.exe /Query /TN $taskName /FO CSV 2>&1
$exists = ($LASTEXITCODE -eq 0)

if ($exists) {
    # Enable it (no-op if already enabled).
    $out = schtasks.exe /Change /TN $taskName /ENABLE 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Output "Failed to enable task: $($out -join ' ')"; exit 1 }
    Write-Output 'Secure-Boot-Update task enabled'
    exit 0
}

# Recreate the task from the stock definition.
$tempFile = [System.IO.Path]::GetTempFileName()
try {
    $taskXml | Out-File -FilePath $tempFile -Encoding Unicode -Force
    $out = schtasks.exe /Create /TN $taskName /XML $tempFile /F 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Output "Failed to create task: $($out -join ' ')"; exit 1 }
    Write-Output 'Secure-Boot-Update task created and enabled'
    exit 0
} finally {
    Remove-Item -Path $tempFile -Force -ErrorAction SilentlyContinue
}
