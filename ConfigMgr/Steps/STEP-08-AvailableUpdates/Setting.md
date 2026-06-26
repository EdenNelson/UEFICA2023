# STEP 8: Cert-update enrollment driver — AvailableUpdates / WinCsFlags reference

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> Type: **Script CI** (`Discovery.ps1` + gated `Remediation.ps1`)
> Remediation: **Enabled when supported.** Runs `WinCsFlags /apply --key F33E0C8E002` only after
> prerequisite gates pass; never initiates a reboot.

## What this step is

`AvailableUpdates` is the registry value Windows uses to **drive** each Secure Boot CA 2023
mitigation. Setting it and running the `Secure-Boot-Update` task (STEP 7) applies a stage at the
next reboot. The current baseline does not author STEP 08 as a native registry-value setting; it uses
`Discovery.ps1` to verify enrollment state and `Remediation.ps1` to enroll through Microsoft's
managed `WinCsFlags /apply` path when all prerequisite gates pass.

| Registry value | |
|---|---|
| Hive / Key | `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot` |
| Value name | `AvailableUpdates` |
| Data type | `REG_DWORD` |

## Staged values (apply in order; each needs the task to run + a reboot)

| Order | DWORD | Mitigation | Effect | Success event |
|---|---|---|---|---|
| 1 | `0x5944` | #1 + #2 | Add 2023 certs to DB + KEK **and** update boot manager to 2023-signed | `1036`, `1799` |
| 2 | `0x80` | #3 Revocation | Add `Windows Production PCA 2011` to DBX (**irreversible**) | `1037` |
| 3 | `0x200` | #4 SVN | Apply Secure Version Number to firmware (anti-rollback; optional) | `1042` |

> The mitigations are **interlocked** — Windows refuses to apply them out of order.

## Why discovery does not use AvailableUpdates as the completion signal

`AvailableUpdates` is **consumed and cleared** by the `Secure-Boot-Update` task once it processes a
stage. A point-in-time read therefore usually shows `0` even on a fully updated device, so it is
**not a reliable completion signal**. STEP 08 discovery uses durable enrollment state
(`UEFICA2023Status`) instead. Actual rollout progress is measured by the **outcome** CIs:

- DB + boot manager → **STEP 10**, **STEP 13**
- KEK → **STEP 9**
- Third-party certs → **STEP 11**, **STEP 12**
- Revocation → **STEP 15**
- SVN → **STEP 16**

## Manual stage reference

```powershell
# Stage 1 — DB/KEK + boot manager
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot" /v AvailableUpdates /t REG_DWORD /d 0x5944 /f
Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"

# Stage 2 — Revocation (only after STEPs 9-13 are compliant fleet-wide; IRREVERSIBLE)
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot" /v AvailableUpdates /t REG_DWORD /d 0x80 /f
Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"

# Stage 3 — SVN
reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot" /v AvailableUpdates /t REG_DWORD /d 0x200 /f
Start-ScheduledTask -TaskName "\Microsoft\Windows\PI\Secure-Boot-Update"
```

A reboot is required to apply each stage (especially with VBS/VSM — Credential Guard, Device Guard,
Windows Hello). **This baseline reports the reboot need (STEP 18); it never reboots.**

## Optional: author a native Registry-value CI to detect a *currently queued* stage

If you want a CI that flags when a specific stage is **queued but not yet applied** (e.g., to confirm
your GPO landed before the next reboot), create a Configuration Item with a **Registry value**
setting — no script required:

1. **Create Configuration Item** → *Settings* → **New** → Setting type **Registry value**.
2. Hive `HKEY_LOCAL_MACHINE`, Key `SYSTEM\CurrentControlSet\Control\SecureBoot`, Value
   `AvailableUpdates`, Data type **Integer**.
3. **Compliance Rule**: *Equals* the stage you are enforcing (e.g. `22852` decimal = `0x5944`).
4. **Remediation: leave disabled** (do not let ConfigMgr write the value).
5. Set **noncompliance severity** to *Information* — remember the value self-clears once applied, so a
   `0` reading on an updated device is expected, not a failure.

> Because of the self-clearing behavior, treat this optional CI as a **transient queue check**, never
> as proof of completion. Completion is owned by STEPs 9–16.
