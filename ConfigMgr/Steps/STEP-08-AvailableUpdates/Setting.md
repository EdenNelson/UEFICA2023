# STEP 8: AvailableUpdates rollout driver — registry setting (report-only)

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> Type: **Native ConfigMgr Registry value setting** (no discovery script) — documentation + values
> Remediation: **None.** This baseline never writes `AvailableUpdates`.

## What this step is

`AvailableUpdates` is the registry value Windows uses to **drive** each Secure Boot CA 2023
mitigation. Setting it and running the `Secure-Boot-Update` task (STEP 7) applies a stage at the
next reboot. Per your decisions, **this baseline only documents and reports** — it does **not** set
the value. Your separate rollout mechanism (GPO, a managed script, or `aka.ms/GetSecureBoot`
tooling) writes it.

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

## Why there is no compliance script here

`AvailableUpdates` is **consumed and cleared** by the `Secure-Boot-Update` task once it processes a
stage. A point-in-time read therefore usually shows `0` even on a fully updated device, so it is
**not a reliable completion signal**. Actual rollout progress is measured by the **outcome** CIs:

- DB + boot manager → **STEP 10**, **STEP 13**
- KEK → **STEP 9**
- Third-party certs → **STEP 11**, **STEP 12**
- Revocation → **STEP 15**
- SVN → **STEP 16**

## How to set each stage (reference — run by your rollout mechanism, not this baseline)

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
