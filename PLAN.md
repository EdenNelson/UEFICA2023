# UEFI CA 2023 — ConfigMgr Configuration Items & Compliance Baseline

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> Scope: Microsoft Configuration Manager (SCCM) Desired Configuration Management (DCM)
> Subject: Secure Boot certificate rollout for **CVE-2023-24932** / **KB5025885** (UEFI CA 2023)

## 1. Goal

Build a ConfigMgr **Configuration Baseline** composed of **18 single-purpose Configuration
Items (CIs)**, each labeled `STEP n: <what it checks>`. Each CI checks exactly **one** thing.
The baseline tracks the **full rollout** — DB/boot-manager update → DBX revocation → SVN — and
explicitly **tests for the blockers** that can prevent a device from ever reaching compliance.

Hard rules:

- **No reboots in remediation.** If a reboot is required to finish a pending operation, the CI
  reports a clear non-compliant value (e.g. `RebootRequired: pending boot manager update`).
- **Remediation is no-reboot and gated.** The remediating CIs are STEP 7, 8, 14, 15, and 17.
  They re-check prerequisite gates before acting and never initiate a reboot; reboot-required
  states are surfaced as non-compliant Current Value strings.

## 2. Locked decisions

| Decision | Value |
|---|---|
| Rollout end-state verified | **Full** — incl. DBX revocation of Windows Production PCA 2011 **and** SVN |
| `AvailableUpdates` step | **Script CI**: verifies enrollment and runs gated `WinCsFlags /apply` remediation |
| Active remediation | **STEP 7, 8, 14, 15, 17 only**; all gated, no reboot |
| OS scope | Windows 10 22H2 + Windows 11 22H2/23H2/24H2/25H2, **client only** |
| Third-party cert steps | **Included, conditional** (report Not-Applicable when 2011 3P CA absent) |
| Blocker tests | Device eligibility, incompatible software, progress stalls, BitLocker safety, update readiness |
| Reboot reporting | Descriptive non-compliant **Current Value** + explicit CI naming (no extra inventory field) |
| Deliverables | Per-step scripts/remediations, programmatic baseline builder (writes CIs + baselines directly to the site), README runbook |

## 3. Authoritative KB5025885 facts (verified 2026-06)

**Staged `AvailableUpdates` DWORD values** (a sequence, interlocked, applied in order; each needs
the `Secure-Boot-Update` task to run + a reboot). The value is **consumed/cleared** after the task
processes it, so a point-in-time registry read is **not** a reliable completion signal — verify the
**outcomes** instead.

| Mitigation | `AvailableUpdates` | Effect | Success event |
|---|---|---|---|
| #1 + #2 | `0x5944` | Add 2023 certs to DB + KEK **and** update boot manager to 2023-signed | `1036`, `1799` |
| #3 + #4 Revocation + SVN | `0x280` | Add `Windows Production PCA 2011` to DBX (**irreversible**) **and** apply SVN anti-rollback (`0x280` = `0x80` revoke + `0x200` SVN) | `1037`, `1042` |

**Other events:** `1795`/`1796` firmware update errors, `1800`/`1801` reboot needed, `1802` known
issue (`KI_*`), `1803` missing OEM PK-signed KEK.

**Completion signals per phase:**

- DB + boot manager: `Get-SecureBootUEFI db` matches `Windows UEFI CA 2023`, `UEFICA2023Status=Updated`, events `1036` + `1799`.
- Revocation: `Get-SecureBootUEFI dbx` matches `Microsoft Windows Production PCA 2011`, event `1037`.
- SVN: event `1042`.

**Reboot note:** a restart is especially likely when VBS/VSM is on (Credential Guard, Device Guard,
Windows Hello).

## 4. The 18 Configuration Items

| # | STEP | Checks | Signal | Remediation |
|---|------|--------|--------|-------------|
| **Phase 1 — Eligibility & prerequisite gates** ||||
| 1 | Patchable Windows build | Win10 22H2 / Win11 22H2–25H2 ≥ min build.UBR | build/UBR | Report-only |
| 2 | UEFI booted | Firmware type = UEFI | `GetFirmwareType` | Report-only |
| 3 | Secure Boot enabled | `UEFISecureBootEnabled = 1` | registry | Report-only |
| 4 | Device eligible | Arm64/Qualcomm, VMware x86 VM, x86 OS → reports block reason | arch/manufacturer | Report-only |
| 5 | No incompatible boot software | Symantec Endpoint Encryption (+ extensible list) | installed product | Report-only |
| 6 | Update readiness | ESP free space + servicing-stack pending reboot (CBS/WU/PFRO) | disk/registry | Report-only |
| **Phase 2 — Enablement** ||||
| 7 | Secure-Boot-Update task enabled | task present + enabled | schtasks | **Enable/create (no reboot)** |
| 8 | Cert-update enrollment driver | verifies `UEFICA2023Status`; enrolls through gated `WinCsFlags /apply` | registry/tool | **Enroll (gated, no reboot)** |
| **Phase 3 — Cert / outcome** (reboot-gated) ||||
| 9 | KEK 2023 updated | `Microsoft Corporation KEK 2K CA 2023` | KEK var | Report-only |
| 10 | DB 1P updated | `Windows UEFI CA 2023` | event 1036 | Report-only |
| 11 | DB 3P updated *(cond.)* | `Microsoft UEFI CA 2023` | db var | Report-only |
| 12 | Option ROM 3P *(cond.)* | `Microsoft Option ROM UEFI CA 2023` | db var | Report-only |
| 13 | Servicing complete | `UEFICA2023Status=Updated` + boot mgr | event 1799 | Report-only |
| **Phase 4 — Revocation & SVN** (irreversible) ||||
| 14 | BitLocker key safeguarded | OS-drive protection state (pre-revocation safety) | `Get-BitLockerVolume` | **Add/escrow recovery protector** |
| 15 | Revocation applied | `Windows Production PCA 2011` in DBX | event 1037 | **Stage revocation/SVN (gated)** |
| 16 | SVN applied | firmware anti-rollback | event 1042 | Report-only |
| **Phase 5 — Health / exception** ||||
| 17 | No blocking errors + progress stalls | 1795/1796/1802/1803 + `CanAttemptUpdateAfter` backoff + `HighConfidenceOptOut` | events/registry | **Clear HighConfidenceOptOut only** |
| 18 | Reboot status | pending → `RebootRequired` | events 1800/1801 | Never reboots |

## 5. Authoring conventions (apply to every discovery/remediation script)

1. **Self-contained.** ConfigMgr stores each script inside the CI and runs it standalone — no
   runtime dot-sourcing. `Common/SecureBootDetection.reference.psm1` is an **authoring reference**;
   its helpers are inlined into each script.
2. **64-bit guard.** The ConfigMgr client runs DCM scripts in a 32-bit host. Steps that call
   `Get-SecureBootUEFI` (9–12, 15) re-launch themselves in native 64-bit PowerShell via
   `…\sysnative\…\powershell.exe -EncodedCommand`. Registry/event/CIM/BitLocker steps work in 32-bit.
3. **Single-value output.** Discovery writes exactly **one line** to stdout: `Compliant` or a
   descriptive non-compliant token (`PatchRequired`, `RebootRequired: …`, `Blocked: …`, `NotUpdated`,
   `Pending`, …). Compliance rule = **Equals `Compliant`** (string).
4. **Self-handled Not-Applicable.** CIs evaluate independently. A step that doesn't apply to a device
   (e.g. 3P certs when the 2011 CA is absent, or cert steps when Secure Boot is off) returns
   `Compliant` so it doesn't create noise — the owning gate (STEP 2/3/4) reports the real finding.
5. **No signature blocks.** Scripts ship unsigned; the author signs them at release.

## 6. Deliverables & layout

```
ConfigMgr/
  README.md                                  # master runbook/index + pre-revocation safety checklist (Phase G)
  Common/
    SecureBootDetection.reference.psm1       # authoring reference (helpers inlined into scripts)
  Steps/
    STEP-01-PatchableBuild/Discovery.ps1
    STEP-02-UefiBooted/Discovery.ps1
    STEP-03-SecureBootEnabled/Discovery.ps1
    STEP-04-DeviceEligible/Discovery.ps1
    STEP-05-NoIncompatibleBootSoftware/Discovery.ps1
    STEP-06-UpdateReadiness/Discovery.ps1
    STEP-07-SecureBootUpdateTask/{Discovery.ps1, Remediation.ps1}
    STEP-08-AvailableUpdates/{Discovery.ps1, Remediation.ps1, Setting.md}
    STEP-09-KEK2023/Discovery.ps1
    STEP-10-DB-WindowsUEFICA2023/Discovery.ps1
    STEP-11-DB-MicrosoftUEFICA2023/Discovery.ps1
    STEP-12-DB-OptionROM2023/Discovery.ps1
    STEP-13-ServicingComplete/Discovery.ps1
    STEP-14-BitLockerKeySafeguarded/{Discovery.ps1, Remediation.ps1}
    STEP-15-RevocationApplied/{Discovery.ps1, Remediation.ps1}
    STEP-16-SVNApplied/Discovery.ps1
    STEP-17-NoBlockingErrors/{Discovery.ps1, Remediation.ps1}
    STEP-18-RebootStatus/Discovery.ps1
  Build/
    New-UefiCa2023Baseline.ps1               # programmatic CI + baseline creation (direct to site)
    Console-Authoring-Steps.md                # generated hands-on authoring fallback (runtime)
  RebootVariant/
    CoordinatedReboot/{Discovery.ps1, Remediation.ps1}   # reboot-baseline-only CI
```

## 7. Packaging & creation (Phase F)

`Build/New-UefiCa2023Baseline.ps1` runs on the ConfigMgr site server / admin console host and:

1. Reads each `Steps/STEP-NN-*/` folder (discovery plus optional remediation/reference docs).
2. Creates the script **Configuration Items** via the `ConfigurationManager` module
   (`New-CMConfigurationItem` + `Add-CMComplianceSettingScript` with an `Equals Compliant` rule) and
   composes them into **three Configuration Baselines** (`New-CMBaseline` / `Set-CMBaseline`), sharing
   the CIs: main (18 CIs), reboot / maintenance-window (18 + 1 coordinated-reboot CI), and
   ship-readiness (reuses steps 01-06 + 18). Writes **directly to the site — no `.cab` export**.
3. Supports `-WhatIf` for a dry run.

Fallback: console hand-authoring instructions are documented per step in `README.md`.

## 8. Pre-revocation safety checklist (runbook)

Before deploying mitigation #3 (revocation, `0x80`) and #4 (SVN, `0x200`):

- **Back up BitLocker recovery keys** (AD/Entra/Intune escrow) — devices may enter recovery.
- **Create/refresh recovery media** signed with `Windows UEFI CA 2023`.
- **Confirm no device-class blockers**: HP Sure Start firmware, Arm64/Qualcomm, VMware x86 VMs,
  Symantec Endpoint Encryption, Apple T2/Boot Camp.
- **Update all OSes on multi-boot devices** first — revocation can render an un-updated OS unbootable.
- Confirm STEPs 9–13 are compliant fleet-wide before enforcing revocation.

## 9. Verification

1. Lint every script with `PSScriptAnalyzer`.
2. Run each `Discovery.ps1` under 64-bit elevated PowerShell on a UEFI + Secure Boot test device;
   confirm a single clean line of output and the expected token.
3. Dry-run `New-UefiCa2023Baseline.ps1 -WhatIf` against a lab site; confirm the 18 step CIs + the
   coordinated-reboot CI and the three baselines are authored directly in the site (no `.cab`).
4. Pilot-deploy; confirm the report distinguishes `Compliant` / `RebootRequired` / `PatchRequired` /
   `Blocked` / `NotApplicable`.

## 10. Configurable values to confirm before production

- **STEP 1** minimum build/UBR per release — set to your serviced baseline (KB5025885 requires the
  July 8, 2025 monthly update or later).
- **STEP 8** target `AvailableUpdates` staged values (`0x5944` → `0x280`, where `0x280` = revoke + SVN) —
  confirm the rollout stage your environment is enforcing.
- **STEP 5** incompatible-software list — extend beyond Symantec Endpoint Encryption as needed.
- **STEP 6** ESP minimum free-space threshold.
