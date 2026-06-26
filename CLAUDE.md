# CLAUDE.md — UEFI CA 2023 baseline: canonical design spec

**This file is the authoritative source of truth for the design.** It is auto-loaded every session and
is harness-agnostic (any AI/teammate reads it). If something here conflicts with a comment or an older
doc, **this file wins**. Do not re-litigate the locked invariants below without Eden explicitly asking.

## What this is
A ConfigMgr **Configuration Baseline** for the Secure Boot **UEFI CA 2023** rollout
(CVE-2023-24932 / KB5025885) on Windows 10/11 clients. 18 step CIs + 1 reboot-variant CI, composed into
three baselines. Each CI is a script setting with a value rule "the script returns `Compliant`".
It is **test + remediate** (not report-only).

## LOCKED design invariants (do not break)
1. **Remediate wherever possible; the only action never taken in the MAIN baseline is a reboot.** A needed
   restart is surfaced as a `RebootRequired: …` token, never actioned.
1a. **Scoped reboot exception:** a *separate* reboot-variant baseline MAY reboot — only to finalize an
   already-staged stage, only inside a maintenance window, behind the same fail-closed gate, only when no
   CM install is in progress. Mechanism: client **Reboot Coordinator** (`CcmRestart.exe` +
   `Reboot Management\RebootData`), NOT exit-3010, NOT a bare force-restart. The main baseline still never reboots.
2. **Driving the cert update is allowed, but only behind the gate (2a)** — may write `AvailableUpdates` /
   run `WinCsFlags`, including the irreversible `0x80` DBX revocation.
2a. **Strict prerequisite gate — fail-closed, non-negotiable.** A step's remediation runs ONLY when EVERY
   prior step is compliant, **re-verified against LIVE device state at remediation time** (never cached /
   breadcrumb). The driver stages **incrementally** — applies only the next stage whose full prior chain is
   green, never skipping; the resulting reboot is surfaced, not actioned. Any prerequisite that cannot be
   **positively** verified **blocks** progress. There is **no separate pilot gate** — the chain IS the gate;
   every compatible device is forced once it passes.
   - **Safe protective prerequisites run UNGATED by the chain** (STEP-07 enable task, STEP-14 escrow, and the
     planned BitLocker-resume). They exist to *satisfy* the gate, so chaining them would deadlock — and a
     protective action (key escrow, re-enabling encryption, enabling the task) must never be withheld because
     some unrelated step is red. Their only guard is their own narrow safety condition (see the table).
3. **One line of stdout per Discovery.ps1.** Rule = value `Equals 'Compliant'` (String). A not-applicable
   condition returns `Compliant` — the *owning* gate (STEP 2/3/4) reports the real finding; no double noise.
3a. **Single-finding-per-rule (the reporting reality).** ConfigMgr's compliance report/console surface the
   **RULE** (its name + description) and severity — **NOT** the string the script returns (that token only
   lives in client DCM logs / state-message detail). Therefore each CI's non-compliant rule must map to **one
   identifiable finding = one question about one subsystem.** Multiple *status answers to one question* are
   fine (e.g. STEP-13 Pending/RebootRequired/NotStarted). Bundling *independent subsystems* under one rule is
   NOT (the description is then forced to hedge "could be A or B"). If a CI needs to report independent
   findings, give it **multiple settings/rules** (one per finding) — see STEP-06.
4. **Self-contained scripts.** ConfigMgr runs each script standalone; nothing dot-sources
   `ConfigMgr/Common/SecureBootDetection.reference.psm1` at runtime — helpers are **inlined**. That psm1 is the
   CANONICAL copy of the shared logic (gate, detection); keep the inlined copies in sync with it.
5. **64-bit relaunch required in STEP-09/10/11/12/15** (they call `Get-SecureBootUEFI`). Keep the `sysnative`
   `-EncodedCommand` guard. Registry/event/CIM/BitLocker steps run fine in 32-bit and need no guard.
6. **Scripts MUST be signed before running.** Enterprise policy is AllSigned — **no bypass** (`-ExecutionPolicy
   Bypass`, `Set-ExecutionPolicy`, `-NoProfile` workarounds are forbidden). Sign with cert
   `Cert:\CurrentUser\My\5DDA731485FA5A0CEAE0BF00D87AB19757F8F30D` (CN=Eden Nelson), timestamp
   `http://timestamp.digicert.com`, via `Tools/Sign-Scripts.ps1`. Re-sign after every edit before running.
7. **Never hand-edit the `# SIG # Begin signature block`.** `Set-AuthenticodeSignature` owns it.

## Per-step gate classification (the part that keeps getting re-derived — here it is, canonical)
| Class | Steps | Behavior |
|---|---|---|
| **Report-only** (test, no remediation) | 01, 02, 03, 04, 05, 06, 09, 10, 11, 12, 13, 16, 18 | discovery only |
| **Chain-gated remediation** (fail-closed; fires only when full prior chain verifies LIVE) | 08 (enroll: `WinCsFlags /apply --key F33E0C8E002`, gate {1–7,14}), 15 (revoke+SVN: `AvailableUpdates=0x280` then run the task, gate {1–7,9–13,14}), 17 (clear `HighConfidenceOptOut`, gate {1–7,14}) | remediate behind the gate; surface any reboot |
| **Safe prerequisite — UNGATED by the chain** | 07 (enable Secure-Boot-Update task), 14 (BitLocker recovery-key escrow), **planned: BitLocker-resume** | remediate whenever needed; guarded only by its own narrow safety condition, never the chain |
| **Reboot variant (separate baseline only)** | CoordinatedReboot CI | finalize-only, MW-gated restart via Reboot Coordinator |

> Why this table matters: when adding/altering a remediation, **first decide its class here.** A protective
> fix (escrow, resume encryption, enable a task) is a *safe prerequisite* → ungated. A firmware-advancing or
> irreversible action → chain-gated, fail-closed.

## KB5025885 / Secure Boot facts (verified vs the KB + playbook, 2026-06-26)
- **Success events (canonical, System log):** `1036` DB updated · `1799` boot manager applied · `1037` DBX
  revocation (untrust Windows Production PCA 2011) · `1042` SVN. **Reboot pending:** `1800`/`1801` (only count
  when newest is AFTER `LastBootUpTime`). **Blockers:** `1803` missing OEM PK-signed KEK · `1802` known issue
  (`KI_<n>` in SkipReason) · `1795`/`1796` firmware error. (The MS sample detection also uses `1801` initiated
  / `1808` completed — NOT in the KB event table; our CIs use the canonical KB IDs and are correct.)
- **Registry (`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot`):** `AvailableUpdates` values — `0x5944`
  enroll (DB + boot mgr), `0x80` revoke DBX, `0x200` SVN, **`0x280 = 0x80|0x200`** (revoke+SVN in one write).
  Per the KB **April-2026 changelog**, boot-manager `0x100` is now applied automatically. Apply pattern: set
  `AvailableUpdates` → `Start-ScheduledTask \Microsoft\Windows\PI\Secure-Boot-Update`. STEP-08 instead uses
  `WinCsFlags /apply` (the WinCS path). `AvailableUpdatesPolicy` (ADMX/GPO) is the **orchestration layer's**
  mechanism (see `ExampleRolloutScripts/`), NOT the CI layer.
- **Servicing key (`…\SecureBoot\Servicing`):** `UEFICA2023Status` (=`Updated` when stage-1 done),
  `UEFICA2023Error`/`UEFICA2023ErrorEvent` (persist after events age out). `…\Servicing\DeviceAttributes\
  CanAttemptUpdateAfter` = FILETIME backoff. `…\SecureBoot\HighConfidenceOptOut`, `…\MicrosoftUpdateManagedOptIn`.
- **Certs:** 1P always required — `Windows UEFI CA 2023` (db) + `Microsoft Corporation KEK 2K CA 2023` (KEK).
  3P required ONLY if db trusts `Microsoft Corporation UEFI CA 2011` → then need `Microsoft UEFI CA 2023` +
  `Microsoft Option ROM UEFI CA 2023`. Revocation proof = `Windows Production PCA 2011` present in DBX.

## Builder & live-site facts
- **Builder** `ConfigMgr/Build/New-UefiCa2023Baseline.ps1`: idempotent **in-place** CI updates
  (`Set-CMComplianceSettingScript` + `Set-CMConfigurationItem` — CI_ID + per-CI compliance history preserved);
  supports **multi-setting CIs** via `SettingSpecs` with structure-aware in-place-vs-recreate (if existing
  setting names don't all match desired → detach from baselines + remove + recreate that one CI); baseline
  membership set idempotently via Clear+Add. Run: `.\New-UefiCa2023Baseline.ps1 -SiteCode CTA
  -ProviderMachineName sccm-mp-02.intra.cascadetech.org` (add `-WhatIf` to dry-run).
- **Live (site CTA, as of 2026-06-26):** main baseline **`UEFI CA 2023 - Secure Boot Rollout` CI_ID 17654147,
  v43**; plus `… (Reboot - Maintenance Window)` and `… (Ship Readiness)`. STEP-06 is **CI_ID 17654705** with
  two settings/rules (Pending reboot; ESP free space). Ship-readiness steps = 1–6, 18.
- **Workstation** `EN-DEV-NWRESD-0`: ConfigMgr console local; CMSite drive `CTA` auto-resolves on module import.
- **Test:** `Tools/Invoke-TestSuite.ps1` (elevated) runs every `ConfigMgr/Steps/**/Discovery*.ps1` in a child
  host, checks the one-line contract, runs PSScriptAnalyzer. Current: **19/19 PASS**; 0 lint errors, only
  by-design warnings (`Write-Host` in builder, one `ProviderMachineName` false positive).

## OPEN TODO (next work — detail in HANDOFF.md §8.6)
1. **BitLocker protection-health (NEW):** clients are BitLocker+MBAM managed; the transition can leave BitLocker
   **suspended** (PCR[7] changes on a DB/DBX update). Today STEP-14 treats `ProtectionStatus=Off` as "not
   protected → Compliant", so a *suspended-but-encrypted* device reads green and is skipped. Add a check
   (encrypted via `VolumeStatus` but `ProtectionStatus=Off` / `GetSuspendCount()>0`) + remediation
   `Resume-BitLocker`. **Class = safe prerequisite (UNGATED by the chain)**; guard ONLY on "no finalize reboot
   pending" (resuming mid-pending re-seals PCR[7] → fleet-wide recovery prompts).
2. **MBAM escrow:** AD escrow is fine to KEEP; additionally ensure **MBAM has the CURRENT key, especially after
   a rotation** (STEP-14 adding a fresh protector / post-recovery / policy rotation). Make "current key in MBAM"
   a real STEP-15 prerequisite. Confirm the supported MBAM read/force-escrow mechanism before coding (do not
   invent cmdlets).
3. **Cross-CI `RebootRequired` double-noise (decision):** STEP-13/15/16 each emit `RebootRequired` while STEP-18
   owns "reboot pending." Decide whether STEP-18 is sole owner.
4. **Pre-existing:** finalize configurables (STEP-05 incompatible-software list, STEP-06 `$MinEspFreeMB`=50,
   STEP-08 staged values); pilot deploy + confirm tokens in reports; complete the pre-revocation safety
   checklist before enabling `0x80`/`0x200`.

## Git
Repo `EdenNelson/UEFICA2023` (Eden solely owns it — no PR ceremony needed; commit to `main` directly is fine).
Latest cohesive work is on branch `secureboot-baseline-test-remediate-step06` (commit `ad00e8f`) + later
HANDOFF/CLAUDE doc edits.

## Where the long-form design lives
- `REMEDIATION-DESIGN.md` — the test+remediate plan & gate. `REBOOT-VARIANT-DESIGN.md` — reboot variant.
- `HANDOFF.md` — cross-harness operational notes (§8 = live-site access; §8.6 = current open items).
- `REPORT-READABILITY-NOTES.md`, `REVIEW-NOTES.md`, `TEST-NOTES.md`, `PLAN.md` — supporting detail.
