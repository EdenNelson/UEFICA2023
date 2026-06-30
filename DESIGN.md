# DESIGN.md — UEFI CA 2023 baseline: canonical design spec

**This is the project's authoritative, harness-agnostic source of truth.** The per-tool shim files
(`CLAUDE.md`, and later `AGENTS.md`, `copilot-instructions.md`) all redirect here. If a code comment or an
older doc conflicts with this file, **this file wins.** Do not re-litigate the locked invariants below
without the owner (Eden) explicitly asking.

## What this is
A ConfigMgr **Configuration Baseline** for the Secure Boot **UEFI CA 2023** rollout
(CVE-2023-24932 / KB5025885) on Windows 10/11 clients. 20 step CIs + 1 reboot-variant CI, composed into
four baselines (built live to site CTA 2026-06-29: Main 20 CIs, Reboot-MW 21, Ship-Readiness 7,
Enrolled-Hardening-Pending 9). Each CI is a script setting with a value rule "the script returns `Compliant`".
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
| **Chain-gated remediation** (fail-closed; fires only when full prior chain verifies LIVE) | 08 (enroll: `WinCsFlags /apply --key F33E0C8E002`, gate {1–7,14}), 15 (revoke+SVN: `AvailableUpdates=0x280` then run the task, gate {1–7,9–13,14,20}), 17 (clear `HighConfidenceOptOut`, gate {1–7,14}) | remediate behind the gate; surface any reboot |
| **Safe prerequisite — UNGATED by the chain** | 07 (enable Secure-Boot-Update task), 14 (BitLocker recovery-key protector + AD/Entra escrow), 19 (resume suspended BitLocker protection; guard = no finalize reboot pending), 20 (current key escrowed to MBAM/CM recovery service; AD fallback) | remediate whenever needed; guarded only by its own narrow safety condition, never the chain |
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
- **BitLocker/MBAM (transition safety, verified live on the good VM 2026-06-29):** clients are CM BitLocker
  Management (MBAM-successor) managed. **Suspend detection (STEP-19):** `Get-BitLockerVolume` →
  `ProtectionStatus=Off` while `VolumeStatus≠FullyDecrypted` = suspended/unprotected; `Win32_EncryptableVolume.
  GetSuspendCount()` is **NOT_SUPPORTED (0x80070032)** on build 26100 — do NOT depend on it. **Escrow ledger
  (STEP-20):** the agent records per-protector escrow at `HKLM\SOFTWARE\Microsoft\CCM\BLM\Escrowed\
  {KeyProtectorId}\KeyEscrowed=1` (+`LastEscrowTime`, Unix epoch UTC). This key is **Registry64-only** (absent
  from the 32-bit view → read via `OpenBaseKey(…,Registry64)`). Keyed by protector GUID, so intersecting it with
  the LIVE recovery-password protector IDs proves the *current* key is escrowed — that is the currency/freshness
  guarantee (no DCM `SMS_DesiredConfiguration` GUID-matching, no forced re-eval, no `ccmexec` restart needed).
  Since CM 2103, BitLocker Management does **not** use the legacy MBAM site — never run `Invoke-MbamClientDeployment.ps1`.

## Builder & live-site facts
- **Builder** `ConfigMgr/Build/New-UefiCa2023Baseline.ps1`: idempotent **in-place** CI updates
  (`Set-CMComplianceSettingScript` + `Set-CMConfigurationItem` — CI_ID + per-CI compliance history preserved);
  supports **multi-setting CIs** via `SettingSpecs` with structure-aware in-place-vs-recreate (if existing
  setting names don't all match desired → detach from baselines + remove + recreate that one CI); baseline
  membership set idempotently via Clear+Add. Run: `.\New-UefiCa2023Baseline.ps1 -SiteCode CTA
  -ProviderMachineName sccm-mp-02.intra.cascadetech.org` (add `-WhatIf` to dry-run).
- **Live (site CTA, as of 2026-06-29):** main baseline **`UEFI CA 2023 - Secure Boot Rollout` CI_ID 17654147,
  v45** with **20 CIs**; plus `… (Reboot - Maintenance Window)` (21 CIs), `… (Ship Readiness)` (7 CIs), and
  `… (Enrolled - Hardening Pending)` **CI_ID 17655133** (9 CIs = steps 1–4, 9–13: on CA 2023 but NOT hardened).
  STEP-06 is **CI_ID 17654705** (two settings/rules: Pending reboot; ESP free space). **STEP-19 = CI_ID 17655080**
  (BitLocker protection active), **STEP-20 = CI_ID 17655084** (BitLocker key in MBAM) — both remediating, Is64Bit,
  added 2026-06-29. Ship-readiness steps = 1–6, 18.
- **Workstation** `EN-DEV-NWRESD-0`: ConfigMgr console local; CMSite drive `CTA` auto-resolves on module import.
- **Test:** `Tools/Invoke-TestSuite.ps1` (elevated) runs every `ConfigMgr/Steps/**/Discovery*.ps1` in a child
  host, checks the one-line contract, runs PSScriptAnalyzer. Current: **21/21 PASS** (64-bit and 32-bit);
  0 lint errors, only by-design warnings (`Write-Host` in builder, one `ProviderMachineName` false positive).

## OPEN TODO (next work — detail in HANDOFF.md §8.6)
1. **[DONE 2026-06-29] BitLocker protection-health → `STEP-19-BitLockerProtectionActive`.** Detects encrypted-but-
   `ProtectionStatus=Off` (suspended) via `Get-BitLockerVolume` (NOT `GetSuspendCount()` — unsupported on 26100);
   remediation `Resume-BitLocker` guarded ONLY on "no finalize reboot pending." Safe prerequisite, UNGATED.
2. **[DONE 2026-06-29] MBAM escrow → `STEP-20-BitLockerKeyInMbam`.** Confirms the CURRENT recovery key is escrowed
   to the CM recovery service via the client ledger `CCM\BLM\Escrowed\{KeyProtectorId}\KeyEscrowed=1` (keyed by
   protector GUID = currency proof; no force-escrow cmdlet needed — the agent escrows on its cycle). MBAM primary;
   AD/Entra is the secondary fallback in remediation (a no-LoS AD failure is not non-compliant when MBAM holds the
   key); "no MBAM" = AD-required. Added to STEP-15's revocation gate (fail-closed). Safe prerequisite, UNGATED.
   - **Built live to CTA 2026-06-29** (STEP-19=CI_ID 17655080, STEP-20=CI_ID 17655084; Main baseline v45 / 20 CIs).
     Still optional next: make STEP-14's own AD-rotation/escrow flow MBAM-currency-aware (STEP-20 now covers the
     revocation gate); decide whether STEP-19/20 also belong in the STEP-08 entry gate; pilot-deploy + confirm report tokens.
3. **[DONE 2026-06-30] Cross-CI `RebootRequired` double-noise — RESOLVED: STEP-18 is the SOLE owner of
   "Secure Boot servicing reboot pending."** STEP-18 and the reboot-variant CoordinatedReboot CI now share a
   **task-completion-gated** finalize-reboot predicate (canonical in `SecureBootDetection.reference.psm1` =
   `Test-SecureBootFinalizeRebootPending`: rollout started AND [fresh 1800/1801 OR boot-manager-staged
   `AvailableUpdates`=`0x4100`, i.e. cert/KEK bits `0x1844` cleared + boot-mgr `0x100` set]). It NEVER fires on a
   freshly-seeded `0x5944`/`0x280` before the Secure-Boot-Update task has run (no premature reboot), and the
   registry signal also catches an aged-out 1800. STEP-13/15/16 no longer emit `RebootRequired` — each reports
   only its own subsystem (`Pending`/`NotStarted`, `NotRevoked`, `NotApplied`); pass/fail is unchanged (those
   were already non-compliant tokens).
4. **Pre-existing:** finalize configurables (STEP-05 incompatible-software list, STEP-06 `$MinEspFreeMB`=50,
   STEP-08 staged values); pilot deploy + confirm tokens in reports; complete the pre-revocation safety
   checklist before enabling `0x80`/`0x200`.

## Git
Repo `EdenNelson/UEFICA2023` (Eden solely owns it — no PR ceremony needed; commit to `main` directly is fine).

## Where the long-form design lives
- `REMEDIATION-DESIGN.md` — the test+remediate plan & gate. `REBOOT-VARIANT-DESIGN.md` — reboot variant.
- `HANDOFF.md` — cross-harness operational notes (§8 = live-site access; §8.6 = current open items).
- `REPORT-READABILITY-NOTES.md`, `REVIEW-NOTES.md`, `TEST-NOTES.md`, `PLAN.md` — supporting detail.
