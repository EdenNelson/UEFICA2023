# Remediation design — UEFI CA 2023 baseline (test + remediate)

> Author: Eden Nelson · Date: 2026-06-24
> Status: **IMPLEMENTED 2026-06-24 — remediating CIs built and provider-verified in ConfigMgr site `CTA`.**

## 0. What changed

The baseline is no longer report-only. Eden's directive (2026-06-24):

> "Test **and** remediate, in any way possible **unless that's a reboot**. ALL prior
> prerequisites must be passed before proceeding to the next step. PERIOD. Must be enterprise ready."

This supersedes the old invariants 1 & 2 (report-only except STEP-07; never drive the update).
See `memory/feedback_design_invariants.md` rules 1, 2, 2a.

## 1. Core rules

1. **Remediate wherever a non-reboot remediation exists.** The only action never taken is a reboot.
   A required restart is surfaced (`RebootRequired:` / STEP-18), never actioned.
2. **The baseline may drive the rollout** (stage the cert update), including the irreversible
   `0x80` DBX revocation — but only behind the gate (rule 3).
3. **Strict prerequisite gate (PERIOD).** A step's remediation runs ONLY when **every prior step
   is compliant, re-verified against live device state at remediation time** — never trusting a
   cached result. No step advances on a device that hasn't passed all steps before it.
4. Unchanged: one line of stdout per script · self-contained (no runtime dot-sourcing) · 64-bit
   relaunch where `Get-SecureBootUEFI` is used · signed + timestamped before running · never
   hand-edit SIG blocks.

## 2. Gate mechanism (the hard part)

ConfigMgr CIs evaluate **independently and in no guaranteed order**, and the rollout is inherently
**multi-reboot** (each stage needs the servicing task + a reboot to take effect). So:

- **The gate lives inside each remediation.** Before acting, a remediation re-runs the predicate
  logic for steps `1..N-1` against live state (registry / UEFI / events / BitLocker). If any prior
  step is non-compliant, the remediation **no-ops and reports why** (exit 0, one line). It never
  trusts breadcrumbs.
- **The driver stages incrementally.** The driver remediation computes the highest stage whose
  **entire** prior chain is green and which is not yet applied, then stages **exactly that one**
  (`AvailableUpdates` + start task). It never skips ahead. The reboot to apply is surfaced; the next
  eval cycle (post-reboot) advances one more stage. This makes the gate naturally enforce the
  interlock Microsoft already requires (`0x5944` → `0x80` → `0x200`).
- **Source of truth = the reference module.** The canonical predicates live in
  `ConfigMgr/Common/SecureBootDetection.reference.psm1`; the builder inlines them into each
  remediation at authoring time (self-contained at runtime). The gate that reads UEFI variables
  carries the `sysnative` 64-bit relaunch guard.
- **Safe protective prerequisites are not blocked by the chain.** STEP-07 (enable task) and STEP-14
  (escrow recovery key) are themselves prerequisites; they run to *satisfy* the gate. Blocking them
  on downstream steps would deadlock the rollout.

### 2.1 Per-round loop (the logic tree)

Each ConfigMgr evaluation cycle is one **round**. Walk the chain in order; the first non-compliant
step decides the action, and the device climbs one round at a time:

```
test(step)
├─ COMPLIANT ───────────────────────────► advance to next step
└─ NOT COMPLIANT → what does it need?
   ├─ Remediation (non-reboot fix, prereqs incl. all prior steps met)
   │      └─► run remediation  (enable task · escrow key · WinCsFlags /apply · clear opt-out · …)
   ├─ Reboot (fix is staged, needs a restart to take effect)
   │      └─► SURFACE "RebootRequired"   (never auto-reboot)
   └─ External (OEM PK-signed KEK · firmware · OS patch)
          └─► SURFACE the blocker
                              │
   next round: re-test from the top ◄────┘   (repeat until fully compliant)
```

A step never advances until everything before it is green; reboots are shown, never performed; the
next round re-tests so the device progresses as each blocker clears.

## 3. Per-step remediation matrix

| Step | Test | Remediation | Gate | Reboot to take effect |
|---|---|---|---|---|
| 01 Patchable build | OS UBR ≥ min | ❌ none (CU install needs reboot) — report | — | n/a |
| 02 UEFI booted | firmware mode | ❌ none (firmware/convert) — report | — | n/a |
| 03 Secure Boot on | SB enabled | ❌ none (firmware) — report | — | n/a |
| 04 Device eligible | intrinsic | ❌ none — report | — | n/a |
| 05 No incompatible boot SW | bad SW absent | ⚠️ report by default (per-product uninstall is risky; opt-in only) | — | maybe |
| 06 Update readiness | ESP free space etc. | ⚠️ report by default (ESP cleanup risky; opt-in only) | — | n/a |
| 07 Servicing task | task enabled | ✅ enable/create task **(exists today)** | none (prereq) | no |
| 14 BitLocker key safeguarded | recovery protector exists | ✅ add RecoveryPassword protector + escrow to AD/Entra | none (prereq) | no |
| 08 Driver | enrollment state | ✅ `WinCsFlags /apply F33E0C8E002` (cert enrollment) | **{1–7,14}** | yes (surfaced) |
| 09–13 KEK/DB/servicing | firmware cert state | ↳ no own write; satisfied by the STEP-08 driver + reboot | via driver | yes |
| 15 Revocation (DBX) | 2011 PCA revoked | ✅ `AvailableUpdates=0x280` — **IRREVERSIBLE** (revoke + SVN) | **{1–7, 9–13, 14}** | yes |
| 16 SVN applied | anti-rollback | ↳ covered by STEP-15's `0x280` write (no own remediation) | via STEP-15 | yes |
| 17 No blocking errors | blockers | ✅ clear `HighConfidenceOptOut` (set 0) | **{1–7,14}** | no |
| 18 Reboot status | reboot pending | ❌ excluded by rule (reboot) — surface only | — | — |

## 4. Enterprise requirements (every remediation)

- **Idempotent** — running when already-good is a no-op; safe to re-run every eval cycle.
- **Deterministic & bounded** — no prompts, no loops, no network waits beyond a short timeout;
  bounded event queries; no reboot.
- **One line of stdout**, meaningful exit code (0 = success/handled, non-0 = genuine failure).
- **Audit breadcrumb (optional)** — write outcome + timestamp to
  `HKLM\…\UefiCa2023Baseline\StepNN\LastRemediation` for reporting (read-only signal; the gate still
  re-verifies live state, never the breadcrumb).
- **Signed + timestamped**; **never** `-ExecutionPolicy Bypass`; runs as SYSTEM.
- **Self-contained**; 64-bit relaunch where UEFI reads are needed.

## 5. Decisions needed before building the driver (recommendation in **bold**; will proceed on these unless redirected)

**5a — Pilot gating — RESOLVED (Eden, 2026-06-24): no pilot gate.** Every compatible device is
forced once it passes the full chain; the chain **is** the "good state before proceeding" test. The
safeguard that replaces a pilot is a **fail-closed gate**: any prerequisite that cannot be positively
verified (unreadable value, ambiguous state, error) **blocks** progress — never fail-open.

Because there is no pilot backstop, the gate's correctness is the whole safety margin. The real
prerequisite to enabling forcing is therefore that the gating steps actually detect risk — in
particular the three steps that still have **unset configurables** (project remaining-work list):

| Step | Unset value | Why it gates safety |
|---|---|---|
| 01 PatchableBuild | MinUBR (July 8 2025 CU) | servicing code must exist before enrollment means anything |
| 05 NoIncompatibleBootSoftware | incompatible-software list | **boot-compat** — forcing revocation past an empty list can brick a device |
| 06 UpdateReadiness | ESP free-space threshold | staging fails / loops without ESP headroom |

These must be set before forcing is turned on. STEP-05 especially: an empty list = a blind gate.

**5b — Control model — RESOLVED (Eden, 2026-06-24): Microsoft-managed via `WinCsFlags /apply`.**
The cert-update **driver remediation is `WinCsFlags /apply F33E0C8E002`**, run whenever Microsoft's
runtime requirements for that command AND the full prior chain are met. The compliance chain paces
the rollout — each round: test → if not compliant, remediate (or surface a reboot) → re-test next
round (see §2.1). Microsoft applies the staged mitigations after enrollment; each stage's reboot is
surfaced, never actioned.

Consequence: STEP-17's `HighConfidenceOptOut` does **not** invert. Because we *want* the managed
apply to proceed, `HighConfidenceOptOut=1` is correctly a blocker, and STEP-17's remediation is to
**clear it (set 0)**. The per-step chain gate (especially STEP-04/05/06/14) is still what guards the
device before `/apply` enrolls it toward the irreversible revocation.

## 6. Build result (completed 2026-06-24)

Completed:

1. STEP-08 driver remediation (`WinCsFlags /apply`) exists and is gated.
2. STEP-14 remediation adds/escrows a recovery-password protector.
3. STEP-15 remediation stages the revocation/SVN path only after prerequisites pass.
4. STEP-17 remediation clears `HighConfidenceOptOut` only when entry gates pass.
5. Builder attaches remediation scripts to STEP 07, 08, 14, 15, and 17 and marks remediation supported.
6. All 34 PowerShell files are signed and parse clean.
7. Live ConfigMgr provider verification passed: 18 prefixed CIs, one script setting/rule per CI,
   real descriptions, Windows 10/11 client platform scope, and remediation only on the five intended CIs.

## 7. Out of scope here

`ExampleRolloutScripts/` (orchestrator/collector/aggregator) already drive WinCS/AvailableUpdates for
the *separate* controlled rollout. If the baseline becomes the driver per §5b, we reconcile overlap
with the orchestrator in a follow-up so the two mechanisms don't fight.
