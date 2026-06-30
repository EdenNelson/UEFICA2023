# Reboot-variant baseline — design (LOCKED)

> Author: design pass with Eden Nelson · Date: 2026-06-25
> Status: **DESIGN LOCKED — not yet implemented.** Batch with the CAB removal and the report-readability
> changes into a single re-sign + rebuild (see §6). Awaiting go-ahead to implement.

## 0. Goal

Ship a **second Configuration Baseline**, almost identical to the main one, whose remediation is allowed to
**reboot** — so it can be deployed to run **inside maintenance windows** and finalize the staged firmware
changes. The existing **main baseline keeps "never reboots"** and is deployed with remediation ON
**outside** maintenance windows (no user interference).

| | Main CB (`UEFI CA 2023 - Secure Boot Rollout`) | Reboot CB (`… (Reboot / Maintenance Window)`) |
|---|---|---|
| Remediation reboots? | No — surfaces `RebootRequired:` | Yes — finalize-staged reboots only |
| Deployment: Remediate noncompliant | On | On |
| Deployment: Allow remediation outside MW | **On** (safe; never reboots) | **Off** (only acts inside a MW) |
| Discovery / gate logic | unchanged | identical |

Both can target the same devices: the reboot variant only *acts* inside a MW, so outside the window the
main baseline does all the non-reboot work and the variant is dormant.

## 1. Locked decisions (2026-06-25)

1. **MW enforcement = deployment setting only.** `Allow remediation outside the maintenance window = Off`
   on the reboot-variant deployment means its remediation only *runs* inside a MW, so any restart it
   triggers is already in-window. No in-script maintenance-window check.
2. **Reboot scope = finalize staged rollout only.** Reboots fire only for the staged-but-unfinalized
   states the main baseline surfaces as `RebootRequired:` — i.e. to finalize a rollout stage that is
   already staged and merely waiting on a restart. No reboot for unrelated/pre-existing pending reboots,
   and no consolidated "reboot whenever anything is pending" CI.
3. **Mechanism = client Reboot Coordinator + in-progress-install guard** (see §3).

## 2. Why this mechanism — research findings (2026-06-25)

There is **no first-class ConfigMgr API for a coordinated reboot from a compliance (DCM) remediation
script.** Established by the research below:

- **Exit code 3010 (soft reboot)** — the native coordinated "reboot required" signal that respects the
  Computer Restart client settings, the MW, and won't fire mid-deployment — is honored only for
  **Application / Package-Program / Software Update** deployments. DCM remediation exit codes do **not**
  feed the client Restart Coordinator. → [AutoIt Consulting](https://www.autoitconsulting.com/site/deployment/sccm-package-program-return-codes-reboot-behaviour/)
- **`CCM_ClientUtilities.RestartComputer()`** (`root\ccm\ClientSDK`) — the Microsoft Learn page is a stub
  (`uint32 RestartComputer()`, no parameters, no Remarks); **no documented MW/coordination/notification
  semantics**. Effectively an immediate client restart. → [MS Learn](https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/sdk/restartcomputer-method-in-class-ccm_clientutilities)
- The genuinely coordinated mechanism is the client **Reboot Coordinator**: `CcmRestart.exe` driven by
  `HKLM\SOFTWARE\Microsoft\SMS\Mobile Client\Reboot Management\RebootData` (`RebootBy`, `NotifyUI`,
  `OverrideRebootWindow`, `PreferredRebootWindowTypes`). It produces the standard CM restart
  countdown/notification and honors the MW — **but driving it from a script is a community-documented
  contract, not an officially supported API.** → [GaryTown](https://garytown.com/trigger-machine-restart-controlled-by-cm-via-powershell), [sccmf12twice](https://sccmf12twice.com/sccm-reboot-decoded-how-to-make-a-pc-cancel-start-extend-or-change-mandatory-reboot-to-non-mandatory-on-the-fly/)
- Microsoft's own deployment guidance: when remediation is allowed outside a MW, "make sure your
  remediation action does not trigger a system reboot." → [MS Learn — maintenance windows](https://learn.microsoft.com/en-us/intune/configmgr/core/clients/manage/collections/use-maintenance-windows)

**Conclusion:** the Reboot Coordinator path is the closest thing to a coordinated reboot available to a CI.
We accept the community-contract caveat and add our own install-in-progress guard for the
"don't reboot mid-install" requirement.

## 3. How the reboot remediation works (per reboot-capable CI)

Each reboot-capable remediation, when it runs (which is only inside a MW by deployment design):

1. **Re-run the same fail-closed prerequisite gate** as the main baseline (unchanged) — never act on a
   device that hasn't passed all prior steps against live state.
2. **Confirm the finalize condition**: the relevant rollout stage is **staged and pending a restart to
   finalize** (e.g. `DetermineIfRebootPending` true AND the stage's staged-marker present). If not staged
   / not pending, no-op.
3. **Install-in-progress guard** (the "don't reboot mid-install" requirement): query the CM client for an
   actively running deployment; if anything is installing, **no-op this cycle** and report why (the next
   MW evaluation retries). *Exact WMI source to be finalized at implementation* — candidates:
   `root\ccm\ClientSDK CCM_ClientUtilities.DetermineIfRebootPending`, in-progress execution state in
   `root\ccm\SoftMgmtAgent` / `CCM_ExecutionRequestEx`, or app/update eval state in `root\ccm\ClientSDK`.
4. **Trigger the Reboot Coordinator** so the user gets the standard CM countdown/notification per the
   Computer Restart client settings: write the `Reboot Management\RebootData` values and run
   `C:\Windows\CCM\CcmRestart.exe`. *(Community contract — verify values/behavior on the CTA client at
   implementation.)*
5. **One line of stdout, exit 0**; idempotent; still **never** reboots outside the gate/condition.

## 4. Which CIs become reboot-capable in the variant

Anchored to the two stage-finalize points (scope decision §1.2):

- **Stage 1 finalize** (after enrollment / `0x5944`): the reboot that makes STEP 09–13 go compliant —
  anchored on **STEP 13 (Servicing complete)**, which is report-only in the main baseline and gains a
  reboot-only remediation here.
- **Stage 2 finalize** (after revocation / `0x280`): the reboot that makes STEP 15/16 go compliant —
  anchored on **STEP 15 (Revocation applied)**, whose main-baseline remediation already stages `0x280`
  (no reboot); the variant adds the finalize-reboot when the stage is staged and pending.

All other CIs are **identical** to the main baseline (report-only or non-reboot remediation). *Exact
step anchoring to be confirmed at implementation against the live `RebootRequired:` surfacing in
STEP 13/15/16/18.*

## 5. Builder changes (implementation outline — not yet done)

In [ConfigMgr/Build/New-UefiCa2023Baseline.ps1](ConfigMgr/Build/New-UefiCa2023Baseline.ps1):

- Emit **both** baselines in one run (a `-RebootVariant` switch or always-both). Reboot variant name:
  `UEFI CA 2023 - Secure Boot Rollout (Reboot / Maintenance Window)`.
- For the reboot variant, attach the **reboot-capable** remediation script (`Remediation.Reboot.ps1`, new
  per finalize step) instead of / in addition to the standard one, only on the §4 finalize CIs.
- Reboot-variant CI names suffixed so the console list distinguishes them, e.g.
  `… (Reboot) - STEP 13: Servicing complete`.
- New reboot remediation scripts get signed by `Tools\Sign-Scripts.ps1` like everything else.

## 6. Sequencing — one rebuild for all three pending changes

These three changes can land together in a single re-sign + rebuild, but that is now just for
convenience — the builder updates existing CIs **in place** (Set-CMComplianceSettingScript +
Set-CMConfigurationItem), so each rebuild bumps the CI revision while preserving CI_ID and compliance
history. Rebuilding does not reset history, so the changes may also be shipped separately:

1. **Remove the CAB** (confirmed earlier) — drop `Export-CMBaseline` / `-ExportPath` / `Build/Export`.
2. **Report-readability** ([REPORT-READABILITY-NOTES.md](REPORT-READABILITY-NOTES.md)) — short rule names,
   de-duplicated rule descriptions, optional severity tiering.
3. **Reboot variant** (this doc).

## 7. Invariant change

This introduces a **scoped exception** to design-invariant #1 ("no reboots in remediation, PERIOD"). The
invariant now reads: **the main baseline never reboots; a separate, MW-scoped reboot variant may reboot —
only to finalize an already-staged rollout stage, only inside a maintenance window, only behind the
fail-closed gate, and only when no CM install is in progress.**

---

## 8. SUPERSEDES §3–§5 — minimal-fork architecture (Eden, 2026-06-25)

Direction: **reuse the CIs we already have; do NOT create a unique CI per step; only fork when actually
required.** ConfigMgr CIs are shared across baselines, so each new baseline is mostly a new *selection*
of existing CIs.

- **Reboot CB** = the existing **18 CIs (shared, unchanged)** + **exactly ONE new CI**: a "Coordinated
  reboot (finalize)" CI. Its discovery returns `Compliant` unless a **finalize-stage** Secure Boot
  servicing reboot is pending (fresh 1800/1801 OR boot-manager-staged `AvailableUpdates`=`0x4100`,
  i.e. a staged stage waiting on a restart — see the task-completion-gated trigger in §11);
  its remediation triggers the coordinated reboot (Reboot Coordinator, §2/§3), MW-gated by the deployment.
  This **replaces** the §4 idea of forking STEP 13 and STEP 15 — those stay shared/unchanged.
- The single reboot CI is the **only new CI created across all three baselines.**

## 9. Variant 3 — Ship Readiness (Red / Green) CB

Help-desk go/no-go for letting a device out the door, knowing orchestration finishes the rollout in the
field. **Binary: Compliant = GREEN = ship; Non-Compliant = RED = hold. No amber.**

**Build = a new baseline that reuses 7 existing CIs — no new CIs, no forks:**

> **01, 02, 03, 04, 05, 06, 18**

Rationale: these are the only steps where **non-compliant ⇒ a person must act** (patch / UEFI / Secure
Boot / eligibility / incompatible software / readiness+ESP / reboot-pending). Everything else is left
**out** of this baseline:

- Rollout-in-flight (08–16: `NotEnrolled`/`NotUpdated`/`NotRevoked`/`NotApplied`/`Pending`) — orchestration
  finishes these, so they must NOT red-light a ship-ready device.
- Auto-remediated (07 task, 14 BitLocker escrow, 17 opt-out) — self-heal with no person/reboot.

"No amber" falls out of the selection: a CI **in** the baseline that's non-compliant = red; a CI **out**
doesn't count. Reboot-pending red is fully covered by **06** (OS pending reboot, CBS/WU/PFRO) + **18**
(Secure Boot servicing reboot, 1800/1801), so 13/15/16 are not needed here.

## 10. Net new artifacts across all three baselines

| Baseline | Composition | New CIs |
|---|---|---|
| Main (existing) | 18 CIs | — |
| Reboot / Maintenance Window | same 18 (shared) + 1 reboot CI | **1** |
| Ship Readiness (Red/Green) | reuse 01,02,03,04,05,06,18 (shared) | **0** |

Total new CIs: **1**. Everything else is reuse + baseline composition.

## 11. Reboot mechanism — LOCKED implementation spec (high confidence, 2026-06-25)

Researched to implementation confidence from the ConfigMgr Reboot Coordinator contract. The *approach* is
high-confidence; exact value tuning is what the pilot proves (the RebootData contract is
community-documented, not an officially supported API). Sources: garytown.com coordinated-restart
function; sccmf12twice "Reboot Decoded"; MS Learn `CCM_ClientUtilities`/`RestartComputer`;
anoopcnair / InformIT `CCM_ExecutionRequestEx`.

**Trigger (discovery)** — non-compliant ONLY when (a) AND (b) hold (this is "finalize a staged stage" only):
- (a) rollout has begun: `HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\UEFICA2023Status` present, AND
- (b) a reboot is pending to finalize a stage the Secure-Boot-Update task has **already processed** — EITHER
  newest System event **1800/1801** newer than `LastBootUpTime` (the STEP-18 freshness guard), OR
  `AvailableUpdates` shows the boot manager staged after the certs applied in-place (cert/KEK bits `0x1844`
  cleared **and** boot-manager bit `0x100` set = the classic **`0x4100`**).

Both signals are **task-completion-gated**: a freshly seeded `0x5944`/`0x280` (the task has not run yet) never
triggers a reboot, so the variant never requests a restart before Microsoft's task is done; the registry signal
also catches an **aged-out 1800**. Canonical predicate = `Test-SecureBootFinalizeRebootPending` in
`SecureBootDetection.reference.psm1`; **STEP-18 reports the identical state** (sole reboot owner — see
DESIGN.md OPEN TODO #3). Keys on Secure-Boot-specific signals — never the unrelated OS pending-reboot
(CBS/WU/PFRO; that stays STEP 06, report-only).

**Remediation — coordinated restart via the client Reboot Coordinator:**
1. **64-bit** (Is64Bit + in-script sysnative guard) so the `…\SMS\Mobile Client` write hits the native
   registry view, not WOW6432Node.
2. Re-confirm the trigger (idempotent; no-op otherwise).
3. **Fail-safe install guard** — do NOT reboot if a CM deployment is active or its state can't be confirmed idle:
   - `root\ccm\SoftMgmtAgent : CCM_ExecutionRequestEx` where `RunningState = 'NotifyExecution'`
   - `root\ccm\ClientSDK : CCM_SoftwareUpdate` with `EvaluationState` 5–11 (downloading…verifying)
   - any hit → `Skipped: … deferring to next MW`; query error → also skip (can't confirm idle).
4. Write `…\Reboot Management\RebootData`, then run `C:\Windows\CCM\CcmRestart.exe`:

   | Value | Type | Set | Meaning |
   |---|---|---|---|
   | RebootBy | QWord | now (UTC unix) | deadline; nonzero = mandatory by then |
   | RebootValueInUTC | DWord | 1 | RebootBy is UTC |
   | NotifyUI | DWord | 1 | standard CM restart notification |
   | HardReboot | DWord | 0 | graceful, not forced |
   | OverrideRebootWindow | DWord | **0** | **respect the maintenance window** |
   | OverrideRebootWindowTime | QWord | 0 | no forced non-closable window |
   | PreferredRebootWindowTypes | MultiString | "4" | MW type |
   | GraceSeconds | DWord | 0 | defer to Computer Restart client settings |

5. One line stdout, exit 0.

**Files:** `ConfigMgr/RebootVariant/CoordinatedReboot/{Discovery.ps1, Remediation.ps1}` (kept OUT of
`Steps/` so the main-baseline sweep never picks it up; the builder adds it to the reboot baseline only).
