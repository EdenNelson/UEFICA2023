# Report readability & clarity notes

> Author: review pass for Eden Nelson · Date: 2026-06-25
> Status: **PROPOSED — reviewed, not yet implemented.** Awaiting direction before any builder edit / rebuild.
> Source: client compliance report `compliance_report.htm` from device **4635-0967-8876**, baseline
> revision 2, evaluated 6/24/2026 (Non-Compliant / Warning: STEP 06, 15, 16).

This captures how to maximize the readability/clarity of the ConfigMgr compliance report. All fixes are
in the **builder** ([ConfigMgr/Build/New-UefiCa2023Baseline.ps1](ConfigMgr/Build/New-UefiCa2023Baseline.ps1));
applying them is a builder edit → re-sign → rebuild (see §4 for the deployment cost).

## 1. Findings (most impactful first)

| # | Issue | Evidence in report | Recommendation | Lever |
|---|---|---|---|---|
| 1 | **Rule Name duplicates the full CI Name** | Detail tables: Rule Name = `UEFI CA 2023 - Secure Boot Rollout - STEP 16: SVN applied equals Compliant`, which is the CI Name verbatim + " equals Compliant" | Drop the baseline prefix from the rule name (Eden's "at minimum"). e.g. `STEP 16: SVN applied — result equals 'Compliant'`, or shorter `Result equals 'Compliant'` | `New-UefiCa2023Baseline.ps1:142` — change `$ManifestItem.CIName` → `$ManifestItem.Name` (or a fixed short string) |
| 2 | **Rule Description is a verbatim copy of the Setting Description** | Non-Compliant Rules tables (STEP 06/15/16): "Setting Description" and "Rule Description" are the same long paragraph; Rule Description just prepends "Expected value: Compliant. " | Make Rule Description a short pass-condition only; keep the full explanation in Setting Description (no duplication) | `New-UefiCa2023Baseline.ps1:143` — replace `"Expected value: Compliant. $($ManifestItem.Description)"` with a one-liner |
| 3 | **Every non-compliant step is severity "Warning"** | Summary + details: STEP 06 (genuine: pending reboot), STEP 15 & 16 (expected mid-rollout) all show identical `Warning` | Tier severity so operators can triage: expected-progression states → Information; real blockers → Warning/Critical | `New-UefiCa2023Baseline.ps1:146` — `NoncomplianceSeverity` is hard-coded `'Warning'`; make it a per-step manifest field |
| 4 | **Setting Name is generic ("Compliance value") on all 18** | Non-Compliant Rules tables, "Setting Name" column | Optional: name it per step (e.g. `STEP 16 result`) so the column is meaningful | `New-UefiCa2023Baseline.ps1:135` — `Name = 'Compliance value'` |
| 5 | **Summary list is not in STEP order** | Summary table runs 18,16,07,14,11,15,04,05,03,13,02,06,08,01,17,12,09,10 | Not controllable via authoring (ConfigMgr orders by its own CI id). Mitigation already in place: zero-padded `STEP NN` lets a human sort. Low priority. | n/a |

## 2. Detail on the two big wins

**Finding 1 — rule name.** `$ci.CIName = "$ProjectPrefix - $($ci.Name)"` (line 111), and the rule is named
`"$($ManifestItem.CIName) equals Compliant"` (line 142). So the rule name is the entire CI name again. In
the report the rule already renders *underneath* its CI, so the prefix carries no information there.
Recommended: `RuleName = "$($ManifestItem.Name) — result equals 'Compliant'"` → e.g.
`STEP 16: SVN applied — result equals 'Compliant'`. (If you want it even tighter, a fixed
`Result equals 'Compliant'` reads fine since the CI heading already names the step.)

> Note: the **CI Name** keeps its full `UEFI CA 2023 - Secure Boot Rollout - STEP NN:` prefix on purpose —
> earlier operator feedback (TEST-NOTES §7) was that bare `STEP NN` names are too generic in the console CI
> list. So the dedup target is the **rule name and rule description**, not the CI name. Shortening the CI
> name too would partially reverse that decision — flag separately if wanted.

**Finding 2 — description duplication.** Setting Description (line 136) and Rule Description (line 143) are
the same paragraph. Proposed split:
- **Setting Description** (unchanged): what is tested · what a non-compliant value means · how to fix.
- **Rule Description** (new, short): `Compliant when the discovery script's Current Value equals 'Compliant'. See the setting description for what is tested and how to fix.`

This removes a full duplicated paragraph from every non-compliant rule row — the single biggest density win
in the report.

## 3. Severity tiering (Finding 3 — needs an Eden decision)

Today the device shows **Non-Compliant / Warning** with 3 failing rules, but only **STEP 06** is a real
"do something" state (`RebootRequired: OS reboot pending`). **STEP 15** (`NotRevoked`) and **STEP 16**
(`NotApplied`) are the *expected* state of a device that simply hasn't reached the (gated, deliberate)
revocation/SVN stage yet — by design, per the locked full-rollout end-state. At fleet scale, every
in-progress device will read the same Warning as a genuinely broken one.

Proposed mapping (only if you want triage-by-severity — this is presentation, it does not change the
locked rollout design):

| Severity | Steps / states |
|---|---|
| Information | expected progression not-yet-done: STEP 09–13, 15, 16 when value is `NotUpdated`/`NotRevoked`/`NotApplied`/`Pending` |
| Warning | readiness/action states: STEP 06 `RebootRequired`, STEP 18, STEP 07/08/14 needing remediation |
| Critical/Error | hard blockers: STEP 04 `Blocked:`, STEP 05 incompatible software, STEP 17 firmware errors |

Caveat: ConfigMgr severity is **per CI/rule**, not per returned token — a single CI can't emit different
severities for different values without splitting it. So a clean implementation tiers **per step** (one
severity per CI), not per token. If per-token severity is required, that's a structural change (more CIs)
and should be decided explicitly.

## 4. Deployment cost of these changes

- All four levers are in the builder; no per-step Discovery/Remediation script changes needed.
- After editing the builder: **re-sign** (`Tools\Sign-Scripts.ps1`) then **rebuild** against site CTA.
- The builder's upsert path now updates each CI **in place** (Set-CMComplianceSettingScript +
  Set-CMConfigurationItem), so a rebuild bumps the CI revision while **preserving CI_ID and per-CI
  compliance history**; clients re-evaluate the latest revision on their next cycle. There is no longer a
  history-reset cost, so these changes need not be batched — though grouping them into one rebuild is still
  tidier.

## 5. Validation observation (not a defect)

The report is independent evidence the baseline behaves correctly on a **real client** at an earlier rollout
state than the lab VM: STEP 06 caught a genuine pending OS reboot; STEP 15/16 correctly report the device
has not been revoked/SVN'd; the other 15 CIs are Compliant including the gated enrollment driver (STEP 08).
Tokens are clear and operator-actionable (`RebootRequired: OS reboot pending …`,
`NotRevoked: … not yet present in DBX`, `NotApplied: SVN update (event 1042) not recorded`). The
Current Value column is the strongest part of the report and needs no change.

## 6. Open decisions before implementing

1. Rule name target: `STEP NN: <name> — result equals 'Compliant'` (keeps step anchor) **vs** bare
   `Result equals 'Compliant'`. (Recommend the former.)
2. De-duplicate Rule Description? (Recommend yes.)
3. Severity tiering: do it now, or leave all `Warning`? (Recommend yes, per-step, per §3.)
4. Rename the per-CI Setting Name from `Compliance value`? (Optional, low value.)
