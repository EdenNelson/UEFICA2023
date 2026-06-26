# Review notes - ConfigMgr baseline compatibility

Date: 2026-06-23; updated 2026-06-24 after live ConfigMgr rebuild

Current status update:
- The old packaging concerns in this review have been resolved. The builder now creates 18 script CIs,
  including STEP 08, by using supported ConfigMgr cmdlets instead of direct `SDMPackageXML` mutation.
- The live site `CTA` contains baseline `UEFI CA 2023 - Secure Boot Rollout` (`CI_ID 17654147`) with
  18 provider-verified prefixed CIs and 0 old unprefixed generated CIs.
- CI, setting, and rule descriptions now contain real per-step explanations; supported platforms are
  Windows 10/11 clients only; remediation is enabled only on STEP 07/08/14/15/17.

Scope reviewed:
- `ConfigMgr/Build/New-UefiCa2023Baseline.ps1`
- `ConfigMgr/Steps/*`
- `ConfigMgr/Common/SecureBootDetection.reference.psm1`
- relevant example rollout/detection scripts that consume event-log data

## Findings

1. Event-log freshness was the main correctness risk; resolved in the shipping CIs.

   The ConfigMgr CIs and example collector use bounded `Get-WinEvent -MaxEvents 50`, so the queries are not unbounded scans. The original review found several checks that treated any matching System event as current state:

   - `ConfigMgr/Steps/STEP-13-ServicingComplete/Discovery.ps1:28-45`
   - `ConfigMgr/Steps/STEP-15-RevocationApplied/Discovery.ps1:27-38`
   - `ConfigMgr/Steps/STEP-16-SVNApplied/Discovery.ps1:31-46`
   - `ConfigMgr/Steps/STEP-17-NoBlockingErrors/Discovery.ps1:30-66`
   - `ExampleRolloutScripts/Detect-SecureBootCertUpdateStatus.ps1:337-493`

   2026-06-24 update: the shipping CIs now apply the freshness/supersedence fixes described in
   the Resolution section below. The remaining caveat is limited to the example collector/aggregator
   scripts, which are not part of the deployed compliance baseline.

   Historical impact before the CI fix:
   - Old `1800/1801` events can make STEP 13/15/16 report `RebootRequired` after a reboot already satisfied the event.
   - Old `1802/1803` events can keep STEP 17 reporting `KnownIssue` or `MissingKEK` after the condition has changed.
   - The example collector exports stale `Event*Count`, `MissingKEK`, `KnownIssueId`, and `RebootPending` values. The aggregator consumes those values directly for categories such as `missing_kek`, `known_issues`, and rollout progress (`ExampleRolloutScripts/Aggregate-SecureBootData.ps1:593-613`, `810-864`).

2. Baseline evaluation should complete; I do not see an evaluation stall pattern in the ConfigMgr CIs.

   The CI scripts avoid long loops, sleeps, remote calls, prompts, and unbounded event-log queries. Expensive-ish operations are bounded or local: registry reads, `Get-SecureBootUEFI`, `Get-WinEvent -MaxEvents 50`, `Get-Partition`, `Get-Volume`, `Get-BitLockerVolume`, and `schtasks.exe`.

   Risk is more about false noncompliance than ConfigMgr DCM hanging. Current active remediations are
   STEP 07, STEP 08, STEP 14, STEP 15, and STEP 17. They are gated, bounded, and do not reboot.

3. ConfigMgr compatibility is aligned after the 2026-06-24 rebuild.

   The discovery contract is ConfigMgr-friendly: one string value, rule equals `Compliant`, run as SYSTEM,
   64-bit enabled. The builder and console manifest reflect that.

   2026-06-24 resolution: the builder now creates 18 script CIs and includes STEP 08 as the
   cert-update enrollment driver CI with gated `WinCsFlags /apply` remediation.

   Operator-facing wording was also corrected: CI names are prefixed with the project name, and CI,
   setting, and rule descriptions explain what is tested, what the non-compliant value means, and
   whether the fix is a reboot/manual action/remediation.

4. The automatic `SDMPackageXML` injection path has been removed from the current builder.

   2026-06-24 resolution: the builder uses `Add-CMComplianceSettingScript` and
   `Set-CMCISupportedPlatform`, then provider verification confirms each CI has one script setting,
   one compliance rule, discovery metadata, the intended remediation state, and Windows 10/11 client
   platform rules.

5. Proper ConfigMgr import path when the PowerShell module is available.

   > **SUPERSEDED 2026-06-25:** the CAB export/import path below was removed from the project. Cascade
   > Tech runs a single site and authors directly with the ConfigurationManager module, so the `.cab`
   > (`Export-CMBaseline` / `Import-CMBaseline`) is unnecessary overhead. Retained below only as
   > historical context.

   The source tree itself is not what ConfigMgr imports. The supported importable artifact is a Configuration Manager baseline CAB. Microsoft's `Export-CMBaseline` exports an existing baseline to a `.cab` by converting configuration data to DCM digest XML, and Microsoft documents importing that CAB back into the same or another site with `Import-CMBaseline`.

   Practical path for this project:
   - Sign the scripts first, because ConfigMgr stores the script content that exists at authoring time.
   - Run the builder on a ConfigMgr console/site host with the `ConfigurationManager` module available.
   - Run Configuration Manager cmdlets from the site drive, for example `PS XYZ:\>`.
   - Create/update the CIs and baseline in a lab ConfigMgr site.
   - Export the baseline with `Export-CMBaseline -Name <baseline name> -Path <cab path>`.
   - Import that CAB into the target site with `Import-CMBaseline -FileName <cab path>`. Use `-DuplicateWhileImporting` only when an editable duplicate is intentionally desired.

   Current status: the CAB is generated from the live ConfigMgr baseline after supported cmdlet
   authoring. `Import-CMBaseline` remains the correct import path for the exported baseline CAB.

6. Static validation completed in this review.

   I parsed all `.ps1` and `.psm1` files with PowerShell's parser and found no parse errors. `PSScriptAnalyzer` is not installed in this workspace, so I did not run a fresh analyzer pass.

## Recommended fixes before production

1. Add event freshness logic to every event-derived compliance decision. **DONE for shipping CIs; still open for example scripts.**

   Minimum: reuse the STEP 18 pattern for `1800/1801` checks. For blocker/error events, compare event
   time to a rollout start marker, the latest `AvailableUpdatesPolicy`/WinCS application time if available,
   or a configurable lookback window. The CIs now do this where needed. Exporting latest event timestamps
   in the example collector, not just counts, remains a separate cleanup item.

2. Keep firmware/registry truth primary. **DONE for shipping CIs; still open for example scripts.**

   STEP 13/15 now prefer actual registry/UEFI variable state first and use events only to explain pending
   state when the event is demonstrably current. STEP 17 suppresses stale blocker events once later
   success/progress proves the rollout advanced.

3. Clarify STEP 08 packaging and operator guidance. **DONE 2026-06-24.**

   `PLAN.md`, `ConfigMgr/README.md`, CI descriptions, setting descriptions, and rule descriptions now
   consistently describe 18 script CIs, including STEP 08 as the gated enrollment driver.

4. Validate the generated baseline in a lab ConfigMgr site. **DONE 2026-06-24 in site `CTA`.**

   Verified provider state: 18 prefixed CIs, 0 old unprefixed CIs, one script setting/rule per CI,
   `Is64Bit=True`, real descriptions, discovery scripts present, Windows 10/11 client platform scope,
   and remediation enabled only on STEP 07/08/14/15/17.

5. Treat CAB generation as a ConfigMgr export/import workflow, not offline packaging.

   Do not spend time trying to hand-author an offline CAB from repository files. The proper workflow is: create the baseline in a lab site with the ConfigMgr PowerShell module, export with `Export-CMBaseline`, then import the resulting CAB with `Import-CMBaseline`.

## Resolution (2026-06-24)

**Finding 1 — event-log freshness — RESOLVED in the shipping CIs.** This was the real correctness
bug, and it was already confirmed on the lab VM: STEP-15/16 had been reporting `RebootRequired:` when
the firmware ground truth showed revocation/SVN were never staged — a false positive from stale
1800/1801 events.

- STEP-13/15/16: the bare `1800/1801` presence check is replaced with a `Test-RebootPending` helper
  that adopts STEP-18's guard — a reboot counts as pending only when the newest 1800/1801 is **newer
  than `LastBootUpTime`**. A historical, already-satisfied event no longer yields `RebootRequired`.
- STEP-17: blocker events (1802/1803/1795/1796) are now suppressed once a later success/progress
  event (1036/1037/1042/1799) supersedes them (recommended fix 2), so stale `MissingKEK` / `KnownIssue`
  / `FirmwareError` blockers stop reporting after the rollout advances past them.
- Verified historically: 17/17 PASS at 64-bit **and** 32-bit (STEP-15 sysnative relaunch exercised); STEP-15 →
  `NotRevoked`, STEP-16 → `NotApplied` (matches firmware truth); PSScriptAnalyzer 0 errors / 9 warnings
  (unchanged baseline); all four scripts re-signed Valid + timestamped.

**Findings 2 & 6 — no action needed.** Positive observations (no eval-stall pattern; clean static parse).

**Finding 3 — STEP-08 packaging wording — RESOLVED 2026-06-24.** STEP 08 is now a generated script
CI with discovery and gated remediation. PLAN, README, HANDOFF, TEST-NOTES, and CI descriptions were
updated to match.

**Findings 4 & 5 — ConfigMgr authoring / CAB export-import — RESOLVED 2026-06-24.** Direct
`SDMPackageXML` mutation was removed from the current builder. The live `CTA` build created 18 CIs,
exported `ConfigMgr/Build/Export/UEFI-CA-2023-Baseline.cab`, and provider verification passed.

**Out of scope this pass — `ExampleRolloutScripts/` collector + aggregator.** The same staleness class
(`Detect-SecureBootCertUpdateStatus.ps1`, `Aggregate-SecureBootData.ps1`) exists there, but those are
reference/orchestration scripts, **not** part of the 18-CI baseline that ships to clients. Flagged for
a separate cleanup pass before they drive the live rollout; not fixed here to avoid scope creep.
