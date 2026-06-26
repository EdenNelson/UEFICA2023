# TEST NOTES — UEFI CA 2023 ConfigMgr Baseline

> Tester: automated pass driven by Eden Nelson on the Windows VM
> Date: 2026-06-23; updated 2026-06-24 after live ConfigMgr rebuild
> Device: Windows 11 build 26100, UEFI + Secure Boot enabled, **stage 1 complete (certs applied); revocation + SVN NOT staged**
> Signing: enterprise execution policy — every script signed (Authenticode + RFC 3161) before any run; no bypass used.

This is the deep-test record for the session. Pair with [HANDOFF.md](HANDOFF.md) (status) and
[ConfigMgr/README.md](ConfigMgr/README.md) (runbook).

Current headline: **the live ConfigMgr baseline was rebuilt in site `CTA` as 18 script CIs, provider
verification passed, real CI/setting/rule descriptions are present, Windows 10/11 client platform
scope is applied, and remediation is enabled only on STEP 07/08/14/15/17.**

Earlier 2026-06-23 functional tests are preserved below as historical device-level coverage for the
then-17 discovery-script suite; the 2026-06-24 live-provider verification is the current readiness
record for the ConfigMgr baseline.

---

## 1. What was tested and how

| # | Test | Tool / method | Result |
|---|---|---|---|
| 1 | Authenticode signature + RFC 3161 timestamp on every script | `Get-AuthenticodeSignature` over all 34 `.ps1`/`.psm1` | **34/34 Valid + timestamped** |
| 2 | Static parse of every script | `[Parser]::ParseFile()` | **0 parse errors / 34 files** |
| 3 | PSScriptAnalyzer — ConfigMgr (the CIs + builder) | `Invoke-ScriptAnalyzer -Recurse -Severity Error,Warning` | **0 errors, 9 warnings (all accepted)** |
| 4 | PSScriptAnalyzer — Tools | same | 18 warnings, all `PSAvoidUsingWriteHost` (by-design) |
| 5 | PSScriptAnalyzer — ExampleRolloutScripts | same | 577 warnings (see §4 — reference scripts, not CIs) |
| 6 | Functional discovery — **64-bit** host | `Tools\Invoke-TestSuite.ps1` | **Historical 2026-06-23: 17/17 PASS** |
| 7 | Functional discovery — **32-bit** host (sysnative relaunch) | `Tools\Invoke-TestSuite.ps1 -Use32Bit` | **Historical 2026-06-23: 17/17 PASS** |
| 8 | Per-step output contract (lines / exit code / token grammar) | child `powershell.exe` per step, captured raw | **Historical 2026-06-23: 17/17 one line, exit 0, known token** |
| 9 | Builder param validation + manifest resolution + fallback | real run, no ConfigMgr site present | **PASS** (graceful fallback) |
| 10 | Builder `Console-Authoring-Steps.md` generation | inspect generated manifest | **PASS** (18 CIs, real descriptions, Windows 10/11 client scope guidance, five remediation steps) |
| 11 | Builder authoring path | live ConfigMgr provider verification | **PASS** (supported ConfigMgr cmdlets; no direct `SDMPackageXML` mutation in current builder) |
| 12 | Adversarial per-step static review + verification | 17 review agents → per-finding skeptic verification | see §5 |

### Signing detail (sample)
```
Signer    : CN=Eden Nelson, OU=MESD, DC=intra, DC=cascadetech, DC=org
Thumbprint: 5DDA731485FA5A0CEAE0BF00D87AB19757F8F30D   (NotAfter 2027-03-25)
Timestamp : CN=DigiCert SHA256 RSA4096 Timestamp Responder 2025 1
```

---

## 2. Historical functional results (both host bitnesses)

The 2026-06-23 17-script suite passed at 64-bit **and** 32-bit. The 32-bit run is the important one — ConfigMgr's DCM agent runs
in 32-bit, and STEPs 09–12 and 15 must self-relaunch into 64-bit (`sysnative` `-EncodedCommand`) to call
`Get-SecureBootUEFI`. Both hosts produced identical tokens, proving the relaunch guard works.

| Step | Token | Notes |
|---|---|---|
| 01–14, 17, 18 | `Compliant` | all eligibility / cert / BitLocker / readiness checks pass |
| 15 RevocationApplied | `NotRevoked: Windows Production PCA 2011 not yet present in DBX` | **correct** — DBX truth: revocation never staged |
| 16 SVNApplied | `NotApplied: SVN update (event 1042) not recorded` | **correct** — SVN stage never applied |

> **Token correction (2026-06-24, event-freshness fix):** the 2026-06-23 run reported STEP-15/16 as
> `RebootRequired:`. The firmware ground truth (DBX read 2026-06-23) showed revocation and SVN were
> **never staged** on this box — the `RebootRequired:` was a false positive triggered by **stale**
> 1800/1801 reboot events from an earlier servicing pass, already satisfied by a later boot. STEP-13/15/16
> now guard 1800/1801 against `LastBootUpTime` (the same freshness logic STEP-18 always had), and STEP-17
> ignores blocker events (1802/1803/1795/1796) that a later success event supersedes. With that fix the
> two steps report `NotRevoked` / `NotApplied`, which matches firmware truth. See REVIEW-NOTES.md §Resolution.

> **Coverage caveat:** dynamic testing only exercises THIS device's single state (revocation + SVN
> not staged, all third-party checks N/A). It does not cover not-yet-started, mid-rollout, blocked,
> ineligible, or third-party-present devices. §5 (static adversarial review) is what covers the rest of
> the state space.

---

## 3. Historical builder defect that was found, then superseded

**Where:** old `ConfigMgr\Build\New-UefiCa2023Baseline.ps1` → `New-ScriptSettingDigest`.

**What:** the function wrapped each Discovery/Remediation script in a CDATA section by naive string
concatenation (`"<![CDATA[$script]]>"`). If a script itself contains the literal sequence `]]>`, that
sequence closes the CDATA early and the resulting SDMPackageXML is malformed.

**Why it mattered at the time:** `STEP-07-SecureBootUpdateTask\Remediation.ps1` (line 62) embedded a
scheduled-task XML definition containing `<Data><![CDATA[SBServicing]]></Data>`. That `]]>` broke the
digest. In that earlier build, STEP 07 carried the remediation script and was exactly the CI whose old
XML authoring path would fail** — `$newCi.Put()` would throw, get caught, and STEP-07 would silently fall back to manual console
authoring on every build. (The other 16 discovery scripts contain no `]]>` and were unaffected.)

**Fix:** split `]]>` across two CDATA sections (the canonical XML escape):
`']]>' → ']]]]><![CDATA[>'`. This is a no-op for the 16 scripts without `]]>`, and for STEP-07 it
produces valid XML whose CDATA text reconstitutes to the exact original script.

**Verification after fix:**
- Synthetic `]]>` in discovery: previously failed `[xml]` parse → **now well-formed.**
- Real STEP-07 remediation (14,872 chars, contains `]]>`): **well-formed**, round-trip preserves
  `SBServicing]]>`, and content is byte-identical after standard XML `CRLF→LF` normalization (the only
  difference is 260 line-ending chars; verified `-ceq` equal otherwise).
- Historical digest verification covered all 17 then-existing discovery scripts: **0 invalid** after
  the CDATA escape fix.
- Current status: the live builder no longer uses direct `SDMPackageXML` mutation. It uses supported
  ConfigMgr cmdlets, created 18 script CIs in site `CTA`, and provider verification passed.

---

## 4. PSScriptAnalyzer on the example/reference scripts (577 findings)

`ExampleRolloutScripts\` are the rollout-orchestration / aggregation reference scripts — **not** part of
the 18-CI compliance baseline that ships to clients. They lint noisily:

| Rule | Count | Read |
|---|---|---|
| `PSAvoidUsingWriteHost` | 502 | interactive console output — by design for these tools |
| `PSUseDeclaredVarsMoreThanAssignments` | 24 | worth a cleanup pass; possible dead assignments |
| `PSAvoidUsingEmptyCatchBlock` | 18 | should get `$null = $_` like the CIs did |
| `PSUseSingularNouns` | 11 | cosmetic |
| `PSUseApprovedVerbs` | 8 | cosmetic (e.g. non-standard verbs) |
| `PSReviewUnusedParameter` | 5 | check for genuinely unused params |
| `PSUseUsingScopeModifierInNewRunspaces` | 5 | **functional risk** — `Enable-SecureBootUpdateTask.ps1` uses vars in remote/job runspaces without `$using:`; verify those run correctly |
| `PSUseShouldProcessForStateChangingFunctions` | 4 | state-changing fns lack `-WhatIf` support |

Recommendation: these are out of scope for the CI baseline release but should get their own cleanup pass
before they're relied on for the live rollout. The `PSUseUsingScopeModifierInNewRunspaces` ones in
`Enable-SecureBootUpdateTask.ps1` are the only ones with potential functional impact and should be
verified.

---

## 5. Adversarial per-step static review

<!-- WORKFLOW_FINDINGS -->
_(in progress — populated from the per-step review + verification pass)_

---

## 7. TEST + REMEDIATE build (2026-06-24)

The baseline became test **and** remediate (Eden-directed). Design: remediate wherever possible,
never reboot (surface it); strict **fail-closed** prerequisite gate (a step's remediation runs only
when ALL prior steps verify compliant against live state); no pilot gate — the chain is the gate.
Full plan: [REMEDIATION-DESIGN.md](REMEDIATION-DESIGN.md).

Built + signed + verified this session:

| Item | Result |
|---|---|
| STEP-01 patch floor set to July 8 2025 CU (19045.6093 / .5624 / 26100.4652) | signed, analyzer 0, VM `Compliant` |
| STEP-05 detects 8 third-party FDE products per-device (enforces the env assessment) | signed, analyzer 0, VM `Compliant` |
| STEP-14 remediation (BitLocker recovery-key escrow) | **ran live** — escrowed to AD DS, idempotent |
| STEP-08 NEW CI + remediation (`WinCsFlags /apply F33E0C8E002`, gate {1–7,14}) | **ran live** — safe no-op (already enrolled) |
| STEP-17 remediation (clear `HighConfidenceOptOut`, gate {1–7,14}) | **ran live** — safe no-op (not set) |
| STEP-15 remediation (`AvailableUpdates=0x280` revoke+SVN, IRREVERSIBLE, gate {1–7,9–13,14}, 64-bit) | signed, analyzer 0, **gate verified READ-ONLY — never fired** |
| Builder: STEP-08 now a generated CI; 18 CIs; Remediation auto-attached for 07/08/14/15/17 | manifest verified (18 CIs, 5 remediations) |
| Canonical gate mirrored to `Common\SecureBootDetection.reference.psm1` (`Get-RolloutGateBlock`) | signed, analyzer 0 |
| Functional discovery — 64-bit host (now 18 steps) | **18/18 PASS**, PSScriptAnalyzer 0 errors / 9 known warnings |

> **AvailableUpdates values (confirmed from MS enterprise guidance):** `0x5944` = mitigations 1+2
> (Windows UEFI CA 2023 in DB + boot manager); `0x280` = mitigations 3+4 (revoke Windows Production
> PCA 2011 in DBX [IRREVERSIBLE] + SVN). Applied in order; one `0x280` write covers STEP-15 + STEP-16.

> **Not yet done:** STEP-15 revocation never run live anywhere (it would actually revoke); 32-bit
> suite re-run with the 18 steps; ConfigMgr live-site validation; HANDOFF.md / README.md refresh.

---

## 6. Re-run commands

```powershell
# Sign everything (required before any run; timestamps applied)
.\Tools\Sign-Scripts.ps1

# Functional suite, 64-bit and 32-bit (sysnative relaunch path)
.\Tools\Invoke-TestSuite.ps1
.\Tools\Invoke-TestSuite.ps1 -Use32Bit

# Lint the CIs + builder
Invoke-ScriptAnalyzer -Path .\ConfigMgr -Recurse -Severity Error,Warning

# Builder dry run (no site needed; writes Console-Authoring-Steps.md and exits cleanly)
.\ConfigMgr\Build\New-UefiCa2023Baseline.ps1 -SiteCode PS1 -WhatIf
```

---

## 7. ConfigMgr site build attempt (2026-06-24)

Initial live build against site `CTA` on `sccm-mp-02.intra.cascadetech.org` created 18 CIs and a
baseline named `UEFI CA 2023 - Secure Boot Rollout`, but console inspection showed the generated CIs
did **not** contain the expected settings or scripts. Treat the direct `SDMPackageXML` injection path
as failed until proven otherwise.

Additional operator feedback:
- CI names beginning only with `STEP` are too generic in the ConfigMgr console. Prefix them with the
  project/baseline name so they are understandable out of context.
- Remove the failed generated baseline/CIs before trying a corrected authoring path.
- Prefer supported ConfigMgr cmdlets for script settings and compliance rules over raw digest mutation
  if the installed console exposes them.

Resolution in site `CTA`:
- Removed the failed baseline and all 18 failed unprefixed `STEP ...` CIs. Verification after removal:
  baseline absent, remaining failed CI count `0`.
- Replaced direct `SDMPackageXML` mutation in `ConfigMgr/Build/New-UefiCa2023Baseline.ps1` with the
  supported ConfigMgr authoring cmdlet:
  `Add-CMComplianceSettingScript -ValueRule -ExpectedValue Compliant -ExpressionOperator IsEquals`.
- Changed generated CI names to prefix the project/baseline name, for example
  `UEFI CA 2023 - Secure Boot Rollout - STEP 08: Cert-update enrollment (driver)`.
- Fixed STEP 17 remediation's registry write by replacing invalid
  `Set-ItemProperty ... -Type DWord` with `New-ItemProperty ... -PropertyType DWord -Force`.
- Re-signed all 34 PowerShell scripts successfully.
- Rebuilt in site `CTA`: created 18 prefixed CIs and baseline `UEFI CA 2023 - Secure Boot Rollout`
  (`CI_ID 17654068`), exported
  `ConfigMgr/Build/Export/UEFI-CA-2023-Baseline.cab` (138,065 bytes).
- Verified each new prefixed CI has exactly one ConfigMgr compliance setting and one compliance rule.
  The setting type is `ScriptSetting`, `SourceType=Script`, `Is64Bit=True`, and discovery script
  metadata is present on all 18 CIs.
- Verified remediation scripts are present on the intended five CIs only: STEP 07, STEP 08, STEP 14,
  STEP 15, and STEP 17.
- Verified no old unprefixed generated CIs remain (`OLD_UNPREFIXED_CI_COUNT=0`;
  `NEW_PREFIXED_CI_COUNT=18`).

### Metadata, remediation, and platform-scope fix (2026-06-24)

Operator feedback after the first corrected live build:
- CI descriptions must not be placeholders such as `See PLAN.md / README.md`; each CI needs to explain
  what is tested, what a non-compliant result means, and what has to be done to fix it. Reboot-required
  states must say that the device needs a reboot and that the baseline does not reboot it.
- Remediation must be enabled on remediating CIs, and the pilot baseline deployment must check
  **Remediate noncompliant rules when supported** for those remediations to run on clients.
- Supported platforms must be Windows 10 and Windows 11 clients only, not the broad Windows category.

Changes made:
- Added real per-step descriptions to the builder manifest and wired them into the CI description,
  script-setting description, and compliance-rule description.
- Added builder logic to apply ConfigMgr supported platforms for Windows 10 x64/x86/ARM64 clients and
  Windows 11 x64/ARM64 clients.
- Added a STEP 01 `InstallationType = Client` guard so Windows Server builds that overlap client build
  numbers report `UnsupportedOS`.
- Updated `ConfigMgr/README.md` and `PLAN.md` to reflect the current 18 script CIs and the five
  remediation-capable steps: STEP 07, STEP 08, STEP 14, STEP 15, and STEP 17.
- Re-signed all 34 PowerShell scripts; parse sweep over `ConfigMgr`, `Tools`, and
  `ExampleRolloutScripts` returned 0 parse errors.

Live ConfigMgr result in site `CTA`:
- Removed the prior generated baseline and all 18 generated prefixed CIs.
- Rebuilt baseline `UEFI CA 2023 - Secure Boot Rollout` with new `CI_ID 17654147`.
- Exported `ConfigMgr/Build/Export/UEFI-CA-2023-Baseline.cab` (140,805 bytes).
- Provider verification passed with `VerificationFailureCount=0`.
- Verified 18 new prefixed CIs and 0 old unprefixed CIs.
- Verified every CI has exactly one script setting, one compliance rule, a discovery script, `SourceType=Script`,
  and `Is64Bit=True`.
- Verified CI, setting, and rule descriptions are populated with real explanatory text and no
  `See PLAN` / `README` placeholders.
- Verified remediation is present and marked supported only on STEP 07, STEP 08, STEP 14, STEP 15,
  and STEP 17.
- Verified every CI digest contains the Windows 10/11 client supported-platform rules.

Deployment note: when deploying to a pilot collection, check **Remediate noncompliant rules when
supported** if the pilot is intended to run the gated remediations. The CIs are ready for pilot
testing, but remediation will not execute from a baseline deployment unless that deployment option is
enabled.
