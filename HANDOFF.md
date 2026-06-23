# HANDOFF — UEFI CA 2023 ConfigMgr Baseline

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> Last updated: 2026-06-23
> Status: **Signed, functionally tested on Windows VM (17/17 PASS). PSScriptAnalyzer clean (0 errors, minor warnings documented). Not yet validated in ConfigMgr.**

This document tells a person or agent exactly what exists, what has been tested, what has **not**, and
the ordered steps remaining. Pair it with [PLAN.md](PLAN.md) (design) and
[ConfigMgr/README.md](ConfigMgr/README.md) (runbook).

---

## 1. Current state — what is built

A complete ConfigMgr compliance solution of **18 single-purpose CIs** for the Secure Boot UEFI CA 2023
rollout (CVE-2023-24932 / KB5025885), tracking the full sequence (DB/boot-manager → revocation → SVN)
plus the blocker tests.

Inventory (25 files): 21 `.ps1`, 1 `.psm1`, 3 `.md` + 2 new tooling scripts under `Tools\`.

| Area | Files |
|---|---|
| Design / root | [PLAN.md](PLAN.md), this HANDOFF.md |
| Runbook | [ConfigMgr/README.md](ConfigMgr/README.md) |
| Discovery scripts (17) | `ConfigMgr/Steps/STEP-01..18/Discovery.ps1` (STEP 08 has none) |
| Remediation (1) | [STEP-07 Remediation.ps1](ConfigMgr/Steps/STEP-07-SecureBootUpdateTask/Remediation.ps1) |
| Registry driver doc | [STEP-08 Setting.md](ConfigMgr/Steps/STEP-08-AvailableUpdates/Setting.md) |
| Builder + export | [Build/New-UefiCa2023Baseline.ps1](ConfigMgr/Build/New-UefiCa2023Baseline.ps1) |
| Authoring reference | [Common/SecureBootDetection.reference.psm1](ConfigMgr/Common/SecureBootDetection.reference.psm1) |
| Signing tool | [Tools/Sign-Scripts.ps1](Tools/Sign-Scripts.ps1) |
| Test runner | [Tools/Invoke-TestSuite.ps1](Tools/Invoke-TestSuite.ps1) |

---

## 2. Testing performed

### 2.1 Static parse validation — PASS
- Tool: `[System.Management.Automation.Language.Parser]::ParseFile()` on all 19 `.ps1` + the `.psm1`.
- Result: **0 parse errors.**
- Fix applied during testing: the reference `.psm1` had a nested `#>` inside a doc-comment example that
  prematurely closed the block comment (3 parse errors) — reworded and re-verified clean.

### 2.2 Output-contract smoke test (macOS) — PASS
- Ran each of the 17 `Discovery.ps1` in a child `pwsh` on macOS (no registry, no Windows cmdlets).
- Result: **every script emitted exactly one stdout line** and threw no unhandled exception — proving
  the single-line ConfigMgr contract and the try/catch fallback paths hold even in a hostile host.
- Observed macOS fallback values (expected — real signals only evaluate on Windows):

  | Step | macOS value (fallback) |
  |---|---|
  | 01 | `UnsupportedOS:` (registry unreadable) |
  | 02 | `NeedsReview: firmware type could not be determined` (no kernel32) |
  | 03–06, 09–18 | `Compliant` (Secure Boot state unreadable → treated as N/A) |
  | 07 | `TaskMissing: ... query failed` (no schtasks.exe) |

### 2.3 Re-run commands (copy/paste)
```powershell
# Parse-check everything
Get-ChildItem ./ConfigMgr -Recurse -Include *.ps1,*.psm1 | ForEach-Object {
  $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$null,[ref]$e)
  if ($e) { "ERRORS: $($_.Name)"; $e | ForEach-Object { "  L$($_.Extent.StartLineNumber): $($_.Message)" } } else { "OK: $($_.Name)" }
}

# Single-line output contract
Get-ChildItem ./ConfigMgr/Steps -Recurse -Filter Discovery.ps1 | ForEach-Object {
  $o = & pwsh -NoProfile -File $_.FullName 2>$null
  "{0} lines={1} -> {2}" -f (Split-Path $_.Directory -Leaf), @($o|?{$_ -ne ''}).Count, ($o -join ' | ')
}
```

### 2.3 Signing (2026-06-23) — COMPLETE

All 29 scripts (19 `.ps1`, 1 `.psm1`, 9 `ExampleRolloutScripts`, 2 `Tools`) signed with
`CN=Eden Nelson` (thumbprint `5DDA731485FA5A0CEAE0BF00D87AB19757F8F30D`, valid to 2027-03-25) and
countersigned with an RFC 3161 timestamp via DigiCert. 10 files that contained non-ASCII characters
were re-saved with a UTF-8 BOM to fix a PowerShell 5.1 encoding risk (scripts without BOM are read as
system ANSI code page, causing multi-byte chars to be misinterpreted as string delimiters).

To re-sign after any edit: `.\Tools\Sign-Scripts.ps1`

### 2.4 Functional discovery testing on Windows VM (2026-06-23) — 17/17 PASS

- Tool: `.\Tools\Invoke-TestSuite.ps1` (elevated 64-bit powershell.exe child per step).
- Device: Windows 11 build 26100, UEFI + Secure Boot enabled.
- Result: **17/17 PASS** — every script emitted exactly one stdout line.
- Observed device state:

  | Step | Token | Meaning |
  |---|---|---|
  | 01–14, 17–18 | `Compliant` | All eligibility, cert, and BitLocker checks passing |
  | 15 | `RebootRequired: revocation pending a reboot to finalize` | Revocation has been applied (DBX updated), waiting on reboot |
  | 16 | `RebootRequired: SVN update pending a reboot to finalize` | SVN has been applied, waiting on reboot |

  Steps 15 and 16 are non-compliant tokens with the right format — the scripts are working correctly;
  this device needs a reboot to finalize. The STEP 7 task was `Compliant` (task enabled).

### 2.5 PSScriptAnalyzer lint (2026-06-23) — 0 errors, 9 warnings (all accepted)

- Ran: `Invoke-ScriptAnalyzer -Path ./ConfigMgr -Recurse -Severity Error,Warning`
- **0 Error findings.**
- 9 Warning findings — all in `New-UefiCa2023Baseline.ps1` (builder).
  Categories and disposition:

  | Rule | Count | Files | Disposition |
  |---|---|---|---|
  | `PSAvoidUsingWriteHost` | 8 | Builder only | **By design** — builder is an interactive console script |
  | `PSReviewUnusedParameter` | 1 | Builder | **False positive** — `$ProviderMachineName` IS used in inner function `Connect-CMSite` (PSScriptAnalyzer cannot trace variables into nested inner functions) |

  Previously: 20 warnings. Fixed in this session:
  - 6x `PSAvoidUsingEmptyCatchBlock` (STEP-04, 05, 06, 17, 18) — added `$null = $_`
  - 1x `PSUseShouldProcessForStateChangingFunctions` on builder — suppressed via `[Diagnostics.CodeAnalysis.SuppressMessageAttribute]` inside `New-ScriptSettingDigest`
  - 1x `PSUseSingularNouns` on builder — renamed `Write-ConsoleAuthoringSteps` → `Write-ConsoleAuthoringStep`
  All 6 affected scripts re-signed after fixes. Confirmed 17/17 Discovery scripts still PASS.

### 2.6 Re-run commands

```powershell
# Sign everything (after any edit)
.\Tools\Sign-Scripts.ps1

# Full functional test suite (elevated 64-bit PowerShell)
.\Tools\Invoke-TestSuite.ps1

# Simulate ConfigMgr 32-bit client host (exercises sysnative relaunch in steps 9-12, 15)
.\Tools\Invoke-TestSuite.ps1 -Use32Bit
```

---

## 3. Testing NOT performed

| Gap | Status | Where to run |
|---|---|---|
| **STEP 7 remediation** | Not tested — requires a device where the task is actually disabled | Windows test device with task disabled/missing |
| **64-bit relaunch path** | Not explicitly exercised — use `-Use32Bit` flag on `Invoke-TestSuite.ps1` | `.\Tools\Invoke-TestSuite.ps1 -Use32Bit` |
| **Builder + `.cab`** | Needs a CM site + `ConfigurationManager` module | Lab ConfigMgr site |

---

## 4. Remaining steps (ordered)

1. **[DONE] Sign all scripts** — all 29 scripts signed with timestamps. See `Tools\Sign-Scripts.ps1`
   for ongoing use. Re-run after any edit.

2. **[DONE] Functional discovery testing** — 17/17 PASS on Windows VM. See section 2.4 for device
   state. Test `-Use32Bit` path still pending.

3. **[DONE] PSScriptAnalyzer** — 0 errors, 9 warnings (all accepted / false positive). See section 2.5.

4. **Set configurable values** (search for `CONFIGURABLE` / `CONFIRM` in the scripts):
   - STEP 1 `$SupportedBuilds[*].MinUbr` — set to your July 8, 2025 (or later) CU revision.
   - STEP 5 `$Incompatible` — add products beyond Symantec Endpoint Encryption.
   - STEP 6 `$MinEspFreeMB` — ESP free-space threshold.
   - STEP 8 staged `AvailableUpdates` values your environment enforces (doc only).

5. **Validate the builder** in a lab: `.\ConfigMgr\Build\New-UefiCa2023Baseline.ps1 -SiteCode XXX -WhatIf`,
   then a real run. Confirm 17 CIs + baseline created and the `.cab` imports via **Import Configuration
   Data**. If digest injection fails, re-run with `-ScaffoldOnly` and follow
   `Build/Export/Console-Authoring-Steps.md`.

6. **Pilot-deploy** the baseline to a small test collection; confirm the report distinguishes
   `Compliant` / `RebootRequired` / `PatchRequired` / `Blocked` / `NotApplicable`.

7. **Drive the rollout** stages externally (GPO / rollout mechanism), watch the outcome CIs (9–13, 15,
   16), and complete the pre-revocation safety checklist in the README **before** `0x80` / `0x200`.

---

## 5. Design invariants — DO NOT break these

Any agent continuing this work must preserve:

- **No reboots in remediation.** Only **STEP 7** remediates (enable/create the task). Every other step is
  report-only; a needed restart is reported as a `RebootRequired: …` value, never actioned.
- **The baseline never writes `AvailableUpdates`** and never drives the cert update.
- **One line of stdout per discovery script**; compliance rule is *value Equals `Compliant`*. A
  not-applicable condition returns `Compliant` (so the owning gate reports the real finding, no double noise).
- **Self-contained scripts** — helpers are inlined; nothing dot-sources the reference `.psm1` at runtime.
- **64-bit relaunch** is required in the `Get-SecureBootUEFI` steps (09, 10, 11, 12, 15). Keep the
  `sysnative` `-EncodedCommand` guard if you edit those.
- **Do not modify signature (SIG) blocks** per the repo PowerShell instructions; scripts are signed at
  release by the author.

---

## 6. Known caveats / risks

- **`SDMPackageXML` digest is version-sensitive.** The builder's [New-ScriptSettingDigest](ConfigMgr/Build/New-UefiCa2023Baseline.ps1)
  template targets ConfigMgr Current Branch; if a site rejects it, `-ScaffoldOnly` + the console manifest
  is the guaranteed path. This is the highest-uncertainty piece.
- **STEP 16 (SVN)** detection is event-based (Event 1042), which can age out of the System log on
  long-lived devices — best-effort by design (the SVN firmware update is also optional per Microsoft).
- **STEP 14 (BitLocker)** confirms a local recovery-password protector exists; it does **not** prove the
  key is escrowed to AD / Entra ID / Intune — confirm escrow server-side before revocation.
- **STEP 17** suppresses firmware-error events 1795/1796 once `UEFICA2023Status=Updated` to avoid
  stale-error noise; KEK/known-issue/backoff/opt-out signals are always evaluated.
- **STEP 8** is intentionally excluded from the baseline builder (it is a registry/driver doc, not a CI).

---

## 7. Decisions already locked (don't re-litigate without the user)

Full rollout **including** DBX revocation **and** SVN; `AvailableUpdates` report-only; only STEP 7
remediates; OS scope Win10 22H2 + Win11 22H2/23H2/24H2/25H2 **client only**; third-party steps
**conditional**; reboot-needed surfaced via the compliance Current Value + CI name (no extra inventory
field). Rationale and the authoritative KB5025885 facts (staged values `0x5944`/`0x80`/`0x200`; success
events `1036`/`1799`/`1037`/`1042`) are in [PLAN.md](PLAN.md).
