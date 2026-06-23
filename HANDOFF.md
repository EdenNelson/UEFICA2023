# HANDOFF — UEFI CA 2023 ConfigMgr Baseline

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> Last updated: 2026-06-23
> Status: **Implemented + statically validated on macOS. NOT yet functionally tested on Windows or in ConfigMgr.**

This document tells a person or agent exactly what exists, what has been tested, what has **not**, and
the ordered steps remaining. Pair it with [PLAN.md](PLAN.md) (design) and
[ConfigMgr/README.md](ConfigMgr/README.md) (runbook).

---

## 1. Current state — what is built

A complete ConfigMgr compliance solution of **18 single-purpose CIs** for the Secure Boot UEFI CA 2023
rollout (CVE-2023-24932 / KB5025885), tracking the full sequence (DB/boot-manager → revocation → SVN)
plus the blocker tests.

Inventory (23 files): 19 `.ps1`, 1 `.psm1`, 3 `.md`.

| Area | Files |
|---|---|
| Design / root | [PLAN.md](PLAN.md), this HANDOFF.md |
| Runbook | [ConfigMgr/README.md](ConfigMgr/README.md) |
| Discovery scripts (17) | `ConfigMgr/Steps/STEP-01..18/Discovery.ps1` (STEP 08 has none) |
| Remediation (1) | [STEP-07 Remediation.ps1](ConfigMgr/Steps/STEP-07-SecureBootUpdateTask/Remediation.ps1) |
| Registry driver doc | [STEP-08 Setting.md](ConfigMgr/Steps/STEP-08-AvailableUpdates/Setting.md) |
| Builder + export | [Build/New-UefiCa2023Baseline.ps1](ConfigMgr/Build/New-UefiCa2023Baseline.ps1) |
| Authoring reference | [Common/SecureBootDetection.reference.psm1](ConfigMgr/Common/SecureBootDetection.reference.psm1) |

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

---

## 3. Testing NOT performed (must be done on Windows)

| Gap | Why | Where to run |
|---|---|---|
| **Functional discovery testing** | macOS lacks registry, `Get-SecureBootUEFI`, `Confirm-SecureBootUEFI`, `Get-BitLockerVolume`, `schtasks`, `Get-WinEvent`, `Win32_*` | Win10 22H2 / Win11 22H2–25H2 device, UEFI + Secure Boot, 64-bit elevated PowerShell |
| **PSScriptAnalyzer lint** | Sandbox blocked module install (filesystem path denied + PSGallery network blocked) | Any Windows/macOS box: `Invoke-ScriptAnalyzer -Path ./ConfigMgr -Recurse` |
| **STEP 7 remediation** | Creates/enables a real scheduled task | Windows test device |
| **64-bit relaunch path** | Only triggers under a 32-bit host (the ConfigMgr client). macOS pwsh is 64-bit, so the inline branch ran, not the relaunch | ConfigMgr client or a 32-bit `powershell.exe` on Windows |
| **Builder + `.cab`** | Needs a CM site + `ConfigurationManager` module; `SDMPackageXML` digest must be validated against the site build | Lab ConfigMgr site |

---

## 4. Remaining steps (ordered)

1. **Set configurable values** (search for `CONFIGURABLE` / `CONFIRM` in the scripts):
   - STEP 1 `$SupportedBuilds[*].MinUbr` → your serviced baseline (KB needs July 8, 2025 CU or later).
   - STEP 5 `$Incompatible` → add products beyond Symantec Endpoint Encryption.
   - STEP 6 `$MinEspFreeMB` → ESP free-space threshold.
   - STEP 8 staged `AvailableUpdates` values your environment enforces (doc only).
2. **Functional-test each discovery script** on a Windows UEFI + Secure Boot device; verify the expected
   token at each rollout stage (not-started → DB updated → revoked → SVN). Test one device per hardware
   class (firmware key updates are device-specific).
3. **Run PSScriptAnalyzer**; resolve Error/Warning findings.
4. **Validate the builder** in a lab: `.\New-UefiCa2023Baseline.ps1 -SiteCode XXX -WhatIf`, then a real
   run. Confirm 17 CIs + baseline created and the `.cab` imports via **Import Configuration Data**. If
   digest injection fails on your CM build, re-run with `-ScaffoldOnly` and follow the generated
   `Build/Export/Console-Authoring-Steps.md`.
5. **Pilot-deploy** the baseline to a small test collection; confirm the report distinguishes
   `Compliant` / `RebootRequired` / `PatchRequired` / `Blocked` / `NotApplicable`.
6. **Sign the scripts** per your code-signing process (they ship unsigned).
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
