# HANDOFF — UEFI CA 2023 ConfigMgr Baseline

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> Last updated: 2026-06-25
> Status: **Signed, parsed clean, rebuilt in ConfigMgr site CTA, and provider-verified as 18 script CIs + baseline. Re-verified live 2026-06-25 from the ConfigMgr console now installed on the working machine EN-DEV-NWRESD-0 (see §8). Ready for pilot testing with the deployment caveats below.**

This document tells a person or agent exactly what exists, what has been tested, what has **not**, and
the ordered steps remaining. Pair it with [PLAN.md](PLAN.md) (design) and
[ConfigMgr/README.md](ConfigMgr/README.md) (runbook).

---

## 1. Current state — what is built

A complete ConfigMgr compliance solution of **18 single-purpose CIs** for the Secure Boot UEFI CA 2023
rollout (CVE-2023-24932 / KB5025885), tracking the full sequence (DB/boot-manager → revocation → SVN)
plus the blocker tests.

Inventory now includes 34 signed PowerShell files across the ConfigMgr CIs, remediations,
example rollout scripts, and tools, plus the project notes/runbooks.

| Area | Files |
|---|---|
| Design / root | [PLAN.md](PLAN.md), this HANDOFF.md |
| Runbook | [ConfigMgr/README.md](ConfigMgr/README.md) |
| Discovery scripts (18) | `ConfigMgr/Steps/STEP-01..18/Discovery.ps1` |
| Remediation (5) | STEP 07, STEP 08, STEP 14, STEP 15, STEP 17 |
| Registry driver reference | [STEP-08 Setting.md](ConfigMgr/Steps/STEP-08-AvailableUpdates/Setting.md) |
| Builder + export | [Build/New-UefiCa2023Baseline.ps1](ConfigMgr/Build/New-UefiCa2023Baseline.ps1) |
| Authoring reference | [Common/SecureBootDetection.reference.psm1](ConfigMgr/Common/SecureBootDetection.reference.psm1) |
| Signing tool | [Tools/Sign-Scripts.ps1](Tools/Sign-Scripts.ps1) |
| Test runner | [Tools/Invoke-TestSuite.ps1](Tools/Invoke-TestSuite.ps1) |

---

## 2. Testing performed

### 2.1 Static parse validation — PASS
- Tool: `[System.Management.Automation.Language.Parser]::ParseFile()` on all 34 `.ps1`/`.psm1` files.
- Result: **0 parse errors.**
- Fix applied during testing: the reference `.psm1` had a nested `#>` inside a doc-comment example that
  prematurely closed the block comment (3 parse errors) — reworded and re-verified clean.

### 2.2 Output-contract smoke test (macOS) — PASS
- Ran each of the then-existing 17 `Discovery.ps1` files in a child `pwsh` on macOS (no registry, no Windows cmdlets).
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

All 34 PowerShell files are signed with
`CN=Eden Nelson` (thumbprint `5DDA731485FA5A0CEAE0BF00D87AB19757F8F30D`, valid to 2027-03-25) and
countersigned with an RFC 3161 timestamp via DigiCert. 10 files that contained non-ASCII characters
were re-saved with a UTF-8 BOM to fix a PowerShell 5.1 encoding risk (scripts without BOM are read as
system ANSI code page, causing multi-byte chars to be misinterpreted as string delimiters).

To re-sign after any edit: `.\Tools\Sign-Scripts.ps1`

### 2.4 Functional discovery testing on Windows VM (2026-06-23 historical suite) — 17/17 PASS

- Tool: `.\Tools\Invoke-TestSuite.ps1` (elevated 64-bit powershell.exe child per step).
- Device: Windows 11 build 26100, UEFI + Secure Boot enabled.
- Result: **17/17 PASS** for the then-existing discovery suite — every script emitted exactly one stdout line.
- Observed device state:

  | Step | Token | Meaning |
  |---|---|---|
  | 01–14, 17–18 | `Compliant` | All eligibility, cert, and BitLocker checks passing |
  | 15 | `NotRevoked: Windows Production PCA 2011 not yet present in DBX` | Revocation never staged on this device |
  | 16 | `NotApplied: SVN update (event 1042) not recorded` | SVN never staged on this device |

  STEP-15/16 non-compliant is correct: the firmware ground truth (DBX read) shows revocation + SVN were
  never staged here. The 2026-06-23 run first misreported these as `RebootRequired:` from stale 1800/1801
  events; the event-freshness fix corrected them (see TEST-NOTES §2). The STEP 7 task was `Compliant`.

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
  All affected scripts were re-signed after fixes. The current 34-file signing and parse checks also pass.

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
| **64-bit relaunch path** | Historical 2026-06-23 `-Use32Bit` suite passed; re-run after future discovery-script edits | `.\Tools\Invoke-TestSuite.ps1 -Use32Bit` |
| **Builder (direct to site)** | DONE 2026-06-25 in `CTA`: rebuilt to **19 CIs + 3 baselines** (Main 18 / Reboot-MW 19 / Ship-Readiness 7), CAB removed, readability applied. Provider-verified: membership, remediation on 07/08/14/15/17 + reboot CI, `Is64Bit` all true. | Re-run after builder edits |

---

## 4. Remaining steps (ordered)

1. **[DONE] Sign all scripts** — all 34 PowerShell files signed with timestamps. See `Tools\Sign-Scripts.ps1`
   for ongoing use. Re-run after any edit.

2. **[DONE historically] Functional discovery testing** — 17/17 PASS on Windows VM for the
   then-existing suite, including the `-Use32Bit` path. Re-run the functional suite after future
   discovery/remediation edits; current ConfigMgr readiness is based on the 2026-06-24 provider
   verification in section 4.5.

3. **[DONE] PSScriptAnalyzer** — 0 errors, 9 warnings (all accepted / false positive). See section 2.5.

4. **Set configurable values** (search for `CONFIGURABLE` / `CONFIRM` in the scripts):
   - STEP 1 `$SupportedBuilds[*].MinUbr` — set to your July 8, 2025 (or later) CU revision.
   - STEP 5 `$Incompatible` — add products beyond Symantec Endpoint Encryption.
   - STEP 6 `$MinEspFreeMB` — ESP free-space threshold.
   - STEP 8 staged `AvailableUpdates` values your environment enforces.

5. **[DONE] Validate the builder in ConfigMgr**: site `CTA` on `sccm-mp-02.intra.cascadetech.org`
   now has baseline `UEFI CA 2023 - Secure Boot Rollout` (`CI_ID 17654147`) with 18 provider-verified
   script CIs. The builder writes baselines directly to the site — no `.cab` export.

6. **Pilot-deploy** the baseline to a small test collection. If remediation should run, check
   **Remediate noncompliant rules when supported** on the baseline deployment. Confirm the report
   distinguishes `Compliant` / `RebootRequired` / `PatchRequired` / `Blocked` / `NotApplicable`.

7. **Drive the rollout** stages externally (GPO / rollout mechanism), watch the outcome CIs (9–13, 15,
   16), and complete the pre-revocation safety checklist in the README **before** `0x80` / `0x200`.

---

## 5. Design invariants — DO NOT break these

Any agent continuing this work must preserve:

- **No reboots in remediation.** Only **STEP 7, 8, 14, 15, and 17** remediate, and each is gated.
  A needed restart is reported as a `RebootRequired: ...` value, never actioned.
- **One line of stdout per discovery script**; compliance rule is *value Equals `Compliant`*. A
  not-applicable condition returns `Compliant` (so the owning gate reports the real finding, no double noise).
- **Self-contained scripts** — helpers are inlined; nothing dot-sources the reference `.psm1` at runtime.
- **64-bit relaunch** is required in the `Get-SecureBootUEFI` steps (09, 10, 11, 12, 15). Keep the
  `sysnative` `-EncodedCommand` guard if you edit those.
- **Do not modify signature (SIG) blocks** per the repo PowerShell instructions; scripts are signed at
  release by the author.

---

## 6. Known caveats / risks

- **ConfigMgr authoring should still be provider-verified after changes.** The builder now uses supported
  ConfigurationManager cmdlets for script settings/rules, but rerun the provider verification before
  deploying a newly rebuilt version.
- **STEP 16 (SVN)** detection is event-based (Event 1042), which can age out of the System log on
  long-lived devices — best-effort by design (the SVN firmware update is also optional per Microsoft).
- **STEP 14 (BitLocker)** confirms a local recovery-password protector exists; it does **not** prove the
  key is escrowed to AD / Entra ID / Intune — confirm escrow server-side before revocation.
- **STEP 17** suppresses firmware-error events 1795/1796 once `UEFICA2023Status=Updated` to avoid
  stale-error noise; KEK/known-issue/backoff/opt-out signals are always evaluated.
- **STEP 8** is a script CI with gated remediation. `Setting.md` remains only a reference for the
  AvailableUpdates/WinCsFlags behavior.

---

## 7. Decisions already locked (don't re-litigate without the user)

Full rollout **including** DBX revocation **and** SVN; STEP 8 verifies enrollment and remediates with
gated `WinCsFlags /apply`; remediating steps are STEP 7/8/14/15/17; OS scope Win10 22H2 + Win11
22H2/23H2/24H2/25H2 **client only**; third-party steps
**conditional**; reboot-needed surfaced via the compliance Current Value + CI name (no extra inventory
field). Rationale and the authoritative KB5025885 facts (staged values `0x5944` then `0x280` (revoke + SVN); success
events `1036`/`1799`/`1037`/`1042`) are in [PLAN.md](PLAN.md).

---

## 8. Live-site access & re-verification (2026-06-25)

> Cross-harness operational notes. Anything in this section is verified live against the ConfigMgr
> provider, not just inferred from the source tree.

### 8.1 Environment change — the console is now local

The working machine **`EN-DEV-NWRESD-0`** (Windows 11 build **26100.8655**, user `NWRESD\nelson.admin`)
now has the **ConfigMgr Admin Console + `ConfigurationManager` PowerShell module v5.2509.1036.1500**
installed (`SMS_ADMIN_UI_PATH` = `C:\Program Files (x86)\Microsoft Configuration Manager\AdminConsole\bin\i386`).

This **supersedes** the earlier project note that this box had no module and that builder validation
"needs a separate lab site server." The builder, provider queries, and CAB export now run **locally
here**. (Note this is the same machine as the lab test VM — it gained the console since the earlier note.)

### 8.2 Connect to the site (read-only or authoring)

```powershell
Import-Module (Join-Path (Split-Path $env:SMS_ADMIN_UI_PATH) 'ConfigurationManager.psd1')
# A CMSite drive 'CTA' auto-resolves on import (no manual New-PSDrive needed):
Set-Location 'CTA:\'                      # CTA -> sccm-mp-02.intra.cascadetech.org (site 5.00.9141.1000)
$CMPSSuppressFastNotUsedCheck = $true     # silence the -Fast lazy-property warning when reading SDMPackageXML
```

The CMSite provider/drive only exists **after** the module is imported in that same PowerShell process
(tool calls don't share shell state — import in every call that touches `CTA:\`).

### 8.3 Live state verified 2026-06-25 (read-only)

| Item | Value |
|---|---|
| Baseline | `UEFI CA 2023 - Secure Boot Rollout`, **CI_ID 17654147** (v2, modified 2026-06-24) |
| CIs | **18** present, IDs 17654078–17654146 (v4) |
| 64-bit | all 18 `Is64Bit="true"` |
| Remediation bodies | exactly **STEP 07, 08, 14, 15, 17** (matches design) |
| Platform scope | x64/ARM64 Windows 10 & 11 (client) |

No drift from the documented 2026-06-24 build in CI count, remediation set, 64-bit flag, or platform scope.
Also note 26100.8655 is **above** the STEP-01 patch floor (26100.4652), so this machine is patchable-compliant.

### 8.4 Provider / digest inspection gotchas (save the next agent the dead ends)

- Baseline cmdlet is **`Get-CMBaseline`**, *not* `Get-CMConfigurationBaseline` (the latter does not exist
  in this module). CIs are `Get-CMConfigurationItem`.
- `[xml]` **dotted navigation into `SDMPackageXML` returns empty** — the DCM digest is namespaced.
  Inspect with **regex over the raw `[string]$ci.SDMPackageXML`** instead of `$xml.Path.To.Node`.
- There is **no `Remediate="true"` rule attribute** on a script CI. Remediation enablement = the presence
  of a **`<RemediationScriptBody>`** node in the digest. Whether it actually *runs on clients* still depends
  on the baseline deployment's **"Remediate noncompliant rules when supported"** checkbox.
- 64-bit is serialized as **`Is64Bit="true"`** on the `ScriptDiscoverySource` element (not `RunAs64Bit`).
- Script bodies are in **`<DiscoveryScriptBody>`** / **`<RemediationScriptBody>`**.

### 8.5 OPEN ITEM — repo↔site script-body sync is unconfirmed

The script *bodies* stored in the live CIs were authored in the **2026-06-24** build. There is
**uncommitted local work since then** (new STEP-08/14/15/17 `Remediation.ps1`, builder rewrite to supported
cmdlets, re-signing). It has **not** been confirmed that the live CI bodies are byte-identical to the current
local `.ps1` files.

**Before pilot deploy**, confirm sync: for each step, diff the live `DiscoveryScriptBody` /
`RemediationScriptBody` against the local file, normalizing CRLF→LF.
- A **SIG-block-only** diff ⇒ the live build predates the latest re-sign; rebuild from local to refresh.
- A **logic** diff ⇒ the live baseline is **stale** and must be rebuilt before deploying.

**RESOLVED 2026-06-26:** the builder was run **live against CTA** this session. 18 CIs updated **in place**
(Set-CMComplianceSettingScript + Set-CMConfigurationItem — CI_IDs + per-CI compliance history preserved);
STEP-06 detached + recreated as **CI_ID 17654705** with two settings/rules. Main baseline **17654147 = v43**,
membership reset via Clear/Add. Live CI bodies now match the current local signed `.ps1` files.

### 8.6 OPEN ITEMS (2026-06-26) — BitLocker suspend during transition, MBAM escrow target, RebootRequired ownership

Cross-harness notes for the next session. Environment: clients are normally BitLocker-encrypted and managed by
**ConfigMgr BitLocker Management (MBAM)**.

**A) BitLocker left SUSPENDED/paused during the CA-2023 transition (NEW — observed by Eden).**
- *Why it happens:* a Secure Boot DB/DBX change alters the TPM **PCR[7]** measurement, which can invalidate the
  TPM key protector and throw the device into recovery at next boot. The Secure-Boot-Update servicing (and/or
  admins) **suspend BitLocker** for the finalize reboot to avoid a recovery prompt; on some devices it stays
  suspended → the box is left **unprotected**.
- *Current gap:* both STEP-14 scripts treat `ProtectionStatus = 'Off'` as "not protected → Compliant / No action".
  That bucket **includes a suspended-but-still-encrypted volume**, so a paused device reads **GREEN** and is
  skipped (not re-protected, not re-escrowed). Must distinguish *suspended* from *decrypted*.
- *Proposed test:* non-compliant when the OS volume is **encrypted but protection is Off/suspended**. Detect with
  `Get-BitLockerVolume` (`VolumeStatus` = FullyEncrypted/EncryptionInProgress **and** `ProtectionStatus` = Off),
  and the suspend count via `(Get-CimInstance -Namespace root\cimv2\security\MicrosoftVolumeEncryption -Class
  Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'").GetSuspendCount()` (or `manage-bde -status`).
  Implement as its own setting/rule (use the STEP-06 two-setting pattern so the failing rule names the cause) or a
  new CI — single-finding per rule, per invariant #3a.
- *Proposed remediation:* `Resume-BitLocker -MountPoint $env:SystemDrive`. **CAUTION — do NOT auto-resume blindly:**
  if a Secure Boot servicing **finalize reboot is still pending** (the same fresh-1800/1801 signal STEP-13/15/16/18
  use), resuming now re-seals to the CURRENT PCR[7]; the pending firmware change then alters PCR[7] on reboot →
  **recovery prompt across the fleet**. So gate the resume on "no finalize reboot pending," or intentionally allow
  the device to stay suspended for exactly one finalize reboot. Never trigger a mass recovery event.
- *Gating — IMPORTANT (Eden 2026-06-26, invariant 2a):* re-enabling protection is a **safe protective prerequisite**
  like STEP-07 (task) and STEP-14 (escrow) — it must **NOT** be gated behind the rollout prerequisite chain. If it
  were, a device with protection off but any *other* step non-compliant would have the resume **blocked** and be
  **left unprotected**. So it runs **ungated by the chain**, guarded ONLY by its own safety condition (no finalize
  reboot pending, per the CAUTION above). Mirrors how STEP-14 escrow is intentionally not chain-gated.

**B) AD/Entra escrow is fine to KEEP — but the key must ALSO be in MBAM, especially if it ROTATED (Eden 2026-06-26).**
- STEP-14 Remediation escrows with `Backup-BitLockerKeyProtector` (AD DS) + `BackupToAAD-BitLockerKeyProtector`
  (Entra ID). AD escrow is **acceptable and stays.** The gap: it does **not** ensure the key is in the **ConfigMgr
  BitLocker Management (MBAM) recovery database**, the environment's store of record.
- *Why it matters:* the recovery password can **rotate during the transition** — STEP-14 adds a fresh
  RecoveryPassword protector when none exists; a post-recovery rotation; or MBAM policy rotation. Whenever the key
  changes, **MBAM must hold the CURRENT key** — a stale MBAM record is useless if the device goes to recovery.
- *To do:* STEP-14 (and the protection-resume remediation in A) must **verify/force the current key into MBAM** after
  any add/rotate, in addition to AD. Confirm the supported MBAM read/escrow mechanism (the CM BitLocker management
  client agent escrows on policy) — do **not** assume cmdlet names. STEP-14 Discovery already notes escrow is
  server-side; the new MBAM check would make "current key is in MBAM" a real prerequisite for STEP-15.

**C) Cross-CI `RebootRequired` double-noise (deferred decision).** STEP-13/15/16 each emit `RebootRequired` while
STEP-18 owns "reboot pending." Left as-is intentionally; decide whether STEP-18 should be the sole owner.
