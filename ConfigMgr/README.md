# UEFI CA 2023 — Secure Boot Rollout Compliance Baseline (ConfigMgr)

> Author: Eden Nelson ([edennelson](https://github.com/EdenNelson))
> A Microsoft Configuration Manager **Compliance Baseline** of **18 single-purpose Configuration
> Items** that track the Secure Boot certificate rollout for **CVE-2023-24932 / KB5025885** through
> the full sequence — DB & boot-manager update → DBX revocation → SVN — and test for the blockers
> that stop a device from getting into compliance.

See [PLAN.md](../PLAN.md) for the full design rationale and the authoritative KB5025885 facts.

## Design rules

- **No reboots in remediation.** Any step that needs a restart reports a non-compliant
  `RebootRequired: …` value instead of rebooting.
- **Remediation is no-reboot and gated.** Remediation is enabled only on STEP 7, 8, 14, 15,
  and 17. STEP 8/15 stage Microsoft Secure Boot servicing through the approved tooling/registry
  path only after prerequisite gates pass; reboot-required states are reported, never actioned.
- **One thing per CI**, numbered `STEP n`. Each discovery script emits one line; the compliance rule
  is *value Equals `Compliant`*.

## Signing & functional testing

> **Enterprise requirement:** execution policy is enforced — scripts must carry a valid
> Authenticode signature before they will run. Re-sign after every edit.

### 1. Sign the scripts

**Bootstrap (first run, or after editing `Tools\Sign-Scripts.ps1` itself)**

`Tools\Sign-Scripts.ps1` arrives unsigned on initial clone. Sign the whole repo in one shot from
any PowerShell session (no execution-policy restriction on `Set-AuthenticodeSignature` itself):

```powershell
$cert = Get-Item Cert:\CurrentUser\My\5DDA731485FA5A0CEAE0BF00D87AB19757F8F30D
Get-ChildItem C:\path\to\UEFICA2023 -Recurse -Include *.ps1,*.psm1 |
    Where-Object { $_.FullName -notlike '*\Build\Export\*' -and $_.FullName -notlike '*\Build\Digests\*' } |
    ForEach-Object {
        Set-AuthenticodeSignature $_.FullName $cert -TimestampServer http://timestamp.digicert.com
    }
```

Replace `C:\path\to\UEFICA2023` with the actual repo root. The `-TimestampServer` argument countersigns
each signature with an RFC 3161 timestamp so signatures stay valid after the certificate expires.

**Ongoing** — after editing any script, re-sign everything:

```powershell
.\Tools\Sign-Scripts.ps1
```

This signs all `.ps1` and `.psm1` files in the repo and timestamps each signature via DigiCert's TSA.

### 2. Run functional tests

From an **elevated 64-bit PowerShell** on a UEFI + Secure Boot device:

```powershell
.\Tools\Invoke-TestSuite.ps1
```

Each step prints its compliance token alongside a `PASS`/`FAIL` verdict. **PASS** = exactly one
line of output (ConfigMgr contract met). The token itself is the device's current rollout state —
non-`Compliant` tokens on eligibility steps (1–6) mean the device needs attention before continuing.

To simulate the 32-bit ConfigMgr client host and exercise the sysnative 64-bit relaunch in
steps 9–12 and 15:

```powershell
.\Tools\Invoke-TestSuite.ps1 -Use32Bit
```

If `PSScriptAnalyzer` is installed the test suite runs a lint pass automatically at the end. Install
it once with:

```powershell
Install-Module PSScriptAnalyzer -Scope CurrentUser
```

---

## Step index

| # | CI | Folder | Remediation |
|---|----|--------|-------------|
| 1 | Patchable Windows build | [STEP-01](Steps/STEP-01-PatchableBuild/Discovery.ps1) | report-only |
| 2 | UEFI booted | [STEP-02](Steps/STEP-02-UefiBooted/Discovery.ps1) | report-only |
| 3 | Secure Boot enabled | [STEP-03](Steps/STEP-03-SecureBootEnabled/Discovery.ps1) | report-only |
| 4 | Device eligible for mitigations | [STEP-04](Steps/STEP-04-DeviceEligible/Discovery.ps1) | report-only |
| 5 | No incompatible boot software | [STEP-05](Steps/STEP-05-NoIncompatibleBootSoftware/Discovery.ps1) | report-only |
| 6 | Update readiness | [STEP-06](Steps/STEP-06-UpdateReadiness/Discovery.ps1) | report-only |
| 7 | Secure-Boot-Update task enabled | [STEP-07](Steps/STEP-07-SecureBootUpdateTask/Discovery.ps1) | **enable/create task** |
| 8 | Cert-update enrollment (driver) | [STEP-08](Steps/STEP-08-AvailableUpdates/Discovery.ps1) | **WinCsFlags /apply (gated)** |
| 9 | KEK 2023 updated | [STEP-09](Steps/STEP-09-KEK2023/Discovery.ps1) | report-only |
| 10 | DB updated (Windows UEFI CA 2023) | [STEP-10](Steps/STEP-10-DB-WindowsUEFICA2023/Discovery.ps1) | report-only |
| 11 | DB 3P (Microsoft UEFI CA 2023) | [STEP-11](Steps/STEP-11-DB-MicrosoftUEFICA2023/Discovery.ps1) | report-only |
| 12 | Option ROM 3P (Microsoft Option ROM UEFI CA 2023) | [STEP-12](Steps/STEP-12-DB-OptionROM2023/Discovery.ps1) | report-only |
| 13 | Servicing complete | [STEP-13](Steps/STEP-13-ServicingComplete/Discovery.ps1) | report-only |
| 14 | BitLocker recovery key safeguarded | [STEP-14](Steps/STEP-14-BitLockerKeySafeguarded/Discovery.ps1) | **add/escrow recovery-password protector** |
| 15 | Revocation applied | [STEP-15](Steps/STEP-15-RevocationApplied/Discovery.ps1) | **stage revocation/SVN (gated)** |
| 16 | SVN applied | [STEP-16](Steps/STEP-16-SVNApplied/Discovery.ps1) | report-only |
| 17 | No blocking errors or progress stalls | [STEP-17](Steps/STEP-17-NoBlockingErrors/Discovery.ps1) | **clear HighConfidenceOptOut only** |
| 18 | Reboot status | [STEP-18](Steps/STEP-18-RebootStatus/Discovery.ps1) | report-only |

## Compliance value glossary

Every discovery script outputs one of these. The rule passes only on `Compliant`; everything else is
non-compliant and the **string itself becomes the setting's Current Value** in the report.

| Value | Meaning |
|---|---|
| `Compliant` | Compliant, or the step does not apply to this device |
| `PatchRequired: …` | OS below the serviced patch baseline (STEP 1) |
| `UnsupportedOS: …` | Release out of scope / out of servicing (STEP 1) |
| `Blocked: …` | Device class / software cannot apply the mitigations (STEP 2, 4, 5, 6) |
| `SecureBootDisabled: …` | UEFI device with Secure Boot off (STEP 3) |
| `TaskDisabled` / `TaskMissing` | Servicing task not enabled (STEP 7 — remediable) |
| `NotUpdated: …` / `NotRevoked: …` / `NotApplied: …` | Stage not yet applied (reboot-gated, driven outside this baseline) |
| `Pending: …` / `NotStarted: …` | Servicing in progress / not begun (STEP 13) |
| `RebootRequired: …` | A reboot is needed to finish a pending operation — **never auto-rebooted** |
| `RecoveryKeyMissing: …` | BitLocker on with no recovery protector (STEP 14) |
| `MissingKEK / KnownIssue / FirmwareError / Backoff / OptedOut` | Progress blockers (STEP 17) |
| `NeedsReview: …` | Could not read a UEFI variable / value — investigate |

## Build

Run on the ConfigMgr site server / console host:

```powershell
# Dry run first
.\Build\New-UefiCa2023Baseline.ps1 -SiteCode PS1 -WhatIf

# Create the CIs and the three baselines directly in the site
.\Build\New-UefiCa2023Baseline.ps1 -SiteCode PS1 -ProviderMachineName cm01.contoso.com
```

- The builder creates each CI with real per-step descriptions, scopes it to Windows 10/11 client
  platforms, attaches the Discovery script and any matching Remediation script with supported
  ConfigurationManager cmdlets, and composes them into three baselines (main; reboot / maintenance
  window; ship-readiness) directly in the site. No `.cab` is produced.
- If script-setting authoring is not possible on your site build, re-run with `-ScaffoldOnly`; the builder
  creates the CI shells and writes `Build\Console-Authoring-Steps.md` with exact per-CI console steps.

### CI authoring settings (console or builder)

- **Run scripts using the logged-on user credentials = No** (run as SYSTEM).
- **Run scripts in 64-bit = Yes.** The cert-reading steps (9–12, 15) also self-relaunch in 64-bit, so
  they work either way; setting 64-bit avoids the extra relaunch.
- Compliance rule: discovered value **Equals** `Compliant`.
- Remediation: enable **only** on STEP 7, STEP 8, STEP 14, STEP 15, and STEP 17.
- Baseline deployment: check **Remediate noncompliant rules when supported** if the pilot should run
  those remediation scripts. Leave **Allow remediation outside maintenance windows** aligned to your
  maintenance-window policy.
- Three baselines, three postures: **main** remediates with *Allow remediation outside MW = On* (it
  never reboots); **reboot / maintenance window** remediates with *Allow remediation outside MW = Off*
  so its coordinated restart lands only inside a window; **ship-readiness** is **report-only** (red/green
  release gate) for the imaging/bench collection.

## Deployment order

1. Deploy the baseline to a **pilot collection** first (test one device per hardware class — firmware
   key updates are device-specific). Enable **Remediate noncompliant rules when supported** only for a
   collection where the gated STEP 7/8/14/15/17 remediations are approved to run.
2. Drive mitigation **#1+#2** (`AvailableUpdates = 0x5944`) from your rollout mechanism; watch
   STEPs 9, 10, 13 go compliant. Use STEP 17 to triage stuck devices.
3. Confirm STEPs 11–12 (third-party) compliant on devices that need them **before** revocation.
4. Complete the pre-revocation safety checklist below.
5. Drive mitigation **#3** (`0x80`) revocation; watch STEP 15. Then **#4** (`0x200`) SVN; watch STEP 16.

## Pre-revocation safety checklist (mitigations #3 and #4 are irreversible)

- [ ] **BitLocker recovery keys backed up / escrowed** (AD, Entra ID, or Intune) — STEP 14 flags the
      missing-protector case; escrow itself is confirmed server-side.
- [ ] **Recovery media created/refreshed** with boot files signed by `Windows UEFI CA 2023`.
- [ ] **All OSes updated on multi-boot devices** — revocation can render an un-updated OS unbootable.
- [ ] **No device-class blockers** outstanding (STEP 4/5/17): HP Sure Start firmware, Arm64/Qualcomm,
      VMware x86 VMs, Symantec Endpoint Encryption, Apple T2 / Boot Camp.
- [ ] STEPs 9–13 compliant fleet-wide.

> **Irreversible:** once the revocation is applied, it cannot be removed while Secure Boot stays on —
> even reformatting will not remove it. Test thoroughly per hardware class.

## Configurable values to confirm before production

- **STEP 1** — minimum build/UBR per release (default `0` = any revision passes). Set to your serviced
  baseline (KB5025885 needs the **July 8, 2025** monthly update or later).
- **STEP 5** — extend `$Incompatible` beyond Symantec Endpoint Encryption as needed.
- **STEP 6** — `$MinEspFreeMB` EFI System Partition free-space threshold (default 50 MB).
- **STEP 8** — the staged `AvailableUpdates` values (`0x5944` → `0x80` → `0x200`) your environment
  enforces. See [Setting.md](Steps/STEP-08-AvailableUpdates/Setting.md).

## Notes

- `Common/SecureBootDetection.reference.psm1` is an **authoring reference only**. ConfigMgr runs each
  CI script standalone, so its helpers are **inlined** into every `Discovery.ps1` — there is no
  runtime module dependency.
- Scripts ship **unsigned**; sign them at release per your code-signing process.
