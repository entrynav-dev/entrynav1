# EntryNav1 SSH unlock

> ## ⚠ IMPORTANT — update the head unit first
> **The head unit must first be fully updated to the latest I-Step using the latest matching
> PSdZData** (for example with E-Sys/ISTA) **before this tool can be used.** Only after that
> update is complete should you select that same latest PSdZData in SSH Exploiter and use the
> patch/unlock. If the HU's BTLD or SWFL_00002465 versions do not match the selected PSdZData,
> the tool refuses the patch. This tool is not a replacement for the I-Step / PSdZData update.

**Windows downloads:** [GitHub Release v1.7.3](https://github.com/BimmerSLO/entrynav1/releases/tag/v1.7.3)
— SSH Exploiter only (EXE, launcher, ZIP and SHA-256 checksums). v1.7.3 adds a GUI **Flash
mode** selector with two buttons: **Slow flash** (legacy gateway path, about 21 minutes)
and **Fast flash (experimental)** (direct-HU path, requires a nonzero HU IP).
The same choice is available in the CLI as `--flash-mode slow|fast`;
`--allow-gateway-fallback` is a deprecated alias for `--flash-mode slow`.
It includes v1.7.2's fail-closed HU-IP guard, v1.7.1's checked-by-default coding restore,
CAFD-missing warning/uncheck and SSH-open confirmation, plus v1.7.0's integrated unlock
pipeline. It builds on v1.6.0 and earlier releases.

> **Fork safety additions (not in the upstream v1.7.3 download).** This branch adds a
> required complete NCD/CPS + `/coding` backup gate for `130.026.001`, a two-reading DME
> charger-voltage gate, private original-`/var/switch` snapshots with `restore-switch`, and
> a recovery-only cleanup command. It keeps upstream's automatic stock-SWFL restore, default
> CAFD coding restore, mode audit, exact SVK comparison and v1.7.2's fail-closed direct-HU
> IP guard. This fork keeps **Fast flash** selected by default; Slow flash is an explicit
> user choice. The fork additions are covered by offline tests; the combined GUI flow has
> not itself been run end-to-end on a vehicle.

**Support:** This is a free, independent project. If it helped you and you feel generous,
you can [send a PayPal donation to @BimmerSLO](https://paypal.me/BimmerSLO). Thank you!

SSH-enable tooling for the first-generation BMW/MINI **EntryNav1** (`HU_ENTRYNAV`,
ARMv7 Linux, software 130.026.001). The repository contains:

- **SSH Exploiter** — the single Tkinter desktop application: select full PSdZData or an
  SWFL_00002465-only folder, read the HU, verify the BTLD/SWFL match, derive or load L3/L4
  keys, verify the root password against the EVFS crypt hash, require a complete coding
  backup for `130.026.001`, then patch/unlock, restore stock SWFL and verify SVK/CAFD;
- the shared Python unlock/restore core and offline EVFS builder;
- the complete key-validated NCD/CPS + `/coding` backup/restore toolkit;
- an offline EVFS **builder for all five supported PSdZData `swfl_00002465` versions**.

No BMW firmware, L3/L4 keys, passwords, VINs or other private data are in this repository.
SSH Exploiter derives L3/L4 from the selected PSdZData at runtime by default. Optionally,
**Choose INI…** loads L3/L4 keys and the SSH password from a local `entrynav1.ini`
(in `.gitignore`, never committed) to bypass the PSdZData/E-Sys derivation and password
prompt. It reads the root password hash from the stock EVFS.

> **Status and risk.** The 130_026_001 profile and the CLI unlock flow were exercised on our
> bench unit on 2026-12-29; the v1.6.0 fast-transfer and original-page root-window restore
> were exercised on it on 2026-12-31 (the final bench validation used a test-only support-gate
> bypass after earlier SVK experiments; the Tk GUI wrapper was not part of the live run).
> The stock-SWFL-only restore was live-verified on 2026-12-31. The integrated pipeline
> (patch/unlock → stock restore → coding restore → final 100A/100E mode audit → exact
> SVK comparison) was then completed live on the same unit: it returned `0`, left both
> modes at `0`, and the final 24-entry SVK was identical to the CAFD-complete starting
> snapshot. The pipeline's SSH-open confirmation callback was exercised; the Tk dialogs
> themselves were not part of the live run.
> The same full pipeline was rerun successfully after the v1.7.2 fail-closed IP guard and
> after the v1.7.3 flash-mode selector change on 2027-01-01.
> This fork's additional complete-backup gate, voltage gate, original-switch snapshots and
> recovery-only cleanup are offline-tested only; the added `/coding`-file restore wrapper has
> not itself been bench-validated end to end.
> The 010_006_019, 130_008_003, 130_009_004 and 130_016_001 patches are built offline and
> hash-verified but have **not been flashed on a unit**. This is not a supported BMW
> procedure. Use only on your own bench hardware, with a tested E‑Sys / stock-SWFL recovery
> path and stable power.

## Supported EVFS versions

All five `swfl_00002465` versions from our PSdZData collections are handled. The builder selects
the profile from the SHA-256 of the stock SWFL you supply.

| EVFS version | debug manager | stock SHA-256 | patched SWFL SHA-256 | status |
|---|---|---|---|---|
| `010_006_019` | `debug_mode_manager-3.5.0` | `85163e65…b9722227` | `f18c8bb9…82de18b6` | offline-built, not flashed |
| `130_008_003` | `debug_mode_manager-3.9.0` | `d7e1df20…b325096a` | `05e2e0c0…91eb660e` | offline-built, not flashed |
| `130_009_004` | `debug_mode_manager-3.9.0` | `86e8385c…8c66776e` | `5c378241…bc7fa0c8` | offline-built, not flashed |
| `130_016_001` | `debug_mode_manager-3.9.0` | `7c822251…89f92023` | `bcdc06fb…0f6dd870` | offline-built, not flashed |
| `130_026_001` | `debug_mode_manager-3.9.0` | `6ed24c48…ae233eb7` | `a44b39fb…0d82e7d5` | bench-verified path |

Full hashes are in [docs/PATCH_REPORT.md](docs/PATCH_REPORT.md).
The EVFS number is `SWFL_00002465`; BTLD must be `00001ABA` (the tested unit is 130.026.001).
This is the full set of EVFS images in our local PSdZData, **not a claim of universal
EntryNav1 support** — see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for known gaps and
how to report another variant.

Two version-specific details:

- **3.5.0** needs the equivalent return stub `mov r0,#0; mov pc,lr` rather than
  `mov r0,#0; bx lr`, because its LZO block + 2040-byte aligned slot has zero spare bytes.
- **130_008_003, 130_009_004 and 130_016_001** need LZMA preset 7 (16 MiB dictionary) to fit
  their fixed stream slots; the default 8 MiB dictionary is slightly too large. They are valid
  standard LZMA streams and round-trip, but these versions have not been booted on hardware yet.

## SSH Exploiter — the desktop app

**`ssh_exploiter.py`** is the only GUI in this repository:

> **Ignition on + charger connected.** Reading the HU requires the ignition to be ON, and
> the full unlock requires it to remain ON with a charger connected. The section headings
> and pre-flash confirmation in the app repeat this reminder. The app cannot detect
> ignition state, so confirm it yourself before connecting and before flashing.

On shorter windows, sections 1–3 scroll vertically while the patch/status section, ignition
reminder and log stay fixed. This prevents a long backup-status message from squeezing the
log down to an unusable height.

The **Connect & read HU** and **Patch SWFL and unlock SSH** buttons use the platform default
font in bold with extra padding, making them easier to hit on macOS and other high-density
displays.

0. **Prerequisite:** update the HU to the **latest I-Step** with the latest matching **PSdZData**
   first. This tool is only used after that update, on a HU whose software is already up to date.
1. **Select a source folder:**
   - **PSdZData folder…** — a full PSdZData root. It scans `security/` and the
     `swe/swfl/swfl_00002465.bin.*` / `swe/btld/btld_00001aba.bin.*` files.
   - **SWFL_00002465 folder…** — a folder that directly contains the collection of
     `swfl_00002465.bin.<version>` files. This mode needs no BTLD/security files, but it
     cannot derive keys, so an INI with L3/L4 keys is required.
2. **Optional: Choose INI…** — load a local INI containing L3/L4 keys and the SSH root
   password. If it contains both L3 and L4 for the HU's BTLD, those keys are used directly
   and **the PSdZData/E-Sys key derivation is bypassed**. A password in the INI is checked
   against the EVFS root hash and no password prompt is needed. Without an INI, keys are
   derived from full PSdZData (using E-Sys `resource.jar`) and the password is prompted.
   The INI can also override `gateway`, `tester_address`, timeouts, `f15a`, SSH hostkey and
   PuTTY tool paths; see [INI configuration](#ini-configuration).
   **Optional: E-Sys installation folder** — if you are using full PSdZData without INI key
   overrides, set this folder (Browse E-Sys…). Blank means auto-search. It is used only for
   automatic L3/L4 key derivation and has no effect when the INI supplies the keys. For the
   fork's complete `130.026.001` backup workflow the INI must also provide `[coding] keys`
   and `backup_dir`; without it the GUI cannot satisfy the unlock gate.
3. **Connect & read HU** connects to the gateway (auto-discovered over UDP 6811 unless the
   INI supplies one) and reads VIN, IP,
   SSH state and the complete SVK inventory.
   It also reads **DID 100A — ENERGIESPARMODE** (0 normal, 1 production, 2 transport,
   3 flash). If the result is non-zero, the app sends `31 01 0F 0C 00` to set normal mode,
   reads DID 100A back to verify 00, and returns to the default session. The CLI preflight
   paths do the same. The flash flow also restores flash mode before every reset.
4. It compares the HU's **BTLD 00001ABA** and **SWFL_00002465** versions with the files in the
   selected PSdZData (including the stock SWFL SHA profile check).
5. Without INI key overrides it **automatically derives both the L3 and L4 RSA keys** for the HU's BTLD from
   `security/sec_auth_l3.xml` / `sec_auth_l4.xml` + `sec_security.lic` +
   `sec_keyreference.xml` and the E-Sys logo passphrase. There are no key files to select.
   The E-Sys `resource.jar` containing `bmw_logo.png` / `bmw_mini_logo.png` is read from the
   selected E-Sys install folder, or searched automatically under `C:\EC-APPS\E-Sys*\lib\PsdZ\resource.jar`
   when the field is blank. An explicit selection replaces auto-search and must contain a
   `lib\PsdZ\resource.jar`; a direct resource.jar path also works. `--esys` is the script
   equivalent; `SSH_EXPLOITER_RESOURCE_JAR` can also override auto-search.
6. Without an INI password, **the only text the user enters is the SSH root password.** It is checked against the
   root hash found in the selected stock EVFS: **DES crypt** (13-character hash) on the
   130_x builds; the older 010 build uses MD5-crypt and is handled as well. A wrong password
   aborts before any patch or flash.
7. Only when versions match, L3+L4 keys are available and the password matches does the
   **Patch SWFL and unlock SSH…** button become eligible. For `130.026.001`, a verified
   complete NCD/CPS + `/coding` backup for the connected VIN is also required before the
   integrated pipeline may start.

### Integrated unlock pipeline

The main unlock runs this sequence and reports each stage in the log:

For `130.026.001`, this fork additionally requires a verified complete NCD/CPS + `/coding`
backup for the connected VIN before the erase. It also validates the L3 key and reads DME
voltage twice (minimum `13.0 V`) before the pipeline starts. These gates stop before any
vehicle write; the upstream raw UDS coding backup below is still made automatically.

1. Save the initial F101/SVK list, VIN, F15A and unit identity. The compatibility gate
   requires one supported `SWFL_00002465` and `BTLD_00001ABA`.
2. Read and save the CAFD coding backup. This happens on every run before any flash.
   **Restore coding afterwards** is checked by default. If the SVK has no CAFD entry,
   the GUI warns the user, unchecks the option, and disables it because coding restore is
   not possible without CAFD. If a later read finds CAFD, the option is enabled and
   checked again.
3. Flash the patched EVFS, create the temporary root window, write the persistent debug
   switch and verify the SSH unlock. In this fork the original `/var` switch state is
   captured before `04 86` is written.
4. Automatically restore the original stock `SWFL_00002465` with the E-Sys-style
   `CheckProgrammingDependencies`/VIN (`F190`) finalization, then reboot and verify.
5. If the checkbox is ticked, restore the saved coding blocks, reset and verify.
6. **After the coding restore**, check the final modes: read and clear `100A`
   ENERGIESPARMODE and `100E` BETRIEBSMODE if non-normal, then read both back. A guard
   clear also happens during preflight before any flash, but the authoritative check is
   after coding so it proves the state left for the user. The final check occurs here,
   not before the coding restore.
7. Read F101 again and compare the complete final SVK multiset with the initial snapshot.
   The log lists every missing or extra record. Exit code `0` means the whole pipeline
   matched; `6` means the stock SWFL restore failed or did not verify; `7` means the final
   mode check failed; `8` means the final SVK differs from the start (for example, CAFD
   is missing when coding restore was not selected).
   For any missing entries, the log and GUI say what to do next: missing SWFL → flash
   the HU (stock SWFL/E-Sys flash); missing CAFD → restore/code CAFD (E-Sys coding);
   both missing → both actions. Other missing entries recommend a full E-Sys flash.

The pipeline's coding restore operates on the UDS coding blocks; it does not upload the
six reconstructed files under `/coding`. For `130.026.001`, this fork therefore requires the
complete backup above and documents the separate complete helper restore below. After that
restore (and any fallback E-Sys work), restore the captured original `/var` switch.

### Faster direct-HU transfer

The gateway connection caps the UDS maximum block length at about 4 KiB. For the flash data
phase, SSH Exploiter now follows E-Sys's route: it enters extended session on the gateway,
sends `31 01 10 0E` (ActivateProgrammingMode), waits for the HU's own port 6801 to open, and
connects there for the actual flash. That listener negotiates 65,525-byte blocks (65,523 data
bytes); the 30.2 MB bench transfer completed in **28.5 s** (462 blocks) instead of ~20 minutes
over the gateway. While transferring, the app also sends `3E 80` TesterPresent to functional
address `0xDF` every two seconds, as E-Sys does; without it the HU dropped the direct
connection after 256 blocks. After the flash reset the app sends `31 01 10 10 01` (RC_SDB), waits 30 s, then
`31 01 10 0F` (RC_AAM), matching E-Sys and allowing the HU to leave the programming-mode
F186 state and boot the app again.

**Flash mode selector (v1.7.3):** the GUI offers **Slow flash** and **Fast flash
(experimental)**. This fork preselects **Fast flash**; upstream v1.7.3 defaults the GUI to
Slow. **Slow flash** always uses the legacy 4 KiB gateway path (about 21 minutes); it does
not require an HU IP. **Fast flash (experimental)** uses the direct-HU listener and requires
a nonzero IPv4 address from DID `172A`. If the HU reports `0.0.0.0` while Fast is selected,
the app shows NOT READY, and `unlock`/`restore` refuse **before any EVFS erase or write**;
configure DHCP/ICS or a DHCP server on the ENET adapter, reconnect, and confirm a nonzero
`HU IP`. If Fast activation or listener opening fails with a valid IP, it also refuses
before erase. Issue #4 (HU IP `0.0.0.0`, debug-manager Signal 7) had used the slow gateway
path. The CLI default is `fast`; `--flash-mode slow` selects Slow flash and
`--allow-gateway-fallback` is a deprecated alias for it.

### Automatic UDS coding backup and SVK pipeline

The backup is always read before the EVFS erase: coding blocks `0x3000–0x3007` and the
pre-commit `0x37FE` timestamp over UDS (Coding session + L3 auth), saved as a private JSON
file under `<work_dir>\coding_backups\`.

The checkbox is **checked by default** and only controls whether that backup is written
back. If the connected SVK has no CAFD record, the app warns, unchecks, and disables it
(and checks it again only after a later read finds CAFD). When ticked, the restore happens
**after** the stock SWFL restore has completed:
write the original blocks and NCD signature, commit (`31 01 0F 01`, requiring the `00`
success byte seen from E-Sys), restore the timestamp, verify `37FE` and block readback,
reset and verify. The final SVK comparison is the authority on whether CAFD came back.

The live run on 2026-12-31 confirmed that this restore path recreates the missing CAFD
entry after the stock SWFL restore: the final F101 was back to the 24-entry CAFD-complete
starting snapshot. If the final check fails, code the HU with E‑Sys; the backup is
retained. Backups contain car-specific coding data — keep them local/private. The CLI
option is `--restore-coding`. With the option off, the pipeline still restores the stock
SWFL, checks modes and compares the SVK; the expected result on our bench is a mismatch
because the stock flash removes CAFD.

The live-verified stock-SWFL-only restore (before this pipeline wrapper) restored
`SWFL_00002465` to F101 (23 entries, CAFD absent) with CheckMemory `00` and CPD status
`01`. The full chained sequence with coding restore enabled was then live-verified on
2026-12-31 with the same successful end state recorded in the status note above.

### Complete signed coding backup gate and `/coding` restore

The integrated upstream pipeline saves raw UDS blocks and live-verified that stock SWFL
restore plus CAFD coding brings the final SVK back to the initial 24-entry snapshot. On this
fork, `130.026.001` additionally requires the complete research helper before unlock because
that pipeline does not upload the six filesystem files under `/coding` and does not validate
the NCD signature with the private coding keys.

The complete workflow:

- backs up NCD groups `0x3000–0x3007`, the 7-byte CPS `0x37FE`, and six reconstructed
  `/coding` files (`HMI`, `ExBox`, `Audio_System`, `Telefon_Telematik_Online`,
  `System_Adjustment`, `APIX_CID`), plus raw F101/F15A, metadata and a SHA-256 manifest;
- verifies the NCD signature with the private coding keys before saving and again before
  restore; refuses a backup whose pre-flash F101 baseline is missing CAFD or contains a
  `TYPE_46` placeholder;
- writes the directory and files privately (`0700`/`0600`) and never overwrites an existing
  backup directory;
- restores NCD/CPS, then uploads all six `/coding` files over root SSH, reboots and verifies
  F101, the NCD signature, CPS, `/coding` bytes and `HMI.service`.

In SSH Exploiter, select an INI with `[coding] keys` and `[coding] backup_dir`. After
connecting, **Back up NCD/CPS + /coding…** performs the read-only capture. The app selects the
newest verified backup for that VIN, and the unlock button stays disabled until one is
present. The upstream raw-block backup remains automatic and its GUI restore is checked by
default. If the HU has no CAFD entry, the complete gate cannot be satisfied; restore CAFD
with E-Sys first. On a controlled bench only, the CLI `--skip-coding-backup-check` bypasses
this gate.

For CLI use:

```powershell
$env:F31_CODING_KEYS = 'C:\secure\coding_keys.json'
python entrynav1_coding_backup_restore.py backup `
    --gateway 169.254.96.86 --local-ip 169.254.96.1 `
    --backup-dir backups

python entrynav1_restore_kit.py `
    --stock-swfl C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    --coding-backup backups\<backup-directory>

python entrynav1_coding_backup_restore.py restore `
    --backup backups\<backup-directory> `
    --gateway 169.254.96.86 --local-ip 169.254.96.1
```

The helper is currently limited to `130.026.001`. The restore command prompts for the root
password and should be run after the integrated pipeline reports success while debug SSH is
still enabled. The helper's full restore wrapper has not yet been run end-to-end on a vehicle;
the underlying manual flow was reported successful on a second car. The integrated pipeline's
live-verified SVK/CAFD result does not by itself prove the `/coding` filesystem layer.

The restore success output ends with a reminder to restore the original `/var` switch after
the HMI check and any fallback E-Sys work. The helper does not restore the switch itself.

### Charger, switch and recovery safeguards

- **Ignition reminder.** The GUI's read and patch section headings and its pre-flash
  confirmation, plus both CLI confirmation paths, state that ignition must be ON and the
  charger connected. This is a reminder only: the app cannot detect ignition state, and the
  voltage reading remains the actual charger check before erase.
- **Voltage gate.** Before an EVFS erase, `unlock` and the manual `restore` command read DME
  PID `0x42` twice, two seconds apart. The lower reading must be at least `13.0 V`
  (`[safety] min_voltage`). Failure to read or a low reading stops before erase.
  `--skip-voltage-check` is only for a controlled bench supply.
- **Original `/var` switch.** At the first root window, before `04 86` is written, the tool
  records the original switch's exact bytes and mode, or an explicit absent marker, in a
  private JSON snapshot. The snapshot is tied to the VIN hash. On a rerun where the live
  switch is already `04 86`, the GUI/core reuses a VIN-matched snapshot from
  `switch_backup_dir`; conflicting snapshots or no match require an explicit
  `--switch-backup`. Restoring the switch and rebooting is the final step to turn debug SSH
  off. A full E-Sys flash or stock-EVFS reflash does **not** undo it: `/var` persists, so the
  debug firewall/SSH behaviour can remain after E-Sys has restored all flash partitions.
- **Recovery cleanup.** The integrated flash path already calls upstream's
  `restore_flash_mode()` before every reset and audits `100A`/`100E`. A separate `cleanup`
  command remains for interrupted runs or residual modes; it clears flash preconditions and
  both mode fields with readback.

Run from source:

```powershell
python -m pip install -r requirements.txt
python ssh_exploiter.py
# optionally prefill the path:
python ssh_exploiter.py --psdzdata C:\Data\psdzdata
# optionally prefill a local INI:
python ssh_exploiter.py --psdzdata C:\Data\psdzdata --ini entrynav1.ini
```

On macOS, the app applies an explicit light palette to its classic Tk labels/text
and window background, matching the `clam` ttk theme. This keeps the content readable
when macOS is in Dark Mode; the native dialogs follow the system appearance.

Build its windowed EXE:

```powershell
python build_exe.py
```

This creates `dist\SSH_Exploiter.exe`, `dist\Run_SSH_Exploiter.cmd` and a copy of
`entrynav1.example.ini`. Use the `.cmd` launcher for the same local-TEMP reason as before.
An INI is optional: choose it in the app to use your own L3/L4 keys and SSH password.

![SSH Exploiter preview](docs/images/ssh_exploiter_preview.png)

Offline checks with the real PSdZData confirm the five SWFL versions, exact L3/L4 key
derivation, shadow-hash extraction and DES password verification. The live Connect/Read HU
path could not be re-tested because the bench HU was offline; the HU inventory screen was
smoke-tested with synthetic SVK data.

Offline diagnostic (works without a HU):

```powershell
python ssh_exploiter.py --self-test --psdzdata C:\Data\psdzdata
# optional: set SSH_EXPLOITER_SELF_TEST_PASSWORD to also verify the DES password check
```

### Compatibility reporting for other EntryNav1 variants

The app deliberately refuses unknown BTLD/EVFS versions. After **Connect & read HU** succeeds,
**Save compatibility report…** is enabled even when the unit is unsupported. It writes a
JSON report with the full SVK inventory (including HWEL, BTLD and SWFL versions),
F101 F15A, PSdZData version lists and the support decision/errors. It omits the VIN, L3/L4
key values, root crypt hash, password and IP addresses. The report includes the observed
energy-saving mode after the preflight check/clear.

The same sanitized report can be generated without the GUI, without asking for a password:

```powershell
python ssh_exploiter.py --compat-report .\entrynav1-compat.json --psdzdata C:\Data\psdzdata
# optional if gateway autodiscovery is ambiguous:
#   --gateway 169.254.96.86
```

`--compat-report` checks the HU and exits; it never enters a flash session, after a normal
energy mode has been verified. Like the GUI preflight, if DID `100A` is non-zero it sets
normal mode first (`31 01 0F 0C 00`). It writes no coding data or firmware and asks for no
password. This is useful for collecting evidence from other EntryNav1 units.

Please attach that JSON to a GitHub issue if you have another EntryNav1 hardware/software
revision. The report is the evidence needed to add and test support safely. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## INI configuration (optional)

An INI is optional for read-only operations and **required for SWFL-only mode**. Use
**Choose INI…** in SSH Exploiter (or `--ini entrynav1.ini`) to load L3/L4 keys and the SSH
root password from a local file. If both L3 and L4 are present for the HU's BTLD, they are
used directly and PSdZData/E-Sys key derivation is bypassed. The INI password is verified
against the EVFS root hash before unlocking and is then used without prompting.

This fork's complete coding-backup workflow also reads its private key path and backup
directory from the INI. Without them the GUI cannot create or supply the backup required by
the `130.026.001` unlock gate, so the unlock button stays disabled. The CLI equivalents are
`F31_CODING_KEYS` and explicit helper arguments.

Copy [`entrynav1.example.ini`](entrynav1.example.ini) to `entrynav1.ini` (ignored by Git).
The real file may contain secrets; never commit it. If you do not select an INI, full
PSdZData mode derives the keys from security files + E-Sys `resource.jar` and prompts for
the SSH password when you start the unlock.

The INI can hold **key paths**:

```ini
[keys]
l3_00001ABA = keys/l3_00001ABA.py
l4_00001ABA = keys/l4_00001ABA.py
```

or **inline numeric key values** (same names `N`, `D`, `E`, `MODLEN`), which override paths:

```ini
[L3_00001ABA]
N = 0x...
D = 0x...
E = 65537
MODLEN = 256

[L4_00001ABA]
N = 0x...
D = 0x...
E = 65537
MODLEN = 256
```

Optional connection/tool fields honored by SSH Exploiter: `gateway` (blank = auto-discover
over UDP 6811), `tester_address`, `f15a` (blank or `auto` = read from this car's F101;
explicit 13 bytes = override), `work_dir`, the timeout values, and
`[ssh] password`, `hostkey_sha256`, `plink`, `pscp`. Relative paths resolve from the INI
file's folder. The legacy `stock_swfl` field is ignored by SSH Exploiter — the selected
source folder supplies the SWFL files.

Safety and complete-backup fields:

```ini
[safety]
min_voltage = 13.0
cleanup_wait = 240
switch_backup_dir = backups\switch

[coding]
keys = keys\coding_keys.json
backup_dir = backups
```

`[coding] keys` is the private L3/NCD coding-key JSON. `[coding] backup_dir` is searched for
the newest verified complete backup for the connected VIN. Keep both outside Git.

## CLI

```powershell
# offline: build the correct patched SWFL for whichever stock version you give it
python entrynav1_ssh_unlock.py build `
    C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    .\swfl_00002465_patched.bin

# preflight (shows VIN, SVK, EVFS version, patchability, SSH state; clears non-normal energy mode)
python entrynav1_ssh_unlock.py preflight --gateway 169.254.96.86

# REQUIRED for 130.026.001: complete NCD/CPS + /coding backup for this car
$env:F31_CODING_KEYS = 'C:\secure\coding_keys.json'
python entrynav1_coding_backup_restore.py backup `
    --gateway 169.254.96.86 --local-ip 169.254.96.1 `
    --backup-dir backups
python entrynav1_restore_kit.py `
    --stock-swfl C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    --coding-backup backups\<backup-directory>

# full integrated pipeline: unlock, stock-SWFL restore, coding restore, mode audit, SVK check
python entrynav1_ssh_unlock.py unlock `
    --gateway 169.254.96.86 `
    --stock-swfl C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    --l3-key .\private\l3_00001ABA.py `
    --coding-backup backups\<backup-directory> `
    --restore-coding `
    --switch-backup-dir backups\switch

# after a successful pipeline: restore the six /coding filesystem files (root SSH required)
python entrynav1_coding_backup_restore.py restore `
    --backup backups\<backup-directory> `
    --gateway 169.254.96.86 --local-ip 169.254.96.1

# recovery only: clear residual flash/CommunicationControl and 100A/100E modes
python entrynav1_ssh_unlock.py cleanup --gateway 169.254.96.86

# final step, after complete coding restore and any fallback E-Sys work
# (the helper prints this reminder; it does not restore the switch itself)
python entrynav1_ssh_unlock.py restore-switch `
    --ssh-ip <HU-IP> --switch-backup .\backups\switch\<snapshot>.json --reboot

# emergency recovery: reflash the stock EVFS over UDS
python entrynav1_ssh_unlock.py restore ... --stock-swfl ... --l3-key ...
```

`unlock` prompts for the SSH password before flashing if it is not in
`ENTRYNAV1_SSH_PASSWORD`/`--password-file`. If TCP 22 is already open, it notifies and asks
whether to continue anyway; declining makes no changes. `--force-reflash` skips that
confirmation, and non-interactive `--yes` counts as consent.
`unlock` and `restore` default to fast flash and require a nonzero HU IP; if `HU IP` is
`0.0.0.0` they stop before the erase. Use `--flash-mode slow` to force the legacy gateway
path (~21 minutes). `--allow-gateway-fallback` is a deprecated alias for slow mode.
`unlock` and `restore` read this car's 13-byte F15A fingerprint from the F101 header
automatically. If the car does not return it, pass the value explicitly with
`--f15a`; the tool will not fall back to another car's captured value.

Before any erase, this fork validates the L3 key, reads DME voltage twice and, for
`130.026.001`, requires a verified complete `--coding-backup`. The normal pipeline then
restores stock `SWFL_00002465`, restores coding by default in the GUI, audits modes and
compares the final SVK; E-Sys remains the fallback if that comparison fails or for
factory/downgrade work. `restore` (stock EVFS only) remains an emergency fallback and is
deliberately available without the complete-backup gate, while still checking L3 and voltage.
`--skip-coding-backup-check` is a controlled bench override for the complete-backup gate.

Other subcommands: `root-window` to resume at an existing SSH window (pass
`--switch-backup` if the switch may already have been written), `cleanup` for recovery, and
`restore-switch` to restore the captured original switch after coding work.

## Offline tests

```powershell
$env:ENTRYNAV1_STOCK_SWFL_DIR = 'C:\Data\psdzdata\swe\swfl'
python -m unittest discover -s tests -v
```

The builder tests read the stock SWFL files from that directory and verify their expected
patched hashes (point it at a folder holding all five to cover every profile). Without the
environment variable those tests are skipped; INI and inventory parser tests still run.

## How the unlock works

1. Build a patched EVFS from your own stock SWFL: put `mov r0,#0` at the start of
   `DebugModeManager::check_debug_mode()` in the EVFS `/bin/debug_mode_manager-*`, so the
   temporary boot selects the Linux-debug branch and starts `sshd`.
2. Validate the L3 key, verify the complete `130.026.001` coding backup for this VIN, read
   DME voltage twice, and save this car's F15A.
3. Flash the patched EVFS over UDS (session 02 + L3 SecurityAccess + F15A + erase +
   three RequestDownload segments + CheckMemory + reset). CheckMemory returns `01` for the
   patched image by design (stock SWE descriptor).
4. Catch the brief root SSH window. Capture the original `/var/opt/firewall/switch` state.
   Upload the original 4 KiB debug-manager page saved from the stock SWFL during the build,
   write it at page 2 with `dd ... bs=4096 seek=2 conv=notrunc`, then verify the restored
   file's original MD5.
5. Write `/var/opt/firewall/switch` = two bytes `04 86` (valid debug value; mode 0644) into
   the separate `/var` ext4 partition, then reboot. The stock debug manager selects debug
   and starts `sshd`.
6. Automatically flash stock `SWFL_00002465` back, restore the saved UDS coding blocks, reset,
   and audit `100A`/`100E` and the complete final SVK against the initial snapshot. The
   original manager file on the tested unit was 29,052 bytes.
7. Restore the six `/coding` files from the complete backup helper, then restore the
   captured original switch as the final step.

The exact stock-switch test: `0x0486 % 0x269 == 0x21D` -> debug branch.

## Files

| File | What it is |
|---|---|
| `ssh_exploiter.py` | SSH Exploiter — the only GUI: PSdZData or SWFL-folder picker, optional INI overrides, complete coding-backup action, HU/SVK read, password-gated patch/unlock. |
| `entrynav1_psdzdata.py` | PSdZData/SWFL-folder scan, logo/session-key derivation of L3+L4, EVFS shadow hash + crypt verify. |
| `entrynav1_coding.py` | Automatic UDS coding-block backup/restore used by the v1.7 integrated pipeline. |
| `entrynav1_ncd_coding.py` | Complete signed NCD/CPS + `/coding` crypto/transport helper for `130.026.001`. |
| `entrynav1_coding_backup_restore.py` | Complete backup/restore CLI and `/coding` filesystem restore/verification. |
| `entrynav1_coding_gate.py` | Complete-backup pre-unlock gate and VIN-matched backup selection. |
| `entrynav1_restore_kit.py` | Offline checker for the stock SWFL plus a complete coding backup. |
| `entrynav1_switch.py` | Original `/var` switch snapshots, absence markers, VIN-based rerun selection and restore. |
| `entrynav1_remote.py` | PuTTY `plink`/`pscp` layer for the complete coding/switch helpers. |
| `entrynav1_compat.py` | Sanitized JSON compatibility-report builder (SVK/F15A/support decision; no VIN or secrets). |
| `entrynav1_ssh_unlock.py` | CLI + shared integrated unlock/stock-restore pipeline with L3, backup, voltage and switch gates. |
| `entrynav1_evfs_patch.py` | EVFS profile table and offline patched-SWFL builder (5 versions). |
| `entrynav1_evfs_discover.py` | Maintainer aid: locate/examine the debug-manager candidate in a future stock EVFS. |
| `entrynav1_uds.py` | HSFZ/UDS transport, SVK, VIN (F190), L3 auth/selftest, flash-prep, voltage read and mode helpers. |
| `entrynav1_config.py` | INI reader for connection, SSH, key paths, safety limits and complete-backup settings. |
| `entrynav1.example.ini` | Template only; copy to `entrynav1.ini`. |
| `build_exe.py`, `requirements-build.txt` | PyInstaller one-file windowed SSH Exploiter EXE build (`python build_exe.py`). |
| `docs/TECHNICAL.md`, `docs/PATCH_REPORT.md`, `docs/RESULTS.md`, `docs/COMPATIBILITY.md` | Protocol details, verified results and compatibility/contribution status. |

## Safety / secrets

- `.gitignore` excludes `entrynav1.ini`, key/password files, firmware, work output, host keys,
  `backups/` and `switch-backups/`.
- Never commit `l3_*.py`, `l4_*.py`, `coding_keys.json`, `entrynav1.ini`, stock/patch firmware,
  complete NCD/CPS/coding backups, switch snapshots or VIN-bearing logs.
- The complete helper's backups contain VIN, F15A, CPS, NCD signature and `/coding` data;
  switch snapshots contain the switch value and a VIN hash. Keep them private and copy them
  to encrypted off-device storage. Never use another car's coding backup.
- The complete coding gate/helper is limited to `130.026.001`. The upstream pipeline's own
  raw coding backup is always made, but it restores UDS blocks/SVK rather than the six
  `/coding` files. The complete helper restore wrapper is not yet live-validated end-to-end.
- Original switch state can only be captured in the first root window before `04 86` is
  written. On a rerun, a VIN-matched saved snapshot is reused; otherwise no guess is made and
  `--switch-backup` must identify the original.
- E-Sys is no longer required for SVK/CAFD on a successful `130.026.001` integrated pipeline;
  that was live-verified upstream with a final 24-entry SVK match. E-Sys remains the fallback
  when the final SVK/coding check fails and is still needed for factory/downgrade work.
- There is no tested brick-recovery path. Do not start the flash expecting full recovery from
  an unresponsive unit.
- E-Sys was not needed for version alignment in our case; it was only used earlier to capture
  the UDS flash sequence. The tool replays that sequence itself.
- If anything fails after the flash, do not keep retrying the patch. Reflash the matching stock
  EVFS with `restore` (or a full E-Sys HU update with HTTP transfer disabled).
- Do not flash while driving. Use a bench supply. Do not leave the temporary binary patch in
  place; FIS watches it and earlier testing produced a reboot loop.

## Licence

MIT. Independent research project; not affiliated with BMW, Magneti Marelli or Apple.
