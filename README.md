# EntryNav1 SSH unlock

> ## ⚠ IMPORTANT — update the head unit first
> **The head unit must first be fully updated to the latest I-Step using the latest matching
> PSdZData** (for example with E-Sys/ISTA) **before this tool can be used.** Only after that
> update is complete should you select that same latest PSdZData in SSH Exploiter and use the
> patch/unlock. If the HU's BTLD or SWFL_00002465 versions do not match the selected PSdZData,
> the tool refuses the patch. This tool is not a replacement for the I-Step / PSdZData update.

**Windows downloads:** [GitHub Release v1.5.0](https://github.com/BimmerSLO/entrynav1/releases/tag/v1.5.0)
— SSH Exploiter only (EXE, launcher, ZIP and SHA-256 checksums). v1.5.0 adds two more
SWFL_00002465 EVFS profiles (`130_008_003`, `130_009_004`) and builds on v1.4.0
(E-Sys installation folder field), v1.3.0 (experimental coding restore checkbox),
v1.2.0 (single app, INI + SWFL-only modes) and v1.1.0.

> **Fork safety additions (not in the upstream v1.5.0 download).** This branch adds a
> verified complete NCD/CPS + `/coding` backup gate for `130.026.001`, a two-reading DME
> charger-voltage gate, automatic residual flash/CommunicationControl cleanup, and
> capture/restore of the original `/var/opt/firewall/switch`. These additions are covered by
> offline tests only; the combined wrapper has not been run end-to-end on a vehicle yet.

SSH-enable tooling for the first-generation BMW/MINI **EntryNav1** (`HU_ENTRYNAV`,
ARMv7 Linux, software 130.026.001). The repository contains:

- **SSH Exploiter** — the single Tkinter desktop application: select full PSdZData or an
  SWFL_00002465-only folder, read the HU, verify the BTLD/SWFL match, derive or load L3/L4
  keys, verify the root password against the EVFS crypt hash, require a complete coding
  backup for `130.026.001`, then patch and unlock with voltage, cleanup and switch safeguards;
- the shared Python unlock/restore core and offline EVFS builder;
- the complete key-validated NCD/CPS + `/coding` backup/restore toolkit;
- an offline EVFS **builder for all five supported PSdZData `swfl_00002465` versions**.

No BMW firmware, L3/L4 keys, passwords, VINs or other private data are in this repository.
SSH Exploiter derives L3/L4 from the selected PSdZData at runtime by default. Optionally,
**Choose INI…** loads L3/L4 keys and the SSH password from a local `entrynav1.ini`
(in `.gitignore`, never committed) to bypass the PSdZData/E-Sys derivation and password
prompt. It reads the root password hash from the stock EVFS.

> **Status and risk.** The 130_026_001 profile and the full procedure were executed manually on
> our bench unit on 2026-12-29. The 010_006_019, 130_008_003, 130_009_004 and 130_016_001 patches
> are built offline and hash-verified but have **not been flashed on a unit**. The new CLI/GUI wrapper, including
> the safety additions, has not yet been run end-to-end on a live HU. This is not a supported
> BMW procedure. Use only on your own bench hardware, with a tested E‑Sys / stock-SWFL recovery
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
   automatic L3/L4 key derivation and has no effect when the INI supplies the keys.
3. **Connect & read HU** connects to the gateway (auto-discovered over UDP 6811 unless the
   INI supplies one) and reads VIN, IP,
   SSH state and the complete SVK inventory.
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
   complete NCD/CPS + `/coding` backup for the connected VIN is also required.

### Experimental coding backup / restore

The EVFS reflash can leave the HU without CAFD coding; previously an E‑Sys coding pass was
needed afterwards. Tick **Restore coding afterwards (experimental)** before starting the
unlock to let SSH Exploiter try to avoid that:

- before the EVFS erase it reads coding blocks `0x3000–0x3007` and the pre-commit `0x37FE`
  timestamp over UDS (Coding session + L3 auth) and saves a private JSON backup under
  `<work_dir>\coding_backups\`;
- after the unlock reboot is verified it writes the original blocks and original NCD signature
  back, commits (`31 01 0F 01`), restores the saved timestamp, reads the blocks back, resets,
  and checks whether the CAFD entry is present.

The checkbox is **unchecked by default**. This restore path is **experimental**: the basic
coding write sequence was verified on the bench, but recreating the CAFD SVK entry after an
EVFS flash has not yet been confirmed there. The app reports whether the result was verified
OK, unverified (no CAFD), or failed; if it is not OK, code the HU with E‑Sys as before.
Backups contain car-specific coding data — keep them local/private. The same option exists
in the core CLI as `--restore-coding`.

### Complete NCD/CPS + `/coding` backup and the unlock gate

The experimental checkbox above is not a complete backup. It stores raw UDS coding blocks
and can only restore them inside the same unlock run. For `130.026.001` this branch adds the
separate complete workflow from the research implementation:

- **Back up NCD groups `0x3000–0x3007`, the 7-byte CPS `0x37FE`, and six reconstructed
  `/coding` files** (`HMI`, `ExBox`, `Audio_System`, `Telefon_Telematik_Online`,
  `System_Adjustment`, `APIX_CID`), plus raw F101/F15A, metadata and a SHA-256 manifest.
- Verify the existing NCD signature with the private coding keys before saving; refuse a
  backup whose signature is invalid or whose pre-flash F101 baseline already contains a
  SWFL placeholder or lacks the expected BTLD/CAFD/SWFL.
- Store the directory and files privately (`0700`/`0600`) and never overwrite an existing
  backup directory.
- Validate the backup and NCD signature with the private keys again before restore, write
  NCD/CPS, upload all six `/coding` files, and check F101 CAFD, the NCD signature, CPS,
  `/coding` bytes and `HMI.service` after reboot.

In SSH Exploiter, select an INI with `[coding] keys` and `[coding] backup_dir` configured.
After connecting, the **Back up NCD/CPS + /coding…** button performs the read-only capture.
The application then selects the newest verified backup for that VIN from `backup_dir`.
Until one is present, the unlock button stays disabled and the CLI refuses a `130.026.001`
unlock.

The complete helper is currently limited to the `130.026.001` baseline. The other four EVFS
profiles continue through the upstream experimental path and are not protected by this
specific gate. A bench-only CLI override, `--skip-coding-backup-check`, exists for controlled
recovery/testing and logs a warning.

For CLI use, the complete helper is:

```powershell
$env:F31_CODING_KEYS = 'C:\secure\coding_keys.json'
python entrynav1_coding_backup_restore.py backup `
    --gateway 169.254.96.86 --local-ip 169.254.96.1 `
    --backup-dir backups

python entrynav1_restore_kit.py `
    --stock-swfl C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    --coding-backup backups\<backup-directory>
```

Pass the resulting backup directory to unlock with `--coding-backup`. Full restore is:

```powershell
python entrynav1_coding_backup_restore.py restore `
    --backup backups\<backup-directory> `
    --gateway 169.254.96.86 --local-ip 169.254.96.1
```

The restore command prompts for the root password (or accepts its documented environment or
password-file option). This wrapper has not yet been run end-to-end on a vehicle; the
underlying manual restore was reported successful on a second car. It also does not repair
the F101 `TYPE_46` SVK placeholder.

### Charger, cleanup and original-switch safeguards

- **Voltage gate.** Before an EVFS erase, `unlock` and `restore` read DME PID `0x42` twice,
  two seconds apart. The lower reading must be at least `13.0 V` (`[safety] min_voltage`).
  Failure to read or a low reading stops before the erase. `--skip-voltage-check` is only
  for a controlled bench supply and logs a warning.
- **Residual-mode cleanup.** After the reset the tool waits for the unit, clears flash mode and
  CommunicationControl, restores DTC reporting and returns to the default session. A failed
  cleanup is reported as exit code 6; rerun the standalone `cleanup` command before display,
  HMI or coding tests.
- **Original `/var` switch.** The stock car has no root shell, so the original switch can only
  be read in the first patched-EVFS root window. The flow records exact bytes and mode, or an
  explicit **absent** marker, in a private unique JSON snapshot *before* writing `04 86`.
  It refuses to treat an existing `04 86` as the original after an interrupted run; resume
  with `root-window --switch-backup <snapshot>` or use the `restore-switch` command. The
  snapshot contains the VIN hash and, when supplied, must match the connected car.

Run from source:

```powershell
python -m pip install -r requirements.txt
python ssh_exploiter.py
# optionally prefill the path:
python ssh_exploiter.py --psdzdata C:\Data\psdzdata
# optionally prefill a local INI:
python ssh_exploiter.py --psdzdata C:\Data\psdzdata --ini entrynav1.ini
```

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
read-only JSON report with the full SVK inventory (including HWEL, BTLD and SWFL versions),
F101 F15A, PSdZData version lists and the support decision/errors. It omits the VIN, L3/L4
key values, root crypt hash, password and IP addresses.

The same sanitized report can be generated without the GUI, without asking for a password:

```powershell
python ssh_exploiter.py --compat-report .\entrynav1-compat.json --psdzdata C:\Data\psdzdata
# optional if gateway autodiscovery is ambiguous:
#   --gateway 169.254.96.86
```

`--compat-report` only reads the HU and exits; it never enters a flash session or asks for
the root password. This is useful for collecting evidence from other EntryNav1 units.

Please attach that JSON to a GitHub issue if you have another EntryNav1 hardware/software
revision. The report is the evidence needed to add and test support safely. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## INI configuration (optional)

An INI is optional for read-only operations and **required for SWFL-only mode**. Use
**Choose INI…** in SSH Exploiter (or `--ini entrynav1.ini`) to load L3/L4 keys and the SSH
root password from a local file. If both L3 and L4 are present for the HU's BTLD, they are
used directly and PSdZData/E-Sys key derivation is bypassed. The INI password is verified
against the EVFS root hash before unlocking and is then used without prompting.

The complete coding backup workflow also reads its private key path and backup directory
from the INI. Without those settings the GUI cannot create or supply the backup required by
the `130.026.001` unlock gate, so the unlock button stays disabled. The CLI equivalents are
the `F31_CODING_KEYS` environment variable and explicit helper arguments.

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

`[coding] keys` is a local JSON file containing the private L3 and NCD coding keys. It is
required to verify and restore NCD signatures; leave it outside Git. `[coding] backup_dir`
is the private root searched for a verified pre-flash backup for the connected VIN.

## CLI

```powershell
# offline: build the correct patched SWFL for whichever stock version you give it
python entrynav1_ssh_unlock.py build `
    C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    .\swfl_00002465_patched.bin

# read-only preflight (shows VIN, SVK, EVFS version, patchability, SSH state)
python entrynav1_ssh_unlock.py preflight --gateway 169.254.96.86

# REQUIRED for 130.026.001: complete NCD/CPS + /coding backup for this car
$env:F31_CODING_KEYS = 'C:\secure\coding_keys.json'
python entrynav1_coding_backup_restore.py backup `
    --gateway 169.254.96.86 --local-ip 169.254.96.1 `
    --backup-dir backups

# full unlock; builds from the supplied stock SWFL and verifies the backup first
python entrynav1_ssh_unlock.py unlock `
    --gateway 169.254.96.86 `
    --stock-swfl C:\Data\psdzdata\swe\swfl\swfl_00002465.bin.130_026_001 `
    --l3-key .\private\l3_00001ABA.py `
    --coding-backup backups\<backup-directory>

# after unlock: restore the complete coding backup (root SSH required)
python entrynav1_coding_backup_restore.py restore `
    --backup backups\<backup-directory> `
    --gateway 169.254.96.86 --local-ip 169.254.96.1

# if residual flash modes remain and the display stays dark
python entrynav1_ssh_unlock.py cleanup --gateway 169.254.96.86

# final step: return /var to the state captured in the first root window
python entrynav1_ssh_unlock.py restore-switch `
    --ssh-ip <HU-IP> --switch-backup .\backups\switch\<snapshot>.json --reboot

# emergency recovery: reflash the stock EVFS over UDS
python entrynav1_ssh_unlock.py restore ... --stock-swfl ... --l3-key ...
```

`unlock` prompts for the SSH password before flashing if it is not in
`ENTRYNAV1_SSH_PASSWORD`/`--password-file`. It stops if TCP 22 is already open.
`unlock` and `restore` read this car's 13-byte F15A fingerprint from the F101 header
automatically. If the car does not return it, pass the value explicitly with
`--f15a`; the tool will not fall back to another car's captured value.

For `130.026.001`, `unlock` requires `--coding-backup` and verifies the manifest, pre-flash
F101 baseline, stock SWFL and VIN before the erase. `--skip-coding-backup-check` is a
controlled bench/recovery override and logs a warning. The other EVFS profiles retain the
upstream experimental flow. `restore` (stock EVFS) is deliberately not blocked by the coding
backup gate so it remains available as recovery, still uses the voltage and cleanup gates, and
does not clear the debug switch or restore coding.

Other subcommands: `root-window` to resume at an existing SSH window (pass
`--switch-backup` if the switch may already have been written), `cleanup` for residual modes,
and `restore-switch` to restore the captured original switch as the final step after coding
work.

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
2. For `130.026.001`, verify the complete pre-flash NCD/CPS + `/coding` backup for this VIN,
   validate the L3 key, read this car's F15A, and check the DME supply twice.
3. Flash the patched EVFS over UDS (session 02 + L3 SecurityAccess + F15A + erase +
   three RequestDownload segments + CheckMemory + reset). CheckMemory returns `01` for the
   patched image by design (stock SWE descriptor).
4. Clear residual flash/CommunicationControl modes after the reset.
5. Catch the brief root SSH window. Download the patched debug manager, reverse its 8 bytes,
   verify its original SHA-256, and capture the original `/var/opt/firewall/switch` state
   (exact bytes/mode or absent) in a private snapshot.
6. Write `/var/opt/firewall/switch` = two bytes `04 86` (valid debug value; mode 0644) into
   the separate `/var` ext4 partition and restore `/bin/debug_mode_manager-*` in place.
7. Reboot. The restored stock debug manager reads the switch, chooses debug mode, starts
   `sshd`, and FIS stays valid. The EVFS container itself remains patched. The original
   manager file on the tested unit was 29,052 bytes.

The exact stock-switch test: `0x0486 % 0x269 == 0x21D` -> debug branch.

After coding and SVK work is complete, `restore-switch` writes the captured original switch
bytes (or removes the file for an original-absent snapshot). Keep debug mode until the
coding files and NCD/CPS are restored; removing debug access earlier may force E-Sys work.

## Files

| File | What it is |
|---|---|
| `ssh_exploiter.py` | SSH Exploiter — the only GUI: PSdZData or SWFL-folder picker, optional INI overrides, complete coding backup action, HU/SVK read, password-gated patch/unlock. |
| `entrynav1_psdzdata.py` | PSdZData/SWFL-folder scan, logo/session-key derivation of L3+L4, EVFS shadow hash + crypt verify. |
| `entrynav1_coding.py` | Experimental UDS coding backup/restore (0x3000–0x3007, 0x37FE timestamp, readback check). |
| `entrynav1_ncd_coding.py` | Complete NCD/CPS + `/coding` crypto/transport helper using private coding keys (`130.026.001`). |
| `entrynav1_coding_backup_restore.py` | Complete backup/restore CLI: manifest, private `/coding` files, restore verification. |
| `entrynav1_coding_gate.py` | Pre-unlock gate: validate the complete backup manifest, baseline and target VIN; find the newest matching backup. |
| `entrynav1_restore_kit.py` | Offline checker for the stock SWFL plus a complete coding backup. |
| `entrynav1_switch.py` | Private original `/var` switch snapshot capture/restore, absence markers and rerun guards. |
| `entrynav1_remote.py` | PuTTY `plink`/`pscp` layer used by the complete coding and switch helpers. |
| `entrynav1_compat.py` | Sanitized JSON compatibility-report builder (SVK/F15A/support decision; no VIN or secrets). |
| `entrynav1_ssh_unlock.py` | CLI + shared unlock/inspect core with key/backup/voltage/cleanup/switch gates. |
| `entrynav1_evfs_patch.py` | EVFS profile table and offline patched-SWFL builder (5 versions). |
| `entrynav1_evfs_discover.py` | Maintainer aid: locate/examine the debug-manager candidate in a future stock EVFS. |
| `entrynav1_uds.py` | HSFZ/UDS transport, SVK, VIN (F190), L3 auth/selftest, flash-prep, voltage read and residual-mode cleanup. |
| `entrynav1_config.py` | INI reader for connection, SSH, key paths, safety limits and complete-backup settings. |
| `entrynav1.example.ini` | Template only; copy to `entrynav1.ini`. |
| `build_exe.py`, `requirements-build.txt` | PyInstaller one-file windowed SSH Exploiter EXE build (`python build_exe.py`). |
| `docs/TECHNICAL.md`, `docs/PATCH_REPORT.md`, `docs/RESULTS.md`, `docs/COMPATIBILITY.md` | Protocol details, verified results and compatibility/contribution status. |

## Safety / secrets

- `.gitignore` excludes `entrynav1.ini`, key/password files, firmware, work output, host keys,
  `backups/` and `switch-backups/`.
- Never commit `l3_*.py`, `l4_*.py`, `coding_keys.json`, `entrynav1.ini`, stock/patch firmware,
  complete NCD/CPS/coding backups, switch snapshots or VIN-bearing logs.
- Complete coding backups contain the VIN, F15A, CPS, NCD signature and `/coding` data. Switch
  snapshots contain the switch value and a VIN hash. Keep both private and copy them to
  encrypted off-device storage. Never use another car's coding backup.
- The complete signed-coding helper/gate is limited to the `130.026.001` baseline. Its restore
  wrapper has not been run end-to-end on a vehicle; the underlying flow was reported successful
  manually on a second car. The other four EVFS profiles are not covered by this complete
  backup gate.
- The debug switch must be captured at the first root window before `04 86` is written. The
  tool refuses to guess on an interrupted run; resume with the saved `--switch-backup` file.
- The F101 `TYPE_46` SVK placeholder is still not repaired by coding restore or stock-EVFS
  reflash; that remains an E-Sys/SVKManager step. There is no tested brick-recovery path.
- E-Sys was not needed for version alignment in our case; it was only used earlier to capture
  the UDS flash sequence. The tool replays that sequence itself.
- If anything fails after the flash, do not keep retrying the patch. Reflash the matching stock
  EVFS with `restore` (or a full E-Sys HU update with HTTP transfer disabled). This does not
  clear the switch or restore coding by itself.
- Do not flash while driving. Use a bench supply. Do not leave the temporary binary patch in
  place; FIS watches it and earlier testing produced a reboot loop.

## Licence

MIT. Independent research project; not affiliated with BMW, Magneti Marelli or Apple.
