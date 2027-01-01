# Verified results (bench unit, 2026-12-29/30)

No VIN, passwords, keys or firmware bytes are reproduced here.

## Hashes

| Artifact | Size | SHA-256 |
|---|---:|---|
| stock `swfl_00002465.bin.130_026_001` | 30,223,722 | `6ed24c4891b730de4e983c248d303c4372e6995e2afb43524f2f000cae233eb7` |
| patched EVFS SWFL (builder output) | 30,223,722 | `a44b39fb064cad42d995dd956989d62603fbc15b07bd5fc7f0c1e8aa0d82e7d5` |
| original `debug_mode_manager-3.9.0` | 29,052 | `85d94a165fa624a454a3de3e322c904ba3724e4cfba3a977825c4035ba609fc4` |
| temporary patched debug manager | 29,052 | `0ed3d47b0b122ec6f271d3d07132130d5f6bb914bc630bcd943b6fc14b33a8c0` |
| original debug manager MD5 | — | `4bf630dede9ac52c48c01191f41ec398` |
| temporary patched debug manager MD5 | — | `0c2a961fd1a9165b6e412770daf05a4c` |

The builder was tested: it regenerated the patched SWFL byte-for-byte and produced the
`a44b39…` hash above from the stock `6ed24c…` file.

## Observed final state after the switch method

After restoring the original debug manager bytes and rebooting from the temporary root
window:

- SSH root login: `uid=0(root) gid=0(root) ...`
- `/bin/debug_mode_manager-3.9.0`: mode `-rwsr-x--- root udsdiag`, 29,052 bytes; original
  SHA-256 and `cmp -s` with the uploaded original matched.
- `/var/opt/firewall/switch`: `04 86`, two bytes, 0644 root:root.
- Uptime on one boot advanced from **64.59 s to 110.85 s** without a reset loop.
- Later, after user E-Sys coding, SSH reopened at a new HU IP (`169.254.63.78`) and root login
  worked again: `/proc/uptime` read **69.90 s**, then **657.91 s** later on the same boot and
  **1559.66 s** in a later check.
- SVK after coding: **24 entries**, including `CAFD_00000DED_003_015_041`.
- `debug_mode_manager-3.9.0 status` printed `debug`.
- `fis_client get_scan_status` returned `FisState: 3` and the FIS daemon responded.
- `/proc/mounts` for `/var`:
  `/dev/mmcblk0p1 /var ext4 rw,nosuid,nodev,noexec,noatime,nodiratime,user_xattr,commit=21600,barrier=1,data=ordered 0 0`
- SSH was `SSH-2.0-OpenSSH_5.2` on TCP 22.

## CheckMemory

- Patched EVFS flash: `71 01 02 02 01` (expected mismatch because the SWE descriptor was
  left stock).
- Stock EVFS restore: `71 01 02 02 00`.
- After the final in-place debug-manager restore (the working method), CheckMemory was not
  re-run. The EVFS container remains the patched flash; only the file content is restored.
  The relevant live checks after the final method were the FIS response, original file MD5,
  switch content and stable SSH after reboot.

## What has not been tested

The new `entrynav1_ssh_unlock.py` wrapper was tested for syntax, CLI help and the offline
builder (exact hash match). Its complete flash → root-window → restore → reboot path has
**not** been run end-to-end as a single command; the unit was not reachable when this package
was prepared. The steps it automates were each executed manually on the bench and produced
the results above.

Before relying on it, test on a bench unit with a known-good stock SWFL/E-Sys recovery path
and confirm the 8-byte reverse equals the original manager hash.

## 2026-12-30 multi-version update

All three stock `swfl_00002465` versions were patched and SHA-256 verified offline through
`entrynav1_evfs_patch.py`:

- `010_006_019` -> `f18c8bb9d6cc610edd8392f7543e9b37d4eccb9f1d6abbaf5a4e7ce782de18b6`
- `130_016_001` -> `bcdc06fba654505c7d6a5b5555b456de5a94a47a88123b26463d41c00f6dd870`
- `130_026_001` -> `a44b39fb064cad42d995dd956989d62603fbc15b07bd5fc7f0c1e8aa0d82e7d5`
  (the only one that has also been booted on the bench)

`tests/test_evfs_builder.py` rebuilt all three from the local PSdZData stock files and
matched these hashes. The 130_016_001 build uses LZMA preset 7 (16 MiB dictionary) to fit
its fixed stream slot; the 3.5.0 build uses the equivalent `mov r0,#0; mov pc,lr` stub to fit
its 2,040-byte UBIFS slot. Neither of these two new versions has been flashed on hardware.

The predecessor Tk GUI (removed from the repository in the v1.2.0 consolidation) was
smoke-tested with the local INI and a synthetic supported inventory: it loaded config/key status, populated the SVK tree,
highlighted BTLD/EVFS rows, showed the patchable banner and enabled the unlock button.
The local `entrynav1.ini` contains real values and remains untracked (`.gitignore`); only
the placeholder `entrynav1.example.ini` is committed. A real HU connection for the GUI
could not be tested because the unit was offline.

## SSH Exploiter validation (2026-12-30)

`ssh_exploiter.py` was added as a separate PSdZData-driven GUI. Against the local
PSdZData it found the three `swfl_00002465` versions and derived both L3 and L4 RSA
private keys for BTLD 00001ABA in memory (1024-bit each); the derived values exactly matched
the separately extracted local key files. It scanned the selected stock EVFS UBIFS and
found the root crypt hash in all three builds: `des-crypt` for 130_016_001 and 130_026_001
and `md5-crypt` for 010_006_019. The known root password verified against both DES hashes;
a wrong password was rejected. No password or key value is logged.

The full 10-test suite passed (including the earlier builder/config/inventory tests) once
`ENTRYNAV1_TEST_PASSWORD` was supplied through the local private reference. The new
`--self-test` mode also passed inside the frozen `SSH_Exploiter.exe` (PyInstaller one-file
windowed), proving the bundled Crypto/cryptography/Pillow/passlib/lzo stack works. The
frozen GUI was smoke-tested with real PSdZData plus a synthetic HU inventory; the live
vehicle connect path could not be re-tested because the bench HU was offline.

## PR #1 — per-car F15A and v1.0.1 refresh (2026-12-30)

PR #1 (merged as `2ba6277`) replaces the static reference-car F15A default with the 13-byte
long fingerprint read from the connected HU's F101 header (`parse_svk_fingerprint`). Unlock
and restore refuse to flash if neither the F101 value nor an explicit `--f15a` / INI override
is available. The full suite passed after the merge (17 tests OK) with the local PSdZData and
test password environment.

The v1.0.0 Windows EXE assets were built before that change and still contained the static
F15A default. Both EXEs and the Windows ZIP packages were rebuilt from the merged code and
published as the v1.0.1 release (SHA-256 checksums are attached there). The documentation and
README download link now point at v1.0.1. No live vehicle flash was performed with either PR
or the rebuilt binaries.

## Compatibility reporting infrastructure (2026-12-30)

Added `entrynav1_compat.py` and a **Save compatibility report…** button in SSH Exploiter.
The read-only JSON report includes the complete SVK/HWEL/BTLD/SWFL inventory, the F101 F15A
fingerprint, available PSdZData version lists and the support decision/errors. It works even
when the unit is unsupported, which is the point: it lets owners of other EntryNav1
hardware/software revisions contribute the evidence needed to add profiles. The report
omits VIN, L3/L4 key values, root crypt hash, password and IP addresses.

`docs/COMPATIBILITY.md` now records the real support boundary: BTLD 00001ABA + EVFS
SWFL_00002465 only, with three versions (one bench-verified; two offline-only) and explicitly
not all EntryNav1 variants. The test suite passed with 19 tests (2 new report-sanitization
tests). The v1.1.0 release adds this report export to the public Windows build.

## EVFS generalization investigation (round 2)

The debug-manager original 8-byte stub occurs five times in each known EVFS UBI, so the stub
alone is not unique. A 24-byte signature (16-byte context prefix + original stub) is unique in
all three images and always points at decompressed-block offset 3104. Added
`entrynav1_evfs_discover.py` and a test to report the candidate node offset/length and the
debug-manager name seen in UBIFS metadata for a future stock image. It is a maintainer aid,
not an automatic support bypass; `docs/COMPATIBILITY.md` documents the remaining review work.

No additional SWFL_00002465 stock versions were found locally: `C:\Data\psdzdataold` has the
same three, and the MEGA-linked full PSdZData 4.46.11 at `E:\Data\psdzdata` points to an
unavailable `M:` target. The test suite is now 20 tests.

## Headless compatibility report (round 3)

Refactored the version/PSdZData evaluation into the testable `evaluate_unit()` function and
added `--compat-report OUT.json` (optional `--gateway`) to `ssh_exploiter.py`. This mode
connects read-only, evaluates support, writes the sanitized JSON report, and exits without a
GUI, password prompt, or flash. Added tests for evaluation, the missing-F15A refusal, and
the sanitized headless report using mocked HSFZ transport; the suite is now 23 tests.

## Single-app consolidation (v1.2.0 work)

Removed the old Tk GUI source and its screenshot from the repository. SSH Exploiter is now the
only GUI and the default `build_exe.py` target.

Added two source modes to SSH Exploiter:

- full PSdZData (existing flow; can derive L3/L4 from security files + E-Sys);
- an SWFL_00002465-only folder (no BTLD/security files; requires INI L3/L4 keys).

Added optional **Choose INI…** (and `--ini` for GUI/headless modes). If the INI contains both
L3 and L4 keys for the HU's BTLD, they are loaded as numeric mappings and derivation from
PSdZData/E-Sys is bypassed. A non-empty `[ssh] password` is verified against the EVFS crypt
hash during evaluation and then used for the unlock without prompting. Other optional INI
fields (`gateway`, tester, timeouts, f15a, hostkey/tool paths) are honored. Inline key
sections now correctly take precedence over paths as documented.

Added tests for INI-key bypass, wrong-INI-password rejection, SWFL-only source, source
autodetection, inline-key precedence, and the eval helper; the full suite passes (28 tests).

## Experimental coding backup/restore (v1.3.0 work)

Added `entrynav1_coding.py` and the **Restore coding afterwards (experimental)** checkbox
(unchecked by default) to SSH Exploiter. When checked, the unlock flow reads coding blocks
0x3000–0x3007 and the pre-commit 0x37FE timestamp in the Coding session after L3 auth,
then stores a private JSON backup under `<work_dir>/coding_backups/`. After a successful
unlock reboot and SSH verification, it writes the original blocks and original NCD signature
back, commits with 31 01 0F 01, restores the timestamp, reads the blocks back, resets, and
checks whether a CAFD SVK entry is present.

The basic UDS coding sequence was verified earlier on this unit (TRACE write/revert), and its
data format matches the CAFD coding content in the executed E-Sys coding TAL. Restoring the
CAFD SVK entry after an EVFS flash remains **bench-unverified**; the GUI reports OK,
unverified/no CAFD, or failed and E-Sys coding is still the fallback. Added six coding module
tests plus two unlock-flow integration tests (capture-before-flash and restore-after-verify);
the full suite is now 36 tests.

## E-Sys installation folder (v1.4.0 work)

Added an optional **E-Sys installation folder** text field with a folder picker to SSH
Exploiter. It is used only for automatic L3/L4 key derivation from full PSdZData; blank means
auto-search under C:\EC-APPS\E-Sys* etc., and the CLI equivalent is `--esys`. An explicit
selection is exclusive (no silent fallback): it accepts an E-Sys install dir containing
lib/PsdZ/resource.jar, a direct resource.jar path, or an EC-APPS-style folder containing
E-Sys* installs. When an INI supplies both L3/L4, the field is ignored and no resource.jar
is needed. Added two tests (valid explicit dir and direct jar; invalid explicit path fails
without fallback); the full suite is now 38 tests. Frozen GUI will be rechecked after the
v1.4.0 build.

## Additional PSdZData 4.02.13 EVFS builds (2026-12-30)

A user-supplied collection contained two previously unseen SWFL_00002465 images:
`130_008_003` and `130_009_004` (PSdZData 4.02.13). Both have exactly one debug-manager
signature candidate at node offset `0x1C69E8`, the expected block offset 3104, and
`debug_mode_manager-3.9.0` (29,052 bytes). The original stub at file offset 0x2C20 matches;
the canonical `mov r0,#0; bx lr` patch fits. Both need LZMA preset 7 to fit their fixed stream
slots. Their stock debug-manager binaries differ from the prior three builds and from each
other, so each has its own hashes.

Added both SHA-256 stock profiles (with original/patched manager hashes and patched SWFL
hashes) to `entrynav1_evfs_patch.py`; both build and round-trip exactly. Discovery now
reports `known_profile_version` for each. They remain **offline-built/hash-verified only**;
neither has been flashed. Supported EVFS versions are now five (still only 130_026_001
bench-verified). The standard 38-test suite passes; the builder check covers all five when
pointed at an aggregated stock directory.

## Transport / flash energy mode guard

Checked the live HU's DID 100A: it returned 03 (flash mode) after a programming-session
diagnostic attempt; the existing `restore_flash_mode()` helper set `31 01 0F 0C 00` and
verified DID 100A = 00.

Added `read_energy_mode` / `ensure_normal_energy_mode` in `entrynav1_uds.py`. The inventory
now records `energy_mode`; GUI connect, CLI preflight and headless compatibility preflight
clear any non-normal mode with readback and return to the default session. The flash flow now
calls `restore_flash_mode()` before reset and on failure. The compatibility report includes
the mode. Added five energy-mode/preflight tests (43 tests at that point; see the final
count below).

## Faster direct-HU transfer

Measured the gateway flash path: RequestDownload gave a 4,085-byte maximum block, so
30.2 MB required 7,403 TransferData frames and took 1,244.7 s (~20.7 min). E-Sys's capture
showed it switched to the HU's own port 6801, negotiated a 65,525-byte maximum block
(65,523-byte chunk), and transferred the same 30.2 MB in ~27.9 s.

Bench-tested the enabling sequence: sending `10 03` then `31 01 10 0E` (RC_APM) via the
gateway made port 6801 open (observed after ~19 s), and the normal
`enter_and_authenticate()` procedure succeeded over that direct connection. After a reset
in this mode the unit stays at F186=0 until E-Sys's `31 01 10 10 01` (RC_SDB), 30 s wait,
and `31 01 10 0F` (RC_AAM) are sent; both steps were exercised on the bench and the unit
returned to normal SSH boot with energy mode 00.

Added gateway→RC_APM→direct path and post-reset RC_SDB/RC_AAM handling around the existing
flash flow. A gateway fallback remains for systems where direct activation is unavailable.
The failed CheckProgrammingDependencies/SVK restoration attempt was removed.

First live fast attempt negotiated 65,525-byte blocks but the HU closed the direct connection
after block 256 (16,773,888 bytes, 11.4 s). E-Sys's capture showed 52 `3E 80` TesterPresent
requests to target 0xDF at ~2 s cadence during its direct connections. Added that keepalive
to `flash_segment` for the direct path only. The reflash then completed 462 blocks / 30.2 MB
in **28.5 s**, passed CheckMemory as expected (01), and the new RC_SDB -> 30 s -> RC_AAM
finalization completed. The temporary SSH window appeared after 66.5 s.
As before, the patched debug_manager cannot be downloaded (UBIFS node-length mismatch); the
stock original was uploaded, switch 04 86 verified, the unit rebooted to normal SSH
and energy mode is 00. SVK still lacks SWFL_00002465/CAFD (expected; no
SVK fix kept). Added eight direct-transfer tests; full suite now 52 tests.

## Safe original-page root-window restore

Confirmed the causes of the root-window download failure: the patched debug-manager
UBIFS data node is 2046 bytes while the UBIFS index expects the original 2043; the
earlier successful manual root-window script uploaded a local original rather than
reading the patched file back. No change was made to the patch builder's image bytes
(patched SWFL SHA-256 remained a44b39fb...d82e7d5).

Implemented the safe fallback: `build_patched_swfl(stock, return_original_page=True)`
returns the original 4 KiB page, `build_or_load_patched` saves it per profile (verified
page-2 bytes against the known extracted original), and `root_window_actions` uploads it
with pscp and writes it at page 2 with `dd bs=4096 seek=2 count=1 conv=notrunc`. It
verifies the full file MD5 equals the profile's original MD5 (4bf630de...ec398), writes
switch 04 86, syncs, reboots, and the existing normal-boot verify runs.

Live test via the test-only SVK-gate bypass: direct transfer 462 blocks in 28.7 s,
post-reset RC_SDB/RC_AAM succeeded, temporary SSH window after 69.2 s, automatic
root-window upload passed (ENTRYNAV1_ROOT_WINDOW_OK / DM_AFTER original MD5), final
normal boot, FIS state 3 and UNLOCK_EXIT 0. No manual recovery was
needed. Added builder-page and root-window restore tests; full suite now 53 tests.

## E-Sys CAFD coding trace

Read capture: E-Sys read F101, 37FE and DIDs 3000..3007 after the patch. The 1043 bytes
returned by those DIDs match the supplied `CAFD_00000DED_003_015_041.ncd` S2 records
byte-for-byte; its S-record checksums are valid.

Write capture: E-Sys used 10 03 -> 10 41 -> 27 01 -> 22 2504 -> 27 02, wrote the same
1043 bytes with 2E3000..2E3007, committed with 31010F01 (response 71010F0100), wrote
37FE with the pre-read value, read 37FE back, read 2504, reset, and re-read F101.
The written payload SHA-256 equals the earlier NCD payload
6f41d989bfa4059b307e2a4a26ac305138b568ad872c134fdff1af3f9ba36eb6. F101 before and after
coding both had 24 entries with CAFD present and SWFL_00002465 absent/placeholder, so
CAFD was already present; NCD coding did not add the SVK CAFD record.

Hardened restore_coding to require the commit's 00 status byte and to read 37FE back and
compare it with the saved timestamp. Added a regression test; full suite now 54 tests.

## v1.7.2 — fail-closed direct-IP guard after issue #4 (2027-01-01)

Issue #4 reported a 130_026_001 HU with a different HWEL (`00002748`) and **`HU IP: 0.0.0.0`**.
Because no IP was present, v1.7.1 skipped direct HU activation and used the 4 KiB gateway
path: 7,403 blocks / 1,240.9 s. CheckMemory returned the expected patched status `01`, but
the unit showed `debug_mode_manager-3.9.0` crashing with Signal 7 and a 90-second reset loop;
the temporary SSH window never opened (exit code 3). E-Sys SVT showed the temporary
`UNKN_46464646_070_070_070` placeholder and no CAFD, consistent with the patched image.

The app now requires a nonzero HU IPv4 address from DID `172A` before unlock or restore.
If it is `0.0.0.0`, the GUI shows NOT READY and the core refuses before any EVFS erase/write.
The same fail-closed rule applies when direct activation/listener opening fails with a valid
IP. The legacy gateway path is available only with explicit `--allow-gateway-fallback` and is
not the validated path.

Validation after the guard: all unit/flow/GUI tests pass. A complete live run on the bench
from the 24-entry CAFD-complete state with coding restore enabled still used the direct path,
completed both 462-block transfers, restored stock SWFL, recreated CAFD, returned both modes
to 0, and finished with 24 entries identical to the initial SVK (rc=0).

## Flash-safety rebase onto v1.7.2 (fork branch, 2027-01-01)

The safety branch was rebuilt from upstream `0493ef1` (v1.7.2) rather than merged from
the older F15A-only base. The upstream integrated pipeline remains authoritative:

- automatic stock `SWFL_00002465` restore after the debug stage;
- default CAFD coding restore with the no-CAFD guard;
- required direct-HU fast transfer with a nonzero HU IPv4 address;
- fail-closed refusal before any EVFS erase/write when the HU reports `0.0.0.0` or direct
  activation fails; the old gateway path is only an explicit `--allow-gateway-fallback`
  opt-in;
- safe 4 KiB original-page root-window restore;
- pre-reset flash-mode restoration and post-coding `100A`/`100E` mode audit;
- final full SVK comparison against the initial snapshot (exit code 8 on mismatch).

The offline tests were adapted to the new pipeline while keeping all of those behaviours.
This fork adds only the guards around it:

- for `130.026.001`, a verified complete NCD/CPS + `/coding` backup for the connected VIN is
  required before erase (GUI unlock button disabled otherwise; CLI `--coding-backup`);
- L3 key self-test and two DME-voltage readings (`13.0 V` default) before flash;
- private capture of the original `/var/opt/firewall/switch` in the new page-based root
  window, before `04 86` is written; VIN-matched snapshot reuse for an SSH-open rerun and
  explicit `restore-switch` for the final unwind;
- a recovery-only `cleanup` command. The old automatic post-reset cleanup is intentionally
  not called because upstream now clears flash preconditions before every reset and audits
  both mode fields at the end.

The upstream raw coding backup/restore remains unchanged and is made automatically. It writes
the UDS coding blocks and verifies SVK, not the six reconstructed files under `/coding`. The
complete helper under `entrynav1_ncd_coding.py` / `entrynav1_coding_backup_restore.py` remains
available for that filesystem layer and for private-key NCD signature validation. It is
currently limited to the `130.026.001` baseline; its restore wrapper has not been run
end-to-end on a vehicle.

Offline verification on this branch: **138 tests passed, 1 optional password-crypt test
skipped**, using the full PSdZData, all five stock SWFLs and the private E-Sys
`resource.jar`. The Tk app was smoke-tested for the new unlock gate: unlock was disabled with
no complete backup, then a synthetic complete backup for the matching VIN was created,
selected and verified, enabling unlock; the upstream coding-restore checkbox remained
checked by default. No live vehicle test was performed.

## Final-step reminders (fork branch, 2027-01-01)

The unlock-success popup in SSH Exploiter and the complete coding helper's `RESTORE OK`
output now remind the operator to restore the original `/var/opt/firewall/switch` after the
HMI check and any fallback E-Sys work. They explain that an E-Sys or full flash does not undo
the debug switch or restore the original SSH/firewall state. The reminder covers every EVFS
profile; the helper reminder follows its existing final-step path. This is notice-only:
`restore-switch` remains a separate explicit command, and the helper does not modify the
switch.

The firewall rule is generated at boot by `debug_mode_manager` from the persistent switch;
it is not a separate persistent ruleset to copy back. `/var` is outside EVFS and persists
across EVFS flashes and E-Sys coding, so flashing factory firmware alone can leave debug SSH
enabled.

Offline verification on this branch: **138 tests passed, 1 optional password-crypt test
skipped**, using the full PSdZData, all five stock SWFLs and the private E-Sys
`resource.jar`. The new tests cover the GUI reminder for gated and non-gated EVFS profiles
and the helper's final-step reminder text. No live vehicle test was performed.

## Ignition-on reminder (fork branch, 2027-01-01)

The GUI now labels both the "Connect to vehicle and read HU" and "Patch and unlock"
sections as requiring ignition ON (and the charger connected for patch/unlock). The
pre-flash confirmation repeats that ignition is ON and the charger is connected and states
that the app cannot detect ignition state. Both CLI confirmation paths (`unlock` and
`restore`) print the same reminder before the erase; it is printed even when `--yes`
suppresses the prompt.

This is an operator reminder, not a new electrical check. The two-reading DME voltage gate
still verifies charger voltage before erase, and the existing block on the GUI's additional
backup/coding gates is unchanged. There is no separate ignition-state DID check in this
change.

Offline verification on this branch: **141 tests passed, 1 optional password-crypt test
skipped**, using the full PSdZData, all five stock SWFLs and the private E-Sys
`resource.jar`. The new tests cover the GUI confirmation reminder, the CLI unlock reminder
and the shared reminder text. No live vehicle test was performed.

## Log panel collapse fix (fork branch, 2027-01-01)

After connecting, the long "complete NCD/CPS + /coding backup required" messages caused the
patch section to grow. On a shorter window Tk then squeezed the flexible log row: measuring
the real widgets gave a **2 px-high log at 1200×800** and a **1×1 log at the 1000×740 minimum**.
The 890 px display height on the development Mac also reduced the log from its requested
height once both messages appeared.

The GUI now keeps the patch/status section, log and status line fixed at the bottom. Sections
1–3 (source, HU connection/inventory and version/keys) sit in a vertically scrollable canvas
with a scrollbar. The canvas resizes its content width, updates its scroll region when labels
grow or shrink, and supports Windows/macOS MouseWheel plus X11 Button-4/Button-5 scrolling over
the upper pane. The log and its own scrollbar are outside that pane.

Programmatic layout verification after this change:

- at 1200×890, 1200×800 and 1000×740 the log is 96 px high and fully inside the window;
- at all three sizes the patch action and its ready/backup status remain visible;
- the upper canvas scrolls (content 545 px versus a 478/388/328 px viewport) while the action
  and log positions stay fixed;
- the same checks passed on the combined branch with the macOS light theme applied.

No vehicle-facing code changed. Offline suite: **141 tests passed, 1 optional password-crypt
test skipped**.

## Larger primary buttons (fork branch, 2027-01-01)

The Connect and Unlock buttons were considered hard to hit in the macOS build. The button
itself was already on-screen and correctly hit-tested; the target was simply the default
flat `ttk.Button` (about 229×32 px in the safety-only build, smaller under the clam theme).
Both primary actions now use a larger bold
`Primary.TButton` style based on the platform default font with extra padding. Measured size
is about **271×46 px for Connect** and **241×46 px for Unlock** on the combined Mac theme
branch; under the safety-only branch's Aqua theme the same style measures 305×52 and
275×52 px. Pointer hit-testing at 1200×890, 1200×800 and 1000×740 still returns the button,
both remain fully visible, and the fixed log stays 96 px high.

This does not change the vehicle workflow. Offline suite: **141 tests passed, 1 optional
password-crypt test skipped**.

## Clearer backup note (fork branch, 2027-01-01)

The action section's note previously said the complete backup "is separate from the upstream
pipeline's UDS coding restore", which did not explain what either path actually covers. It
now reads:

> Before unlocking 130.026.001, click the **Back up NCD/CPS + /coding…** button. Keep Restore
> coding afterwards checked: that restores the vehicle coding, but it does not restore the six
> files under `/coding`. Restore this backup afterwards to recover those files.

The similar "integrated pipeline restores the UDS coding blocks and SVK" follow-up and the
non-130.026.001 status text were also simplified so the GUI does not require the user to know
about upstream internals. Developer documentation still describes the protocol details.

Offline suite: **142 tests passed, 1 optional password-crypt test skipped**.

## v1.7.3 — flash-mode selector (2027-01-01)

The GUI now offers two radio buttons: **Slow flash** and **Fast flash (experimental)**.
Upstream defaults the GUI to Slow; this fork preselects Fast and keeps Slow as an explicit
choice. Slow forces the legacy ~21-minute gateway flash path and needs no HU IP; Fast uses
the direct listener and requires a nonzero IP. With Fast selected and HU IP `0.0.0.0`, the
GUI shows NOT READY and disables unlock; switching to Slow enables it. The CLI exposes
`--flash-mode slow|fast` (default fast); the earlier `--allow-gateway-fallback` is a
deprecated alias for slow.

Validation: 75 tests pass (including forced-slow, mode-switch and no-IP UI tests); a
real-Tk smoke confirmed the radio states, and a complete live fast-mode pipeline rerun after
this change returned `0` with the 24-entry SVK identical to the initial snapshot and final
`100A`/`100E` modes both 0. The slow gateway path was exercised only through unit/mocked
state checks in this round, not as a new 21-minute live run. The README preview was
regenerated to show both flash-mode buttons.

## v1.7.3 integration in the safety fork (2027-01-01)

The safety branch merged upstream `32c540d` (v1.7.3) on top of its v1.7.2-based work. The
flash-mode selector is available in the fork, but the fork deliberately preselects **Fast
flash** in the GUI; upstream v1.7.3 defaults the GUI to Slow. Fast keeps the v1.7.2
fail-closed nonzero-IP requirement. Slow is available only when explicitly selected and
does not require an HU IP. The CLI default remains `fast`; `--allow-gateway-fallback`
remains a deprecated alias for slow mode.

The complete-backup gate for `130.026.001`, voltage/L3 gates, switch snapshot/restore and
final-step reminder continue to apply in both modes. The real-Tk smoke test confirmed the
Fast default, Fast blocked with `0.0.0.0`, Slow available with `0.0.0.0`, the backup gate
remaining active, and the fixed log/action layout after the new flash-mode row was added.

Offline verification on this branch: **146 tests passed, 1 optional password-crypt test
skipped**, using the full PSdZData, all five stock SWFLs and the private E-Sys
`resource.jar`. Upstream reports a live fast-mode pipeline rerun after the v1.7.3 selector
change; this fork's combined workflow has not been run on a vehicle.
