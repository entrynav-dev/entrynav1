# Technical notes

> **Multi-version update (2026-12-30):** the builder now supports five PSdZData
> `swfl_00002465` versions: `010_006_019`, `130_008_003`, `130_009_004`, `130_016_001`
> and `130_026_001`.
> See [PATCH_REPORT.md](PATCH_REPORT.md) for the complete per-version offsets, stubs,
> compression settings and hashes. The detailed values below are for the bench-verified
> **130_026_001** profile; the same UBIFS-block reasoning applies to all five.

## Target

- Head unit: first-generation EntryNav1 (`HU_ENTRYNAV`), Magneti Marelli, NVIDIA Tegra
- Kernel: `3.1.10-WR3.0.2ax_standard` (TEGRA_R19064A), ARMv7, hard-float, glibc 2.15
- Software: 130.026.001 (all five profiles are `SWFL_00002465_*`)
- BTLD: `00001ABA 130.026.001`
- EVFS: `SWFL_00002465_130_026_001` (bench-verified reference); also `010_006_019`,
  `130_008_003`, `130_009_004` and `130_016_001`
- HWEL: `00001703 004.002.001`
- `/bin/debug_mode_manager-3.9.0`: ARM 32-bit ELF, 29,052 bytes (3.5.0 is 210,524 bytes)

## EVFS SWFL layout and patch location

For the bench-verified 130_026_001 profile, the stock EVFS SWFL is 30,223,722 bytes:

| Offset | Size | Content |
|---|---:|---|
| 0x0 | 8 | ASCII `48758784` (expanded UBI size) |
| 0x8 | 0x1CD2BD6 | LZMA-alone compressed UBI image (48,758,784 bytes expanded) |
| 8 + 0x1CD2BD6 | 396 | stock SWE descriptor |

The EVFS is a UBI image with 131,072-byte PEBs. The target file's data node is at flat-UBI
offset **47,591,944** (PEB 363; UBI data offset 4,096 + in-LEB 8,712; equivalent UBIFS
LEB 361 in-LEB offset 8,712):

- UBIFS node: common header 24 bytes + data-node fields 24 bytes = 48-byte header
- Original node length: **2,043** bytes
- Original LZO payload: 1,995 bytes, decompressing to the 4,096-byte file block
- Data block offset: **3,104**
- Bytes there: `f0 4f 2d e9 95 de 4d e2`
- Replacement: `00 00 a0 e3 1e ff 2f e1` (`mov r0,#0; bx lr`)

The patched LZO packet is 1,998 bytes at python-lzo level 9 with no header. The new node is
2,046 bytes; the 2,048-byte aligned slot is filled with `ff` after the node. The node CRC
is written at offset +4 as `crc32(node[8:])` (the builder reproduces the previously booted
patched SWFL exactly).

`build_patched_swfl()` checks the exact stock SHA-256, recompresses the modified UBI with
`lzma.compress(..., format=lzma.FORMAT_ALONE)`, sets bytes 5–12 of the LZMA-alone header to
48,758,784 (little-endian), pads with zeros to the original 30,223,318-byte stream slot and
keeps the 396-byte stock descriptor. No SWE descriptor or signature is edited.

Expected CheckMemory response:

- patched EVFS: `71 01 02 02 01` (mismatch, expected)
- stock EVFS: `71 01 02 02 00`

### EVFS flash UDS sequence used

After session 02 + L3 SecurityAccess (BTLD 00001ABA key), the flasher writes this car's
13-byte long F15A fingerprint, read from the F101 header (or supplied explicitly with
`--f15a`):

1. `22 2504` (flash timing read, twice)
2. `2E F15A ...` → `6E F15A`
3. `31 01 FF00 02 40 07 FF FE 00 06` → `71 01 FF00` (erase EVFS)
4. three `34` RequestDownload / `36` TransferData / `37` RequestTransferExit segments:
   - `0x03500000`, 8 bytes (size prefix)
   - `0x03500020`, `0x01CD2BD6` bytes (LZMA stream)
   - `0x07FFFE00`, 0x18C bytes (SWE descriptor)
5. `31 01 02 02 12 40 07 FF FE 00 00 00` → `71 01 02 02 01`
6. `11 01` reset

The F15A value is normally read from the connected car's `22 F1 01` (F101) response: when
the long form is present, the SVK count is at body bytes 2–4 and the 13-byte fingerprint at
body bytes 4–17. If a car does not return that long fingerprint, the tool refuses the flash
and asks for an explicit `--f15a`; it never falls back to another car's captured value.
The old E-Sys-trace value is therefore no longer a default. An explicit `--f15a` remains
available for a recovery case where the F101 response lacks the long fingerprint.

## Fork safety gates and complete coding backup

The upstream integrated pipeline calls `restore_flash_mode()` before every reset and on
failure, audits `100A` flash/transport mode and `100E` operating mode after coding restore,
and compares the final F101 SVK multiset with the initial snapshot. The fork does not replace
those checks.

Before any EVFS erase, this fork additionally performs:

1. **L3 self-test.** The supplied key signs a fixed seed and must match the captured BTLD
   `00001ABA` signature. A wrong key stops before authentication or erase.
2. **Complete coding-backup gate for `130.026.001`.** The backup directory must pass the
   SHA-256 manifest, expected BTLD/CAFD/SWFL pre-flash baseline, no-`TYPE_46`, raw F101/F15A,
   recorded NCD signature state, stock SWFL hash and target-VIN checks. The command-line
   override is `--skip-coding-backup-check` and is intended only for controlled bench runs.
3. **Charger voltage.** DME PID `0x42` (`12 01 42` → `41 42`) is read twice, two seconds
   apart; the lower reading must be at least `13.0 V`. Read failure or low voltage fails
   closed. `--skip-voltage-check` is the explicit bench override. The manual `restore`
   command performs the same key and voltage checks.

The complete backup (`entrynav1_coding_backup_restore.py` using
`entrynav1_ncd_coding.py`) stores NCD groups `0x3000–0x3007`, CPS `0x37FE`, six reconstructed
`/coding` files, raw F101/F15A, metadata and a manifest with private `0700`/`0600`
permissions. It validates the existing NCD signature with the private coding keys before
save and restore. Restore writes NCD/CPS, uploads `/coding`, and verifies F101, NCD
signature, CPS, `/coding` bytes and `HMI.service`. This path is limited to `130.026.001`
and its wrapper has not been run end-to-end on a vehicle.

The upstream integrated pipeline's default GUI coding restore writes the UDS coding blocks
(including the raw NCD signature) and verifies `31 01 0F 01` commit status, `37FE` readback,
block readback and final SVK. Upstream reports that this live-restored CAFD and returned
the final 24-entry SVK to the initial snapshot. It does not upload the six `/coding` files,
which remains the purpose of the complete helper.

The separate `cleanup` command is recovery-only. It uses `restore_flash_mode()` plus
`ensure_all_modes_normal()` with readback and does not run automatically during the pipeline.

## The switch and debug mode

`check_debug_mode()` reads two bytes from `/var/opt/firewall/switch` as big-endian `v`.

- `v % 0x269 == 0x21D` → debug (returns 0)
- `v == 0x21D` → field (returns 1)
- other/missing → undefined (returns 2)

`0x0486 = 0x021D + 0x0269 = 1158` is therefore a valid debug value. The chosen bytes on disk:
`04 86`.

The stock `debug_mode_manager automatic` sees debug and runs the same debug branch that the
temporary binary patch forced: it calls `check_and_set_sshd(true)`, applies the debug
firewall rule for TCP 22 on eth0 and writes no new switch value when the value is already
valid debug.

The file is 2 bytes, mode 0644 root:root. `stat`/live output:

```
-rw-r--r-- 1 root root 2 Jan 1 00:01 /var/opt/firewall/switch
00000000  04 86
/dev/mmcblk0p1 /var ext4 rw,nosuid,nodev,noexec,noatime,nodiratime,user_xattr,commit=21600,barrier=1,data=ordered 0 0
```

`/var` is a separate ext4 partition from EVFS and is persistent across reboot and E-Sys
coding.

The fork captures the original switch in the first root window before the root script writes
`04 86`. The original may be the known field value `02 1D`, another value, or an absent file;
the tool records exact bytes and mode or an explicit absent marker. Snapshots are private
unique JSON files with the VIN hash. When a rerun finds a live `04 86`, it looks for a
VIN-matched original snapshot; ambiguous different originals require an explicit
`--switch-backup` file. `restore-switch` is the final unwind step after coding and any SVK
work.

The debug firewall rule is applied at boot by the stock debug manager from this persistent
switch. The running firewall state is not the thing to copy: by the time the first root
window exists, the temporary debug boot has already applied the SSH rule. Restoring the
pre-write switch value and rebooting lets the stock boot path regenerate the original
network policy. Because `/var` survives both EVFS flushes and E-Sys coding, a full E-Sys
flash is not a substitute for this step. The SSH Exploiter unlock-success popup and the
complete coding helper's success output now remind the operator to run `restore-switch` after
the HMI check and any fallback E-Sys work; the helper does not perform that step itself.

## FIS

EVFS contains `etc/fis/db/00003A.xml` with a FIS record for
`/bin/debug_mode_manager-3.9.0`. Changing the binary while it is active triggers FIS
(the unit produced a reboot loop during earlier testing). Re-signing the FIS record is not
possible without the BMW FIS signer private key, which was not present in EVFS or PSdZData.

The final procedure avoids FIS entirely: it restores the original binary before reboot. The
FIS record is unchanged and valid. In the final live test `fis_client get_scan_status`
returned `FisState: 3`.

## E-Sys role

The first E-Sys update (2026-12-29) was a whole-HU update of the same 130.026.001 software
set, not a version upgrade. Before and after it:

- HWEL 00001703 004.002.001, BTLD 00001ABA 130.026.001 and all 18 SWFLs at 130.026.001
  were unchanged.
- SVK changed from 28 to 24 entries (four old TYPE_C0 records removed).
- E-Sys version did not provide any "authorisation key" to our script: the L3 key and UDS
  sequence suffice. E-Sys was used for its PDU log (to discover the flash sequence) and
  later for recovery/coding after experiments lost CAFD.

Target used in that trace: PSdZData `F020_26_07_530_V_004_000_000`, I-Step F020-26-07-530;
PSdZ job library 005.063.003. Later coding restored the CAFD record
`CAFD_00000DED_003_015_041` and SVK 24 entries.

On 2026-12-31 upstream reported the integrated pipeline live-restored the stock
`SWFL_00002465`, restored the coding blocks, and returned the final 24-entry SVK identical to
the CAFD-complete start state. For the normal successful `130.026.001` pipeline, E-Sys is
therefore a fallback rather than a required SVK-repair step. It remains necessary when that
final SVK/coding comparison fails and for original-factory or downgrade work.

## HMI/display compatibility context

This tool only opens SSH; it does not install Android Auto or CarPlay. Our platform probe
for those ports found: EntryNav1 is not EntryNav2; it has no `libxsvideo.so.4` or
`libdrm_omap.so.1`, uses `LayerManagerService -w800 -h480`, has the HMI framework with a
different `PluginApp` constructor ABI, and lacks EntryNav2's ALPS Bluetooth stack. Wired AA
would need a new display/input/audio backend; wired CarPlay has a separate EntryNav1
research project but no working head-unit implementation yet.

## Energy-saving / transport mode

The `entrynav.prg` SGBD exposes the relevant jobs as:

- `STATUS_ENERGIESPARMODE`: UDS `22 10 0A` (DID 100A): 0 normal, 1 production,
  2 transport, 3 flash.
- `ENERGIESPARMODE(MODE)`: UDS `31 01 0F 0C <MODE>`; use `00` for normal mode.

SSH Exploiter reads DID 100A in its HU inventory. Connect/read and all CLI preflight paths
check the mode; if it is non-zero they set normal mode with `31 01 0F 0C 00`, read DID 100A
again to verify 00, and return to the default session. The flash flow calls the existing
`restore_flash_mode()` helper before its reset (and best-effort on failure), so it does not
leave flash mode set. On the bench, the mode was observed as 03 (flash) after a diagnostic
programming-session attempt; after the clear, DID 100A returned 00.

## Faster flash transfer: direct to the HU listener

The ENET gateway's `RequestDownload` response gives `74 40 00 00 0F F5` (max block 4,085;
our chunk 4,083), so the gateway path needs 7,403 TransferData calls for the 30.2 MB stream.
E-Sys switches to the HU's own TCP 6801 listener and negotiates `74 40 00 00 FF F5` (max
block 65,525; chunk 65,523), i.e. about 461 calls.

The listener is not open after a normal boot. E-Sys first sends `10 03` then
`31 01 10 0E` (RC_APM, ActivateProgrammingMode) through the gateway; the HU resets into
programming mode and port 6801 opens. E-Sys then reads DID 172A for the HU IP and reconnects
direct, after which the normal programming-session/L3 auth/flash sequence works. After its
`11 01` reset E-Sys sends `31 01 10 10 01` (RC_SDB), waits 30 s, then `31 01 10 0F`
(RC_AAM); that closes the programming-mode session so the application boots.

SSH Exploiter now performs that sequence around the existing flash flow. `RC_APM` is only
used to enable the direct listener; after reset the app performs the two post-reset
routines so the normal SSH-window handling can continue.

**Flash mode selector (v1.7.3):** the GUI offers Slow flash and Fast flash (experimental).
This fork preselects Fast; upstream v1.7.3 defaults the GUI to Slow. Slow flash forces the
original ~21-minute gateway flash path and needs no HU IP. Fast flash uses the direct
listener and requires a nonzero IPv4 address from DID `172A`; if it is `0.0.0.0`, the GUI
shows NOT READY and unlock/restore refuse before any EVFS erase/write. If Fast activation or
the listener fails after a valid IP, the flash is also refused before erase. The CLI
defaults to fast; `--flash-mode slow` selects the gateway path
and `--allow-gateway-fallback` is a deprecated alias. Issue #4 reached the old gateway path
with `HU IP: 0.0.0.0` and ended in a `debug_mode_manager` Signal-7 boot loop.

TesterPresent is required on the direct link: E-Sys sends `3E 80` to target `0xDF` about
every 2 s throughout the direct transfer. Without it the HU dropped our connection after
256 blocks (~16.8 MB, 11.4 s). With `flash_segment(..., keepalive=True)` sending it every
2 s, the full 30.2 MB stream took **28.5 s / 462 blocks** (E-Sys took ~27.9 s). The slow
gateway flash path does not enable this keepalive.

## Root-window debug-manager restore without a readback

The patched UBIFS data node at the debug-manager page has length 2046 while its UBIFS
index still records the original length 2043. Reading the patched file back therefore
fails with `ubifs_read_node: bad node length`, and the download-first root-window code
could not obtain it. The source of the patched image is unchanged; this is a latent
layout mismatch in `build_patched_swfl`.

`build_patched_swfl(..., return_original_page=True)` now also returns the verified
original 4 KiB page from the stock SWFL. `build_or_load_patched()` saves it as
`debug_manager_page2_<original-md5>.orig`. `root_window_actions()` uploads that page to
`/tmp/dm.page2`, verifies its MD5 on the unit, and runs
`dd if=/tmp/dm.page2 of=/bin/debug_mode_manager-3.9.0 bs=4096 seek=2 count=1 conv=notrunc`.
It then reads the full debug-manager MD5 and accepts only the profile's original
`original_debug_manager_md5`, writes switch `04 86`, syncs and reboots. It no longer
downloads the unreadable patched file. Bench validation: full flow reached
`ENTRYNAV1_ROOT_WINDOW_OK`, `ENTRYNAV1_DM_AFTER=4bf630dede9ac52c48c01191f41ec398`,
normal boot and `FINAL: SSH OK`.

The fork adds a read-only switch capture immediately before this root script is allowed to
run. The script writes `04 86` only after the original state has been saved locally; if the
capture or snapshot save fails, no remote page or switch write is performed.
