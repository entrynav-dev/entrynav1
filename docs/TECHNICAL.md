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

## Flash-safety gates and complete coding backup

Before an EVFS erase, `unlock` performs these checks in order:

1. The L3 key is loaded and its signature for the fixed test seed is compared with the
   captured BTLD `00001ABA` signature. A wrong key stops before authentication or erase.
2. For EVFS `130_026_001`, a complete pre-flash backup is validated for the connected VIN.
   The check covers the SHA-256 manifest, expected BTLD/CAFD/SWFL baseline, absence of a
   `TYPE_46` placeholder, F15A presence, recorded valid NCD state, stock SWFL hash and VIN
   binding. `--skip-coding-backup-check` is an explicit controlled-bench override.
3. DME PID `0x42` (`12 01 42` → `41 42`) is read twice, two seconds apart. The lower reading
   must be at least `13.0 V`. A failed read or low reading fails closed; `--skip-voltage-check`
   is a bench-only override.

The complete coding backup is produced by `entrynav1_coding_backup_restore.py` through
`entrynav1_ncd_coding.py`, which uses coding session `10 03` / `10 41`, L3 coding auth and
the private NCD key. It saves NCD groups `0x3000–0x3007`, CPS `0x37FE`, the six `/coding`
files reconstructed from groups, raw F101/F15A metadata and a manifest. Restore verifies the
signature and backup before writing, writes NCD/CPS, waits for reset, uploads `/coding`, and
checks F101, NCD signature, CPS, `/coding` bytes and `HMI.service`. The helper is currently
limited to the `130.026.001` baseline.

The separate upstream `entrynav1_coding.py` path (`--restore-coding`) captures only raw UDS
coding blocks in the same run. It is not the complete backup and does not create the
filesystem `/coding` files. SSH Exploiter uses the complete flow as a prerequisite and leaves
the upstream option separately selectable.

After the reset, cleanup sends extended/default session and the best-effort reverse sequence:
flash mode off (`31 01 0F 0C 00`), extended mode off (`31 01 10 03 00`), CommunicationControl
normal (`28 00 01`) and DTC on (`85 01`). Residual flash/CommunicationControl state can leave
the display dark although HMI is running.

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

The stock car has no root SSH, so the switch cannot be read before the first flash. It is
captured during the first patched-EVFS root window, before finalize writes `04 86`. The known
field value is `02 1D`, but the tool records the actual bytes and mode (or an explicit absent
marker) rather than assuming that value. Each capture is written to a new private JSON
snapshot (`0700` directory, `0600` file); old snapshots are never overwritten.

On a rerun, a live value of `04 86` is ambiguous: it may be the value written by an interrupted
run. The tool therefore refuses to auto-capture it as the original and requires the saved
snapshot (`--switch-backup` for `unlock`/`root-window`, or `restore-switch` when restoring).
Restore is intentionally last: debug SSH is normally needed for `/coding` restoration and
E-Sys/SVK repair. After `restore-switch`, removal of an originally-absent file or restoration
of an original `02 1D` takes effect on the next boot.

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

## HMI/display compatibility context

This tool only opens SSH; it does not install Android Auto or CarPlay. Our platform probe
for those ports found: EntryNav1 is not EntryNav2; it has no `libxsvideo.so.4` or
`libdrm_omap.so.1`, uses `LayerManagerService -w800 -h480`, has the HMI framework with a
different `PluginApp` constructor ABI, and lacks EntryNav2's ALPS Bluetooth stack. Wired AA
would need a new display/input/audio backend; wired CarPlay has a separate EntryNav1
research project but no working head-unit implementation yet.
