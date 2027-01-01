# EntryNav1 compatibility status

## Current status

**SSH Exploiter is not yet advertised as working on every EntryNav1 unit.**

The current support gate, in code, requires:

- a HU that reports exactly one BTLD, with part number **00001ABA**;
- EVFS **SWFL_00002465** with one of these stock versions and its matching PSdZData file:
  - `010_006_019` — offline-built and hash-verified only, not flashed on hardware;
  - `130_008_003` — offline-built and hash-verified only, not flashed on hardware;
  - `130_009_004` — offline-built and hash-verified only, not flashed on hardware;
  - `130_016_001` — offline-built and hash-verified only, not flashed on hardware;
  - `130_026_001` — the bench-verified path.

The GUI offers **Slow flash** (legacy gateway path, ~21 minutes) and **Fast flash
(experimental)** (direct HU path). This fork preselects Fast; upstream v1.7.3 defaults the
GUI to Slow. Fast requires a nonzero HU IPv4 address from DID `172A`.
If the HU reports `0.0.0.0` while Fast is selected, the GUI shows NOT READY and unlock/restore
refuse before any EVFS erase or write. Configure DHCP/ICS (or a DHCP server) on the ENET
adapter, reconnect, or choose Slow flash. CLI: `--flash-mode slow|fast` (default fast);
`--allow-gateway-fallback` is a deprecated alias for slow.

The EVFS SWFL must match the SHA-256 of the stock image in the selected PSdZData; the
per-car F15A is read from F101. Any other BTLD/EVFS version is rejected **before** erasing
or flashing. This fail-closed behaviour is intentional.

Source selection does not change this gate. SSH Exploiter accepts either a full PSdZData
root or a folder containing only `swfl_00002465.bin.<version>` files. The SWFL-only mode
requires a local INI with L3/L4 keys because there are no security files to derive them;
the supported BTLD/EVFS versions are otherwise the same.

The supplied PSdZData collections (4.49.20 and 4.02.13) contain these five EVFS SWFL
descriptors and the matching BTLD files for `00001ABA`.

## Public field reports that are not yet validated

Public reports describe other EntryNav1 software states, including BTLD `00001ABA` branches
`100.011.001`, `110.003.005`, and `130.011.001`, and different HWEL revisions. These images
are not in the PSdZData set used to build the current patch profiles, so the current app
will identify them but refuse to patch them. See:

- [EntryNav1 / HU_ENTRYNAV reconnaissance report — 130.011.001 example](https://github.com/ulascansenturk/entrynav1-recon)
- [F30 HU_ENTRYNAV issue — older 110.003.005 / 100.011.001 examples](https://github.com/JayJay3071/nbt-android-auto/issues/68#2)
- [EntryNav1 non-navigation unit — BTLD 00001ABA / HWEL 000019F7](https://github.com/JayJay3071/nbt-android-auto/issues/90#1)

These are third-party reports, not validation by this project. In particular, the
latest-I-Step update requirement may cause different hardware revisions to converge on a
supported EVFS version; that has not been established across units.

## How to contribute a compatibility report

1. Complete the normal update to the **latest I-Step with the latest matching PSdZData**.
2. Start **SSH Exploiter**, select the PSdZData folder, and click **Connect & read HU**.
3. Whether the result says READY or NOT READY, click **Save compatibility report…**.
4. Attach the JSON file to a GitHub issue (do not upload VIN-bearing screenshots/logs).

Without the GUI (same read-only data, no password):

```powershell
python ssh_exploiter.py --compat-report .\entrynav1-compat.json --psdzdata C:\Data\psdzdata
```

Add `--gateway <ip>` only if UDP gateway autodiscovery is ambiguous. The command exits after
writing the report; it never calls the flash/patch path.

The report is read-only: it performs no write and works even when the unit is unsupported.
It contains the complete SVK inventory (including HWEL, BTLD and all SWFLs), the F101 F15A
value, the PSdZData version lists and the support decision/errors.

It deliberately omits the **VIN, L3/L4 key numbers, root crypt hash, password and IP
addresses**. The VIN field is reduced to a boolean (`vin_available`). Review the JSON before
sharing if your issue needs other identifying details.

## Requirements to add another variant safely

To make a new EntryNav1 variant truly supported, we need:

1. its sanitized compatibility report (HWEL/BTLD/SWFL versions);
2. the matching stock EVFS SWFL (and relevant PSdZData) for firmware analysis;
3. an offline patch profile for that exact EVFS SHA-256;
4. preferably a physical test/recovery path for that variant before marking it validated.

No single software change can validate hardware it has never seen. The aim is to use these
reports to add profiles only where the stock image and hardware evidence exist, while
continuing to refuse unknown units safely.

## Maintainer analysis aid

`entrynav1_evfs_discover.py <stock_swfl>` decompresses and validates a stock EVFS, identifies
whether it is one of the known profiles, and scans for the debug-manager patch site. It uses
the 24-byte context signature around the original `check_debug_mode` stub, which is unique
at block offset 3104 in all five known EVFS versions, and reports the matching data-node
offset/length plus the debug-manager name seen in UBIFS metadata. This does not add support
automatically; it speeds up reviewed profile authoring for a new stock image. The script is a
maintainer aid, is not included in the Windows EXE, and needs `python-lzo`.

The remaining profile fields (debug-manager size/hashes and the known-good patched hash)
still require extracting/verifying the debug manager and a reviewed build; there is no
automatic “unknown EVFS is now supported” switch.
