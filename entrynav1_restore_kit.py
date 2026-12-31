#!/usr/bin/env python3
"""Check an offline EVFS restore kit without reading keys or contacting a unit.

The kit has two required parts:

* the exact stock EVFS SWFL for version 130.026.001;
* a private pre-flash backup made by the reviewed coding helper, containing the
  NCD/CPS JSON, reconstructed /coding files, F101 snapshot and metadata.

This tool verifies file integrity and the recorded pre-flash conditions. It
does not validate the NCD signature cryptographically (that needs the private
NCD key and is repeated by the restore helper), flash an EVFS, write coding,
restore the SVK entry, or change /var. Its success summary does not print the
VIN, F15A or switch bytes.

VIN, F15A, NCD/CPS and coding files are vehicle-specific. Keep the kit private
and never use one car's coding backup on another car.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

EXPECTED_SWFL_SHA256 = (
    "6ed24c4891b730de4e983c248d303c4372e6995e2afb43524f2f000cae233eb7"
)
EXPECTED_SWFL_SIZE = 30_223_722
SWFL_MAGIC = b"48758784"

EXPECTED_BTLD = "BTLD_00001ABA_130_026_001"
EXPECTED_CAFD = "CAFD_00000DED_003_015_041"
EXPECTED_EVFS = "SWFL_00002465_130_026_001"

BACKUP_FORMAT = "entrynav-coding-backup-v1"
CODING_GROUPS = {
    0x3000: ("HMI", 152),
    0x3001: ("ExBox", 151),
    0x3002: ("Audio_System", 150),
    0x3003: ("Telefon_Telematik_Online", 150),
    0x3004: ("System_Adjustment", 150),
    0x3005: ("APIX_CID", 150),
}
ALL_GROUP_LENGTHS = {
    0x3000: 152,
    0x3001: 151,
    0x3002: 150,
    0x3003: 150,
    0x3004: 150,
    0x3005: 150,
    0x3006: 8,
    0x3007: 132,
}
CPS_LENGTH = 7
HUTR_DID = 0x3004
HUTR_OFFSET = 0x0B


class KitError(RuntimeError):
    pass


@dataclass(frozen=True)
class BackupReport:
    files: int
    manifest_entries: int
    svk_count: int
    hUTR: int
    groups: int
    coding_files: int


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise KitError("cannot read %s: %s" % (path, exc)) from exc
    return digest.hexdigest()


def verify_stock_image(
    path: Path,
    *,
    expected_sha256: str = EXPECTED_SWFL_SHA256,
    expected_size: int = EXPECTED_SWFL_SIZE,
    expected_magic: bytes = SWFL_MAGIC,
) -> str:
    """Verify the exact stock EVFS SWFL, or a test fixture with supplied constants."""
    if not path.is_file():
        raise KitError("stock SWFL not found: %s" % path)
    if path.stat().st_size != expected_size:
        raise KitError(
            "stock SWFL is %d bytes, expected %d" % (path.stat().st_size, expected_size)
        )
    with path.open("rb") as handle:
        magic = handle.read(len(expected_magic))
    if magic != expected_magic:
        raise KitError("stock SWFL has an unexpected size-prefix header")
    digest = sha256_file(path)
    if digest.lower() != expected_sha256.lower():
        raise KitError(
            "stock SWFL SHA-256 %s does not match the expected %s"
            % (digest, expected_sha256)
        )
    return digest


def _load_json(path: Path, description: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise KitError("cannot read %s: %s" % (description, exc)) from exc
    except ValueError as exc:
        raise KitError("%s is not valid JSON: %s" % (description, exc)) from exc


def _require_mapping(value: Any, description: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise KitError("%s must be a JSON object" % description)
    return value


def _require_list(value: Any, description: str) -> list[Any]:
    if not isinstance(value, list):
        raise KitError("%s must be a JSON list" % description)
    return value


def _decode_hex(value: Any, expected_length: int, description: str) -> bytes:
    if not isinstance(value, str):
        raise KitError("%s must be a hexadecimal string" % description)
    try:
        data = bytes.fromhex(value)
    except ValueError as exc:
        raise KitError("%s is not valid hexadecimal" % description) from exc
    if len(data) != expected_length:
        raise KitError(
            "%s decodes to %d bytes, expected %d"
            % (description, len(data), expected_length)
        )
    return data


def _validate_manifest(backup_dir: Path) -> int:
    manifest = backup_dir / "SHA256SUMS.txt"
    if not manifest.is_file():
        raise KitError("coding backup has no SHA256SUMS.txt")
    try:
        lines = manifest.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise KitError("cannot read the backup manifest: %s" % exc) from exc

    listed: dict[str, str] = {}
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise KitError("malformed backup manifest line %d" % line_number)
        digest, relative = parts
        if len(digest) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in digest):
            raise KitError("invalid SHA-256 at backup manifest line %d" % line_number)
        relative = relative.strip()
        pure = PurePosixPath(relative)
        if not relative or pure.is_absolute() or ".." in pure.parts:
            raise KitError("unsafe path at backup manifest line %d" % line_number)
        if pure.as_posix() in listed:
            raise KitError("duplicate path in backup manifest: %s" % relative)
        target = backup_dir.joinpath(*pure.parts)
        if target.is_symlink():
            raise KitError("backup manifest refers to a symlink: %s" % relative)
        if not target.is_file():
            raise KitError("file listed in backup manifest is missing: %s" % relative)
        actual = sha256_file(target)
        if actual.lower() != digest.lower():
            raise KitError("file does not match backup manifest: %s" % relative)
        listed[pure.as_posix()] = digest.lower()

    files = {
        path.relative_to(backup_dir).as_posix()
        for path in backup_dir.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS.txt"
    }
    missing = sorted(files - set(listed))
    if missing:
        raise KitError("backup files are not covered by SHA256SUMS.txt: %s" % ", ".join(missing))
    return len(listed)


def verify_coding_backup(path: Path) -> BackupReport:
    """Verify the private pre-flash coding backup and its recorded baseline."""
    backup_dir = path.expanduser()
    if backup_dir.is_file():
        if not backup_dir.match("entrynav_original_*.json"):
            raise KitError(
                "--coding-backup file must be an entrynav_original_*.json or a directory"
            )
        backup_dir = backup_dir.parent
    if not backup_dir.is_dir():
        raise KitError("coding backup directory not found: %s" % backup_dir)

    manifest_count = _validate_manifest(backup_dir)

    backups = sorted(backup_dir.glob("entrynav_original_*.json"))
    if len(backups) != 1:
        raise KitError(
            "coding backup must contain exactly one entrynav_original_*.json, found %d"
            % len(backups)
        )
    backup_path = backups[0]
    backup = _require_mapping(
        _load_json(backup_path, "NCD/CPS backup"), "NCD/CPS backup"
    )
    if backup.get("format") != BACKUP_FORMAT:
        raise KitError("unexpected NCD/CPS backup format")
    if backup.get("signature_valid") is not True:
        raise KitError("NCD/CPS backup is not marked signature-valid")
    if not isinstance(backup.get("vin"), str):
        raise KitError("NCD/CPS backup has no VIN field")

    raw_groups = _require_mapping(backup.get("groups"), "NCD/CPS groups")
    expected_keys = {"%04X" % did for did in ALL_GROUP_LENGTHS}
    if set(raw_groups) != expected_keys:
        raise KitError("NCD groups are incomplete or contain unexpected entries")
    groups: dict[int, bytes] = {}
    for did, length in ALL_GROUP_LENGTHS.items():
        groups[did] = _decode_hex(raw_groups["%04X" % did], length, "NCD group 0x%04X" % did)
    _decode_hex(backup.get("cps"), CPS_LENGTH, "CPS")
    hutr = groups[HUTR_DID][HUTR_OFFSET]

    expected_coding = {
        name: groups[did] for did, (name, _length) in CODING_GROUPS.items()
    }
    coding_dir = backup_dir / "coding"
    if not coding_dir.is_dir():
        raise KitError("coding backup has no coding/ directory")
    for name, data in expected_coding.items():
        target = coding_dir / name
        if not target.is_file():
            raise KitError("coding backup is missing /coding/%s" % name)
        if target.read_bytes() != data:
            raise KitError("/coding/%s does not match the NCD backup group" % name)

    raw_f101_path = backup_dir / "F101.raw"
    if not raw_f101_path.is_file():
        raise KitError("coding backup has no F101.raw")
    raw_f101 = raw_f101_path.read_bytes()
    hex_f101_path = backup_dir / "F101.hex"
    if not hex_f101_path.is_file():
        raise KitError("coding backup has no F101.hex")
    try:
        hex_f101 = bytes.fromhex(hex_f101_path.read_text(encoding="ascii"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise KitError("F101.hex is not valid hexadecimal") from exc
    if hex_f101 != raw_f101:
        raise KitError("F101.hex does not match F101.raw")

    metadata = _require_mapping(
        _load_json(backup_dir / "metadata.json", "backup metadata"),
        "backup metadata",
    )
    if metadata.get("allow_modified_f101") is not False:
        raise KitError(
            "backup was taken with --allow-modified-f101 and is diagnostic only"
        )
    if metadata.get("ncd_signature_valid") is not True:
        raise KitError("backup metadata does not record a valid NCD signature")
    if metadata.get("backup_json") != backup_path.name:
        raise KitError("backup metadata does not reference the supplied NCD/CPS JSON")
    if metadata.get("vin") != backup.get("vin"):
        raise KitError("backup metadata VIN differs from the NCD/CPS backup VIN")
    if metadata.get("f101_sha256") != sha256_bytes(raw_f101):
        raise KitError("F101.raw does not match the backup metadata hash")

    fingerprint = metadata.get("f15a_fingerprint")
    if not isinstance(fingerprint, str):
        raise KitError("backup metadata has no F15A fingerprint")
    try:
        f15a = bytes.fromhex(fingerprint)
    except ValueError as exc:
        raise KitError("backup metadata F15A is not hexadecimal") from exc
    if len(f15a) != 13:
        raise KitError("backup metadata F15A is not 13 bytes")

    raw_svk = _require_list(metadata.get("svk"), "SVK list")
    svk = [entry for entry in raw_svk if isinstance(entry, str)]
    if len(svk) != len(raw_svk):
        raise KitError("SVK list contains a non-string entry")
    if metadata.get("svk_count") != len(svk):
        raise KitError("backup SVK count does not match the SVK list")
    if not 20 <= len(svk) <= 40:
        raise KitError("backup SVK count %d is outside the expected range" % len(svk))
    for required in (EXPECTED_BTLD, EXPECTED_CAFD, EXPECTED_EVFS):
        if required not in svk:
            raise KitError("pre-flash SVK is missing %s" % required)
    if any(entry.startswith("TYPE_46_") for entry in svk):
        raise KitError("pre-flash SVK already contains a TYPE_46 placeholder")

    svk_file = backup_dir / "F101-svk.txt"
    if not svk_file.is_file():
        raise KitError("coding backup has no F101-svk.txt")
    try:
        svk_lines = [line for line in svk_file.read_text(encoding="ascii").splitlines() if line]
    except (OSError, UnicodeError) as exc:
        raise KitError("cannot read F101-svk.txt: %s" % exc) from exc
    if svk_lines != svk:
        raise KitError("F101-svk.txt does not match the metadata SVK list")

    coding_hashes = _require_mapping(
        metadata.get("coding_sha256"), "backup coding hashes"
    )
    if set(coding_hashes) != set(expected_coding):
        raise KitError("backup coding hash list is incomplete")
    for name, data in expected_coding.items():
        if not isinstance(coding_hashes.get(name), str):
            raise KitError("backup hashing entry for /coding/%s is invalid" % name)
        if coding_hashes[name].lower() != sha256_bytes(data):
            raise KitError("backup metadata hash for /coding/%s does not match" % name)

    return BackupReport(
        files=sum(1 for target in backup_dir.rglob("*") if target.is_file()),
        manifest_entries=manifest_count,
        svk_count=len(svk),
        hUTR=hutr,
        groups=len(groups),
        coding_files=len(expected_coding),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify an offline EntryNav1 EVFS restore kit; read-only"
    )
    parser.add_argument(
        "--stock-swfl", required=True, type=Path,
        help="exact stock swfl_00002465.bin.130_026_001",
    )
    parser.add_argument(
        "--coding-backup", required=True, type=Path,
        help="private pre-flash coding backup directory or its NCD/CPS JSON",
    )
    args = parser.parse_args(argv)

    try:
        stock_sha = verify_stock_image(args.stock_swfl)
        backup = verify_coding_backup(args.coding_backup)
    except KitError as exc:
        print("RESTORE KIT CHECK FAILED: %s" % exc, file=sys.stderr)
        return 1

    print("Stock EVFS: OK (%d bytes, SHA-256 %s)" % (EXPECTED_SWFL_SIZE, stock_sha))
    print(
        "Coding backup: OK (%d manifest entries, %d SVK entries, HUTR 0x%02X)"
        % (backup.manifest_entries, backup.svk_count, backup.hUTR)
    )
    print(
        "  %d NCD groups, %d /coding files; NCD signature recorded valid"
        % (backup.groups, backup.coding_files)
    )
    print("  BTLD, CAFD and SWFL_00002465 pre-flash records present; no TYPE_46")
    print("  F15A backup: present (13 bytes; value not printed)")
    if backup.hUTR != 0:
        print("  WARNING: HUTR is not 0x00; check whether this is the coding state you intend to restore")
    print("RESTORE KIT CHECK PASSED (offline integrity only)")
    print("Not verified here: NCD signature with the private key, vehicle identity, flash,")
    print("coding write, /var switch state, SVK repair or a successful boot after restore.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
