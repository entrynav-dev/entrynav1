#!/usr/bin/env python3
"""Preconditions for the complete NCD/CPS + /coding backup in front of a flash.

The full signed-coding workflow is currently defined only for the
``130.026.001`` baseline.  A backup is accepted only when its manifest,
recorded pre-flash baseline, F15A, and target VIN all validate.  No private
coding key is required to run this check; the restore command validates the
NCD signature with those keys before writing anything.
"""
from __future__ import annotations

import json
import pathlib

from entrynav1_restore_kit import KitError, verify_coding_backup, verify_stock_image

FULL_BACKUP_PROFILE = "130_026_001"


class CodingBackupGateError(RuntimeError):
    """The complete pre-flash coding backup is missing or not usable."""


def requires_full_backup(evfs_version):
    return str(evfs_version or "") == FULL_BACKUP_PROFILE


def _backup_directory(path):
    backup = pathlib.Path(path).expanduser()
    if backup.is_file():
        if not backup.match("entrynav_original_*.json"):
            raise CodingBackupGateError(
                "coding backup must be its entrynav_original_*.json file or directory"
            )
        return backup.parent
    return backup


def _recorded_vin(backup_dir):
    try:
        metadata = json.loads((backup_dir / "metadata.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CodingBackupGateError("cannot read the coding backup metadata") from exc
    vin = metadata.get("vin") if isinstance(metadata, dict) else None
    if not isinstance(vin, str) or not vin:
        raise CodingBackupGateError("the coding backup has no recorded VIN")
    return vin


def verify_for_unlock(path, target_vin, evfs_version, stock_swfl=None):
    """Validate a complete backup for this car and return (backup_dir, report)."""
    if not requires_full_backup(evfs_version):
        raise CodingBackupGateError(
            "the complete signed coding backup/restore path currently supports only "
            "EVFS %s" % FULL_BACKUP_PROFILE
        )
    if not target_vin:
        raise CodingBackupGateError(
            "target VIN could not be read from the HU; cannot bind the coding backup "
            "to this car"
        )
    if path is None or str(path).strip() == "":
        raise CodingBackupGateError("no complete pre-flash coding backup was supplied")
    backup_dir = _backup_directory(path)
    if not backup_dir.is_dir():
        raise CodingBackupGateError("coding backup directory not found")
    try:
        if stock_swfl is not None:
            verify_stock_image(pathlib.Path(stock_swfl))
        report = verify_coding_backup(backup_dir)
    except KitError as exc:
        raise CodingBackupGateError(str(exc)) from exc
    if _recorded_vin(backup_dir) != target_vin:
        raise CodingBackupGateError(
            "the coding backup VIN does not match the connected car; refusing to use it"
        )
    return backup_dir, report


def find_latest_valid(base_dir, target_vin, evfs_version, stock_swfl=None):
    """Return the newest verified backup for this VIN under base_dir, or None."""
    if not base_dir:
        return None
    base = pathlib.Path(base_dir).expanduser()
    if not base.is_dir():
        return None
    candidates = []
    if (base / "metadata.json").is_file():
        candidates.append(base)
    for child in base.iterdir():
        if child.is_dir() and (child / "metadata.json").is_file():
            candidates.append(child)
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for candidate in candidates:
        try:
            verify_for_unlock(candidate, target_vin, evfs_version, stock_swfl)
        except (CodingBackupGateError, KitError, OSError):
            continue
        return candidate
    return None
