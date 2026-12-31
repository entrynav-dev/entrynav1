#!/usr/bin/env python3
"""Synthetic tests for the offline EVFS restore-kit checker."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "entrynav1_restore_kit.py"
SPEC = importlib.util.spec_from_file_location("entrynav1_restore_kit", TOOL)
kit = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = kit
SPEC.loader.exec_module(kit)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RestoreKitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def make_backup(
        self,
        *,
        allowed_modified: bool = False,
        svk: list[str] | None = None,
        hutr: int = 0,
    ) -> Path:
        backup_dir = self.root / "backup"
        coding_dir = backup_dir / "coding"
        coding_dir.mkdir(parents=True)

        groups = {did: bytes([0x40 + index]) * length
                  for index, (did, length) in enumerate(kit.ALL_GROUP_LENGTHS.items())}
        group_3004 = bytearray(groups[kit.HUTR_DID])
        group_3004[kit.HUTR_OFFSET] = hutr
        groups[kit.HUTR_DID] = bytes(group_3004)
        coding = {name: groups[did] for did, (name, _length) in kit.CODING_GROUPS.items()}
        for name, data in coding.items():
            (coding_dir / name).write_bytes(data)

        backup_name = "entrynav_original_20261230-000000.json"
        backup_path = backup_dir / backup_name
        backup_path.write_text(json.dumps({
            "format": kit.BACKUP_FORMAT,
            "vin": "test-only",
            "groups": {("%04X" % did): data.hex() for did, data in groups.items()},
            "cps": "a5" * kit.CPS_LENGTH,
            "signature_valid": True,
        }, indent=2))

        raw_f101 = b"\x62\xf1\x01" + bytes(range(64))
        (backup_dir / "F101.raw").write_bytes(raw_f101)
        (backup_dir / "F101.hex").write_text(raw_f101.hex(" ") + "\n", encoding="ascii")
        if svk is None:
            svk = [kit.EXPECTED_EVFS, kit.EXPECTED_CAFD, kit.EXPECTED_BTLD]
            svk += ["SWUP_TEST_%04d" % index for index in range(20)]
        (backup_dir / "F101-svk.txt").write_text("\n".join(svk) + "\n", encoding="ascii")

        metadata = {
            "created": "2026-12-30 00:00:00",
            "allow_modified_f101": allowed_modified,
            "ncd_signature_valid": True,
            "backup_json": backup_name,
            "vin": "test-only",
            "f101_sha256": sha256(raw_f101),
            "f15a_fingerprint": " ".join(["11"] * 13),
            "svk": svk,
            "svk_count": len(svk),
            "coding_sha256": {name: sha256(data) for name, data in coding.items()},
            "hutr": hutr,
        }
        (backup_dir / "metadata.json").write_text(json.dumps(metadata, indent=2))

        manifest = []
        for path in sorted(backup_dir.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS.txt":
                manifest.append("%s  %s" % (
                    sha256(path.read_bytes()), path.relative_to(backup_dir).as_posix()
                ))
        (backup_dir / "SHA256SUMS.txt").write_text("\n".join(manifest) + "\n", encoding="ascii")
        return backup_dir

    def test_stock_image_accepts_exact_fixture(self) -> None:
        image = b"48758784" + b"x" * 32
        path = self.root / "stock.bin"
        path.write_bytes(image)
        digest = kit.verify_stock_image(
            path, expected_sha256=sha256(image), expected_size=len(image)
        )
        self.assertEqual(digest, sha256(image))

    def test_stock_image_rejects_wrong_hash_or_size(self) -> None:
        image = b"48758784" + b"x" * 32
        path = self.root / "stock.bin"
        path.write_bytes(image)
        with self.assertRaises(kit.KitError):
            kit.verify_stock_image(path, expected_sha256="00" * 32, expected_size=len(image))
        with self.assertRaises(kit.KitError):
            kit.verify_stock_image(path, expected_sha256=sha256(image), expected_size=len(image) + 1)

    def test_accepts_complete_backup(self) -> None:
        backup_dir = self.make_backup()
        report = kit.verify_coding_backup(backup_dir)
        self.assertEqual(report.groups, 8)
        self.assertEqual(report.coding_files, 6)
        self.assertEqual(report.svk_count, 23)
        self.assertEqual(report.hUTR, 0)
        backup_json = next(backup_dir.glob("entrynav_original_*.json"))
        self.assertEqual(kit.verify_coding_backup(backup_json).svk_count, 23)

    def test_rejects_tampered_coding_after_manifest(self) -> None:
        backup_dir = self.make_backup()
        with (backup_dir / "coding" / "HMI").open("ab") as handle:
            handle.write(b"x")
        with self.assertRaisesRegex(kit.KitError, "does not match backup manifest"):
            kit.verify_coding_backup(backup_dir)

    def test_rejects_placeholder_svk(self) -> None:
        backup_dir = self.make_backup(svk=[
            kit.EXPECTED_BTLD,
            kit.EXPECTED_CAFD,
            "TYPE_46_46464646_070_070_070",
        ] + ["SWUP_TEST_%04d" % index for index in range(20)])
        with self.assertRaisesRegex(kit.KitError, "missing SWFL_00002465"):
            kit.verify_coding_backup(backup_dir)

    def test_rejects_diagnostic_backup(self) -> None:
        backup_dir = self.make_backup(allowed_modified=True)
        with self.assertRaisesRegex(kit.KitError, "diagnostic only"):
            kit.verify_coding_backup(backup_dir)

    def test_reports_non_zero_hutr(self) -> None:
        backup_dir = self.make_backup(hutr=1)
        self.assertEqual(kit.verify_coding_backup(backup_dir).hUTR, 1)


if __name__ == "__main__":
    unittest.main()
