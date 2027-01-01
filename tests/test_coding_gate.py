#!/usr/bin/env python3
"""Offline tests for the complete-coding-backup unlock gate."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_coding_gate as gate  # noqa: E402

VIN = "TESTVIN0000000000"


def make_dir(parent, name, vin=VIN):
    path = parent / name
    path.mkdir()
    (path / "metadata.json").write_text(json.dumps({"vin": vin}), encoding="utf-8")
    return path


class GateTests(unittest.TestCase):
    def test_unsupported_profile_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            backup = make_dir(pathlib.Path(td), "backup")
            with self.assertRaises(gate.CodingBackupGateError):
                gate.verify_for_unlock(backup, VIN, "130_016_001")

    def test_missing_target_vin_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            backup = make_dir(pathlib.Path(td), "backup")
            with self.assertRaises(gate.CodingBackupGateError) as caught:
                gate.verify_for_unlock(backup, None, "130_026_001")
        self.assertIn("target VIN", str(caught.exception))

    def test_missing_backup_is_refused(self):
        with self.assertRaises(gate.CodingBackupGateError) as caught:
            gate.verify_for_unlock(None, VIN, "130_026_001")
        self.assertIn("no complete pre-flash coding backup", str(caught.exception))

    def test_verified_backup_must_match_target_vin(self):
        with tempfile.TemporaryDirectory() as td:
            backup = make_dir(pathlib.Path(td), "backup")
            report = types.SimpleNamespace(groups=8, coding_files=6, svk_count=24)
            with mock.patch.object(gate, "verify_coding_backup", return_value=report), \
                    mock.patch.object(gate, "verify_stock_image"):
                path, got = gate.verify_for_unlock(backup, VIN, "130_026_001", "stock.bin")
            self.assertEqual(path, backup)
            self.assertIs(got, report)
            with mock.patch.object(gate, "verify_coding_backup", return_value=report), \
                    mock.patch.object(gate, "verify_stock_image"):
                with self.assertRaises(gate.CodingBackupGateError) as caught:
                    gate.verify_for_unlock(backup, "OTHER0000000000000", "130_026_001")
        self.assertIn("VIN", str(caught.exception))

    def test_json_file_input_is_its_backup_directory(self):
        with tempfile.TemporaryDirectory() as td:
            backup = make_dir(pathlib.Path(td), "backup")
            backup_json = backup / "entrynav_original_20261230-000000.json"
            backup_json.write_text("{}", encoding="utf-8")
            report = types.SimpleNamespace(groups=8, coding_files=6, svk_count=24)
            with mock.patch.object(gate, "verify_coding_backup", return_value=report), \
                    mock.patch.object(gate, "verify_stock_image"):
                path, got = gate.verify_for_unlock(
                    backup_json, VIN, "130_026_001")
        self.assertEqual(path, backup)
        self.assertIs(got, report)

    def test_find_latest_valid_picks_newest_matching(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            older = make_dir(base, "backup-old")
            newer = make_dir(base, "backup-new")
            os.utime(older, (1000, 1000))
            os.utime(newer, (2000, 2000))

            def verify(path, *args, **kwargs):
                return (pathlib.Path(path), types.SimpleNamespace())

            with mock.patch.object(gate, "verify_for_unlock", side_effect=verify):
                found = gate.find_latest_valid(base, VIN, "130_026_001")
        self.assertEqual(found, newer)

    def test_find_latest_valid_skips_unverifiable_and_missing_base(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            make_dir(base, "backup-bad")
            with mock.patch.object(gate, "verify_for_unlock",
                                   side_effect=gate.CodingBackupGateError("bad")):
                self.assertIsNone(gate.find_latest_valid(base, VIN, "130_026_001"))
        self.assertIsNone(gate.find_latest_valid(None, VIN, "130_026_001"))


if __name__ == "__main__":
    unittest.main()
