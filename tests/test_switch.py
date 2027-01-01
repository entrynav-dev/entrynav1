#!/usr/bin/env python3
"""Offline tests for original /var switch capture and restoration."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_remote as remote  # noqa: E402
import entrynav1_switch as sw  # noqa: E402


def probe_output(state):
    if not state.present:
        return "%s=absent\n" % sw.PROBE_STATE
    lines = [
        "%s=present" % sw.PROBE_STATE,
        "%s=%d" % (sw.PROBE_SIZE, len(state.data)),
    ]
    if state.mode is not None:
        lines.append("%s=%04o" % (sw.PROBE_MODE, state.mode))
    return "\n".join(lines) + "\n"


class FakeSSH:
    def __init__(self, state):
        self.state = state
        self.uploads = []
        self.commands = []

    def run(self, command, timeout=60.0):
        self.commands.append(command)
        if sw.PROBE_STATE + "=" in command:
            return remote.CommandResult(0, probe_output(self.state), "")
        if command.startswith("rm -f "):
            self.state = sw.SwitchState(False)
            return remote.CommandResult(0, "", "")
        if command == "sync":
            return remote.CommandResult(0, "", "")
        return remote.CommandResult(0, "", "")

    def download(self, remote_path, timeout=120.0):
        if not self.state.present:
            raise remote.RemoteError("not present")
        return self.state.data

    def upload(self, remote_path, data, mode=0o644, timeout=120.0):
        self.state = sw.SwitchState(True, data, mode)
        self.uploads.append((remote_path, data, mode))


class ProbeTests(unittest.TestCase):
    def test_probe_command_is_read_only_and_preserves_path(self):
        command = sw.probe_command(sw.SWITCH_PATH)
        self.assertIn("ENTRYNAV1_SWITCH_STATE", command)
        self.assertIn(sw.SWITCH_PATH, command)
        self.assertNotIn("printf", command)
        self.assertIn("stat -c", command)

    def test_present_and_absent_probe(self):
        present = "%s=present\n%s=2\n%s=0644\n" % (
            sw.PROBE_STATE, sw.PROBE_SIZE, sw.PROBE_MODE)
        self.assertEqual(
            sw.parse_probe(present), {"present": True, "size": 2, "mode": 0o644})
        self.assertEqual(
            sw.parse_probe("%s=absent\n" % sw.PROBE_STATE),
            {"present": False, "size": 0, "mode": None},
        )

    def test_non_regular_file_is_refused(self):
        with self.assertRaises(sw.SwitchStateError):
            sw.parse_probe("%s=not-regular\n" % sw.PROBE_STATE)

    def test_oversized_file_is_refused(self):
        with self.assertRaises(sw.SwitchStateError):
            sw.parse_probe("%s=present\n%s=%d\n" % (
                sw.PROBE_STATE, sw.PROBE_SIZE, sw.MAX_SWITCH_SIZE + 1))

    def test_size_mismatch_after_download_is_refused(self):
        class TruncatedSSH(FakeSSH):
            def download(self, remote_path, timeout=120.0):
                return b"\x02"

        ssh = TruncatedSSH(sw.SwitchState(True, b"\x02\x1d", 0o600))
        with self.assertRaises(sw.SwitchBackupError):
            sw.capture_state(ssh)

    def test_capture_reads_state_without_writing(self):
        state = sw.SwitchState(True, b"\x02\x1d", 0o600)
        ssh = FakeSSH(state)
        self.assertEqual(sw.capture_state(ssh), state)
        self.assertFalse(ssh.commands[1:])


class SnapshotTests(unittest.TestCase):
    def test_round_trip_present(self):
        snapshot = sw.SwitchSnapshot(
            sw.SwitchState(True, b"\x02\x1d", 0o600),
            "2026-12-30T16:00:00+00:00",
            vin_sha256=sw.vin_digest("TESTVIN"),
        )
        doc = sw.snapshot_dict(snapshot)
        self.assertEqual(sw.snapshot_from_dict(doc), snapshot)

    def test_round_trip_absent(self):
        snapshot = sw.SwitchSnapshot(
            sw.SwitchState(False), "2026-12-30T16:00:00+00:00"
        )
        self.assertEqual(sw.snapshot_from_dict(sw.snapshot_dict(snapshot)), snapshot)

    def test_debug_value_cannot_be_auto_captured_as_original(self):
        with self.assertRaises(sw.SwitchBackupError):
            sw.make_snapshot(sw.SwitchState(True, b"\x04\x86", 0o644))

    def test_save_never_overwrites_existing_snapshot(self):
        snapshot = sw.make_snapshot(sw.SwitchState(False), vin="TESTVIN")
        with tempfile.TemporaryDirectory() as td:
            directory = pathlib.Path(td) / "nested" / "switch"
            first = sw.save_snapshot(directory, snapshot)
            second = sw.save_snapshot(directory, snapshot)
            self.assertNotEqual(first, second)
            self.assertEqual(sw.load_snapshot(first), snapshot)
            self.assertEqual(sw.load_snapshot(second), snapshot)
            self.assertEqual(first.stat().st_mode & 0o777, 0o600)
            self.assertEqual(second.stat().st_mode & 0o777, 0o600)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)

    def test_tampered_snapshot_is_refused(self):
        snapshot = sw.make_snapshot(sw.SwitchState(True, b"\x02\x1d", 0o644))
        doc = sw.snapshot_dict(snapshot)
        doc["data_hex"] = "021e"
        with self.assertRaises(sw.SwitchBackupError):
            sw.snapshot_from_dict(doc)

    def test_absent_snapshot_cannot_have_bytes(self):
        doc = sw.snapshot_dict(sw.SwitchSnapshot(
            sw.SwitchState(False), "2026-12-30T16:00:00+00:00"))
        doc["data_hex"] = "021d"
        doc["size"] = 2
        with self.assertRaises(sw.SwitchBackupError):
            sw.snapshot_from_dict(doc)


class SelectionTests(unittest.TestCase):
    def test_first_run_captures_non_debug_value(self):
        live = sw.SwitchState(True, b"\x02\x1d", 0o600)
        snapshot, save = sw.select_original(live, vin="TESTVIN")
        self.assertTrue(save)
        self.assertTrue(snapshot.present)
        self.assertEqual(snapshot.data, b"\x02\x1d")
        self.assertEqual(snapshot.vin_sha256, sw.vin_digest("TESTVIN"))

    def test_live_debug_without_snapshot_is_refused(self):
        with self.assertRaises(sw.SwitchStateError):
            sw.select_original(sw.SwitchState(True, b"\x04\x86", 0o644))

    def test_live_debug_with_saved_snapshot_resumes(self):
        snapshot = sw.make_snapshot(sw.SwitchState(False))
        chosen, save = sw.select_original(
            sw.SwitchState(True, b"\x04\x86", 0o644), snapshot)
        self.assertIs(chosen, snapshot)
        self.assertFalse(save)

    def test_original_value_with_matching_snapshot_is_accepted(self):
        snapshot = sw.make_snapshot(sw.SwitchState(True, b"\x02\x1d", 0o600))
        chosen, save = sw.select_original(
            sw.SwitchState(True, b"\x02\x1d", 0o600), snapshot)
        self.assertIs(chosen, snapshot)
        self.assertFalse(save)

    def test_unrelated_live_value_is_refused(self):
        snapshot = sw.make_snapshot(sw.SwitchState(True, b"\x02\x1d", 0o600))
        with self.assertRaises(sw.SwitchStateError):
            sw.select_original(sw.SwitchState(True, b"\x11\x22", 0o600), snapshot)

    def test_snapshot_from_another_vin_is_refused_when_vin_is_known(self):
        snapshot = sw.make_snapshot(
            sw.SwitchState(True, b"\x02\x1d", 0o600), vin="VIN-ONE")
        with self.assertRaises(sw.SwitchBackupError):
            sw.select_original(
                sw.SwitchState(True, b"\x02\x1d", 0o600), snapshot, vin="VIN-TWO")


class RestoreTests(unittest.TestCase):
    def test_restore_present_value_and_mode(self):
        snapshot = sw.make_snapshot(sw.SwitchState(True, b"\x02\x1d", 0o600))
        ssh = FakeSSH(sw.SwitchState(True, b"\x04\x86", 0o644))
        after = sw.restore_state(ssh, snapshot)
        self.assertEqual(after, sw.SwitchState(True, b"\x02\x1d", 0o600))
        self.assertEqual(ssh.uploads, [(sw.SWITCH_PATH, b"\x02\x1d", 0o600)])

    def test_restore_absent_by_removing_file(self):
        snapshot = sw.make_snapshot(sw.SwitchState(False))
        ssh = FakeSSH(sw.SwitchState(True, b"\x04\x86", 0o644))
        after = sw.restore_state(ssh, snapshot)
        self.assertFalse(after.present)

    def test_restore_refuses_unexpected_live_value(self):
        snapshot = sw.make_snapshot(sw.SwitchState(False))
        ssh = FakeSSH(sw.SwitchState(True, b"\x11\x22", 0o644))
        with self.assertRaises(sw.SwitchStateError):
            sw.restore_state(ssh, snapshot)
        self.assertFalse(ssh.uploads)

    def test_restore_is_idempotent(self):
        snapshot = sw.make_snapshot(sw.SwitchState(True, b"\x02\x1d", 0o600))
        ssh = FakeSSH(sw.SwitchState(True, b"\x02\x1d", 0o600))
        after = sw.restore_state(ssh, snapshot)
        self.assertEqual(after, snapshot.state)
        self.assertFalse(ssh.uploads)


class RerunSelectionTests(unittest.TestCase):
    def test_reuses_matching_snapshot_and_prefers_newest(self):
        with tempfile.TemporaryDirectory() as td:
            vin = "TESTVIN0000000000"
            directory = pathlib.Path(td) / "switch"
            older = sw.save_snapshot(
                directory, sw.make_snapshot(sw.SwitchState(False), vin=vin))
            newer = sw.save_snapshot(
                directory, sw.make_snapshot(sw.SwitchState(False), vin=vin))
            other = sw.save_snapshot(
                directory, sw.make_snapshot(sw.SwitchState(False), vin="OTHER"))
            os.utime(older, (1000, 1000))
            os.utime(newer, (2000, 2000))
            os.utime(other, (3000, 3000))
            self.assertEqual(sw.find_rerun_snapshot(directory, vin), newer)

    def test_conflicting_snapshots_for_same_vin_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            vin = "TESTVIN0000000000"
            directory = pathlib.Path(td) / "switch"
            sw.save_snapshot(
                directory, sw.make_snapshot(sw.SwitchState(False), vin=vin))
            sw.save_snapshot(
                directory, sw.make_snapshot(
                    sw.SwitchState(True, b"\x02\x1d", 0o600), vin=vin))
            with self.assertRaises(sw.SwitchBackupError):
                sw.find_rerun_snapshot(directory, vin)

    def test_no_vin_or_missing_directory_has_no_match(self):
        self.assertIsNone(sw.find_rerun_snapshot(None, "TESTVIN"))
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(sw.find_rerun_snapshot(
                pathlib.Path(td) / "missing", "TESTVIN"))
            self.assertIsNone(sw.find_rerun_snapshot(td, None))


if __name__ == "__main__":
    unittest.main()
