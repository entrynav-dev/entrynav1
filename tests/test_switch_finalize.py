#!/usr/bin/env python3
"""Offline tests for the opt-in original-switch finalization."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_coding_backup_restore as coding_cli  # noqa: E402
import entrynav1_ncd_coding as coding  # noqa: E402
import entrynav1_switch as sw  # noqa: E402

VIN = "TESTVIN0000000000"
DEBUG = sw.SwitchState(True, sw.SWITCH_DEBUG, 0o644)
FIELD = sw.SwitchState(True, b"\x02\x1d", 0o600)


def write_snapshot(directory: str, state: sw.SwitchState = FIELD, vin: str | None = VIN):
    snapshot = sw.make_snapshot(state, vin=vin)
    return sw.save_snapshot(directory, snapshot)


class SnapshotValidationTests(unittest.TestCase):
    def test_vin_bound_fields_snapshot_is_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_snapshot(td)
            snapshot = coding_cli.load_final_switch_snapshot(path)
        coding_cli.verify_final_switch_snapshot(snapshot, VIN)

    def test_snapshot_without_vin_binding_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = write_snapshot(td, vin=None)
            with self.assertRaisesRegex(sw.SwitchBackupError, "not VIN-bound"):
                coding_cli.load_final_switch_snapshot(path)

    def test_snapshot_that_records_the_debug_value_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            snapshot = sw.SwitchSnapshot(
                state=DEBUG,
                captured_at="2027-01-01T00:00:00+00:00",
                source_path=sw.SWITCH_PATH,
                vin_sha256=sw.vin_digest(VIN),
            )
            path = pathlib.Path(td) / "debug-original.json"
            path.write_text(json.dumps(sw.snapshot_dict(snapshot)), encoding="utf-8")
            with self.assertRaisesRegex(sw.SwitchBackupError, "debug 04 86"):
                coding_cli.load_final_switch_snapshot(path)

    def test_wrong_or_unreadable_vin_is_refused(self):
        snapshot = sw.make_snapshot(FIELD, vin=VIN)
        with self.assertRaisesRegex(sw.SwitchBackupError, "different VIN"):
            coding_cli.verify_final_switch_snapshot(snapshot, "OTHER-VIN")
        with self.assertRaisesRegex(sw.SwitchBackupError, "target VIN is not readable"):
            coding_cli.verify_final_switch_snapshot(snapshot, "")


class FinalizeFunctionTests(unittest.TestCase):
    def test_decline_leaves_the_debug_switch_and_does_not_reboot(self):
        snapshot = sw.make_snapshot(FIELD, vin=VIN)
        with mock.patch.object(coding_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", return_value="no"), \
                mock.patch.object(coding_cli.switch, "capture_state") as capture, \
                mock.patch.object(coding_cli.switch, "restore_state") as restore, \
                mock.patch.object(coding_cli.remote, "run") as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = coding_cli.finalize_original_switch(mock.Mock(), snapshot)
        self.assertEqual(rc, 2)
        self.assertIn("CANCELLED", out.getvalue())
        capture.assert_not_called()
        restore.assert_not_called()
        run.assert_not_called()

    def test_noninteractive_finalization_requires_yes(self):
        snapshot = sw.make_snapshot(FIELD, vin=VIN)
        with mock.patch.object(coding_cli.sys.stdin, "isatty", return_value=False), \
                mock.patch.object(coding_cli.switch, "capture_state") as capture, \
                mock.patch.object(coding_cli.switch, "restore_state") as restore, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = coding_cli.finalize_original_switch(mock.Mock(), snapshot)
        self.assertEqual(rc, 2)
        self.assertIn("SWITCH FINALIZATION NOT PERFORMED", out.getvalue())
        capture.assert_not_called()
        restore.assert_not_called()

    def test_confirmed_finalization_restores_then_reboots(self):
        snapshot = sw.make_snapshot(FIELD, vin=VIN)
        ssh = mock.Mock()
        with mock.patch.object(coding_cli.sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", return_value="ORIGINAL"), \
                mock.patch.object(coding_cli.switch, "capture_state",
                                  return_value=DEBUG) as capture, \
                mock.patch.object(coding_cli.switch, "restore_state",
                                  return_value=FIELD) as restore, \
                mock.patch.object(coding_cli.remote, "run") as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = coding_cli.finalize_original_switch(ssh, snapshot)
        self.assertEqual(rc, 0)
        capture.assert_called_once_with(ssh)
        restore.assert_called_once_with(ssh, snapshot, probe=DEBUG)
        self.assertIn("sync; reboot", run.call_args.args[1])
        self.assertIn("SWITCH FINALIZATION COMPLETE", out.getvalue())

    def test_restore_failure_does_not_reboot_or_report_success(self):
        snapshot = sw.make_snapshot(FIELD, vin=VIN)
        with mock.patch.object(coding_cli.switch, "capture_state", return_value=DEBUG), \
                mock.patch.object(coding_cli.switch, "restore_state",
                                  side_effect=sw.SwitchBackupError("test failure")), \
                mock.patch.object(coding_cli.remote, "run") as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = coding_cli.finalize_original_switch(
                mock.Mock(), snapshot, assume_yes=True)
        self.assertEqual(rc, 1)
        self.assertIn("SWITCH FINALIZATION FAILED", out.getvalue())
        run.assert_not_called()


class RestoreCommandFinalizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.groups = {
            did: bytes([0x40 + index]) * 150
            for index, did in enumerate(coding_cli.CODING_FILES)
        }
        self.cps = b"\xa5" * 7
        self.files = coding_cli.coding_file_bytes(self.groups)
        self.entries = [
            (0x06, 0x1ABA, (130, 26, 1)),
            (0x05, 0x0DED, (3, 15, 41)),
            (0x08, 0x2465, (130, 26, 1)),
        ]

    def args(self, switch_path=None, **overrides):
        values = dict(
            backup="backup.json",
            dry_run=False,
            allow_vin_mismatch=False,
            gateway="192.0.2.1",
            local_ip="192.0.2.2",
            timeout=1.0,
            wait=1.0,
            password_file=None,
            hostkey="SHA256:test",
            plink=None,
            pscp=None,
            restore_switch=switch_path,
            yes=True,
        )
        values.update(overrides)
        return types.SimpleNamespace(**values)

    def restore_patches(self, target_vin=VIN, hmi="active"):
        reboot_commands = []

        def fake_run(_ssh, command, timeout=60.0):
            if "systemctl is-active HMI.service" in command:
                return 0, hmi, ""
            if "reboot" in command:
                reboot_commands.append(command)
            return 0, "", ""

        def fake_download(_ssh, remote_path, timeout=120.0):
            return self.files[remote_path.rsplit("/", 1)[-1]]

        ssh1 = mock.Mock()
        ssh1.hostkey = "SHA256:test"
        ssh2 = mock.Mock()
        patches = [
            mock.patch.object(coding, "key_status", return_value={"available": True}),
            mock.patch.object(coding, "_load_keys_checked", return_value=(None, None)),
            mock.patch.object(coding, "_load_backup",
                              return_value=(self.groups, self.cps, target_vin)),
            mock.patch.object(coding_cli, "ncd_status",
                              side_effect=[(True, 0), (True, 0)]),
            mock.patch.object(coding_cli, "read_target_vin", return_value=target_vin),
            mock.patch.object(coding_cli.remote, "root_password",
                              return_value="test-only"),
            mock.patch.object(coding, "restore_backup",
                              return_value={"message": "test restore"}),
            mock.patch.object(coding_cli, "wait_for_reboot_and_ssh",
                              return_value="192.0.2.10"),
            mock.patch.object(coding_cli.remote, "make_ssh",
                              side_effect=[ssh1, ssh2]),
            mock.patch.object(coding_cli.remote, "run", side_effect=fake_run),
            mock.patch.object(coding_cli.remote, "upload"),
            mock.patch.object(coding_cli.remote, "download", side_effect=fake_download),
            mock.patch.object(coding_cli, "read_f101",
                              return_value=(b"", self.entries, b"\x11" * 13, "192.0.2.10")),
            mock.patch.object(coding_cli, "read_coding",
                              return_value=(self.groups, self.cps)),
            mock.patch.object(coding_cli, "retry_read",
                              side_effect=lambda _name, fn, **_kwargs: fn()),
            mock.patch.object(coding_cli.time, "sleep"),
        ]
        return patches, reboot_commands, ssh1, ssh2

    def test_without_option_prints_final_step_reminder(self):
        patches, _reboots, _ssh1, _ssh2 = self.restore_patches()
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = coding_cli.cmd_restore(self.args())
        self.assertEqual(rc, 0)
        self.assertIn("FINAL STEP", out.getvalue())
        self.assertIn("restore-switch", out.getvalue())
        self.assertIn("E-Sys/full flash does not undo the debug switch", out.getvalue())

    def test_success_restores_switch_after_hmi_and_reboots(self):
        switch_path = write_snapshot(self.temp.name)
        patches, reboots, _ssh1, ssh2 = self.restore_patches()
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            capture = stack.enter_context(mock.patch.object(
                coding_cli.switch, "capture_state", return_value=DEBUG))
            restore = stack.enter_context(mock.patch.object(
                coding_cli.switch, "restore_state", return_value=FIELD))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = coding_cli.cmd_restore(self.args(switch_path))
        self.assertEqual(rc, 0)
        capture.assert_called_once_with(ssh2)
        restore.assert_called_once_with(ssh2, mock.ANY, probe=DEBUG)
        self.assertEqual(len(reboots), 2)
        self.assertIn("SWITCH FINALIZATION COMPLETE", out.getvalue())

    def test_inactive_hmi_prevents_switch_finalization(self):
        switch_path = write_snapshot(self.temp.name)
        patches, reboots, _ssh1, _ssh2 = self.restore_patches(hmi="inactive")
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            restore = stack.enter_context(mock.patch.object(
                coding_cli.switch, "restore_state"))
            with contextlib.redirect_stdout(io.StringIO()):
                rc = coding_cli.cmd_restore(self.args(switch_path))
        self.assertEqual(rc, 1)
        restore.assert_not_called()
        self.assertEqual(len(reboots), 1)

    def test_wrong_car_snapshot_is_refused_before_coding_writes(self):
        other = pathlib.Path(self.temp.name) / "other"
        switch_path = write_snapshot(str(other), vin="OTHER-VIN")
        patches, _reboots, _ssh1, _ssh2 = self.restore_patches()
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            restore_backup = stack.enter_context(
                mock.patch.object(coding, "restore_backup"))
            password = stack.enter_context(
                mock.patch.object(coding_cli.remote, "root_password"))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = coding_cli.cmd_restore(self.args(switch_path))
        self.assertEqual(rc, 2)
        self.assertIn("different VIN", out.getvalue())
        restore_backup.assert_not_called()
        password.assert_not_called()

    def test_dry_run_validates_but_never_finalizes(self):
        switch_path = write_snapshot(self.temp.name)
        patches, reboots, _ssh1, _ssh2 = self.restore_patches()
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            restore_backup = stack.enter_context(
                mock.patch.object(coding, "restore_backup"))
            restore = stack.enter_context(mock.patch.object(
                coding_cli.switch, "restore_state"))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = coding_cli.cmd_restore(self.args(switch_path, dry_run=True))
        self.assertEqual(rc, 0)
        self.assertIn("switch finalization: VIN-bound snapshot validated", out.getvalue())
        restore_backup.assert_not_called()
        restore.assert_not_called()
        self.assertEqual(reboots, [])

    def test_parser_accepts_opt_in_finalization_flags(self):
        args = coding_cli.build_parser().parse_args(
            ["restore", "--backup", "backup.json", "--restore-switch", "original.json"])
        self.assertEqual(args.restore_switch, "original.json")
        self.assertFalse(args.yes)


if __name__ == "__main__":
    unittest.main()
