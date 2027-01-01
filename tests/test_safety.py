#!/usr/bin/env python3
"""Offline tests for the flash-safety gates and the ported coding helpers."""

from __future__ import annotations

import os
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
import entrynav1_remote as remote  # noqa: E402
import entrynav1_restore_kit as kit  # noqa: E402
import entrynav1_ssh_unlock as core  # noqa: E402
import entrynav1_switch as sw  # noqa: E402


class FakeVoltageClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, address, payload, expected=None):
        self.calls.append((address, payload, expected))
        value = self.responses.pop(0)
        if isinstance(value, Exception):
            raise value
        return value


def voltage_response(volts):
    return b"\x41\x42" + int(round(volts * 1000)).to_bytes(2, "big")


class VoltageGateTests(unittest.TestCase):
    def args(self, **overrides):
        values = {"skip_voltage_check": False, "min_voltage": 13.0}
        values.update(overrides)
        return types.SimpleNamespace(**values)

    def test_two_good_readings_pass(self):
        client = FakeVoltageClient([
            voltage_response(13.5), voltage_response(13.6)])
        with mock.patch.object(core.time, "sleep") as sleep:
            core.require_charger_voltage(client, self.args())
        self.assertEqual(len(client.calls), 2)
        self.assertTrue(all(call[0] == 0x12 for call in client.calls))
        sleep.assert_called_once_with(2.0)

    def test_low_reading_refuses(self):
        client = FakeVoltageClient([
            voltage_response(12.9), voltage_response(13.2)])
        with mock.patch.object(core.time, "sleep"):
            with self.assertRaises(core.ProtocolError) as caught:
                core.require_charger_voltage(client, self.args())
        self.assertIn("below", str(caught.exception))

    def test_unreadable_voltage_fails_closed(self):
        client = FakeVoltageClient([core.ProtocolError("no answer")])
        with self.assertRaises(core.ProtocolError) as caught:
            core.require_charger_voltage(client, self.args())
        self.assertIn("cannot read DME voltage", str(caught.exception))

    def test_bench_skip_is_explicit(self):
        client = mock.Mock()
        with mock.patch.object(core, "read_battery_voltage") as read:
            core.require_charger_voltage(client, self.args(skip_voltage_check=True))
        read.assert_not_called()


class RecoveryCleanupTests(unittest.TestCase):
    def test_cleanup_uses_upstream_mode_and_flash_recovery(self):
        client = mock.MagicMock()
        client.__enter__.return_value = client
        client.__exit__.return_value = False
        with mock.patch.object(core, "HsfzClient", return_value=client) as hsfz, \
                mock.patch.object(core, "restore_flash_mode") as flash, \
                mock.patch.object(core, "ensure_all_modes_normal") as modes:
            ok = core.recovery_cleanup("192.0.2.1", None, 0xF4, 1.0)
        self.assertTrue(ok)
        hsfz.assert_called_once()
        flash.assert_called_once_with(client, core.say)
        modes.assert_called_once_with(client, core.say)
        self.assertEqual(client.request.call_args_list[-1].args[1], bytes.fromhex("10 01"))

    def test_failed_cleanup_reports_false(self):
        with mock.patch.object(core, "HsfzClient", side_effect=OSError("offline")), \
                mock.patch.object(core.time, "monotonic", side_effect=[0.0, 0.0, 10.0]), \
                mock.patch.object(core.time, "sleep"):
            self.assertFalse(core.recovery_cleanup(
                "192.0.2.1", None, 0xF4, 5.0))

    def test_cleanup_cli_parses(self):
        with mock.patch.object(core, "recovery_cleanup", return_value=True) as cleanup:
            rc = core.main(["cleanup", "--gateway", "192.0.2.1"])
        self.assertEqual(rc, 0)
        cleanup.assert_called_once()


class RemotePasswordTests(unittest.TestCase):
    def test_environment_password_is_not_embedded(self):
        with mock.patch.dict(
                os.environ, {"ENTRYNAV_ROOT_PASSWORD": "test-only-password"}, clear=True):
            self.assertEqual(remote.root_password(), "test-only-password")

    def test_password_file_takes_precedence(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "password"
            path.write_text("test-only-file-password\nsecond line\n", encoding="utf-8")
            with mock.patch.dict(
                    os.environ, {"ENTRYNAV_ROOT_PASSWORD": "ignored"}, clear=True):
                self.assertEqual(remote.root_password(path), "test-only-file-password")

    def test_missing_noninteractive_password_fails_closed(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                sys.stdin, "isatty", return_value=False):
            with self.assertRaises(remote.RemoteError):
                remote.root_password()


class CodingBackupGateTests(unittest.TestCase):
    def test_missing_backup_blocks_130_026_001(self):
        args = types.SimpleNamespace(
            skip_coding_backup_check=False, coding_backup=None,
            stock_swfl=pathlib.Path("stock.bin"))
        info = {"vin": "TESTVIN0000000000"}
        with self.assertRaises(core.ProtocolError) as caught:
            core.require_complete_coding_backup(
                args, info, {"version": "130_026_001"})
        self.assertIn("complete pre-flash NCD/CPS + /coding backup", str(caught.exception))

    def test_gate_can_only_be_skipped_explicitly(self):
        args = types.SimpleNamespace(
            skip_coding_backup_check=True, coding_backup=None,
            stock_swfl=pathlib.Path("stock.bin"))
        core.require_complete_coding_backup(
            args, {"vin": "TESTVIN0000000000"}, {"version": "130_026_001"})

    def test_other_profiles_keep_upstream_flow(self):
        args = types.SimpleNamespace(
            skip_coding_backup_check=False, coding_backup=None,
            stock_swfl=pathlib.Path("stock.bin"))
        core.require_complete_coding_backup(
            args, {"vin": "TESTVIN0000000000"}, {"version": "130_016_001"})

    def test_verified_backup_records_path(self):
        args = types.SimpleNamespace(
            skip_coding_backup_check=False,
            coding_backup=pathlib.Path("/private/backup"),
            stock_swfl=pathlib.Path("stock.bin"))
        report = types.SimpleNamespace(groups=8, coding_files=6, svk_count=24)
        with mock.patch.object(
                core, "verify_coding_backup_for_unlock",
                return_value=(pathlib.Path("/private/backup"), report)) as verify:
            core.require_complete_coding_backup(
                args, {"vin": "TESTVIN0000000000"},
                {"version": "130_026_001"})
        verify.assert_called_once()
        self.assertEqual(args._coding_backup_verified, "/private/backup")


class CodingRestoreSafetyTests(unittest.TestCase):
    def test_password_is_acquired_before_the_first_coding_write(self):
        groups = {
            did: b"\x00" * length
            for did, length in {
                0x3000: 152, 0x3001: 151, 0x3002: 150, 0x3003: 150,
                0x3004: 150, 0x3005: 150,
            }.items()
        }
        args = types.SimpleNamespace(
            backup=str(pathlib.Path(tempfile.gettempdir()) / "not-a-real-backup.json"),
            dry_run=False,
            allow_vin_mismatch=False,
            gateway="192.0.2.1",
            local_ip="192.0.2.2",
            timeout=1.0,
            wait=1.0,
            password_file=None,
        )
        with mock.patch.object(coding, "key_status", return_value={"available": True}), \
                mock.patch.object(coding, "_load_keys_checked", return_value=(None, None)), \
                mock.patch.object(coding, "_load_backup", return_value=(groups, b"cps", "")), \
                mock.patch.object(coding_cli, "ncd_status", return_value=(True, 0)), \
                mock.patch.object(coding_cli, "read_target_vin", return_value=""), \
                mock.patch.object(coding_cli.remote, "root_password",
                                  side_effect=coding_cli.remote.RemoteError(
                                      "missing test credential")) as password, \
                mock.patch.object(coding, "restore_backup") as restore:
            with self.assertRaises(coding_cli.remote.RemoteError):
                coding_cli.cmd_restore(args)
        password.assert_called_once_with(None)
        restore.assert_not_called()


class CompleteBackupTests(unittest.TestCase):
    def test_backup_creates_private_complete_directory(self):
        groups = {did: bytes([0x40 + index]) * length
                  for index, (did, length) in enumerate(coding.DID_LENGTHS.items())
                  if did != coding.CPS_DID}
        entries = [
            (0x06, 0x1ABA, (130, 26, 1)),
            (0x05, 0x0DED, (3, 15, 41)),
            (0x08, 0x2465, (130, 26, 1)),
        ]
        for index in range(20):
            entries.append((0x08, 0x4000 + index, (1, 2, 3)))
        fake_vin = "TESTVIN0000000000"
        raw_f101 = b"\x62\xf1\x01" + b"\x00" * 32
        fingerprint = b"\x11" * 13
        args = types.SimpleNamespace(
            gateway="192.0.2.1", local_ip=None, timeout=1.0,
            backup_dir=tempfile.mkdtemp(prefix="entrynav-backup-test-"),
            allow_modified_f101=False,
        )
        self.addCleanup(lambda: __import__("shutil").rmtree(args.backup_dir, ignore_errors=True))
        with mock.patch.object(coding, "key_status", return_value={
                "available": True, "error": ""}), \
                mock.patch.object(coding_cli, "read_f101",
                                  return_value=(raw_f101, entries, fingerprint, "192.0.2.2")), \
                mock.patch.object(coding_cli, "read_target_vin", return_value=fake_vin), \
                mock.patch.object(coding_cli, "read_coding",
                                  return_value=(groups, b"\xA5" * 7)), \
                mock.patch.object(coding_cli, "ncd_status", return_value=(True, 0)):
            rc = coding_cli.cmd_backup(args)
        self.assertEqual(rc, 0)
        backup_dir = pathlib.Path(args._backup_dir)
        self.assertEqual(backup_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual((backup_dir / "metadata.json").stat().st_mode & 0o777, 0o600)
        self.assertTrue((backup_dir / "SHA256SUMS.txt").is_file())
        self.assertEqual(len(list((backup_dir / "coding").iterdir())), 6)
        report = kit.verify_coding_backup(backup_dir)
        self.assertEqual(report.groups, 8)
        self.assertEqual(report.coding_files, 6)
        self.assertGreaterEqual(report.svk_count, 20)


class ToolImportTests(unittest.TestCase):
    def test_ported_tool_entry_points_exist(self):
        self.assertTrue(hasattr(coding_cli, "cmd_backup"))
        self.assertTrue(hasattr(coding_cli, "cmd_restore"))
        self.assertTrue(hasattr(kit, "verify_coding_backup"))
        self.assertTrue(hasattr(core, "cmd_cleanup"))
        self.assertTrue(hasattr(core, "cmd_restore_switch"))
        self.assertTrue(hasattr(core, "require_complete_coding_backup"))

    def test_restore_reminder_names_final_command_and_esys_limitation(self):
        reminder = "\n".join(coding_cli.FINAL_STEP_REMINDER)
        self.assertIn("FINAL STEP", reminder)
        self.assertIn("restore-switch", reminder)
        self.assertIn("--switch-backup", reminder)
        self.assertIn("E-Sys/full flash does not undo the debug switch", reminder)

    def test_ignition_and_charger_reminder_names_the_limitation(self):
        self.assertIn("IGNITION ON", core.IGNITION_CHARGER_REMINDER)
        self.assertIn("CHARGER CONNECTED", core.IGNITION_CHARGER_REMINDER)
        self.assertIn("cannot be detected automatically", core.IGNITION_CHARGER_REMINDER)

    def test_all_commands_are_registered(self):
        for command in ("build", "preflight", "unlock", "root-window",
                        "restore", "restore-switch", "cleanup"):
            self.assertTrue(callable(getattr(core, "cmd_" + command.replace("-", "_"), None)))


class RestoreSwitchCLITests(unittest.TestCase):
    def make_snapshot(self, directory):
        snapshot = sw.make_snapshot(sw.SwitchState(False))
        return sw.save_snapshot(directory, snapshot)

    def test_declining_confirmation_does_not_write(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.make_snapshot(td)
            args = types.SimpleNamespace(
                switch_backup=path,
                ssh_ip="192.0.2.10",
                password_file=None,
                hostkey="SHA256:test",
                plink=None,
                pscp=None,
                reboot=False,
                yes=False,
            )
            with mock.patch.object(core, "find_password", return_value="test-only"), \
                    mock.patch.object(core, "resolve_hostkey", return_value="SHA256:test"), \
                    mock.patch.object(core.remote, "make_ssh", return_value=mock.Mock()) as ssh, \
                    mock.patch.object(core, "capture_switch_state",
                                      return_value=sw.SwitchState(True, b"\x04\x86", 0o644)), \
                    mock.patch.object(core, "restore_switch_state") as restore, \
                    mock.patch("builtins.input", return_value="no"):
                rc = core.cmd_restore_switch(args)
        self.assertEqual(rc, 2)
        restore.assert_not_called()
        ssh.assert_called_once()

    def test_restore_writes_after_confirmation(self):
        with tempfile.TemporaryDirectory() as td:
            path = self.make_snapshot(td)
            args = types.SimpleNamespace(
                switch_backup=path,
                ssh_ip="192.0.2.10",
                password_file=None,
                hostkey="SHA256:test",
                plink=None,
                pscp=None,
                reboot=False,
                yes=True,
            )
            after = sw.SwitchState(False)
            with mock.patch.object(core, "find_password", return_value="test-only"), \
                    mock.patch.object(core, "resolve_hostkey", return_value="SHA256:test"), \
                    mock.patch.object(core.remote, "make_ssh", return_value=mock.Mock()), \
                    mock.patch.object(core, "capture_switch_state",
                                      return_value=sw.SwitchState(True, b"\x04\x86", 0o644)), \
                    mock.patch.object(core, "restore_switch_state",
                                      return_value=after) as restore:
                rc = core.cmd_restore_switch(args)
        self.assertEqual(rc, 0)
        restore.assert_called_once()


if __name__ == "__main__":
    unittest.main()
