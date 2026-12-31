import contextlib
import pathlib
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_ssh_unlock as core  # noqa: E402


class FakeContext:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def make_args(restore):
    return types.SimpleNamespace(
        gateway=None, local_ip=None, tester_address="F4", timeout=10.0,
        pending_timeout=60.0, preflight=False, yes=True, f15a=None, l3_key={"dummy": 1},
        stock_swfl=pathlib.Path("stock.bin"), work_dir=pathlib.Path("work"),
        window_timeout=300.0, reboot_timeout=300.0, post_reboot_delay=0.0,
        restore_coding=restore, coding_backup=None, skip_coding_backup_check=False,
        min_voltage=13.0, skip_voltage_check=False, cleanup_wait=1.0,
        no_post_cleanup=False, switch_backup=None,
        switch_backup_dir=pathlib.Path("backups/switch"),
    )


class UnlockCodingFlowTest(unittest.TestCase):
    def run_flow(self, restore):
        events = []
        args = make_args(restore)

        def record(name, ret=None):
            def f(*a, **kw):
                events.append(name)
                return ret
            return f

        info = {"ssh_open": False, "ip": "169.254.63.78", "evfs_version": "130_026_001",
                "btld_numbers": ["00001ABA"]}
        backup = {"btld": "00001ABA"}
        hsfz = mock.MagicMock(return_value=FakeContext())
        patches = [
            mock.patch.object(core, "connect_for", return_value=("gw", FakeContext())),
            mock.patch.object(core, "preflight_client", return_value=info),
            mock.patch.object(core, "resolve_f15a", return_value=b"\x01" * 13),
            mock.patch.object(core, "find_password", return_value="pw"),
            mock.patch.object(core, "validate_l3_key", side_effect=record("validate_l3")),
            mock.patch.object(core, "require_complete_coding_backup",
                              side_effect=record("backup_gate")),
            mock.patch.object(core, "require_charger_voltage",
                              side_effect=record("voltage")),
            mock.patch.object(core, "post_flash_cleanup",
                              side_effect=record("cleanup", True)),
            mock.patch.object(core, "build_or_load_patched", return_value=(b"img", {"version": "130_026_001"})),
            mock.patch.object(core, "capture_coding", side_effect=record("capture", backup)),
            mock.patch.object(core, "save_coding_backup", side_effect=record("save", pathlib.Path("coding_backup.json"))),
            mock.patch.object(core, "run_flash", side_effect=record("flash")),
            mock.patch.object(core, "wait_for_ssh_window", side_effect=record("ssh_window", "1.2.3.4")),
            mock.patch.object(core, "root_window_actions", side_effect=record("root_actions", "hostkey")),
            mock.patch.object(core.time, "sleep", side_effect=record("sleep")),
            mock.patch.object(core, "wait_normal_boot", side_effect=record("normal_boot", "1.2.3.4")),
            mock.patch.object(core, "verify_after_reboot", side_effect=record("verify", True)),
            mock.patch.object(core, "HsfzClient", hsfz),
            mock.patch.object(core, "restore_coding", side_effect=record("restore")),
            mock.patch.object(core, "read_svk", side_effect=record("read_svk", [(0x05, 0x0DED, (3, 15, 41))])),
        ]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            rc = core.cmd_unlock(args)
        self.assertEqual(rc, 0)
        return args, events

    def test_checked_restore_runs_before_flash_and_after_verify(self):
        args, events = self.run_flow(True)
        self.assertEqual(args._coding_restore_status, "ok")
        self.assertLess(events.index("capture"), events.index("flash"))
        self.assertLess(events.index("verify"), events.index("restore"))
        self.assertGreater(events.count("normal_boot"), 1)
        self.assertGreater(events.count("verify"), 1)
        self.assertIn("read_svk", events)
        self.assertLess(events.index("validate_l3"), events.index("flash"))
        self.assertLess(events.index("backup_gate"), events.index("flash"))
        self.assertLess(events.index("voltage"), events.index("flash"))
        self.assertGreater(events.index("cleanup"), events.index("flash"))

    def test_unchecked_does_not_read_or_restore_coding(self):
        args, events = self.run_flow(False)
        self.assertIsNone(args._coding_restore_status)
        self.assertNotIn("capture", events)
        self.assertNotIn("restore", events)

    def test_missing_complete_backup_stops_before_flash(self):
        args = make_args(False)
        info = {"ssh_open": False, "ip": "169.254.63.78",
                "evfs_version": "130_026_001", "btld_numbers": ["00001ABA"],
                "vin": "TESTVIN0000000000"}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                core, "connect_for", return_value=("gw", FakeContext())))
            stack.enter_context(mock.patch.object(
                core, "preflight_client", return_value=info))
            stack.enter_context(mock.patch.object(
                core, "resolve_f15a", return_value=b"\x01" * 13))
            stack.enter_context(mock.patch.object(
                core, "find_password", return_value="pw"))
            stack.enter_context(mock.patch.object(
                core, "validate_l3_key"))
            stack.enter_context(mock.patch.object(
                core, "build_or_load_patched",
                return_value=(b"img", {"version": "130_026_001"})))
            stack.enter_context(mock.patch.object(
                core, "require_charger_voltage",
                side_effect=AssertionError("voltage gate must not be reached")))
            run_flash = stack.enter_context(mock.patch.object(core, "run_flash"))
            rc = core.cmd_unlock(args)
        self.assertEqual(rc, 2)
        run_flash.assert_not_called()


if __name__ == "__main__":
    unittest.main()
