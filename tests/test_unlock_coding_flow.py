import contextlib
import io
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_ssh_unlock as core  # noqa: E402
from entrynav1_uds import ProtocolError  # noqa: E402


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
        min_voltage=13.0, skip_voltage_check=False, switch_backup=None,
        switch_backup_dir=pathlib.Path("work") / "switch-backups",
    )


INITIAL_SVK = [(0x01, 0x1703, (4, 2, 1)), (0x05, 0x0DED, (3, 15, 41)),
               (0x08, 0x2465, (130, 26, 1))]
NO_CAFD = INITIAL_SVK[:1] + INITIAL_SVK[2:]


class UnlockCodingFlowTest(unittest.TestCase):
    def run_flow(self, restore, final_entries=None, modes_fail=False,
                 coding_restore_raises=False, ssh_open=False, confirm_result=None,
                 hu_ip="169.254.63.78"):
        events = []
        args = make_args(restore)
        if confirm_result is not None:
            args.confirm_ssh_open = lambda prompt: confirm_result
        final_entries = INITIAL_SVK if final_entries is None else final_entries

        def record(name, ret=None):
            def f(*a, **kw):
                events.append(name)
                return ret
            return f

        def flash_side_effect(info, args_, client, image, profile, known_good=True, **kw):
            events.append("flash-patch" if known_good else "flash-stock")
            return None

        def modes_side_effect(client, log):
            events.append("modes")
            if modes_fail:
                raise ProtocolError("mode stuck")
            return None

        def restore_side_effect(*a, **kw):
            events.append("restore")
            if coding_restore_raises:
                raise ProtocolError("coding write failed")
            return None

        info = {
            "ssh_open": ssh_open, "ip": hu_ip, "evfs_version": "130_026_001",
            "btld_numbers": ["00001ABA"], "entries": list(INITIAL_SVK),
            "vin": "1" * 17,
        }
        backup = {"btld": "00001ABA"}
        hsfz = mock.MagicMock(return_value=FakeContext())
        with tempfile.TemporaryDirectory() as td:
            stock_path = pathlib.Path(td) / "stock.bin"
            stock_path.write_bytes(b"stock")
            args.stock_swfl = stock_path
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
                mock.patch.object(core, "build_or_load_patched",
                                  return_value=(b"img", {"version": "130_026_001"})),
                mock.patch.object(core, "capture_coding", side_effect=record("capture", backup)),
                mock.patch.object(core, "save_coding_backup",
                                  side_effect=record("save", pathlib.Path("coding_backup.json"))),
                mock.patch.object(core, "run_flash_with_direct_transfer",
                                  side_effect=flash_side_effect),
                mock.patch.object(core, "wait_for_ssh_window",
                                  side_effect=record("ssh_window", "1.2.3.4")),
                mock.patch.object(core, "root_window_actions",
                                  side_effect=record("root_actions", "hostkey")),
                mock.patch.object(core.time, "sleep", side_effect=record("sleep")),
                mock.patch.object(core, "wait_normal_boot",
                                  side_effect=lambda *a, **k: (events.append("normal_boot") or
                                                              "1.2.3.4")),
                mock.patch.object(core, "verify_after_reboot", side_effect=record("verify", True)),
                mock.patch.object(core, "HsfzClient", hsfz),
                mock.patch.object(core, "restore_coding", side_effect=restore_side_effect),
                mock.patch.object(core, "ensure_all_modes_normal", side_effect=modes_side_effect),
                mock.patch.object(core, "read_svk", side_effect=record("read_svk", final_entries)),
            ]
            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                rc = core.cmd_unlock(args)
        return rc, args, events

    def test_checked_pipeline_order_and_svk_match(self):
        rc, args, events = self.run_flow(True)
        self.assertEqual(rc, 0)
        self.assertEqual(args._pipeline_status, "ok")
        self.assertEqual(args._coding_restore_status, "ok")
        self.assertLess(events.index("capture"), events.index("flash-patch"))
        self.assertLess(events.index("flash-patch"), events.index("flash-stock"))
        self.assertLess(events.index("flash-stock"), events.index("restore"))
        self.assertLess(events.index("restore"), events.index("modes"))
        self.assertLess(events.index("modes"), events.index("read_svk"))
        self.assertLess(events.index("validate_l3"), events.index("flash-patch"))
        self.assertLess(events.index("backup_gate"), events.index("flash-patch"))
        self.assertLess(events.index("voltage"), events.index("flash-patch"))

    def test_cli_prints_ignition_and_charger_reminder_before_flash(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc, _args, _events = self.run_flow(True)
        self.assertEqual(rc, 0)
        self.assertIn("IGNITION ON and CHARGER CONNECTED", out.getvalue())

    def test_unchecked_still_backs_up_but_reports_svk_mismatch(self):
        rc, args, events = self.run_flow(False, final_entries=NO_CAFD)
        self.assertEqual(rc, 8)
        self.assertEqual(args._pipeline_status, "incomplete_svk")
        self.assertEqual(args._coding_restore_status, "skipped")
        self.assertIn("capture", events)
        self.assertIn("flash-stock", events)
        self.assertNotIn("restore", events)
        self.assertIn("modes", events)
        self.assertIn("read_svk", events)
        self.assertIn("CAFD_00000DED_003_015_041", args._pipeline_missing)
        self.assertTrue(any("CAFD missing" in item and "coding" in item.lower()
                            for item in args._pipeline_recommendations))

    def test_final_mode_check_failure_stops_before_svk_compare(self):
        rc, args, events = self.run_flow(True, modes_fail=True)
        self.assertEqual(rc, 7)
        self.assertEqual(args._pipeline_status, "final_modes_failed")
        self.assertIn("modes", events)
        self.assertNotIn("read_svk", events)

    def test_failed_selected_coding_restore_is_not_success_with_matching_svk(self):
        rc, args, events = self.run_flow(True, coding_restore_raises=True)
        self.assertEqual(rc, 8)
        self.assertEqual(args._pipeline_status, "coding_restore_failed")
        self.assertTrue(args._coding_restore_status.startswith("failed"))
        self.assertIn("read_svk", events)

    def test_missing_swfl_and_cafd_recommend_flash_and_coding(self):
        swfl = (0x08, 0x2465, (130, 26, 1))
        cafd = (0x05, 0x0DED, (3, 15, 41))
        both = core.svk_missing_recommendations([swfl, cafd])
        self.assertEqual(len(both), 2)
        self.assertIn("SWFL missing", both[0])
        self.assertIn("flash", both[0].lower())
        self.assertIn("CAFD missing", both[1])
        self.assertIn("coding", both[1].lower())
        only_swfl = core.svk_missing_recommendations([swfl])
        self.assertEqual(len(only_swfl), 1)
        self.assertIn("SWFL missing", only_swfl[0])

    def test_ssh_open_declined_stops_before_any_changes(self):
        rc, args, events = self.run_flow(True, ssh_open=True, confirm_result=False)
        self.assertEqual(rc, 0)
        self.assertEqual(args._pipeline_status, "ssh_open_declined")
        self.assertEqual(events, [])

    def test_ssh_open_confirmed_runs_pipeline(self):
        rc, args, events = self.run_flow(True, ssh_open=True, confirm_result=True)
        self.assertEqual(rc, 0)
        self.assertEqual(args._pipeline_status, "ok")
        self.assertIn("capture", events)
        self.assertIn("flash-patch", events)

    def test_zero_hu_ip_refuses_before_backup_or_flash(self):
        rc, args, events = self.run_flow(True, hu_ip="0.0.0.0")
        self.assertEqual(rc, 2)
        self.assertEqual(args._pipeline_status, "failed")
        self.assertEqual(events, [])

    def test_missing_complete_backup_stops_before_flash(self):
        args = make_args(True)
        info = {
            "ssh_open": False, "ip": "169.254.63.78",
            "evfs_version": "130_026_001", "btld_numbers": ["00001ABA"],
            "entries": list(INITIAL_SVK), "vin": "1" * 17,
        }
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                core, "connect_for", return_value=("gw", FakeContext())))
            stack.enter_context(mock.patch.object(
                core, "preflight_client", return_value=info))
            stack.enter_context(mock.patch.object(
                core, "resolve_f15a", return_value=b"\x01" * 13))
            stack.enter_context(mock.patch.object(
                core, "find_password", return_value="pw"))
            stack.enter_context(mock.patch.object(core, "validate_l3_key"))
            stack.enter_context(mock.patch.object(
                core, "build_or_load_patched",
                return_value=(b"img", {"version": "130_026_001"})))
            stack.enter_context(mock.patch.object(
                core, "require_charger_voltage",
                side_effect=AssertionError("voltage gate must not be reached")))
            flash = stack.enter_context(mock.patch.object(
                core, "run_flash_with_direct_transfer"))
            with contextlib.redirect_stdout(io.StringIO()):
                rc = core.cmd_unlock(args)
        self.assertEqual(rc, 2)
        flash.assert_not_called()


class SshOpenConfirmationTest(unittest.TestCase):
    def test_callback_prompt_is_used(self):
        args = types.SimpleNamespace(confirm_ssh_open=lambda prompt: False)
        with mock.patch.object(core, "say"):
            self.assertFalse(core.confirm_continue_when_ssh_open(args, "169.254.1.2"))
        args.confirm_ssh_open = lambda prompt: "169.254.1.2" in prompt
        with mock.patch.object(core, "say"):
            self.assertTrue(core.confirm_continue_when_ssh_open(args, "169.254.1.2"))

    def test_force_reflash_skips_prompt(self):
        args = types.SimpleNamespace(force_reflash=True)
        with mock.patch.object(core, "say"):
            self.assertTrue(core.confirm_continue_when_ssh_open(args, "169.254.1.2"))

    def test_interactive_no_and_yes(self):
        args = types.SimpleNamespace()
        with mock.patch("builtins.input", return_value="n"):
            with mock.patch.object(core, "say"):
                self.assertFalse(core.confirm_continue_when_ssh_open(args, "169.254.1.2"))
        with mock.patch("builtins.input", return_value="yes"):
            with mock.patch.object(core, "say"):
                self.assertTrue(core.confirm_continue_when_ssh_open(args, "169.254.1.2"))


if __name__ == "__main__":
    unittest.main()
