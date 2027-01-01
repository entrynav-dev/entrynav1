import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_ssh_unlock as core  # noqa: E402
from entrynav1_evfs_patch import EVFS_VERSIONS  # noqa: E402
import entrynav1_switch as sw  # noqa: E402
from entrynav1_switch import SwitchState  # noqa: E402


class RootWindowRestoreTest(unittest.TestCase):
    def test_uploads_original_page_and_dd_restores_it(self):
        profile = EVFS_VERSIONS["130_026_001"]
        with tempfile.TemporaryDirectory() as td:
            args = types.SimpleNamespace(work_dir=td)
            page = bytearray(4096)
            off = core.DEBUG_MANAGER_OFFSET % 4096
            page[off:off + 8] = core.ORIGINAL_DEBUG_STUB
            page_path = core.debug_manager_page_path(args, profile)
            page_path.write_bytes(page)
            captured = {}

            def pscp_fake(pscp, hostkey, password, argv, timeout=90):
                captured["pscp_args"] = argv
                return types.SimpleNamespace(returncode=0, stderr=b"")

            def plink_fake(plink, hostkey, password, ip, script, timeout):
                captured["script"] = pathlib.Path(script).read_text()
                return types.SimpleNamespace(
                    stdout=b"ENTRYNAV1_ROOT_WINDOW_OK\n00000000  04 86\n",
                    stderr=b"")

            with mock.patch.object(core, "resolve_hostkey", return_value="HOSTKEY"), \
                 mock.patch.object(core, "ssh_env", return_value=("plink", "pscp")), \
                 mock.patch.object(core.remote, "make_ssh", return_value=mock.Mock()), \
                 mock.patch.object(core, "capture_switch_state",
                                   return_value=SwitchState(True, b"\x02\x1d", 0o600)), \
                 mock.patch.object(core, "pscp_run", side_effect=pscp_fake), \
                 mock.patch.object(core, "plink_run", side_effect=plink_fake), \
                 mock.patch.object(core.subprocess, "run",
                                   return_value=types.SimpleNamespace(returncode=0)):
                hostkey = core.root_window_actions("1.2.3.4", args, "pw", profile)

            self.assertEqual(hostkey, "HOSTKEY")
            self.assertEqual(captured["pscp_args"],
                             [str(page_path), "root@1.2.3.4:/tmp/dm.page2"])
            script = captured["script"]
            self.assertIn("dd if=/tmp/dm.page2 of=/bin/debug_mode_manager-3.9.0 "
                          "bs=4096 seek=2 count=1 conv=notrunc", script)
            self.assertNotIn("ENTRYNAV1_ERROR_BAD_START_STATE", script)
            self.assertIn("ENTRYNAV1_DM_AFTER", script)
            snapshots = list((pathlib.Path(td) / "switch-backups").glob("switch-*.json"))
            self.assertEqual(len(snapshots), 1)

    def test_rerun_reuses_vin_matched_original_switch_snapshot(self):
        profile = EVFS_VERSIONS["130_026_001"]
        vin = "TESTVIN0000000000"
        with tempfile.TemporaryDirectory() as td:
            args = types.SimpleNamespace(work_dir=td, vin=vin)
            page = bytearray(4096)
            off = core.DEBUG_MANAGER_OFFSET % 4096
            page[off:off + 8] = core.ORIGINAL_DEBUG_STUB
            core.debug_manager_page_path(args, profile).write_bytes(page)
            backup_dir = pathlib.Path(td) / "switch-backups"
            sw.save_snapshot(backup_dir, sw.make_snapshot(SwitchState(False), vin=vin))

            def pscp_fake(pscp, hostkey, password, argv, timeout=90):
                return types.SimpleNamespace(returncode=0, stderr=b"")

            def plink_fake(plink, hostkey, password, ip, script, timeout):
                return types.SimpleNamespace(
                    stdout=b"ENTRYNAV1_ROOT_WINDOW_OK\n00000000  04 86\n",
                    stderr=b"")

            with mock.patch.object(core, "resolve_hostkey", return_value="HOSTKEY"), \
                 mock.patch.object(core, "ssh_env", return_value=("plink", "pscp")), \
                 mock.patch.object(core.remote, "make_ssh", return_value=mock.Mock()), \
                 mock.patch.object(core, "capture_switch_state",
                                   return_value=SwitchState(True, b"\x04\x86", 0o644)), \
                 mock.patch.object(core, "pscp_run", side_effect=pscp_fake), \
                 mock.patch.object(core, "plink_run", side_effect=plink_fake), \
                 mock.patch.object(core.subprocess, "run",
                                   return_value=types.SimpleNamespace(returncode=0)):
                hostkey = core.root_window_actions("1.2.3.4", args, "pw", profile)
            snapshot_count = len(list(backup_dir.glob("switch-*.json")))
        self.assertEqual(hostkey, "HOSTKEY")
        self.assertEqual(snapshot_count, 1)


if __name__ == "__main__":
    unittest.main()
