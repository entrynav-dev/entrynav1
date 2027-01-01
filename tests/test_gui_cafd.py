import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ssh_exploiter as gui  # noqa: E402


class Var:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class GuiCafdTest(unittest.TestCase):
    def make_app(self, cafd_available=None, flash_mode="fast"):
        app = gui.ExploiterApp.__new__(gui.ExploiterApp)
        app.cafd_available = cafd_available
        app.cafd_warning_shown = False
        app.restore_coding_var = Var(True)
        app.flash_mode_var = Var(flash_mode)
        app._log = mock.Mock()
        return app

    def test_svk_has_cafd(self):
        self.assertTrue(gui.svk_has_cafd({"entries": [(0x05, 0x0DED, (3, 15, 41))]}))
        self.assertFalse(gui.svk_has_cafd({"entries": [(0x08, 0x2465, (130, 26, 1))]}))
        self.assertFalse(gui.svk_has_cafd({}))

    def test_pipeline_follow_up_always_reminds_to_restore_switch(self):
        gated = gui.pipeline_follow_up("130_026_001")
        self.assertIn("complete NCD/CPS + /coding backup", gated)
        for version in ("130_026_001", "130_016_001", None):
            note = gui.pipeline_follow_up(version)
            self.assertIn("restore-switch", note)
            self.assertIn("E-Sys or a full flash does not undo the debug switch", note)
            self.assertNotIn("upstream", note.lower())
            self.assertNotIn("integrated pipeline", note.lower())
        self.assertNotIn("complete NCD/CPS + /coding backup",
                         gui.pipeline_follow_up("130_016_001"))

    def test_unlock_confirmation_reminds_ignition_and_charger(self):
        text = gui.unlock_confirmation_text(
            "DES crypt", "Fast flash (experimental)",
            "Fast flash is experimental and requires a nonzero HU IP.")
        self.assertIn("IGNITION ON", text)
        self.assertIn("CHARGER CONNECTED", text)
        self.assertIn("cannot be detected automatically", text)
        self.assertIn("DES crypt", text)
        self.assertIn("Flash mode: Fast flash (experimental)", text)

    def test_default_flash_mode_is_fast_for_this_fork(self):
        self.assertEqual(gui.DEFAULT_FLASH_MODE, "fast")

    def test_complete_backup_note_distinguishes_vehicle_coding_from_six_files(self):
        self.assertIn("six files under /coding", gui.COMPLETE_BACKUP_NOTE)
        self.assertIn("Restore this backup afterwards", gui.COMPLETE_BACKUP_NOTE)
        self.assertIn("Keep Restore coding afterwards checked", gui.COMPLETE_BACKUP_NOTE)
        self.assertIn("restores the vehicle coding", gui.COMPLETE_BACKUP_NOTE)
        self.assertIn("does not restore the six files", gui.COMPLETE_BACKUP_NOTE)
        self.assertNotIn("separate from", gui.COMPLETE_BACKUP_NOTE)
        self.assertNotIn("upstream", gui.COMPLETE_BACKUP_NOTE.lower())

    def test_no_cafd_warns_unchecks_once_and_can_reenable(self):
        app = self.make_app()
        without_cafd = {"entries": [(0x08, 0x2465, (130, 26, 1))]}
        with mock.patch.object(gui.messagebox, "showwarning") as warning:
            app._apply_cafd_availability(without_cafd)
            self.assertFalse(app.cafd_available)
            self.assertFalse(app.restore_coding_var.get())
            warning.assert_called_once()
            self.assertIn("WARNING", app._log.call_args.args[0])
            app._apply_cafd_availability(without_cafd)
            self.assertEqual(warning.call_count, 1)

        with_cafd = {"entries": [(0x05, 0x0DED, (3, 15, 41))]}
        with mock.patch.object(gui.messagebox, "showwarning") as warning:
            app._apply_cafd_availability(with_cafd)
            self.assertTrue(app.cafd_available)
            self.assertTrue(app.restore_coding_var.get())
            warning.assert_not_called()

    def test_cafd_present_keeps_default_checked(self):
        app = self.make_app()
        with_cafd = {"entries": [(0x05, 0x0DED, (3, 15, 41))]}
        with mock.patch.object(gui.messagebox, "showwarning") as warning:
            app._apply_cafd_availability(with_cafd)
            self.assertTrue(app.restore_coding_var.get())
            warning.assert_not_called()

    def test_ssh_open_allows_continue_and_no_cafd_disables_checkbox(self):
        app = self.make_app(cafd_available=False)
        app.busy = False
        app.scan = {"mode": "psdzdata"}
        app.cfg = None
        app.result = {"success": True, "match_error": None, "password_verified": False,
                      "info": {"ssh_open": True, "ip": "169.254.63.78"}}
        app.ready_var = Var("")
        for name in ("ready_label", "unlock_btn", "connect_btn", "report_btn", "browse_btn",
                     "restore_coding_chk", "swfl_btn", "esys_entry", "esys_btn", "scan_btn",
                     "choose_ini_btn", "clear_ini_btn", "psdz_entry", "backup_btn",
                     "flash_slow_rb", "flash_fast_rb"):
            setattr(app, name, mock.MagicMock())
        app._update_ready()
        self.assertIn("already open", app.ready_var.get())
        app.unlock_btn.configure.assert_called_with(state="normal")
        app.restore_coding_chk.configure.assert_called_with(state="disabled")

    def test_zero_hu_ip_disables_unlock(self):
        app = self.make_app(cafd_available=True, flash_mode="fast")
        app.busy = False
        app.scan = {"mode": "psdzdata"}
        app.cfg = None
        app.result = {"success": True, "match_error": None, "password_verified": False,
                      "info": {"ssh_open": False, "ip": "0.0.0.0"}}
        app.ready_var = Var("")
        for name in ("ready_label", "unlock_btn", "connect_btn", "report_btn", "browse_btn",
                     "restore_coding_chk", "swfl_btn", "esys_entry", "esys_btn", "scan_btn",
                     "choose_ini_btn", "clear_ini_btn", "psdz_entry", "backup_btn",
                     "flash_slow_rb", "flash_fast_rb"):
            setattr(app, name, mock.MagicMock())
        app._update_ready()
        self.assertIn("0.0.0.0", app.ready_var.get())
        app.unlock_btn.configure.assert_called_with(state="disabled")

    def test_complete_backup_gate_blocks_until_verified(self):
        app = self.make_app(cafd_available=True)
        app.busy = False
        app.scan = {"mode": "psdzdata"}
        app.cfg = object()
        app.coding_backup_path = None
        app.coding_backup_var = Var("")
        app.coding_backup_label = mock.MagicMock()
        app.result = {
            "success": True, "match_error": None, "password_verified": True,
            "evfs_ver": "130_026_001",
            "info": {"ssh_open": False, "ip": "169.254.63.78"},
        }
        app.ready_var = Var("")
        for name in ("ready_label", "unlock_btn", "connect_btn", "report_btn", "browse_btn",
                     "restore_coding_chk", "swfl_btn", "esys_entry", "esys_btn", "scan_btn",
                     "choose_ini_btn", "clear_ini_btn", "psdz_entry", "backup_btn",
                     "flash_slow_rb", "flash_fast_rb"):
            setattr(app, name, mock.MagicMock())
        app._update_ready()
        self.assertIn("complete NCD/CPS + /coding backup", app.ready_var.get())
        app.unlock_btn.configure.assert_called_with(state="disabled")
        app.coding_backup_path = "/tmp/complete-coding-backup"
        app._update_ready()
        app.unlock_btn.configure.assert_called_with(state="normal")

    def test_zero_hu_ip_allowed_with_slow_flash(self):
        app = self.make_app(cafd_available=True, flash_mode="slow")
        app.busy = False
        app.scan = {"mode": "psdzdata"}
        app.cfg = None
        app.result = {"success": True, "match_error": None, "password_verified": False,
                      "info": {"ssh_open": False, "ip": "0.0.0.0"}}
        app.ready_var = Var("")
        for name in ("ready_label", "unlock_btn", "connect_btn", "report_btn", "browse_btn",
                     "restore_coding_chk", "swfl_btn", "esys_entry", "esys_btn", "scan_btn",
                     "choose_ini_btn", "clear_ini_btn", "psdz_entry", "backup_btn",
                     "flash_slow_rb", "flash_fast_rb"):
            setattr(app, name, mock.MagicMock())
        app._update_ready()
        self.assertIn("Slow flash", app.ready_var.get())
        app.unlock_btn.configure.assert_called_with(state="normal")


if __name__ == "__main__":
    unittest.main()
