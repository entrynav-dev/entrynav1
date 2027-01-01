import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from entrynav1_config import ConfigError, read_config  # noqa: E402


class ConfigTest(unittest.TestCase):
    def test_inline_keys_and_connection(self):
        text = "\n".join([
            "[connection]",
            "gateway = 169.254.96.86",
            "tester_address = F5",
            "stock_swfl = firmware/stock.bin",
            "work_dir = work",
            "[ssh]",
            "username = root",
            "password = secret",
            "[L3_00001ABA]",
            "N = 0x101",
            "D = 17",
            "E = 65537",
            "MODLEN = 128",
            "[L4_00001ABA]",
            "N = 0x203",
            "D = 19",
            "MODLEN = 256",
        ])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text(text, encoding="utf-8")
            cfg = read_config(path)
            self.assertIsNotNone(cfg)
            self.assertEqual(cfg.tester_address, 0xF5)
            self.assertEqual(cfg.stock_swfl, pathlib.Path(td) / "firmware" / "stock.bin")
            self.assertEqual(cfg.work_dir, pathlib.Path(td) / "work")
            self.assertEqual(cfg.password, "secret")
            self.assertEqual(cfg.key_for("00001ABA", "L3")["L3_N"], 0x101)
            self.assertEqual(cfg.key_for("00001ABA", "L3")["L3_MODLEN"], 128)
            self.assertTrue(cfg.has_l4("00001ABA"))
            self.assertEqual(cfg.key_for("00001ABA", "L4")["L4_N"], 0x203)

    def test_key_path_option(self):
        text = "\n".join([
            "[keys]",
            "l3_00001ABA = keys/l3_00001ABA.py",
            "l4_00001ABA = keys/l4_00001ABA.py",
        ])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text(text, encoding="utf-8")
            cfg = read_config(path)
            self.assertEqual(cfg.key_for("00001ABA", "L3"),
                             pathlib.Path(td) / "keys" / "l3_00001ABA.py")

    def test_inline_section_beats_key_path(self):
        text = "\n".join([
            "[keys]",
            "l3_00001ABA = keys/l3_00001ABA.py",
            "[L3_00001ABA]",
            "N = 0x101",
            "D = 17",
            "E = 3",
            "MODLEN = 0x80",
        ])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text(text, encoding="utf-8")
            cfg = read_config(path)
            self.assertIsInstance(cfg.key_for("00001ABA", "L3"), dict)
            self.assertEqual(cfg.numeric_key_for("00001ABA", "L3")["L3_MODLEN"], 0x80)

    def test_f15a_auto_and_explicit(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            for value, expected in (
                ("", None),
                ("auto", None),
                ("26 12 29 8F 04 D2 01 00 00 10 00 00 00", bytes.fromhex(
                    "26 12 29 8F 04 D2 01 00 00 10 00 00 00")),
            ):
                path.write_text("[connection]\nf15a = %s\n" % value, encoding="utf-8")
                cfg = read_config(path)
                self.assertEqual(cfg.f15a, expected)

    def test_f15a_must_be_13_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text("[connection]\nf15a = 00 11 22\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                read_config(path)

    def test_missing_key_raises(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text("[ssh]\npassword = x\n", encoding="utf-8")
            cfg = read_config(path)
            with self.assertRaises(ConfigError):
                cfg.key_for("00001ABA", "L3")

    def test_safety_and_complete_coding_backup_settings(self):
        text = "\n".join([
            "[safety]",
            "min_voltage = 12.7",
            "cleanup_wait = 180",
            "switch_backup_dir = private/switches",
            "[coding]",
            "keys = private/coding_keys.json",
            "backup_dir = private/coding-backups",
        ])
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text(text, encoding="utf-8")
            cfg = read_config(path)
        self.assertEqual(cfg.min_voltage, 12.7)
        self.assertEqual(cfg.cleanup_wait, 180.0)
        self.assertEqual(cfg.switch_backup_dir,
                         pathlib.Path(td) / "private" / "switches")
        self.assertEqual(cfg.coding_keys,
                         pathlib.Path(td) / "private" / "coding_keys.json")
        self.assertEqual(cfg.coding_backup_dir,
                         pathlib.Path(td) / "private" / "coding-backups")

    def test_safety_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "entrynav1.ini"
            path.write_text("[ssh]\npassword =\n", encoding="utf-8")
            cfg = read_config(path)
        self.assertEqual(cfg.min_voltage, 13.0)
        self.assertEqual(cfg.cleanup_wait, 240.0)
        self.assertEqual(cfg.switch_backup_dir,
                         pathlib.Path(td) / "backups" / "switch")
        self.assertEqual(cfg.coding_backup_dir,
                         pathlib.Path(td) / "backups")
        self.assertIsNone(cfg.coding_keys)


if __name__ == "__main__":
    unittest.main()
