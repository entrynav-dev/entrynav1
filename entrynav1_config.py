#!/usr/bin/env python3
"""Optional local INI overrides for SSH Exploiter.

The INI is local and is never committed. L3/L4 key material can be supplied as
inline sections (for example ``[L3_00001ABA]`` with N/D/E/MODLEN) or as paths
under ``[keys]``. Supplying both lets SSH Exploiter bypass PSdZData/E-Sys key
derivation; the SSH password can also be supplied here. See entrynav1.example.ini.
"""
from __future__ import annotations

import configparser
import pathlib
import re


class ConfigError(ValueError):
    pass


def _int(value, base=0):
    return int(str(value).strip(), base)


def _bool(value, default=False):
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip().lower() in ("1", "yes", "true", "on")


def _path(base: pathlib.Path, value):
    if value is None or str(value).strip() == "":
        return None
    p = pathlib.Path(str(value).strip().strip('"'))
    if not p.is_absolute():
        p = base / p
    return p


def _hex_bytes(value):
    if value is None or str(value).strip() == "":
        return None
    return bytes.fromhex(re.sub(r"[\s:_-]", "", str(value)))


class EntryNav1Config:
    """Parsed INI values plus key lookups by 8-hex-digit BTLD number."""

    def __init__(self, path):
        self.path = pathlib.Path(path).resolve()
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.optionxform = str
        try:
            with self.path.open("r", encoding="utf-8-sig") as f:
                cfg.read_file(f)
        except OSError as exc:
            raise ConfigError("cannot read %s: %s" % (self.path, exc)) from exc
        except configparser.Error as exc:
            raise ConfigError("INI syntax error: %s" % exc) from exc

        base = self.path.parent
        self.gateway = (cfg.get("connection", "gateway", fallback="").strip() or None)
        self.tester_address = _int(cfg.get("connection", "tester_address", fallback="F4"), 16)
        self.stock_swfl = _path(base, cfg.get("connection", "stock_swfl", fallback=""))
        raw_f15a = cfg.get("connection", "f15a", fallback="").strip()
        if raw_f15a.lower() in ("", "auto"):
            self.f15a = None  # auto: read this car's 13-byte F15A from F101
        else:
            try:
                self.f15a = _hex_bytes(raw_f15a)
            except ValueError as exc:
                raise ConfigError("f15a must be 13 hex bytes or 'auto'") from exc
            if len(self.f15a) != 13:
                raise ConfigError("f15a must be exactly 13 bytes")
        self.work_dir = _path(base, cfg.get("connection", "work_dir", fallback="work"))
        self.timeout = float(cfg.get("connection", "timeout", fallback="10"))
        self.pending_timeout = float(cfg.get("connection", "pending_timeout", fallback="60"))
        self.window_timeout = float(cfg.get("connection", "window_timeout", fallback="300"))
        self.reboot_timeout = float(cfg.get("connection", "reboot_timeout", fallback="300"))
        self.post_reboot_delay = float(cfg.get("connection", "post_reboot_delay", fallback="15"))
        self.min_voltage = float(cfg.get("safety", "min_voltage", fallback="13.0"))
        self.cleanup_wait = float(cfg.get("safety", "cleanup_wait", fallback="240"))
        self.switch_backup_dir = _path(
            base, cfg.get("safety", "switch_backup_dir", fallback="backups/switch"))
        self.coding_keys = _path(
            base, cfg.get("coding", "keys", fallback=""))
        self.coding_backup_dir = _path(
            base, cfg.get("coding", "backup_dir", fallback="backups"))

        self.username = cfg.get("ssh", "username", fallback="root").strip() or "root"
        self.password = cfg.get("ssh", "password", fallback="")
        self.hostkey = cfg.get("ssh", "hostkey_sha256", fallback="").strip() or None
        self.plink = cfg.get("ssh", "plink", fallback="").strip() or None
        self.pscp = cfg.get("ssh", "pscp", fallback="").strip() or None

        self.l3_keys = {}
        self.l4_keys = {}
        self._load_key_sections(cfg, base, "L3", self.l3_keys)
        self._load_key_sections(cfg, base, "L4", self.l4_keys)
        self._load_key_paths(cfg, base)

    @staticmethod
    def _load_key_sections(cfg, base, level, out):
        prefix = level.lower()
        for sec in cfg.sections():
            if not sec.lower().startswith(prefix + "_"):
                continue
            btld = sec.split("_", 1)[1].upper().zfill(8)
            if not re.fullmatch(r"[0-9A-F]{8}", btld):
                raise ConfigError("bad key section name %s" % sec)
            vals = {k.upper(): v for k, v in cfg.items(sec)}
            try:
                out[btld] = {
                    prefix.upper() + "_N": _int(vals["N"]),
                    prefix.upper() + "_D": _int(vals["D"]),
                    prefix.upper() + "_E": _int(vals.get("E", "65537")),
                    prefix.upper() + "_MODLEN": _int(vals.get("MODLEN", "256")),
                }
            except KeyError as exc:
                raise ConfigError("[%s]: missing %s" % (sec, exc)) from exc

    def _load_key_paths(self, cfg, base):
        if not cfg.has_section("keys"):
            return
        for raw, value in cfg.items("keys"):
            name = raw.lower()
            m = re.fullmatch(r"(l3|l4)_([0-9a-fA-F]{1,8})", name)
            if m:
                level, btld = m.group(1), m.group(2).upper().zfill(8)
            elif name in ("l3", "l3_file"):
                level, btld = "l3", "00001ABA"
            elif name in ("l4", "l4_file"):
                level, btld = "l4", "00001ABA"
            else:
                continue
            p = _path(base, value)
            if p is not None:
                table = self.l3_keys if level == "l3" else self.l4_keys
                if btld not in table:  # inline numeric section wins
                    table[btld] = p

    def key_for(self, btld, level="L3"):
        """Return an inline key dict or a path for BTLD, or raise ConfigError."""
        btld = str(btld).upper().zfill(8)
        table = self.l3_keys if level.upper() == "L3" else self.l4_keys
        if btld not in table:
            raise ConfigError("%s key for BTLD %s is not present in %s" % (level, btld, self.path.name))
        return table[btld]

    def numeric_key_for(self, btld, level="L3"):
        """Return the fully numeric L3_/L4_ key mapping for btld from inline/path."""
        raw = self.key_for(btld, level)
        level = level.upper()
        names = ("%s_N" % level, "%s_D" % level, "%s_E" % level, "%s_MODLEN" % level)
        if isinstance(raw, dict):
            vals = {}
            for name in names:
                if name not in raw:
                    raise ConfigError("%s: missing %s" % (self.path.name, name))
                vals[name] = int(raw[name], 0) if isinstance(raw[name], str) else int(raw[name])
            return vals
        try:
            text = pathlib.Path(raw).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError("cannot read %s key file %s: %s" % (level, raw, exc)) from exc
        vals = {}
        for name in names:
            m = re.search(r"^%s\s*=\s*(0x[0-9a-fA-F]+|\d+)" % name, text, re.MULTILINE)
            if not m:
                raise ConfigError("%s key file %s: missing %s" % (level, raw.name, name))
            vals[name] = int(m.group(1), 0)
        return vals

    def has_l4(self, btld):
        return str(btld).upper().zfill(8) in self.l4_keys


def read_config(path):
    return EntryNav1Config(path)


if __name__ == "__main__":
    import sys
    try:
        c = read_config(sys.argv[1] if len(sys.argv) > 1 else "entrynav1.ini")
        print("config:", c.path)
        print("gateway:", c.gateway or "(auto-discover)")
        print("tester_address: %02X" % c.tester_address)
        print("stock_swfl:", c.stock_swfl)
        print("L3 BTLDs:", sorted(c.l3_keys))
        print("L4 BTLDs:", sorted(c.l4_keys))
        print("SSH password:", "set" if c.password else "MISSING")
        print("SSH hostkey:", c.hostkey or "(auto)")
    except (ConfigError, ValueError) as exc:
        print("config error:", exc, file=sys.stderr)
        raise SystemExit(2)
