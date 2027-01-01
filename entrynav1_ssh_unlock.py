#!/usr/bin/env python3
"""EntryNav1 (HU_ENTRYNAV) integrated unlock, stock restore and SVK pipeline.

Supported EVFS: SWFL_00002465 010_006_019, 130_008_003, 130_009_004, 130_016_001, 130_026_001.
Upstream bench-verified flow (BTLD 00001ABA, EVFS SWFL_00002465_130_026_001):

  1. Build a patched EVFS SWFL from your own stock SWFL (no firmware is shipped).
  2. This fork validates the L3 key, requires a complete coding backup for
     130.026.001 and reads DME voltage twice before any erase.
  3. Flash the patched EVFS, catch the root window, restore the original 4 KiB
     debug-manager page and capture the original /var switch state before
     writing 04 86.
  4. Reboot into debug SSH, automatically flash the stock SWFL back, restore coding
     by default, audit mode/energy state and compare the final SVK with the start.
  5. Restore the six /coding filesystem files with the complete helper, then
     restore the captured original switch as the final step.

The upstream automatic stock restore and SVK check were reported live-verified
on a bench 130.026.001 unit. The fork's additional gates and complete /coding
restore wrapper are offline-tested; no live vehicle test has been performed.

This script does not contain or download L3 keys, BMW firmware, passwords or
SSH host private keys.  Supply your own paths and enter the root password.
"""
from __future__ import annotations

import argparse
from collections import Counter
import getpass
import hashlib
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types

import entrynav1_remote as remote
from entrynav1_evfs_patch import (
    DEBUG_MANAGER_OFFSET,
    EVFS_VERSIONS,
    ORIGINAL_DEBUG_STUB,
    EvfsPatchError,
    build_patched_swfl,
    profile_for_stock,
)
from entrynav1_coding import (
    CodingError,
    capture_coding,
    restore_coding,
    save_coding_backup,
)
from entrynav1_coding_gate import (
    CodingBackupGateError,
    requires_full_backup,
    verify_for_unlock as verify_coding_backup_for_unlock,
)
from entrynav1_uds import (
    HU,
    HsfzClient,
    ProtocolError,
    discover_gateways,
    enter_and_authenticate,
    energy_mode_name,
    ensure_all_modes_normal,
    ensure_normal_energy_mode,
    format_entry,
    parse_svk,
    parse_svk_fingerprint,
    read_battery_voltage,
    read_energy_mode,
    restore_flash_mode,
    read_vin,
    validate_l3_key,
)
from entrynav1_switch import (
    SwitchBackupError,
    SwitchStateError,
    capture_state as capture_switch_state,
    describe_state,
    find_rerun_snapshot,
    load_snapshot as load_switch_snapshot,
    restore_state as restore_switch_state,
    save_snapshot as save_switch_snapshot,
    select_original as select_original_switch,
)

BTLD_EXPECTED = "00001ABA"
EVFS_PART_NUMBER = 0x2465
SWITCH_PATH = "/var/opt/firewall/switch"
SWITCH_BYTES = b"\x04\x86"
SWITCH_MD5 = hashlib.md5(SWITCH_BYTES).hexdigest()
RSA_READ_CHUNK = 2
IGNITION_CHARGER_REMINDER = (
    "IGNITION ON and CHARGER CONNECTED are required before reading or flashing. "
    "This cannot be detected automatically; confirm the ignition is on."
)


def say(msg=""):
    print(msg, flush=True)


def must(client, request, expected_prefix, label):
    r = client.request(HU, request, expected_prefix)
    say("  %-28s -> %s" % (label, r.hex(" ")))
    return r


def find_first_executable(*names):
    for name in names:
        if not name:
            continue
        p = pathlib.Path(name)
        if p.is_file():
            return str(p)
        q = shutil.which(name)
        if q:
            return q
    return None


def resolve_gateway(args):
    if args.gateway:
        return args.gateway
    say("discovering ENET gateway (UDP 6811)...")
    found = discover_gateways(getattr(args, "local_ip", None))
    for ip, _ in found:
        say("  gateway %s" % ip)
    if len(found) != 1:
        raise ProtocolError("expected exactly one gateway, found %d; pass --gateway" % len(found))
    return found[0][0]


def ssh_port(ip, timeout=1.5):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, 22)) == 0
    finally:
        s.close()


def read_hu_ip(client):
    return __import__("entrynav1_uds").parse_hu_ip(
        client.request(HU, bytes.fromhex("22 17 2A"), bytes.fromhex("62 17 2A"))
    )


def read_svk(client):
    return read_f101(client)[0]


def svk_missing_recommendations(missing_entries, extra_entries=()):
    """Return concrete user-facing repair recommendations for an SVK mismatch."""
    missing = list(missing_entries)
    extra = list(extra_entries)
    swfl = [format_entry(e) for e in missing if e[0] == 0x08]
    cafd = [format_entry(e) for e in missing if e[0] == 0x05]
    other = [format_entry(e) for e in missing if e[0] not in (0x05, 0x08)]
    recommendations = []
    if swfl:
        recommendations.append(
            "SWFL missing: flash the HU (E-Sys flash or a stock SWFL flash) to restore: %s."
            % ", ".join(swfl))
    if cafd:
        recommendations.append(
            "CAFD missing: restore/code CAFD with E-Sys CAFD coding, or rerun this pipeline "
            "with 'Restore coding afterwards' selected: %s." % ", ".join(cafd))
    if other:
        recommendations.append(
            "Other SVK entries are missing: perform a full E-Sys flash to restore: %s."
            % ", ".join(other))
    if extra:
        recommendations.append(
            "Unexpected extra SVK entries remain: use E-Sys flash/coding to reconcile: %s."
            % ", ".join(format_entry(e) for e in extra))
    return recommendations


def read_f101(client):
    """Read F101 once and return (SVK entries, 13-byte F15A fingerprint or None)."""
    raw = client.request(HU, bytes.fromhex("22 F1 01"), bytes.fromhex("62 F1 01"))
    return parse_svk(raw), parse_svk_fingerprint(raw)


def parse_f15a_arg(value):
    """Accept 13 hex bytes, or blank/'auto' to read the car's F101 fingerprint."""
    text = str(value).strip()
    if text.lower() in ("", "auto"):
        return None
    try:
        f15a = bytes.fromhex(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("F15A must be exactly 13 hex bytes or 'auto'") from exc
    if len(f15a) != 13:
        raise argparse.ArgumentTypeError("F15A must be exactly 13 bytes")
    return f15a


def resolve_f15a(explicit, info):
    """Return the explicit F15A override, or this car's F101 long fingerprint."""
    f15a = explicit if explicit is not None else info.get("f15a")
    if f15a is None:
        raise ProtocolError(
            "F101 did not return a 13-byte F15A fingerprint; supply this car's value with --f15a"
        )
    if len(f15a) != 13:
        raise ProtocolError("F15A fingerprint must be exactly 13 bytes")
    if explicit is None:
        say("F15A auto from F101: %s" % f15a.hex(" "))
    else:
        say("F15A override: %s" % f15a.hex(" "))
    return f15a


def require_charger_voltage(client, args):
    """Refuse to erase anything unless the DME reports a charger-level supply."""
    if getattr(args, "skip_voltage_check", False):
        say("WARNING: charger voltage gate skipped (--skip-voltage-check)")
        return
    minimum = getattr(args, "min_voltage", 13.0)
    readings = []
    for attempt in range(2):
        try:
            voltage, raw = read_battery_voltage(client)
        except Exception as exc:  # noqa: BLE001 - preflight must fail closed
            raise ProtocolError(
                "STOP: cannot read DME voltage (%s: %s); connect a charger and retry, "
                "or use --skip-voltage-check only on a bench supply"
                % (type(exc).__name__, exc)
            )
        readings.append(voltage)
        say("battery voltage: %.2f V (DME OBD 01 42 -> %s)" % (voltage, raw.hex(" ")))
        if attempt == 0:
            time.sleep(2.0)
    if min(readings) < minimum:
        raise ProtocolError(
            "STOP: battery voltage %.2f V is below %.2f V; connect the charger and retry"
            % (min(readings), minimum)
        )
    say("voltage gate OK: %.2f V >= %.2f V" % (min(readings), minimum))


def require_complete_coding_backup(args, info, profile):
    """Require a verified complete coding backup before an unlock where supported."""
    if not requires_full_backup(profile["version"]):
        say("NOTE: the complete signed coding backup gate currently supports only "
            "EVFS 130_026_001; profile %s keeps the upstream experimental coding path."
            % profile["version"])
        return
    if getattr(args, "skip_coding_backup_check", False):
        say("WARNING: complete coding backup gate skipped (--skip-coding-backup-check)")
        return
    try:
        backup_dir, report = verify_coding_backup_for_unlock(
            getattr(args, "coding_backup", None),
            info.get("vin"),
            profile["version"],
            stock_swfl=getattr(args, "stock_swfl", None),
        )
    except CodingBackupGateError as exc:
        raise ProtocolError(
            "STOP: complete pre-flash NCD/CPS + /coding backup required: %s. "
            "Create one with entrynav1_coding_backup_restore.py backup, then pass "
            "--coding-backup PATH. For a controlled bench-only run, "
            "--skip-coding-backup-check overrides this gate." % exc
        ) from exc
    say("complete coding backup verified: %s" % backup_dir)
    say("  %d NCD groups, %d /coding files, %d SVK entries, pre-flash baseline and VIN match"
        % (report.groups, report.coding_files, report.svk_count))
    args._coding_backup_verified = str(backup_dir)


def inspect_unit(client, gateway=None, local_ip=None):
    """Return a structured snapshot of the connected HU. Read-only (one F190 read exception)."""
    entries, f15a = read_f101(client)
    names = [format_entry(e) for e in entries]
    btlds = [n for n in names if n.startswith("BTLD_")]
    swfls = [n for n in names if n.startswith("SWFL_")]
    evfs = [e for e in entries if e[0] == 0x08 and e[1] == EVFS_PART_NUMBER]
    version = ("%03d_%03d_%03d" % evfs[0][2]) if len(evfs) == 1 else None
    profile = EVFS_VERSIONS.get(version) if version else None
    btld_ok = BTLD_EXPECTED in [n.split("_")[1] for n in btlds]
    support_message = None
    if len(evfs) == 0:
        support_message = "SWFL_00002465 is not present in the SVK"
    elif len(evfs) > 1:
        support_message = "multiple SWFL_00002465 entries in the SVK"
    elif profile is None:
        support_message = "SWFL_00002465_%s is not in the supported patch table" % version
    elif not btld_ok:
        support_message = "BTLD must be 00001ABA (unit reports %s)" % (", ".join(btlds) or "none")
    supported = bool(profile and btld_ok)
    info = {
        "entries": entries, "names": names, "btlds": btlds, "swfls": swfls,
        "btld_numbers": ["%08X" % e[1] for e in entries if e[0] == 0x06],
        "evfs_version": version, "profile": profile, "supported": supported,
        "support_message": support_message, "btld_ok": btld_ok,
        "f15a": f15a, "vin": None, "ip": None, "ssh_open": False,
    }
    try:
        info["ip"] = read_hu_ip(client)
    except Exception:
        pass
    if info["ip"] and info["ip"] != "0.0.0.0":
        info["ssh_open"] = ssh_port(info["ip"])
    try:
        info["energy_mode"] = read_energy_mode(client)
    except Exception:
        info["energy_mode"] = None
    try:
        info["vin"] = read_vin(client)
    except Exception:
        pass
    if not info["vin"] and gateway:
        try:
            for ip, vin in discover_gateways(local_ip):
                if ip == gateway and vin:
                    info["vin"] = vin
                    break
        except Exception:
            pass
    return info


def preflight_client(client, args, require_supported=True):
    say("reading SVK")
    info = inspect_unit(client, gateway=getattr(args, "gateway", None),
                        local_ip=getattr(args, "local_ip", None))
    for name in info["names"]:
        say("  %s" % name)
    say("VIN: %s" % (info["vin"] or "(not returned by HU or gateway discovery)"))
    say("BTLD present: %s" % (", ".join(info["btlds"]) or "none"))
    say("EVFS: SWFL_00002465_%s" % info["evfs_version"] if info["evfs_version"] else "EVFS: SWFL_00002465 not found")
    say("F15A long fingerprint (F101): %s" % (
        info["f15a"].hex(" ") if info.get("f15a") else "not returned"))
    if info["supported"]:
        p = info["profile"]
        say("patchable: YES (%s, %s)" % (p["version"], p["debug_manager"]))
    else:
        say("patchable: NO (%s)" % info["support_message"])
    say("HU IP: %s" % info["ip"])
    if info["ip"] and info["ip"] != "0.0.0.0":
        say("SSH port 22: %s" % ("OPEN (already unlocked)" if info["ssh_open"] else "closed"))
    if info.get("energy_mode") is None:
        say("Energy-saving mode: not reported")
    elif info["energy_mode"] == 0:
        say("Energy-saving mode: 0 (normal)")
    else:
        say("Energy-saving mode: %d (%s) — clearing to normal" %
            (info["energy_mode"], energy_mode_name(info["energy_mode"])))
        info["energy_mode"] = ensure_normal_energy_mode(client, log=say)
    if require_supported and not info["supported"]:
        raise EvfsPatchError(info["support_message"])
    if direct_transfer_ip(info) is None:
        say("WARNING: HU IP is 0.0.0.0, so fast direct flash is unavailable. "
            "Choose Slow flash or configure DHCP/ICS on the ENET adapter and reconnect.")
    return info


def flash_segment(client, addr, data, label, keepalive=False):
    say("FLASH %s addr=0x%08X len=%d" % (label, addr, len(data)))
    req = b"\x34\x00\x44" + addr.to_bytes(4, "big") + len(data).to_bytes(4, "big")
    r = must(client, req, b"\x74", "RequestDownload")
    if len(r) < 6:
        raise ProtocolError("short RequestDownload response")
    max_block = int.from_bytes(r[-2:], "big")
    chunk_size = max_block - 2
    if chunk_size <= 0:
        raise ProtocolError("bad max_block %d" % max_block)
    say("  max_block=%d chunk_data=%d" % (max_block, chunk_size))
    seq = 1
    off = 0
    blocks = 0
    next_tp = time.monotonic() + 2.0 if keepalive else None
    t0 = time.time()
    while off < len(data):
        if next_tp is not None and time.monotonic() >= next_tp:
            # E-Sys sends TesterPresent (3E 80, to functional 0xDF) every ~2 s
            # during its direct-HU TransferData stream.
            client.send_tester_present()
            next_tp = time.monotonic() + 2.0
        chunk = data[off:off + chunk_size]
        pdu = b"\x36" + bytes([seq]) + chunk
        client.request(HU, pdu, bytes([0x76, seq]))
        off += len(chunk)
        blocks += 1
        if blocks % 256 == 0 or off == len(data):
            say("  block %4d seq=%3d sent=%d/%d %.1fs" %
                (blocks, seq, off, len(data), time.time() - t0))
        seq = (seq + 1) & 0xFF
    must(client, b"\x37", b"\x77", "RequestTransferExit")
    say("  transferred %d blocks in %.1fs" % (blocks, time.time() - t0))


def run_flash(client, image, args, profile, known_good=True, keepalive=False):
    """Flash the three EVFS segments after session-02/L3 and the F15A record."""
    if not getattr(args, "f15a", None) or len(args.f15a) != 13:
        raise ProtocolError("F15A fingerprint is missing or not 13 bytes")
    header = image[:8]
    stream = image[8:8 + profile["stream_len"]]
    desc = image[8 + profile["stream_len"]:]
    if header != str(profile["ubi_len"]).encode("ascii"):
        raise ProtocolError("image size prefix does not match EVFS %s" % profile["version"])
    if len(image) != profile["stock_len"] or len(desc) != 396:
        raise ProtocolError("bad EVFS SWFL split/length for %s" % profile["version"])
    ns = types.SimpleNamespace(
        programming=True, flash_prep=True, wait=45.0, reset_wait=40.0,
        tester_id="FFFFFFFF", expect_btld=BTLD_EXPECTED,
    )
    prep_state = {"prep": False}
    try:
        enter_and_authenticate(client, args.l3_key, ns, prep_state, log=say)
        say("L3 programming auth OK")
        must(client, bytes.fromhex("22 2504"), bytes.fromhex("62 2504"), "read flash timing 1")
        must(client, bytes.fromhex("2E F15A") + args.f15a,
             bytes.fromhex("6E F15A"), "F15A fingerprint")
        must(client, bytes.fromhex("22 2504"), bytes.fromhex("62 2504"), "read flash timing 2")
        must(client, bytes.fromhex("31 01 FF00 02 40 07 FF FE 00 06"),
             bytes.fromhex("71 01 FF00"), "EraseMemory EVFS")
        flash_segment(client, 0x03500000, header, "header[8]", keepalive=keepalive)
        flash_segment(client, 0x03500020, stream, "LZMA UBI stream", keepalive=keepalive)
        flash_segment(client, 0x07FFFE00, desc, "SWE descriptor[396]", keepalive=keepalive)
        checkmemory_ok = False
        try:
            r = client.request(HU, bytes.fromhex(
                "31 01 02 02 12 40 07 FF FE 00 00 00"), bytes.fromhex("71 01 02 02"))
            say("CheckMemory response: %s" % r.hex(" "))
            if known_good:
                say("CheckMemory status after temporary patch: 0x%s (01 expected: SWE descriptor kept stock)"
                    % r[4:5].hex())
            else:
                checkmemory_ok = r[4:5] == b"\x00"
                if not checkmemory_ok:
                    say("WARNING: stock SWFL CheckMemory returned 0x%s, expected 00" % r[4:5].hex())
        except Exception as exc:
            say("CheckMemory result: %r" % exc)
        if not known_good and checkmemory_ok:
            # E-Sys single-SWFL stock flash only: after a successful CheckMemory
            # it sends CheckProgrammingDependencies, writes the VIN to F190,
            # reads 2504 and resets.  Do not add this to the patched-EVFS path.
            r = client.request(HU, bytes.fromhex("31 01 FF 01"),
                               bytes.fromhex("71 01 FF 01"))
            say("CheckProgrammingDependencies response: %s" % r.hex(" "))
            if len(r) < 5 or r[4] != 0x01:
                raise ProtocolError("stock CheckProgrammingDependencies did not report success: %s" %
                                    r.hex(" "))
            vin = getattr(args, "vin", None)
            if vin:
                if len(vin) != 17 or not vin.isascii():
                    raise ProtocolError("stock finalization has an invalid VIN")
                must(client, bytes.fromhex("2E F1 90") + vin.encode("ascii"),
                     bytes.fromhex("6E F1 90"), "VIN write F190")
            else:
                say("WARNING: no VIN available for the stock finalization F190 write")
            must(client, bytes.fromhex("22 2504"), bytes.fromhex("62 2504"),
                 "read flash timing 3")
        restore_flash_mode(client, log=say)
        say("sending reset 11 01")
        try:
            client.request(HU, bytes.fromhex("11 01"), bytes.fromhex("51 01"))
        except Exception as exc:
            say("reset response (%s) - the link usually closes" % type(exc).__name__)
        return
    except Exception:
        if prep_state.get("prep"):
            restore_flash_mode(client, log=say)
        try:
            client.request(HU, bytes.fromhex("10 01"), bytes.fromhex("50 01"))
        except Exception:
            pass
        raise


def wait_for_direct_hsfz(ip, timeout):
    """Wait until the HU's own port 6801 accepts TCP connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((ip, 6801), min(1.0, max(0.1, deadline - time.monotonic()))):
                return True
        except OSError:
            time.sleep(1.0)
    return False


def activate_direct_hsfz(info, args, gateway_client, log=say):
    """Open the HU's direct HSFZ listener using E-Sys's ActivateProgrammingMode step.

    The gateway caps TransferData blocks at ~4 KiB. After 10 03 + RC_APM the
    HU reboots into its programming mode and exposes port 6801 directly; this
    listener accepts the ~64 KiB blocks E-Sys uses. Return a connected direct
    client, or None (with the gateway reconnected) if activation is unavailable.
    """
    ip = info.get("ip")
    if not ip or ip == "0.0.0.0":
        return None
    try:
        gateway_client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
        response = gateway_client.request(HU, bytes.fromhex("31 01 10 0E"))
        log("ActivateProgrammingMode for direct transfer: %s" % response.hex(" "))
    except Exception as exc:
        log("could not activate direct HU transfer (%s); using gateway" % exc)
        try:
            gateway_client.reopen()
        except Exception:
            pass
        return None
    try:
        gateway_client.close()
    except Exception:
        pass
    timeout = min(120.0, float(getattr(args, "window_timeout", 120.0)))
    log("waiting for direct HU HSFZ listener at %s:6801..." % ip)
    start = time.monotonic()
    if not wait_for_direct_hsfz(ip, timeout):
        log("direct HU listener did not open within %.0fs; reconnecting gateway" % timeout)
        try:
            gateway_client.reopen()
        except Exception:
            pass
        return None
    try:
        direct = HsfzClient(ip, timeout=args.timeout, pending_timeout=args.pending_timeout,
                            tester=int(args.tester_address, 16))
        direct.open()
    except Exception as exc:
        log("direct HU connection failed (%s); reconnecting gateway" % exc)
        try:
            direct.close()
        except Exception:
            pass
        try:
            gateway_client.reopen()
        except Exception:
            pass
        return None
    log("direct HU HSFZ listener ready after %.1fs (larger UDS blocks)" %
        (time.monotonic() - start))
    return direct


def finish_direct_transfer_after_reset(ip, args, log=say):
    """E-Sys finalization after RC_APM-flash reset: RC_SDB, 30 s, RC_AAM.

    Without these two post-reset routines the HU stays in the programming-mode
    F186 state instead of booting the application/temporary SSH window.
    """
    timeout = min(120.0, float(getattr(args, "window_timeout", 120.0)))
    time.sleep(5.0)
    if not wait_for_direct_hsfz(ip, timeout):
        raise ProtocolError("direct HU listener did not return after the flash reset")
    with HsfzClient(ip, timeout=args.timeout, pending_timeout=args.pending_timeout,
                    tester=int(args.tester_address, 16)) as direct:
        try:
            direct.request(HU, bytes.fromhex("22 25 04"))
        except Exception:
            pass
        r = direct.request(HU, bytes.fromhex("31 01 10 10 01"))
        log("post-reset SetDefaultBus (RC_SDB): %s" % r.hex(" "))
    log("waiting 30s before ActivateApplicationMode (RC_AAM)")
    time.sleep(30.0)
    with HsfzClient(ip, timeout=args.timeout, pending_timeout=args.pending_timeout,
                    tester=int(args.tester_address, 16)) as direct:
        try:
            direct.request(HU, bytes.fromhex("22 25 04"))
        except Exception:
            pass
        try:
            r = direct.request(HU, bytes.fromhex("31 01 10 0F"))
            log("post-reset RC_AAM: %s" % r.hex(" "))
        except (ProtocolError, TimeoutError, OSError) as exc:
            log("post-reset RC_AAM closed the link (%s); the HU should now boot" %
                type(exc).__name__)


def run_flash_with_direct_transfer(info, args, gateway_client, image, profile, known_good=True):
    """Flash via the selected mode: slow=gateway; fast=direct HU listener (experimental)."""
    if flash_mode_from_args(args) == "slow":
        say("Using SLOW gateway flash (legacy path, about 21 minutes)...")
        return run_flash(gateway_client, image, args, profile, known_good=known_good)
    ip = direct_transfer_ip(info)
    if ip is None:
        require_direct_transfer_ip(info)
    direct = activate_direct_hsfz(info, args, gateway_client)
    if direct is None:
        raise ProtocolError(
            "Could not activate the direct HU transfer. No EVFS erase or write was started. "
            "Check the HU address/DHCP and retry; power-cycle the HU if it was left in "
            "programming mode. Select Slow flash if you explicitly want the legacy gateway path.")
    try:
        result = run_flash(direct, image, args, profile, known_good=known_good, keepalive=True)
    finally:
        direct.close()
    finish_direct_transfer_after_reset(ip, args)
    return result


def direct_transfer_ip(info):
    """Return the HU IP needed for direct transfer, or None for missing/0.0.0.0."""
    ip = info.get("ip")
    if not isinstance(ip, str):
        return None
    ip = ip.strip()
    if not ip or ip == "0.0.0.0":
        return None
    return ip


def require_direct_transfer_ip(info):
    """Refuse a flash before any erase when the direct-required HU IP is absent."""
    ip = direct_transfer_ip(info)
    if ip is None:
        raise ProtocolError(
            "HU reports no IP address (DID 172A = 0.0.0.0). Direct-HU transfer is required, "
            "so no EVFS erase or write was started. Enable DHCP/ICS or a DHCP server on the "
            "ENET adapter, reconnect, confirm a nonzero HU IP, and retry. Alternatively "
            "select Slow flash (CLI: --flash-mode slow) for the legacy gateway path.")
    return ip


def flash_mode_from_args(args):
    """Return 'slow' (gateway) or 'fast' (direct); legacy fallback flag means slow."""
    if getattr(args, "allow_gateway_fallback", False):
        return "slow"
    mode = getattr(args, "flash_mode", None) or "fast"
    mode = str(mode).lower()
    if mode not in ("slow", "fast"):
        raise ProtocolError("flash mode must be 'slow' or 'fast' (got %r)" % mode)
    return mode


def wait_for_ssh_window(gateway, tester, timeout, label="SSH window"):
    """Poll HU IP via gateway, then TCP 22. Return the first SSH IP, or None."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        ip = None
        try:
            with HsfzClient(gateway, timeout=3.0, tester=tester) as c:
                r = c.request(HU, bytes.fromhex("22 F1 86"), bytes.fromhex("62 F1 86"))
                ipx = __import__("entrynav1_uds").parse_hu_ip(
                    c.request(HU, bytes.fromhex("22 17 2A"), bytes.fromhex("62 17 2A")))
            if ipx and ipx != "0.0.0.0":
                ip = ipx
                if ssh_port(ip):
                    say("%s at %s after %.1fs (F186=%s)" %
                        (label, ip, time.monotonic() - start, r.hex(" ")))
                    return ip
        except Exception:
            pass
        time.sleep(1.0)
    return None


def recovery_cleanup(gateway, local_ip, tester, wait_seconds=240.0):
    """Clear residual flash/CommunicationControl and energy/operating modes.

    This is a manual recovery command only.  The normal unlock/flash paths now
    restore flash modes before every reset and audit 100A/100E at the end of
    the pipeline.
    """
    deadline = time.monotonic() + wait_seconds
    last = "no answer"
    while time.monotonic() < deadline:
        try:
            with HsfzClient(gateway, local_ip, timeout=5.0, pending_timeout=30.0,
                            tester=tester) as client:
                restore_flash_mode(client, say)
                ensure_all_modes_normal(client, say)
                try:
                    client.request(HU, bytes.fromhex("10 01"), bytes.fromhex("50 01"))
                except Exception:
                    pass
            say("RECOVERY CLEANUP OK: flash preconditions cleared; 100A/100E normal")
            return True
        except Exception as exc:  # noqa: BLE001 - the unit may be rebooting
            last = "%s: %s" % (type(exc).__name__, exc)
            time.sleep(3.0)
    say("WARNING: recovery cleanup did not complete (%s)" % last)
    return False


def find_password(args):
    if getattr(args, "_password", None):
        return args._password
    password = None
    if getattr(args, "password_file", None):
        password = pathlib.Path(args.password_file).read_text(encoding="utf-8").splitlines()[0].strip()
    if not password:
        password = os.environ.get("ENTRYNAV1_SSH_PASSWORD")
    if not password:
        password = getpass.getpass("EntryNav1 root SSH password (not stored): ")
    if not password:
        raise RuntimeError("empty SSH password")
    return password


def resolve_hostkey(ip, args):
    if getattr(args, "hostkey", None):
        return args.hostkey
    keyscan = shutil.which("ssh-keyscan")
    keygen = shutil.which("ssh-keygen")
    if not keyscan or not keygen:
        raise RuntimeError("ssh-keyscan/ssh-keygen not found; install OpenSSH client or pass --hostkey")
    p = subprocess.run([keyscan, "-T", "5", "-t", "rsa", "-p", "22", ip],
                       capture_output=True, timeout=15)
    text = p.stdout
    if b"ssh-" not in text:
        raise RuntimeError("ssh-keyscan returned no host key for %s" % ip)
    with tempfile.NamedTemporaryFile("wb", suffix=".known_hosts", delete=False) as f:
        f.write(text)
        tmp = pathlib.Path(f.name)
    try:
        q = subprocess.run([keygen, "-lf", str(tmp), "-E", "sha256"], capture_output=True, timeout=15)
        m = re.search(rb"(SHA256:[A-Za-z0-9+/=]+)", q.stdout)
        if not m:
            raise RuntimeError("could not get SHA256 host-key fingerprint from ssh-keygen")
        return m.group(1).decode()
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def ssh_env(args, ip, password, hostkey):
    plink = find_first_executable(getattr(args, "plink", None),
                                   "plink.exe", "plink", r"C:\Program Files\PuTTY\plink.exe")
    pscp = find_first_executable(getattr(args, "pscp", None),
                                  "pscp.exe", "pscp", r"C:\Program Files\PuTTY\pscp.exe")
    if not plink or not pscp:
        raise RuntimeError("PuTTY plink.exe and pscp.exe are required (or pass --plink/--pscp)")
    return plink, pscp


def plink_run(plink, hostkey, password, ip, script_path, timeout):
    try:
        return subprocess.run([plink, "-batch", "-hostkey", hostkey, "-pw", password,
                               "root@" + ip, "-m", str(script_path)],
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return exc


def pscp_run(pscp, hostkey, password, args, timeout=90):
    try:
        return subprocess.run([pscp, "-batch", "-hostkey", hostkey, "-pw", password, "-P", "22"] + args,
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError("pscp timed out") from None


def root_window_actions(ip, args, password, profile):
    """Run on the just-booted patched EVFS: restore the original debug-manager page.

    The patched UBIFS data node has a length that does not match the on-disk
    index, so reading the full binary back over SSH causes a UBIFS I/O error.
    Instead, upload the trusted original 4 KiB page saved from the stock SWFL
    during the build and write only that page over page 2 of the file.
    """
    say("root window at %s - connecting via SSH" % ip)
    hostkey = resolve_hostkey(ip, args)
    plink, pscp = ssh_env(args, ip, password, hostkey)
    dm_path = "/bin/" + profile["debug_manager"]
    if not getattr(args, "work_dir", None):
        raise RuntimeError("work_dir is required to restore the original debug-manager page")
    page_path = debug_manager_page_path(args, profile)
    if not page_path.exists():
        raise RuntimeError("original debug-manager page is missing: %s (build the patch again)" %
                           page_path)
    page = page_path.read_bytes()
    page_in_block = DEBUG_MANAGER_OFFSET % 4096
    if (len(page) != 4096
            or page[page_in_block:page_in_block + 8] != ORIGINAL_DEBUG_STUB):
        raise RuntimeError("saved original debug-manager page is invalid: %s" % page_path)
    page_md5 = hashlib.md5(page).hexdigest()
    page_index = DEBUG_MANAGER_OFFSET // 4096

    # Capture /var before the root script writes switch 04 86. The stock car
    # has no root shell, so this first root window is the only safe read point.
    backup_dir = getattr(args, "switch_backup_dir", None)
    if not backup_dir:
        backup_dir = pathlib.Path(getattr(args, "work_dir", None) or "work") / "switch-backups"
    switch_ssh = remote.make_ssh(
        ip,
        password,
        hostkey=hostkey,
        plink=getattr(args, "plink", None),
        pscp=getattr(args, "pscp", None),
        log=say,
    )
    live_switch = capture_switch_state(switch_ssh)
    provided_path = getattr(args, "switch_backup", None)
    provided = load_switch_snapshot(provided_path) if provided_path else None
    if provided is None and live_switch.is_debug:
        # A rerun is now possible upstream even while SSH is open. Reuse the
        # original captured for this VIN instead of treating our own 04 86 as
        # the original; the helper refuses if multiple different values exist.
        try:
            automatic = find_rerun_snapshot(backup_dir, getattr(args, "vin", None))
        except SwitchBackupError as exc:
            raise RuntimeError(str(exc)) from exc
        if automatic is not None:
            provided_path = automatic
            provided = load_switch_snapshot(automatic)
            say("  reused VIN-matched original switch snapshot: %s" % automatic)
    snapshot, should_save = select_original_switch(
        live_switch, provided, vin=getattr(args, "vin", None)
    )
    if should_save:
        saved = save_switch_snapshot(backup_dir, snapshot).resolve()
        say("  original switch saved privately: %s" % saved)
        say("  resume after an interrupted switch write with --switch-backup %s" % saved)
    else:
        say("  using original switch snapshot: %s" % provided_path)

    with tempfile.TemporaryDirectory(prefix="entrynav1-root-") as td:
        td = pathlib.Path(td)
        say("  uploading original debug_manager page %d from stock SWFL..." % page_index)
        r = pscp_run(pscp, hostkey, password,
                     [str(page_path), "root@%s:/tmp/dm.page2" % ip])
        if r.returncode != 0:
            raise RuntimeError("pscp upload failed: %s" % r.stderr.decode("utf-8", "replace")[-500:])
        script = td / "root_actions.sh"
        script.write_text(
            "echo ENTRYNAV1_ROOT_ID=$(id -u)\n"
            "page=$(md5sum /tmp/dm.page2 | cut -d ' ' -f 1)\n"
            "echo ENTRYNAV1_PAGE_MD5=$page\n"
            "[ \"$page\" = \"%s\" ] || { echo ENTRYNAV1_ERROR_BAD_PAGE; exit 10; }\n"
            "mkdir -p /var/opt/firewall\n"
            "printf '\\004\\206' > %s\n"
            "chmod 644 %s\n"
            "echo ENTRYNAV1_SWITCH_SIZE=$(wc -c < %s)\n"
            "echo -n ENTRYNAV1_SWITCH_HEX=; hexdump -C -n 2 %s\n"
            "dd if=/tmp/dm.page2 of=%s bs=4096 seek=%d count=1 conv=notrunc 2>/dev/null\n"
            "sync\n"
            "new=$(md5sum %s | cut -d ' ' -f 1)\n"
            "echo ENTRYNAV1_DM_AFTER=$new\n"
            "[ \"$new\" = \"%s\" ] || { echo ENTRYNAV1_ERROR_RESTORE_MISMATCH; exit 12; }\n"
            "[ \"$(id -u)\" = 0 ] || exit 13\n"
            "echo ENTRYNAV1_ROOT_WINDOW_OK\n"
            % (page_md5, SWITCH_PATH, SWITCH_PATH,
               SWITCH_PATH, SWITCH_PATH, dm_path, page_index, dm_path,
               profile["original_debug_manager_md5"]),
            encoding="ascii")
        r = plink_run(plink, hostkey, password, ip, script, 60)
        if isinstance(r, subprocess.TimeoutExpired):
            raise RuntimeError("root action command timed out")
        out = r.stdout.decode("utf-8", "replace")
        err = r.stderr.decode("utf-8", "replace")
        say(out[-1800:])
        if "ENTRYNAV1_ROOT_WINDOW_OK" not in out:
            raise RuntimeError("root window actions did not report success: %s" % err[-500:])
        if "04 86" not in out:
            raise RuntimeError("switch content was not 04 86")
        say("switch + original debug-manager page installed; rebooting")
        try:
            subprocess.run([plink, "-batch", "-hostkey", hostkey, "-pw", password,
                            "root@" + ip, "sync; /sbin/reboot"],
                           capture_output=True, timeout=15)
        except Exception:
            pass
        return hostkey


def verify_after_reboot(ip, args, password, profile, hostkey=None):
    if not hostkey:
        hostkey = resolve_hostkey(ip, args)
    plink, _ = ssh_env(args, ip, password, hostkey)
    dm_path = "/bin/" + profile["debug_manager"]
    with tempfile.TemporaryDirectory(prefix="entrynav1-verify-") as td:
        path = pathlib.Path(td) / "verify.sh"
        path.write_text(
            "cat /proc/uptime\n"
            "md5sum %s\n"
            "hexdump -C -n 2 %s\n"
            "%s status\n"
            "/usr/bin/fis_client get_scan_status 2>/dev/null || true\n"
            % (dm_path, SWITCH_PATH, dm_path), encoding="ascii")
        try:
            r = subprocess.run([plink, "-batch", "-hostkey", hostkey, "-pw", password,
                                "root@" + ip, "-m", str(path)], capture_output=True, timeout=30)
        except Exception as exc:
            say("post-reboot verify exception: %s" % type(exc).__name__)
            return False
        out = r.stdout.decode("utf-8", "replace")
        say(out[-1200:])
        return profile["original_debug_manager_md5"] in out and "04 86" in out


def wait_normal_boot(gateway, tester, seconds):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        try:
            with HsfzClient(gateway, timeout=3.0, tester=tester) as c:
                r = c.request(HU, bytes.fromhex("22 F1 86"), bytes.fromhex("62 F1 86"))
                ip = __import__("entrynav1_uds").parse_hu_ip(
                    c.request(HU, bytes.fromhex("22 17 2A"), bytes.fromhex("62 17 2A")))
            if ip and ip != "0.0.0.0" and ssh_port(ip):
                say("normal boot complete: %s (F186=%s)" % (ip, r.hex(" ")))
                return ip
        except Exception:
            pass
        time.sleep(2.0)
    return None


def debug_manager_page_path(args, profile):
    return pathlib.Path(args.work_dir) / (
        "debug_manager_page2_%s.orig" % profile["original_debug_manager_md5"])


def build_or_load_patched(args):
    stock = pathlib.Path(args.stock_swfl).read_bytes()
    say("building patched EVFS from stock SWFL...")
    profile = profile_for_stock(stock)
    patched, original_page = build_patched_swfl(stock, return_original_page=True)
    say("  EVFS version: %s (%s)" % (profile["version"], profile["debug_manager"]))
    say("  stock SHA-256:   %s" % profile["stock_sha256"])
    say("  patched SHA-256: %s" % profile["patched_sha256"])
    out = pathlib.Path(args.work_dir) if getattr(args, "work_dir", None) else None
    if out:
        out.mkdir(parents=True, exist_ok=True)
        p = out / "swfl_00002465_patched.bin"
        p.write_bytes(patched)
        say("  wrote %s" % p)
        page = debug_manager_page_path(args, profile)
        page.write_bytes(original_page)
        say("  wrote %s" % page)
    return patched, profile


def cmd_build(args):
    stock = args.stock_swfl.read_bytes()
    profile = profile_for_stock(stock)
    patched = build_patched_swfl(stock)
    args.output.write_bytes(patched)
    say("version: %s (%s)" % (profile["version"], profile["debug_manager"]))
    say("wrote %s (%d bytes)" % (args.output, len(patched)))
    return 0


def cmd_preflight(args):
    gateway = resolve_gateway(args)
    args.gateway = gateway
    with HsfzClient(gateway, timeout=args.timeout, pending_timeout=args.pending_timeout,
                    tester=int(args.tester_address, 16)) as c:
        preflight_client(c, args)
    return 0


def connect_for(args):
    gw = resolve_gateway(args)
    return gw, HsfzClient(gw, timeout=args.timeout, pending_timeout=args.pending_timeout,
                          tester=int(args.tester_address, 16))


def confirm_continue_when_ssh_open(args, ip):
    """Notify that SSH is already open and ask whether to run the pipeline anyway."""
    say("NOTICE: SSH is already open at %s." % ip)
    if getattr(args, "force_reflash", False):
        say("Continuing anyway because --force-reflash was supplied.")
        return True
    prompt = (
        "SSH is already open at %s.\n\n"
        "Do you want to continue anyway?\n"
        "Continuing will erase and reflash the EVFS again and run the full pipeline." % ip)
    callback = getattr(args, "confirm_ssh_open", None)
    if callback is not None:
        proceed = bool(callback(prompt))
    elif getattr(args, "yes", False):
        say("Continuing anyway because --yes was supplied.")
        proceed = True
    else:
        try:
            answer = input("SSH is already open. Continue anyway? [y/N] ")
        except EOFError:
            answer = ""
        proceed = answer.strip().lower() in ("y", "yes")
    if proceed:
        say("Continuing anyway (confirmation received).")
    return proceed


def cmd_unlock(args):
    gateway, client = connect_for(args)
    args.gateway = gateway
    password = None
    coding_backup = None
    coding_backup_path = None
    initial_entries = []
    wants_coding_restore = bool(getattr(args, "restore_coding", False))
    args._coding_restore_status = None
    args._pipeline_status = "failed"
    args._pipeline_missing = []
    args._pipeline_extra = []
    args._pipeline_recommendations = []
    try:
        with client as c:
            info = preflight_client(c, args)
            initial_entries = list(info.get("entries", []))
            ip = info["ip"]
            if args.preflight:
                return 0
            if flash_mode_from_args(args) == "fast":
                require_direct_transfer_ip(info)
            if info["ssh_open"] and not confirm_continue_when_ssh_open(args, ip):
                args._pipeline_status = "ssh_open_declined"
                say("Aborted: no changes were made.")
                return 0
            args.f15a = resolve_f15a(getattr(args, "f15a", None), info)
            args.vin = info.get("vin")
            password = find_password(args)
            patched, profile = build_or_load_patched(args)
            if profile["version"] != info["evfs_version"]:
                raise EvfsPatchError(
                    "stock SWFL version %s does not match HU EVFS version %s"
                    % (profile["version"], info["evfs_version"])
                )
            validate_l3_key(args.l3_key)
            require_complete_coding_backup(args, info, profile)
            require_charger_voltage(c, args)
            say(IGNITION_CHARGER_REMINDER)
            if not args.yes:
                say("This will erase and reflash the EVFS of the connected HU, then create a temporary")
                say("root window. Type UNLOCK to continue (run with --yes for non-interactive).")
                if input("confirm> ").strip() != "UNLOCK":
                    say("aborted")
                    return 2
            backup_btld = (info.get("btld_numbers") or [BTLD_EXPECTED])[0]
            say("reading HU coding blocks 0x3000..0x3007 before flash...")
            coding_backup = capture_coding(c, args.l3_key, backup_btld, log=say)
            coding_backup_path = save_coding_backup(coding_backup, args.work_dir)
            say("coding backup saved: %s" % coding_backup_path)
            if not wants_coding_restore:
                say("coding restore option is off; the backup will not be written back")
            say("flashing patched EVFS over UDS...")
            run_flash_with_direct_transfer(info, args, c, patched, profile)
    except (ProtocolError, TimeoutError, OSError, EvfsPatchError, CodingError) as exc:
        say("STOP: %s" % exc)
        return 2
    except Exception as exc:
        say("STOP: %s: %s" % (type(exc).__name__, exc))
        return 2

    say("waiting for temporary SSH window after reset...")
    ip = wait_for_ssh_window(gateway, int(args.tester_address, 16), args.window_timeout)
    if not ip:
        say("ERROR: SSH window did not open. Do not keep retrying blindly; reflash stock EVFS")
        say("with the restore command or a full E-Sys HU update.")
        return 3
    hostkey = root_window_actions(ip, args, password, profile)
    say("waiting for stable debug boot...")
    time.sleep(args.post_reboot_delay)
    ip2 = wait_normal_boot(gateway, int(args.tester_address, 16), args.reboot_timeout)
    if not ip2:
        say("ERROR: SSH did not come back after reboot")
        return 4
    ok = verify_after_reboot(ip2, args, password, profile, hostkey)
    say("DEBUG STAGE: SSH %s at %s | state %s" % (
        "OK" if ok else "UNVERIFIED", ip2,
        "patched EVFS container + stock debug_manager + debug switch"))
    if not ok:
        return 5

    say("STAGE: restore stock SWFL_00002465 over UDS...")
    try:
        stock = pathlib.Path(args.stock_swfl).read_bytes()
        stock_info = dict(info)
        stock_info["ip"] = ip2
        with HsfzClient(gateway, timeout=args.timeout, pending_timeout=args.pending_timeout,
                        tester=int(args.tester_address, 16)) as cs:
            run_flash_with_direct_transfer(stock_info, args, cs, stock, profile,
                                           known_good=False)
        ip3 = wait_normal_boot(gateway, int(args.tester_address, 16), args.reboot_timeout)
        if not ip3:
            args._pipeline_status = "stock_restore_unverified"
            say("STOCK RESTORE UNVERIFIED: no normal boot after the stock SWFL flash")
            return 6
        if not verify_after_reboot(ip3, args, password, profile, hostkey):
            args._pipeline_status = "stock_restore_unverified"
            say("STOCK RESTORE UNVERIFIED: SSH/debug-manager verification failed")
            return 6
    except Exception as exc:
        args._pipeline_status = "stock_restore_failed"
        say("STOCK RESTORE FAILED: %s" % exc)
        return 6
    say("STOCK RESTORE OK: stock SWFL_00002465 is back; SSH OK at %s" % ip3)

    if wants_coding_restore and coding_backup is not None:
        say("STAGE: restoring HU coding from %s..." % coding_backup_path)
        args._coding_restore_status = "failed"
        try:
            with HsfzClient(gateway, timeout=args.timeout, pending_timeout=args.pending_timeout,
                            tester=int(args.tester_address, 16)) as c:
                restore_coding(c, args.l3_key, coding_backup["btld"], coding_backup, log=say,
                               reset=True)
            say("coding restore written and readback matched; waiting for reboot...")
            ip3 = wait_normal_boot(gateway, int(args.tester_address, 16), args.reboot_timeout)
            if not ip3:
                args._coding_restore_status = "unverified"
                say("CODING RESTORE UNVERIFIED: no normal boot after coding reset")
            elif not verify_after_reboot(ip3, args, password, profile, hostkey):
                args._coding_restore_status = "unverified"
                say("CODING RESTORE UNVERIFIED: SSH check failed after coding reset")
            else:
                args._coding_restore_status = "ok"
                say("CODING RESTORE OK: coding readback matched after reboot")
        except Exception as exc:
            args._coding_restore_status = "failed: %s" % exc
            say("CODING RESTORE FAILED: %s" % exc)
            say("Coding backup is at: %s — use E-Sys to code the HU." % coding_backup_path)
    elif wants_coding_restore:
        args._coding_restore_status = "failed: coding backup missing"
        say("CODING RESTORE FAILED: coding backup is missing")
    else:
        args._coding_restore_status = "skipped"
        say("CODING RESTORE SKIPPED: the option was not selected")

    # Final authoritative mode check: after any coding reset, so it describes the
    # state the user actually gets.  Preflight still does an earlier guard clear
    # before any flash.
    say("FINAL MODE CHECK (after coding restore): energy-saving 100A and operating mode 100E")
    try:
        with HsfzClient(gateway, timeout=args.timeout, pending_timeout=args.pending_timeout,
                        tester=int(args.tester_address, 16)) as cm:
            ensure_all_modes_normal(cm, log=say)
    except Exception as exc:
        args._pipeline_status = "final_modes_failed"
        say("FINAL MODE CHECK FAILED: %s" % exc)
        return 7
    say("FINAL MODE CHECK OK: normal")

    say("FINAL SVK CHECK: comparing final F101 with the initial snapshot...")
    try:
        with HsfzClient(gateway, timeout=args.timeout, pending_timeout=args.pending_timeout,
                        tester=int(args.tester_address, 16)) as cv:
            final_entries = list(read_svk(cv))
    except Exception as exc:
        args._pipeline_status = "final_svk_read_failed"
        say("FINAL SVK CHECK FAILED: could not read F101: %s" % exc)
        return 8
    before = Counter(tuple(e) for e in initial_entries)
    after = Counter(tuple(e) for e in final_entries)
    if before == after:
        if wants_coding_restore and args._coding_restore_status != "ok":
            args._pipeline_status = "coding_restore_failed"
            args._pipeline_recommendations = [
                "CAFD coding is recommended: the selected coding restore did not verify. "
                "Use E-Sys CAFD coding or restore the saved coding backup before driving."
            ]
            say("FINAL SVK matches the initial snapshot, but the selected coding restore did not verify: %s"
                % args._coding_restore_status)
            for recommendation in args._pipeline_recommendations:
                say("RECOMMENDED ACTION: %s" % recommendation)
            return 8
        args._pipeline_status = "ok"
        say("FINAL SVK CHECK OK: %d entries identical to the initial snapshot" % len(final_entries))
        return 0
    missing = list((before - after).elements())
    extra = list((after - before).elements())
    args._pipeline_missing = [format_entry(e) for e in missing]
    args._pipeline_extra = [format_entry(e) for e in extra]
    args._pipeline_recommendations = svk_missing_recommendations(missing, extra)
    args._pipeline_status = "incomplete_svk"
    say("FINAL SVK CHECK FAILED: initial=%d final=%d" %
        (len(initial_entries), len(final_entries)))
    for entry in missing:
        say("  MISSING %s" % format_entry(entry))
    for entry in extra:
        say("  EXTRA   %s" % format_entry(entry))
    for recommendation in args._pipeline_recommendations:
        say("RECOMMENDED ACTION: %s" % recommendation)
    return 8


def cmd_root_window(args):
    if not args.gateway:
        say("STOP: root-window needs --gateway for the post-reboot check")
        return 2
    gateway = resolve_gateway(args)
    args.gateway = gateway
    tester = int(args.tester_address, 16)
    password = find_password(args)
    profile = profile_for_stock(pathlib.Path(args.stock_swfl).read_bytes())
    ip = args.ssh_ip
    if not ip:
        say("waiting for SSH window...")
        ip = wait_for_ssh_window(gateway, tester, args.window_timeout)
    if not ip:
        say("no SSH window")
        return 2
    hostkey = root_window_actions(ip, args, password, profile)
    say("rebooting into stable debug mode...")
    time.sleep(args.post_reboot_delay)
    ip2 = wait_normal_boot(gateway, tester, args.reboot_timeout) if gateway else None
    if not ip2:
        say("reboot: SSH did not come back")
        return 4
    ok = verify_after_reboot(ip2, args, password, profile, hostkey)
    say("FINAL: SSH %s at %s" % ("OK" if ok else "UNVERIFIED", ip2))
    return 0 if ok else 5


def cmd_restore(args):
    validate_l3_key(args.l3_key)
    gateway, client = connect_for(args)
    args.gateway = gateway
    stock = pathlib.Path(args.stock_swfl).read_bytes()
    profile = profile_for_stock(stock)
    with client as c:
        info = preflight_client(c, args, require_supported=False)
        if info["evfs_version"] and info["evfs_version"] != profile["version"]:
            say("WARNING: HU reports EVFS %s but supplied stock SWFL is %s"
                % (info["evfs_version"], profile["version"]))
        if flash_mode_from_args(args) == "fast":
            require_direct_transfer_ip(info)
        require_charger_voltage(c, args)
        say(IGNITION_CHARGER_REMINDER)
        args.f15a = resolve_f15a(getattr(args, "f15a", None), info)
        args.vin = info.get("vin")
        if not args.yes and input("Type RESTORE to reflash the stock EVFS> ").strip() != "RESTORE":
            return 2
        run_flash_with_direct_transfer(info, args, c, stock, profile, known_good=False)
    say("stock EVFS written; unit should return to normal field mode after reboot")
    return 0


def cmd_cleanup(args):
    gateway = resolve_gateway(args)
    args.gateway = gateway
    ok = recovery_cleanup(
        gateway, getattr(args, "local_ip", None), int(args.tester_address, 16),
        args.cleanup_wait,
    )
    return 0 if ok else 6


def cmd_restore_switch(args):
    """Restore the pre-write /var switch value, usually as the final unwind step."""
    snapshot = load_switch_snapshot(args.switch_backup)
    password = find_password(args)
    hostkey = resolve_hostkey(args.ssh_ip, args)
    ssh = remote.make_ssh(
        args.ssh_ip,
        password,
        hostkey=hostkey,
        plink=getattr(args, "plink", None),
        pscp=getattr(args, "pscp", None),
        log=say,
    )
    current = capture_switch_state(ssh)
    original = snapshot.state
    say("switch snapshot: %s (captured %s)" % (args.switch_backup, snapshot.captured_at))
    say("current /var switch: %s" % describe_state(current))
    say("saved original:      %s" % describe_state(original))
    if not (current.same_as(original) or current.is_debug):
        raise SwitchStateError(
            "refusing to change an unexpected live switch value; expected the saved "
            "original or the debug value 04 86"
        )
    if current.same_as(original):
        say("switch already matches the saved original; nothing to write")
    else:
        if not getattr(args, "yes", False):
            say("This restores the original switch and normally disables debug SSH at the next boot.")
            if input("Type ORIGINAL to continue> ").strip() != "ORIGINAL":
                say("aborted")
                return 2
        restore_switch_state(ssh, snapshot, probe=current)
        say("switch restored; verified")
    if getattr(args, "reboot", False):
        say("rebooting to apply the restored switch")
        try:
            ssh.run("sync; /sbin/reboot", timeout=15.0)
        except Exception:
            pass
    else:
        say("reboot the head unit to apply the restored switch")
    return 0


def add_network_args(p):
    p.add_argument("--gateway", help="HSFZ gateway IPv4 (or direct HU IP); autodiscover if omitted")
    p.add_argument("--local-ip", help="bind local adapter IPv4 when discovering")
    p.add_argument("--tester-address", default="F4", help="HSFZ tester address (default F4)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--pending-timeout", type=float, default=60.0)


def add_ssh_args(p, need_flash=True):
    p.add_argument("--stock-swfl", type=pathlib.Path, required=need_flash,
                   help="stock swfl_00002465.bin.<version> from your PSdZData (%s)"
                        % ", ".join(EVFS_VERSIONS))
    p.add_argument("--l3-key", type=pathlib.Path, required=need_flash,
                   help="your own BTLD 00001ABA L3 key file (never included)")
    p.add_argument("--work-dir", type=pathlib.Path, default=pathlib.Path("work"))
    p.add_argument("--f15a", type=parse_f15a_arg, default=None,
                   help="optional 13-byte F15A fingerprint; omit or 'auto' to read this car's value from F101")
    p.add_argument("--restore-coding", action="store_true",
                   help="restore the always-saved coding backup after the stock "
                        "SWFL restore and verify the full SVK")
    p.add_argument("--force-reflash", action="store_true",
                   help="continue without the SSH-already-open confirmation prompt")
    p.add_argument("--flash-mode", choices=("slow", "fast"), default="fast",
                   help="slow = legacy gateway flash (~21 minutes); fast = direct HU listener "
                        "(experimental, requires a nonzero HU IP)")
    p.add_argument("--allow-gateway-fallback", action="store_true",
                   help="deprecated alias for --flash-mode slow")
    p.add_argument("--coding-backup", type=pathlib.Path,
                   help="verified complete NCD/CPS + /coding backup required before a "
                        "130_026_001 unlock (backup directory or its entrynav_original_*.json)")
    p.add_argument("--skip-coding-backup-check", action="store_true",
                   help="controlled bench/recovery only: bypass the complete coding backup gate")
    p.add_argument("--password-file", help="optional first line of a local file (not committed)")
    p.add_argument("--hostkey", help="optional pinned SSH SHA256 host-key fingerprint")
    p.add_argument("--plink", help="path to plink.exe")
    p.add_argument("--pscp", help="path to pscp.exe")
    p.add_argument("--window-timeout", type=float, default=300.0)
    p.add_argument("--reboot-timeout", type=float, default=300.0)
    p.add_argument("--post-reboot-delay", type=float, default=15.0)
    p.add_argument("--min-voltage", type=float, default=13.0,
                   help="minimum DME voltage before any flash (default 13.0)")
    p.add_argument("--skip-voltage-check", action="store_true",
                   help="bench supply only: skip the charger-voltage gate")
    p.add_argument("--switch-backup", type=pathlib.Path,
                   help="saved original-switch JSON to reuse after an interrupted run")
    p.add_argument("--switch-backup-dir", type=pathlib.Path,
                   default=pathlib.Path("backups") / "switch",
                   help="private directory for the first root window's switch snapshot")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="build the patched EVFS SWFL offline from stock")
    b.add_argument("stock_swfl", type=pathlib.Path)
    b.add_argument("output", nargs="?", type=pathlib.Path, default=pathlib.Path("swfl_00002465_patched.bin"))
    b.set_defaults(func=cmd_build)

    pf = sub.add_parser("preflight", help="check unit inventory, SSH state and energy-saving mode; clears a non-normal mode")
    add_network_args(pf); pf.set_defaults(func=cmd_preflight)

    u = sub.add_parser("unlock", help="full automated SSH unlock")
    add_network_args(u); add_ssh_args(u)
    u.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    u.add_argument("--preflight", action="store_true", help="stop after preflight (also clears non-normal energy-saving mode)")
    u.set_defaults(func=cmd_unlock)

    rw = sub.add_parser("root-window", help="resume at the existing root SSH window")
    add_network_args(rw); add_ssh_args(rw); rw.add_argument("--ssh-ip")
    rw.set_defaults(func=cmd_root_window)

    r = sub.add_parser("restore", help="reflash the stock EVFS over UDS")
    add_network_args(r); add_ssh_args(r)
    r.add_argument("--yes", action="store_true")
    r.set_defaults(func=cmd_restore)

    cl = sub.add_parser("cleanup",
                        help="recovery: clear residual flash preconditions and 100A/100E modes")
    add_network_args(cl)
    cl.add_argument("--cleanup-wait", type=float, default=240.0)
    cl.set_defaults(func=cmd_cleanup)

    rs = sub.add_parser("restore-switch",
                        help="restore the original /var switch captured before finalization")
    rs.add_argument("--ssh-ip", required=True, help="current root SSH IP of the head unit")
    rs.add_argument("--switch-backup", type=pathlib.Path, required=True,
                    help="JSON snapshot saved by the first root window")
    rs.add_argument("--password-file", help="optional first line of a local root-password file")
    rs.add_argument("--hostkey", help="optional pinned SSH SHA256 host-key fingerprint")
    rs.add_argument("--plink", help="path to PuTTY plink")
    rs.add_argument("--pscp", help="path to PuTTY pscp")
    rs.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    rs.add_argument("--reboot", action="store_true",
                    help="reboot after restoring (will normally end root SSH)")
    rs.set_defaults(func=cmd_restore_switch)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (ProtocolError, TimeoutError, OSError) as exc:
        say("STOP: %s" % exc)
        return 2
    except Exception as exc:
        say("STOP: %s: %s" % (type(exc).__name__, exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
