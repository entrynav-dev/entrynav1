#!/usr/bin/env python3
"""Complete NCD/CPS + /coding backup/restore for EntryNav1 130.026.001.

The EVFS bootstrap flash overwrites the vehicle SVK and the /coding files.
Run ``backup`` on the stock car (ENET only, no SSH needed) before flashing,
and ``restore`` after flash + finalize + root SSH are in place.

Backup creates a private directory with:
  - entrynav_original_*.json   NCD groups 3000..3007, CPS 37FE, VIN
  - coding/                    HMI, ExBox, Audio_System, Telefon_Telematik_Online,
                               System_Adjustment, APIX_CID reconstructed from groups
  - F101.raw/.hex, F101-svk.txt, metadata.json, SHA256SUMS.txt

Restore validates the backup signature, writes NCD/CPS, waits for the reset,
uploads /coding, reboots and verifies F101 CAFD, NCD signature, /coding bytes and
HMI.service.  An opt-in ``--restore-switch`` snapshot can then restore the
original /var switch and reboot; it runs only after every coding check passes
and after an explicit final confirmation.

Storage of keys:
  - coding_keys.json (L3 + NCD) is loaded via F31_CODING_KEYS or from
    coding_keys.json next to entrynav1_ncd_coding.py.
  - The EVFS flash L3 key is l3keys/l3_00001ABA.py; this script only needs
    the coding keys.

The restore half uses the shared SSH module; it never contains a root
credential. Supply ENTRYNAV_ROOT_PASSWORD, --password-file, or answer the
interactive prompt. Adapted from the second developer's 130.026.001 tooling
with permission; see README credits.

This is the complete, key-validated coding path.  SSH Exploiter's optional
``--restore-coding`` flow uses the separate upstream ``entrynav1_coding.py``
raw-block helper; it does not replace this backup.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

import entrynav1_ncd_coding as coding
import entrynav1_remote as remote
import entrynav1_switch as switch
import entrynav1_uds as t

EXPECTED_BTLD = "BTLD_00001ABA_130_026_001"
EXPECTED_CAFD = "CAFD_00000DED_003_015_041"
EXPECTED_SWFL_2465 = "SWFL_00002465_130_026_001"
CODING_FILES: dict[int, str] = {
    0x3000: "HMI",
    0x3001: "ExBox",
    0x3002: "Audio_System",
    0x3003: "Telefon_Telematik_Online",
    0x3004: "System_Adjustment",
    0x3005: "APIX_CID",
}
F101_LABEL = "F101 (0x22 F1 01)"


def log(message: str) -> None:
    print("[%s] %s" % (time.strftime("%H:%M:%S"), message), flush=True)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def coding_file_bytes(groups: dict[int, bytes]) -> dict[str, bytes]:
    return {name: groups[did] for did, name in CODING_FILES.items()}


def read_f101(gateway: str, local_ip: str) -> tuple[bytes, list[Any], bytes | None, str | None]:
    with t.HsfzClient(gateway, local_ip, timeout=8.0) as client:
        raw = client.request(t.HU, bytes.fromhex("22 F1 01"), bytes.fromhex("62 F1 01"))
        ip: str | None = None
        try:
            ip = t.parse_hu_ip(client.request(t.HU, bytes.fromhex("22 17 2A"), bytes.fromhex("62 17 2A")))
        except Exception:
            ip = None
    return raw, t.parse_svk(raw), t.parse_svk_fingerprint(raw), ip


def read_target_vin(gateway: str, local_ip: str, timeout: float = 8.0) -> str:
    client = coding._GatewayClient(gateway, local_ip=local_ip, timeout=timeout)
    client.connect()
    try:
        return client.read_vin()
    finally:
        client.close()


def read_coding(gateway: str, local_ip: str, timeout: float = 8.0) -> tuple[dict[int, bytes], bytes]:
    l3_key, _ncd_key = coding._load_keys_checked()
    client = coding._GatewayClient(gateway, local_ip=local_ip, timeout=timeout)
    client.connect()
    try:
        client.start_session(0x03)
        coding._enter_coding_session(client, log)
        seed = client.request_seed(0x01, coding.TESTER_ID)
        client.send_key(0x01, coding.sign_l3(seed, l3_key, coding.TESTER_ID))
        return coding._read_coding_state(client)
    finally:
        client.close()


def ncd_status(groups: dict[int, bytes]) -> tuple[bool, int]:
    _l3_key, ncd_key = coding._load_keys_checked()
    content = b"".join(groups[did] for did in coding.CONTENT_DIDS)
    ok = coding.verify_wire(groups[coding.SIG_DID], coding.ncd_digest(content), ncd_key)
    hutr = groups[coding.HUTR_DID][coding.HUTR_OFFSET]
    return ok, hutr


def load_final_switch_snapshot(path: str | Path) -> switch.SwitchSnapshot:
    """Load an original-switch snapshot suitable for automatic finalization."""
    snapshot = switch.load_snapshot(path)
    if snapshot.state.is_debug:
        raise switch.SwitchBackupError(
            "the supplied switch snapshot records debug 04 86 as the original; refusing"
        )
    if not snapshot.vin_sha256:
        raise switch.SwitchBackupError(
            "the supplied switch snapshot is not VIN-bound; refusing automatic finalization"
        )
    return snapshot


def verify_final_switch_snapshot(
    snapshot: switch.SwitchSnapshot, target_vin: str | None
) -> None:
    if not target_vin:
        raise switch.SwitchBackupError(
            "target VIN is not readable; cannot verify the switch snapshot; "
            "run entrynav1_ssh_unlock.py restore-switch manually"
        )
    if snapshot.vin_sha256 != switch.vin_digest(target_vin):
        raise switch.SwitchBackupError(
            "switch snapshot belongs to a different VIN; refusing finalization"
        )


def finalize_original_switch(
    ssh: Any, snapshot: switch.SwitchSnapshot, *, assume_yes: bool = False
) -> int:
    """Restore the original switch and reboot after a confirmed HMI check.

    This is deliberately the last action of a successful restore.  Without
    ``assume_yes`` it requires an interactive ORIGINAL confirmation so debug
    SSH is not closed before the operator has checked the restored menu.
    """
    if not assume_yes:
        if not sys.stdin.isatty():
            log("SWITCH FINALIZATION NOT PERFORMED: an interactive confirmation is required; "
                "debug SSH is still enabled.")
            log("The coding restore is complete. Check the display, then run "
                "entrynav1_ssh_unlock.py restore-switch, or rerun with --yes after checking it.")
            return 2
        log("Check the iDrive display now: the full menu must be restored. "
            "Finish any fallback E-Sys work before continuing.")
        try:
            answer = input(
                "Type ORIGINAL to restore the original /var switch and reboot> "
            )
        except EOFError:
            answer = ""
        if answer.strip() != "ORIGINAL":
            log("SWITCH FINALIZATION CANCELLED: the debug switch is still in place. "
                "The coding restore is complete.")
            return 2

    try:
        current = switch.capture_state(ssh)
        after = switch.restore_state(ssh, snapshot, probe=current)
    except Exception as exc:  # noqa: BLE001 - CLI boundary for a safety action
        log("SWITCH FINALIZATION FAILED: %s" % exc)
        log("The debug switch may still be in place; do not assume SSH is closed.")
        return 1
    log("original /var switch restored and verified: %s" % switch.describe_state(after))
    log("rebooting head unit to apply the restored switch")
    try:
        remote.run(ssh, "sync; reboot", timeout=15.0)
    except Exception as exc:  # noqa: BLE001 - the reboot normally drops the SSH session
        log("reboot request could not be confirmed (%s: %s)" % (type(exc).__name__, exc))
    log("SWITCH FINALIZATION COMPLETE: original switch restored and reboot requested.")
    log("Debug SSH should close at this reboot; confirm TCP 22 is closed. "
        "An E-Sys or full flash would not have undone the debug switch.")
    return 0


def check_f101(entries: list[Any], fingerprint: bytes | None, allow_modified: bool) -> tuple[list[str], list[str]]:
    names = [t.format_entry(entry) for entry in entries]
    fatal: list[str] = []
    modified: list[str] = []
    if EXPECTED_BTLD not in names:
        fatal.append("BTLD %s not found" % EXPECTED_BTLD)
    if not fingerprint or len(fingerprint) != 13:
        fatal.append("F15A long fingerprint missing or not 13 bytes")
    if EXPECTED_CAFD not in names:
        modified.append("CAFD %s missing" % EXPECTED_CAFD)
    if EXPECTED_SWFL_2465 not in names:
        if any(name.startswith("TYPE_46_") for name in names):
            modified.append("SWFL_00002465 is replaced by a TYPE_46 placeholder")
        else:
            modified.append("SWFL_00002465_130_026_001 missing")
    if not 20 <= len(entries) <= 40:
        modified.append("unexpected SVK entry count %d" % len(entries))
    for item in modified:
        log("F101 check: %s" % item)
    if modified and not allow_modified:
        log("Refusing to treat this F101 as a stock reference. Restore the original")
        log("coding/SVK first, or pass --allow-modified-f101 for a diagnostic backup only.")
    return names, fatal + ([] if allow_modified else modified)


def cmd_backup(args: argparse.Namespace) -> int:
    status = coding.key_status()
    if not status.get("available"):
        log("Coding keys unavailable: %s" % status.get("error"))
        log("Set F31_CODING_KEYS or place coding_keys.json next to entrynav1_ncd_coding.py.")
        return 2
    log("reading F101 from gateway %s" % args.gateway)
    raw, entries, fingerprint, hu_ip = read_f101(args.gateway, args.local_ip)
    names, problems = check_f101(entries, fingerprint, args.allow_modified_f101)
    log("SVK entries: %d" % len(names))
    if not names:
        log("empty SVK response; aborting")
        return 1
    for name in names:
        log("  " + name)
    if fingerprint:
        log("F15A long fingerprint: %s" % fingerprint.hex(" "))
    if problems:
        for problem in problems:
            log("PREFLIGHT FAILED: %s" % problem)
        return 3
    if args.allow_modified_f101:
        log("WARNING: --allow-modified-f101 set; this backup is diagnostic only")

    vin = read_target_vin(args.gateway, args.local_ip, timeout=args.timeout)
    log("VIN: %s" % (vin or "(not readable)"))
    log("reading NCD groups 3000..3007 and CPS 37FE")
    groups, cps = read_coding(args.gateway, args.local_ip, timeout=args.timeout)
    sig_ok, hutr = ncd_status(groups)
    log("NCD signature valid: %s; HUTR: 0x%02X" % (sig_ok, hutr))
    if not sig_ok:
        log("Existing NCD signature is invalid; refusing to save a restore backup.")
        log("Restore the original coding with E-Sys first, then run this backup again.")
        return 4
    if hutr != 0:
        log("WARNING: HUTR is 0x%02X, not 0x00 (original stable coding has HUTR 00)." % hutr)

    base = Path(args.backup_dir).expanduser()
    base.mkdir(parents=True, exist_ok=True)
    stem = "%s-%s" % (vin or "unknown", time.strftime("%Y%m%d-%H%M%S"))
    backup_dir = base / stem
    suffix = 0
    while backup_dir.exists():
        suffix += 1
        backup_dir = base / ("%s-%d" % (stem, suffix))
    backup_dir.mkdir(mode=0o700, parents=True)

    backup_path = coding._save_backup(backup_dir, args.gateway, vin, groups, cps, True)
    files = coding_file_bytes(groups)
    coding_dir = backup_dir / "coding"
    coding_dir.mkdir(mode=0o700)
    for name, data in files.items():
        target = coding_dir / name
        target.write_bytes(data)
        target.chmod(0o600)
    (backup_dir / "F101.raw").write_bytes(raw)
    (backup_dir / "F101.hex").write_text(raw.hex(" ") + "\n", encoding="ascii")
    (backup_dir / "F101-svk.txt").write_text("\n".join(names) + "\n", encoding="ascii")
    (backup_dir / "F101-svk.txt").chmod(0o600)
    metadata: dict[str, Any] = {
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "gateway": args.gateway,
        "hu_ip": hu_ip,
        "vin": vin,
        "svk_count": len(names),
        "svk": names,
        "f15a_fingerprint": fingerprint.hex(" ") if fingerprint else "",
        "f101_sha256": sha256(raw),
        "ncd_signature_valid": sig_ok,
        "hutr": hutr,
        "backup_json": backup_path.name,
        "coding_sha256": {name: sha256(data) for name, data in files.items()},
        "allow_modified_f101": bool(args.allow_modified_f101),
    }
    (backup_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    manifest = []
    for path in sorted(backup_dir.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            manifest.append("%s  %s" % (sha256(path.read_bytes()), path.relative_to(backup_dir).as_posix()))
    (backup_dir / "SHA256SUMS.txt").write_text("\n".join(manifest) + "\n", encoding="ascii")
    for path in backup_dir.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    backup_dir.chmod(0o700)

    # Let programmatic callers (SSH Exploiter) discover the directory that was
    # just created without parsing human-readable log output.
    args._backup_dir = str(backup_dir)
    log("BACKUP OK: %s" % backup_dir)
    log("  NCD/CPS JSON: %s" % backup_path.name)
    log("  /coding files: %s" % ", ".join(files))
    log("  NCD signature: valid; HUTR 00" if hutr == 0 else "  NCD signature: valid; HUTR 0x%02X" % hutr)
    log("Keep this directory private: it contains vehicle coding and a CPS.")
    return 0


def wait_for_reboot_and_ssh(gateway: str, local_ip: str, wait_seconds: float) -> str:
    log("waiting for reset/reboot")
    time.sleep(5.0)
    return remote.wait_for_ssh(gateway, local_ip, timeout=wait_seconds, log=log)


def retry_read(description: str, func: Callable[[], Any], attempts: int = 10, delay: float = 5.0) -> Any:
    last: Exception | None = None
    for index in range(attempts):
        try:
            return func()
        except Exception as exc:  # noqa: BLE001 - polling a booting ECU
            last = exc
            if index + 1 < attempts:
                log("%s not ready yet (%s); retrying" % (description, type(exc).__name__))
                time.sleep(delay)
    raise RuntimeError("%s failed after %d attempts: %s" % (description, attempts, last))


def cmd_restore(args: argparse.Namespace) -> int:
    status = coding.key_status()
    if not status.get("available"):
        log("Coding keys unavailable: %s" % status.get("error"))
        return 2
    _l3_key, ncd_key = coding._load_keys_checked()
    final_switch = None
    if getattr(args, "restore_switch", None):
        try:
            final_switch = load_final_switch_snapshot(args.restore_switch)
        except Exception as exc:  # noqa: BLE001 - validate before any vehicle write
            log("switch snapshot cannot be used: %s" % exc)
            return 2
    backup_path = Path(args.backup).expanduser()
    if backup_path.is_dir():
        candidates = sorted(backup_path.glob("entrynav_original_*.json"))
        if len(candidates) != 1:
            log("Backup directory must contain exactly one entrynav_original_*.json: %s" % backup_path)
            return 2
        backup_path = candidates[0]
    groups, cps, vin = coding._load_backup(backup_path, ncd_key)
    sig_ok, hutr = ncd_status(groups)
    files = coding_file_bytes(groups)
    log("backup: %s" % backup_path)
    log("VIN in backup: %s; NCD signature: %s; HUTR: 0x%02X" % (vin or "(empty)", sig_ok, hutr))
    if not sig_ok:
        log("backup signature verification failed")
        return 1
    if args.dry_run:
        target = read_target_vin(args.gateway, args.local_ip, timeout=args.timeout)
        log("dry-run target VIN: %s" % (target or "(not readable)"))
        if vin and target and vin != target and not args.allow_vin_mismatch:
            log("VIN mismatch: backup %s != target %s; refuse (override with --allow-vin-mismatch)" % (vin, target))
            return 5
        if final_switch is not None:
            try:
                verify_final_switch_snapshot(final_switch, target)
            except Exception as exc:  # noqa: BLE001 - validate before any vehicle write
                log("switch snapshot cannot be used: %s" % exc)
                return 2
            log("switch finalization: VIN-bound snapshot validated; it would run only after "
                "the HMI check and the final ORIGINAL confirmation")
        log("DRY RUN OK: backup, keys and target reachable; nothing written")
        return 0

    target = read_target_vin(args.gateway, args.local_ip, timeout=args.timeout)
    log("target VIN: %s" % (target or "(not readable)"))
    if vin and target and vin != target and not args.allow_vin_mismatch:
        log("VIN mismatch: backup %s != target %s; refusing to write another car's coding." % (vin, target))
        log("Override only for a deliberate bench transfer with --allow-vin-mismatch.")
        return 5
    if not target:
        log("WARNING: target VIN not readable; continuing with signature-valid backup")
    if final_switch is not None:
        try:
            verify_final_switch_snapshot(final_switch, target)
        except Exception as exc:  # noqa: BLE001 - validate before any vehicle write
            log("switch snapshot cannot be used: %s" % exc)
            return 2

    # Acquire the SSH credential before the first vehicle write so a
    # non-interactive run cannot stop halfway through the coding sequence.
    password = remote.root_password(getattr(args, "password_file", None))

    log("writing NCD/CPS from backup (includes readback before CPS commit)")
    try:
        result = coding.restore_backup(
            backup_path,
            args.gateway,
            args.local_ip,
            timeout=args.timeout,
            progress=log,
            verify_readback=True,
        )
    except coding.CodingError as exc:
        log("NCD/CPS restore failed: %s" % exc)
        return 1
    log("NCD/CPS restore returned: %s" % result.get("message", "done"))

    ip = wait_for_reboot_and_ssh(args.gateway, args.local_ip, args.wait)
    log("HU IP after NCD/CPS reset: %s" % ip)
    ssh = remote.make_ssh(
        ip,
        password,
        hostkey=getattr(args, "hostkey", None),
        plink=getattr(args, "plink", None),
        pscp=getattr(args, "pscp", None),
        log=log,
    )

    stamp = time.strftime("%Y%m%d-%H%M%S")
    pre_restore_dir = "/var/backup-coding-%s-pre-restore" % stamp
    file_list = " ".join(files)
    code, out, err = remote.run(
        ssh,
        "mkdir -p %s; for f in %s; do [ -f /coding/$f ] && cp -a /coding/$f %s/; done; sync"
        % (pre_restore_dir, file_list, pre_restore_dir),
        timeout=30.0,
    )
    if code != 0:
        log("WARNING: could not save current /coding to %s (%s)" % (pre_restore_dir, err.strip()[:200]))
    else:
        log("saved pre-restore /coding to %s" % pre_restore_dir)

    for name, data in files.items():
        remote.upload(ssh, "/coding/" + name, data, mode=0o644)
    chown = (
        "chown coding:coding "
        + " ".join("/coding/" + name for name in files)
        + " && chmod 0644 "
        + " ".join("/coding/" + name for name in files)
        + " && sync"
    )
    code, out, err = remote.run(ssh, chown, timeout=30.0)
    if code != 0:
        log("uploading /coding failed: %s" % (err.strip() or out.strip())[:300])
        return 1
    log("uploaded /coding files: %s" % ", ".join(files))

    log("rebooting head unit to activate restored coding")
    try:
        remote.run(ssh, "sync; reboot", timeout=15.0)
    except Exception:
        pass
    ip2 = wait_for_reboot_and_ssh(args.gateway, args.local_ip, args.wait)
    log("HU IP after final reboot: %s" % ip2)
    ssh2 = remote.make_ssh(
        ip2,
        password,
        hostkey=ssh.hostkey,
        plink=getattr(args, "plink", None),
        pscp=getattr(args, "pscp", None),
        log=log,
    )

    raw, entries, _fingerprint, _hu_ip = retry_read("F101 verification", lambda: read_f101(args.gateway, args.local_ip))
    names = [t.format_entry(entry) for entry in entries]
    cafd_ok = EXPECTED_CAFD in names
    swfl_ok = EXPECTED_SWFL_2465 in names
    log("F101: %d entries; CAFD present: %s; SWFL_00002465 exact: %s" % (len(names), cafd_ok, swfl_ok))

    groups2, cps2 = retry_read("NCD verification", lambda: read_coding(args.gateway, args.local_ip, timeout=args.timeout))
    sig2, hutr2 = ncd_status(groups2)
    groups_match = groups2 == groups
    cps_match = cps2 == cps
    log("NCD signature valid: %s; HUTR: 0x%02X; groups match backup: %s; CPS match: %s" % (sig2, hutr2, groups_match, cps_match))

    files_ok = True
    for name in files:
        remote_path = "/coding/" + name
        try:
            downloaded = remote.download(ssh2, remote_path)
        except Exception as exc:  # noqa: BLE001
            log("/coding/%s cannot be read: %s" % (name, exc))
            files_ok = False
            continue
        if downloaded != files[name]:
            log("/coding/%s differs from backup" % name)
            files_ok = False
    log("/coding files byte-identical to backup: %s" % files_ok)

    hmi = ""
    for _ in range(20):
        code, out, err = remote.run(ssh2, "systemctl is-active HMI.service", timeout=12.0)
        hmi = out.strip()
        if hmi == "active":
            break
        time.sleep(3.0)
    log("HMI.service: %s" % (hmi or "(unknown)"))

    ok = cafd_ok and sig2 and groups_match and cps_match and files_ok and hmi == "active"
    if ok:
        log("RESTORE OK: CAFD, NCD/CPS and /coding verified; HMI active")
        log("Check the display for the full iDrive menu (Telefon, Navigation, Kontakte, ConnectedDrive).")
        if final_switch is None:
            log("FINAL STEP: after the HMI check and any fallback E-Sys work, restore the "
                "original /var switch:")
            log("  entrynav1_ssh_unlock.py restore-switch --ssh-ip <HU-IP> "
                "--switch-backup <snapshot> --reboot")
            log("This restore command can perform that opt-in final step with "
                "--restore-switch <snapshot>.")
            log("An E-Sys/full flash does not undo the debug switch or restore the "
                "original SSH/firewall state.")
            return 0
        log("All coding checks passed; switch finalization is now awaiting the final confirmation.")
        return finalize_original_switch(
            ssh2, final_switch, assume_yes=bool(getattr(args, "yes", False))
        )
    log("RESTORE INCOMPLETE: inspect the checks above; do not flash again.")
    return 1


def add_connection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--gateway", default=os.environ.get("ENET_GATEWAY"),
                        help="HSFZ gateway IPv4; autodiscover if omitted")
    parser.add_argument("--local-ip", default=os.environ.get("ENET_LOCAL"))
    parser.add_argument("--timeout", type=float, default=8.0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Back up/restore vehicle coding for EntryNav1 130.026.001")
    sub = parser.add_subparsers(dest="command", required=True)

    backup = sub.add_parser("backup", help="read and save NCD/CPS + /coding from the stock car")
    add_connection_args(backup)
    backup.add_argument("--backup-dir", default="backups", help="parent directory for the private backup")
    backup.add_argument("--allow-modified-f101", action="store_true",
                        help="diagnostic backup even if CAFD/SWFL 2465 is not the stock state")
    backup.set_defaults(func=cmd_backup)

    restore = sub.add_parser("restore", help="write NCD/CPS and /coding back after the flash")
    add_connection_args(restore)
    restore.add_argument("--backup", required=True, help="backup JSON or its directory")
    restore.add_argument("--wait", type=float, default=300.0, help="seconds to wait for SSH after each reset")
    restore.add_argument("--dry-run", action="store_true", help="validate backup/keys/target VIN without writes")
    restore.add_argument("--allow-vin-mismatch", action="store_true",
                         help="allow a deliberate bench transfer of another car's backup")
    restore.add_argument("--restore-switch", metavar="SNAPSHOT",
                         help="opt-in final step: after all checks pass and the HMI menu is "
                              "confirmed, restore this VIN-bound original /var switch snapshot "
                              "and reboot (normally disables debug SSH)")
    restore.add_argument("--yes", action="store_true",
                         help="with --restore-switch: skip the final ORIGINAL confirmation; "
                              "you must still check the HMI display first")
    restore.add_argument("--password-file", help="file whose first line is the root password")
    restore.add_argument("--hostkey", help="optional pinned SSH SHA256 host-key fingerprint")
    restore.add_argument("--plink", help="path to PuTTY plink")
    restore.add_argument("--pscp", help="path to PuTTY pscp")
    restore.set_defaults(func=cmd_restore)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.local_ip:
        parser.error("--local-ip (or ENET_LOCAL) is required")
    if not args.gateway:
        found = t.discover_gateways(args.local_ip)
        if len(found) != 1:
            parser.error("expected exactly one HSFZ gateway, found %d; pass --gateway" % len(found))
        args.gateway = found[0][0]
        log("gateway: %s" % args.gateway)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        log("interrupted")
        return 130
    except (coding.CodingError, SystemExit) as exc:
        log("ERROR: %s" % exc)
        return 1
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        log("ERROR: %s: %s" % (type(exc).__name__, exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
