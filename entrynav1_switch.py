#!/usr/bin/env python3
"""Save and restore the original EntryNav1 ``/var`` debug switch.

The EVFS bootstrap flow writes ``/var/opt/firewall/switch = 04 86`` to keep
debug SSH available after the stock debug manager is restored.  The unmodified
car has no root shell, so that file can only be read in the first root window,
*before* the finalize step writes it.  This module records either the exact
bytes and mode or an explicit "absent" marker, and can restore that state later.

Snapshots are private vehicle state.  They are never written into the source
tree by default and never overwrite an existing snapshot.
"""
from __future__ import annotations

import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
import re
import shlex

SWITCH_PATH = "/var/opt/firewall/switch"
SWITCH_DEBUG = b"\x04\x86"
SWITCH_FIELD = b"\x02\x1d"
MAX_SWITCH_SIZE = 4096
BACKUP_FORMAT = "entrynav-switch-backup-v1"
PROBE_STATE = "ENTRYNAV1_SWITCH_STATE"
PROBE_SIZE = "ENTRYNAV1_SWITCH_SIZE"
PROBE_MODE = "ENTRYNAV1_SWITCH_MODE"
STATE_PRESENT = "present"
STATE_ABSENT = "absent"


class SwitchBackupError(RuntimeError):
    """A switch snapshot is missing, invalid, or unsafe to use."""


class SwitchStateError(SwitchBackupError):
    """The live switch is not in a state this tool is allowed to change."""


@dataclasses.dataclass(frozen=True)
class SwitchState:
    """The live or saved state of the switch file."""

    present: bool
    data: bytes = b""
    mode: int | None = None

    def __post_init__(self):
        if not isinstance(self.data, bytes):
            raise SwitchBackupError("switch data must be bytes")
        if len(self.data) > MAX_SWITCH_SIZE:
            raise SwitchBackupError("switch data is larger than %d bytes" % MAX_SWITCH_SIZE)
        if not self.present and self.data:
            raise SwitchBackupError("an absent switch cannot also have data")
        if self.mode is not None and not (0 <= self.mode <= 0o7777):
            raise SwitchBackupError("invalid switch mode")

    @property
    def is_debug(self):
        return self.present and self.data == SWITCH_DEBUG

    def same_as(self, other):
        """Compare presence, exact bytes and, when available, the file mode."""
        if self.present != other.present or self.data != other.data:
            return False
        if self.mode is not None and other.mode is not None and self.mode != other.mode:
            return False
        return True


@dataclasses.dataclass(frozen=True)
class SwitchSnapshot:
    """A saved pre-write switch state."""

    state: SwitchState
    captured_at: str
    source_path: str = SWITCH_PATH
    vin_sha256: str | None = None

    @property
    def present(self):
        return self.state.present

    @property
    def data(self):
        return self.state.data


def _iso_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def vin_digest(vin):
    if not vin:
        return None
    return hashlib.sha256(str(vin).encode("utf-8")).hexdigest()


def _quote(path):
    return shlex.quote(str(path))


def probe_command(path=SWITCH_PATH):
    """Return a read-only shell command that classifies the switch file safely."""
    q = _quote(path)
    return (
        "if [ -e %(q)s ] || [ -L %(q)s ]; then\n"
        "  if [ ! -f %(q)s ] || [ -L %(q)s ]; then\n"
        "    echo %(state)s=not-regular\n"
        "    exit 21\n"
        "  fi\n"
        "  echo %(state)s=%(present)s\n"
        "  size=$(wc -c < %(q)s) || exit 22\n"
        "  echo %(size)s=$size\n"
        "  mode=$(stat -c %%a %(q)s 2>/dev/null || true)\n"
        "  echo %(mode)s=$mode\n"
        "else\n"
        "  echo %(state)s=%(absent)s\n"
        "fi\n"
        % {
            "q": q,
            "state": PROBE_STATE,
            "size": PROBE_SIZE,
            "mode": PROBE_MODE,
            "present": STATE_PRESENT,
            "absent": STATE_ABSENT,
        }
    )


def parse_probe(stdout):
    """Parse marker output from :func:`probe_command` into size/mode metadata."""
    lines = str(stdout or "").splitlines()
    state = None
    size = None
    mode = None
    for raw in lines:
        line = raw.strip()
        if line.startswith(PROBE_STATE + "="):
            state = line.split("=", 1)[1].strip()
        elif line.startswith(PROBE_SIZE + "="):
            value = line.split("=", 1)[1].strip()
            if value:
                if not value.isdigit():
                    raise SwitchBackupError("invalid switch size from unit")
                size = int(value)
        elif line.startswith(PROBE_MODE + "="):
            value = line.split("=", 1)[1].strip()
            if value:
                if not re.fullmatch(r"[0-7]{1,4}", value):
                    raise SwitchBackupError("invalid switch mode from unit")
                mode = int(value, 8)
    if state == STATE_ABSENT:
        if size not in (None, 0):
            raise SwitchBackupError("unit reported an absent switch with a non-zero size")
        return {"present": False, "size": 0, "mode": None}
    if state != STATE_PRESENT:
        detail = "not a regular file" if state == "not-regular" else (state or "no state marker")
        raise SwitchStateError("cannot classify the live switch: %s" % detail)
    if size is None:
        raise SwitchBackupError("unit did not report the switch size")
    if size > MAX_SWITCH_SIZE:
        raise SwitchStateError(
            "switch file is %d bytes (limit %d); refusing to overwrite it"
            % (size, MAX_SWITCH_SIZE)
        )
    return {"present": True, "size": size, "mode": mode}


def capture_state(ssh, path=SWITCH_PATH, timeout=20.0):
    """Read the live switch through a PuTTY SSH object without changing it."""
    result = ssh.run(probe_command(path), timeout=timeout)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-300:]
        raise SwitchStateError(
            "could not read the live switch (rc=%d): %s"
            % (result.returncode, detail)
        )
    info = parse_probe(result.stdout)
    if not info["present"]:
        return SwitchState(False, b"", None)
    data = ssh.download(path)
    if len(data) != info["size"]:
        raise SwitchBackupError(
            "switch download size mismatch: expected %d, got %d"
            % (info["size"], len(data))
        )
    return SwitchState(True, data, info["mode"])


def make_snapshot(state, vin=None, captured_at=None, source_path=SWITCH_PATH):
    if not isinstance(state, SwitchState):
        raise SwitchBackupError("snapshot requires a SwitchState")
    if state.is_debug:
        raise SwitchBackupError(
            "current switch is already the debug value 04 86; refusing to treat it as the original"
        )
    return SwitchSnapshot(
        state=state,
        captured_at=captured_at or _iso_now(),
        source_path=source_path,
        vin_sha256=vin_digest(vin),
    )


def _content_digest(state):
    if not state.present:
        return "absent"
    return hashlib.sha256(state.data).hexdigest()


def snapshot_dict(snapshot):
    state = snapshot.state
    return {
        "format": BACKUP_FORMAT,
        "source_path": snapshot.source_path,
        "present": state.present,
        "data_hex": state.data.hex() if state.present else "",
        "size": len(state.data) if state.present else 0,
        "mode": ("%04o" % state.mode) if (state.present and state.mode is not None) else "",
        "content_sha256": _content_digest(state),
        "captured_at": snapshot.captured_at,
        "vin_sha256": snapshot.vin_sha256,
    }


def _mode_from_doc(doc):
    raw = doc.get("mode")
    if raw in (None, ""):
        return None
    if isinstance(raw, int):
        if 0 <= raw <= 0o7777:
            return raw
        raise SwitchBackupError("snapshot mode is out of range")
    text = str(raw).strip()
    if not re.fullmatch(r"[0-7]{1,4}", text):
        raise SwitchBackupError("snapshot mode is not octal")
    return int(text, 8)


def snapshot_from_dict(doc):
    if not isinstance(doc, dict):
        raise SwitchBackupError("switch snapshot must be a JSON object")
    if doc.get("format") != BACKUP_FORMAT:
        raise SwitchBackupError("unsupported switch snapshot format")
    if doc.get("source_path") not in (SWITCH_PATH, None):
        raise SwitchBackupError("switch snapshot was captured from an unexpected path")
    present = doc.get("present")
    if not isinstance(present, bool):
        raise SwitchBackupError("snapshot 'present' must be true or false")
    try:
        data = bytes.fromhex(str(doc.get("data_hex", "")))
    except ValueError as exc:
        raise SwitchBackupError("snapshot data is not valid hexadecimal") from exc
    if len(data) > MAX_SWITCH_SIZE:
        raise SwitchBackupError("snapshot data is larger than the safety limit")
    declared_size = doc.get("size")
    if not isinstance(declared_size, int) or declared_size != len(data):
        raise SwitchBackupError("snapshot size does not match its data")
    if not present and data:
        raise SwitchBackupError("an absent snapshot cannot contain data")
    mode = _mode_from_doc(doc)
    state = SwitchState(present, data, mode)
    if doc.get("content_sha256") not in (None, _content_digest(state)):
        raise SwitchBackupError("snapshot content hash does not match")
    captured_at = doc.get("captured_at")
    if not isinstance(captured_at, str) or not captured_at.strip():
        raise SwitchBackupError("snapshot is missing its capture timestamp")
    vin_hash = doc.get("vin_sha256")
    if vin_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", str(vin_hash)):
        raise SwitchBackupError("snapshot VIN hash is invalid")
    return SwitchSnapshot(
        state=state,
        captured_at=captured_at,
        source_path=SWITCH_PATH,
        vin_sha256=vin_hash,
    )


def save_snapshot(directory, snapshot):
    """Atomically create a new private snapshot, never overwriting an old one."""
    directory = pathlib.Path(directory).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        directory.chmod(0o700)
    except OSError:
        pass
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    digest = _content_digest(snapshot.state)[:8]
    stem = "switch-%s-%s" % (when, digest)
    payload = json.dumps(snapshot_dict(snapshot), indent=2) + "\n"
    for suffix in range(0, 1000):
        name = "%s%s.json" % (stem, "" if suffix == 0 else "-%d" % suffix)
        path = directory / name
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                path.unlink()
            except OSError:
                pass
            raise
        return path
    raise SwitchBackupError("could not allocate a unique switch snapshot filename")


def load_snapshot(path):
    path = pathlib.Path(path).expanduser()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SwitchBackupError("cannot read switch snapshot: %s" % exc) from exc
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise SwitchBackupError("switch snapshot is not valid JSON") from exc
    return snapshot_from_dict(doc)


def find_rerun_snapshot(directory, vin=None):
    """Return the newest unambiguous original snapshot for this VIN, if any.

    Only used when the live switch already contains debug 04 86.  The snapshot
    must have been captured for this VIN and must not itself record a debug
    original.  If different original values are present for the same VIN, the
    operator must choose explicitly instead of letting the tool guess.
    """
    if not vin:
        return None
    target = vin_digest(vin)
    directory = pathlib.Path(directory).expanduser() if directory else None
    if directory is None or not directory.is_dir():
        return None
    matches = []
    for path in directory.glob("switch-*.json"):
        try:
            snapshot = load_snapshot(path)
        except SwitchBackupError:
            continue
        if snapshot.vin_sha256 == target and not snapshot.state.is_debug:
            matches.append((path, snapshot))
    if not matches:
        return None
    distinct = {(item.state.present, item.state.data, item.state.mode)
                for _path, item in matches}
    if len(distinct) > 1:
        raise SwitchBackupError(
            "multiple different original switch snapshots exist for this VIN in %s; "
            "pass --switch-backup explicitly instead of auto-selecting one"
            % directory
        )
    matches.sort(key=lambda pair: pair[0].stat().st_mtime, reverse=True)
    return matches[0][0]


def _debug_label(state):
    if not state.present:
        return "absent"
    return "%s (%d byte%s%s)" % (
        state.data.hex(" ") or "empty",
        len(state.data),
        "" if len(state.data) == 1 else "s",
        ", mode %04o" % state.mode if state.mode is not None else "",
    )


def describe_state(state):
    return _debug_label(state)


def select_original(probe_state, provided_snapshot=None, vin=None):
    """Return (snapshot, save_it) without changing the unit.

    If no snapshot is supplied, the live value is captured.  A live debug
    value is refused because it may be the value written by an earlier,
    interrupted run; the operator must pass that run's saved snapshot instead.
    """
    if provided_snapshot is not None:
        snapshot = provided_snapshot
        if vin and snapshot.vin_sha256 and snapshot.vin_sha256 != vin_digest(vin):
            raise SwitchBackupError(
                "the supplied switch snapshot belongs to a different VIN; refusing to use it"
            )
        expected = snapshot.state
        if not (probe_state.same_as(expected) or probe_state.same_as(
                SwitchState(True, SWITCH_DEBUG, probe_state.mode))):
            raise SwitchStateError(
                "live switch %s matches neither the supplied snapshot's original %s "
                "nor the debug value 04 86; refusing to overwrite it"
                % (describe_state(probe_state), describe_state(expected))
            )
        return snapshot, False
    if probe_state.is_debug:
        raise SwitchStateError(
            "live switch is already 04 86. If a previous run wrote it, pass that run's "
            "original snapshot with --switch-backup. Refusing to save our own debug value "
            "as the original."
        )
    return make_snapshot(probe_state, vin=vin), True


def restore_state(ssh, snapshot, probe=None, changed=None):
    """Write the saved original (or remove it) and verify the result."""
    current = probe if probe is not None else capture_state(ssh)
    original = snapshot.state
    if not (current.same_as(original) or current.is_debug):
        raise SwitchStateError(
            "refusing to restore switch over unexpected live state %s (expected %s or 04 86)"
            % (describe_state(current), describe_state(original))
        )
    if current.same_as(original):
        return current
    if original.present:
        state = original
        mode = state.mode if state.mode is not None else 0o644
        ssh.upload(SWITCH_PATH, state.data, mode=mode)
        ssh.run("sync", timeout=15.0)
        after = capture_state(ssh)
        if not (after.present and after.data == state.data and
                (state.mode is None or after.mode == state.mode)):
            raise SwitchBackupError(
                "switch restore verification failed; live state is %s"
                % describe_state(after)
            )
        return after
    result = ssh.run("rm -f %s; sync" % _quote(SWITCH_PATH), timeout=15.0)
    if result.returncode != 0:
        raise SwitchBackupError(
            "could not remove the debug switch: %s"
            % ((result.stderr or result.stdout).strip()[-300:])
        )
    after = capture_state(ssh)
    if after.present:
        raise SwitchBackupError(
            "switch restore verification failed; a file is still present (%s)"
            % describe_state(after)
        )
    return after
