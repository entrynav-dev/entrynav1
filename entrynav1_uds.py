#!/usr/bin/env python3
"""HSFZ/UDS primitives for EntryNav1 (HU 0x63 through the ENET gateway on TCP 6801).

The code implements only the sequences used by the unlock tool:
identify/SVK read, session change, L3 SecurityAccess, and E-Sys flash preconditions.
"""
from __future__ import annotations

import hashlib
import pathlib
import re
import socket
import struct
import time
from collections.abc import Mapping

HU = 0x63
ADDR_FUNC = 0xDF
HSFZ_PORT = 6801
MAX_FRAME = 1 << 20
DEFAULT_TESTER = 0xF4
TESTER_ID = bytes.fromhex("FFFFFFFF")

NRC = {
    0x10: "general reject", 0x11: "service not supported", 0x12: "subfunction not supported",
    0x13: "incorrect length/format", 0x21: "busy", 0x22: "conditions not correct",
    0x24: "request sequence error", 0x31: "request out of range",
    0x33: "security access denied", 0x35: "invalid key", 0x36: "attempt limit exceeded",
    0x37: "required delay not expired", 0x78: "response pending",
    0x7E: "subfunction not supported in session", 0x7F: "service not supported in session",
}
HSFZ_ERRORS = {
    0x40: "incorrect tester address", 0x41: "incorrect control word",
    0x42: "incorrect format", 0x43: "incorrect destination address",
    0x44: "message too large", 0x45: "diagnostic application not ready",
    0xFF: "out of memory",
}
SVK_TYPES = {
    0x01: "HWEL", 0x02: "HWAP", 0x03: "HWFR", 0x04: "GWTB", 0x05: "CAFD",
    0x06: "BTLD", 0x07: "FLSL", 0x08: "SWFL", 0x09: "SWFF", 0x0D: "SWFK",
}


class ProtocolError(Exception):
    pass


class UdsNegative(ProtocolError):
    def __init__(self, service, code):
        self.service, self.code = service, code
        super().__init__("NRC 0x%02X (%s)" % (code, NRC.get(code, "unknown")))


def load_l3_key(source):
    """Read L3_N, L3_D, L3_E, L3_MODLEN from a key file or an inline mapping."""
    if isinstance(source, Mapping):
        return {name: int(source[name], 0) if isinstance(source[name], str) else int(source[name])
                for name in ("L3_N", "L3_D", "L3_E", "L3_MODLEN")}
    text = pathlib.Path(source).read_text(encoding="utf-8")
    vals = {}
    for name in ("L3_N", "L3_D", "L3_E", "L3_MODLEN"):
        m = re.search(r"^%s\s*=\s*(0x[0-9a-fA-F]+|\d+)" % name, text, re.MULTILINE)
        if not m:
            raise ProtocolError("%s: missing %s" % (source, name))
        vals[name] = int(m.group(1), 0)
    return vals


def signature_words(sig):
    return b"".join(sig[i:i + 4][::-1] for i in range(0, len(sig), 4))


def security_response(seed, btld_hex, key, tester_id=TESTER_ID, auth=None, send_subfunction=0x02):
    """Return the full UDS SecurityAccess response (27 02 or 27 12)."""
    if len(seed) != 8:
        raise ProtocolError("seed must be 8 bytes")
    btld = bytes.fromhex(btld_hex)
    if len(btld) != 4:
        raise ProtocolError("BTLD id must be 4 bytes")
    auth = btld if auth is None else bytes.fromhex(auth)
    if len(tester_id) != 4 or len(auth) != 4:
        raise ProtocolError("tester id / extended auth must be 4 bytes")
    block = tester_id + auth + seed
    d = int.from_bytes(hashlib.md5(block).digest(), "little")
    s = pow(d, key["L3_D"], key["L3_N"])
    sig = s.to_bytes(key["L3_MODLEN"], "little")
    if pow(int.from_bytes(sig, "little"), key["L3_E"], key["L3_N"]) != d:
        raise ProtocolError("L3 signature self-check failed")
    words = key["L3_MODLEN"] // 4
    return bytes((0x27, send_subfunction)) + words.to_bytes(4, "big") + signature_words(sig)


class HsfzClient:
    """Minimal HSFZ client: 4-byte length, 2-byte control, Tester/Target, UDS payload."""

    def __init__(self, gateway, local_ip=None, timeout=10.0, pending_timeout=60.0,
                 tester=DEFAULT_TESTER):
        self.gateway = gateway
        self.local_ip = local_ip
        self.timeout = timeout
        self.pending_timeout = max(timeout, pending_timeout)
        self.tester = tester
        self.sock = None
        self.usable = True

    def __enter__(self):
        return self.open()

    def open(self):
        if self.sock:
            self.close()
        source = (self.local_ip, 0) if self.local_ip else None
        self.sock = socket.create_connection((self.gateway, HSFZ_PORT), self.timeout, source)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.usable = True
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None
        self.usable = False

    def reopen(self):
        self.close()
        return self.open()

    def _send(self, target, uds):
        body = bytes((self.tester, target)) + bytes(uds)
        self.sock.sendall(struct.pack(">IH", len(body), 0x0001) + body)

    def send_tester_present(self):
        if not self.sock:
            return
        try:
            self._send(ADDR_FUNC, bytes.fromhex("3E 80"))
        except OSError:
            pass

    def _recv_exact(self, n, deadline):
        buf = bytearray()
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("diagnostic response timeout")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(n - len(buf))
            except TimeoutError:
                raise TimeoutError("diagnostic response timeout") from None
            if not chunk:
                raise ProtocolError("gateway closed the connection")
            buf.extend(chunk)
        return bytes(buf)

    def request(self, target, uds, expected=None):
        if not self.usable:
            raise ProtocolError("connection is unusable after a failed request")
        uds = bytes(uds)
        try:
            self._send(target, uds)
            started = time.monotonic()
            deadline = started + self.timeout
            pending_deadline = started + self.pending_timeout
            while True:
                hdr = self._recv_exact(6, deadline)
                length, control = struct.unpack(">IH", hdr)
                if length > MAX_FRAME:
                    raise ProtocolError("oversized HSFZ frame")
                body = self._recv_exact(length, deadline)
                if control == 0x0002:
                    continue
                if control != 0x0001:
                    reason = HSFZ_ERRORS.get(control, "unexpected HSFZ control")
                    raise ProtocolError(
                        "gateway HSFZ error 0x%04X (%s), body %s" %
                        (control, reason, body.hex(" "))
                    )
                if len(body) < 3:
                    raise ProtocolError("truncated HSFZ frame")
                src, tgt, response = body[0], body[1], body[2:]
                if (src, tgt) != (target, self.tester):
                    continue
                if response[0] == 0x7F:
                    if len(response) < 3 or response[1] != uds[0]:
                        raise ProtocolError("malformed/mismatched negative response")
                    if response[2] == 0x78:
                        deadline = min(pending_deadline, time.monotonic() + self.pending_timeout)
                        continue
                    raise UdsNegative(response[1], response[2])
                if expected is not None and not response.startswith(expected):
                    raise ProtocolError("unexpected response %s (wanted prefix %s)" %
                                        (response.hex(" "), expected.hex(" ")))
                return response
        except UdsNegative:
            raise
        except (ProtocolError, TimeoutError, OSError):
            self.usable = False
            raise


def local_ipv4s():
    out = set()
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = item[4][0]
            if not ip.startswith("127."):
                out.add(ip)
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("169.254.1.1", 9))
        ip = s.getsockname()[0]
        s.close()
        if not ip.startswith("127."):
            out.add(ip)
    except OSError:
        pass
    return sorted(out)


def discover_gateways(local_ip=None, timeout=3.0):
    """UDP 6811 identification broadcast; return sorted [(gateway_ip, vin_or_None)]."""
    found = {}
    source_ips = [local_ip] if local_ip else local_ipv4s() or ["0.0.0.0"]
    for source in source_ips:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            s.bind((source, 0))
            s.sendto(bytes.fromhex("000000000011"), ("169.254.255.255", 6811))
            s.settimeout(timeout)
            while True:
                try:
                    data, peer = s.recvfrom(4096)
                except TimeoutError:
                    break
                if len(data) < 6:
                    continue
                length, control = struct.unpack(">IH", data[:6])
                if control != 0x0011 or length != len(data) - 6:
                    continue
                text = data[6:].decode("latin-1", "replace")
                vin = text.split("BMWVIN", 1)[1][:17] if "BMWVIN" in text else None
                found[peer[0]] = vin
        except OSError:
            pass
        finally:
            s.close()
    return sorted(found.items())


def parse_svk(response):
    if not response.startswith(bytes.fromhex("62 F1 01")):
        raise ProtocolError("F101 response header mismatch")
    body = response[3:]
    if len(body) < 7:
        raise ProtocolError("truncated SVK header")
    count = int.from_bytes(body[2:4], "big")
    if not (1 <= count <= 512) or len(body) < 7 + count * 8:
        raise ProtocolError("invalid SVK entry count/length")
    start = len(body) - count * 8
    if start - 7 > 64:
        raise ProtocolError("unrecognised SVK header/padding length")
    entries = []
    for off in range(start, len(body), 8):
        item = body[off:off + 8]
        entries.append((item[0], int.from_bytes(item[1:5], "big"), tuple(item[5:8])))
    return entries


def parse_svk_fingerprint(response):
    """Return the 13-byte long F15A fingerprint from the F101 header, if present.

    Some F101 responses carry the programming fingerprint used by E-Sys's
    authenticateECUforFlash between the SVK count and the entry table.  Return
    None for older/short responses or layouts where it is absent, so callers
    can require an explicit --f15a override instead of using another car's value.
    """
    if not response.startswith(bytes.fromhex("62 F1 01")):
        raise ProtocolError("F101 response header mismatch")
    body = response[3:]
    if len(body) < 17:
        return None
    count = int.from_bytes(body[2:4], "big")
    if not (1 <= count <= 512):
        return None
    if len(body) - count * 8 != 17:
        return None
    return body[4:17]


def format_entry(entry):
    kind, number, version = entry
    return "%s_%08X_%03d_%03d_%03d" % (SVK_TYPES.get(kind, "TYPE_%02X" % kind), number, *version)


def parse_hu_ip(response):
    if not response.startswith(bytes.fromhex("62 17 2A")) or len(response) < 8:
        return None
    if response[3] != 0:
        return None
    return ".".join(str(b) for b in response[4:8])


ENERGY_MODE_NAMES = {0: "normal", 1: "production", 2: "transport", 3: "flash"}


def energy_mode_name(mode):
    return ENERGY_MODE_NAMES.get(mode, "unknown")


def read_energy_mode(client):
    """Read DID 100A: 0 normal, 1 production, 2 transport mode, 3 flash mode."""
    response = client.request(HU, bytes.fromhex("22 10 0A"), bytes.fromhex("62 10 0A"))
    if len(response) < 4:
        raise ProtocolError("short ENERGIESPARMODE response")
    return response[3]


def ensure_normal_energy_mode(client, log=print):
    """Clear production/transport/flash mode to normal (0), with readback.

    Takes the pre-routine session switch that E-Sys uses and returns the HU to
    the default session afterward. A normal-mode HU is left untouched.
    """
    mode = read_energy_mode(client)
    log("energy-saving mode: %d (%s)" % (mode, energy_mode_name(mode)))
    if mode == 0:
        return 0
    log("  clearing energy-saving mode (%s) to normal" % energy_mode_name(mode))
    try:
        client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
        r = client.request(HU, bytes.fromhex("31 01 0F 0C 00"),
                           bytes.fromhex("71 01 0F 0C"))
        log("  ENERGIESPARMODE normal: %s" % r.hex(" "))
        after = read_energy_mode(client)
        if after != 0:
            raise ProtocolError("energy-saving mode did not clear (still %d)" % after)
        log("energy-saving mode now: 0 (normal)")
    finally:
        try:
            client.request(HU, bytes.fromhex("10 01"), bytes.fromhex("50 01"))
        except Exception:
            pass
    return after


def read_operating_mode(client):
    """Read DID 100E: 0 = no extended operating mode; 1..16 = extended modes."""
    response = client.request(HU, bytes.fromhex("22 10 0E"), bytes.fromhex("62 10 0E"))
    if len(response) < 4:
        raise ProtocolError("short operating-mode response")
    return response[3]


def ensure_normal_operating_mode(client, log=print):
    """Clear the extended operating mode (100E) with STEUERN_BETRIEBSMODE and read it back."""
    mode = read_operating_mode(client)
    log("operating mode (100E): %d" % mode)
    if mode == 0:
        return 0
    log("  clearing operating mode %d to 0" % mode)
    r = client.request(HU, bytes.fromhex("31 01 10 03 00"),
                       bytes.fromhex("71 01 10 03"))
    log("  STEUERN_BETRIEBSMODE 0: %s" % r.hex(" "))
    after = read_operating_mode(client)
    if after != 0:
        raise ProtocolError("operating mode did not clear (still %d)" % after)
    log("operating mode now: 0")
    return after


def ensure_all_modes_normal(client, log=print):
    """Final state check: energy-saving mode 100A plus operating mode 100E."""
    ensure_normal_energy_mode(client, log=log)
    ensure_normal_operating_mode(client, log=log)
    energy = read_energy_mode(client)
    operating = read_operating_mode(client)
    if energy != 0 or operating != 0:
        raise ProtocolError("modes not normal after audit: 100A=%d 100E=%d" % (energy, operating))
    return energy, operating


def read_vin(client):
    """Read the 17-character VIN with standard UDS DID F190; return None if unsupported."""
    try:
        r = client.request(HU, bytes.fromhex("22 F1 90"), bytes.fromhex("62 F1 90"))
    except (ProtocolError, TimeoutError, OSError):
        return None
    text = r[3:].decode("ascii", "replace")
    m = re.search(r"[A-HJ-NPR-Z0-9]{17}", text)
    return m.group(0) if m else None


def identify_and_key(client, key_source, expect_btld=None, log=print):
    ids = client.request(HU, bytes.fromhex("22 F1 01"), bytes.fromhex("62 F1 01"))
    entries = parse_svk(ids)
    for e in entries:
        log("  %s" % format_entry(e))
    btlds = [e for e in entries if e[0] == 0x06]
    if len(btlds) != 1:
        raise ProtocolError("expected exactly one BTLD record, got %d" % len(btlds))
    btld_num = btlds[0][1]
    btld_hex = "%08X" % btld_num
    log("  BTLD: %s" % format_entry(btlds[0]))
    if expect_btld:
        expected = expect_btld.upper()
        if expected.startswith("0X"):
            expected = expected[2:]
        try:
            expected_number = int(expected, 16)
        except ValueError as exc:
            raise ProtocolError("invalid --expect-btld: %s" % expect_btld) from exc
        if "%08X" % expected_number != btld_hex:
            raise ProtocolError("BTLD does not match --expect-btld")
    if isinstance(key_source, Mapping):
        key = load_l3_key(key_source)
        log("  L3 key: inline key mapping (%d-bit)" % key["L3_N"].bit_length())
    else:
        key_path = pathlib.Path(key_source)
        if not key_path.exists():
            raise ProtocolError("L3 key file not found: %s" % key_path)
        key = load_l3_key(key_path)
        log("  L3 key: %s (%d-bit)" % (key_path.name, key["L3_N"].bit_length()))
    return btld_hex, key


CAPTURED_SIGNATURE_SHA256 = "ae7fa79c8c5e2f6825ab3642011388999c4fc4b557d2bb21c99b63f9d9870766"


def validate_l3_key(key_path, btld_hex="00001ABA", log=print):
    """Validate the BTLD L3 key against the captured signature before any write."""
    key = load_l3_key(key_path)
    seed = bytes.fromhex("e7a8f7d3328e3be5")
    response = security_response(seed, btld_hex, key)
    digest = hashlib.sha256(response[6:]).hexdigest()
    if digest != CAPTURED_SIGNATURE_SHA256:
        raise ProtocolError(
            "L3 key self-test FAILED: signature %s, expected %s"
            % (digest, CAPTURED_SIGNATURE_SHA256)
        )
    source = ("inline key mapping" if isinstance(key_path, Mapping)
              else pathlib.Path(key_path).name)
    log("L3 key selftest OK: %s (%d-bit)" % (source, key["L3_N"].bit_length()))
    return key


def security_access(client, btld_hex, key, mode="coding", log=print, tester_id=TESTER_ID):
    if mode == "coding":
        seed_request = bytes.fromhex("27 01") + tester_id
        seed_expected = bytes.fromhex("67 01")
        send_subfunction = 0x02
    elif mode == "programming":
        seed_request = bytes.fromhex("27 11") + tester_id
        seed_expected = bytes.fromhex("67 11")
        send_subfunction = 0x12
    else:
        raise ValueError("unknown SecurityAccess mode")
    log("request seed %s (%s)" % (seed_request.hex(" "), "27 01/02" if mode == "coding" else "27 11/12"))
    seed_resp = client.request(HU, seed_request, seed_expected)
    seed = seed_resp[2:]
    if len(seed) != 8:
        raise ProtocolError("unexpected seed length %d" % len(seed))
    log("  seed: %s" % seed.hex())
    resp = security_response(seed, btld_hex, key, tester_id=tester_id, send_subfunction=send_subfunction)
    log("send L3 security response 27 %02X (%d bytes)" % (send_subfunction, len(resp)))
    client.request(HU, resp, bytes((0x67, send_subfunction)))
    log("SecurityAccess accepted (67 %02X)" % send_subfunction)


def read_reset_wait(client, fallback=40.0, log=print):
    try:
        r = client.request(HU, bytes.fromhex("22 25 04"), bytes.fromhex("62 25 04"))
        data = r[3:]
        offset = 10 if len(data) >= 15 else 8
        if len(data) >= offset + 2:
            value = int.from_bytes(data[offset:offset + 2], "big")
            if 0 < value < 900:
                log("  flash timing: resetTime=%ds" % value)
                return float(value)
        log("  flash timing response %s; using fallback %.0fs" % (r.hex(" "), fallback))
    except Exception as exc:
        log("  flash timing read failed (%s); using fallback %.0fs" % (exc, fallback))
    return fallback


def enter_programming_session(client, wait=45.0, reset_wait=40.0, log=print):
    reset_wait = read_reset_wait(client, fallback=reset_wait, log=log)
    log("enter programming session 10 02")
    try:
        resp = client.request(HU, bytes.fromhex("10 02"), bytes.fromhex("50 02"))
        log("  response: %s" % resp.hex(" "))
    except UdsNegative:
        raise
    except (ProtocolError, TimeoutError, OSError) as exc:
        log("  10 02 closed the connection (%s); polling for programming session" % exc)
        client.close()
    else:
        log("  10 02 accepted; waiting %.0fs for the ECU reset while keeping the link alive" % reset_wait)
    if reset_wait > 0:
        end = time.monotonic() + reset_wait
        next_tp = time.monotonic()
        while time.monotonic() < end:
            if time.monotonic() >= next_tp:
                client.send_tester_present()
                next_tp += 1.0
            time.sleep(min(0.2, max(0.0, end - time.monotonic())))
    deadline = time.monotonic() + wait
    while True:
        try:
            if client.sock is None:
                client.open()
            client.send_tester_present()
            resp = client.request(HU, bytes.fromhex("22 F1 86"), bytes.fromhex("62 F1 86"))
            session = resp[3] if len(resp) > 3 else None
            log("  active session: %s" % (("%02X" % session) if session is not None else resp.hex(" ")))
            if session == 0x02:
                return
        except UdsNegative as exc:
            log("  session poll rejected: %s" % exc)
        except (ProtocolError, TimeoutError, OSError) as exc:
            log("  session poll: %s" % exc)
            client.close()
        if time.monotonic() >= deadline:
            raise ProtocolError("programming session not confirmed (F186 never showed 0x02)")
        time.sleep(1.0)


def prepare_flash_mode(client, log=print):
    log("prepare flash preconditions (E-Sys PrepareVehicleForFlash order)")
    log("  enter extended session 10 03")
    client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
    r = client.request(HU, bytes.fromhex("31 01 0F 0C 03"), bytes.fromhex("71 01 0F 0C"))
    log("  activate flash mode: %s" % r.hex(" "))
    r = client.request(HU, bytes.fromhex("22 10 0A"), bytes.fromhex("62 10 0A"))
    log("  energy mode: %s" % r.hex(" "))
    r = client.request(HU, bytes.fromhex("85 02"))
    log("  DTC off: %s" % r.hex(" "))
    r = client.request(HU, bytes.fromhex("28 01 01"))
    log("  comm control (enableRxAndDisableTx): %s" % r.hex(" "))
    time.sleep(1.0)
    r = client.request(HU, bytes.fromhex("31 01 10 03 01"), bytes.fromhex("71 01 10 03"))
    log("  set extended mode: %s" % r.hex(" "))
    r = client.request(HU, bytes.fromhex("22 F1 86"), bytes.fromhex("62 F1 86"))
    log("  active session: %s" % r.hex(" "))
    client.request(HU, bytes.fromhex("10 01"), bytes.fromhex("50 01"))
    log("  returned to default session")


def restore_flash_mode(client, log=print):
    """Best-effort reversal of prepare_flash_mode; never raises."""
    log("restore flash preconditions")
    try:
        if client.sock is None:
            client.open()
    except Exception as exc:
        log("  cannot reconnect for restore: %s" % exc)
        return
    try:
        client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
    except UdsNegative:
        for session in ("10 01", "10 03"):
            try:
                client.request(HU, bytes.fromhex(session),
                               bytes.fromhex("50 " + session[-2:]))
            except Exception:
                pass
    except Exception as exc:
        log("  session switch for restore failed: %s" % exc)
    for uds, expected, label in (
        (bytes.fromhex("31 01 10 03 00"), bytes.fromhex("71 01 10 03"), "extended mode off"),
        (bytes.fromhex("31 01 0F 0C 00"), bytes.fromhex("71 01 0F 0C"), "flash mode off"),
        (bytes.fromhex("28 00 01"), None, "comm normal"),
        (bytes.fromhex("85 01"), None, "DTC on"),
    ):
        try:
            r = client.request(HU, uds, expected)
            log("  %s: %s" % (label, r.hex(" ")))
        except Exception as exc:
            log("  %s failed: %s" % (label, exc))


def read_battery_voltage(client):
    """Read DME PID 0x42 (battery voltage) without changing diagnostic sessions."""
    response = client.request(0x12, bytes.fromhex("01 42"), bytes.fromhex("41 42"))
    if len(response) < 4:
        raise ProtocolError("short voltage response: %s" % response.hex(" "))
    return int.from_bytes(response[2:4], "big") / 1000.0, response


def enter_and_authenticate(client, key_path, args, prep_state, log=print):
    """Session 10 02 + L3 auth, with the E-Sys flash-prep fallback if 10 02 is refused."""
    btld_hex, key = identify_and_key(client, key_path, getattr(args, "expect_btld", None), log)
    tester_id = bytes.fromhex(getattr(args, "tester_id", "FFFFFFFF"))
    if len(tester_id) != 4:
        raise ProtocolError("--tester-id must be exactly 4 bytes")
    log("enter extended session 10 03")
    client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
    if getattr(args, "programming", True):
        preauthed = False

        def try_ps():
            try:
                enter_programming_session(client, wait=args.wait, reset_wait=args.reset_wait, log=log)
                return True
            except UdsNegative as exc:
                if exc.code != 0x22:
                    raise
                log("  10 02 refused (0x22)")
                return False

        if not try_ps():
            log("10 02 refused (0x22); trying Coding session + L3 auth before retry")
            log("enter coding session 10 41")
            client.request(HU, bytes.fromhex("10 41"), bytes.fromhex("50 41"))
            security_access(client, btld_hex, key, mode="coding", log=log, tester_id=tester_id)
            preauthed = True
            if not try_ps():
                if not getattr(args, "flash_prep", True):
                    raise ProtocolError("10 02 still refused (0x22); use --flash-prep")
                log("10 02 still refused; applying E-Sys PrepareVehicleForFlash preconditions")
                try:
                    client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
                except UdsNegative:
                    try:
                        client.request(HU, bytes.fromhex("10 01"), bytes.fromhex("50 01"))
                    except UdsNegative:
                        pass
                    client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
                prep_state["prep"] = True
                prepare_flash_mode(client, log)
                preauthed = False
                client.request(HU, bytes.fromhex("10 03"), bytes.fromhex("50 03"))
                if not try_ps():
                    raise ProtocolError("10 02 still refused after flash preconditions")
        try:
            security_access(client, btld_hex, key, mode="programming", log=log, tester_id=tester_id)
        except UdsNegative as exc:
            if preauthed:
                log("post-transition SecurityAccess not available (%s); continuing" % exc)
            else:
                raise
    else:
        log("enter coding session 10 41")
        client.request(HU, bytes.fromhex("10 41"), bytes.fromhex("50 41"))
        security_access(client, btld_hex, key, mode="coding", log=log, tester_id=tester_id)
    return btld_hex
