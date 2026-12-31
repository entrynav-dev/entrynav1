"""Direct HUTR coding for EntryNav 1 (F31 HU_ENTRYNAV, BTLD 00001ABA).

This is the complete signed NCD/CPS + /coding path used by
``entrynav1_coding_backup_restore.py``.  The lighter upstream
``entrynav1_coding.py`` raw-block path is separate.

The module speaks ENET/HSFZ (TCP 6801) and UDS to the head unit, verifies the
current NCD signature, stores a backup and - when HUTR is 0 - sets HUTR=1,
re-signs the NCD and writes the verified coding sequence.  CPS is only written
after the coding signature check, so a failed run never commits coding.

Private keys are not embedded.  They are loaded as JSON from the path in the
``F31_CODING_KEYS`` environment variable, or else from ``coding_keys.json``
next to this module.  The file contains ``{"l3": {...}, "ncd": {...}}`` with
``modulus_hex``, ``private_exponent_hex`` and ``public_exponent``.  Both keys
must be 1024-bit RSA with e=3.  When the metadata names BTLD 00001ABA, the
public moduli are pinned to index 0 (L3) and index 4 (NCD); records marked
``"test_key": true`` skip that pin and are only meant for local tests.

Standard library only, so it remains usable in the small SSH bootstrap payload.

Adapted from the second developer's 130.026.001 tooling with permission; see
README credits. It contains no private keys.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

HERE = Path(__file__).resolve().parent
KEY_ENV = "F31_CODING_KEYS"
KEY_FILENAME = "coding_keys.json"

BTLD_ID = 0x00001ABA
BTLD_ID_BYTES = BTLD_ID.to_bytes(4, "big")
CONTENT_DIDS: tuple[int, ...] = (0x3000, 0x3001, 0x3002, 0x3003, 0x3004, 0x3005, 0x3006)
SIG_DID = 0x3007
CPS_DID = 0x37FE
HUTR_DID = 0x3004
HUTR_OFFSET = 0x0B
DID_LENGTHS: dict[int, int] = {
    0x3000: 152,
    0x3001: 151,
    0x3002: 150,
    0x3003: 150,
    0x3004: 150,
    0x3005: 150,
    0x3006: 8,
    0x3007: 132,
    0x37FE: 7,
}
CONTENT_LEN = sum(DID_LENGTHS[did] for did in CONTENT_DIDS)
SIGNATURE_LEN = DID_LENGTHS[SIG_DID]
SEED_LEN = 8
TESTER_ID_LEN = 4
TESTER_ID = 0

DEFAULT_TCP_PORT = 6801
CTRL_DIAG = 0x0001
CTRL_ACK = 0x0002
TESTER_ADDRESS = 0xF4
HU_ADDRESS = 0x63

SESSION_RETRY_SECONDS = 8.0
SESSION_RETRY_DELAY = 1.0
RESET_RESPONSE_TIMEOUT = 1.5
MAX_BACKUP_BYTES = 4 * 1024 * 1024
BACKUP_FORMAT = "entrynav-coding-backup-v1"
VERIFY_TIMEOUT = 60.0
VERIFY_RETRY_DELAY = 5.0
VERIFY_POLL_INTERVAL = 1.0

# Public moduli (BTLD 00001ABA) used to pin the supplied keys.  Public key
# material only; the private exponents are loaded at runtime.
EXPECTED_MODULUS_HEX: dict[int, str] = {
    0: (
        "bc57c2e90b7f0f3507ecf967bc8e6bb840fac8d61aca259b5c84da71ce301678"
        "55d881f9e45f65ecfbbce0c7ed3b36b9c40d11f9da99934d5ca8fdbde65c83d"
        "5623ff7fa3640987a10e0ad6948c4c21227509ced69a6a0449aa10d342ddf62"
        "539b61577bd6583875981babb96822dab093a5f38f2306d4eb3e767cdb63f18f37"
    ),
    4: (
        "af7b1980dbdece6344a63c48963e7b9c7da72234292e4995a3ee5f3fb6b72dc"
        "f4b341a6c30d9528430982e727d0ef75d469b740a493bbf5f0018cc236a51b5"
        "5c5404b3896e30aa461fbcb19c027c16f3c57e2bd97edd76101bb6d0576d4b9e"
        "d2a40ad05328bed7a4a68f69de3a5bf4c6da5018528b055c442cfe38fe566e36e9"
    ),
}

NRC_NAMES = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceedNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x78: "responsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}

ProgressCallback = Callable[[str], None]


class CodingError(Exception):
    """Direct coding failed; the caller must not assume the vehicle state.

    ``state`` carries the richer direct-coding state (including verified,
    verification_attempts, restored and fallback) on failures that happened
    after the backup was created.  Failures before the backup leave it None.
    """

    def __init__(self, message: str, *, state: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.state = state


class _TransportError(CodingError):
    """HSFZ or UDS transport error."""


class _UdsNrc(CodingError):
    def __init__(self, sid: int, nrc: int) -> None:
        self.sid = sid
        self.nrc = nrc
        name = NRC_NAMES.get(nrc, "unknown")
        super().__init__("ECU rejected service 0x%02X: NRC 0x%02X (%s)" % (sid, nrc, name))


@dataclass(frozen=True)
class _RsaKey:
    modulus: int
    public_exponent: int
    private_exponent: int | None = field(default=None, repr=False)

    @property
    def bits(self) -> int:
        return self.modulus.bit_length()

    @property
    def size(self) -> int:
        return (self.bits + 7) // 8


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CodingError(message)


def _emit(progress: ProgressCallback | None, message: str) -> None:
    # A UI/logging callback must never abort a write sequence.
    if progress is None:
        return
    try:
        progress(message)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Key loading and validation
# --------------------------------------------------------------------------- #
def _key_path() -> Path:
    configured = os.environ.get(KEY_ENV)
    if configured and configured.strip():
        return Path(configured.strip()).expanduser()
    return HERE / KEY_FILENAME


def _safe_path(path: Path) -> str:
    # Keep a misconfigured env value (for example an accidentally pasted key)
    # from being echoed in full through an error message.
    text = str(path)
    return text if len(text) <= 200 else text[:197] + "..."


def _parse_rsa_key(record: Mapping[str, Any], label: str) -> _RsaKey:
    if not isinstance(record, Mapping):
        raise CodingError("%s: key record must be an object" % label)
    modulus_text = record.get("modulus_hex")
    if not isinstance(modulus_text, str) or not modulus_text.strip():
        raise CodingError("%s: modulus_hex is missing" % label)
    private_text = record.get("private_exponent_hex")
    if not isinstance(private_text, str) or not private_text.strip():
        raise CodingError("%s: private_exponent_hex is missing" % label)
    exponent_raw = record.get("public_exponent", 3)
    if isinstance(exponent_raw, bool):
        raise CodingError("%s: public_exponent is invalid" % label)
    try:
        public_exponent = int(exponent_raw)
        modulus = int(modulus_text.strip(), 16)
        private_exponent = int(private_text.strip(), 16)
    except (TypeError, ValueError):
        raise CodingError("%s: key data is not valid hexadecimal" % label) from None
    if public_exponent != 3:
        raise CodingError("%s: expected RSA public exponent 3" % label)
    if modulus <= 0 or modulus % 2 == 0:
        raise CodingError("%s: invalid RSA modulus" % label)
    key = _RsaKey(modulus=modulus, public_exponent=public_exponent, private_exponent=private_exponent)
    if key.bits != 1024 or key.size != 128:
        raise CodingError("%s: expected a 1024-bit RSA key, got %d bits" % (label, key.bits))
    if private_exponent <= 0 or private_exponent >= modulus:
        raise CodingError("%s: private exponent is out of range" % label)
    for probe in (0x123456789ABCDEF, 0x0FEDCBA987654321, 0x5A5A5A5A5A5A5A5A):
        if pow(pow(probe, private_exponent, modulus), public_exponent, modulus) != probe:
            raise CodingError("%s: private exponent does not match the modulus" % label)
    return key


def _parse_key_pair(raw: Any) -> tuple[_RsaKey, _RsaKey]:
    if not isinstance(raw, Mapping):
        raise CodingError("Coding key file must contain a JSON object with 'l3' and 'ncd'")
    result: list[_RsaKey] = []
    for name, index in (("l3", 0), ("ncd", 4)):
        record = raw.get(name)
        if not isinstance(record, Mapping):
            raise CodingError("Coding key file is missing the '%s' object" % name)
        label = "%s key" % name.upper()
        test_key = bool(record.get("test_key"))
        btld = str(record.get("btld") or "").strip().upper()
        if not test_key and btld and btld != "00001ABA":
            raise CodingError("%s: key is for BTLD %s, expected 00001ABA" % (label, btld))
        key = _parse_rsa_key(record, label)
        if not test_key and btld == "00001ABA":
            expected = int(EXPECTED_MODULUS_HEX[index], 16)
            if key.modulus != expected:
                raise CodingError(
                    "%s: modulus does not match BTLD 00001ABA public key index %d" % (label, index)
                )
        result.append(key)
    return result[0], result[1]


def _load_keys() -> tuple[_RsaKey, _RsaKey]:
    path = _key_path()
    if not path.is_file():
        raise CodingError("Coding key file not found: %s" % _safe_path(path))
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) and exc.strerror else "unreadable or not UTF-8"
        raise CodingError("Coding key file cannot be read: %s (%s)" % (_safe_path(path), detail)) from None
    try:
        raw = json.loads(text)
    except ValueError:
        raise CodingError("Coding key file is not valid JSON: %s" % _safe_path(path)) from None
    return _parse_key_pair(raw)


def _load_keys_checked() -> tuple[_RsaKey, _RsaKey]:
    try:
        return _load_keys()
    except CodingError:
        raise
    except Exception:
        raise CodingError("Coding key file could not be validated") from None


def key_status() -> dict[str, Any]:
    """Return whether both coding keys are present and valid."""
    try:
        _load_keys()
    except CodingError as exc:
        return {"available": False, "error": str(exc)}
    except Exception:
        # Never let an unexpected malformed key file break the idle UI or
        # echo arbitrary file content back through an exception message.
        return {"available": False, "error": "Coding key file could not be validated"}
    return {"available": True, "error": ""}


def empty_state() -> dict[str, Any]:
    """Direct-coding UI state with idle values; key availability is computed lazily."""
    status = key_status()
    return {
        "available": bool(status["available"]),
        "status": "idle",
        "message": "",
        "error": "",
        "vin": "",
        "backup": "",
        "hutr": None,
        "signature_valid": False,
        "verified": False,
        "verification": "",
        "verification_attempts": 0,
        "restored": False,
        "fallback": "",
        "updated": "",
    }


# --------------------------------------------------------------------------- #
# Signature math (BMWSigVerify / NBTcode compatible)
# --------------------------------------------------------------------------- #
def wordswap32(blob: bytes) -> bytes:
    """Reverse the order of 32-bit words, leaving bytes inside each word."""
    _require(len(blob) % 4 == 0, "wordswap32 needs a multiple of 4 bytes")
    return b"".join(blob[i - 4:i] for i in range(len(blob), 0, -4))


def encode_signature(signature: int, modulus_bits: int = 1024) -> bytes:
    """132-byte signature block: BE32 limb count plus little-endian-ordered limbs."""
    _require(0 <= signature < (1 << modulus_bits), "signature out of range")
    size = modulus_bits // 8
    count = size // 4
    big_endian = signature.to_bytes(size, "big")
    return count.to_bytes(4, "big") + wordswap32(big_endian)


def decode_signature(payload: bytes) -> int:
    _require(
        len(payload) == SIGNATURE_LEN,
        "signature block must be %d bytes, got %d" % (SIGNATURE_LEN, len(payload)),
    )
    count = int.from_bytes(payload[:4], "big")
    _require(count == 32, "unexpected signature limb count %d" % count)
    value = 0
    for index in range(count):
        limb = int.from_bytes(payload[4 + 4 * index:8 + 4 * index], "big")
        value |= limb << (32 * index)
    return value


def sign_digest(digest: bytes, key: _RsaKey) -> bytes:
    _require(isinstance(digest, (bytes, bytearray)) and len(digest) == 16, "MD5 digest must be 16 bytes")
    _require(key.private_exponent is not None, "private exponent missing")
    # The head unit treats the 16 MD5 bytes as a little-endian integer and
    # applies raw RSA (no PKCS#1 padding).  The 132-byte wire form is checked
    # by verify_wire after every operation.
    message = int.from_bytes(bytes(digest), "little")
    signature = pow(message, key.private_exponent, key.modulus)
    _require(pow(signature, key.public_exponent, key.modulus) == message, "RSA signature self-check failed")
    return encode_signature(signature, key.bits)


def verify_wire(payload: bytes, digest: bytes, key: _RsaKey) -> bool:
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != SIGNATURE_LEN:
        return False
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 16:
        return False
    try:
        signature = decode_signature(bytes(payload))
    except CodingError:
        return False
    return pow(signature, key.public_exponent, key.modulus) == int.from_bytes(bytes(digest), "little")


def l3_digest(seed: bytes, tester_id: int = TESTER_ID, btld_id: int = BTLD_ID) -> bytes:
    _require(isinstance(seed, (bytes, bytearray)) and len(seed) == SEED_LEN, "seed must be 8 bytes")
    _require(0 <= tester_id <= 0xFFFFFFFF, "tester ID must be 4 bytes")
    _require(0 <= btld_id <= 0xFFFFFFFF, "BTLD ID must be 4 bytes")
    return hashlib.md5(
        tester_id.to_bytes(4, "big") + btld_id.to_bytes(4, "big") + bytes(seed)
    ).digest()


def ncd_digest(content: bytes) -> bytes:
    _require(
        isinstance(content, (bytes, bytearray)) and len(content) == CONTENT_LEN,
        "NCD content must be %d (0x%x) bytes" % (CONTENT_LEN, CONTENT_LEN),
    )
    return hashlib.md5(bytes(content)).digest()


def sign_l3(seed: bytes, key: _RsaKey, tester_id: int = TESTER_ID) -> bytes:
    return sign_digest(l3_digest(seed, tester_id), key)


def sign_ncd(content: bytes, key: _RsaKey) -> bytes:
    return sign_digest(ncd_digest(content), key)


def _clean_groups(groups: Mapping[int, bytes]) -> dict[int, bytes]:
    if not isinstance(groups, Mapping):
        raise CodingError("Coding data groups are missing")
    clean: dict[int, bytes] = {}
    for did in CONTENT_DIDS + (SIG_DID,):
        if did not in groups:
            raise CodingError("Coding data group 0x%04X is missing" % did)
        data = groups[did]
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise CodingError("Coding data group 0x%04X is not binary data" % did)
        raw = bytes(data)
        if len(raw) != DID_LENGTHS[did]:
            raise CodingError(
                "Coding data group 0x%04X: length %d, expected %d" % (did, len(raw), DID_LENGTHS[did])
            )
        clean[did] = raw
    return clean


def _groups_with_new_signature(groups: Mapping[int, bytes], ncd_key: _RsaKey) -> dict[int, bytes]:
    clean = _clean_groups(groups)
    group = bytearray(clean[HUTR_DID])
    current = group[HUTR_OFFSET]
    if current not in (0x00, 0x01):
        raise CodingError(
            "HUTR byte at 0x%04X:0x%02X is 0x%02X, expected 00 or 01" % (HUTR_DID, HUTR_OFFSET, current)
        )
    group[HUTR_OFFSET] = 0x01
    clean[HUTR_DID] = bytes(group)
    content = b"".join(clean[did] for did in CONTENT_DIDS)
    signature = sign_ncd(content, ncd_key)
    _require(verify_wire(signature, ncd_digest(content), ncd_key), "New NCD signature failed verification")
    clean[SIG_DID] = signature
    return clean


# --------------------------------------------------------------------------- #
# ENET / HSFZ / UDS transport
# --------------------------------------------------------------------------- #
def _hsfz_frame(source: int, target: int, payload: bytes, control: int = CTRL_DIAG) -> bytes:
    body = bytes((source & 0xFF, target & 0xFF)) + payload
    return struct.pack(">IH", len(body), control) + body


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buffer = bytearray()
    while len(buffer) < count:
        chunk = sock.recv(count - len(buffer))
        if not chunk:
            raise _TransportError("Connection to the gateway was closed")
        buffer.extend(chunk)
    return bytes(buffer)


def _read_hsfz(sock: socket.socket, timeout: float) -> dict[str, Any]:
    sock.settimeout(max(0.05, timeout))
    length, control = struct.unpack(">IH", _recv_exact(sock, 6))
    if length > 65535:
        raise _TransportError("Invalid HSFZ length %d" % length)
    body = _recv_exact(sock, length) if length else b""
    return {
        "length": length,
        "control": control,
        "source": body[0] if body else None,
        "target": body[1] if len(body) > 1 else None,
        "payload": body[2:] if len(body) >= 2 else b"",
    }


class _GatewayClient:
    def __init__(
        self,
        host: str,
        local_ip: str = "",
        *,
        port: int | None = None,
        source: int = TESTER_ADDRESS,
        target: int = HU_ADDRESS,
        timeout: float = 8.0,
    ) -> None:
        self.host = host
        self.port = DEFAULT_TCP_PORT if port is None else int(port)
        self.local_ip = local_ip
        self.source = source
        self.target = target
        self.timeout = float(timeout)
        self.sock: socket.socket | None = None

    def connect(self) -> None:
        kwargs: dict[str, Any] = {}
        if self.local_ip:
            kwargs["source_address"] = (self.local_ip, 0)
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout, **kwargs)
            self.sock.settimeout(self.timeout)
        except OSError as exc:
            if self.sock is not None:
                self.close()
            raise _TransportError(
                "Cannot connect to gateway %s:%d: %s" % (self.host, self.port, exc)
            ) from exc

    def close(self) -> None:
        sock, self.sock = self.sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _send(self, payload: bytes) -> None:
        if self.sock is None:
            raise _TransportError("Not connected to the gateway")
        try:
            self.sock.sendall(_hsfz_frame(self.source, self.target, payload))
        except OSError as exc:
            raise _TransportError("Sending to the gateway failed: %s" % exc) from exc

    def request(self, payload: bytes, timeout: float | None = None) -> bytes:
        if not payload:
            raise CodingError("Empty UDS request")
        if self.sock is None:
            raise _TransportError("Not connected to the gateway")
        effective = max(0.05, float(self.timeout if timeout is None else timeout))
        self._send(payload)
        started = time.monotonic()
        deadline = started + effective
        hard_deadline = started + max(120.0, effective * 4.0)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                frame = _read_hsfz(self.sock, remaining)
            except socket.timeout:
                break
            except OSError as exc:
                raise _TransportError("Receiving from the gateway failed: %s" % exc) from exc
            if frame["control"] != CTRL_DIAG:
                continue
            response = frame["payload"]
            if not isinstance(response, bytes) or not response:
                continue
            if response == payload:
                continue
            if len(response) >= 3 and response[0] == 0x7F and response[2] == 0x78:
                if time.monotonic() >= hard_deadline:
                    break
                deadline = max(deadline, min(time.monotonic() + max(8.0, effective), hard_deadline))
                continue
            return response
        raise _TransportError("Timed out waiting for UDS response to service 0x%02X" % payload[0])

    def request_uds(self, payload: bytes, timeout: float | None = None) -> bytes:
        response = self.request(payload, timeout=timeout)
        if response and response[0] == 0x7F:
            if len(response) < 3:
                raise _TransportError("Incomplete negative UDS response")
            raise _UdsNrc(response[1], response[2])
        return response

    def start_session(self, subfunction: int) -> bytes:
        response = self.request_uds(bytes((0x10, subfunction)))
        if len(response) < 2 or response[0] != 0x50 or response[1] != subfunction:
            raise _TransportError("Unexpected response to session control 0x%02X" % subfunction)
        return response

    def read_vin(self) -> str:
        # Best effort: an unsupported F190 or a malformed/short answer must
        # not prevent reading and verifying the coding data.
        try:
            response = self.request_uds(bytes((0x22, 0xF1, 0x90)))
        except CodingError:
            return ""
        if len(response) < 3 or response[:3] != b"\x62\xF1\x90":
            return ""
        raw = response[3:]
        if len(raw) < 17:
            return ""
        return raw[:17].decode("ascii", "replace").strip("\x00 ")

    def read_did(self, did: int, expected_len: int) -> bytes:
        response = self.request_uds(bytes((0x22, did >> 8, did & 0xFF)))
        if len(response) < 3 or response[:3] != bytes((0x62, did >> 8, did & 0xFF)):
            raise _TransportError("Unexpected response for DID 0x%04X" % did)
        data = response[3:]
        if len(data) != expected_len:
            raise CodingError("DID 0x%04X: received %d bytes, expected %d" % (did, len(data), expected_len))
        return data

    def write_did(self, did: int, data: bytes) -> bytes:
        response = self.request_uds(bytes((0x2E, did >> 8, did & 0xFF)) + bytes(data))
        if len(response) < 3 or response[:3] != bytes((0x6E, did >> 8, did & 0xFF)):
            raise _TransportError("Unexpected response when writing DID 0x%04X" % did)
        return response

    def request_seed(self, level: int, tester_id: int) -> bytes:
        response = self.request_uds(bytes((0x27, level)) + tester_id.to_bytes(4, "big"))
        if len(response) != 2 + SEED_LEN or response[:2] != bytes((0x67, level)):
            raise _TransportError("Unexpected seed response")
        return response[2:]

    def send_key(self, level: int, key_payload: bytes) -> bytes:
        response = self.request_uds(bytes((0x27, level + 1)) + key_payload)
        if len(response) < 2 or response[:2] != bytes((0x67, level + 1)):
            raise _TransportError("Unexpected SecurityAccess response")
        return response

    def check_coding_signature(self) -> bytes:
        response = self.request_uds(bytes((0x31, 0x01, 0x0F, 0x01)))
        if len(response) < 4 or response[:4] != b"\x71\x01\x0F\x01":
            raise _TransportError("Unexpected response to CheckCodingSignature")
        status = response[4:]
        if status and any(status):
            raise CodingError(
                "Coding signature check was rejected by the head unit (status %s)"
                % status[:8].hex().upper()
            )
        return response

    def reset_best_effort(self) -> bytes:
        if self.sock is None:
            return b""
        reset = bytes((0x11, 0x01))
        try:
            self._send(reset)
        except CodingError:
            return b""
        deadline = time.monotonic() + RESET_RESPONSE_TIMEOUT
        while time.monotonic() < deadline:
            try:
                frame = _read_hsfz(self.sock, max(0.05, deadline - time.monotonic()))
            except (OSError, CodingError):
                return b""
            if frame["control"] != CTRL_DIAG:
                continue
            response = frame["payload"]
            if not isinstance(response, bytes) or not response or response == reset:
                continue
            return response
        return b""


# --------------------------------------------------------------------------- #
# Backup, read/verify state and write sequence
# --------------------------------------------------------------------------- #
def _stamp() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _read_coding_state(client: _GatewayClient) -> tuple[dict[int, bytes], bytes]:
    groups: dict[int, bytes] = {}
    for did in CONTENT_DIDS + (SIG_DID,):
        groups[did] = client.read_did(did, DID_LENGTHS[did])
    cps = client.read_did(CPS_DID, DID_LENGTHS[CPS_DID])
    return groups, cps


def _save_backup(
    directory: Path,
    gateway: str,
    vin: str,
    groups: Mapping[int, bytes],
    cps: bytes,
    signature_valid: bool,
) -> Path:
    clean = _clean_groups(groups)
    if not isinstance(cps, (bytes, bytearray)) or len(cps) != DID_LENGTHS[CPS_DID]:
        raise CodingError("CPS must be %d bytes before saving a backup" % DID_LENGTHS[CPS_DID])
    base = Path(directory).expanduser()
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CodingError("Cannot create backup directory %s: %s" % (base, exc)) from exc
    payload = {
        "format": BACKUP_FORMAT,
        "created": _stamp(),
        "gateway": gateway,
        "vin": vin,
        "groups": {("%04X" % did): clean[did].hex() for did in CONTENT_DIDS + (SIG_DID,)},
        "cps": bytes(cps).hex(),
        "signature_valid": bool(signature_valid),
    }
    text = json.dumps(payload, indent=2) + "\n"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    counter = 0
    while True:
        suffix = "_%d" % counter if counter else ""
        path = base / ("entrynav_original_%s%s.json" % (stamp, suffix))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        try:
            descriptor = os.open(str(path), flags, 0o600)
        except FileExistsError:
            counter += 1
            continue
        except OSError as exc:
            raise CodingError("Cannot create backup file %s: %s" % (path, exc)) from exc
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        except OSError as exc:
            try:
                path.unlink()
            except OSError:
                pass
            raise CodingError("Cannot write backup file %s: %s" % (path, exc)) from exc
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path


def _load_backup(backup_path: Path, ncd_key: _RsaKey) -> tuple[dict[int, bytes], bytes, str]:
    path = Path(backup_path).expanduser()
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise CodingError("Backup cannot be read: %s: %s" % (path, exc)) from exc
    if size > MAX_BACKUP_BYTES:
        raise CodingError("Backup file is unexpectedly large: %s" % path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CodingError("Backup cannot be read: %s: %s" % (path, exc)) from exc
    try:
        raw = json.loads(text)
    except ValueError:
        raise CodingError("Backup is not valid JSON: %s" % path) from None
    if not isinstance(raw, Mapping):
        raise CodingError("Backup must contain a JSON object")
    if raw.get("format") != BACKUP_FORMAT:
        raise CodingError("Unsupported backup format in %s" % path)
    raw_groups = raw.get("groups")
    if not isinstance(raw_groups, Mapping):
        raise CodingError("Backup contains no 'groups' object")
    parsed: dict[int, bytes] = {}
    for key_text, value in raw_groups.items():
        if not isinstance(key_text, str) or not isinstance(value, str):
            raise CodingError("Backup group entries must be DID/hex strings")
        try:
            did = int(key_text, 16)
        except ValueError:
            raise CodingError("Backup contains an invalid group key %r" % key_text) from None
        if did in parsed:
            raise CodingError("Backup contains duplicate group 0x%04X" % did)
        try:
            parsed[did] = bytes.fromhex(value)
        except ValueError:
            raise CodingError("Backup group 0x%04X is not valid hexadecimal" % did) from None
    clean: dict[int, bytes] = {}
    for did in CONTENT_DIDS + (SIG_DID,):
        if did not in parsed:
            raise CodingError("Backup is missing group 0x%04X" % did)
        data = parsed[did]
        if len(data) != DID_LENGTHS[did]:
            raise CodingError(
                "Backup group 0x%04X: length %d, expected %d" % (did, len(data), DID_LENGTHS[did])
            )
        clean[did] = data
    cps_text = raw.get("cps")
    if not isinstance(cps_text, str):
        raise CodingError("Backup is missing CPS data")
    try:
        cps = bytes.fromhex(cps_text)
    except ValueError:
        raise CodingError("Backup CPS is not valid hexadecimal") from None
    if len(cps) != DID_LENGTHS[CPS_DID]:
        raise CodingError("Backup CPS must be %d bytes, got %d" % (DID_LENGTHS[CPS_DID], len(cps)))
    content = b"".join(clean[did] for did in CONTENT_DIDS)
    if not verify_wire(clean[SIG_DID], ncd_digest(content), ncd_key):
        raise CodingError("Backup signature is invalid for the loaded NCD public key: %s" % path)
    vin = raw.get("vin")
    return clean, cps, vin if isinstance(vin, str) else ""


def _enter_coding_session(client: _GatewayClient, progress: ProgressCallback | None) -> None:
    deadline = time.monotonic() + SESSION_RETRY_SECONDS
    while True:
        try:
            client.start_session(0x41)
            return
        except _UdsNrc as exc:
            if exc.nrc != 0x22:
                raise
            if time.monotonic() >= deadline:
                raise CodingError("Coding session 10 41 was not released in time (NRC 0x22)") from exc
            _emit(progress, "Coding session not ready (NRC 0x22); retrying")
            time.sleep(SESSION_RETRY_DELAY)


def _write_sequence(
    client: _GatewayClient,
    groups: Mapping[int, bytes],
    cps: bytes,
    l3_key: _RsaKey,
    ncd_key: _RsaKey,
    *,
    progress: ProgressCallback | None,
    verify_readback: bool,
) -> None:
    clean = _clean_groups(groups)
    content = b"".join(clean[did] for did in CONTENT_DIDS)
    if not verify_wire(clean[SIG_DID], ncd_digest(content), ncd_key):
        raise CodingError("Refusing to write: NCD signature is invalid for the loaded NCD public key")
    if not isinstance(cps, (bytes, bytearray)) or len(cps) != DID_LENGTHS[CPS_DID]:
        raise CodingError("CPS must be %d bytes, got %d" % (DID_LENGTHS[CPS_DID], len(cps) if isinstance(cps, (bytes, bytearray)) else -1))
    committed = False
    try:
        _emit(progress, "Entering extended diagnostic session (10 03)")
        client.start_session(0x03)
        _enter_coding_session(client, progress)
        _emit(progress, "Requesting security seed (27 01)")
        seed = client.request_seed(0x01, TESTER_ID)
        _emit(progress, "Sending security key (27 02)")
        client.send_key(0x01, sign_l3(seed, l3_key, TESTER_ID))
        for did in CONTENT_DIDS + (SIG_DID,):
            _emit(progress, "Writing DID 0x%04X (%d bytes)" % (did, len(clean[did])))
            client.write_did(did, clean[did])
        if verify_readback:
            _emit(progress, "Reading coding data back for verification")
            for did in CONTENT_DIDS + (SIG_DID,):
                if client.read_did(did, DID_LENGTHS[did]) != clean[did]:
                    raise CodingError("Readback mismatch for DID 0x%04X" % did)
        _emit(progress, "Checking coding signature (31 01 0F 01)")
        client.check_coding_signature()
        _emit(progress, "Writing CPS (2E 37 FE)")
        client.write_did(CPS_DID, bytes(cps))
        committed = True
    except BaseException as exc:
        if not committed:
            _emit(progress, "Coding failed before CPS; sending best-effort reset (11 01)")
            try:
                client.reset_best_effort()
            except BaseException:
                pass
        if isinstance(exc, CodingError):
            raise
        if isinstance(exc, Exception):
            raise CodingError("Coding sequence failed: %s" % exc) from exc
        raise
    _emit(progress, "Resetting head unit (11 01)")
    try:
        client.reset_best_effort()
    except Exception:
        pass


def _clip(text: str, limit: int = 220) -> str:
    compact = " ".join(str(text).split())
    if len(compact) <= limit:
        return compact
    return compact[: max(0, limit - 3)] + "..."


def _seconds_arg(value: Any, default: float, name: str, *, allow_zero: bool = False) -> float:
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CodingError("%s must be a number" % name)
    number = float(value)
    if number != number or (number < 0 if allow_zero else number <= 0):
        raise CodingError(
            "%s must be %s" % (name, "zero or positive" if allow_zero else "positive")
        )
    return number


def _verification_matches(
    groups: Mapping[int, bytes],
    cps: bytes,
    expected_groups: Mapping[int, bytes],
    expected_cps: bytes,
    ncd_key: _RsaKey,
) -> tuple[bool, str]:
    expected_hutr = expected_groups[HUTR_DID][HUTR_OFFSET]
    actual_hutr = groups[HUTR_DID][HUTR_OFFSET]
    if actual_hutr != expected_hutr:
        return False, "HUTR is 0x%02X, expected 0x%02X" % (actual_hutr, expected_hutr)
    content = b"".join(groups[did] for did in CONTENT_DIDS)
    if not verify_wire(groups[SIG_DID], ncd_digest(content), ncd_key):
        return False, "NCD signature is invalid for the loaded NCD public key"
    if cps != expected_cps:
        return False, "CPS differs from the expected value"
    for did in CONTENT_DIDS + (SIG_DID,):
        if groups[did] != expected_groups[did]:
            return False, "DID 0x%04X differs from the expected data" % did
    return True, "HUTR=0x%02X, NCD signature valid, CPS matches, full data matches" % expected_hutr


def _verify_coding_once(
    gateway: str,
    local_ip: str,
    timeout: float,
    ncd_key: _RsaKey,
    expected_groups: Mapping[int, bytes],
    expected_cps: bytes,
    *,
    verify_timeout: float,
    progress: ProgressCallback | None,
    label: str,
) -> tuple[bool, str]:
    """Reconnect with a bounded wait, read the coding once and verify it.

    Only the connection establishment is retried while the head unit reboots.
    A read failure or a data mismatch ends this verification test immediately;
    the caller decides whether a second test is allowed.  No write or reset is
    ever sent here.
    """
    deadline = time.monotonic() + verify_timeout
    last_error = "head unit did not reconnect within %.1f s" % verify_timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, last_error
        attempt_timeout = max(0.05, min(timeout, remaining))
        client = _GatewayClient(gateway, local_ip=local_ip, timeout=attempt_timeout)
        try:
            client.connect()
        except Exception as exc:
            last_error = _clip(str(exc), 200)
            client.close()
        else:
            try:
                groups, cps = _read_coding_state(client)
            except Exception as exc:
                return False, _clip(str(exc), 200)
            finally:
                client.close()
            return _verification_matches(groups, cps, expected_groups, expected_cps, ncd_key)
        if time.monotonic() >= deadline:
            return False, last_error
        _emit(progress, "%s: waiting for the head unit (%s)" % (label, last_error))
        time.sleep(max(0.01, min(VERIFY_POLL_INTERVAL, deadline - time.monotonic())))


def _verify_post_write(
    gateway: str,
    local_ip: str,
    timeout: float,
    ncd_key: _RsaKey,
    expected_groups: Mapping[int, bytes],
    expected_cps: bytes,
    *,
    verify_timeout: float,
    verify_retry_delay: float,
    progress: ProgressCallback | None,
) -> tuple[bool, int, list[str], str]:
    reasons: list[str] = []
    for attempt in (1, 2):
        _emit(progress, "Post-write verification test %d/2" % attempt)
        try:
            ok, reason = _verify_coding_once(
                gateway,
                local_ip,
                timeout,
                ncd_key,
                expected_groups,
                expected_cps,
                verify_timeout=verify_timeout,
                progress=progress,
                label="Post-write verification test %d" % attempt,
            )
        except Exception as exc:
            ok, reason = False, _clip("verification error: %s" % exc, 200)
        if ok:
            return True, attempt, reasons, reason
        reason = _clip(reason, 200)
        reasons.append(reason)
        _emit(progress, "Post-write verification test %d failed: %s" % (attempt, reason))
        if attempt == 1 and verify_retry_delay > 0:
            _emit(
                progress,
                "Waiting %.1f s before the second post-write verification test" % verify_retry_delay,
            )
            time.sleep(verify_retry_delay)
    return False, 2, reasons, reasons[-1] if reasons else "verification failed"


def _connect_with_wait(
    gateway: str,
    local_ip: str,
    timeout: float,
    *,
    connect_timeout: float,
    progress: ProgressCallback | None,
    label: str,
) -> "_GatewayClient":
    """Connect while a rebooted head unit is unreachable, bounded by time.

    Only connection establishment is retried.  The caller performs the write
    or read exactly once after this returns; a failure there is not retried.
    """
    deadline = time.monotonic() + connect_timeout
    last_error = "head unit did not reconnect within %.1f s" % connect_timeout
    attempt = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CodingError("%s: %s" % (label, last_error))
        attempt += 1
        attempt_timeout = max(0.05, min(timeout, remaining))
        client = _GatewayClient(gateway, local_ip=local_ip, timeout=attempt_timeout)
        try:
            client.connect()
            return client
        except Exception as exc:
            last_error = _clip(str(exc), 200)
            client.close()
        if time.monotonic() >= deadline:
            raise CodingError("%s: %s" % (label, last_error))
        _emit(
            progress,
            "%s: connection attempt %d failed (%s); waiting for the head unit to reconnect"
            % (label, attempt, last_error),
        )
        time.sleep(max(0.01, min(VERIFY_POLL_INTERVAL, deadline - time.monotonic())))


@dataclass(frozen=True)
class _RestoreOutcome:
    ok: bool
    stage: str
    detail: str
    verification: str


def _restore_from_backup(
    backup_path: Path | str,
    gateway: str,
    local_ip: str,
    timeout: float,
    l3_key: _RsaKey,
    ncd_key: _RsaKey,
    *,
    verify_timeout: float,
    progress: ProgressCallback | None,
) -> _RestoreOutcome:
    """Write the saved backup back, reset and verify the restored data once."""
    backup = Path(backup_path).expanduser()
    _emit(progress, "Fallback: restoring original coding and CPS from backup %s" % backup)
    try:
        groups, cps, _vin = _load_backup(backup, ncd_key)
    except Exception as exc:
        return _RestoreOutcome(False, "backup", _clip(str(exc), 240), "")
    try:
        client = _connect_with_wait(
            gateway,
            local_ip,
            timeout,
            connect_timeout=verify_timeout,
            progress=progress,
            label="Restore connection",
        )
    except Exception as exc:
        return _RestoreOutcome(False, "connect", _clip(str(exc), 240), "")
    try:
        _write_sequence(
            client,
            groups,
            cps,
            l3_key,
            ncd_key,
            progress=progress,
            verify_readback=False,
        )
    except Exception as exc:
        return _RestoreOutcome(False, "write", _clip(str(exc), 240), "")
    finally:
        client.close()
    _emit(progress, "Verifying the restored coding on the head unit")
    try:
        ok, reason = _verify_coding_once(
            gateway,
            local_ip,
            timeout,
            ncd_key,
            groups,
            cps,
            verify_timeout=verify_timeout,
            progress=progress,
            label="Restore verification",
        )
    except Exception as exc:
        ok, reason = False, _clip(str(exc), 240)
    reason = _clip(reason, 240)
    if not ok:
        return _RestoreOutcome(False, "verify", reason, "restore verification failed: %s" % reason)
    return _RestoreOutcome(True, "", "", "restore verified: %s" % reason)


def _failure_state(
    message: str,
    *,
    vin: str,
    backup: Path | str,
    hutr: int | None,
    signature_valid: bool,
    verification: str,
    verification_attempts: int,
    restored: bool,
    fallback: str,
) -> dict[str, Any]:
    return {
        "available": True,
        "status": "error",
        "message": "",
        "error": message,
        "vin": vin,
        "backup": str(backup) if backup else "",
        "hutr": hutr,
        "signature_valid": bool(signature_valid),
        "verified": False,
        "verification": _clip(verification, 400),
        "verification_attempts": int(verification_attempts),
        "restored": bool(restored),
        "fallback": _clip(fallback, 300),
        "updated": _stamp(),
    }


def _restore_success_sentence(outcome: _RestoreOutcome, backup: Path | str) -> str:
    return "Original coding and CPS were restored from backup %s and the restore was verified (%s)." % (
        backup,
        outcome.verification,
    )


def _restore_failure_sentence(outcome: _RestoreOutcome, backup: Path | str) -> str:
    if outcome.stage == "backup":
        return "Automatic restore from backup %s failed because the backup could not be loaded: %s." % (
            backup,
            outcome.detail,
        )
    if outcome.stage == "verify":
        return (
            "The automatic restore from backup %s was written but the restore verification failed: %s."
            % (backup, outcome.detail)
        )
    return "Automatic restore from backup %s failed: %s." % (backup, outcome.detail)


def _restore_failure_fallback(outcome: _RestoreOutcome) -> str:
    if outcome.stage == "backup":
        return "restore failed: backup could not be loaded"
    if outcome.stage == "verify":
        return "restore verification failed: %s" % outcome.detail
    return "restore failed: %s" % outcome.detail


def _validate_connection_args(gateway: str, local_ip: str, timeout: float) -> None:
    if not isinstance(gateway, str) or not gateway.strip():
        raise CodingError("gateway IP is required")
    if not isinstance(local_ip, str):
        raise CodingError("local_ip must be a string")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (timeout > 0):
        raise CodingError("timeout must be a positive number")


def _finished_state(
    status: str,
    message: str,
    vin: str,
    backup: Path | str,
    hutr: int | None,
    signature_valid: bool,
    *,
    verified: bool = False,
    verification: str = "",
    verification_attempts: int = 0,
    restored: bool = False,
    fallback: str = "",
) -> dict[str, Any]:
    return {
        "available": True,
        "status": status,
        "message": message,
        "error": "",
        "vin": vin,
        "backup": str(backup) if backup else "",
        "hutr": hutr,
        "signature_valid": bool(signature_valid),
        "verified": bool(verified),
        "verification": str(verification),
        "verification_attempts": int(verification_attempts),
        "restored": bool(restored),
        "fallback": str(fallback),
        "updated": _stamp(),
    }


# --------------------------------------------------------------------------- #
# Public operations
# --------------------------------------------------------------------------- #
def code_hutr(
    gateway: str,
    local_ip: str,
    backup_dir: Path,
    timeout: float = 8.0,
    progress: Callable[[str], None] | None = None,
    *,
    verify_readback: bool = False,
    verify_timeout: float | None = None,
    verify_retry_delay: float | None = None,
) -> dict[str, Any]:
    """Read and back up the coding, then set HUTR=1 (Hybrid) and write it.

    Raises ``CodingError`` on failure.  Failures before the CPS write trigger a
    best-effort ECU reset; the original backup is already on disk by then.
    After a successful write, verification reads the coding back twice at
    most.  If both tests fail, the original coding is restored from the backup
    and verified; failures of that fallback carry a rich ``CodingError.state``.
    """
    l3_key, ncd_key = _load_keys_checked()
    _validate_connection_args(gateway, local_ip, timeout)
    verify_timeout_s = _seconds_arg(verify_timeout, VERIFY_TIMEOUT, "verify_timeout")
    verify_retry_delay_s = _seconds_arg(
        verify_retry_delay, VERIFY_RETRY_DELAY, "verify_retry_delay", allow_zero=True
    )
    gateway = gateway.strip()
    try:
        backup_directory = Path(backup_dir).expanduser()
    except TypeError as exc:
        raise CodingError("backup_dir must be a path") from exc
    client = _GatewayClient(gateway, local_ip=local_ip, timeout=timeout)
    try:
        _emit(progress, "Connecting to gateway %s:%d" % (gateway, DEFAULT_TCP_PORT))
        client.connect()
        _emit(progress, "Reading VIN (F190, best effort)")
        vin = client.read_vin()
        _emit(progress, "Reading coding data (0x3000..0x3007, CPS 0x37FE)")
        groups, cps = _read_coding_state(client)
        _emit(progress, "Verifying existing NCD signature")
        content = b"".join(groups[did] for did in CONTENT_DIDS)
        if not verify_wire(groups[SIG_DID], ncd_digest(content), ncd_key):
            raise CodingError(
                "Existing NCD signature is invalid for the loaded NCD public key; nothing was written"
            )
        _emit(progress, "Saving backup")
        backup = _save_backup(backup_directory, gateway, vin, groups, cps, True)
        current = groups[HUTR_DID][HUTR_OFFSET]
        if current == 0x01:
            message = "HUTR is already 1 (hybrid); nothing was written"
            _emit(progress, message)
            return _finished_state(
                "already_hybrid",
                message,
                vin,
                backup,
                1,
                True,
                verified=True,
                verification="existing coding verified: HUTR=0x01, NCD signature valid",
                verification_attempts=0,
                restored=False,
                fallback="",
            )
        if current != 0x00:
            raise CodingError(
                "HUTR byte at 0x%04X:0x%02X is 0x%02X, expected 00 or 01; nothing was written"
                % (HUTR_DID, HUTR_OFFSET, current)
            )
        edited = _groups_with_new_signature(groups, ncd_key)
        _emit(progress, "HUTR=1 and new NCD signature prepared")
        write_error: Exception | None = None
        try:
            _write_sequence(
                client,
                edited,
                cps,
                l3_key,
                ncd_key,
                progress=progress,
                verify_readback=verify_readback,
            )
        except Exception as exc:
            write_error = exc if isinstance(exc, CodingError) else CodingError(
                "Coding sequence failed: %s" % exc
            )
        finally:
            client.close()

        if write_error is not None:
            outcome = _restore_from_backup(
                backup,
                gateway,
                local_ip,
                timeout,
                l3_key,
                ncd_key,
                verify_timeout=verify_timeout_s,
                progress=progress,
            )
            if outcome.ok:
                message = (
                    "Coding write failed: %s. %s The head unit is back on the original coding."
                    % (write_error, _restore_success_sentence(outcome, backup))
                )
                state = _failure_state(
                    message,
                    vin=vin,
                    backup=backup,
                    hutr=current,
                    signature_valid=True,
                    verification="post-write verification not reached: write sequence failed; "
                    + outcome.verification,
                    verification_attempts=0,
                    restored=True,
                    fallback="restored original coding and CPS from backup and verified the restore",
                )
            else:
                message = (
                    "Coding write failed: %s. %s The head unit may not be back on the original coding."
                    % (write_error, _restore_failure_sentence(outcome, backup))
                )
                state = _failure_state(
                    message,
                    vin=vin,
                    backup=backup,
                    hutr=None,
                    signature_valid=False,
                    verification="post-write verification not reached: write sequence failed; "
                    + (outcome.verification or outcome.detail),
                    verification_attempts=0,
                    restored=False,
                    fallback=_restore_failure_fallback(outcome),
                )
            raise CodingError(message, state=state)

        ok, attempts, reasons, verify_detail = _verify_post_write(
            gateway,
            local_ip,
            timeout,
            ncd_key,
            edited,
            cps,
            verify_timeout=verify_timeout_s,
            verify_retry_delay=verify_retry_delay_s,
            progress=progress,
        )
        failure_text = "; ".join(
            "test %d: %s" % (index + 1, reason) for index, reason in enumerate(reasons)
        )
        if ok:
            if attempts == 1:
                verification = "post-write verification passed on test 1: %s" % verify_detail
            else:
                first_failure = reasons[0] if reasons else "unknown"
                verification = (
                    "post-write verification passed on test 2 (test 1: %s): %s"
                    % (first_failure, verify_detail)
                )
            message = (
                "HUTR=1 written: NCD re-signed, coding check passed, CPS committed, head unit reset; "
                "post-write verification passed on test %d" % attempts
            )
            return _finished_state(
                "done",
                message,
                vin,
                backup,
                1,
                True,
                verified=True,
                verification=verification,
                verification_attempts=attempts,
                restored=False,
                fallback="",
            )

        verification_failure = "post-write verification failed on both tests (%s)" % failure_text
        _emit(progress, "Post-write verification failed; restoring the original coding from backup")
        outcome = _restore_from_backup(
            backup,
            gateway,
            local_ip,
            timeout,
            l3_key,
            ncd_key,
            verify_timeout=verify_timeout_s,
            progress=progress,
        )
        if outcome.ok:
            message = (
                "Post-write verification failed on both tests (%s). %s "
                "The head unit is back on the original coding."
                % (failure_text, _restore_success_sentence(outcome, backup))
            )
            state = _failure_state(
                message,
                vin=vin,
                backup=backup,
                hutr=current,
                signature_valid=True,
                verification=verification_failure + "; " + outcome.verification,
                verification_attempts=attempts,
                restored=True,
                fallback="restored original coding and CPS from backup and verified the restore",
            )
        else:
            message = (
                "Post-write verification failed on both tests (%s). %s "
                "The head unit may not be back on the original coding."
                % (failure_text, _restore_failure_sentence(outcome, backup))
            )
            state = _failure_state(
                message,
                vin=vin,
                backup=backup,
                hutr=None,
                signature_valid=False,
                verification=verification_failure
                + "; "
                + (
                    outcome.verification
                    if outcome.verification
                    else "restore failed: " + outcome.detail
                ),
                verification_attempts=attempts,
                restored=False,
                fallback=_restore_failure_fallback(outcome),
            )
        raise CodingError(message, state=state)
    except CodingError:
        raise
    except Exception as exc:
        raise CodingError("Coding failed: %s" % exc) from exc
    finally:
        client.close()


def restore_backup(
    backup_path: Path,
    gateway: str,
    local_ip: str,
    timeout: float = 8.0,
    progress: Callable[[str], None] | None = None,
    *,
    verify_readback: bool = False,
) -> dict[str, Any]:
    """Validate a backup and write its original coding data and CPS.

    The backup signature is checked locally before anything is sent.  On a
    write failure before CPS, a best-effort reset is sent and CodingError is
    raised; CPS is never written after a failed check.
    """
    l3_key, ncd_key = _load_keys_checked()
    _validate_connection_args(gateway, local_ip, timeout)
    gateway = gateway.strip()
    try:
        backup_file = Path(backup_path).expanduser()
    except TypeError as exc:
        raise CodingError("backup_path must be a path") from exc
    _emit(progress, "Loading backup %s" % backup_file)
    groups, cps, vin = _load_backup(backup_file, ncd_key)
    hutr = groups[HUTR_DID][HUTR_OFFSET]
    client = _GatewayClient(gateway, local_ip=local_ip, timeout=timeout)
    try:
        _emit(progress, "Connecting to gateway %s:%d" % (gateway, DEFAULT_TCP_PORT))
        client.connect()
        _write_sequence(
            client,
            groups,
            cps,
            l3_key,
            ncd_key,
            progress=progress,
            verify_readback=verify_readback,
        )
        message = "Backup restored: coding written, signature check passed, CPS committed, head unit reset"
        return _finished_state(
            "done",
            message,
            vin,
            str(backup_path),
            hutr,
            True,
            verified=False,
            verification="backup written; post-write readback not performed",
            verification_attempts=0,
            restored=True,
            fallback="",
        )
    except CodingError:
        raise
    except Exception as exc:
        raise CodingError("Restore failed: %s" % exc) from exc
    finally:
        client.close()
