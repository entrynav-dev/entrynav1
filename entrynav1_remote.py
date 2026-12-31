#!/usr/bin/env python3
"""PuTTY-based SSH helpers for the EntryNav1 legacy sshd.

The first developer's CLI used ``plink``/``pscp``; this module keeps that
transport for the consolidated tools.  Credentials are never embedded: the
root password comes from ``ENTRYNAV_ROOT_PASSWORD`` (or
``ENTRYNAV1_SSH_PASSWORD``), an optional password file, or an interactive
prompt.  The SSH host key is scanned with ``ssh-keyscan`` and pinned for the
lifetime of a session; pass ``hostkey="SHA256:..."`` to use a known key.
"""
from __future__ import annotations

import getpass
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

from entrynav1_uds import HU, HsfzClient, parse_hu_ip

PASSWORD_ENV = ("ENTRYNAV_ROOT_PASSWORD", "ENTRYNAV1_SSH_PASSWORD")
DEFAULT_PORT = 22


class RemoteError(RuntimeError):
    """A local SSH helper or a remote command failed."""


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


def _find_tool(explicit, *names):
    for name in (explicit,) + names:
        if not name:
            continue
        path = pathlib.Path(name)
        if path.is_file():
            return str(path)
        found = shutil.which(name)
        if found:
            return found
    return None


def find_plink(explicit=None):
    return _find_tool(
        explicit, "plink.exe", "plink", r"C:\Program Files\PuTTY\plink.exe"
    )


def find_pscp(explicit=None):
    return _find_tool(
        explicit, "pscp.exe", "pscp", r"C:\Program Files\PuTTY\pscp.exe"
    )


def root_password(password_file=None):
    """Return the root credential from a file, the environment, or a prompt."""
    if password_file:
        try:
            lines = pathlib.Path(password_file).expanduser().read_text(
                encoding="utf-8"
            ).splitlines()
        except OSError as exc:
            raise RemoteError("cannot read password file: %s" % exc) from exc
        if not lines or not lines[0].strip():
            raise RemoteError("password file is empty")
        return lines[0].strip()
    for name in PASSWORD_ENV:
        value = os.environ.get(name)
        if value:
            return value
    if not sys.stdin.isatty():
        raise RemoteError(
            "root password required: set ENTRYNAV_ROOT_PASSWORD (or "
            "ENTRYNAV1_SSH_PASSWORD), pass --password-file, or run interactively"
        )
    value = getpass.getpass("EntryNav1 root SSH password (not stored): ")
    if not value:
        raise RemoteError("empty SSH password")
    return value


def resolve_hostkey(host, port=DEFAULT_PORT, hostkey=None, timeout=15.0, log=print):
    """Return an SSH SHA256 host-key fingerprint for the unit."""
    if hostkey:
        return hostkey
    keyscan = shutil.which("ssh-keyscan")
    keygen = shutil.which("ssh-keygen")
    if not keyscan or not keygen:
        raise RemoteError(
            "ssh-keyscan/ssh-keygen not found; install OpenSSH or pass --hostkey"
        )
    try:
        scan = subprocess.run(
            [keyscan, "-T", "5", "-t", "rsa", "-p", str(port), host],
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RemoteError("ssh-keyscan timed out for %s" % host) from exc
    if b"ssh-" not in scan.stdout:
        raise RemoteError(
            "ssh-keyscan returned no RSA host key for %s (port %d)" % (host, port)
        )
    with tempfile.NamedTemporaryFile("wb", suffix=".known_hosts", delete=False) as handle:
        handle.write(scan.stdout)
        temp_path = pathlib.Path(handle.name)
    try:
        result = subprocess.run(
            [keygen, "-lf", str(temp_path), "-E", "sha256"],
            capture_output=True,
            timeout=timeout,
        )
        match = re.search(rb"(SHA256:[A-Za-z0-9+/=]+)", result.stdout)
        if not match:
            raise RemoteError("ssh-keygen could not read the scanned host key")
        fingerprint = match.group(1).decode()
    finally:
        try:
            temp_path.unlink()
        except OSError:
            pass
    log("SSH host key %s: %s" % (host, fingerprint))
    return fingerprint


class PuTTYSsh:
    """One SSH host accessed through PuTTY's ``plink`` and ``pscp``."""

    def __init__(
        self,
        host,
        password,
        *,
        port=DEFAULT_PORT,
        user="root",
        hostkey=None,
        plink=None,
        pscp=None,
        log=print,
    ):
        self.host = host
        self.port = int(port)
        self.user = user
        self.password = password
        self.log = log or (lambda message: None)
        self.plink = find_plink(plink)
        self.pscp = find_pscp(pscp)
        if not self.plink or not self.pscp:
            raise RemoteError(
                "PuTTY plink and pscp are required (or pass --plink/--pscp)"
            )
        self.hostkey = resolve_hostkey(self.host, self.port, hostkey, log=self.log)

    def _plink_args(self):
        return [
            self.plink,
            "-batch",
            "-hostkey",
            self.hostkey,
            "-pw",
            self.password,
            "-P",
            str(self.port),
        ]

    def _pscp_args(self):
        return [
            self.pscp,
            "-batch",
            "-hostkey",
            self.hostkey,
            "-pw",
            self.password,
            "-P",
            str(self.port),
        ]

    def _remote(self):
        return "%s@%s" % (self.user, self.host)

    def run(self, command, timeout=60.0):
        """Run a shell script remotely and return decoded output."""
        with tempfile.NamedTemporaryFile(
            "w", suffix=".sh", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(command.rstrip() + "\n")
            script = pathlib.Path(handle.name)
        try:
            result = subprocess.run(
                self._plink_args() + [self._remote(), "-m", str(script)],
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                124,
                (exc.stdout or b"").decode("utf-8", "replace"),
                "plink timed out after %.0f s" % timeout,
            )
        finally:
            try:
                script.unlink()
            except OSError:
                pass
        return CommandResult(
            result.returncode,
            result.stdout.decode("utf-8", "replace"),
            result.stderr.decode("utf-8", "replace"),
        )

    def download(self, remote_path, timeout=120.0):
        """Return the remote file's exact bytes."""
        with tempfile.TemporaryDirectory(prefix="entrynav1-download-") as td:
            local = pathlib.Path(td) / "file.bin"
            try:
                result = subprocess.run(
                    self._pscp_args()
                    + ["%s:%s" % (self._remote(), remote_path), str(local)],
                    capture_output=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired as exc:
                raise RemoteError("pscp download timed out: %s" % remote_path) from exc
            if result.returncode != 0:
                error = result.stderr.decode("utf-8", "replace")[-500:]
                raise RemoteError("pscp download failed: %s: %s" % (remote_path, error))
            return local.read_bytes()

    def upload(self, remote_path, data, mode=0o644, timeout=120.0):
        """Upload bytes via pscp and install them atomically enough for our use."""
        token = "%d-%d" % (os.getpid(), int(time.time() * 1000))
        remote_temp = "/tmp/.entrynav1-upload-%s" % token
        with tempfile.TemporaryDirectory(prefix="entrynav1-upload-") as td:
            local = pathlib.Path(td) / "file.bin"
            local.write_bytes(data)
            try:
                result = subprocess.run(
                    self._pscp_args()
                    + [str(local), "%s:%s" % (self._remote(), remote_temp)],
                    capture_output=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired as exc:
                raise RemoteError("pscp upload timed out: %s" % remote_path) from exc
            if result.returncode != 0:
                error = result.stderr.decode("utf-8", "replace")[-500:]
                raise RemoteError("pscp upload failed: %s: %s" % (remote_path, error))
        script = (
            "cat %(temp)s > %(dest)s; rc=$?; "
            "if [ $rc -eq 0 ]; then chmod %(mode)o %(dest)s; rc=$?; fi; "
            "rm -f %(temp)s; exit $rc"
            % {
                "temp": _quote(remote_temp),
                "dest": _quote(remote_path),
                "mode": int(mode),
            }
        )
        result = self.run(script, timeout=timeout)
        if result.returncode != 0:
            raise RemoteError(
                "remote install failed: %s: %s"
                % (remote_path, (result.stderr or result.stdout).strip()[-500:])
            )


def _quote(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


def make_ssh(
    host,
    password,
    *,
    port=DEFAULT_PORT,
    hostkey=None,
    plink=None,
    pscp=None,
    log=print,
):
    return PuTTYSsh(
        host,
        password,
        port=port,
        hostkey=hostkey,
        plink=plink,
        pscp=pscp,
        log=log,
    )


def run(ssh, command, timeout=60.0):
    """Compatibility wrapper returning (returncode, stdout, stderr)."""
    result = ssh.run(command, timeout=timeout)
    return result.returncode, result.stdout, result.stderr


def upload(ssh, remote_path, data, mode=0o644, timeout=120.0):
    ssh.upload(remote_path, data, mode=mode, timeout=timeout)


def download(ssh, remote_path, timeout=120.0):
    return ssh.download(remote_path, timeout=timeout)


def read_hu_ip(gateway, local_ip=None, timeout=3.0, tester=0xF4):
    with HsfzClient(gateway, local_ip, timeout=timeout, pending_timeout=8.0,
                    tester=tester) as client:
        response = client.request(HU, bytes.fromhex("22 17 2A"), bytes.fromhex("62 17 2A"))
    return parse_hu_ip(response)


def wait_for_ssh(gateway, local_ip=None, timeout=300.0, interval=1.5, tester=0xF4,
                 log=print):
    """Poll the HU's UDS IP until TCP 22 opens; return the address or fail."""
    started = time.monotonic()
    last = "no contact"
    next_report = started
    while time.monotonic() - started < timeout:
        try:
            ip = read_hu_ip(gateway, local_ip, timeout=3.0, tester=tester)
            if ip and ip != "0.0.0.0":
                source = (local_ip, 0) if local_ip else None
                sock = socket.create_connection((ip, 22), timeout=1.5, source_address=source)
                sock.close()
                log("SSH window: %s after %.1f s" % (ip, time.monotonic() - started))
                return ip
            last = "HU IP %s" % ip
        except Exception as exc:  # noqa: BLE001 - polling a booting ECU
            last = "%s: %s" % (type(exc).__name__, exc)
        now = time.monotonic()
        if now >= next_report:
            log("waiting for SSH window: %s" % last)
            next_report = now + 10.0
        time.sleep(interval)
    raise RemoteError(
        "SSH did not come up within %.0f s (%s)" % (timeout, last)
    )
