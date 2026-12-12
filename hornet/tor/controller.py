"""Minimal Tor control-port client (no `stem` dependency).

Implements just enough of the control protocol to be genuinely useful:

    AUTHENTICATE            password / cookie / null
    SIGNAL NEWNYM           force a new circuit (new exit IP)
    GETINFO status/...      bootstrap phase, circuit status, version
    SETCONF / GETCONF       stream isolation & exit-node pinning
    GETINFO circuit-status  dump live circuits for the report

Protocol reference: https://spec.torproject.org/control-spec/
"""
from __future__ import annotations

import binascii
import hashlib
import hmac
import os
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from ..errors import TorError


COOKIE_FILE_CANDIDATES = [
    "/run/tor/control.authcookie",
    "/var/run/tor/control.authcookie",
    "/var/lib/tor/control_auth_cookie",
    "/usr/local/var/lib/tor/control_auth_cookie",
]


@dataclass
class Circuit:
    circuit_id: str
    status: str
    path: List[str]
    purpose: str = ""
    raw: str = ""

    @property
    def exit_node(self) -> str:
        return self.path[-1] if self.path else ""

    @property
    def is_built(self) -> bool:
        return self.status.upper().startswith("BUILT")


class TorController:
    """Talks to the Tor daemon's ControlPort."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9051,
        password: str = "",
        cookie_path: Optional[str] = None,
        timeout: float = 8.0,
    ) -> None:
        self.host = host
        self.port = port
        self.password = password
        self.cookie_path = cookie_path
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._buffer = b""

    # ------------------------------------------------------------------ #
    #  Connection management
    # ------------------------------------------------------------------ #
    def connect(self) -> "TorController":
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise TorError(
                f"Cannot reach Tor control port {self.host}:{self.port} ({exc}). "
                "Enable it with 'ControlPort 9051' + 'CookieAuthentication 1' in torrc."
            ) from exc
        self._buffer = b""
        self._authenticate()
        return self

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._send_raw("QUIT")
            except Exception:
                pass
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> "TorController":
        return self.connect()

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # ------------------------------------------------------------------ #
    #  Wire helpers
    # ------------------------------------------------------------------ #
    def _send_raw(self, line: str) -> str:
        if self._sock is None:
            raise TorError("control connection is not open")
        self._sock.sendall((line + "\r\n").encode())
        return self._read_reply()

    def _read_line(self) -> str:
        if self._sock is None:
            raise TorError("control connection is not open")
        while b"\r\n" not in self._buffer:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise TorError("control connection closed by Tor")
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\r\n", 1)
        return line.decode("utf-8", "replace")

    def _read_reply(self) -> str:
        """Read a full reply honoring multi-line `250+key=` blocks."""
        lines: List[str] = []
        while True:
            line = self._read_line()
            # Multi-line data block: 250+key=  ... 250 OK / 250 .
            if len(line) > 4 and line[3] == "+":
                lines.append(line)
                while True:
                    data_line = self._read_line()
                    lines.append(data_line)
                    if data_line in (".", "250 OK", "250 closing connection"):
                        break
                if lines[-1] == ".":
                    continue
                break
            lines.append(line)
            if len(line) >= 3 and line[0].isdigit() and line[3:4] != "-":
                break
        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    #  Authentication
    # ------------------------------------------------------------------ #
    def _authenticate(self) -> None:
        protocol_info = self._send_raw("PROTOCOLINFO 1")
        methods = self._parse_methods(protocol_info)
        cookie_path = self.cookie_path or self._cookie_from_protocolinfo(protocol_info)

        if self.password:
            reply = self._send_raw(f'AUTHENTICATE "{self.password}"')
            self._check(reply, "password authentication")
            return
        if "COOKIE" in methods and cookie_path:
            cookie = self._read_cookie(cookie_path)
            reply = self._send_raw("AUTHENTICATE " + binascii.hexlify(cookie).decode())
            self._check(reply, "cookie authentication")
            return
        if "NULL" in methods:
            reply = self._send_raw("AUTHENTICATE")
            self._check(reply, "null authentication")
            return
        if "HASHEDPASSWORD" in methods:
            raise TorError(
                "Tor requires a hashed control password. Put it in config tor.control_password."
            )
        raise TorError("No usable authentication method offered by Tor control port.")

    @staticmethod
    def _parse_methods(protocol_info: str) -> List[str]:
        methods: List[str] = []
        for line in protocol_info.splitlines():
            if "AUTH METHODS=" in line:
                payload = line.split("AUTH METHODS=", 1)[1].split()[0]
                methods.extend(payload.split(","))
        return methods

    @staticmethod
    def _cookie_from_protocolinfo(protocol_info: str) -> Optional[str]:
        for line in protocol_info.splitlines():
            if "COOKIEFILE=" in line:
                raw = line.split("COOKIEFILE=", 1)[1]
                raw = raw.split('"')[1] if '"' in raw else raw.split()[0]
                return raw
        return None

    @staticmethod
    def _read_cookie(path: str) -> bytes:
        candidate = Path(path)
        if candidate.exists():
            return candidate.read_bytes()
        for fallback in COOKIE_FILE_CANDIDATES:
            if Path(fallback).exists():
                return Path(fallback).read_bytes()
        raise TorError(f"Tor auth cookie not readable at {path}. Run with sudo or set a password.")

    @staticmethod
    def _check(reply: str, what: str) -> None:
        if not reply.lstrip().startswith("250"):
            raise TorError(f"{what} failed: {reply.strip()[:300]}")

    # ------------------------------------------------------------------ #
    #  High level commands
    # ------------------------------------------------------------------ #
    def signal_newnym(self) -> bool:
        """Ask Tor for a fresh circuit — the core of every IP-rotation tool."""
        reply = self._send_raw("SIGNAL NEWNYM")
        return reply.lstrip().startswith("250")

    def new_identity(self, wait: float = 0.0) -> bool:
        ok = self.signal_newnym()
        if wait:
            time.sleep(wait)
        return ok

    def bootstrap_phase(self) -> Tuple[int, str]:
        reply = self._send_raw("GETINFO status/bootstrap-phase")
        for line in reply.splitlines():
            if "PROGRESS=" in line:
                progress = int(line.split("PROGRESS=")[1].split()[0])
                summary = ""
                if "SUMMARY=" in line:
                    summary = line.split("SUMMARY=", 1)[1].strip('"')
                return progress, summary
        return 0, "unknown"

    def circuits(self) -> List[Circuit]:
        reply = self._send_raw("GETINFO circuit-status")
        circuits: List[Circuit] = []
        for line in reply.splitlines():
            if not line or line.startswith("250"):
                continue
            parts = line.strip().split()
            if len(parts) < 3:
                continue
            circuits.append(
                Circuit(
                    circuit_id=parts[0],
                    status=parts[1],
                    path=parts[2].split(","),
                    purpose=parts[3] if len(parts) > 3 else "",
                    raw=line.strip(),
                )
            )
        return circuits

    def built_circuits(self) -> List[Circuit]:
        return [c for c in self.circuits() if c.is_built]

    def version(self) -> str:
        reply = self._send_raw("GETINFO version")
        return reply.split("=", 1)[-1].strip() if "=" in reply else "unknown"

    def set_conf(self, **pairs: str) -> bool:
        if not pairs:
            return False
        assignments = " ".join(f'{k}="{v}"' if " " in str(v) else f"{k}={v}" for k, v in pairs.items())
        return self._send_raw(f"SETCONF {assignments}").lstrip().startswith("250")

    def get_conf(self, key: str) -> str:
        reply = self._send_raw(f"GETCONF {key}")
        return reply.strip()

    def new_circuit_for_stream_isolation(self, wait_build: float = 2.0) -> bool:
        """Close streams then rotate — pairs with SocksPort IsolateSOCKSAuth."""
        try:
            self._send_raw("SETCONF MaxCircuitDirtiness=1")
        except TorError:
            pass
        ok = self.signal_newnym()
        if wait_build:
            time.sleep(wait_build)
        return ok

    @staticmethod
    def hash_password(password: str) -> str:
        """Produce a HashedControlPassword value (16-byte salted S2K)."""
        salt = os.urandom(8)
        digest = hashlib.sha1(salt + password.encode()).digest()
        return "16:" + binascii.hexlify(salt).decode() + binascii.hexlify(digest).decode()

    def verify_password(self, hashed: str, password: str) -> bool:
        try:
            prefix, _, rest = hashed.partition(":")
            salt_hex, digest_hex = rest[:16], rest[16:]
            salt = binascii.unhexlify(salt_hex)
            expected = hashlib.sha1(salt + password.encode()).digest()
            return hmac.compare_digest(expected, binascii.unhexlify(digest_hex))
        except Exception:
            return False
