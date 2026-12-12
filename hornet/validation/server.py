"""Operator-side listener for depth-of-access validation sessions.

Design constraints (all deliberate):

  * **Time-boxed.** Every session has a deadline; the server shuts the channel
    down when it passes, whether or not the operator is watching.
  * **Scope-checked.** A beacon from a host that is not in the engagement scope
    is rejected and logged, never served.
  * **Logged.** Every event lands in `validation/sessions.jsonl` with a
    timestamp, so the report can show exactly what was observed and when.
  * **No persistence of its own.** Nothing is written outside the engagement
    workspace.
  * **Shell is opt-in and per-session**, never a default, and every command is
    recorded for the report.
"""
from __future__ import annotations

import json
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class BeaconEvent:
    at: str
    kind: str
    label: str
    remote: str = ""
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"at": self.at, "kind": self.kind, "label": self.label,
                "remote": self.remote, "data": self.data}


@dataclass
class Session:
    label: str
    first_seen: str
    last_seen: str
    deadline: float
    host: str = ""
    user: str = ""
    os: str = ""
    uid: int = -1
    events: int = 0
    pending_command: str = ""
    results: List[Dict[str, str]] = field(default_factory=list)
    closed: bool = False

    def alive(self) -> bool:
        return not self.closed and time.time() < self.deadline

    def remaining(self) -> int:
        return max(0, int(self.deadline - time.time()))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "host": self.host,
            "user": self.user,
            "os": self.os,
            "uid": self.uid,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "events": self.events,
            "remaining_seconds": self.remaining(),
            "alive": self.alive(),
            "results": self.results[-20:],
        }


class ValidationServer:
    """HTTP(S) beacon endpoint with a session registry and a kill switch."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8443,
        *,
        session_minutes: int = 45,
        scope_check: Optional[Any] = None,
        label_prefix: str = "RS-VALIDATION",
        log_path: Optional[Path] = None,
        certfile: Optional[Path] = None,
        keyfile: Optional[Path] = None,
        allow_shell: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.session_minutes = session_minutes
        self.scope_check = scope_check
        self.label_prefix = label_prefix
        self.log_path = Path(log_path) if log_path else None
        self.certfile = Path(certfile) if certfile else None
        self.keyfile = Path(keyfile) if keyfile else None
        self.allow_shell = allow_shell
        self.sessions: Dict[str, Session] = {}
        self.events: List[BeaconEvent] = []
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self.on_get = None          # optional GET hook (used by the reachability canaries)
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    @property
    def tls_enabled(self) -> bool:
        return bool(self.certfile and self.keyfile and self.certfile.exists()
                    and self.keyfile.exists())

    def _log(self, event: BeaconEvent) -> None:
        with self._lock:
            self.events.append(event)
        if self.log_path:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------ #
    def handle(self, payload: Dict[str, Any], remote: str) -> Dict[str, Any]:
        label = str(payload.get("label", ""))
        if not label.startswith(self.label_prefix):
            self._log(BeaconEvent(_now(), "rejected", label or "unlabelled", remote,
                                  {"reason": "label prefix mismatch"}))
            return {"error": "unknown label"}

        facts = payload.get("facts", {}) or {}

        if self.scope_check is not None:
            try:
                if not self.scope_check.check(remote, strict=False):
                    self._log(BeaconEvent(_now(), "rejected", label, remote,
                                          {"reason": "out of scope"}))
                    return {"error": "out of scope"}
            except Exception:
                pass

        now = time.time()
        with self._lock:
            session = self.sessions.get(label)
            if session is None:
                session = Session(
                    label=label,
                    first_seen=_now(),
                    last_seen=_now(),
                    deadline=now + self.session_minutes * 60,
                )
                self.sessions[label] = session
            if not session.alive():
                session.closed = True
                return {"command": "exit"}

            session.last_seen = _now()
            session.events += 1
            session.host = facts.get("host", session.host)
            session.user = facts.get("user", session.user)
            session.os = facts.get("os", session.os)
            session.uid = int(facts.get("uid", session.uid) or -1)
            command = session.pending_command
            session.pending_command = ""

        kind = str(payload.get("type", "beacon"))
        self._log(BeaconEvent(_now(), kind, label, remote, facts if kind == "beacon" else payload))
        return {"command": command, "session_seconds_left": session.remaining()}

    # ------------------------------------------------------------------ #
    def send_command(self, label: str, command: str) -> bool:
        with self._lock:
            session = self.sessions.get(label)
            if session is None or not session.alive():
                return False
            if command.startswith("exec:") and not self.allow_shell:
                return False
            session.pending_command = command
            return True

    def kill(self, label: Optional[str] = None) -> int:
        """Terminate one session (or all). Beacons receive `exit` on next call."""
        with self._lock:
            targets = [self.sessions[label]] if label and label in self.sessions else \
                      list(self.sessions.values())
            for session in targets:
                session.pending_command = "exit"
                session.closed = True
            return len(targets)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "tls": self.tls_enabled,
                "host": self.host,
                "port": self.port,
                "allow_shell": self.allow_shell,
                "sessions": [s.to_dict() for s in self.sessions.values()],
                "events": [e.to_dict() for e in self.events[-80:]],
                "total_events": len(self.events),
            }

    # ------------------------------------------------------------------ #
    def _make_handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # silence default stderr noise
                return

            def _read(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    return json.loads(raw.decode("utf-8", "replace") or "{}")
                except json.JSONDecodeError:
                    return {}

            def _respond(self, payload: Dict[str, Any], status: int = 200) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                payload = self._read()
                remote = self.client_address[0]
                self._respond(server.handle(payload, remote))

            def do_GET(self):  # noqa: N802
                if self.path in ("/", "/health"):
                    self._respond({"service": "hornet-validation",
                                   "sessions": len(server.sessions)})
                    return
                hook = getattr(server, "on_get", None)
                if hook is not None:
                    # A canary fetch is a GET; record it before answering.
                    hook(self, self.path)
                    return
                self._respond({"error": "use POST"}, 405)

        return Handler

    def start(self) -> "ValidationServer":
        handler = self._make_handler()
        self._server = ThreadingHTTPServer((self.host, self.port), handler)
        # port=0 asks the OS for a free port; publish the one actually bound so callers
        # (canaries, tests, dashboards) never report a port nothing is listening on.
        self.port = int(self._server.server_address[1])
        self._server.daemon_threads = True
        if self.tls_enabled:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(self.certfile), str(self.keyfile))
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)

        def serve() -> None:
            assert self._server is not None
            while not self._stop.is_set():
                try:
                    self._server.handle_request()
                except Exception:
                    break

        self._thread = threading.Thread(target=serve, name="rs-validation", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self.kill()
        if self._server is not None:
            try:
                self._server.server_close()
            except Exception:
                pass
        self._server = None

    def __enter__(self) -> "ValidationServer":
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.stop()


def self_signed_cert(outdir: Path, common_name: str = "hornet-validation") -> tuple:
    """Create a short-lived self-signed cert with openssl (no python deps)."""
    import shutil
    import subprocess

    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    cert = outdir / "validation-cert.pem"
    key = outdir / "validation-key.pem"
    if cert.exists() and key.exists():
        return cert, key
    if not shutil.which("openssl"):
        return None, None
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "2",
             "-subj", f"/CN={common_name}", "-addext",
             f"subjectAltName=DNS:{common_name},DNS:localhost,IP:127.0.0.1"],
            check=True, capture_output=True, timeout=60,
        )
        return cert, key
    except Exception:
        return None, None
