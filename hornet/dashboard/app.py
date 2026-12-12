"""HTTP dashboard server (stdlib only, no framework).

Endpoints
    GET  /                          the single-page dashboard
    GET  /api/health                liveness + version
    GET  /api/engagements           list engagement workspaces
    GET  /api/state?name=<ws>       aggregated live state for one engagement
    GET  /api/findings?name=<ws>    findings only (for scripting)
    GET  /files/<ws>/<relpath>      serve a report/artefact file (path-traversal safe)
    POST /api/kill                  stop every validation session (safety switch)

Security posture
    * binds 127.0.0.1 by default; set dashboard.host to expose it deliberately;
    * optional shared secret via dashboard.token (?token=... or X-RS-Token);
    * serving files is restricted to the workspace tree and a filename allowlist;
    * GET-only for reads, POST-only for the kill switch;
    * no credentials are ever rendered — only findings, hosts and file names.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, unquote, urlparse

from .state import StateStore

STATIC_DIR = Path(__file__).parent / "static"
ALLOWED_SUFFIXES = {
    ".html", ".htm", ".json", ".md", ".csv", ".txt", ".log", ".svg", ".png",
    ".jpg", ".jpeg", ".pdf", ".rc", ".sh", ".yaml", ".yml",
}
SAFE_WS = re.compile(r"^[A-Za-z0-9._-]+$")


class DashboardServer:
    def __init__(
        self,
        root: Path,
        host: str = "127.0.0.1",
        port: int = 8787,
        token: str = "",
        validation_server: Optional[Any] = None,
    ) -> None:
        self.root = Path(root)
        self.host = host
        self.port = port
        self.token = token
        self.validation = validation_server
        self.store = StateStore(self.root)
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ #
    def _authorised(self, headers, query: Dict[str, list]) -> bool:
        if not self.token:
            return True
        supplied = (query.get("token", [""])[0] or headers.get("X-RS-Token", "")
                    or headers.get("Authorization", "").replace("Bearer ", ""))
        return supplied == self.token

    def _resolve_file(self, ws_name: str, relpath: str) -> Optional[Path]:
        if not SAFE_WS.match(ws_name or ""):
            return None
        base = (self.root / ws_name).resolve()
        candidate = (base / unquote(relpath)).resolve()
        if not str(candidate).startswith(str(base) + "/") and candidate != base:
            return None
        if candidate.suffix.lower() not in ALLOWED_SUFFIXES:
            return None
        return candidate if candidate.is_file() else None

    # ------------------------------------------------------------------ #
    def _handle_api(self, path: str, query: Dict[str, list]) -> tuple:
        if path == "/api/health":
            return 200, {"status": "ok", "root": str(self.root),
                         "engagements": len(self.store.workspaces())}

        if path == "/api/engagements":
            items = []
            for workspace in self.store.workspaces():
                state = self.store.load(workspace, max_age=2.0)
                items.append(
                    {
                        "name": workspace.name,
                        "campaign": state.name,
                        "workspace": workspace.name,
                        "target": state.target,
                        "risk": state.risk,
                        "running": state.running,
                        "findings": len(state.manifest.get("findings", [])),
                        "profile": state.manifest.get("profile", ""),
                        "finished": state.manifest.get("finished", ""),
                    }
                )
            return 200, {"engagements": items}

        if path in ("/api/state", "/api/findings"):
            name = (query.get("name", [""])[0] or "").strip()
            state = self.store.by_name(name) if name else self.store.latest()
            if state is None:
                return 404, {"error": "no engagement found"}
            payload = state.to_dict(include_findings=True)
            if path == "/api/findings":
                return 200, {"findings": payload.get("findings", [])}
            if self.validation is not None:
                payload["validation"] = self.validation.snapshot()
            return 200, payload

        return 404, {"error": f"unknown endpoint {path}"}

    # ------------------------------------------------------------------ #
    def _make_handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _send(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "SAMEORIGIN")
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, payload: Dict[str, Any]) -> None:
                self._send(status, json.dumps(payload, default=str).encode(), "application/json")

            def do_GET(self):  # noqa: N802
                parsed = urlparse(self.path)
                query = parse_qs(parsed.query)

                if not server._authorised(self.headers, query):
                    self._json(401, {"error": "unauthorised — pass ?token=<value>"})
                    return

                if parsed.path in ("/", "/index.html"):
                    index = STATIC_DIR / "index.html"
                    if not index.exists():
                        self._json(500, {"error": "dashboard assets missing"})
                        return
                    self._send(200, index.read_bytes(), "text/html; charset=utf-8")
                    return

                if parsed.path.startswith("/api/"):
                    try:
                        status, payload = server._handle_api(parsed.path, query)
                    except Exception as exc:  # noqa: BLE001
                        status, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
                    self._json(status, payload)
                    return

                if parsed.path.startswith("/files/"):
                    parts = parsed.path[len("/files/"):].split("/", 1)
                    if len(parts) != 2:
                        self._json(400, {"error": "expected /files/<workspace>/<path>"})
                        return
                    target = server._resolve_file(parts[0], parts[1])
                    if target is None:
                        self._json(404, {"error": "file not found or not allowed"})
                        return
                    suffix = target.suffix.lower()
                    ctype = {
                        ".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
                        ".json": "application/json", ".md": "text/markdown; charset=utf-8",
                        ".csv": "text/csv; charset=utf-8", ".svg": "image/svg+xml",
                        ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                        ".pdf": "application/pdf",
                    }.get(suffix, "text/plain; charset=utf-8")
                    self._send(200, target.read_bytes(), ctype)
                    return

                self._json(404, {"error": "not found"})

            def do_POST(self):  # noqa: N802
                parsed = urlparse(self.path)
                query = parse_qs(parsed.query)
                if not server._authorised(self.headers, query):
                    self._json(401, {"error": "unauthorised"})
                    return
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    body = json.loads(raw or b"{}")
                except json.JSONDecodeError:
                    body = {}

                if parsed.path == "/api/kill":
                    if server.validation is None:
                        self._json(200, {"killed": 0, "detail": "no validation sessions"})
                        return
                    killed = server.validation.kill(body.get("label") or None)
                    self._json(200, {"killed": killed})
                    return
                self._json(404, {"error": "not found"})

        return Handler

    # ------------------------------------------------------------------ #
    def start(self, background: bool = True) -> "DashboardServer":
        handler = self._make_handler()
        self._server = ThreadingHTTPServer((self.host, self.port), handler)
        self._server.daemon_threads = True
        if background:
            self._thread = threading.Thread(
                target=self._server.serve_forever, name="rs-dashboard", daemon=True
            )
            self._thread.start()
        return self

    def serve_forever(self) -> None:
        assert self._server is not None
        self._server.serve_forever()

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None

    @property
    def url(self) -> str:
        host = self.host if self.host not in ("0.0.0.0", "::") else "127.0.0.1"
        return f"http://{host}:{self.port}/"


def serve(root: Path, host: str = "127.0.0.1", port: int = 8787, token: str = "",
          validation_server: Optional[Any] = None) -> DashboardServer:
    server = DashboardServer(root, host=host, port=port, token=token,
                             validation_server=validation_server)
    return server.start(background=False)
