"""Tor daemon lifecycle: detect, start (with our own torrc), verify, expose stats.

This is the part the reference projects (Auto_Tor_IP_changer / Tor-IP-Changer)
handle with `service tor reload` and `os.system`. RedStrike does it properly:
it can run an isolated Tor instance under the operator's control, with its own
DataDirectory, SocksPort and ControlPort, so nothing depends on distro service
state or root.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from ..config import TorConfig
from ..errors import TorError
from .controller import TorController


def _split_bridges(value: str) -> List[str]:
    """Bridges are space-separated within one line; separate them with newlines or '|'."""
    import re as _re

    raw = [chunk.strip() for chunk in _re.split(r"[\n|;]+", value) if chunk.strip()]
    if len(raw) <= 1:  # single line may hold several obfs4/meek bridges
        raw = [m.group(0).strip() for m in _re.finditer(
            r"(?:obfs4|meek_lite|snowflake|webtunnel)\s+\S+.*?(?=(?:obfs4|meek_lite|snowflake|webtunnel)|$)",
            value,
        )] or raw
    return [r for r in raw if r]


def port_open(host: str, port: int, timeout: float = 0.6) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


@dataclass
class TorStatus:
    installed: bool = False
    running: bool = False
    control_ok: bool = False
    socks_ok: bool = False
    bootstrap: int = 0
    bootstrap_summary: str = ""
    version: str = ""
    circuits: int = 0
    exit_nodes: List[str] = field(default_factory=list)
    managed_pid: Optional[int] = None

    @property
    def usable(self) -> bool:
        return self.socks_ok and self.bootstrap >= 100

    def summary(self) -> str:
        if not self.installed:
            return "Tor not installed"
        state = "running" if self.running else "stopped"
        return (
            f"tor {self.version or '?'} {state}, socks={'up' if self.socks_ok else 'down'}, "
            f"control={'up' if self.control_ok else 'down'}, bootstrap={self.bootstrap}%"
        )


class TorManager:
    """Owns the Tor process when RedStrike has to start one itself."""

    def __init__(self, config: TorConfig, data_dir: Optional[Path] = None) -> None:
        self.config = config
        self.data_dir = Path(data_dir) if data_dir else Path.home() / ".redstrike" / "tor"
        self.process: Optional[subprocess.Popen] = None
        self.log_file = self.data_dir / "tor.log"

    # ------------------------------------------------------------------ #
    @staticmethod
    def installed() -> bool:
        return shutil.which("tor") is not None

    def status(self) -> TorStatus:
        status = TorStatus(installed=self.installed())
        status.socks_ok = port_open(self.config.socks_host, self.config.socks_port)
        status.control_ok = port_open(self.config.socks_host, self.config.control_port)
        status.running = status.socks_ok or status.control_ok
        if status.control_ok:
            try:
                with TorController(
                    self.config.socks_host, self.config.control_port, self.config.control_password
                ) as ctrl:
                    status.bootstrap, status.bootstrap_summary = ctrl.bootstrap_phase()
                    status.version = ctrl.version()
                    circuits = ctrl.built_circuits()
                    status.circuits = len(circuits)
                    status.exit_nodes = sorted({c.exit_node for c in circuits if c.exit_node})[:8]
            except TorError:
                status.control_ok = False
        return status

    # ------------------------------------------------------------------ #
    def torrc(self) -> str:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        lines = [
            f"SocksPort {self.config.socks_host}:{self.config.socks_port}",
            f"ControlPort {self.config.socks_host}:{self.config.control_port}",
            f"DataDirectory {self.data_dir}",
            f"Log notice file {self.log_file}",
            "CookieAuthentication 1",
            "CookieAuthFileGroupReadable 1",
            "SafeLogging 1",
            "ClientOnly 1",
            f"MaxCircuitDirtiness {max(10, self.config.rotate_every)}",
            "NewCircuitPeriod 30",
        ]
        if self.config.stream_isolation:
            # each SOCKS credential pair gets its own circuit
            lines += [
                "SocksPort 127.0.0.1:0 IsolateSOCKSAuth",
            ]
        if self.config.bridges:
            lines.append("UseBridges 1")
            for bridge in _split_bridges(self.config.bridges):
                lines.append(f"Bridge {bridge}")
        if self.config.strict_nodes:
            lines.append("StrictNodes 1")
            lines.append(f"ExitNodes {self.config.strict_nodes}")
        return "\n".join(lines) + "\n"

    def start(self, wait: float = 45.0, verbose: bool = False) -> TorStatus:
        status = self.status()
        if status.usable:
            return status
        if not self.installed():
            raise TorError(
                "Tor is not installed. On Kali/Debian: sudo apt install -y tor tor-geoipdb. "
                "Or start RedStrike with --no-tor to run without anonymisation."
            )
        self.data_dir.mkdir(parents=True, exist_ok=True)
        rc_path = self.data_dir / "torrc"
        rc_path.write_text(self.torrc(), encoding="utf-8")
        cmd = ["tor", "-f", str(rc_path)]
        if verbose:
            cmd.append("--verbose")
        self.process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL if not verbose else None,
            start_new_session=True,
        )
        deadline = time.time() + wait
        while time.time() < deadline:
            status = self.status()
            if status.usable:
                status.managed_pid = self.process.pid if self.process else None
                return status
            if self.process and self.process.poll() is not None:
                raise TorError(f"Tor exited during startup. See {self.log_file}")
            time.sleep(1.0)
        raise TorError(
            f"Tor did not bootstrap within {int(wait)}s (check {self.log_file}). "
            "A censored network needs bridges: set tor.bridges in config.yaml."
        )

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None

    def restart(self) -> TorStatus:
        self.stop()
        time.sleep(1.0)
        return self.start()

    # ------------------------------------------------------------------ #
    def controller(self) -> TorController:
        return TorController(
            self.config.socks_host, self.config.control_port, self.config.control_password
        )

    def new_identity(self) -> bool:
        with self.controller() as ctrl:
            return ctrl.new_identity(wait=1.2)

    def log_tail(self, lines: int = 40) -> str:
        if not self.log_file.exists():
            return ""
        content = self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(content[-lines:])
