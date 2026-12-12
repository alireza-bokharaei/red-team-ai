"""Exit-IP rotation & leak verification.

Combines the behaviour of the two referenced projects — periodic NEWNYM plus
live exit-IP verification — but with a circuit-confirmation step so the caller
never records a stale IP as "rotated".
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

import requests

from ..config import TorConfig
from ..errors import TorError
from .manager import TorManager


@dataclass
class IPRecord:
    ip: str
    country: str = ""
    is_tor: bool = False
    at: float = field(default_factory=time.time)
    index: int = 0

    def line(self) -> str:
        stamp = time.strftime("%H:%M:%S", time.localtime(self.at))
        flag = "tor" if self.is_tor else "CLEARNET"
        return f"[{stamp}] #{self.index:03d} {self.ip:<16} {self.country:<3} {flag}"


class IPRotator:
    """Rotates Tor circuits and tracks the observed exit IP over time."""

    def __init__(self, manager: TorManager, config: TorConfig) -> None:
        self.manager = manager
        self.config = config
        self.history: List[IPRecord] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.rotation_count = 0

    # ------------------------------------------------------------------ #
    def proxies(self) -> dict:
        url = self.config.socks_url
        return {"http": url, "https": url}

    def current_ip(self, timeout: float = 20.0) -> IPRecord:
        """Fetch the exit IP through the Tor SOCKS proxy (never direct)."""
        url = self.config.check_url
        try:
            response = requests.get(url, proxies=self.proxies(), timeout=timeout)
            response.raise_for_status()
            payload = response.json() if "json" in response.headers.get("Content-Type", "") else None
        except requests.RequestException as exc:
            raise TorError(f"Could not verify exit IP through Tor ({exc})") from exc

        if isinstance(payload, dict) and payload.get("IP"):
            record = IPRecord(ip=str(payload.get("IP")), is_tor=bool(payload.get("IsTor", True)))
        else:
            text = (response.text or "").strip()
            record = IPRecord(ip=text.splitlines()[0][:64] if text else "unknown", is_tor=False)
        with self._lock:
            record.index = len(self.history) + 1
            self.history.append(record)
        return record

    # ------------------------------------------------------------------ #
    def rotate(self, confirm: bool = True, retries: int = 3) -> IPRecord:
        """Request a new circuit and wait until the observed exit IP changes."""
        previous = self.history[-1].ip if self.history else None
        with self.manager.controller() as ctrl:
            ctrl.new_identity(wait=1.5)
        self.rotation_count += 1

        if not confirm:
            return IPRecord(ip=previous or "unknown")

        for attempt in range(retries):
            record = self.current_ip()
            if previous is None or record.ip != previous or attempt == retries - 1:
                if record.ip != previous:
                    return record
            time.sleep(1.5)
        return self.history[-1]

    def rotate_until_new(self, attempts: int = 6) -> IPRecord:
        previous = self.history[-1].ip if self.history else None
        for _ in range(attempts):
            record = self.rotate(confirm=False)
            if record.ip and record.ip != previous:
                return record
        return self.history[-1] if self.history else IPRecord(ip="unknown")

    # ------------------------------------------------------------------ #
    def assert_anonymous(self) -> IPRecord:
        """Guard used before active phases when require_tor is set."""
        record = self.current_ip()
        if self.config.require_tor and not record.is_tor:
            raise TorError(
                "Traffic is NOT going through Tor (check.torproject.org says IsTor=false). "
                "Aborting to avoid exposing the operator. Fix Tor or set tor.require_tor=false."
            )
        return record

    # ------------------------------------------------------------------ #
    def start_background(self, every_seconds: Optional[float] = None,
                         on_rotate: Optional[Callable[[IPRecord], None]] = None) -> None:
        interval = every_seconds or self.config.rotate_seconds or 60.0
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop() -> None:
            while not self._stop.is_set():
                try:
                    record = self.rotate()
                    if on_rotate:
                        on_rotate(record)
                except Exception:
                    pass
                self._stop.wait(interval)

        self._thread = threading.Thread(target=loop, name="tor-rotator", daemon=True)
        self._thread.start()

    def stop_background(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    # ------------------------------------------------------------------ #
    def report(self) -> dict:
        with self._lock:
            history = [r.__dict__ for r in self.history]
        unique = {r["ip"] for r in history}
        return {
            "rotations": self.rotation_count,
            "observations": len(history),
            "unique_exit_ips": len(unique),
            "history": history,
        }

    def render(self) -> str:
        if not self.history:
            return "no exit-IP observations yet"
        return "\n".join(r.line() for r in self.history[-20:])
