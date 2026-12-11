"""Command execution with Tor enforcement, logging and dry-run support."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Union

from ..config import Config
from ..errors import ToolMissing
from ..models import ToolInvocation
from .registry import TOOLS


class Runner:
    """Every external command in RedStrike goes through this class.

    Guarantees:
      * no shell=True (no injection from target-derived strings)
      * Tor is enforced via torsocks/proxychains env when configured
      * full stdout/stderr captured with a size cap
      * dry-run mode returns the planned command without executing it
    """

    def __init__(self, config: Config, workspace=None, verbosity: int = 0) -> None:
        self.config = config
        self.workspace = workspace
        self.verbosity = verbosity
        self.invocations: List[ToolInvocation] = []

    # ------------------------------------------------------------------ #
    def has(self, tool: str) -> bool:
        spec = TOOLS.get(tool)
        if spec and spec.binary:
            return bool(shutil.which(spec.binary))
        return bool(shutil.which(tool))

    def require(self, tool: str) -> str:
        path = shutil.which(tool)
        if not path:
            spec = TOOLS.get(tool)
            hint = f"\n  install: {spec.install}" if spec and spec.install else ""
            raise ToolMissing(f"'{tool}' is not installed.{hint}")
        return path

    # ------------------------------------------------------------------ #
    def _environment(self, through_tor: bool = True) -> Dict[str, str]:
        env = os.environ.copy()
        env["REDSTRIKE"] = "1"
        if self.config.tor.enabled and through_tor:
            proxy = self.config.tor.socks_url
            http_proxy = self.config.tor.http_proxy
            env.update(
                {
                    "ALL_PROXY": proxy,
                    "HTTPS_PROXY": http_proxy,
                    "HTTP_PROXY": http_proxy,
                    "https_proxy": http_proxy,
                    "http_proxy": http_proxy,
                    "SOCKS5_USER": "",
                }
            )
            # LD_PRELOAD hook for tools that ignore proxy env vars
            if shutil.which("torsocks"):
                env["LD_PRELOAD"] = self._torsocks_lib() or env.get("LD_PRELOAD", "")
        return env

    @staticmethod
    def _torsocks_lib() -> Optional[str]:
        for candidate in (
            "/usr/lib/x86_64-linux-gnu/libtorsocks.so",
            "/usr/lib/libtorsocks.so",
            "/usr/local/lib/libtorsocks.so",
            "/usr/lib/torsocks/libtorsocks.so",
        ):
            if Path(candidate).exists():
                return candidate
        return None

    # ------------------------------------------------------------------ #
    def run(
        self,
        command: Union[str, Sequence[str]],
        *,
        purpose: str = "",
        timeout: Optional[int] = None,
        through_tor: bool = True,
        cwd: Optional[Path] = None,
        input_text: Optional[str] = None,
        check: bool = False,
    ) -> ToolInvocation:
        argv = shlex.split(command) if isinstance(command, str) else list(command)
        if not argv:
            raise ValueError("empty command")
        binary = argv[0]
        tool_name = TOOLS.get(binary).name if binary in TOOLS else binary
        dry_run = self.config.runtime.dry_run

        invocation = ToolInvocation(
            tool=tool_name, command=argv, purpose=purpose, dry_run=dry_run
        )

        if not dry_run:
            self.require(binary)
            started = time.time()
            env = self._environment(through_tor)
            try:
                completed = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=timeout or self.config.runtime.timeout,
                    env=env,
                    cwd=str(cwd) if cwd else None,
                    input=input_text,
                    errors="replace",
                )
                invocation.returncode = completed.returncode
                cap = self.config.runtime.max_output_bytes
                invocation.stdout = (completed.stdout or "")[:cap]
                invocation.stderr = (completed.stderr or "")[:cap]
            except subprocess.TimeoutExpired as exc:
                invocation.returncode = 124
                invocation.stderr = f"timeout after {timeout or self.config.runtime.timeout}s"
                invocation.stdout = (exc.stdout or b"").decode("utf-8", "replace") if isinstance(
                    exc.stdout, bytes
                ) else (exc.stdout or "")
            invocation.duration = round(time.time() - started, 2)

        self.invocations.append(invocation)
        if self.workspace is not None:
            self.workspace.audit(
                "command",
                tool=tool_name,
                cmd=invocation.shell(),
                purpose=purpose,
                rc=invocation.returncode,
                dry_run=dry_run,
                duration=invocation.duration,
            )
        if check and not dry_run and invocation.returncode != 0:
            from ..errors import ToolFailed

            raise ToolFailed(tool_name, invocation.returncode, invocation.stderr)
        return invocation

    # ------------------------------------------------------------------ #
    def stream(self, command: Sequence[str], *, purpose: str = "") -> int:
        """Run interactively (used for shells / long interactive tools)."""
        argv = list(command)
        self.require(argv[0])
        if self.workspace is not None:
            self.workspace.audit("stream", cmd=shlex.join(argv), purpose=purpose)
        if self.config.runtime.dry_run:
            print(f"[dry-run] {shlex.join(argv)}")
            return 0
        return subprocess.call(argv, env=self._environment())

    def which_all(self) -> Dict[str, Optional[str]]:
        return {name: spec.path() for name, spec in TOOLS.items()}
