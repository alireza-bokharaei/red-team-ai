"""Parallel, multi-terminal orchestration.

RedStrike's phases are not all independent, but several are: recon and scanning
can run together, enumeration and vulnerability analysis can run together, and
the post-exploitation audits are independent. This module schedules them in
stages, each stage running its phases concurrently — either as threads with
captured output, or as real terminal windows (tmux/screen) so you can watch
several phases at once.

    thread  → one process, per-phase log files, merged results (default)
    tmux    → one tmux window per phase; `redstrike swarm attach` to watch
    screen  → same, with screen

Every backend writes `logs/<phase>.log` and updates the same campaign file, so
the dashboard shows live progress no matter which one you use.
"""
from __future__ import annotations

import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from .core import Context
from .models import Phase, utcnow

try:  # rich is a dependency, but keep this importable without it
    from rich.console import Console as _RichConsole
except Exception:  # pragma: no cover
    _RichConsole = None  # type: ignore[assignment]


# --------------------------------------------------------------------------- #
#  Dependency staging
# --------------------------------------------------------------------------- #
STAGES: List[List[Phase]] = [
    [Phase.RECON, Phase.SCANNING],                                  # discovery
    [Phase.ENUMERATION, Phase.VULN_ANALYSIS],                       # analysis
    [Phase.EXPLOITATION],                                           # access
    [Phase.PRIVESC, Phase.PERSISTENCE, Phase.COVERING],             # post-exploitation
    [Phase.REPORTING, Phase.REMEDIATION],                           # deliverables
]

STAGE_LABELS = {
    0: "discovery",
    1: "analysis",
    2: "access validation",
    3: "post-exploitation audit",
    4: "deliverables",
}


def plan_stages(phases: Sequence[Phase]) -> List[List[Phase]]:
    """Group the selected phases into runnable stages, preserving order."""
    selected = set(phases)
    stages: List[List[Phase]] = []
    for stage in STAGES:
        members = [p for p in stage if p in selected]
        if members:
            stages.append(members)
    return stages


# --------------------------------------------------------------------------- #
#  Result container
# --------------------------------------------------------------------------- #
@dataclass
class PhaseRun:
    phase: Phase
    status: str = "pending"
    started: float = 0.0
    finished: float = 0.0
    findings: int = 0
    log: Path = Path("/dev/null")
    error: str = ""
    terminal: str = ""            # tmux/screen target when used

    @property
    def duration(self) -> float:
        return round(self.finished - self.started, 2) if self.finished else 0.0

    def to_dict(self) -> Dict[str, object]:
        return {
            "phase": self.phase.value,
            "status": self.status,
            "duration": self.duration,
            "findings": self.findings,
            "log": str(self.log),
            "error": self.error,
            "terminal": self.terminal,
        }


# --------------------------------------------------------------------------- #
#  Executor
# --------------------------------------------------------------------------- #
class Swarm:
    """Runs phase agents in parallel stages and merges their results."""

    def __init__(
        self,
        ctx: Context,
        agents: Dict[Phase, Callable[[], object]],
        *,
        max_workers: int = 4,
        backend: str = "thread",
        session_name: str = "redstrike",
        on_event: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.ctx = ctx
        self.agents = agents
        self.max_workers = max(1, max_workers)
        self.backend = backend
        self.session_name = session_name
        self.on_event = on_event or (lambda _: None)
        self.lock = threading.Lock()
        self.runs: Dict[Phase, PhaseRun] = {}
        self.log_dir = ctx.workspace.path / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    def _log(self, phase: Phase) -> Path:
        return self.log_dir / f"{phase.value}.log"

    def _emit(self, message: str) -> None:
        try:
            self.on_event(message)
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    def _run_phase(self, phase: Phase) -> PhaseRun:
        run = PhaseRun(phase=phase, started=time.time(), log=self._log(phase))
        run.status = "running"
        with self.lock:
            self.runs[phase] = run
        self._emit(f"▶ {phase.value} started")

        stack = shutil.which("stdbuf")  # keep log lines unbuffered when available
        try:
            with run.log.open("a", encoding="utf-8") as fh:
                fh.write(f"\n===== {phase.value} @ {utcnow()} =====\n")
                fh.flush()
                agent = self.agents[phase]()
                result = agent.run()  # type: ignore[attr-defined]
                run.status = getattr(result, "status", "ok")
                run.findings = len(getattr(result, "findings", []))
                if getattr(result, "error", ""):
                    run.error = result.error
                fh.write(f"===== {phase.value} {run.status} =====\n")
        except Exception as exc:  # noqa: BLE001 - never kill the swarm
            run.status = "failed"
            run.error = f"{type(exc).__name__}: {exc}"
            with run.log.open("a", encoding="utf-8") as fh:
                fh.write(f"ERROR {run.error}\n")
        finally:
            run.finished = time.time()
            with self.lock:
                self.runs[phase] = run
            self._emit(f"{'✔' if run.status == 'ok' else '✘'} {phase.value} "
                       f"{run.status} ({run.duration:.1f}s, {run.findings} findings)")
            stack  # noqa: B018 - keeps the lookup visible for debugging
        return run

    # ------------------------------------------------------------------ #
    def execute(self, phases: Sequence[Phase]) -> List[PhaseRun]:
        stages = plan_stages(phases)
        if self.backend in ("tmux", "screen") and self._has_multiplexer():
            return self._execute_terminals(stages)
        return self._execute_threads(stages)

    # ------------------------------------------------------------------ #
    def _execute_threads(self, stages: List[List[Phase]]) -> List[PhaseRun]:
        from concurrent.futures import ThreadPoolExecutor

        results: List[PhaseRun] = []
        for index, stage in enumerate(stages):
            self._emit(f"── stage {index + 1}/{len(stages)}: {STAGE_LABELS.get(index, '')} "
                       f"({len(stage)} phase(s))")
            workers = min(self.max_workers, len(stage))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rs-phase") as pool:
                futures = [pool.submit(self._run_phase, phase) for phase in stage]
                for future in futures:
                    results.append(future.result())
        return results

    # ------------------------------------------------------------------ #
    def _has_multiplexer(self) -> bool:
        binary = "tmux" if self.backend == "tmux" else "screen"
        return shutil.which(binary) is not None

    def _execute_terminals(self, stages: List[List[Phase]]) -> List[PhaseRun]:
        """Launch each phase in its own terminal window and wait for completion."""
        binary = "tmux" if self.backend == "tmux" else "screen"
        workspace = self.ctx.workspace.path
        config_path = getattr(self.ctx.config, "path", None)
        python = shutil.which("redstrike") or "redstrike"

        if binary == "tmux":
            subprocess.run(["tmux", "kill-session", "-t", self.session_name],
                           capture_output=True)
            subprocess.run(
                ["tmux", "new-session", "-d", "-s", self.session_name, "-n", "overview",
                 "watch", "-n", "1", f"redstrike swarm status --workspace {workspace}"],
                capture_output=True,
            )

        order = [phase for stage in stages for phase in stage]
        for phase in order:
            run = PhaseRun(phase=phase, log=self._log(phase))
            with self.lock:
                self.runs[phase] = run
            window = phase.value[:16]
            command = [
                python, "phase", phase.value,
                "--workspace", str(workspace),
                "--no-banner",
            ]
            if config_path:
                command += ["--config", str(config_path)]
            quoted = " ".join(f"'{c}'" if " " in c else c for c in command)
            log_cmd = f"{quoted} 2>&1 | tee -a {run.log}"

            if binary == "tmux":
                subprocess.run(
                    ["tmux", "new-window", "-t", f"{self.session_name}:", "-n", window,
                     "-d", log_cmd],
                    capture_output=True,
                )
                run.terminal = f"{self.session_name}:{window}"
            else:
                subprocess.run(
                    ["screen", "-S", f"{self.session_name}-{window}", "-dm", "bash", "-lc",
                     log_cmd],
                    capture_output=True,
                )
                run.terminal = f"{self.session_name}-{window}"
            self._emit(f"▶ {phase.value} in terminal {run.terminal}")
            time.sleep(0.3)

        self._emit(
            f"terminals running — attach with: "
            f"{'tmux attach -t ' + self.session_name if binary == 'tmux' else 'screen -r'}"
        )
        self._wait_for_logs(order)
        return list(self.runs.values())

    def _wait_for_logs(self, phases: List[Phase], timeout: float = 7200.0) -> None:
        """Poll the per-phase logs for completion markers written by the agents."""
        deadline = time.time() + timeout
        pending = set(phases)
        while pending and time.time() < deadline:
            for phase in list(pending):
                log = self._log(phase)
                try:
                    text = log.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if f"===== {phase.value} " in text and text.rstrip().endswith("====="):
                    run = self.runs[phase]
                    run.status = "ok" if " ok =====" in text else "failed"
                    run.finished = time.time()
                    run.findings = text.count("◆")
                    pending.discard(phase)
                    self._emit(f"✔ {phase.value} finished")
            time.sleep(2.0)
        for phase in pending:
            self.runs[phase].status = "timeout"
            self.runs[phase].finished = time.time()

    # ------------------------------------------------------------------ #
    def summary(self) -> List[Dict[str, object]]:
        return [self.runs[p].to_dict() for p in self.runs]

    @staticmethod
    def render(runs: List[PhaseRun]) -> str:
        if _RichConsole is None:
            return "\n".join(f"{r.phase.value:24} {r.status:10} {r.duration:6.1f}s "
                             f"{r.findings:3d} findings" for r in runs)
        console = _RichConsole(highlight=False)
        from rich.table import Table

        table = Table(title="swarm result", border_style="cyan")
        table.add_column("phase", style="cyan")
        table.add_column("status")
        table.add_column("duration", justify="right")
        table.add_column("findings", justify="right")
        table.add_column("log", style="dim")
        for run in runs:
            color = {"ok": "green", "failed": "red", "timeout": "yellow"}.get(run.status, "white")
            table.add_row(
                run.phase.value,
                f"[{color}]{run.status}[/{color}]",
                f"{run.duration:.1f}s",
                str(run.findings),
                run.log.name,
            )
        console.print(table)
        return ""


def status_from_workspace(workspace: Path) -> Dict[str, object]:
    """Read live phase status from a workspace (used by the tmux overview pane)."""
    import json

    manifest = Path(workspace) / "campaign.json"
    if not manifest.exists():
        return {"phases": [], "findings": 0}
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except Exception:
        return {"phases": [], "findings": 0}
    return {
        "phases": [
            (p.get("phase"), p.get("status"), len(p.get("findings", [])))
            for p in data.get("phases", [])
        ],
        "findings": len(data.get("findings", [])),
        "risk": data.get("risk_score", 0),
    }
