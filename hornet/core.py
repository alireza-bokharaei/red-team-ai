"""Operation context + phase base class shared by every agent."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import Config
from .intel.feeds import IntelStore
from .models import Campaign, Finding, Phase, PhaseResult, Severity, utcnow
from .scope import ScopeGuard
from .tor.manager import TorManager
from .tor.rotator import IPRotator
from .tools.http import HTTPClient
from .tools.runner import Runner
from .workspace import Workspace


class Console:
    """Thin wrapper so phases can log without importing typer/rich everywhere."""

    def __init__(self, verbose: bool = False, quiet: bool = False) -> None:
        self.verbose = verbose
        self.quiet = quiet
        try:
            from rich.console import Console as RichConsole

            self._rich = RichConsole(highlight=False, soft_wrap=True)
        except Exception:  # pragma: no cover
            self._rich = None

    def _print(self, text: str) -> None:
        if self._rich is not None:
            self._rich.print(text)
        else:
            print(text)

    def phase(self, key: str, title: str, subtitle: str = "") -> None:
        if self.quiet:
            return
        self._print(f"\n[bold cyan]┌─ {key} · {title}[/bold cyan]")
        if subtitle:
            self._print(f"[cyan]│  {subtitle}[/cyan]")

    def info(self, message: str) -> None:
        if not self.quiet:
            self._print(f"  [white]{message}[/white]")

    def detail(self, message: str) -> None:
        if self.verbose and not self.quiet:
            self._print(f"  [dim]{message}[/dim]")

    def ok(self, message: str) -> None:
        if not self.quiet:
            self._print(f"  [green]✔[/green] {message}")

    def warn(self, message: str) -> None:
        if not self.quiet:
            self._print(f"  [yellow]▲[/yellow] {message}")

    def skip(self, message: str) -> None:
        if not self.quiet:
            self._print(f"  [dim]– {message}[/dim]")

    def fail(self, message: str) -> None:
        if not self.quiet:
            self._print(f"  [red]✘[/red] {message}")

    def finding(self, finding: Finding) -> None:
        if self.quiet:
            return
        color = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "cyan",
            "info": "dim",
        }[finding.severity.value]
        self._print(
            f"  [{color}]◆ {finding.severity.value.upper():<8}[/{color}] "
            f"{finding.title} [dim]({finding.id})[/dim]"
        )

    def tor(self, message: str) -> None:
        if not self.quiet:
            self._print(f"  [magenta]◈ tor[/magenta] {message}")

    def command(self, command: str, purpose: str = "") -> None:
        if self.quiet:
            return
        self._print(f"  [blue]$[/blue] [white]{command}[/white]")
        if purpose:
            self._print(f"    [dim]{purpose}[/dim]")


@dataclass
class Context:
    config: Config
    campaign: Campaign
    scope: ScopeGuard
    runner: Runner
    http: HTTPClient
    workspace: Workspace
    console: Console = field(default_factory=Console)
    tor_manager: Optional[TorManager] = None
    rotator: Optional[IPRotator] = None
    intel: Optional[IntelStore] = None
    artifacts: Dict[str, Any] = field(default_factory=dict)
    # operator-supplied data that flows between phases
    subdomains: List[str] = field(default_factory=list)
    live_hosts: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    credentials: List[Dict[str, str]] = field(default_factory=list)
    wwwroot: Optional[str] = None
    domain: str = ""

    @property
    def dry_run(self) -> bool:
        return self.config.runtime.dry_run

    @property
    def target_host(self) -> str:
        return self.campaign.target.host

    # ------------------------------------------------------------------ #
    def finding(
        self,
        title: str,
        severity: Severity | str,
        phase: Phase,
        *,
        asset: str = "",
        description: str = "",
        evidence: str = "",
        impact: str = "",
        remediation: str = "",
        cvss_vector: str = "",
        cvss_score: float = 0.0,
        confidence: str = "medium",
        tool: str = "",
        cve: Optional[List[str]] = None,
        cwe: Optional[List[str]] = None,
        references: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Finding:
        finding = Finding(
            title=title,
            severity=Severity.parse(severity),
            phase=phase,
            asset=asset or self.target_host,
            description=description,
            evidence=evidence[:8000],
            impact=impact,
            remediation=remediation,
            cvss_vector=cvss_vector,
            cvss_score=cvss_score,
            confidence=confidence,
            tool=tool,
            cve=cve or [],
            cwe=cwe or [],
            references=references or [],
            tags=tags or [],
            extra=extra or {},
        )
        self.campaign.add_finding(finding)
        self.console.finding(finding)
        return finding

    def record_command(self, phase: Phase, cmd: str, purpose: str, output: str = "") -> None:
        self.campaign.ensure_phase(phase).log_command(cmd, purpose, output)
        self.console.command(cmd, purpose)


class PhaseAgent:
    """Base class for one red-team phase.

    Subclasses implement :meth:`execute` and return findings through
    :meth:`add`. The runner handles timing, status, persistence and error
    isolation so a broken tool never kills the engagement.
    """

    phase: Phase = Phase.RECON
    key: str = "00"
    title: str = "Phase"
    subtitle: str = ""
    requires_tor: bool = False
    requires_authorization: bool = True
    active: bool = False

    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.console = ctx.console
        self.result: Optional[PhaseResult] = None

    # ------------------------------------------------------------------ #
    def should_run(self) -> bool:
        return True

    def run(self) -> PhaseResult:
        result = self.ctx.campaign.ensure_phase(self.phase)
        self.result = result
        result.status = "running"
        result.started = utcnow()
        started = time.time()

        self.console.phase(self.key, self.title, self.subtitle)

        if self.ctx.dry_run and self.active:
            self.console.warn("dry-run: active actions will be planned but not executed")

        try:
            self.execute()
            if result.status == "running":
                result.status = "ok"
        except Exception as exc:  # noqa: BLE001 - phase isolation is intentional
            result.status = "failed"
            result.error = f"{type(exc).__name__}: {exc}"
            self.console.fail(result.error)
            if self.console.verbose:
                import traceback

                traceback.print_exc()
        finally:
            result.finished = utcnow()
            result.duration = round(time.time() - started, 2)
            self.ctx.campaign.finished = result.finished
            self.ctx.workspace.save_campaign(self.ctx.campaign)
            self.ctx.workspace.audit(
                "phase",
                phase=self.phase.value,
                status=result.status,
                duration=result.duration,
                findings=len(result.findings),
            )
            status_icon = {"ok": "✔", "partial": "◐", "skipped": "–", "failed": "✘"}.get(
                result.status, "?"
            )
            self.console.info(
                f"[dim]{status_icon} {self.title}: {len(result.findings)} finding(s) "
                f"in {result.duration:.1f}s[/dim]"
            )
        return result

    # ------------------------------------------------------------------ #
    def execute(self) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def add(self, finding: Finding) -> Finding:
        if self.result is not None:
            self.result.add_finding(finding)
        return finding

    def finding(self, **kwargs: Any) -> Finding:
        finding = self.ctx.finding(**kwargs)
        return self.add(finding)

    def skip(self, reason: str) -> None:
        if self.result is not None:
            self.result.status = "skipped"
            self.result.summary = reason
        self.console.skip(reason)

    def summary(self, text: str) -> None:
        if self.result is not None:
            self.result.summary = text

    # ------------------------------------------------------------------ #
    def run_tool(
        self,
        command: str | List[str],
        purpose: str,
        *,
        timeout: Optional[int] = None,
        through_tor: bool = True,
        store_as: Optional[str] = None,
    ):
        self.ctx.record_command(self.phase, command if isinstance(command, str) else " ".join(command), purpose)
        invocation = self.ctx.runner.run(
            command, purpose=purpose, timeout=timeout, through_tor=through_tor
        )
        if store_as and self.result is not None and invocation.stdout:
            path = self.ctx.workspace.write_text(self.phase.value, store_as, invocation.stdout)
            self.result.artifacts.append(str(path))
        return invocation

    def has_tool(self, name: str) -> bool:
        return self.ctx.runner.has(name)
