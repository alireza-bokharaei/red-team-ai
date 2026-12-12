"""Campaign orchestration: build the context, run phases in order, persist state."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Type

from .config import Config
from .core import Console, Context, PhaseAgent
from .errors import ScopeViolation, TorError
from .intel.feeds import IntelStore
from .models import Campaign, PHASE_LABELS, Phase, Target, utcnow
from .phases.base_recon import ReconAgent
from .phases.cover_tracks import CoverTracksAgent
from .phases.enumerate import EnumerationAgent
from .phases.exploitation import ExploitationAgent
from .phases.persistence import PersistenceAgent
from .phases.privesc import PrivescAgent
from .phases.remediation import RemediationAgent
from .phases.reporting import ReportingAgent
from .phases.scan import ScanAgent
from .phases.vuln_analysis import VulnAnalysisAgent
from .scope import ScopeGuard
from .tor.manager import TorManager
from .tor.rotator import IPRotator
from .tools.http import HTTPClient
from .tools.runner import Runner
from .utils import slugify
from .workspace import Workspace


AGENT_REGISTRY: Dict[Phase, Type[PhaseAgent]] = {
    Phase.RECON: ReconAgent,
    Phase.SCANNING: ScanAgent,
    Phase.ENUMERATION: EnumerationAgent,
    Phase.VULN_ANALYSIS: VulnAnalysisAgent,
    Phase.EXPLOITATION: ExploitationAgent,
    Phase.PRIVESC: PrivescAgent,
    Phase.PERSISTENCE: PersistenceAgent,
    Phase.COVERING: CoverTracksAgent,
    Phase.REPORTING: ReportingAgent,
    Phase.REMEDIATION: RemediationAgent,
}

PHASE_ALIASES = {
    "recon": Phase.RECON, "osint": Phase.RECON, "reconnaissance": Phase.RECON,
    "scan": Phase.SCANNING, "scanning": Phase.SCANNING, "ports": Phase.SCANNING,
    "enum": Phase.ENUMERATION, "enumeration": Phase.ENUMERATION,
    "vuln": Phase.VULN_ANALYSIS, "vulns": Phase.VULN_ANALYSIS,
    "vulnerability": Phase.VULN_ANALYSIS, "analysis": Phase.VULN_ANALYSIS,
    "exploit": Phase.EXPLOITATION, "access": Phase.EXPLOITATION, "exploitation": Phase.EXPLOITATION,
    "privesc": Phase.PRIVESC, "escalation": Phase.PRIVESC,
    "persistence": Phase.PERSISTENCE, "persist": Phase.PERSISTENCE,
    "cover": Phase.COVERING, "cleanup": Phase.COVERING, "tracks": Phase.COVERING,
    "report": Phase.REPORTING, "reporting": Phase.REPORTING,
    "remediate": Phase.REMEDIATION, "remediation": Phase.REMEDIATION, "fix": Phase.REMEDIATION,
    "remedy": Phase.REMEDIATION, "hardening": Phase.REMEDIATION,
    "maintain": Phase.PERSISTENCE, "maintaining": Phase.PERSISTENCE,
    "escalate": Phase.PRIVESC, "privilege": Phase.PRIVESC,
}

PROFILES: Dict[str, List[Phase]] = {
    "recon": [Phase.RECON],
    "osint": [Phase.RECON],
    "quick": [Phase.RECON, Phase.SCANNING, Phase.VULN_ANALYSIS, Phase.REPORTING],
    "web": [Phase.RECON, Phase.ENUMERATION, Phase.VULN_ANALYSIS, Phase.EXPLOITATION,
            Phase.REPORTING],
    "standard": [Phase.RECON, Phase.SCANNING, Phase.ENUMERATION, Phase.VULN_ANALYSIS,
                 Phase.EXPLOITATION, Phase.REPORTING, Phase.REMEDIATION],
    "full": [Phase.RECON, Phase.SCANNING, Phase.ENUMERATION, Phase.VULN_ANALYSIS,
             Phase.EXPLOITATION, Phase.PRIVESC, Phase.PERSISTENCE, Phase.COVERING,
             Phase.REPORTING, Phase.REMEDIATION],
    "audit": [Phase.PRIVESC, Phase.PERSISTENCE, Phase.COVERING, Phase.REPORTING,
              Phase.REMEDIATION],
}


def resolve_phases(items: Optional[Sequence[str]], profile: str = "standard") -> List[Phase]:
    if not items:
        return list(PROFILES.get(profile, PROFILES["standard"]))
    selected: List[Phase] = []
    for item in items:
        key = item.strip().lower()
        if key in PROFILES:
            selected.extend(PROFILES[key])
        elif key in PHASE_ALIASES:
            selected.append(PHASE_ALIASES[key])
        elif key in {"all", "everything"}:
            selected.extend(PROFILES["full"])
        else:
            raise ValueError(f"unknown phase '{item}'")
    seen = set()
    ordered = []
    for phase in PROFILES["full"]:
        if phase in selected and phase not in seen:
            ordered.append(phase)
            seen.add(phase)
    return ordered


class Orchestrator:
    def __init__(
        self,
        config: Config,
        target: str,
        *,
        scope: Optional[ScopeGuard] = None,
        profile: str = "standard",
        phases: Optional[Sequence[str]] = None,
        operator: str = "operator",
        authorization_ref: str = "",
        workspace_root: Optional[Path] = None,
        verbose: bool = False,
        quiet: bool = False,
        use_tor: Optional[bool] = None,
        scanner_imports: Optional[List[Path]] = None,
        code_paths: Optional[List[Path]] = None,
        dashboard=None,
        parallel: bool = False,
        max_workers: int = 4,
        backend: str = "thread",
        on_event=None,
    ) -> None:
        self.config = config
        if use_tor is not None:
            config.tor.enabled = use_tor
        self.target = target
        self.console = Console(verbose=verbose, quiet=quiet)
        self.profile = profile
        self.phase_names = phases
        self.operator = operator
        self.authorization_ref = authorization_ref
        self.workspace_root = workspace_root or Path(config.runtime.workspace)
        self.scope = scope or ScopeGuard(scope=config.scope)
        self.tor_manager: Optional[TorManager] = None
        self.rotator: Optional[IPRotator] = None
        self.workspace: Optional[Workspace] = None
        self.ctx: Optional[Context] = None
        self.scanner_imports = [Path(p) for p in (scanner_imports or [])]
        self.code_paths = [Path(p) for p in (code_paths or [])]
        self.dashboard = dashboard
        self.parallel = parallel
        self.max_workers = max_workers
        self.backend = backend
        self.on_event = on_event

    # ------------------------------------------------------------------ #
    def _prepare(self, campaign: Optional[Campaign] = None) -> Context:
        target_obj = campaign.target if campaign else Target(
            value=self.target,
            kind=self.scope.classify(self.target),
        )
        if campaign is None:
            self.scope.check(target_obj.host)
            campaign = Campaign(
                name=slugify(target_obj.host),
                target=target_obj,
                profile=self.profile,
                operator=self.operator,
                authorization_ref=self.scope.authorization_ref or self.authorization_ref,
            )
        else:
            self.operator = campaign.operator
            self.authorization_ref = campaign.authorization_ref

        if self.workspace is None:
            self.workspace = Workspace(self.workspace_root, campaign.name)

        # ---- Tor ----
        if self.config.tor.enabled:
            self.tor_manager = TorManager(self.config.tor)
            try:
                status = self.tor_manager.start()
                self.console.tor(status.summary())
                self.rotator = IPRotator(self.tor_manager, self.config.tor)
                record = self.rotator.assert_anonymous()
                self.console.tor(f"exit IP {record.ip} (confirmed Tor)")
                campaign.metadata["tor"] = {
                    "enabled": True,
                    "bootstrap": status.bootstrap,
                    "version": status.version,
                    "initial_exit_ip": record.ip,
                }
            except TorError as exc:
                if self.config.tor.require_tor:
                    raise
                self.console.warn(f"Tor unavailable, continuing without it: {exc}")
                campaign.metadata["tor"] = {"enabled": False, "error": str(exc)}
        else:
            campaign.metadata["tor"] = {"enabled": False}

        runner = Runner(self.config, self.workspace)
        http = HTTPClient(self.config, self.rotator, self.workspace)
        intel = IntelStore(http=http)
        ctx = Context(
            config=self.config,
            campaign=campaign,
            scope=self.scope,
            runner=runner,
            http=http,
            workspace=self.workspace,
            console=self.console,
            tor_manager=self.tor_manager,
            rotator=self.rotator,
            intel=intel,
            domain=target_obj.host if not target_obj.is_url else target_obj.host,
        )
        self.ctx = ctx
        self.workspace.audit(
            "campaign_start",
            target=target_obj.value,
            profile=self.profile,
            tor=bool(self.config.tor.enabled),
            authorization=self.authorization_ref,
        )
        return ctx

    # ------------------------------------------------------------------ #
    def run(self, phases: Optional[Sequence[Phase]] = None) -> Campaign:
        ctx = self._prepare()
        plan = list(phases) if phases else resolve_phases(self.phase_names, self.profile)
        started = time.time()

        self._banner(plan)

        if self.parallel and len(plan) > 1:
            return self._run_parallel(ctx, plan)

        for phase in plan:
            agent_cls = AGENT_REGISTRY.get(phase)
            if agent_cls is None:
                continue
            agent = agent_cls(ctx)
            if not agent.should_run():
                ctx.campaign.ensure_phase(phase).status = "skipped"
                self.console.skip(f"{agent.title} skipped (authorisation not confirmed)")
                continue
            try:
                agent.run()
            except ScopeViolation as exc:
                self.console.fail(str(exc))
                break
            if phase is Phase.VULN_ANALYSIS and self.code_paths:
                self._run_code_review(ctx)
            if phase is Phase.VULN_ANALYSIS and self.scanner_imports:
                from .phases.scanner_import import cross_reference, import_scans

                summary = import_scans(ctx, self.scanner_imports)
                ctx.artifacts["scanner_import"] = summary
                if self.workspace:
                    self.workspace.write_json(
                        "vulnerability_analysis", "scanner-import.json", summary
                    )
                cross_reference(ctx)

        if self.rotator:
            ctx.campaign.metadata["tor"] = {
                **ctx.campaign.metadata.get("tor", {}),
                **self.rotator.report(),
            }
            if self.workspace:
                self.workspace.write_json("reporting", "tor-sessions.json", self.rotator.report())
        ctx.campaign.finished = utcnow()
        if self.workspace:
            self.workspace.save_campaign(ctx.campaign)
            self.workspace.audit("campaign_end", duration=round(time.time() - started, 1),
                                 findings=len(ctx.campaign.findings))
            self._record_history(self.workspace, ctx.campaign)
        return ctx.campaign

    def _run_code_review(self, ctx) -> None:
        """Static review of client source. Adds findings to the same campaign as remote work."""
        from .intel import codereview

        totals = {"files": 0, "findings": 0}
        for root in self.code_paths:
            result = codereview.review_tree(root)
            converted = result.to_findings()
            existing = {f.id for f in ctx.campaign.findings}
            added = [f for f in converted if f.id not in existing]
            ctx.campaign.findings.extend(added)
            totals["files"] += result.files_scanned
            totals["findings"] += len(added)
            self.console.info(
                f"[dim]code review {root}: {result.files_scanned} files, "
                f"{len(added)} finding(s)[/dim]"
            )
            if self.workspace:
                self.workspace.write_json("vulnerability_analysis",
                                          f"code-review-{root.name}.json", result.to_dict())
        ctx.artifacts["code_review"] = totals
        ctx.campaign.metadata["code_review"] = totals

    def _run_parallel(self, ctx, plan: List[Phase]) -> Campaign:
        """Execute phases in dependency stages, several at a time."""
        from .swarm import Swarm

        started = time.time()
        agents = {}
        for phase in plan:
            agent_cls = AGENT_REGISTRY.get(phase)
            if agent_cls is None:
                continue
            agent = agent_cls(ctx)
            if not agent.should_run():
                ctx.campaign.ensure_phase(phase).status = "skipped"
                self.console.skip(f"{agent.title} skipped (authorisation not confirmed)")
                continue
            agents[phase] = lambda cls=agent_cls: cls(ctx)

        if not agents:
            ctx.campaign.finished = utcnow()
            if self.workspace:
                self.workspace.save_campaign(ctx.campaign)
                self._record_history(self.workspace, ctx.campaign)
            return ctx.campaign

        swarm = Swarm(
            ctx, agents,
            max_workers=self.max_workers,
            backend=self.backend,
            session_name=f"hornet-{ctx.campaign.name}"[:40],
            on_event=self.on_event or (lambda m: self.console.info(f"[dim]{m}[/dim]")),
        )
        runs = swarm.execute([p for p in plan if p in agents])

        if self.code_paths and Phase.VULN_ANALYSIS in agents:
            self._run_code_review(ctx)
        if self.scanner_imports and Phase.VULN_ANALYSIS in agents:
            from .phases.scanner_import import cross_reference, import_scans

            summary = import_scans(ctx, self.scanner_imports)
            ctx.artifacts["scanner_import"] = summary
            if self.workspace:
                self.workspace.write_json("vulnerability_analysis", "scanner-import.json", summary)
            cross_reference(ctx)

        if self.rotator:
            ctx.campaign.metadata["tor"] = {
                **ctx.campaign.metadata.get("tor", {}),
                **self.rotator.report(),
            }
        ctx.campaign.metadata["swarm"] = {
            "backend": self.backend,
            "workers": self.max_workers,
            "runs": [r.to_dict() for r in runs],
        }
        ctx.campaign.finished = utcnow()
        if self.workspace:
            self.workspace.save_campaign(ctx.campaign)
            self.workspace.write_json("reporting", "swarm.json", ctx.campaign.metadata["swarm"])
            self.workspace.audit("campaign_end", parallel=True,
                                 duration=round(time.time() - started, 1),
                                 findings=len(ctx.campaign.findings))
            self._record_history(self.workspace, ctx.campaign)
        if not self.console.quiet:
            from .swarm import Swarm as _Swarm

            _Swarm.render(runs)
        return ctx.campaign

    def resume(self, workspace_path: Path, phases: Optional[Sequence[Phase]] = None) -> Campaign:
        ws = Workspace.__new__(Workspace)  # bypass timestamped dir creation
        ws.root = workspace_path.parent
        ws.path = workspace_path
        ws.slug = workspace_path.name
        ws._audit = ws.path / "audit.log"
        ws.campaign_file = ws.path / "campaign.json"
        campaign = ws.load_campaign()
        self.workspace = ws
        ctx = self._prepare(campaign)
        plan = list(phases) if phases else resolve_phases(self.phase_names, campaign.profile)
        for phase in plan:
            agent_cls = AGENT_REGISTRY.get(phase)
            if agent_cls is None:
                continue
            agent = agent_cls(ctx)
            if not agent.should_run():
                self.console.skip(f"{agent.title} skipped")
                continue
            agent.run()
        ctx.campaign.finished = utcnow()
        ws.save_campaign(ctx.campaign)
        self._record_history(ws, ctx.campaign)
        return ctx.campaign

    # ------------------------------------------------------------------ #
    def _record_history(self, ws, campaign) -> None:
        """Snapshot every completed run so the next one can be compared against it.

        This is deliberately automatic: an operator running an assessment for the third month in
        a row should not have to remember to ask for the history, and a report that cannot say
        what changed since last month is half a deliverable.
        """
        if getattr(self.config.runtime, "dry_run", False):
            return
        try:
            from . import regress

            payload = regress.record(campaign, ws.path, label=f"run-{campaign.id}")
            ws.save_campaign(campaign)
        except Exception as exc:                     # history must never fail an engagement
            self.console.detail(f"history not recorded: {exc}")
            return
        if payload.get("headline"):
            self.console.detail(payload["headline"])

    # ------------------------------------------------------------------ #
    def _banner(self, plan: List[Phase]) -> None:
        if self.console.quiet:
            return
        from rich.panel import Panel
        from rich.table import Table

        campaign = self.ctx.campaign  # type: ignore[union-attr]
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold cyan", no_wrap=True)
        table.add_column()
        table.add_row("target", campaign.target.value)
        if campaign.target.resolved:
            table.add_row("resolved", ", ".join(campaign.target.resolved[:4]))
        table.add_row("profile", self.profile)
        table.add_row("scope", self.scope.summary())
        table.add_row("tor", "enabled" if self.config.tor.enabled else "disabled")
        table.add_row("dry-run", "yes" if self.config.runtime.dry_run else "no")
        table.add_row("authorization", self.authorization_ref or "not recorded")
        table.add_row(
            "phases",
            " → ".join(PHASE_LABELS.get(p, ("--", p.value, ""))[1] for p in plan),
        )
        table.add_row("workspace", str(self.workspace.path) if self.workspace else "-")
        if self.console._rich is not None:
            self.console._rich.print(
                Panel(table, title="[bold]hornet · engagement[/bold]", border_style="cyan")
            )


def start_engagement(config: Config, target: str, **kwargs) -> Campaign:
    """Convenience wrapper used by the CLI."""
    return Orchestrator(config, target, **kwargs).run()
