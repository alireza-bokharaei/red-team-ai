"""Hornet command line interface."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List, Optional

import typer

from . import __version__
from .ai.analyst import AIAnalyst
from .config import Config, DEFAULT_CONFIG_PATH, write_default_config
from .errors import AuthorizationError, ScopeViolation, TorError
from .models import Campaign, PHASE_LABELS, Phase
from . import playbooks as playbook_registry
from .orchestrator import PROFILES, Orchestrator, resolve_phases
from .report import ReportGenerator
from .scope import ScopeGuard
from .tor.manager import TorManager
from .tor.rotator import IPRotator
from .tools import registry
from .tools.http import HTTPClient, check_clearnet_ip, check_tor
from .workspace import Workspace

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Hornet — multi-agent red team operations framework (authorised testing only).",
)
tor_app = typer.Typer(no_args_is_help=True, help="Tor anonymisation controls.")
tools_app = typer.Typer(no_args_is_help=True, help="External tool inventory.")
config_app = typer.Typer(no_args_is_help=True, help="Configuration management.")
report_app = typer.Typer(no_args_is_help=True, help="Report operations.")
app.add_typer(tor_app, name="tor")
app.add_typer(tools_app, name="tools")
app.add_typer(config_app, name="config")
app.add_typer(report_app, name="report")


LOGO = r"""
   ___  ___  ___  ___  ___  ___  ___  ___  ___
  | _ \| __|/   \/ __||_ _|| _ \|_ _|| __|| _ \
  |   /| _||  o  \__ \ | | |   / | | | _| |  _/
  |_|_\|___|\___/|___/|___||_|_\|___||___||_|
  multi-agent red team framework · v{version}
"""


def _banner() -> None:
    try:
        from rich.console import Console

        console = Console(highlight=False)
        console.print(f"[bold red]{LOGO.format(version=__version__)}[/bold red]", end="")
        console.print(
            "[dim]authorised engagements only · think like a hacker, protect like a pro[/dim]\n"
        )
    except Exception:  # pragma: no cover
        print(LOGO.format(version=__version__))


def _fail(message: str, code: int = 1) -> None:
    from rich.console import Console

    Console(stderr=True).print(f"[bold red]✘[/bold red] {message}")
    raise typer.Exit(code)


def _quiet_import(module: str) -> None:
    """Import a module, swallowing the chatter some optional libs print on failure."""
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        __import__(module)


def _ok(message: str) -> None:
    from rich.console import Console

    Console().print(f"[green]✔[/green] {message}")


def _note(message: str) -> None:
    from rich.console import Console

    Console().print(f"[dim]› {message}[/dim]")


def _warn(message: str) -> None:
    from rich.console import Console

    Console(stderr=True).print(f"[yellow]▲[/yellow] {message}")


# --------------------------------------------------------------------------- #
#  version
# --------------------------------------------------------------------------- #
@app.command()
def version() -> None:
    """Print the framework version."""
    _banner()
    _ok(f"hornet {__version__}")


# --------------------------------------------------------------------------- #
#  run
# --------------------------------------------------------------------------- #
@app.command()
def run(
    target: str = typer.Argument(..., help="Domain, IP, CIDR or URL in scope"),
    profile: str = typer.Option("standard", "--profile", "-p",
                                help=f"Engagement profile: {', '.join(PROFILES)}"),
    phase: Optional[List[str]] = typer.Option(None, "--phase",
                                              help="Explicit phases (repeatable): recon, scan, "
                                                   "enum, vuln, exploit, privesc, persistence, "
                                                   "cover, report, remedy"),
    playbook: Optional[str] = typer.Option(None, "--playbook",
                                            help="Scenario playbook (see `hornet playbooks`)"),
    scope_file: Optional[Path] = typer.Option(None, "--scope-file",
                                              help="Text file: one domain/CIDR per line, ! excludes"),
    scanner_import: Optional[List[Path]] = typer.Option(
        None, "--scanner-import",
        help="Import a commercial scanner export (repeatable): Nessus, Qualys, OpenVAS, "
             "Burp, Acunetix, Nexpose, Nuclei JSONL, Snyk, DefectDojo, CSV",
    ),
    bounty: Optional[str] = typer.Option(
        None, "--bounty",
        help="Also write bug-bounty submissions: generic | hackerone | bugcrowd | "
             "intigriti | yeswehack | auto",
    ),
    code_paths: Optional[List[Path]] = typer.Option(
        None, "--code",
        help="Review a source tree as part of the engagement (repeatable). Findings join the "
             "same report as the remote testing.",
    ),
    operator: str = typer.Option("operator", "--operator", help="Operator name for the report"),
    authorization_ref: str = typer.Option("", "--authorization-ref",
                                          help="Written authorisation reference (contract/ticket)"),
    authorized: bool = typer.Option(False, "--i-have-authorization",
                                    help="Confirm you hold written permission to test the target"),
    active: bool = typer.Option(False, "--active",
                                help="Enable active exploitation validation (phase 05)"),
    tor: Optional[bool] = typer.Option(None, "--tor/--no-tor",
                                       help="Force Tor on/off (default: config)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan only: no commands and no network traffic"),
    config_path: Optional[Path] = typer.Option(None, "--config", help="Path to config.yaml"),
    workspace: Optional[Path] = typer.Option(None, "--workspace", help="Engagement output root"),
    formats: Optional[str] = typer.Option(None, "--formats",
                                          help="Report formats, comma separated: html,pdf,md,json,csv"),
    ai: Optional[bool] = typer.Option(None, "--ai/--no-ai",
                                      help="Enable LLM narrative analysis"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
) -> None:
    """Execute an engagement against an authorised target."""
    if not quiet:
        _banner()

    config = Config.load(config_path)
    if playbook:
        book = playbook_registry.get(playbook)
        if book is None:
            _fail(f"unknown playbook '{playbook}' — run `hornet playbooks`")
        phase = phase or book.phases
        if book.tor is not None and tor is None:
            tor = book.tor
        if book.active:
            config.runtime.allow_active_exploitation = True
        if book.rate_limit is not None:
            config.runtime.rate_limit = book.rate_limit
        if formats is None:
            formats = ",".join(book.report_formats)
    if dry_run:
        config.runtime.dry_run = True
    if formats:
        config.report.formats = [f.strip().lower() for f in formats.split(",") if f.strip()]
    if ai is not None:
        config.ai.enabled = ai
    if active:
        config.runtime.allow_active_exploitation = True

    try:
        plan = resolve_phases(phase, profile)
    except ValueError as exc:
        _fail(str(exc))

    active_phases = {Phase.EXPLOITATION, Phase.SCANNING, Phase.ENUMERATION}
    needs_auth = config.runtime.require_authorization and bool(active_phases & set(plan))

    scope = ScopeGuard.from_file(scope_file, config.scope) if scope_file else ScopeGuard(config.scope)

    if needs_auth and not dry_run:
        try:
            scope.require_authorization(
                authorization_ref or config.scope.authorization_ref,
                authorized,
            )
        except AuthorizationError as exc:
            _fail(f"{exc}\n\n  Read SECURITY.md — testing without permission is a crime.")

    orchestrator = Orchestrator(
        config,
        target,
        scope=scope,
        profile=profile,
        phases=phase,
        operator=operator,
        authorization_ref=authorization_ref,
        workspace_root=workspace,
        verbose=verbose,
        quiet=quiet,
        use_tor=tor,
        scanner_imports=scanner_import,
        code_paths=code_paths,
    )

    try:
        campaign = orchestrator.run(plan)
    except ScopeViolation as exc:
        _fail(str(exc))
    except AuthorizationError as exc:
        _fail(str(exc))
    except TorError as exc:
        _fail(f"{exc}\n\n  Start Tor manually or run with --no-tor (not recommended).")
    except KeyboardInterrupt:
        _fail("interrupted — partial state saved in the engagement workspace", code=130)

    _print_summary(campaign, orchestrator.workspace, bounty=bounty)


def _print_summary(campaign: Campaign, workspace: Optional[Workspace],
                   bounty: Optional[str] = None) -> None:
    from rich.console import Console
    from rich.table import Table

    console = Console(highlight=False, soft_wrap=True)
    counts = campaign.severity_counts

    table = Table(title="engagement summary", border_style="cyan", show_header=True)
    table.add_column("metric", style="dim")
    table.add_column("value", justify="right")
    table.add_row("target", campaign.target.value)
    table.add_row("exposure index", f"{campaign.risk_score}/100")
    for severity in ("critical", "high", "medium", "low", "info"):
        style = {"critical": "bold red", "high": "red", "medium": "yellow",
                 "low": "cyan", "info": "dim"}[severity]
        table.add_row(severity, f"[{style}]{counts[severity]}[/{style}]")
    table.add_row("hosts", str(len(campaign.hosts)))
    table.add_row("open ports", str(campaign.open_port_count))
    if workspace:
        table.add_row("workspace", str(workspace.path))
        report_dir = workspace.path / "report"
        if report_dir.exists():
            for path in sorted(report_dir.iterdir()):
                table.add_row(f"report .{path.suffix}", str(path))
        if bounty:
            from .report import bugbounty as _bugbounty

            chosen = _bugbounty.best_platform(campaign) if bounty == "auto" else bounty
            if chosen in _bugbounty.PROFILES:
                written = _bugbounty.build(campaign, workspace.path / "bounty", chosen)
                table.add_row("bounty", f"{len(written) - 2} submission(s) · "
                                        f"{_bugbounty.PROFILES[chosen].label}")
            else:
                _warn(f"unknown bounty profile '{chosen}' — skipped")
    console.print()
    console.print(table)

    top = [f for f in campaign.findings if f.severity.value in ("critical", "high")][:8]
    if top:
        console.print("\n[bold]priority findings[/bold]")
        for finding in top:
            color = "bold red" if finding.severity.value == "critical" else "red"
            console.print(
                f"  [{color}]◆ {finding.severity.value.upper():<8}[/{color}] {finding.title}"
                f" [dim]({finding.asset})[/dim]"
            )
    console.print()


# --------------------------------------------------------------------------- #
#  resume / list / show
# --------------------------------------------------------------------------- #
@app.command()
def resume(
    workspace_path: Path = typer.Argument(..., help="Path to an engagement workspace"),
    phase: Optional[List[str]] = typer.Option(None, "--phase"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Continue a previous engagement from its saved campaign.json."""
    config = Config.load(config_path)
    if not (workspace_path / "campaign.json").exists():
        _fail(f"{workspace_path} is not an engagement workspace (no campaign.json)")
    campaign = json.loads((workspace_path / "campaign.json").read_text(encoding="utf-8"))
    orchestrator = Orchestrator(
        config,
        campaign["target"]["value"],
        profile=campaign.get("profile", "standard"),
        phases=phase,
        operator=campaign.get("operator", "operator"),
        authorization_ref=campaign.get("authorization_ref", ""),
        workspace_root=workspace_path.parent,
        verbose=verbose,
    )
    orchestrator.scope.authorized = True
    orchestrator.scope.authorization_ref = campaign.get("authorization_ref", "")
    try:
        result = orchestrator.resume(workspace_path, resolve_phases(phase, campaign.get("profile", "standard")))
    except TorError as exc:
        _fail(str(exc))
    _print_summary(result, orchestrator.workspace)


@app.command("list")
def list_engagements(
    workspace: Path = typer.Option(Path("engagements"), "--workspace"),
) -> None:
    """List saved engagements."""
    from rich.console import Console
    from rich.table import Table

    root = Path(workspace)
    if not root.exists():
        _fail(f"no engagements under {root}")
    table = Table(title=f"engagements · {root}", border_style="cyan")
    table.add_column("workspace", style="cyan")
    table.add_column("target")
    table.add_column("findings", justify="right")
    table.add_column("risk", justify="right")
    table.add_column("finished", style="dim")

    for entry in sorted(root.iterdir()):
        manifest = entry / "campaign.json"
        if not manifest.exists():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        table.add_row(
            entry.name,
            data.get("target", {}).get("value", "?"),
            str(len(data.get("findings", []))),
            str(data.get("risk_score", 0)),
            data.get("finished", "in progress"),
        )
    Console().print(table)


@app.command("show")
def show(
    workspace_path: Path = typer.Argument(...),
    severity: Optional[str] = typer.Option(None, "--severity"),
) -> None:
    """Show the findings of a saved engagement."""
    from rich.console import Console
    from rich.table import Table

    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    table = Table(title=f"{data.get('target', {}).get('value')} · findings", border_style="cyan")
    table.add_column("id", style="dim")
    table.add_column("sev")
    table.add_column("cvss", justify="right")
    table.add_column("title")
    table.add_column("asset", style="dim")

    for finding in data.get("findings", []):
        if severity and finding.get("severity") != severity.lower():
            continue
        color = {"critical": "bold red", "high": "red", "medium": "yellow",
                 "low": "cyan", "info": "dim"}.get(finding.get("severity"), "white")
        table.add_row(
            finding.get("id", ""),
            f"[{color}]{finding.get('severity', '').upper()}[/{color}]",
            f"{finding.get('cvss_score', 0):.1f}" if finding.get("cvss_score") else "—",
            finding.get("title", ""),
            finding.get("asset", ""),
        )
    Console().print(table)


# --------------------------------------------------------------------------- #
#  tor
# --------------------------------------------------------------------------- #
@tor_app.command("status")
def tor_status(config_path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Show Tor daemon and circuit status."""
    from rich.console import Console
    from rich.table import Table

    config = Config.load(config_path)
    manager = TorManager(config.tor)
    status = manager.status()
    console = Console()
    table = Table(title="tor status", border_style="magenta")
    table.add_column("property", style="dim")
    table.add_column("value")
    table.add_row("installed", "yes" if status.installed else "no")
    table.add_row("socks port", f"{config.tor.socks_host}:{config.tor.socks_port} "
                                f"({'open' if status.socks_ok else 'closed'})")
    table.add_row("control port", f"{config.tor.socks_host}:{config.tor.control_port} "
                                  f"({'open' if status.control_ok else 'closed'})")
    table.add_row("bootstrap", f"{status.bootstrap}% {status.bootstrap_summary}")
    table.add_row("version", status.version or "unknown")
    table.add_row("circuits", str(status.circuits))
    table.add_row("exit nodes", ", ".join(status.exit_nodes) or "—")
    console.print(table)

    if status.socks_ok:
        rotator = IPRotator(manager, config.tor)
        try:
            record = rotator.current_ip()
            console.print(
                f"\n[magenta]◈[/magenta] exit IP [bold]{record.ip}[/bold] "
                + ("[green](confirmed Tor)[/green]" if record.is_tor
                   else "[red](NOT Tor — traffic is leaking!)[/red]")
            )
        except TorError as exc:
            console.print(f"[red]✘[/red] {exc}")

    if not status.installed:
        console.print("\n[yellow]install tor:[/yellow] sudo apt install -y tor tor-geoipdb")


@tor_app.command("start")
def tor_start(config_path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Start a Hornet-managed Tor instance."""
    config = Config.load(config_path)
    manager = TorManager(config.tor)
    try:
        status = manager.start()
    except TorError as exc:
        _fail(str(exc))
    _ok(status.summary())
    if manager.process:
        _ok(f"tor pid {manager.process.pid} · log {manager.log_file}")


@tor_app.command("rotate")
def tor_rotate(
    times: int = typer.Option(1, "--times", "-n", help="Number of rotations"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Rotate the Tor circuit and print the new exit IP."""
    config = Config.load(config_path)
    manager = TorManager(config.tor)
    rotator = IPRotator(manager, config.tor)
    if not manager.installed():
        _fail("Tor is not installed (sudo apt install -y tor)")
    try:
        rotator.current_ip()
    except TorError as exc:
        _fail(str(exc))
    for _ in range(times):
        record = rotator.rotate()
        _ok(f"exit IP → {record.ip} (tor={record.is_tor})")
    print()
    print(rotator.render())


@tor_app.command("check")
def tor_check(config_path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Verify anonymity: Tor confirmation plus clearnet comparison."""
    from rich.console import Console

    config = Config.load(config_path)
    console = Console()
    clearnet = check_clearnet_ip()
    console.print(f"[dim]clearnet IP :[/dim] {clearnet}")

    if not config.tor.enabled:
        config.tor.enabled = True
    result = check_tor(config)
    if not result.get("ok"):
        _fail(f"could not verify Tor: {result.get('error')}")
    console.print(f"[dim]tor exit IP :[/dim] {result['ip']}")
    console.print(
        "[green]✔ traffic is routed through Tor[/green]" if result["is_tor"]
        else "[bold red]✘ check.torproject.org says this is NOT a Tor exit — do not proceed[/bold red]"
    )
    if result["ip"] == clearnet:
        console.print("[bold red]✘ exit IP equals your clearnet IP — anonymisation is broken[/bold red]")
        raise typer.Exit(1)


@tor_app.command("monitor")
def tor_monitor(
    interval: float = typer.Option(60.0, "--interval", help="Seconds between rotations"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Continuously rotate circuits (Ctrl-C to stop)."""
    from rich.console import Console
    import time

    config = Config.load(config_path)
    config.tor.enabled = True
    manager = TorManager(config.tor)
    rotator = IPRotator(manager, config.tor)
    console = Console()
    console.print(f"[magenta]◈ rotating every {interval:.0f}s — Ctrl-C to stop[/magenta]")
    try:
        while True:
            try:
                record = rotator.rotate()
                console.print(f"  [#] {record.ip:<16} tor={record.is_tor}")
            except TorError as exc:
                console.print(f"  [red]{exc}[/red]")
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[dim]stopped[/dim]")
        console.print(rotator.render())


@tor_app.command("clean")
def tor_clean(config_path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Stop the managed Tor instance."""
    config = Config.load(config_path)
    TorManager(config.tor).stop()
    _ok("managed tor instance stopped")


# --------------------------------------------------------------------------- #
#  tools
# --------------------------------------------------------------------------- #
@tools_app.command("list")
def tools_list(
    category: Optional[str] = typer.Option(None, "--category",
                                           help="recon|scan|enum|vuln|exploit|privesc|post"),
    missing_only: bool = typer.Option(False, "--missing", help="Only show what is not installed"),
) -> None:
    """List supported external tools and installation status."""
    from rich.console import Console
    from rich.table import Table

    table = Table(title="tool inventory", border_style="cyan")
    table.add_column("tool", style="cyan", no_wrap=True)
    table.add_column("category", style="dim")
    table.add_column("status", no_wrap=True)
    table.add_column("purpose")

    for name, spec in sorted(registry.TOOLS.items()):
        if category and spec.category != category:
            continue
        present = spec.available()
        if missing_only and present:
            continue
        status = "[green]installed[/green]" if present else "[red]missing[/red]"
        table.add_row(name, spec.category, status, spec.purpose)
    Console().print(table)


@tools_app.command("install-plan")
def tools_install_plan(
    shell: bool = typer.Option(False, "--shell", help="Emit an executable install script"),
) -> None:
    """Show how to install every missing tool."""
    plan = registry.install_plan()
    missing = registry.missing()
    if not missing:
        _ok("all known tools are installed")
        return
    if shell:
        print("#!/usr/bin/env bash\n# Hornet tool bootstrap — review before running\nset -e")
        for command, names in plan.items():
            print(f"\n# {', '.join(names)}")
            print(command)
        return
    from rich.console import Console

    console = Console()
    console.print(f"[yellow]{len(missing)} tool(s) missing[/yellow]\n")
    for command, names in sorted(plan.items(), key=lambda kv: -len(kv[1])):
        console.print(f"[bold cyan]{', '.join(names)}[/bold cyan]\n  {command}\n")
    no_hint = [n for n, s in missing.items() if not s.install]
    if no_hint:
        console.print(f"[dim]no install hint available: {', '.join(no_hint)}[/dim]")


@tools_app.command("check")
def tools_check() -> None:
    """Quick environment readiness check."""
    import shutil

    from rich.console import Console

    console = Console()
    essential = ["nmap", "nuclei", "nikto", "gobuster", "sqlmap", "hydra", "dig", "whois"]
    console.print("[bold]essential[/bold]")
    for name in essential:
        present = bool(shutil.which(name))
        console.print(f"  {'[green]✔[/green]' if present else '[yellow]○[/yellow]'} {name}")
    console.print("\n[bold]anonymisation[/bold]")
    for name in ("tor", "torsocks", "proxychains4"):
        present = bool(shutil.which(name))
        console.print(f"  {'[green]✔[/green]' if present else '[yellow]○[/yellow]'} {name}")
    console.print("\n[dim]run `hornet tools install-plan --shell > install.sh` for the rest[/dim]")


# --------------------------------------------------------------------------- #
#  config
# --------------------------------------------------------------------------- #
@config_app.command("init")
def config_init(
    path: Path = typer.Option(DEFAULT_CONFIG_PATH, "--path"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """Write a default configuration file."""
    target = write_default_config(Path(path), force=force)
    _ok(f"configuration written to {target}")


@config_app.command("show")
def config_show(
    path: Optional[Path] = typer.Option(None, "--path"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Print the effective configuration."""
    config = Config.load(path)
    if as_json:
        print(json.dumps(config.as_dict(), indent=2))
        return
    config.raw = config.as_dict()
    try:
        import yaml

        print(yaml.safe_dump(config.as_dict(), sort_keys=False))
    except Exception:
        print(json.dumps(config.as_dict(), indent=2))


@config_app.command("torrc")
def config_torrc(path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Print the torrc Hornet would use for a managed instance."""
    config = Config.load(path)
    print(TorManager(config.tor).torrc())


# --------------------------------------------------------------------------- #
#  report
# --------------------------------------------------------------------------- #
@report_app.command("build")
def report_build(
    workspace_path: Path = typer.Argument(...),
    formats: str = typer.Option("html,md,json", "--formats"),
    ai: bool = typer.Option(False, "--ai", help="Enable LLM narrative analysis"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Rebuild the deliverables from a saved engagement."""
    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    config = Config.load(config_path)
    config.ai.enabled = ai
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
    _attach_retest(campaign, workspace_path)
    generator = ReportGenerator(config)

    analyst_text = {}
    if ai:
        result = AIAnalyst(config.ai).analyse(campaign)
        analyst_text = {
            "executive_summary": result.executive_summary,
            "attack_chains": result.attack_chains,
            "remediation_plan": result.remediation_plan,
            "detection_notes": result.detection_notes,
            "source": result.source,
        }
    outputs = generator.generate(
        campaign,
        formats=[f.strip() for f in formats.split(",")],
        ai=False,
        outdir=workspace_path / "report",
        analyst_text=analyst_text,
    )
    for fmt, path in outputs.items():
        _ok(f"{fmt.upper():<4} {path}")


@app.command("retest")
def retest(
    workspace_path: Path = typer.Argument(...),
    baseline: bool = typer.Option(False, "--baseline",
                                  help="Record the current state as the baseline (first run)"),
    only: Optional[str] = typer.Option(None, "--only", help="Comma-separated finding IDs"),
    timeout: float = typer.Option(8.0, "--timeout", help="Per-check timeout in seconds"),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable output"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Re-run the checks for saved findings and diff against the baseline."""
    from rich.console import Console
    from rich.table import Table

    from .retest import (compare, execute, headline, load_baseline, plan, save_baseline,
                         tally)

    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
    if not campaign.findings:
        _warn("no findings to retest")
        return

    retest_plan = plan(campaign)
    baseline_path = workspace_path / "retest" / "baseline.json"
    selected = [item.strip() for item in only.split(",")] if only else None

    observations = execute(retest_plan, timeout=timeout, only=selected)
    if baseline or not baseline_path.exists():
        save_baseline(observations, baseline_path)
        _ok(f"baseline recorded → {baseline_path}")
        if not json_out:
            console = Console()
            table = Table(box=None, show_header=True, header_style="bold", padding=(0, 2))
            table.add_column("finding")
            table.add_column("check")
            table.add_column("state")
            for observation in observations:
                state = ("vulnerable" if observation.vulnerable else
                         "not vulnerable" if observation.vulnerable is False else "manual")
                table.add_row(observation.finding_id, observation.kind, state)
            console.print(table)
            _note("run again after the fixes to see what changed")
        return

    rows = compare(load_baseline(baseline_path), observations)
    counts = tally(rows)

    if json_out:
        print(json.dumps({"headline": headline(rows, campaign), "tally": counts,
                          "rows": rows}, indent=2))
        return

    console = Console()
    table = Table(title="retest results", border_style="cyan", header_style="bold")
    table.add_column("finding", style="dim")
    table.add_column("before")
    table.add_column("now")
    table.add_column("outcome")
    table.add_column("detail", overflow="fold")
    colours = {"fixed": "green", "still vulnerable": "bold red", "regressed": "bold red",
               "partially fixed": "yellow", "not testable": "dim",
               "needs manual check": "yellow"}
    for row in rows:
        colour = colours.get(row["outcome"], "white")
        table.add_row(
            row["finding_id"],
            "—" if row["before"] is None else ("vulnerable" if row["before"] else "clean"),
            "—" if row["after"] is None else ("vulnerable" if row["after"] else "clean"),
            f"[{colour}]{row['outcome']}[/{colour}]",
            row["detail"] or "",
        )
    console.print()
    console.print(table)
    console.print()
    _ok(headline(rows, campaign))

    payload = {
        "headline": headline(rows, campaign),
        "tally": counts,
        "rows": rows,
        "generated": observation_time(observations),
    }
    out = workspace_path / "retest" / f"retest-{payload['generated'][:10]}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    _ok(f"written → {out}")

    # Persist into the campaign so `report build` renders the retest section without a flag.
    campaign.metadata["retest"] = payload
    latest = workspace_path / "retest" / "latest.json"
    latest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if counts.get("fixed"):
        _note("regenerate the report with `hornet report build` to include the retest section")


def _attach_retest(campaign: Campaign, workspace_path: Path) -> None:
    """Load the most recent retest run so the report can show it without extra flags."""
    latest = Path(workspace_path) / "retest" / "latest.json"
    if latest.exists():
        try:
            campaign.metadata["retest"] = json.loads(latest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass


def observation_time(observations) -> str:
    """Timestamp of a retest run, used for the output filename."""
    from datetime import datetime, timezone

    if observations:
        return observations[0].at
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
#  backup
# --------------------------------------------------------------------------- #
backup_app = typer.Typer(no_args_is_help=True, help="Full backup, inspection and restore.")
app.add_typer(backup_app, name="backup")


@backup_app.command("create")
def backup_create(
    output: Optional[Path] = typer.Option(None, "--output", "-o",
                                          help="Archive path or directory (default: cwd)"),
    full: bool = typer.Option(False, "--full",
                              help="Include the application source, not just the environment"),
    no_workspaces: bool = typer.Option(False, "--no-workspaces",
                                       help="Exclude engagement data (config and tools only)"),
    with_secrets: bool = typer.Option(False, "--with-secrets",
                                      help="Include credentials in the archive (default: redacted)"),
    compress: bool = typer.Option(True, "--compress/--no-compress"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Write one archive containing config, environment, toolchain and engagement data."""
    from . import backup as backup_mod

    config = Config.load(config_path)
    _note("collecting inventory …")
    result = backup_mod.create(
        config, output, full=full, include_workspaces=not no_workspaces,
        include_secrets=with_secrets, config_path=config_path, compress=compress,
    )
    info = result.summary()
    _ok(f"backup written → {info['path']}  ({info['size_human']})")
    _ok(f"{info['members']} files · {info['workspaces']} workspace(s) · "
        f"{info['tools_installed']} external tool(s) recorded")
    if not info["secrets_included"]:
        _note("credentials were redacted — use --with-secrets only for a secure, encrypted copy")
    if not full:
        _note("this archive records the environment; add --full to include the source tree")


@backup_app.command("list")
def backup_list(archive: Path = typer.Argument(...)) -> None:
    """Show what an archive contains without extracting it."""
    from . import backup as backup_mod

    try:
        contents = backup_mod.list_contents(archive)
    except Exception as exc:
        _fail(str(exc))
    manifest = contents["manifest"]
    print(json.dumps({
        "created": manifest.get("created"),
        "host": manifest.get("host"),
        "python": manifest.get("python"),
        "platform": manifest.get("platform"),
        "full_source": manifest.get("include_source"),
        "workspaces": manifest.get("inventory", {}).get("workspaces", []),
        "tools_installed": sum(1 for t in manifest.get("inventory", {}).get("tools", [])
                               if t.get("installed") == "yes"),
        "contents": contents["groups"],
    }, indent=2))


@backup_app.command("verify")
def backup_verify(archive: Path = typer.Argument(...)) -> None:
    """Re-hash every file in an archive and report corruption."""
    from . import backup as backup_mod

    result = backup_mod.verify(archive)
    if result.get("ok"):
        _ok(f"archive is intact — {result['checked']} files verified")
        return
    if result.get("error"):
        _fail(f"cannot verify: {result['error']}")
    for name in result.get("corrupt", [])[:10]:
        _warn(f"checksum mismatch: {name}")
    for name in result.get("missing", [])[:10]:
        _warn(f"missing member: {name}")
    _fail(f"archive damaged — {len(result.get('corrupt', []))} corrupt, "
          f"{len(result.get('missing', []))} missing")


@backup_app.command("restore")
def backup_restore(
    archive: Path = typer.Argument(...),
    destination: Path = typer.Option(Path("."), "--to", help="Directory to restore into"),
    overwrite: bool = typer.Option(False, "--overwrite",
                                   help="Replace existing files instead of skipping them"),
    only: Optional[str] = typer.Option(None, "--only",
                                       help="Restore only directories, e.g. config,workspaces"),
) -> None:
    """Extract an archive, keeping anything that already exists unless --overwrite."""
    from . import backup as backup_mod

    try:
        result = backup_mod.restore(
            archive, destination, overwrite=overwrite,
            only=[part.strip() for part in only.split(",")] if only else None,
        )
    except Exception as exc:
        _fail(str(exc))
    _ok(f"restored {result['restored']} file(s) into {result['destination']}")
    if result["skipped_existing"]:
        _note(f"{result['skipped_existing']} file(s) already existed and were kept — "
              f"use --overwrite to replace them")
    for name in result["unsafe_members"][:5]:
        _warn(f"skipped unsafe path in archive: {name}")
    for step in result["next_steps"]:
        _note(step)


# --------------------------------------------------------------------------- #
#  queue — durable batch runs
# --------------------------------------------------------------------------- #
queue_app = typer.Typer(no_args_is_help=True, help="Durable job queue with per-host pacing.")
app.add_typer(queue_app, name="queue")


def _queue(config_path: Optional[Path] = None) -> "object":
    from .queue import JobQueue

    config = Config.load(config_path)
    root = Path(config.runtime.workspace) / ".queue"
    return JobQueue(
        root,
        capacity=float(getattr(config.runtime, "burst", 60) or 60),
        refill_per_second=float(getattr(config.runtime, "rate_limit", 0) or 1) or 1.0,
    )


@queue_app.command("add")
def queue_add(
    targets: List[str] = typer.Argument(..., help="One or more targets"),
    profile: str = typer.Option("standard", "--profile", "-p"),
    phases: Optional[str] = typer.Option(None, "--phases", help="Comma-separated phase names"),
    priority: int = typer.Option(100, "--priority", "-P", help="Lower runs first"),
    from_file: Optional[Path] = typer.Option(None, "--file", help="Read targets from a file"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Queue engagements for unattended, resumable execution."""
    queue = _queue(config_path)
    listed = list(targets)
    if from_file:
        listed.extend(
            line.strip() for line in from_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
    phase_list = [p.strip() for p in phases.split(",")] if phases else []
    added = 0
    for target in listed:
        job = queue.add(target, profile=profile, phases=phase_list, priority=priority)
        _ok(f"{job.id}  {target}")
        added += 1
    _note(f"{added} job(s) queued · run them with `hornet queue run`")


@queue_app.command("list")
def queue_list(
    state: Optional[str] = typer.Option(None, "--state", help="queued|running|done|failed|cancelled"),
    json_out: bool = typer.Option(False, "--json"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Show the queue."""
    from rich.console import Console
    from rich.table import Table

    queue = _queue(config_path)
    jobs = [job for job in queue.jobs() if state is None or job.state == state]
    jobs.sort(key=lambda j: (j.priority, j.created))
    counts = queue.counts()

    if json_out:
        print(json.dumps({"counts": counts, "jobs": [j.to_dict() for j in jobs],
                          "pacing": queue.limiter.snapshot()}, indent=2))
        return

    console = Console()
    if not jobs:
        _note("queue is empty")
    else:
        table = Table(box=None, show_header=True, header_style="bold", padding=(0, 2))
        table.add_column("job", style="dim")
        table.add_column("target")
        table.add_column("profile")
        table.add_column("state")
        table.add_column("try", justify="right")
        table.add_column("note")
        colours = {"done": "green", "failed": "bold red", "running": "cyan",
                   "queued": "white", "cancelled": "dim"}
        for job in jobs:
            note = job.error or (job.notes[-1] if job.notes else "")
            table.add_row(job.id, job.target, job.profile,
                          f"[{colours.get(job.state, 'white')}]{job.state}[/]",
                          f"{job.attempts}/{job.max_attempts}", note[:40])
        console.print(table)
    console.print(
        f"  [dim]queued {counts.get('queued', 0)} · running {counts.get('running', 0)} · "
        f"done {counts.get('done', 0)} · failed {counts.get('failed', 0)} · "
        f"cancelled {counts.get('cancelled', 0)}[/dim]"
    )
    pacing = queue.limiter.snapshot()
    cooling = {h: v for h, v in pacing.items() if v["cooldown_seconds"] > 0}
    if cooling:
        for host, info in cooling.items():
            _warn(f"{host} cooling down for {info['cooldown_seconds']}s "
                  f"({info['strikes']} rate-limit responses)")


@queue_app.command("run")
def queue_run(
    limit: Optional[int] = typer.Option(None, "--limit", help="Stop after N jobs"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Execute without touching targets"),
    no_tor: bool = typer.Option(False, "--no-tor"),
    authorization_ref: str = typer.Option("", "--authorization-ref"),
    authorized: bool = typer.Option(False, "--i-have-authorization"),
    verbose: bool = typer.Option(False, "--verbose"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Drain the queue. Safe to stop and restart: state lives on disk."""
    from rich.console import Console

    from .orchestrator import Orchestrator
    from .queue import JOB_DONE, JOB_FAILED

    if not authorized:
        _fail("active operations require --i-have-authorization")
    config = Config.load(config_path)
    if dry_run:
        config.runtime.dry_run = True
    queue = _queue(config_path)
    console = Console()

    def execute(job):
        orchestrator = Orchestrator(
            config, job.target,
            profile=job.profile,
            phases=job.phases or None,
            authorization_ref=job.options.get("authorization_ref", authorization_ref),
            verbose=verbose, quiet=True,
            use_tor=False if no_tor else None,
        )
        campaign = orchestrator.run()
        workspace = str(orchestrator.workspace.path) if orchestrator.workspace else ""
        queue.heartbeat(job.id)
        console.print(
            f"  [dim]{job.target}: {len(campaign.findings)} finding(s), "
            f"risk {campaign.risk_score}[/dim]"
        )
        return workspace

    with console.status("draining the queue…"):
        tally = queue.run_until_empty(
            execute, max_jobs=limit, sleep_when_empty=30.0,
            on_event=lambda msg: console.print(f"  [dim]{msg}[/dim]"),
        )
    console.print()
    _ok(f"{tally[JOB_DONE]} job(s) completed")
    if tally[JOB_FAILED]:
        _warn(f"{tally[JOB_FAILED]} job(s) failed after their retries — see `hornet queue list`")
    _note("resume any time with `hornet queue run`; state is on disk")


@queue_app.command("retry")
def queue_retry(
    job_id: str = typer.Argument(...),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Put a failed or cancelled job back in the queue."""
    job = _queue(config_path).retry(job_id)
    if job is None:
        _fail(f"no job {job_id}")
    _ok(f"{job.id} queued again")


@queue_app.command("cancel")
def queue_cancel(
    job_id: str = typer.Argument(...),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Cancel a queued or running job."""
    job = _queue(config_path).cancel(job_id)
    if job is None:
        _fail(f"no job {job_id}")
    _ok(f"{job.id} cancelled")


@queue_app.command("prune")
def queue_prune(
    keep: int = typer.Option(200, "--keep", help="Finished jobs to retain"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Delete old finished jobs."""
    removed = _queue(config_path).prune(keep_done=keep)
    _ok(f"{removed} job file(s) removed")


@app.command("attack")
def attack_coverage(
    workspace_path: Path = typer.Argument(...),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show MITRE ATT&CK coverage: tested tactics, blind spots, mapped techniques."""
    from rich.console import Console
    from rich.table import Table

    from .intel import attack as attack_engine

    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
    summary = attack_engine.for_report(campaign)

    if json_out:
        print(json.dumps(summary, indent=2))
        return

    console = Console()
    table = Table(title="ATT&CK coverage", border_style="cyan", header_style="bold")
    table.add_column("tactic", width=24)
    table.add_column("bar", width=18)
    table.add_column("score", justify="right", width=6)
    table.add_column("status", width=15)
    table.add_column("techniques", overflow="fold")
    colours = {"strong": "bold red", "moderate": "yellow", "thin": "cyan", "blind": "dim"}
    for row in summary["tactics"]:
        filled = int(row["score"] / 5)
        bar = "█" * filled + "[dim]" + "·" * (20 - filled) + "[/dim]"
        table.add_row(
            row["title"], bar, str(row["score"]),
            f"[{colours.get(row['band'], 'white')}]{row['status']}[/]",
            ", ".join(row["techniques"]) or "—",
        )
    console.print()
    console.print(table)
    console.print()
    _ok(summary["headline"])
    if summary["blind_tactics"]:
        _warn("not tested: " + ", ".join(summary["blind_tactics"]))
    _note(summary["gap_note"])


@app.command("code")
def code_review(
    repo_path: Path = typer.Argument(..., help="Directory (or single file) to review"),
    workspace: Optional[Path] = typer.Option(None, "--workspace",
                                             help="Write results into this engagement"),
    severity: str = typer.Option("low", "--min-severity",
                                 help="critical | high | medium | low (default)"),
    json_out: bool = typer.Option(False, "--json"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Static review of source, dependencies and infrastructure-as-code."""
    from rich.console import Console
    from rich.table import Table

    from .intel import codereview

    result = codereview.review_tree(repo_path)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    limit = order.get(severity.lower(), 3)
    shown = [f for f in result.findings if order.get(f.severity, 9) <= limit]

    if json_out:
        payload = result.to_dict()
        payload["findings"] = [f.__dict__ for f in shown]
        print(json.dumps(payload, indent=2))
        return

    console = Console()
    summary = codereview.summarise(result)
    console.print(f"\n[bold]code review[/bold] · {result.root}")
    console.print(f"  {summary['headline']}")

    if shown:
        table = Table(box=None, show_header=True, header_style="bold", padding=(0, 2))
        table.add_column("severity")
        table.add_column("location", style="dim")
        table.add_column("issue")
        table.add_column("fix")
        colours = {"critical": "bold red", "high": "red", "medium": "yellow",
                   "low": "cyan", "info": "dim"}
        for item in shown[:40]:
            table.add_row(f"[{colours.get(item.severity, 'white')}]{item.severity}[/]",
                          item.location, item.title, item.fix[:64])
        console.print(table)
        if len(shown) > 40:
            console.print(f"  [dim]… {len(shown) - 40} more (see --json)[/dim]")

    if workspace:
        if not (workspace / "campaign.json").exists():
            _fail(f"{workspace}/campaign.json not found")
        campaign = Campaign.from_dict(json.loads((workspace / "campaign.json").read_text()))
        converted = [f for f in result.to_findings() if order.get(f.severity.value, 9) <= limit]
        existing = {f.id for f in campaign.findings}
        added = [f for f in converted if f.id not in existing]
        campaign.findings.extend(added)
        (workspace / "campaign.json").write_text(
            json.dumps(campaign.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        out = workspace / "code_review"
        out.mkdir(exist_ok=True)
        (out / "review.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        _ok(f"added {len(added)} finding(s) to {workspace.name} — "
            f"run `hornet report build {workspace}` to include them")

    for error in result.errors[:5]:
        _warn(error)


@app.command("chains")
def chains(
    workspace_path: Path = typer.Argument(...),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show the attack chains the recorded findings actually form."""
    from rich.console import Console
    from rich.table import Table

    from .intel import chains as chain_engine

    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
    summary = chain_engine.summarise(campaign)

    if json_out:
        print(json.dumps(summary, indent=2))
        return

    console = Console()
    if not summary["chains"] and not summary["single_paths"]:
        _ok("no complete attack path exists in the recorded findings — controls are layered")
        return

    for group, label in (("chains", "attack chains"), ("single_paths", "complete paths")):
        for chain in summary[group]:
            console.print(f"\n[bold]{chain['name']}[/bold]  "
                          f"[{ {'critical':'bold red','high':'red','medium':'yellow'}.get(chain['severity'],'white') }]"
                          f"{chain['severity'].upper()}[/]")
            table = Table(box=None, show_header=False, padding=(0, 2))
            table.add_column("step", style="dim", width=42)
            table.add_column("finding")
            table.add_column("asset", style="dim")
            for step in chain["steps"]:
                table.add_row(step["role"], f"{step['title']} ({step['id']})", step["asset"])
            console.print(table)
            if chain["requires"]:
                console.print("  [dim]assumes:[/dim] " + "; ".join(chain["requires"]))
                console.print(f"  [dim]root fix:[/dim] {chain['fix_root']}")
    console.print()
    _note(f"{summary['paths']} complete path(s), {summary['count']} combination chain(s)")


@report_app.command("bounty")
def report_bounty(
    workspace_path: Path = typer.Argument(...),
    profile: str = typer.Option("auto", "--profile",
                                help="generic | hackerone | bugcrowd | intigriti | yeswehack | auto"),
    outdir: Optional[Path] = typer.Option(None, "--out", help="Defaults to <workspace>/bounty"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Write bug-bounty submissions: one file per finding, a bundle and a JSON manifest."""
    from .report import bugbounty

    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
    if not campaign.findings:
        _warn("no findings to submit — nothing written")
        return

    chosen = bugbounty.best_platform(campaign) if profile == "auto" else profile
    if chosen not in bugbounty.PROFILES:
        _fail(f"unknown profile '{chosen}'. Choose: {', '.join(bugbounty.PROFILES)} or auto")
    target_dir = outdir or (workspace_path / "bounty")
    outputs = bugbounty.build(campaign, target_dir, chosen)
    _ok(f"profile: {bugbounty.PROFILES[chosen].label}")
    for name, path in outputs.items():
        _ok(f"{name:<12} {path}")
    _note("read one before you submit: the triager sees only what is in the file")


@report_app.command("serve")
def report_serve(
    workspace_path: Path = typer.Argument(...),
    port: int = typer.Option(8000, "--port"),
    host: str = typer.Option("127.0.0.1", "--host"),
) -> None:
    """Serve the report directory over HTTP for review."""
    import functools
    import http.server
    import socketserver

    directory = workspace_path / "report"
    if not directory.exists():
        _fail(f"{directory} does not exist — build the report first")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    _ok(f"serving {directory} at http://{host}:{port}")
    with socketserver.TCPServer((host, port), handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


# --------------------------------------------------------------------------- #
#  playbooks
# --------------------------------------------------------------------------- #
@app.command()
def playbooks(
    show: Optional[str] = typer.Option(None, "--show", help="Print a playbook in full"),
) -> None:
    """List scenario playbooks and built-in profiles."""
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console = Console()
    if show:
        book = playbook_registry.get(show)
        if book is None:
            _fail(f"unknown playbook '{show}'")
        body = (
            f"[bold]{book.title}[/bold]\n\n{book.description}\n\n"
            f"[dim]phases[/dim]  {' → '.join(book.phases)}\n"
            f"[dim]tor[/dim]     {book.tor}\n"
            f"[dim]active[/dim]  {book.active}\n"
            f"[dim]formats[/dim] {', '.join(book.report_formats)}\n"
        )
        if book.notes:
            body += "\n[bold]operator notes[/bold]\n" + "\n".join(f"  • {n}" for n in book.notes)
        console.print(Panel(body, title=f"playbook · {book.name}", border_style="cyan"))
        console.print(f"[dim]run: hornet run <target> --playbook {book.name}[/dim]")
        return

    table = Table(title="scenario playbooks", border_style="cyan")
    table.add_column("playbook", style="cyan", no_wrap=True)
    table.add_column("tor", justify="center")
    table.add_column("active", justify="center")
    table.add_column("title")
    for name, book in playbook_registry.available().items():
        table.add_row(
            name,
            "yes" if book.tor else "no",
            "yes" if book.active else "no",
            book.title or book.description[:60],
        )
    console.print(table)

    profiles = Table(title="engagement profiles (--profile)", border_style="dim")
    profiles.add_column("profile", style="cyan")
    profiles.add_column("phases")
    for name, phases in PROFILES.items():
        profiles.add_row(
            name,
            " → ".join(PHASE_LABELS.get(p, ("--", p.value, ""))[1] for p in phases),
        )
    console.print(profiles)


@app.command()
def doctor(config_path: Optional[Path] = typer.Option(None, "--config"),
           tor: bool = typer.Option(False, "--tor", help="Also verify Tor connectivity")) -> None:
    """Check the environment before an engagement."""
    import shutil

    from rich.console import Console

    console = Console()
    console.print("[bold]environment[/bold]")
    console.print(f"  python        {sys.version.split()[0]}")
    console.print(f"  platform      {sys.platform}")
    console.print(f"  config        {config_path or DEFAULT_CONFIG_PATH} "
                  f"({'present' if (config_path or DEFAULT_CONFIG_PATH).exists() else 'missing'})")

    required = ["requests", "jinja2", "yaml", "rich", "typer"]
    console.print("\n[bold]python packages[/bold]")
    for module in required:
        try:
            __import__(module)
            console.print(f"  [green]✔[/green] {module}")
        except ImportError:
            console.print(f"  [red]✘[/red] {module} — pip install -r requirements.txt")

    console.print("\n[bold]optional[/bold]")
    for module, hint in (("weasyprint", "PDF export"), ("openai", "native OpenAI SDK")):
        try:
            _quiet_import(module)
            console.print(f"  [green]✔[/green] {module} ({hint})")
        except ImportError:
            console.print(f"  [dim]○ {module} ({hint}) not installed[/dim]")
        except Exception as exc:  # installed but system libraries missing
            console.print(
                f"  [yellow]▲[/yellow] {module} installed but unusable ({type(exc).__name__}): "
                f"install libpango-1.0-0 / libcairo2, or use chromium for PDF"
            )

    for engine in ("chromium", "chromium-browser", "google-chrome", "wkhtmltopdf"):
        path_engine = shutil.which(engine)
        if path_engine:
            console.print(f"  [green]✔[/green] {engine} → PDF fallback available")
            break

    installed = registry.available()
    console.print(f"\n[bold]external tools[/bold]  {len(installed)}/{len(registry.TOOLS)} available")

    console.print("\n[bold]subsystems[/bold]")
    from .ai import backend as _ai_backend

    models = [b for b in _ai_backend.discover(timeout=0.4) if b.reachable]
    console.print(
        f"  {'[green]✔[/green]' if models else '[dim]○[/dim]'} local model "
        f"({models[0].name if models else 'none running — offline analyst will be used'})"
    )
    for binary, label in (("tmux", "tmux (swarm terminals)"), ("screen", "screen (swarm terminals)"),
                          ("openssl", "openssl (validation TLS certs)")):
        present = bool(shutil.which(binary))
        console.print(f"  {'[green]✔[/green]' if present else '[dim]○[/dim]'} {label}")

    if tor:
        config = Config.load(config_path)
        config.tor.enabled = True
        result = check_tor(config)
        if result.get("ok") and result.get("is_tor"):
            console.print(f"\n[green]✔ Tor verified — exit IP {result['ip']}[/green]")
        else:
            console.print(f"\n[yellow]▲ Tor not verified: {result.get('error', 'IsTor=false')}[/yellow]")


if __name__ == "__main__":  # pragma: no cover
    app()


# --------------------------------------------------------------------------- #
#  swarm — parallel / multi-terminal execution
# --------------------------------------------------------------------------- #
@app.command()
def swarm(
    target: str = typer.Argument(..., help="Domain, IP, CIDR or URL in scope"),
    profile: str = typer.Option("full", "--profile", "-p"),
    phase: Optional[List[str]] = typer.Option(None, "--phase"),
    workers: int = typer.Option(4, "--workers", "-w", help="Concurrent phases per stage"),
    backend: str = typer.Option("thread", "--backend",
                                help="thread | tmux | screen (one window per phase)"),
    scope_file: Optional[Path] = typer.Option(None, "--scope-file"),
    authorization_ref: str = typer.Option("", "--authorization-ref"),
    authorized: bool = typer.Option(False, "--i-have-authorization"),
    active: bool = typer.Option(False, "--active"),
    tor: Optional[bool] = typer.Option(None, "--tor/--no-tor"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
    workspace: Optional[Path] = typer.Option(None, "--workspace"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Run phases in parallel, optionally in separate terminal windows.

    \b
    Staging: discovery (recon+scan) -> analysis (enum+vuln)
             -> access -> post-exploitation -> deliverables

    With --backend tmux every phase gets its own window:
        hornet swarm acme.com --backend tmux --i-have-authorization --authorization-ref PO-1
        tmux attach -t hornet-acme.com
    """
    _banner()
    config = Config.load(config_path)
    if dry_run:
        config.runtime.dry_run = True
    if active:
        config.runtime.allow_active_exploitation = True

    try:
        plan = resolve_phases(phase, profile)
    except ValueError as exc:
        _fail(str(exc))

    scope = ScopeGuard.from_file(scope_file, config.scope) if scope_file else ScopeGuard(config.scope)
    if not dry_run and config.runtime.require_authorization:
        try:
            scope.require_authorization(authorization_ref or config.scope.authorization_ref, authorized)
        except AuthorizationError as exc:
            _fail(str(exc))

    orchestrator = Orchestrator(
        config, target, scope=scope, profile=profile, phases=phase,
        authorization_ref=authorization_ref, workspace_root=workspace,
        verbose=verbose, use_tor=tor, parallel=True, max_workers=workers, backend=backend,
    )
    try:
        campaign = orchestrator.run(plan)
    except (ScopeViolation, AuthorizationError) as exc:
        _fail(str(exc))
    except TorError as exc:
        _fail(str(exc))
    except KeyboardInterrupt:
        _fail("interrupted — partial state saved", code=130)
    _print_summary(campaign, orchestrator.workspace)


@app.command("phase")
def phase_command(
    phase_name: str = typer.Argument(..., help="Phase to run in this terminal"),
    workspace: Path = typer.Option(..., "--workspace", help="Engagement workspace"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
    no_banner: bool = typer.Option(False, "--no-banner"),
) -> None:
    """Run a single phase against an existing workspace (used by swarm terminals)."""
    import json as _json

    if not no_banner:
        _banner()
    manifest = workspace / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    data = _json.loads(manifest.read_text(encoding="utf-8"))
    try:
        phases = resolve_phases([phase_name], data.get("profile", "standard"))
    except ValueError as exc:
        _fail(str(exc))

    config = Config.load(config_path)
    orchestrator = Orchestrator(
        config,
        data["target"]["value"],
        profile=data.get("profile", "standard"),
        authorization_ref=data.get("authorization_ref", ""),
        workspace_root=workspace.parent,
        quiet=False,
    )
    orchestrator.scope.authorized = True
    orchestrator.workspace = Workspace.__new__(Workspace)
    orchestrator.workspace.root = workspace.parent
    orchestrator.workspace.path = workspace
    orchestrator.workspace.slug = workspace.name
    orchestrator.workspace._audit = workspace / "audit.log"
    orchestrator.workspace.campaign_file = manifest
    try:
        orchestrator.resume(workspace, phases)
    except Exception as exc:  # noqa: BLE001
        _fail(f"{type(exc).__name__}: {exc}")
    _ok(f"phase {phase_name} complete")


@app.command("swarm-status")
def swarm_status(workspace: Path = typer.Option(Path("engagements"), "--workspace")) -> None:
    """Live phase status for a workspace (used inside the tmux overview pane)."""
    from rich.console import Console
    from rich.table import Table

    from .swarm import status_from_workspace

    latest = None
    if workspace.is_dir():
        candidates = [p for p in workspace.iterdir()
                      if p.is_dir() and (p / "campaign.json").exists()]
        if candidates:
            latest = max(candidates, key=lambda p: (p / "campaign.json").stat().st_mtime)
    if latest is None:
        print("no engagement yet")
        return
    data = status_from_workspace(latest)
    table = Table(title=f"{latest.name} · live", border_style="cyan")
    table.add_column("phase", style="cyan")
    table.add_column("status")
    table.add_column("findings", justify="right")
    for name, status, count in data.get("phases", []):  # type: ignore[union-attr]
        color = {"ok": "green", "running": "blue", "failed": "red",
                 "skipped": "dim"}.get(str(status), "white")
        table.add_row(str(name), f"[{color}]{status}[/{color}]", str(count))
    Console().print(table)
    print(f"total findings: {data.get('findings', 0)} · risk {data.get('risk', 0)}/100")


# --------------------------------------------------------------------------- #
#  dashboard — browser mission control
# --------------------------------------------------------------------------- #
@app.command()
def dashboard(
    workspace: Path = typer.Option(Path("engagements"), "--workspace",
                                   help="Root directory containing engagements"),
    host: str = typer.Option("127.0.0.1", "--host",
                             help="Bind address (0.0.0.0 to expose on the network)"),
    port: int = typer.Option(8787, "--port", "-p"),
    token: str = typer.Option("", "--token", help="Shared secret required for the API"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
    open_browser: bool = typer.Option(False, "--open", help="Open a browser locally"),
) -> None:
    """Serve the live browser dashboard for monitoring engagements."""
    import webbrowser

    from .dashboard import DashboardServer

    config = Config.load(config_path)
    host = host or config.dashboard.host
    port = port or config.dashboard.port
    token = token or config.dashboard.token

    server = DashboardServer(workspace, host=host, port=port, token=token)
    url = server.url + (f"?token={token}" if token else "")
    _banner()
    _ok(f"dashboard listening on http://{host}:{port}")
    if token:
        _ok(f"token required: {token}")
    print(f"\n  open: {url}\n  data root: {workspace.resolve()}\n")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.start(background=False)
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()
        print("\nstopped")


# --------------------------------------------------------------------------- #
#  validation — depth-of-access channel (labelled, time-boxed)
# --------------------------------------------------------------------------- #
validation_app = typer.Typer(no_args_is_help=True,
                             help="Depth-of-access validation channel (purple team).")
app.add_typer(validation_app, name="validation")


@validation_app.command("serve")
def validation_serve(
    workspace: Path = typer.Option(Path("engagements"), "--workspace"),
    host: str = typer.Option("0.0.0.0", "--host"),
    port: int = typer.Option(8443, "--port"),
    minutes: int = typer.Option(45, "--minutes", help="Hard session TTL"),
    allow_shell: bool = typer.Option(False, "--allow-shell",
                                     help="Permit interactive commands from beacons"),
    tls: bool = typer.Option(True, "--tls/--no-tls"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Start the operator listener for labelled validation beacons."""
    import time as _time

    from .scope import ScopeGuard
    from .validation import ValidationServer, self_signed_cert

    config = Config.load(config_path)
    _banner()
    engagement = None
    if workspace.is_dir():
        candidates = [p for p in workspace.iterdir()
                      if p.is_dir() and (p / "campaign.json").exists()]
        if candidates:
            engagement = max(candidates, key=lambda p: (p / "campaign.json").stat().st_mtime)

    cert = key = None
    if tls:
        target_dir = (engagement / "validation") if engagement else Path(".")
        cert, key = self_signed_cert(target_dir)
        if cert is None:
            print("[!] openssl unavailable — continuing without TLS")

    log_path = (engagement / "validation" / "sessions.jsonl") if engagement else None
    scope_guard = ScopeGuard(config.scope)
    server = ValidationServer(
        host=host, port=port, session_minutes=minutes, scope_check=scope_guard,
        log_path=log_path, certfile=cert, keyfile=key, allow_shell=allow_shell,
    )
    try:
        server.start()
    except OSError as exc:
        _fail(f"cannot bind {host}:{port} — {exc}")

    _ok(f"validation listener on {host}:{port} "
        f"({'TLS' if server.tls_enabled else 'plaintext'}), TTL {minutes}m, "
        f"shell {'ENABLED' if allow_shell else 'disabled'}")
    if engagement:
        _ok(f"logging to {log_path}")
    print("\n  beacons must carry the RS-VALIDATION label to be served.")
    print("  Ctrl-C kills every session and exits.\n")
    try:
        while True:
            _time.sleep(5)
            snap = server.snapshot()
            live = [s for s in snap["sessions"] if s["alive"]]
            if live:
                for session in live:
                    print(f"  ● {session['label']} · {session['host']} · "
                          f"{session['user']} · {session['events']} events · "
                          f"{session['remaining_seconds']}s left")
    except KeyboardInterrupt:
        killed = server.kill()
        server.stop()
        print(f"\nstopped — {killed} session(s) told to exit")


@validation_app.command("build")
def validation_build(
    workspace: Path = typer.Argument(..., help="Engagement workspace"),
    operator_host: str = typer.Option(..., "--operator-host", help="Your reachable IP/hostname"),
    operator_port: int = typer.Option(8443, "--operator-port"),
    minutes: int = typer.Option(30, "--minutes"),
    shell: bool = typer.Option(False, "--shell", help="Also generate the reverse-shell variant"),
    persistence: bool = typer.Option(False, "--persistence",
                                     help="Also generate the self-removing systemd unit"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Generate the labelled validation artefact set for an engagement."""
    import json as _json

    from .validation import build

    manifest = workspace / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    data = _json.loads(manifest.read_text(encoding="utf-8"))
    config = Config.load(config_path)

    payloads = build(
        workspace / "validation" / "artefacts",
        engagement=data.get("name", "engagement"),
        campaign_id=data.get("id", "000000"),
        operator_host=operator_host,
        operator_port=operator_port,
        ttl_minutes=minutes,
        heartbeat=config.c2.heartbeat_seconds,
        jitter=config.c2.jitter,
        use_tls=config.c2.tls,
        allow_shell=config.c2.allow_shell,
        label_prefix=config.c2.label_prefix,
        include_shell=shell,
        include_persistence=persistence,
    )
    _banner()
    _ok(f"label: {payloads.label}")
    for artefact in payloads.artefacts:
        print(f"  {artefact.kind:18} {artefact.path}")
        if artefact.description:
            print(f"  {'':18} {artefact.description}")
    print("\n  transfer only to hosts inside the signed scope.")
    print("  run ./cleanup.sh afterwards and attach its output to the report.")


# --------------------------------------------------------------------------- #
#  ai — local model control
# --------------------------------------------------------------------------- #
ai_app = typer.Typer(no_args_is_help=True, help="Offline / local model controls.")
app.add_typer(ai_app, name="ai")


@ai_app.command("status")
def ai_status(config_path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Detect local LLM servers and show what the analyst will use."""
    from rich.console import Console
    from rich.table import Table

    from .ai import backend as ai_backend

    config = Config.load(config_path)
    console = Console()
    found = ai_backend.discover()
    table = Table(title="local model discovery", border_style="cyan")
    table.add_column("backend", style="cyan")
    table.add_column("endpoint")
    table.add_column("models")
    table.add_column("state")
    if not found:
        table.add_row("—", "—", "—", "[yellow]nothing listening[/yellow]")
    for item in found:
        table.add_row(
            item.name, item.base_url, ", ".join(item.models[:3]) or "—",
            "[green]ready[/green]" if item.reachable else f"[yellow]{item.error}[/yellow]",
        )
    console.print(table)

    analyst = AIAnalyst(config.ai)
    console.print(f"\nanalyst: {analyst.describe()}")
    if not found:
        console.print(
            "\n[yellow]start a local model, e.g.:[/yellow]\n"
            "  ollama serve && ollama pull qwen2.5:14b\n"
            "  # or: llama.cpp server -m model.gguf -c 8192 --port 8080\n"
            "then: hornet ai enable"
        )


@ai_app.command("enable")
def ai_enable(
    model: str = typer.Option("", "--model"),
    base_url: str = typer.Option("", "--base-url"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Turn on AI analysis and persist the chosen endpoint."""
    import yaml

    from .ai import backend as ai_backend

    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    config = Config.load(path)
    found = ai_backend.resolve(config.ai)
    if found is None and not base_url:
        _fail("no local model reachable — start Ollama/llama.cpp first, or pass --base-url")
    target = base_url or (found.base_url if found else "")
    model_name = model or (found.model if found else "")

    data = {}
    if path.exists():
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    ai_section = data.setdefault("ai", {})
    ai_section.update({"enabled": True, "provider": "local", "base_url": target, "model": model_name})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    _ok(f"AI analysis enabled · {target} · model {model_name or 'auto'}")
    _ok(f"written to {path}")


@ai_app.command("test")
def ai_test(config_path: Optional[Path] = typer.Option(None, "--config")) -> None:
    """Send one prompt to the configured model and show the answer."""
    from .ai import backend as ai_backend

    config = Config.load(config_path)
    config.ai.enabled = True
    analyst = AIAnalyst(config.ai)
    found = analyst.backend
    if not found or not found.reachable:
        _fail("no reachable model — run `hornet ai status` for hints")
    try:
        reply = ai_backend.chat(
            found.base_url, config.ai.model or found.model,
            [{"role": "user", "content": "Reply with JSON: {\"ok\": true, \"model\": \"<your name>\"}"}],
            json_mode=True, max_tokens=80,
        )
    except Exception as exc:  # noqa: BLE001
        _fail(f"model call failed: {exc}")
    _ok(f"{found.name} replied: {reply.strip()[:300]}")


# --------------------------------------------------------------------------- #
#  Wave 5: authorisation matrix, business logic, federation
# --------------------------------------------------------------------------- #
@app.command("authz")
def authz_matrix(
    endpoints_source: str = typer.Argument(..., metavar="ENDPOINTS",
                                           help="File of URLs (one per line) or a single URL"),
    workspace_path: Optional[Path] = typer.Option(None, "--workspace", "-w",
                                                  help="Save findings and the matrix here"),
    methods: str = typer.Option("GET", "--methods", help="Comma-separated HTTP methods"),
    allow_write: bool = typer.Option(False, "--allow-write",
                                     help="Permit state-changing methods (needs client agreement)"),
    identity: Optional[List[str]] = typer.Option(
        None, "--identity",
        help="name:role:COOKIE or name:role:HEADER=VALUE (repeatable; anonymous is added)"),
    object_id: Optional[List[str]] = typer.Option(
        None, "--object", help="name=object_id (repeatable): the record each identity owns"),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable output"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Run every endpoint as each identity and prove who should not have access.

    This is the query that finds IDOR and broken role checks without guesswork: the same object
    is requested by every account, and a finding is raised only when the bytes returned prove
    that one identity saw another's data.
    """
    from rich.console import Console
    from rich.table import Table

    from . import authz as authz_engine

    config = Config.load(config_path)
    section = dict((config.raw or {}).get("authz") or {})
    identities = authz_engine.identities_from_config(section)

    # Command-line identities override or extend the config file.
    owned = {}
    for pair in (object_id or []):
        name, _, value = pair.partition("=")
        if name and value:
            owned[name.strip().lower()] = value.strip()
    for spec in (identity or []):
        parts = spec.split(":", 2)
        if len(parts) < 3:
            _fail("--identity expects name:role:credential (e.g. alice:user:session=abc)")
        name, role, credential = (part.strip() for part in parts)
        headers, cookies = {}, {}
        if "=" in credential:
            key, _, value = credential.partition("=")
            headers[key.strip()] = value.strip()
            cookies[key.strip()] = value.strip()
        identities.append(authz_engine.Identity(
            name=name, role=role.lower(), headers=headers, cookies=cookies,
            own_object=owned.get(name.lower(), "")))
    identities = [i for i in identities if i.name.lower() not in
                  {name for name in owned} or i.own_object]
    for ident in identities:
        ident.own_object = owned.get(ident.name.lower(), ident.own_object)
    if identities and not any(i.anonymous for i in identities):
        identities.insert(0, authz_engine.Identity.anonymous_user())

    if len(identities) < 2:
        _fail("need at least two identities to compare — repeat --identity, e.g. "
              "--identity 'alice:user:session=abc' --identity 'admin:admin:session=def' "
              "(or add an authz: block to the config file)")

    try:
        specs = authz_engine.load_endpoints(endpoints_source, section or None)
    except TypeError as exc:
        _fail(f"could not read the endpoint list: {exc}")
        return
    specs = [authz_engine.EndpointSpec(path=spec.path,
                                       methods=tuple(m.upper() for m in spec.methods))
             if not spec.min_role else spec for spec in specs]
    if not specs:
        _fail("no endpoints to test: pass a URL or a file with one URL per line")

    http = HTTPClient(config)
    console = Console()
    if config.runtime.dry_run:
        _warn("dry-run mode is on: no requests will be sent "
              "(set runtime.dry_run: false in the config)")
    if not json_out:
        _note(f"testing {len(specs)} endpoint(s) as {len(identities)} identities "
              f"({', '.join(i.name for i in identities)})")

    def progress(probe) -> None:
        if not json_out:
            state = "denied" if probe.response.denied else f"HTTP {probe.response.status}"
            console.print(f"  [dim]{probe.method:<6}{probe.concrete_url:<60} "
                          f"{probe.identity:<12} {state}[/dim]")

    matrix = authz_engine.run(http, specs, identities,
                              methods=tuple(m.strip() for m in methods.split(",")),
                              allow_write=allow_write, on_probe=progress)
    summary = authz_engine.summarise(matrix)

    if json_out:
        print(json.dumps({"summary": summary, "matrix": matrix.to_dict()}, indent=2))
    else:
        console.print()
        if matrix.divergences:
            table = Table(title="authorisation divergences", border_style="red",
                          header_style="bold")
            for column in ("severity", "kind", "endpoint", "identities", "title"):
                table.add_column(column, overflow="fold")
            for divergence in matrix.divergences:
                table.add_row(divergence.severity, divergence.kind,
                              f"{divergence.method} {divergence.endpoint}",
                              f"{divergence.requester.identity} vs "
                              f"{divergence.reference.identity}",
                              divergence.title)
            console.print(table)
            console.print()
            console.print("[bold]Evidence for the first divergence[/bold]")
            console.print(matrix.divergences[0].evidence)
        for note in matrix.notes:
            _note(note)
        _ok(summary["headline"] if isinstance(summary, dict) else str(summary))

    if workspace_path:
        manifest = workspace_path / "campaign.json"
        if manifest.exists():
            campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
            added = authz_engine.merge_into(campaign, matrix)
            manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")
            (workspace_path / "authz").mkdir(parents=True, exist_ok=True)
            (workspace_path / "authz" / "matrix.json").write_text(
                json.dumps(matrix.to_dict(), indent=2), encoding="utf-8")
            _ok(f"{added} finding(s) added to the campaign; matrix saved under authz/")
            if added:
                _note("run `hornet report build` to include them")
        else:
            _warn(f"{manifest} not found — run the findings were not persisted")


logic_app = typer.Typer(no_args_is_help=True,
                        help="Business-logic playbooks: manual checks that become findings.")
app.add_typer(logic_app, name="logic")


@logic_app.command("list")
def logic_list(json_out: bool = typer.Option(False, "--json")) -> None:
    """Show the business-logic playbooks and what each one tests."""
    from rich.console import Console
    from rich.table import Table

    from . import logic

    books = logic.catalogue()
    if json_out:
        print(json.dumps([{"id": b.id, "title": b.title, "steps": len(b.steps),
                           "requires": b.requires} for b in books], indent=2))
        return
    console = Console()
    table = Table(title="business-logic playbooks", border_style="cyan", header_style="bold")
    for column in ("id", "checks", "title", "you need"):
        table.add_column(column, overflow="fold")
    for book in books:
        table.add_row(book.id, str(len(book.steps)), book.title, book.requires or "—")
    console.print(table)
    console.print()
    _note("run `hornet logic run <id>` to work through one in the terminal")


@logic_app.command("run")
def logic_run(
    playbook_id: Optional[str] = typer.Argument(None, help="Playbook id, comma-separated, or 'all'"),
    workspace_path: Optional[Path] = typer.Option(None, "--workspace", "-w",
                                                  help="Merge the verdicts into this engagement"),
    answers: Optional[str] = typer.Option(
        None, "--answers",
        help="Non-interactive verdicts: step=pass,step=fails:note,step=blocked:reason"),
    operator: str = typer.Option("operator", "--operator"),
    directory: Optional[Path] = typer.Option(None, "--dir",
                                             help="Load checklists from this directory instead"),
    json_out: bool = typer.Option(False, "--json"),
    show_all: bool = typer.Option(False, "--show-all", help="Print every step, not just the next"),
) -> None:
    """Work through a checklist; failing steps become report findings automatically."""
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    from . import logic
    from .models import utcnow

    try:
        books = logic.resolve(playbook_id, directory)
    except ValueError as exc:
        _fail(str(exc))
        return
    if not books:
        _fail("no playbooks found")

    preset: dict = {}
    if answers:
        for chunk in answers.split(","):
            key, _, verdict = chunk.partition("=")
            verdict, _, note = verdict.partition(":")
            preset[key.strip()] = (verdict.strip().lower(), note.strip())

    console = Console()
    for raw in (answers or "").split(","):
        key, _, verdict = raw.partition("=")
        if key.strip() and verdict.partition(":")[0].strip().lower() not in logic.VERDICTS:
            _fail(f"unknown verdict in --answers for {key.strip()!r}; "
                  f"use {'/'.join(logic.VERDICTS)}")

    run = logic.LogicRun(playbooks=books, operator=operator, started=utcnow())
    for book in books:
        if not json_out:
            console.print()
            console.print(Panel.fit(f"[bold]{book.title}[/bold]\n[dim]{book.why}[/dim]",
                                    border_style="cyan"))
            if book.requires:
                console.print(f"[dim]You need: {book.requires}[/dim]")
            console.print()
        for index, step in enumerate(book.steps, 1):
            pre = preset.get(step.id)
            if pre:
                step.verdict, step.note = pre
            elif answers is not None:
                step.verdict = "blocked"
                step.note = step.note or "not recorded in the non-interactive run"
            else:
                console.print(f"[bold]{index}/{len(book.steps)}  {step.prompt}[/bold]")
                if step.how:
                    console.print(f"  [cyan]how[/cyan]      {step.how}")
                if step.expect:
                    console.print(f"  [cyan]expect[/cyan]   {step.expect}")
                verdict = typer.prompt("  verdict [p]ass/[f]ails/[n]a/[b]locked", default="p")
                mapping = {"p": "pass", "pass": "pass", "f": "fails", "fail": "fails",
                           "fails": "fails", "n": "n/a", "na": "n/a", "b": "blocked",
                           "blocked": "blocked"}
                step.verdict = mapping.get(verdict.strip().lower(), "pass")
                if step.verdict in ("fails", "blocked", "n/a"):
                    step.note = typer.prompt("  note (what actually happened)", default="").strip()
                console.print()
            if json_out:
                continue
        if not json_out:
            counts = book.progress
            console.print(f"[dim]{book.title}: {counts['pass']} pass · {counts['fails']} fail · "
                          f"{counts['blocked']} blocked · {counts['n/a']} n/a[/dim]")

    findings = run.findings()
    coverage = run.coverage()

    if json_out:
        print(json.dumps({"run": run.to_dict(), "findings": [
            {"title": f.title, "severity": f.severity.value, "id": f.id} for f in findings]},
            indent=2))
    else:
        console.print()
        table = Table(title="business-logic coverage", border_style="cyan", header_style="bold")
        for column in ("playbook", "passed", "failed", "blocked", "n/a", "open"):
            table.add_column(column)
        for book in run.playbooks:
            counts = book.progress
            table.add_row(book.title, str(counts["pass"]), str(counts["fails"]),
                          str(counts["blocked"]), str(counts["n/a"]),
                          str(counts["unanswered"]))
        console.print(table)
        console.print()
        _ok(coverage["editorial"])
        for finding in findings:
            console.print(f"  [bold red]{finding.severity.value.upper():<8}[/bold red] "
                          f"{finding.title}")

    out = (workspace_path / "logic" / "latest.json") if workspace_path else None
    if out:
        logic.save(run, out)
        _ok(f"verdicts saved → {out}")
        manifest = workspace_path / "campaign.json"
        if manifest.exists():
            campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
            added = logic.merge_into(campaign, run)
            manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")
            _ok(f"{added} finding(s) joined the campaign")
        else:
            _warn(f"{manifest} not found — verdicts were not attached to an engagement")


sso_app = typer.Typer(no_args_is_help=True, help="SAML / OAuth / OIDC federation review.")
app.add_typer(sso_app, name="sso")


@sso_app.command("review")
def sso_review(
    saml_response: Optional[str] = typer.Option(None, "--saml-response",
                                                help="Assertion: XML, base64 or redirect-binding"),
    saml_request: Optional[str] = typer.Option(None, "--saml-request", help="AuthnRequest"),
    saml_metadata: Optional[str] = typer.Option(None, "--saml-metadata", help="IdP metadata XML"),
    authorize_url: Optional[str] = typer.Option(None, "--authorize-url",
                                                help="Full /authorize URL or its Location header"),
    token_response: Optional[str] = typer.Option(None, "--token-response", help="Token JSON"),
    client_registration: Optional[str] = typer.Option(None, "--client-registration",
                                                      help="Client config JSON"),
    jwks: Optional[str] = typer.Option(None, "--jwks", help="IdP JWKS JSON"),
    workspace_path: Optional[Path] = typer.Option(None, "--workspace", "-w"),
    allow_unsigned: bool = typer.Option(False, "--allow-unsigned",
                                        help="Client intentionally accepts unsigned assertions"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Review federation artefacts and report configuration defects with evidence.

    Each value accepts a file path or the literal content, so an operator can paste straight
    from a proxy trace.
    """
    from rich.console import Console
    from rich.table import Table

    from .intel import federation

    artefacts = federation.load_artefacts({
        "saml_response": saml_response, "saml_request": saml_request,
        "saml_metadata": saml_metadata, "authorize_url": authorize_url,
        "token_response": token_response, "client_registration": client_registration,
        "jwks": jwks,
    })
    if artefacts.is_empty():
        _fail("nothing to review: supply at least one artefact "
              "(--saml-response, --authorize-url, --saml-metadata, ...)")
    problems = federation.preflight(artefacts)
    if problems:
        for problem in problems:
            _warn(problem)
        _fail("nothing reviewable was supplied: a URL needs a scheme (https://…) and a SAML "
              "artefact must decode to XML")
    report = federation.review(artefacts, allow_unsigned=allow_unsigned)
    summary = federation.summarise(report)

    if json_out:
        print(json.dumps({"summary": summary, "review": report.to_dict()}, indent=2))
    else:
        console = Console()
        table = Table(title="federation review", border_style="cyan", header_style="bold")
        for column in ("status", "severity", "protocol", "control", "what was observed"):
            table.add_column(column, overflow="fold")
        colours = {"fail": "bold red", "pass": "green", "unknown": "yellow", "n/a": "dim"}
        for check in report.checks:
            table.add_row(f"[{colours.get(check.status, 'white')}]{check.status}[/]",
                          check.severity, check.protocol, check.title,
                          check.evidence.replace("\n", " ")[:120])
        console.print(table)
        console.print()
        counts = report.counts()
        _ok(f"{counts['pass']} pass · {counts['fail']} fail · {counts['unknown']} need active "
            f"verification")
        console.print()
        console.print(summary)
    if workspace_path:
        manifest = workspace_path / "campaign.json"
        if manifest.exists():
            campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
            added = federation.merge_into(campaign, report)
            manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")
            _ok(f"{added} finding(s) added to the campaign")
        else:
            _warn(f"{manifest} not found — the review was not attached to an engagement")


# --------------------------------------------------------------------------- #
#  Wave 6: token review and on-demand web probing
# --------------------------------------------------------------------------- #
token_app = typer.Typer(no_args_is_help=True, help="JWT and session-token analysis.")
app.add_typer(token_app, name="token")


@token_app.command("review")
def token_review(
    token: Optional[str] = typer.Option(None, "--token", help="The token, or @file / a path"),
    header: Optional[str] = typer.Option(None, "--header",
                                         help="A captured header line containing the token"),
    cookie: Optional[str] = typer.Option(None, "--cookie",
                                         help="A Set-Cookie line to review alongside the token"),
    wordlist: Optional[Path] = typer.Option(None, "--wordlist",
                                            help="Extra secrets to try (one per line)"),
    no_prove: bool = typer.Option(False, "--no-prove",
                                  help="Skip the offline crack/forge (artefact review only)"),
    workspace_path: Optional[Path] = typer.Option(None, "--workspace", "-w"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Review a JWT: algorithm, lifetime, claims, and whether the secret can be recovered.

    The crack is offline and local — candidate secrets are hashed against the token you already
    hold. When one matches, the tool re-signs the token to prove the consequence rather than
    asserting it.
    """
    from rich.console import Console
    from rich.table import Table

    from .intel import tokens as token_engine

    raw = token or ""
    if header:
        import re as _re
        match = _re.search(r"Bearer\s+([A-Za-z0-9._~+/=-]+)", header, _re.I)
        raw = match.group(1) if match else header.split(":", 1)[-1].strip()
    if raw and not raw.lower().startswith("ey"):
        candidate = Path(raw)
        if candidate.exists() and candidate.is_file():
            raw = candidate.read_text(encoding="utf-8").strip()
    if not raw:
        _fail("supply --token, --header or a path to a file containing the token")

    extra: List[str] = []
    if wordlist and wordlist.exists():
        extra = [line.strip() for line in wordlist.read_text(encoding="utf-8",
                                                            errors="replace").splitlines()
                 if line.strip()]
    report = token_engine.review(raw, wordlist=extra, prove=not no_prove)
    if cookie:
        report.checks.extend(token_engine.review_cookies([cookie]))
    summary = token_engine.summarise(report)

    if json_out:
        print(json.dumps({"summary": summary, "review": report.to_dict()}, indent=2))
    else:
        console = Console()
        parsed = report.token
        if parsed and parsed.is_jwt:
            console.print(f"[bold]alg[/bold] {parsed.algorithm}  "
                          f"[bold]claims[/bold] {', '.join(sorted(parsed.payload))}")
        table = Table(title="token review", border_style="cyan", header_style="bold")
        for column in ("status", "severity", "control", "evidence"):
            table.add_column(column, overflow="fold")
        colours = {"fail": "bold red", "pass": "green", "unknown": "yellow", "n/a": "dim"}
        for check in report.checks:
            table.add_row(f"[{colours.get(check.status, 'white')}]{check.status}[/]",
                          check.severity, check.title, check.evidence[:150])
        console.print(table)
        console.print()
        if report.cracked_secret:
            _warn(f"signing secret recovered offline: '{report.cracked_secret}'")
            for item in report.forged:
                console.print(f"  forged {item['claim']}: {item['original']} → "
                              f"[bold red]{item['forged']}[/bold red] "
                              f"(re-signed, validates with the recovered secret)")
            _note("replay the forged token with `hornet authz` to prove what the server accepts")
        console.print(summary)

    if workspace_path:
        manifest = workspace_path / "campaign.json"
        if manifest.exists():
            campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
            added = token_engine.merge_into(campaign, report)
            manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")
            _ok(f"{added} finding(s) added to the campaign")


@app.command("probe")
def probe(
    urls_source: str = typer.Argument(..., metavar="URLS",
                                      help="A URL, a file of URLs, or '-' for stdin"),
    probes: str = typer.Option("sqli,xss,traversal,redirect,ssrf", "--probes"),
    limit: int = typer.Option(40, "--limit", help="Maximum parameterised URLs to test"),
    ssrf_canary: str = typer.Option("", "--ssrf-canary",
                                    help="A URL you control, required to prove SSRF"),
    workspace_path: Optional[Path] = typer.Option(None, "--workspace", "-w"),
    json_out: bool = typer.Option(False, "--json"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Run the built-in web probes against parameterised URLs.

    Every result is either proven by a differential, explicitly suspected, or clean. Nothing here
    writes to the target.
    """
    import sys as _sys

    from rich.console import Console
    from rich.table import Table

    from .intel import webprobe

    if urls_source == "-":
        text = _sys.stdin.read()
    else:
        path = Path(urls_source)
        text = (path.read_text(encoding="utf-8", errors="replace")
                if path.exists() and path.is_file() else urls_source)
    urls = [line.strip() for line in text.splitlines() if line.strip() and not
            line.strip().startswith("#")]
    if not urls:
        _fail("no URLs supplied")

    config = Config.load(config_path)
    http = HTTPClient(config)
    console = Console()
    if config.runtime.dry_run:
        _warn("dry-run mode is on: no requests will be sent")

    def progress(result) -> None:
        if not json_out and result.status in ("confirmed", "suspected"):
            console.print(f"  [bold red]{result.status:<10}[/bold red] {result.probe:<10} "
                          f"{result.url}")

    report = webprobe.run(http, urls, probes=[p.strip() for p in probes.split(",") if p.strip()],
                          limit=limit, ssrf_canary=ssrf_canary, on_probe=progress)
    summary = webprobe.summarise(report)

    if json_out:
        print(json.dumps({**report.to_dict(), "summary": summary}, indent=2))
    else:
        table = Table(title="web probe results", border_style="cyan", header_style="bold")
        for column in ("result", "probe", "url", "detail"):
            table.add_column(column, overflow="fold")
        colours = {"confirmed": "bold red", "suspected": "yellow", "clean": "green",
                   "skipped": "dim"}
        for result in report.results:
            table.add_row(f"[{colours.get(result.status, 'white')}]{result.status}[/]",
                          result.probe, result.url, result.note)
        console.print(table)
        console.print()
        console.print(summary)

    if workspace_path:
        manifest = workspace_path / "campaign.json"
        if manifest.exists():
            campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
            added = webprobe.merge_into(campaign, report)
            manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")
            _ok(f"{added} finding(s) added to the campaign")
            if added:
                _note("run `hornet report build` to include them")


# --------------------------------------------------------------------------- #
#  Wave 7: scaffolders and canary-based reachability
# --------------------------------------------------------------------------- #
playbook_app = typer.Typer(no_args_is_help=True, help="Author and inspect scenario playbooks.")
app.add_typer(playbook_app, name="playbook")


@playbook_app.command("new")
def playbook_new(
    name: str = typer.Argument(..., help="Playbook name, e.g. 'retail loyalty program'"),
    directory: Optional[Path] = typer.Option(None, "--dir",
                                             help="Where to write it (default: ./playbooks)"),
    phases: str = typer.Option("recon,scan,vuln,report", "--phases"),
    title: str = typer.Option("", "--title"),
    description: str = typer.Option("", "--description"),
    tor: bool = typer.Option(True, "--tor/--no-tor"),
    active: bool = typer.Option(True, "--active/--passive"),
    rate_limit: float = typer.Option(0.4, "--rate-limit"),
    force: bool = typer.Option(False, "--force", help="Replace an existing file"),
) -> None:
    """Generate a scenario playbook that already loads cleanly."""
    from . import scaffold

    target = directory or Path.cwd() / "playbooks"
    try:
        path = scaffold.write_playbook(
            target, name, title=title, description=description,
            phases=[p.strip() for p in phases.split(",") if p.strip()],
            tor=tor, active=active, rate_limit=rate_limit, overwrite=force)
    except FileExistsError as exc:
        _fail(str(exc))
        return
    except Exception as exc:                     # a scaffold must never leave a broken file
        _fail(f"generated playbook did not validate: {exc}")
        return
    _ok(f"written → {path}")
    _note(f"use it with: hornet run <target> --playbook {path.stem}")
    _note("every field is commented in the file; `hornet playbooks` lists what is loadable")


@playbook_app.command("validate")
def playbook_validate(
    path: Path = typer.Argument(..., help="Playbook file or directory"),
) -> None:
    """Check playbooks against the loader before they are used in an engagement."""
    from . import playbooks as registry

    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    if not files:
        _fail(f"no playbook files under {path}")
    problems = 0
    for file in files:
        try:
            book = registry.load(file)
            if not book.name:
                raise ValueError("missing name")
            _ok(f"{file.name}: {book.title or book.name} "
                f"({len(book.phases)} phases{' , active' if book.active else ''})")
        except Exception as exc:
            problems += 1
            _warn(f"{file.name}: {exc}")
    if problems:
        _fail(f"{problems} playbook(s) failed validation")
    _ok(f"{len(files)} playbook(s) valid")


@logic_app.command("new")
def logic_new(
    name: str = typer.Argument(..., help="Checklist name, e.g. 'loyalty points'"),
    directory: Optional[Path] = typer.Option(None, "--dir",
                                             help="Where to write it (default: ./logic-playbooks)"),
    title: str = typer.Option("", "--title"),
    requires: str = typer.Option("Two accounts you control.", "--requires"),
    force: bool = typer.Option(False, "--force"),
) -> None:
    """Generate a business-logic checklist that passes schema validation on creation."""
    from . import scaffold

    target = directory or Path.cwd() / "logic-playbooks"
    try:
        path = scaffold.write_logic(target, name, title=title, requires=requires,
                                    overwrite=force)
    except FileExistsError as exc:
        _fail(str(exc))
        return
    except Exception as exc:
        _fail(f"generated checklist did not validate: {exc}")
        return
    _ok(f"written → {path}")
    _note("edit the steps and the finding text, then run: hornet logic run "
          f"--dir {target} {path.stem}")


@app.command("reach")
def reach(
    campaign_path: Path = typer.Argument(..., help="Engagement workspace or campaign.json"),
    finding_id: Optional[str] = typer.Option(None, "--finding", help="Only this finding id"),
    kind: str = typer.Option("ssrf", "--kind", help="ssrf | xxe | redirect | webhook"),
    wait: int = typer.Option(60, "--wait", help="Seconds to keep the canary open"),
    listen_port: int = typer.Option(0, "--port", help="Listener port (0 = choose a free one)"),
    bind_host: str = typer.Option("all", "--host",
                                  help="Interface to listen on: 'all' or an address"),
    public_base: str = typer.Option("", "--public-base",
                                    help="Externally reachable base URL for the canary"),
    parameter: str = typer.Option("url", "--parameter", help="Parameter that fetches a URL"),
    deliver: Optional[List[str]] = typer.Option(
        None, "--deliver", help="URL to deliver the canary to (repeatable); omit to just listen"),
    workspace_out: bool = typer.Option(False, "--save", help="Write the result into the campaign"),
    json_out: bool = typer.Option(False, "--json"),
    config_path: Optional[Path] = typer.Option(None, "--config"),
) -> None:
    """Prove (or disprove) that a finding is reachable, with a labelled canary.

    This is the difference between "the payload appeared in the response" and "the target
    actually fetched a URL I control". A canary that never fires is reported as unproven, not as
    a pass.
    """
    from rich.console import Console
    from rich.table import Table

    from .intel import reachability

    manifest = campaign_path / "campaign.json" if campaign_path.is_dir() else campaign_path
    if not manifest.exists():
        _fail(f"{manifest} not found")
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))
    chosen = [f for f in campaign.findings if finding_id is None or f.id == finding_id]
    if not chosen:
        _fail("no matching findings to verify")
    for finding in chosen:
        if kind in finding.tags or not finding_id:
            break

    config = Config.load(config_path)
    # Every interface by default: the canary has to be reachable from the target, which is very
    # often not this host. `--host 127.0.0.1` keeps it local when that is not wanted.
    session = reachability.ReachabilitySession(
        host=("0.0.0.0" if bind_host in ("all", "*") else bind_host), port=listen_port, public_base=public_base,
        window_seconds=wait).start()
    console = Console()
    _note(f"listener on {session.base} — issuing canaries for "
          f"{len(chosen) if not finding_id else 1} finding(s)")

    for finding in (chosen if not finding_id else chosen[:1]):
        attempt = session.open(finding.id, kind, parameter=parameter)
        console.print(f"  [dim]{finding.id}[/dim] {attempt.url}")
        if deliver:
            http = HTTPClient(config)
            for url in deliver:
                reachability.probe_target(http, attempt, url, parameter=parameter)
    if not deliver:
        _note("no --deliver given: open the printed URL from the target yourself, then wait")
    session.poll(wait=float(wait))
    session.stop()
    report = session.report()

    if json_out:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        table = Table(title="reachability", border_style="cyan", header_style="bold")
        for column in ("state", "finding", "kind", "evidence"):
            table.add_column(column, overflow="fold")
        colours = {"proven": "bold red", "inconclusive": "yellow", "pending": "dim"}
        for attempt in report.attempts:
            table.add_row(f"[{colours.get(attempt.status, 'white')}]{attempt.status}[/]",
                          attempt.finding_id, attempt.kind, attempt.evidence[:160])
        console.print(table)
        console.print()
        console.print(reachability.summarise(report))

    if workspace_out and manifest.exists():
        added = reachability.merge_into(campaign, report)
        for finding in report.to_findings():
            campaign.add_finding(finding)
            added += 1
        manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")
        _ok(f"{added} finding(s) updated in the campaign")


# --------------------------------------------------------------------------- #
#  Wave 7: continuous regression history
# --------------------------------------------------------------------------- #
@app.command("regress")
def regress_cmd(
    workspace_path: Path = typer.Argument(..., help="Engagement workspace"),
    label: str = typer.Option("", "--label", help="Name this run, e.g. 'month-2 after fixes'"),
    compare_to: Optional[str] = typer.Option(None, "--since",
                                             help="Compare against this snapshot label"),
    snapshot_only: bool = typer.Option(False, "--snapshot-only",
                                       help="Record the run without printing the diff"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Record a run and show what changed since the previous one.

    A single engagement ends; the relationship does not. This keeps a history of every run in the
    workspace so the next conversation starts with "here is what moved", not "let us scan again".
    """
    from rich.console import Console
    from rich.table import Table

    from . import regress

    manifest = workspace_path / "campaign.json"
    if not manifest.exists():
        _fail(f"{manifest} not found")
    campaign = Campaign.from_dict(json.loads(manifest.read_text(encoding="utf-8")))

    if compare_to:
        wanted = [s for s in regress.history(workspace_path) if s.label == compare_to]
        if not wanted:
            _fail(f"no snapshot labelled {compare_to!r}")
        current = regress.Snapshot.of(campaign, label=label or "run")
        changes = regress.compare(wanted[0], current)
        payload = {"taken": current.taken, "previous": wanted[0].taken,
                   "headline": regress.headline(changes, wanted[0], current),
                   "tally": regress.tally(changes),
                   "trend": regress.risk_trend(wanted[0], current),
                   "changes": [c.to_dict() for c in changes if c.kind != "unchanged"]}
    else:
        payload = regress.record(campaign, workspace_path, label=label)
        manifest.write_text(json.dumps(campaign.to_dict(), indent=2), encoding="utf-8")

    if json_out:
        print(json.dumps(payload, indent=2))
        return
    console = Console()
    trend = payload.get("trend") or {}
    if snapshot_only or not payload.get("headline"):
        _ok(f"snapshot recorded: {payload['taken']} ({len(campaign.findings)} findings)")
        _note("run again after the fixes, or with --since <label>, to see the diff")
        return
    console.print(payload["headline"])
    if trend:
        _ok(f"risk score {trend.get('before')} → {trend.get('after')} "
            f"({trend.get('verdict')})")
    changes = payload.get("changes") or []
    if changes:
        table = Table(title="what changed", border_style="cyan", header_style="bold")
        for column in ("change", "before", "after", "finding"):
            table.add_column(column, overflow="fold")
        colours = {"regressed": "bold red", "new": "red", "worsened": "yellow",
                   "improved": "green", "fixed": "green"}
        # The table must use the same honest wording as the headline: "fixed" overclaims, because
        # a finding that stopped reproducing has not necessarily been remediated.
        labels = {"fixed": "not reproducible", "improved": "less severe",
                  "worsened": "more severe", "new": "new", "regressed": "reappeared"}
        for change in changes:
            label = labels.get(change["kind"], change["kind"])
            table.add_row(f"[{colours.get(change['kind'], 'white')}]{label}[/]",
                          change.get("before") or "—", change.get("after") or "—",
                          change.get("title", ""))
        console.print(table)
    _note("`hornet report build` includes this as §05h Delivery Trend")
