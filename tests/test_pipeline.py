"""End-to-end offline pipeline: phases build findings, report renders, state persists."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redstrike.ai.analyst import AIAnalyst
from redstrike.config import Config
from redstrike.core import Console, Context
from redstrike.intel.feeds import IntelStore, VulnIntel
from redstrike.models import Campaign, Phase, Severity, Target
from redstrike.report import ReportGenerator
from redstrike.report.markdown import to_html
from redstrike.scope import ScopeGuard
from redstrike.tools.http import HTTPClient
from redstrike.tools.runner import Runner
from redstrike.workspace import Workspace


@pytest.fixture()
def ctx(tmp_path: Path) -> Context:
    config = Config.load(tmp_path / "missing.yaml")
    config.runtime.dry_run = True
    config.report.formats = ["html", "md", "json"]
    workspace = Workspace(tmp_path / "ws", "test-engagement")
    campaign = Campaign(
        name="test-engagement",
        target=Target(value="example.test", kind="domain"),
        profile="full",
        authorization_ref="PO-TEST-0001",
    )
    return Context(
        config=config,
        campaign=campaign,
        scope=ScopeGuard(config.scope),
        runner=Runner(config, workspace),
        http=HTTPClient(config, workspace=workspace),
        workspace=workspace,
        console=Console(quiet=True),
        intel=IntelStore(cache_dir=tmp_path / "cache"),
    )


# --------------------------------------------------------------------------- #
#  workspace
# --------------------------------------------------------------------------- #
def test_workspace_layout_and_persistence(ctx: Context):
    assert (ctx.workspace.path / "01-recon").is_dir()
    assert (ctx.workspace.path / "10-remediation").is_dir()
    ctx.workspace.save_campaign(ctx.campaign)
    restored = ctx.workspace.load_campaign()
    assert restored.name == ctx.campaign.name
    assert restored.target.value == "example.test"


def test_workspace_audit_appends_jsonl(ctx: Context):
    ctx.workspace.audit("test", foo="bar")
    ctx.workspace.audit("test", foo="baz")
    lines = (ctx.workspace.path / "audit.log").read_text().strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["foo"] == "bar"


def test_runner_dry_run_never_executes(ctx: Context):
    invocation = ctx.runner.run(["nmap", "-sV", "example.test"], purpose="test")
    assert invocation.dry_run
    assert invocation.shell() == "nmap -sV example.test"
    assert ctx.runner.invocations


def test_runner_rejects_missing_binary(ctx: Context):
    from redstrike.errors import ToolMissing

    ctx.config.runtime.dry_run = False
    with pytest.raises(ToolMissing):
        ctx.runner.run(["definitely-not-a-real-binary-xyz"])


def test_runner_env_injects_proxy(ctx: Context):
    ctx.config.tor.enabled = True
    env = ctx.runner._environment(through_tor=True)
    assert env["HTTP_PROXY"] == "http://127.0.0.1:9050"
    assert env["ALL_PROXY"].startswith("socks5h://")
    clean = ctx.runner._environment(through_tor=False)
    assert "ALL_PROXY" not in clean


# --------------------------------------------------------------------------- #
#  intel
# --------------------------------------------------------------------------- #
def test_offline_cve_lookup():
    store = IntelStore()
    intel = store.lookup("CVE-2021-44228", online=False)
    assert isinstance(intel, VulnIntel)
    assert intel.severity is Severity.CRITICAL
    assert intel.score == 10.0
    assert "log4j" in intel.title.lower() or "jndi" in intel.title.lower()


def test_unknown_cve_returns_placeholder():
    store = IntelStore()
    intel = store.lookup("CVE-1999-99999", online=False)
    assert intel.severity is Severity.INFO
    assert "not in offline dataset" in intel.title


def test_banner_mapping():
    store = IntelStore()
    hits = store.map_banner("Apache httpd 2.4.49 (Unix)")
    assert "CVE-2021-41773" in hits
    assert "CVE-2021-44228" in store.map_banner("log4j-core-2.14.1.jar")
    assert store.map_banner("totally benign banner") == []


# --------------------------------------------------------------------------- #
#  AI analyst offline mode
# --------------------------------------------------------------------------- #
def test_offline_analyst_produces_all_sections(ctx: Context):
    ctx.finding(
        title="Critical RCE", severity="critical", phase=Phase.EXPLOITATION,
        description="d", remediation="patch it", cvss_score=9.8,
        tags=["injection", "rce"],
    )
    ctx.finding(
        title="Exposed Redis", severity="high", phase=Phase.SCANNING,
        description="d", remediation="bind localhost", tags=["exposure"],
    )
    config = Config.load(Path("/nonexistent.yaml"))
    result = AIAnalyst(config.ai).analyse(ctx.campaign)
    assert result.source.startswith("offline-analyst")
    assert "critically exposed" in result.executive_summary
    assert "Remediation" in result.remediation_plan or "Within" in result.remediation_plan
    assert result.attack_chains
    assert result.detection_notes
    assert "Critical RCE" in result.executive_summary


def test_analyst_payload_excludes_secrets(ctx: Context):
    ctx.credentials.append({"host": "h", "username": "admin", "password": "hunter2"})
    payload = AIAnalyst(Config.load(Path("/none")).ai)._payload(ctx.campaign)
    assert "hunter2" not in json.dumps(payload)


# --------------------------------------------------------------------------- #
#  reporting
# --------------------------------------------------------------------------- #
def test_report_renders_all_formats(ctx: Context, tmp_path: Path):
    ctx.finding(
        title="SQL injection in search", severity="critical", phase=Phase.EXPLOITATION,
        asset="https://example.test/search?q=1", description="Error based SQLi.",
        impact="Full database read.", remediation="Prepared statements.",
        evidence="q=1' -> SQL syntax error", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cve=["CVE-2021-44228"], tool="sqli-probe", tags=["injection", "sqli"],
    )
    ctx.campaign.finished = "2026-01-01T00:00:00+00:00"
    ctx.workspace.save_campaign(ctx.campaign)

    generator = ReportGenerator(ctx.config, ctx.workspace)
    outputs = generator.generate(
        ctx.campaign, formats=["html", "md", "json", "csv"], ai=True,
        outdir=tmp_path / "report",
    )
    assert set(outputs) == {"html", "md", "json", "csv"}
    html = outputs["html"].read_text(encoding="utf-8")
    assert "Red Team Assessment Report" in html
    assert "SQL injection in search" in html
    assert "PO-TEST-0001" in html
    assert "EXPOSURE" in html

    markdown = outputs["md"].read_text(encoding="utf-8")
    assert "## 1. Executive Summary" in markdown
    assert "SQL injection in search" in markdown

    payload = json.loads(outputs["json"].read_text(encoding="utf-8"))
    assert payload["findings"][0]["severity"] == "critical"
    assert "analyst" in payload

    csv_text = outputs["csv"].read_text(encoding="utf-8")
    assert "CRITICAL" in csv_text


def test_markdown_renderer_is_script_safe():
    html = to_html("<script>alert(1)</script>\n\n**bold** and `code`")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "<strong>bold</strong>" in html
    assert "<code>code</code>" in html


def test_markdown_renderer_tables_and_lists():
    html = to_html("| a | b |\n|---|---|\n| 1 | 2 |\n\n- x\n- y")
    assert "<table>" in html and "<th>a</th>" in html and "<td>1</td>" in html
    assert html.count("<li>") == 2


def test_report_handles_empty_campaign(ctx: Context, tmp_path: Path):
    generator = ReportGenerator(ctx.config, ctx.workspace)
    outputs = generator.generate(ctx.campaign, formats=["html", "md"], ai=True,
                                 outdir=tmp_path / "empty")
    html = outputs["html"].read_text(encoding="utf-8")
    assert "No findings were recorded" in html


def test_dry_run_never_touches_the_network(ctx: Context):
    """A dry run must be a pure planning exercise."""
    import time

    started = time.time()
    response = ctx.http.get("https://example.test/some/path")
    assert response is None
    assert ctx.http.history[-1]["dry_run"] is True
    assert ctx.http.history[-1]["status"] == 0
    assert time.time() - started < 1.0


def test_dry_run_records_planned_requests_in_audit(ctx: Context):
    ctx.workspace.audit("workspace_ready")
    ctx.http.get("https://example.test/planned")
    log = (ctx.workspace.path / "audit.log").read_text()
    assert "http_planned" in log
    assert "example.test/planned" in log
