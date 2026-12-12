"""CLI-level integration: commands exist, wiring is correct, no crashes."""
from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from hornet.cli import app
from hornet.models import Campaign, Phase, Target
from hornet.workspace import Workspace

runner = CliRunner()


def test_version_and_help():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "2.8.0" in result.stdout

    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("run", "swarm", "dashboard", "validation", "ai", "phase", "report", "tor"):
        assert command in result.stdout


def _streams(result) -> str:
    """stdout and stderr as one lower-cased string.

    Older click versions raise "stderr not separately captured" when the
    CliRunner was built without mix_stderr=False, which is the default and
    cannot be relied on across the supported Python/click combinations. The
    tests only care that the message reached the operator, not which stream
    carried it.
    """
    try:
        stderr = result.stderr or ""
    except ValueError:
        stderr = ""
    return (result.stdout + stderr).lower()


def test_run_requires_authorisation():
    result = runner.invoke(app, ["run", "example.com", "--no-tor"])
    assert result.exit_code != 0
    output = _streams(result)
    assert "--i-have-authorization" in output


def test_run_rejects_out_of_scope_target(tmp_path: Path):
    scope = tmp_path / "scope.txt"
    scope.write_text("in-scope.test\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["run", "other.test", "--scope-file", str(scope),
         "--i-have-authorization", "--authorization-ref", "PO-1", "--no-tor"],
    )
    assert result.exit_code != 0
    output = _streams(result)
    assert "scope" in output


def test_playbooks_command_lists_scenarios():
    result = runner.invoke(app, ["playbooks"])
    assert result.exit_code == 0
    assert "osint-only" in result.stdout
    assert "external-perimeter" in result.stdout


def test_ai_status_runs_without_a_model():
    result = runner.invoke(app, ["ai", "status"])
    assert result.exit_code == 0
    assert "analyst" in result.stdout


def test_playbook_detail_output():
    result = runner.invoke(app, ["playbooks", "--show", "purple-validation"])
    assert result.exit_code == 0
    assert "Purple Team" in result.stdout


def test_list_and_show_saved_engagement(tmp_path: Path):
    workspace = Workspace(tmp_path / "eng", "demo.test")
    campaign = Campaign(name="demo.test", target=Target(value="demo.test"))
    from hornet.models import Finding
    campaign.add_finding(Finding(title="Exposed Redis", severity="critical",
                                 phase=Phase.SCANNING))
    workspace.save_campaign(campaign)

    result = runner.invoke(app, ["list", "--workspace", str(tmp_path / "eng")])
    assert result.exit_code == 0
    assert "demo.test" in result.stdout

    result = runner.invoke(app, ["show", str(workspace.path)])
    assert result.exit_code == 0
    assert "Exposed Redis" in result.stdout


def test_report_build_from_workspace(tmp_path: Path):
    workspace = Workspace(tmp_path / "eng", "demo.test")
    campaign = Campaign(name="demo.test", target=Target(value="demo.test"))
    from hornet.models import Finding
    campaign.add_finding(Finding(title="Missing headers", severity="low", phase=Phase.RECON))
    workspace.save_campaign(campaign)

    result = runner.invoke(
        app, ["report", "build", str(workspace.path), "--formats", "html,md,json"]
    )
    assert result.exit_code == 0, result.stdout
    outputs = list((workspace.path / "report").iterdir())
    assert any(p.suffix == ".html" for p in outputs)
    assert len(outputs) >= 3


def test_validation_build_writes_artefacts(tmp_path: Path):
    workspace = Workspace(tmp_path / "eng", "demo.test")
    campaign = Campaign(name="demo.test", target=Target(value="demo.test"))
    campaign.id = "abc123"
    workspace.save_campaign(campaign)

    result = runner.invoke(
        app,
        ["validation", "build", str(workspace.path), "--operator-host", "203.0.113.5",
         "--minutes", "10", "--shell"],
    )
    assert result.exit_code == 0, result.stdout
    assert "RS-VALIDATION-abc123" in result.stdout
    artefacts = list((workspace.path / "validation" / "artefacts").iterdir())
    assert any("cleanup.sh" in p.name for p in artefacts)
    assert any(p.name.startswith(".RS-VALIDATION") for p in artefacts)


def test_tools_list_output():
    result = runner.invoke(app, ["tools", "list", "--category", "recon"])
    assert result.exit_code == 0
    assert "whois" in result.stdout or "dig" in result.stdout


def test_config_show_json():
    result = runner.invoke(app, ["config", "show", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["c2"]["port"] == 8443
    assert payload["dashboard"]["port"] == 8787
