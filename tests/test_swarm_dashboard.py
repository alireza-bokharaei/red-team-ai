"""Parallel execution, dashboard API, validation channel, local LLM tools."""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from redstrike.ai import backend as ai_backend
from redstrike.ai import skills
from redstrike.dashboard import DashboardServer
from redstrike.dashboard.state import StateStore
from redstrike.models import Campaign, Finding, Phase, Target
from redstrike.scope import ScopeGuard
from redstrike.config import ScopeConfig
from redstrike.swarm import STAGE_LABELS, Swarm, plan_stages, status_from_workspace
from redstrike.validation import ValidationServer, build
from redstrike.workspace import Workspace


# --------------------------------------------------------------------------- #
#  swarm staging
# --------------------------------------------------------------------------- #
def test_plan_stages_groups_dependencies():
    stages = plan_stages([Phase.RECON, Phase.SCANNING, Phase.ENUMERATION,
                          Phase.VULN_ANALYSIS, Phase.REPORTING])
    assert stages[0] == [Phase.RECON, Phase.SCANNING]
    assert stages[1] == [Phase.ENUMERATION, Phase.VULN_ANALYSIS]
    assert stages[-1] == [Phase.REPORTING]


def test_plan_stages_skips_unselected_and_keeps_order():
    stages = plan_stages([Phase.REPORTING, Phase.RECON])
    assert stages == [[Phase.RECON], [Phase.REPORTING]]
    assert all(isinstance(stage, list) for stage in stages)


def test_stage_labels_cover_all_stages():
    assert set(STAGE_LABELS) == set(range(len(STAGE_LABELS)))


def test_status_from_missing_workspace(tmp_path: Path):
    data = status_from_workspace(tmp_path / "nope")
    assert data["phases"] == []
    assert data["findings"] == 0


def test_swarm_runs_phases_and_isolates_failures(tmp_path: Path):
    from redstrike.config import Config
    from redstrike.core import Console, Context
    from redstrike.intel.feeds import IntelStore
    from redstrike.tools.http import HTTPClient
    from redstrike.tools.runner import Runner

    config = Config.load(tmp_path / "missing.yaml")
    config.runtime.dry_run = True
    workspace = Workspace(tmp_path / "ws", "swarm-test")
    campaign = Campaign(name="swarm-test", target=Target(value="example.test"))

    class Boom:
        def run(self):
            raise RuntimeError("agent exploded")

    class Ok:
        def run(self):
            from redstrike.models import PhaseResult

            return PhaseResult(phase=Phase.RECON, status="ok", findings=[Finding(
                title="t", severity="low", phase=Phase.RECON)])

    ctx = Context(
        config=config, campaign=campaign, scope=ScopeGuard(config.scope),
        runner=Runner(config, workspace), http=HTTPClient(config, workspace=workspace),
        workspace=workspace, console=Console(quiet=True), intel=IntelStore(cache_dir=tmp_path),
    )
    swarm = Swarm(ctx, {Phase.RECON: Ok, Phase.SCANNING: Boom}, max_workers=2)
    runs = swarm.execute([Phase.RECON, Phase.SCANNING])
    by_phase = {r.phase: r for r in runs}
    assert by_phase[Phase.RECON].status == "ok"
    assert by_phase[Phase.SCANNING].status == "failed"
    assert "exploded" in by_phase[Phase.SCANNING].error
    assert all(r.log.exists() for r in runs)


# --------------------------------------------------------------------------- #
#  dashboard API
# --------------------------------------------------------------------------- #
@pytest.fixture()
def dashboard(tmp_path: Path):
    workspace = Workspace(tmp_path / "engagements", "example.test")
    campaign = Campaign(
        name="example.test", target=Target(value="example.test"),
        profile="quick", authorization_ref="PO-TEST-1",
    )
    campaign.add_finding(Finding(title="Exposed Redis", severity="critical",
                                 phase=Phase.SCANNING, asset="10.0.0.1:6379"))
    campaign.add_finding(Finding(title="Missing headers", severity="low", phase=Phase.RECON))
    workspace.save_campaign(campaign)
    workspace.audit("phase", phase="scanning", status="ok", findings=1)
    (workspace.path / "report").mkdir(exist_ok=True)
    (workspace.path / "report" / "report.html").write_text("<html>ok</html>", encoding="utf-8")
    (workspace.path / "report" / "secret.env").write_text("TOKEN=1", encoding="utf-8")

    server = DashboardServer(tmp_path / "engagements", host="127.0.0.1", port=0)
    server.port = _free_port()
    server.start()
    time.sleep(0.2)
    yield server, workspace
    server.stop()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _get(server, path: str):
    url = f"http://127.0.0.1:{server.port}{path}"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_dashboard_health_and_index(dashboard):
    server, _ = dashboard
    status, body = _get(server, "/api/health")
    assert status == 200 and json.loads(body)["status"] == "ok"
    status, body = _get(server, "/")
    assert status == 200 and b"RedStrike" in body


def test_dashboard_engagement_listing_uses_workspace_names(dashboard):
    server, workspace = dashboard
    status, body = _get(server, "/api/engagements")
    payload = json.loads(body)
    assert status == 200
    assert payload["engagements"][0]["name"] == workspace.path.name
    assert payload["engagements"][0]["findings"] == 2


def test_dashboard_state_returns_phases_and_findings(dashboard):
    server, workspace = dashboard
    status, body = _get(server, f"/api/state?name={workspace.path.name}")
    payload = json.loads(body)
    assert status == 200
    assert len(payload["findings"]) == 2
    assert len(payload["phases"]) == len(list(Phase))
    assert payload["counts"]["critical"] == 1


def test_dashboard_serves_report_and_blocks_unsafe_files(dashboard):
    server, workspace = dashboard
    status, body = _get(server, f"/files/{workspace.path.name}/report/report.html")
    assert status == 200 and b"ok" in body
    # extension not in the allowlist
    status, _ = _get(server, f"/files/{workspace.path.name}/report/secret.env")
    assert status == 404
    # traversal attempt
    status, _ = _get(server, f"/files/{workspace.path.name}/../../etc/passwd.html")
    assert status == 404


def test_dashboard_token_is_enforced(tmp_path: Path):
    Workspace(tmp_path / "eng", "x").save_campaign(
        Campaign(name="x", target=Target(value="x.test"))
    )
    server = DashboardServer(tmp_path / "eng", host="127.0.0.1", port=_free_port(), token="s3cret")
    server.start()
    time.sleep(0.2)
    try:
        status, _ = _get(server, "/api/engagements")
        assert status == 401
        status, _ = _get(server, "/api/engagements?token=s3cret")
        assert status == 200
    finally:
        server.stop()


def test_state_store_lookup_by_campaign_name(tmp_path: Path):
    workspace = Workspace(tmp_path / "eng", "dir-name")
    workspace.save_campaign(Campaign(name="campaign-name", target=Target(value="t.test")))
    store = StateStore(tmp_path / "eng")
    directory = workspace.path.name
    assert store.by_name(directory) is not None
    assert store.by_name(directory).name == "campaign-name"
    # lookup by campaign name also works (dashboard sends workspace names)
    assert store.by_name("campaign-name").path == workspace.path


# --------------------------------------------------------------------------- #
#  validation channel
# --------------------------------------------------------------------------- #
def test_validation_build_creates_labelled_artefacts(tmp_path: Path):
    payloads = build(
        tmp_path / "art", engagement="demo", campaign_id="abc123",
        operator_host="10.0.0.5", operator_port=8443, ttl_minutes=5,
        include_shell=True, include_persistence=True,
    )
    kinds = {a.kind for a in payloads.artefacts}
    assert {"beacon", "reverse_shell", "persistence_unit", "cleanup", "readme"} == kinds
    assert payloads.label == "RS-VALIDATION-abc123"
    beacon = next(a for a in payloads.artefacts if a.kind == "beacon")
    content = beacon.path.read_text()
    assert "RS-VALIDATION-abc123" in content
    assert "TTL_SECONDS = 300" in content
    assert "10.0.0.5" in content
    cleanup = next(a for a in payloads.artefacts if a.kind == "cleanup")
    assert "removing $LABEL artefacts" in cleanup.path.read_text()


def test_validation_server_enforces_label_prefix(tmp_path: Path):
    server = ValidationServer(host="127.0.0.1", port=_free_port(), log_path=tmp_path / "s.jsonl")
    server.start()
    try:
        assert server.handle({"label": "evil"}, "10.0.0.1") == {"error": "unknown label"}
        reply = server.handle(
            {"type": "beacon", "label": "RS-VALIDATION-ok",
             "facts": {"host": "h1", "user": "u", "uid": 1000, "os": "Linux"}}, "10.0.0.1"
        )
        assert "command" in reply
        assert server.snapshot()["sessions"][0]["host"] == "h1"
    finally:
        server.stop()


def test_validation_server_rejects_out_of_scope_hosts(tmp_path: Path):
    guard = ScopeGuard(ScopeConfig(ip_ranges=["10.0.0.0/24"]))
    server = ValidationServer(host="127.0.0.1", port=_free_port(), scope_check=guard)
    reply = server.handle({"label": "RS-VALIDATION-x", "facts": {}}, "192.168.1.5")
    assert reply == {"error": "out of scope"}
    reply = server.handle({"label": "RS-VALIDATION-x", "facts": {}}, "10.0.0.5")
    assert "command" in reply


def test_shell_is_disabled_unless_enabled(tmp_path: Path):
    server = ValidationServer(host="127.0.0.1", port=_free_port(), allow_shell=False)
    server.handle({"label": "RS-VALIDATION-x", "facts": {}}, "10.0.0.5")
    assert server.send_command("RS-VALIDATION-x", "exec:id") is False
    assert server.send_command("RS-VALIDATION-x", "sleep 1") is True

    enabled = ValidationServer(host="127.0.0.1", port=_free_port(), allow_shell=True)
    enabled.handle({"label": "RS-VALIDATION-y", "facts": {}}, "10.0.0.5")
    assert enabled.send_command("RS-VALIDATION-y", "exec:id") is True


def test_session_expiry_forces_exit(tmp_path: Path):
    server = ValidationServer(host="127.0.0.1", port=_free_port(), session_minutes=1)
    server.handle({"label": "RS-VALIDATION-t", "facts": {}}, "10.0.0.5")
    session = server.sessions["RS-VALIDATION-t"]
    session.deadline = time.time() - 1
    assert server.handle({"label": "RS-VALIDATION-t", "facts": {}}, "10.0.0.5") == {
        "command": "exit"
    }
    assert session.closed


def test_kill_switch_closes_sessions(tmp_path: Path):
    server = ValidationServer(host="127.0.0.1", port=_free_port())
    server.handle({"label": "RS-VALIDATION-a", "facts": {}}, "10.0.0.5")
    server.handle({"label": "RS-VALIDATION-b", "facts": {}}, "10.0.0.6")
    assert server.kill() == 2
    assert all(not s.alive() for s in server.sessions.values())


def test_events_are_logged_to_disk(tmp_path: Path):
    log = tmp_path / "sessions.jsonl"
    server = ValidationServer(host="127.0.0.1", port=_free_port(), log_path=log)
    server.handle({"label": "RS-VALIDATION-log", "facts": {"host": "h"}}, "10.0.0.5")
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert records[0]["label"] == "RS-VALIDATION-log"
    assert records[0]["kind"] == "beacon"


# --------------------------------------------------------------------------- #
#  local model backends
# --------------------------------------------------------------------------- #
def test_backend_discovery_is_safe_with_nothing_running():
    found = ai_backend.discover(timeout=0.05)
    assert isinstance(found, list)
    for item in found:
        assert isinstance(item.reachable, bool)


def test_backend_resolve_prefers_configured_endpoint():
    from redstrike.config import AIConfig

    result = ai_backend.resolve(AIConfig(base_url="http://127.0.0.1:9/v1"))
    assert result is not None
    assert result.base_url == "http://127.0.0.1:9/v1"
    assert result.reachable is False


def test_parse_json_handles_fenced_and_prose():
    assert ai_backend.parse_json('{"a": 1}') == {"a": 1}
    assert ai_backend.parse_json('```json\n{"a": 2}\n```') == {"a": 2}
    assert ai_backend.parse_json('sure: {"a": 3} done') == {"a": 3}
    assert ai_backend.parse_json("no json here") == {}


def test_skills_pack_maps_technique_detection_control():
    skill = skills.SKILLS["c2"]
    assert skill.mitre == ["T1071", "T1573"]
    assert skill.detection and skill.control
    resolved = skills.for_tags(["gaining_access", "c2"])
    keys = {s.key for s in resolved}
    assert "c2" in keys and "injection" in keys
    assert "T1071" in skills.mitre_coverage(["c2"])


def test_skills_brief_is_non_empty():
    assert "offline skills" in skills.brief()


def test_analyst_uses_skills_pack_offline(tmp_path: Path):
    from redstrike.ai.analyst import AIAnalyst
    from redstrike.config import Config

    campaign = Campaign(name="x", target=Target(value="t.test"))
    campaign.add_finding(Finding(title="C2 beacon possible", severity="high",
                                 phase=Phase.EXPLOITATION, tags=["c2"]))
    config = Config.load(tmp_path / "missing.yaml")
    config.ai.enabled = False
    result = AIAnalyst(config.ai).analyse(campaign)
    assert "offline-analyst" in result.source
    assert "Command & control" in result.attack_chains
    assert "T1071" in result.attack_chains
