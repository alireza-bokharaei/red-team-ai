"""Core behaviour: scope enforcement, models, CVSS, orchestrator wiring."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redstrike.config import Config, ScopeConfig, TorConfig
from redstrike.errors import AuthorizationError, ScopeViolation
from redstrike.intel.cvss import CVSS, PRESETS, score_for
from redstrike.models import Campaign, Finding, Host, Phase, Port, Severity, Target
from redstrike.orchestrator import PROFILES, resolve_phases
from redstrike.scope import ScopeGuard


# --------------------------------------------------------------------------- #
#  scope
# --------------------------------------------------------------------------- #
def test_scope_allows_listed_domain_and_subdomains():
    guard = ScopeGuard(ScopeConfig(domains=["example.com"]))
    assert guard.check("example.com")
    assert guard.check("api.example.com")
    assert guard.check("https://deep.api.example.com/x")


def test_scope_rejects_unlisted_domain():
    guard = ScopeGuard(ScopeConfig(domains=["example.com"]))
    with pytest.raises(ScopeViolation):
        guard.check("example.org")
    assert guard.violations


def test_scope_exclusion_wins_over_inclusion():
    guard = ScopeGuard(ScopeConfig(domains=["example.com"], excluded=["admin.example.com"]))
    assert guard.check("www.example.com")
    with pytest.raises(ScopeViolation):
        guard.check("admin.example.com")


def test_scope_cidr_membership():
    guard = ScopeGuard(ScopeConfig(ip_ranges=["10.10.0.0/24"]))
    assert guard.check("10.10.0.42")
    with pytest.raises(ScopeViolation):
        guard.check("10.10.1.42")


def test_scope_classification():
    guard = ScopeGuard(ScopeConfig())
    assert guard.classify("example.com") == "domain"
    assert guard.classify("10.0.0.1") == "ip"
    assert guard.classify("10.0.0.0/16") == "cidr"
    assert guard.classify("https://example.com") == "url"


def test_authorization_gate_requires_ack_and_reference():
    guard = ScopeGuard(ScopeConfig())
    with pytest.raises(AuthorizationError):
        guard.require_authorization("PO-1234", acknowledge=False)
    guard = ScopeGuard(ScopeConfig())
    with pytest.raises(AuthorizationError):
        guard.require_authorization("", acknowledge=True)
    guard = ScopeGuard(ScopeConfig())
    guard.require_authorization("PO-2024-771", acknowledge=True)
    assert guard.authorized


def test_scope_file_parsing(tmp_path: Path):
    path = tmp_path / "scope.txt"
    path.write_text(
        "# engagement scope\n\nexample.com\n*.target.io\n!dev.example.com\n10.0.0.0/24\n"
    )
    guard = ScopeGuard.from_file(path)
    assert "example.com" in guard.scope.domains
    assert "10.0.0.0/24" in guard.scope.ip_ranges
    assert "dev.example.com" in guard.scope.excluded


# --------------------------------------------------------------------------- #
#  models
# --------------------------------------------------------------------------- #
def test_finding_ids_are_stable():
    a = Finding(title="Open redis", asset="10.0.0.1", phase=Phase.SCANNING)
    b = Finding(title="Open redis", asset="10.0.0.1", phase=Phase.SCANNING)
    assert a.id == b.id
    assert a.id.startswith("RS-")


def test_severity_scoring_and_aliases():
    assert Severity.from_score(9.5) is Severity.CRITICAL
    assert Severity.from_score(7.0) is Severity.HIGH
    assert Severity.from_score(4.0) is Severity.MEDIUM
    assert Severity.from_score(0.1) is Severity.LOW
    assert Severity.parse("Moderate") is Severity.MEDIUM
    assert Severity.parse("nonsense") is Severity.INFO


def test_host_port_deduplication():
    host = Host(address="10.0.0.1")
    host.add_port(Port(port=443, service="https"))
    host.add_port(Port(port=443, product="nginx", version="1.24"))
    assert len(host.ports) == 1
    assert host.ports[0].service == "https"
    assert host.ports[0].product == "nginx"
    assert "443/tcp" in host.ports[0].label


def test_campaign_risk_score_weights_and_roundtrip():
    campaign = Campaign(name="t", target=Target(value="example.com"))
    campaign.add_finding(Finding(title="c", severity="critical", phase=Phase.SCANNING))
    campaign.add_finding(Finding(title="l", severity="low", phase=Phase.RECON))
    assert campaign.risk_score == 41.5

    payload = json.loads(campaign.to_json())
    restored = Campaign.from_dict(payload)
    assert restored.findings[0].severity is Severity.CRITICAL
    assert restored.findings[0].phase is Phase.SCANNING
    assert restored.risk_score == campaign.risk_score


def test_campaign_json_is_serialisable_with_nested_phases():
    campaign = Campaign(name="t", target=Target(value="example.com"))
    campaign.add_finding(Finding(title="x", severity="high", phase=Phase.ENUMERATION))
    data = json.loads(campaign.to_json())
    assert data["phases"][0]["phase"] == "enumeration"
    assert data["findings"][0]["severity"] == "high"


# --------------------------------------------------------------------------- #
#  CVSS
# --------------------------------------------------------------------------- #
def test_cvss_known_scores():
    assert CVSS(av="N", ac="L", pr="N", ui="N", c="H", i="H", a="H").base_score() == 9.8
    assert CVSS(av="N", ac="L", pr="N", ui="R", c="L", i="L", a="N").base_score() == 5.4
    assert CVSS(av="L", ac="L", pr="L", ui="N", c="H", i="H", a="H").base_score() == 7.8


def test_cvss_parse_roundtrip():
    model = PRESETS["sqli_unauth"]
    parsed = CVSS.parse(model.vector())
    assert parsed is not None
    assert parsed.base_score() == model.base_score()
    assert model.severity() is Severity.CRITICAL


def test_presets_have_sane_severity():
    for name, model in PRESETS.items():
        assert 0.0 <= model.base_score() <= 10.0, name


def test_score_for_unknown_preset_falls_back():
    vector, score, severity = score_for("does-not-exist")
    assert vector.startswith("CVSS:3.1/")
    assert isinstance(score, float)


# --------------------------------------------------------------------------- #
#  orchestration
# --------------------------------------------------------------------------- #
def test_profiles_exist_and_are_ordered():
    for name, phases in PROFILES.items():
        assert phases, name
        assert len(set(phases)) == len(phases), name
    assert PROFILES["full"][0] is Phase.RECON
    assert PROFILES["full"][-1] is Phase.REMEDIATION


def test_resolve_phases_aliases_and_profiles():
    assert resolve_phases(["recon", "scan"]) == [Phase.RECON, Phase.SCANNING]
    assert resolve_phases(["audit"]) == PROFILES["audit"]
    assert resolve_phases(None, "quick") == PROFILES["quick"]
    with pytest.raises(ValueError):
        resolve_phases(["nope"])


def test_config_env_override(monkeypatch):
    monkeypatch.setenv("REDSTRIKE_TOR", "1")
    monkeypatch.setenv("REDSTRIKE_DRY_RUN", "true")
    monkeypatch.setenv("REDSTRIKE_AI_KEY", "sk-test")
    config = Config.load(Path("/nonexistent/config.yaml"))
    assert config.tor.enabled is True
    assert config.runtime.dry_run is True
    assert config.ai.enabled is True


def test_tor_config_urls():
    tor = TorConfig(socks_host="127.0.0.1", socks_port=9050)
    assert tor.socks_url == "socks5h://127.0.0.1:9050"
    assert tor.http_proxy == "http://127.0.0.1:9050"
