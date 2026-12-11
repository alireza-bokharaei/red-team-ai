"""Attack-chain correlation and the retest engine."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from redstrike.intel import chains as chain_engine
from redstrike.models import Campaign, Finding, Phase, Target
from redstrike import retest


def _campaign() -> Campaign:
    campaign = Campaign(name="acme", target=Target(value="acme.test"))
    campaign.add_finding(Finding(
        title="Unauthenticated Redis exposed to the internet", severity="critical",
        phase=Phase.SCANNING, asset="203.0.113.24:6379",
        description="Redis accepts commands without authentication."))
    campaign.add_finding(Finding(
        title="Dangling CNAME: legacy.acme.test", severity="medium", phase=Phase.RECON,
        asset="legacy.acme.test"))
    campaign.add_finding(Finding(
        title="Missing HTTP security headers", severity="low", phase=Phase.RECON,
        asset="https://www.acme.test"))
    return campaign


# --------------------------------------------------------------------------- #
#  chains
# --------------------------------------------------------------------------- #
def test_capabilities_are_specific_not_generic():
    redis = Finding(title="Unauthenticated Redis exposed to the internet",
                    severity="critical", phase=Phase.SCANNING)
    caps = chain_engine.capabilities(redis)
    assert "datastore_access" in caps and "exposure" in caps
    assert "session" not in caps


def test_session_capability_needs_session_language():
    finding = Finding(title="Session cookie lacks HttpOnly", severity="medium",
                      phase=Phase.SCANNING)
    assert "session" in chain_engine.capabilities(finding)


def test_exposure_plus_datastore_is_a_complete_path():
    summary = chain_engine.summarise(_campaign())
    assert summary["paths"] >= 1
    path = summary["single_paths"][0]
    assert path["severity"] == "critical"
    assert len({step["id"] for step in path["steps"]}) == 1


def test_recon_plus_exposure_is_a_combination_chain():
    summary = chain_engine.summarise(_campaign())
    keys = [chain["key"] for chain in summary["chains"]]
    assert "recon_to_target" in keys


def test_chain_that_needs_two_hosts_is_not_built():
    """A session-theft chain requires the CORS and session findings on the same site."""
    campaign = Campaign(name="x", target=Target(value="a.test"))
    campaign.add_finding(Finding(title="CORS reflects arbitrary origins", severity="high",
                                 phase=Phase.SCANNING, asset="https://api.a.test/x"))
    campaign.add_finding(Finding(title="Session token never expires", severity="medium",
                                 phase=Phase.SCANNING, asset="https://api.b.test/x"))
    keys = [c.key for c in chain_engine.find_chains(campaign)]
    assert "session_theft" not in keys


def test_session_theft_built_when_both_on_same_site():
    campaign = Campaign(name="x", target=Target(value="a.test"))
    campaign.add_finding(Finding(title="CORS reflects arbitrary origins with credentials",
                                 severity="high", phase=Phase.SCANNING,
                                 asset="https://api.a.test/x"))
    campaign.add_finding(Finding(title="Session token never expires", severity="medium",
                                 phase=Phase.SCANNING, asset="https://app.a.test/y"))
    keys = [c.key for c in chain_engine.find_chains(campaign)]
    assert "session_theft" in keys


def test_no_findings_means_no_chains_and_an_honest_note():
    summary = chain_engine.summarise(Campaign(name="x", target=Target(value="x.test")))
    assert summary["count"] == 0
    assert "layered" in summary["note"]


def test_validation_gate_requires_a_validation_run():
    campaign = _campaign()
    keys = [c.key for c in chain_engine.find_chains(campaign)]
    assert "detection_gap" not in keys
    campaign.metadata["validation"] = {"label": "RS-VALIDATION-x"}
    campaign.add_finding(Finding(title="Outbound C2 beacon not alerted", severity="high",
                                 phase=Phase.PERSISTENCE))
    keys = [c.key for c in chain_engine.find_chains(campaign)]
    assert "detection_gap" in keys


def test_chains_are_deterministic():
    campaign = _campaign()
    first = chain_engine.summarise(campaign)
    second = chain_engine.summarise(campaign)
    assert first == second


def test_bridging_finding_is_identified():
    bridges = chain_engine.bridging_capabilities(_campaign())
    assert any("Redis" in title for title in bridges)


def test_chains_never_change_finding_severity():
    campaign = _campaign()
    before = {f.id: f.severity for f in campaign.findings}
    chain_engine.summarise(campaign)
    after = {f.id: f.severity for f in campaign.findings}
    assert before == after


# --------------------------------------------------------------------------- #
#  retest — checks
# --------------------------------------------------------------------------- #
def test_check_selection_per_finding_type():
    cases = [
        (Finding(title="Missing HTTP security headers", severity="low", phase=Phase.RECON,
                 asset="https://a.test/"), "header"),
        (Finding(title="CORS reflects arbitrary origins", severity="high",
                 phase=Phase.SCANNING, asset="https://a.test/api"), "cors"),
        (Finding(title="Redis exposed to the internet", severity="critical",
                 phase=Phase.SCANNING, asset="10.0.0.5:6379"), "port"),
        (Finding(title="TLS 1.0 accepted", severity="medium", phase=Phase.SCANNING,
                 asset="a.test:443"), "tls_version"),
    ]
    for finding, expected in cases:
        assert retest.check_for(finding).kind == expected


def test_findings_without_an_asset_stay_manual():
    finding = Finding(title="Business logic: coupon stacking", severity="medium",
                      phase=Phase.EXPLOITATION)
    check = retest.check_for(finding)
    assert check.manual and check.kind == "manual"


def test_manual_check_never_claims_a_result():
    check = retest.check_for(Finding(title="Logic flaw", severity="low", phase=Phase.RECON))
    observation = retest.run_check(check)
    assert observation.vulnerable is None


# --------------------------------------------------------------------------- #
#  retest — live probes
# --------------------------------------------------------------------------- #
class _Handler(BaseHTTPRequestHandler):
    secure = False

    def do_GET(self):                                        # noqa: N802
        self.send_response(200)
        self.send_header("Server", "nginx" if self.secure else "nginx/1.18.0")
        if self.secure:
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Access-Control-Allow-Origin", "https://acme.test")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b"<html>nginx 1.18.0</html>" if not self.secure else b"<html>ok</html>")

    def log_message(self, *args):
        pass


@pytest.fixture()
def live_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    _Handler.secure = False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_header_probe_detects_missing_and_present(live_server):
    finding = Finding(title="Missing HTTP security headers", severity="low",
                      phase=Phase.RECON, asset=live_server + "/",
                      description="content-security-policy missing")
    check = retest.check_for(finding)
    assert retest.run_check(check).vulnerable is True
    _Handler.secure = True
    try:
        assert retest.run_check(check).vulnerable is False
    finally:
        _Handler.secure = False


def test_cors_probe_reads_the_actual_headers(live_server):
    finding = Finding(title="CORS reflects arbitrary origins", severity="high",
                      phase=Phase.SCANNING, asset=live_server + "/api")
    observation = retest.run_check(retest.check_for(finding))
    assert observation.vulnerable is True
    assert "allow-origin" in observation.detail


def test_port_probe_distinguishes_closed_from_unresolvable():
    closed = Finding(title="Redis exposed to the internet", severity="critical",
                     phase=Phase.SCANNING, asset="127.0.0.1:9")
    assert retest.run_check(retest.check_for(closed)).vulnerable is False

    unknown = Finding(title="Service exposed to the internet", severity="high",
                      phase=Phase.SCANNING, asset="no-such-host.invalid:80")
    observation = retest.run_check(retest.check_for(unknown))
    assert observation.vulnerable is None, "an unreachable host is not evidence of a fix"


# --------------------------------------------------------------------------- #
#  retest — baselines and diffs
# --------------------------------------------------------------------------- #
def test_baseline_roundtrip_and_fixed_outcome(tmp_path: Path, live_server):
    finding = Finding(title="CORS reflects arbitrary origins", severity="high",
                      phase=Phase.SCANNING, asset=live_server + "/api")
    campaign = Campaign(name="x", target=Target(value="t.test"))
    campaign.add_finding(finding)

    plan = retest.plan(campaign)
    before = retest.execute(plan, timeout=2)
    baseline_path = retest.save_baseline(before, tmp_path / "baseline.json")
    baseline = retest.load_baseline(baseline_path)
    assert baseline[finding.id]["vulnerable"] is True

    _Handler.secure = True
    try:
        after = retest.execute(plan, timeout=2)
    finally:
        _Handler.secure = False
    rows = retest.compare(baseline, after)
    assert rows[0]["outcome"] == "fixed"
    assert retest.tally(rows)["fixed"] == 1
    assert "fixed" in retest.headline(rows, campaign)


def test_regression_is_reported(tmp_path: Path, live_server):
    finding = Finding(title="CORS reflects arbitrary origins", severity="high",
                      phase=Phase.SCANNING, asset=live_server + "/api")
    campaign = Campaign(name="x", target=Target(value="t.test"))
    campaign.add_finding(finding)
    plan = retest.plan(campaign)

    _Handler.secure = True
    clean = retest.execute(plan, timeout=2)
    baseline = {obs.finding_id: obs.to_dict() for obs in clean}
    _Handler.secure = False
    after = retest.execute(plan, timeout=2)
    rows = retest.compare(baseline, after)
    assert rows[0]["outcome"] == "regressed"


def test_untestable_is_not_counted_as_fixed():
    baseline = {"RS-X": {"vulnerable": True, "kind": "port"}}
    observation = retest.Observation("RS-X", "port", None, error="dns failure")
    rows = retest.compare(baseline, [observation])
    assert rows[0]["outcome"] == "not testable"


def test_headline_when_nothing_is_fixed():
    campaign = Campaign(name="x", target=Target(value="t.test"))
    rows = [{"finding_id": "RS-1", "outcome": "still vulnerable", "before": True,
             "after": True, "detail": "", "kind": "cors"}]
    message = retest.headline(rows, campaign)
    assert "None of the" in message


def test_json_artefacts_are_valid(tmp_path: Path, live_server):
    finding = Finding(title="Missing HTTP security headers", severity="low",
                      phase=Phase.RECON, asset=live_server + "/")
    campaign = Campaign(name="x", target=Target(value="t.test"))
    campaign.add_finding(finding)
    plan = retest.plan(campaign)
    observations = retest.execute(plan, timeout=2)
    path = retest.save_baseline(observations, tmp_path / "b.json")
    json.loads(path.read_text())
