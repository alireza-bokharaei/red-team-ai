"""Tests for wave 7: canary reachability, scaffolders and regression history.

The themes are the same as every other wave — proof over assumption, and honesty about what could
not be tested — but they show up differently here:

* a canary proves reachability only when the *listener* sees the request, never when a response
  echoes the label;
* a scaffolder must never leave a file the loader rejects;
* a regression is a reappearance, and "no longer present" is not the same claim as "fixed".
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from hornet import regress, scaffold
from hornet.intel import reachability
from hornet.models import Campaign, Finding, Target


# --------------------------------------------------------------------------- #
#  Fixtures
# --------------------------------------------------------------------------- #
def campaign_of(*findings: Finding, name: str = "t") -> Campaign:
    campaign = Campaign(name=name, target=Target(value="example.test"))
    for finding in findings:
        campaign.add_finding(finding)
    return campaign


@pytest.fixture()
def session():
    """A listener on a real socket — the point of this module is that a request must arrive."""
    live = reachability.ReachabilitySession(host="127.0.0.1", port=0, window_seconds=5).start()
    yield live
    live.stop()


# --------------------------------------------------------------------------- #
#  Labelling and URL construction
# --------------------------------------------------------------------------- #
def test_labels_are_unique_and_typed():
    labels = {reachability.make_label("ssrf") for _ in range(50)}
    assert len(labels) == 50
    assert all(label.startswith("hornet-ssrf-") for label in labels)


def test_canary_url_carries_kind_and_label():
    url = reachability.canary_url("https://canary.example/", "hornet-ssrf-abc123", "ssrf")
    assert url == "https://canary.example/canary/ssrf/hornet-ssrf-abc123"


@pytest.mark.parametrize("blob", [
    "/canary/ssrf/hornet-ssrf-9c41f0d2a7be",
    "/x?u=http://c/canary/ssrf/hornet-ssrf-9c41f0d2a7be",
    "<xml>http://c/canary/ssrf/hornet-ssrf-9c41f0d2a7be</xml>",
    "User-Agent: hornet-ssrf-9c41f0d2a7be",
])
def test_label_is_found_wherever_it_lands(blob):
    assert reachability.extract_label(blob) == "hornet-ssrf-9c41f0d2a7be"


def test_extract_label_returns_empty_when_absent():
    assert reachability.extract_label("/nothing/here") == ""


def test_kind_is_read_from_the_canary_path():
    assert reachability._kind_from_url("/canary/xxe/hornet-xxe-1") == "xxe"
    assert reachability._kind_from_url("/other") == "unknown"


# --------------------------------------------------------------------------- #
#  Live session behaviour
# --------------------------------------------------------------------------- #
def test_an_observed_fetch_proves_reachability(session):
    attempt = session.open("RS-1", "ssrf", parameter="url")
    urllib.request.urlopen(attempt.url, timeout=5).read()
    session.poll(wait=3)
    assert attempt.status == "proven"
    assert "arrived from 127.0.0.1" in attempt.evidence
    assert attempt.callbacks and attempt.callbacks[0]["path"].startswith("/canary/ssrf/")


def test_a_canary_nobody_fetches_is_inconclusive_not_proven(session):
    attempt = session.open("RS-2", "xxe")
    session.poll(wait=0.1)
    session.stop()
    assert attempt.status == "inconclusive"
    assert "No labelled request arrived" in attempt.evidence


def test_unknown_labels_do_not_prove_anything(session):
    session.open("RS-3", "ssrf")
    session.record("hornet-ssrf-notours0000", source="1.2.3.4", path="/")
    attempt = session.attempts["RS-3"]
    assert attempt.status == "pending"
    assert len(session.calls) == 1          # recorded, but attributed to nobody


def test_listener_reports_the_bound_port(session):
    assert session.server.port > 0
    assert str(session.server.port) in session.base


def test_report_counts_and_summary(session):
    proven = session.open("RS-A", "ssrf")
    session.record(proven.label, source="10.0.0.5", path=proven.url)
    session.open("RS-B", "redirect")
    session.poll(wait=0.1)
    session.stop()
    report = session.report()
    counts = report.counts()
    assert counts["proven"] == 1 and counts["inconclusive"] == 1
    text = reachability.summarise(report)
    assert "proven reachable" in text and "did not fire" in text


def test_summary_is_honest_when_nothing_fired():
    report = reachability.ReachabilityReport()
    report.add(reachability.Attempt(finding_id="RS-1", kind="ssrf", label="l", url="u",
                                    status="inconclusive"))
    text = reachability.summarise(report)
    assert "remain unconfirmed" in text


def test_public_base_overrides_the_local_url():
    live = reachability.ReachabilitySession(host="127.0.0.1", port=0,
                                            public_base="https://canary.example").start()
    try:
        attempt = live.open("RS-9", "ssrf")
        assert attempt.url.startswith("https://canary.example/canary/ssrf/")
    finally:
        live.stop()


# --------------------------------------------------------------------------- #
#  Delivering the canary to a target
# --------------------------------------------------------------------------- #
class _Raw:
    def __init__(self, status: int, text: str):
        self.status_code = status
        self.text = text
        self.headers: dict = {}


class _EchoHTTP:
    """A target that fetches nothing but echoes whatever it is given."""

    def __init__(self):
        self.urls: list = []

    def get(self, url, **kwargs):
        self.urls.append(url)
        return _Raw(200, f"<p>could not fetch {url}</p>")


def test_echo_is_recorded_as_context_not_proof(session):
    attempt = session.open("RS-5", "ssrf", parameter="image")
    http = _EchoHTTP()
    reachability.probe_target(http, attempt, "https://shop.example/render?image=x",
                              parameter="image")
    assert attempt.status == "pending"                 # the echo proves nothing
    assert "only a reflection" in attempt.evidence
    assert "image=" in http.urls[0] and attempt.label in http.urls[0]


def test_probe_target_delivers_through_the_named_parameter(session):
    attempt = session.open("RS-6", "redirect", parameter="next")
    http = _EchoHTTP()
    reachability.probe_target(http, attempt, "https://shop.example/leave?next=/home",
                              parameter="next")
    # The canary URL (whatever scheme it is served on) must appear in the named parameter.
    assert "next=" in http.urls[0]
    assert "canary%2Fredirect%2F" in http.urls[0]
    assert attempt.label in urllib.parse.unquote(http.urls[0])


# --------------------------------------------------------------------------- #
#  Findings and campaign integration
# --------------------------------------------------------------------------- #
def test_inconclusive_attempts_become_info_findings(session): 
    session.open("RS-7", "xxe")
    session.poll(wait=0.1)
    session.stop()
    findings = session.report().to_findings()
    assert len(findings) == 1
    assert findings[0].severity.value == "info"
    assert "unproven" in " ".join(findings[0].tags)
    assert "may still exist" in findings[0].impact


def test_proven_attempt_raises_confidence_and_records_it(session):
    campaign = campaign_of(Finding(title="SSRF in image_url", severity="high",
                                   asset="https://shop.example/render", confidence="medium"))
    finding_id = campaign.findings[0].id
    attempt = session.open(finding_id, "ssrf")
    session.record(attempt.label, source="203.0.113.9", path=attempt.url)
    session.poll(wait=0.1)
    session.stop()
    proven = reachability.merge_into(campaign, session.report())
    assert proven == 1
    assert campaign.findings[0].confidence == "high"
    assert campaign.findings[0].extra["reachability"] == "proven by canary"


def test_load_round_trips_a_saved_report(tmp_path: Path):
    report = reachability.ReachabilityReport(listening=True, public_base="https://c.example")
    report.add(reachability.Attempt(finding_id="RS-1", kind="ssrf", label="l", url="u",
                                    status="proven", evidence="seen"))
    path = tmp_path / "reach.json"
    path.write_text(json.dumps(report.to_dict()), encoding="utf-8")
    loaded = reachability.load(path)
    assert loaded.attempts[0].status == "proven"
    assert loaded.public_base == "https://c.example"


def test_report_shaper_assigns_pills():
    shaped = reachability.for_report({"attempts": [
        {"finding_id": "a", "kind": "ssrf", "label": "l", "url": "u", "status": "proven"},
        {"finding_id": "b", "kind": "xxe", "label": "l", "url": "u", "status": "inconclusive"}]})
    assert [item["pill"] for item in shaped["attempts"]] == ["pill-fail", "pill-unknown"]
    assert shaped["summary"]


# --------------------------------------------------------------------------- #
#  Scaffolders
# --------------------------------------------------------------------------- #
def test_generated_playbook_loads(tmp_path: Path):
    from hornet.playbooks import load as load_playbook

    path = scaffold.write_playbook(tmp_path, "Retail Loyalty Program",
                                   phases=["recon", "vuln", "report"])
    book = load_playbook(path)
    assert book.name == "retail-loyalty-program"
    assert book.title == "Retail Loyalty Program"
    assert book.phases == ["recon", "vuln", "report"]
    assert book.tor is True and book.active is True


def test_playbook_name_is_slugified(tmp_path: Path):
    path = scaffold.write_playbook(tmp_path, "  Weird / Name!! ")
    assert path.name == "weird-name.yaml"


def test_scaffolder_refuses_to_overwrite(tmp_path: Path):
    scaffold.write_playbook(tmp_path, "dup")
    with pytest.raises(FileExistsError):
        scaffold.write_playbook(tmp_path, "dup")
    assert scaffold.write_playbook(tmp_path, "dup", overwrite=True).exists()


def test_generated_logic_checklist_validates(tmp_path: Path):
    from hornet import logic

    path = scaffold.write_logic(tmp_path, "Loyalty Points", steps=[
        {"id": "self-redeem", "prompt": "Redeem to your own account",
         "title": "Points credited twice: single redemption", "severity": "high"},
        {"id": "expiry-reset"}])
    book = logic.load_playbook(path)
    assert book.id == "loyalty-points"
    assert [s.id for s in book.steps] == ["self-redeem", "expiry-reset"]
    assert {f.step for f in book.findings} == {"self-redeem", "expiry-reset"}


def test_colons_in_titles_do_not_break_the_yaml(tmp_path: Path):
    """A colon turns a YAML scalar into a mapping — the scaffolder must quote it."""
    from hornet import logic

    path = scaffold.write_logic(tmp_path, "colons", steps=[
        {"id": "s1", "title": "Impact: financial: regulatory", "prompt": "note: quoted"}])
    book = logic.load_playbook(path)
    assert book.findings[0].title == "Impact: financial: regulatory"


def test_scaffolder_leaves_no_file_when_validation_fails(tmp_path: Path, monkeypatch):
    from hornet import playbooks as registry

    wrote: list = []
    original = registry.load

    def boom(path):
        wrote.append(path)
        raise ValueError("simulated loader failure")

    monkeypatch.setattr(registry, "load", boom)
    with pytest.raises(ValueError):
        scaffold.write_playbook(tmp_path, "bad")
    assert wrote and not Path(wrote[0]).exists()
    monkeypatch.setattr(registry, "load", original)


def test_generic_logic_template_is_usable_as_is(tmp_path: Path):
    from hornet import logic

    path = scaffold.write_logic(tmp_path, "blank starter")
    book = logic.load_playbook(path)
    assert len(book.steps) == 1 and book.steps[0].how and book.steps[0].expect


# --------------------------------------------------------------------------- #
#  Regression history
# --------------------------------------------------------------------------- #
def test_first_run_has_no_comparison(tmp_path: Path):
    payload = regress.record(campaign_of(Finding(title="A", severity="high", asset="/a")),
                             tmp_path, "m1")
    assert "headline" not in payload
    assert len(regress.history(tmp_path)) == 1


def test_changes_are_classified_in_both_directions(tmp_path: Path):
    regress.record(campaign_of(Finding(title="A", severity="high", asset="/a"),
                               Finding(title="B", severity="low", asset="/b")), tmp_path, "m1")
    payload = regress.record(campaign_of(Finding(title="A", severity="critical", asset="/a"),
                                         Finding(title="C", severity="medium", asset="/c")),
                             tmp_path, "m2")
    kinds = {c["kind"]: c for c in payload["changes"]}
    assert kinds["worsened"]["title"] == "A"
    assert "C" == kinds["new"]["title"]
    assert "B" == kinds["fixed"]["title"]


def test_headline_and_trend_speak_the_clients_language(tmp_path: Path):
    regress.record(campaign_of(Finding(title="A", severity="critical", asset="/a")), tmp_path, "m1")
    payload = regress.record(campaign_of(Finding(title="A", severity="low", asset="/a")),
                             tmp_path, "m2")
    assert "dropped in severity" in payload["headline"]
    assert payload["trend"]["verdict"] == "improving"
    assert payload["trend"]["delta"] < 0


def test_unchanged_findings_are_not_reported_as_noise(tmp_path: Path):
    stable = Finding(title="A", severity="high", asset="/a")
    regress.record(campaign_of(stable), tmp_path, "m1")
    payload = regress.record(campaign_of(Finding(title="A", severity="high", asset="/a")),
                             tmp_path, "m2")
    assert payload["changes"] == []                 # the diff hides "unchanged"
    assert "nothing changed" in payload["headline"].lower() or "unchanged" in \
        payload["headline"].lower()


def test_a_reappearing_finding_is_called_a_regression():
    previous = regress.Snapshot(label="m1")
    previous.findings["k1"] = {"id": "RS-1", "title": "SQLi", "severity": "high", "asset": "/"}
    current = regress.Snapshot(label="m2")
    current.findings["k1"] = {"id": "RS-1", "title": "SQLi", "severity": "high", "asset": "/"}
    changes = regress.compare(previous, current, fixed_before=["RS-1"])
    assert changes[0].kind == "regressed"
    assert "reported fixed" in changes[0].note


def test_identity_is_stable_across_rewording_of_case_and_space():
    a = Finding(title="SQL Injection  In Search", severity="high", asset="/SEARCH")
    b = Finding(title="sql injection in search", severity="high", asset="/search")
    assert regress.identity(a) == regress.identity(b)


def test_identity_differs_for_a_different_asset():
    a = Finding(title="SQLi", severity="high", asset="/a")
    b = Finding(title="SQLi", severity="high", asset="/b")
    assert regress.identity(a) != regress.identity(b)


def test_snapshots_order_by_sequence_not_wall_clock(tmp_path: Path):
    """Two runs inside the same second must still diff correctly."""
    regress.record(campaign_of(Finding(title="A", severity="high", asset="/a")), tmp_path, "one")
    payload = regress.record(campaign_of(Finding(title="A", severity="high", asset="/a"),
                                         Finding(title="B", severity="low", asset="/b")),
                             tmp_path, "two")
    assert payload.get("headline")
    assert [c["kind"] for c in payload["changes"]] == ["new"]


def test_history_tolerates_a_corrupt_snapshot(tmp_path: Path):
    regress.record(campaign_of(Finding(title="A", severity="high", asset="/a")), tmp_path, "ok")
    (tmp_path / "history" / "00000000000000-broken.json").write_text("{not json", encoding="utf-8")
    assert len(regress.history(tmp_path)) == 1


def test_severity_as_plain_string_is_accepted():
    """Campaigns rebuilt from JSON carry strings; snapshotting must not crash on them."""
    finding = Finding(title="A", severity="high", asset="/a")
    finding.severity = "high"                       # type: ignore[assignment]
    campaign = campaign_of()
    campaign.findings.append(finding)
    snapshot = regress.Snapshot.of(campaign)
    assert list(snapshot.findings.values())[0]["severity"] == "high"
    assert campaign.severity_counts["high"] == 1


def test_report_shaper_pills_every_change():
    shaped = regress.for_report({"headline": "x", "changes": [
        {"kind": "regressed", "title": "a", "asset": "/"}, 
        {"kind": "fixed", "title": "b", "asset": "/"},
        {"kind": "worsened", "title": "c", "asset": "/"}]})
    assert [c["pill"] for c in shaped["changes"]] == ["pill-fail", "pill-pass", "pill-unknown"]


def test_tally_counts_every_kind():
    changes = [regress.Change("new", "k", "t", "/"), regress.Change("new", "k2", "t2", "/"),
               regress.Change("fixed", "k3", "t3", "/")]
    assert regress.tally(changes) == {"new": 2, "fixed": 1}


def test_a_published_canary_hit_from_our_own_host_is_not_proof():
    """Opening your own tunnel URL in a browser must not be mistaken for a target fetch."""
    live = reachability.ReachabilitySession(host="127.0.0.1", port=0,
                                            public_base="https://ops.example").start()
    try:
        attempt = live.open("RS-SELF", "ssrf")
        live.record(attempt.label, source="ops.example", path=attempt.url)
        assert attempt.status == "pending"
        assert "listener's own host" in attempt.evidence
        live.record(attempt.label, source="203.0.113.44", path=attempt.url)
        assert attempt.status == "proven"
    finally:
        live.stop()


# --------------------------------------------------------------------------- #
#  Regressions found during the post-feature debug pass
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("url,expected", [
    ("http://h/api/orders/1", "http://h/api/orders/9"),              # single digit
    ("http://h/api/orders?id=1", "http://h/api/orders?id=9"),        # query id
    ("http://h/user?uid=7&x=1", "http://h/user?uid=9&x=1"),
    ("http://h:8080/api/orders/1", "http://h:8080/api/orders/9"),    # port must not block it
    ("http://127.0.0.1:54321/api/invoices/1001",
     "http://127.0.0.1:54321/api/invoices/9"),
])
def test_object_substitution_covers_the_obvious_cases(url, expected):
    from hornet import authz

    assert authz.substitute_object(url, "9") == expected


@pytest.mark.parametrize("url", ["https://x/v2/health", "https://x/test-1",
                                 "https://x/api/public", "https://x:8080/api"])
def test_object_substitution_ignores_versions_and_words(url):
    from hornet import authz

    assert authz.substitute_object(url, "9") is None


def test_trailing_dot_fqdn_is_in_scope_but_a_lookalike_is_not():
    from hornet.config import ScopeConfig
    from hornet.scope import ScopeGuard

    guard = ScopeGuard(ScopeConfig(domains=["example.test"]))
    assert guard.check("https://example.test./a", strict=False) is True
    assert guard.check("https://example.test.evil.com/a", strict=False) is False


def test_scope_file_accepts_the_yaml_shape_operators_already_have(tmp_path: Path):
    """Handing `--scope-file` a config-style YAML must not silently deny every host."""
    from hornet.scope import ScopeGuard

    path = tmp_path / "scope.yaml"
    path.write_text("scope:\n  domains: ['example.test']\n  ip_ranges: ['10.0.0.0/8']\n"
                    "  excluded: ['dev.example.test']\n", encoding="utf-8")
    guard = ScopeGuard.from_file(path)
    assert guard.check("https://api.example.test/a", strict=False) is True
    assert guard.check("http://10.1.2.3/", strict=False) is True
    assert guard.check("https://dev.example.test/a", strict=False) is False
    assert guard.check("https://other.test/a", strict=False) is False


def test_history_is_recorded_by_the_orchestrator_on_a_normal_run(tmp_path: Path):
    """`hornet run` (not just `resume`) must leave a snapshot behind, every time."""
    from hornet.orchestrator import Orchestrator

    class FakeWS:
        path = tmp_path

        def save_campaign(self, campaign):            # pragma: no cover - shape only
            pass

    class FakeRuntime:
        dry_run = False

    class FakeConfig:
        runtime = FakeRuntime()

    class QuietConsole:
        def detail(self, *a, **k):
            pass

    orchestrator = Orchestrator.__new__(Orchestrator)
    orchestrator.config = FakeConfig()
    orchestrator.console = QuietConsole()
    campaign = campaign_of(Finding(title="A", severity="high", asset="/a"))
    Orchestrator._record_history(orchestrator, FakeWS(), campaign)
    assert len(regress.history(tmp_path)) == 1
    assert campaign.metadata["regression"]["label"].startswith("run-")


def test_history_is_skipped_for_a_dry_run(tmp_path: Path):
    from hornet.orchestrator import Orchestrator

    class FakeRuntime:
        dry_run = True

    class FakeConfig:
        runtime = FakeRuntime()

    if not hasattr(Orchestrator, "_record_history"):       # pragma: no cover
        pytest.skip("hook not present")

    orchestrator = Orchestrator.__new__(Orchestrator)
    orchestrator.config = FakeConfig()
    campaign = campaign_of(Finding(title="A", severity="high", asset="/a"))
    Orchestrator._record_history(orchestrator, type("W", (), {"path": tmp_path})(), campaign)
    assert regress.history(tmp_path) == []


def test_headline_reads_correctly_for_a_single_fixed_finding(tmp_path: Path):
    regress.record(campaign_of(Finding(title="A", severity="high", asset="/a")), tmp_path, "m1")
    payload = regress.record(campaign_of(), tmp_path, "m2")
    assert "1 finding is no longer reproducible" in payload["headline"]
    assert "fixed" not in payload["headline"]


def test_report_labels_never_overclaim_a_fix():
    shaped = regress.for_report({"changes": [{"kind": "fixed", "title": "x", "asset": "/"}]})
    assert shaped["changes"][0]["label"] == "not reproducible"


def test_preflight_rejects_unparseable_federation_input():
    from hornet.intel import federation

    artefacts = federation.Artefacts(authorize_url="not a url")
    assert federation.preflight(artefacts)
    report = federation.review(artefacts)
    assert not [c for c in report.checks if c.status == "fail"]


def test_finding_with_a_string_phase_does_not_crash():
    finding = Finding(title="A", severity="high", asset="/a", phase="vulnerability_analysis")
    assert finding.phase.value == "vulnerability_analysis"
    assert finding.id.startswith("RS-")
