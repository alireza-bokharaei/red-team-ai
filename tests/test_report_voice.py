"""Humanised reporting: prose quality, bug-bounty output, style gate."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from redstrike.config import Config
from redstrike.models import Campaign, Finding, Phase, Target
from redstrike.report import bugbounty, voice
from redstrike.report.generator import ReportGenerator


def _campaign() -> Campaign:
    campaign = Campaign(name="acme-bounty", target=Target(value="acme.test"))
    campaign.add_finding(Finding(
        title="UNAUTHENTICATED REDIS EXPOSED TO THE INTERNET", severity="critical",
        phase=Phase.SCANNING, asset="203.0.113.24:6379",
        description="Redis accepts commands without authentication.",
        impact="Full read and write access to the cache.",
        remediation="Bind Redis to localhost; require a password; block 6379 at the edge.",
        evidence="redis-cli -h 203.0.113.24 ping\nPONG",
        cwe=["CWE-306"], cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    campaign.add_finding(Finding(
        title="MISSING HTTP SECURITY HEADERS", severity="low", phase=Phase.RECON,
        asset="https://acme.test", remediation="Add CSP, HSTS and X-Frame-Options."))
    campaign.add_finding(Finding(
        title="SQL injection in category filter", severity="high", phase=Phase.VULN_ANALYSIS,
        asset="https://acme.test/shop?cat=1", cve=[], cwe=["CWE-89"]))
    return campaign


# --------------------------------------------------------------------------- #
#  style gate
# --------------------------------------------------------------------------- #
def test_lint_catches_sales_language():
    problems = voice.lint("We will leverage a robust, seamless solution to utilize everything.")
    joined = " ".join(problems)
    assert "leverage" in joined and "robust" in joined and "utilize" in joined


def test_lint_catches_hedging_and_long_sentences():
    problems = voice.lint("It should be noted that " + "this clause keeps going " * 12 + ".")
    assert any("hedge" in p for p in problems)
    assert any("sentence too long" in p for p in problems)


def test_lint_passes_good_prose():
    assert voice.lint("The cache answers without a password. Anyone can read it.") == []


def test_dejargon_rewrites_common_words():
    assert "use" in voice.dejargon("We leverage this to utilize it").lower()
    assert "attacker" in voice.dejargon("The hacker got in")


def test_generated_reports_have_no_style_problems():
    campaign = _campaign()
    for finding in campaign.findings:
        narrative = voice.narrative_for(finding)
        prose = " ".join([narrative.what_it_is, narrative.why_it_matters,
                          narrative.blast_radius, " ".join(narrative.fix_steps)])
        assert voice.lint(prose) == [], (finding.title, voice.lint(prose))


# --------------------------------------------------------------------------- #
#  titles and prose
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("MISSING HTTP SECURITY HEADERS (RS-C1C23C76)", "Missing HTTP security headers"),
        ("DEFAULT_CREDENTIALS_ON_ADMIN_PANEL", "Default credentials on admin panel"),
        ("redis unauthenticated", "Redis unauthenticated"),
        ("", "Untitled finding"),
    ],
)
def test_humanise_title(raw, expected):
    assert voice.humanise_title(raw) == expected


def test_steps_are_split_into_single_actions():
    steps = voice.split_steps(
        "Bind Redis to localhost, set a strong password, and block 6379 at the edge; "
        "then rotate any credentials stored in it"
    )
    assert len(steps) >= 2
    assert all(len(step) < 200 for step in steps)


def test_classification_picks_the_right_technique():
    assert voice.classify(Finding(title="Unauthenticated Redis exposed",
                                  severity="critical", phase=Phase.SCANNING)).key == "datastore"
    assert voice.classify(Finding(title="SQL injection in login",
                                  severity="high", phase=Phase.SCANNING)).key == "injection"
    assert voice.classify(Finding(title="Missing HSTS header",
                                  severity="low", phase=Phase.RECON)).key == "headers"
    assert voice.classify(Finding(title="Something odd",
                                  severity="info", phase=Phase.RECON)).key == "default"


def test_every_narrative_has_the_five_parts():
    for finding in _campaign().findings:
        narrative = voice.narrative_for(finding)
        assert narrative.plain_title and narrative.what_it_is
        assert narrative.blast_radius and narrative.how_we_found_it
        assert narrative.fix_steps and narrative.retest_steps and narrative.detection
        assert narrative.verdict


def test_executive_story_is_short_and_plain():
    story = voice.executive_story(_campaign())
    assert story.count("\n\n") <= 3
    assert len(story.split()) < 200
    score = voice.readability(story)["ease"]
    assert score >= 40, f"too dense to read: {score}"


def test_executive_story_handles_a_clean_engagement():
    clean = Campaign(name="clean", target=Target(value="clean.test"))
    story = voice.executive_story(clean)
    assert "found nothing to fix" in story
    assert "0 findings" not in story


def test_fix_plan_is_ordered_and_owned():
    plan = voice.fix_order(_campaign())
    assert plan[0]["severity"] == "critical"
    assert all(item["owner_hint"] for item in plan)
    assert all(item["effort"] for item in plan)
    assert [item["order"] for item in plan] == [str(i) for i in range(1, len(plan) + 1)]


def test_readability_scale_is_sane():
    easy = voice.readability("The cat sat on the mat. It was warm.")
    hard = voice.readability(
        "Notwithstanding the aforementioned considerations, the implementation "
        "necessitates comprehensive reconfiguration of institutional infrastructure.")
    assert easy["ease"] > hard["ease"]
    assert voice.readability_label(80) == "easy"


# --------------------------------------------------------------------------- #
#  bug bounty output
# --------------------------------------------------------------------------- #
def test_bounty_files_and_manifest(tmp_path: Path):
    outputs = bugbounty.build(_campaign(), tmp_path, "hackerone")
    submissions = [p for k, p in outputs.items() if k not in ("bundle", "manifest")]
    assert len(submissions) == 3
    manifest = json.loads(outputs["manifest"].read_text())
    assert manifest["count"] == 3
    assert manifest["submissions"][0]["severity"] == "critical"
    assert manifest["submissions"][0]["vrt"]


def test_bounty_submission_has_every_section_a_triager_needs(tmp_path: Path):
    outputs = bugbounty.build(_campaign(), tmp_path, "generic")
    text = next(p for k, p in outputs.items() if k not in ("bundle", "manifest")).read_text()
    for section in ("### Summary", "### Steps to reproduce", "### Proof of concept",
                    "### Impact", "### Remediation"):
        assert section in text, section
    assert "CVSS:3.1" in text
    assert "CWE-306" in text
    assert re.search(r"^1\. ", text, re.M), "steps must be numbered"


def test_bounty_avoids_browser_steps_for_non_web_services(tmp_path: Path):
    outputs = bugbounty.build(_campaign(), tmp_path, "generic")
    redis = next(p for k, p in outputs.items() if "redis" in p.name).read_text()
    assert "Browse to" not in redis
    assert "Redis instance" in redis


def test_bounty_profile_changes_framing(tmp_path: Path):
    bugcrowd = bugbounty.build(_campaign(), tmp_path / "bc", "bugcrowd")
    text = next(p for k, p in bugcrowd.items() if k not in ("bundle", "manifest")).read_text()
    assert "**VRT:**" in text
    assert "## Description" in bugcrowd["bundle"].read_text()


def test_unknown_profile_is_rejected(tmp_path: Path):
    with pytest.raises(ValueError):
        bugbounty.build(_campaign(), tmp_path, "not-a-platform")


def test_profile_autodetect_from_campaign_name():
    campaign = _campaign()
    campaign.name = "Acme on HackerOne"
    assert bugbounty.best_platform(campaign) == "hackerone"
    campaign.name = "internal-assessment"
    assert bugbounty.best_platform(campaign) == "generic"


def test_asset_urls_are_clickable():
    campaign = _campaign()
    campaign.target.host  # noqa: B018 - exists
    redis = next(f for f in campaign.findings if "REDIS" in f.title)
    url = bugbounty._asset_url(redis, campaign)
    assert url.startswith("http") and "203.0.113.24" in url


# --------------------------------------------------------------------------- #
#  rendered reports
# --------------------------------------------------------------------------- #
def _generator() -> ReportGenerator:
    return ReportGenerator(Config.load(Path("/nonexistent.yaml")), None)


def test_html_report_uses_humanised_sections():
    html = _generator().render_html(_campaign(), {})
    for marker in ("If you read nothing else", "What we found", "What an attacker gains",
                   "How to fix it", "How to prove it is fixed", "What monitoring should show"):
        assert marker in html, marker
    # no raw machine title leaked into the body
    assert "UNAUTHENTICATED REDIS EXPOSED TO THE INTERNET" not in html


def test_html_report_is_self_contained():
    html = _generator().render_html(_campaign(), {})
    assert "<script src=" not in html and "http://cdn" not in html
    assert "https://fonts." not in html


def test_html_report_links_headline_to_findings():
    campaign = _campaign()
    html = _generator().render_html(campaign, {})
    top = max(campaign.findings, key=lambda f: f.sort_key)
    assert f'id="{top.id}"' in html
    assert f'href="#{top.id}"' in html


def test_markdown_report_has_roadmap_table():
    md = _generator().render_markdown(_campaign(), {})
    assert "| # | Severity | What to fix | Where | Effort | Likely owner |" in md
    assert "How to prove it is fixed" in md
    assert "Reading level" in md


def test_clean_campaign_renders_a_graceful_report():
    clean = Campaign(name="clean", target=Target(value="clean.test"))
    html = _generator().render_html(clean, {})
    assert "Nothing to fix" in html
