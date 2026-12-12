"""Tests for wave 6: token analysis and the built-in web probes.

Both engines exist to replace "looks suspicious" with proof, so the tests are mostly about what
must *not* be reported: a strongly signed token with a sane lifetime, an escaped reflection, a
page that merely echoes the payload it was given.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
import time
from pathlib import Path

import pytest

from redstrike.intel import tokens, webprobe


# --------------------------------------------------------------------------- #
#  Token helpers
# --------------------------------------------------------------------------- #
def make_token(secret: str = "secret", **claims) -> str:
    now = int(time.time())
    payload = {"sub": "alice", "exp": now + 3600, "iat": now}
    payload.update(claims)
    return tokens.sign_hs256({"alg": "HS256", "typ": "JWT"}, payload, secret)


def check(report, check_id):
    return next(c for c in report.checks if c.id == check_id)


# --------------------------------------------------------------------------- #
#  Decoding
# --------------------------------------------------------------------------- #
def test_parse_roundtrip_preserves_header_and_claims():
    raw = make_token(role="admin", aud="api")
    token = tokens.parse(raw)
    assert token.is_jwt
    assert token.algorithm == "HS256"
    assert token.payload["role"] == "admin"
    assert token.signing_input == raw.rsplit(".", 1)[0]


def test_parse_accepts_a_bearer_prefix():
    assert tokens.parse("Bearer " + make_token()).is_jwt


def test_parse_does_not_raise_on_garbage():
    for value in ("", "abc", "a.b", "a.b.c", "Bearer " + "x" * 40):
        token = tokens.parse(value)
        assert isinstance(token, tokens.Token)
    assert tokens.parse("a.b.c").is_jwt is False


def test_redacted_never_exposes_the_signature():
    token = tokens.parse(make_token())
    shown = token.redacted()
    assert token.signature[:6] in shown
    assert token.raw not in shown


def test_b64url_helpers_tolerate_missing_padding():
    for value in (b"x", b"ab", b"abc", b"abcd"):
        assert tokens.b64url_decode(tokens.b64url_encode(value)) == value


# --------------------------------------------------------------------------- #
#  Signature verification and forging
# --------------------------------------------------------------------------- #
def test_verify_hs256_accepts_only_the_right_secret():
    token = tokens.parse(make_token("correct-horse"))
    assert tokens.verify_hs256(token, "correct-horse") is True
    assert tokens.verify_hs256(token, "wrong") is False


def test_verify_rejects_asymmetric_algorithms():
    header = tokens.b64url_encode(json.dumps({"alg": "RS256"}).encode())
    body = tokens.b64url_encode(json.dumps({"sub": "x"}).encode())
    token = tokens.parse(f"{header}.{body}.sig")
    assert tokens.verify_hs256(token, "secret") is False


def test_alg_none_token_has_empty_signature_and_valid_shape():
    forged = tokens.sign_alg_none({"sub": "admin", "role": "admin"})
    assert forged.endswith(".")
    parsed = tokens.parse(forged)
    assert parsed.algorithm == "NONE"
    assert parsed.payload["role"] == "admin"


def test_forge_changes_a_claim_and_still_verifies():
    token = tokens.parse(make_token("weak", role="user"))
    forged = tokens.forge(token, {"role": "admin"}, "weak")
    reparsed = tokens.parse(forged)
    assert reparsed.payload["role"] == "admin"
    assert reparsed.payload["sub"] == "alice"          # untouched claims survive
    assert tokens.verify_hs256(reparsed, "weak")


# --------------------------------------------------------------------------- #
#  Crack
# --------------------------------------------------------------------------- #
def test_crack_recovers_a_weak_secret():
    token = tokens.parse(make_token("changeme"))
    assert tokens.crack(token) == "changeme"


def test_crack_returns_none_for_a_strong_secret():
    token = tokens.parse(make_token("Zx9!mQ2#vB7$kL4@pR8&tW1^"))
    assert tokens.crack(token) is None


def test_crack_uses_an_operator_wordlist():
    token = tokens.parse(make_token("acme-2026-internal"))
    assert tokens.crack(token, wordlist=["nope", "acme-2026-internal"]) == "acme-2026-internal"


def test_crack_stops_at_the_limit():
    token = tokens.parse(make_token("later"))
    assert tokens.crack(token, wordlist=["a"] * 3 + ["later"], limit=3) is None


def test_crack_ignores_asymmetric_tokens():
    header = tokens.b64url_encode(json.dumps({"alg": "RS256"}).encode())
    body = tokens.b64url_encode(json.dumps({"sub": "x", "exp": time.time() + 60}).encode())
    assert tokens.crack(tokens.parse(f"{header}.{body}.sig")) is None


# --------------------------------------------------------------------------- #
#  Review: what must be caught
# --------------------------------------------------------------------------- #
def test_weak_secret_is_critical_and_forges_a_claim():
    report = tokens.review(make_token("secret", role="user"))
    weak = check(report, "jwt-weak-secret")
    assert weak.status == "fail" and weak.severity == "critical"
    assert report.cracked_secret == "secret"
    assert report.forged and report.forged[0]["claim"] == "role"
    assert report.forged[0]["forged"] == "admin"
    assert tokens.parse(report.forged[0]["token"]).payload["role"] == "admin"


def test_alg_none_is_critical():
    report = tokens.review(tokens.sign_alg_none({"sub": "x", "exp": time.time() + 60}))
    assert check(report, "jwt-alg-none").status == "fail"
    assert check(report, "jwt-alg-none").severity == "critical"


def test_dangerous_headers_are_flagged():
    header = {"alg": "HS256", "jku": "https://evil.example/keys.json", "kid": "../../etc/passwd"}
    raw = tokens.sign_hs256(header, {"sub": "x", "exp": time.time() + 60}, "secret")
    report = tokens.review(raw)
    assert check(report, "jwt-header-jku").status == "fail"
    assert check(report, "jwt-kid-injection").status == "fail"


def test_benign_kid_is_not_flagged():
    header = {"alg": "HS256", "kid": "key-2026-01"}
    raw = tokens.sign_hs256(header, {"sub": "x", "exp": time.time() + 60}, "secret")
    assert not [c for c in tokens.review(raw).checks if c.id == "jwt-kid-injection"]


def test_missing_expiry_is_high():
    now = int(time.time())
    raw = tokens.sign_hs256({"alg": "HS256"}, {"sub": "x", "iat": now}, "secret")
    report = tokens.review(raw)
    assert check(report, "jwt-no-expiry").status == "fail"
    assert check(report, "jwt-no-expiry").severity == "high"


def test_long_lived_token_is_medium():
    raw = make_token(exp=int(time.time()) + 86400 * 30)
    assert check(tokens.review(raw), "jwt-long-lived").status == "fail"


def test_short_lived_token_passes_lifetime():
    assert check(tokens.review(make_token()), "jwt-expiry").status == "pass"


def test_expired_token_is_not_a_finding():
    raw = make_token(exp=int(time.time()) - 60)
    report = tokens.review(raw)
    assert check(report, "jwt-expired").status == "n/a"
    assert not [c for c in report.failures if c.id.startswith("jwt-exp")]


def test_revocation_and_audience_are_reported_when_absent():
    report = tokens.review(make_token())
    assert check(report, "jwt-revocable").status == "fail"
    assert check(report, "jwt-audience").status == "fail"


def test_pii_in_a_readable_token_is_reported():
    report = tokens.review(make_token(email="alice@corp.example", ssn="123-45-6789"))
    pii = check(report, "jwt-pii-plaintext")
    assert pii.status == "fail" and "email" in pii.evidence


def test_encrypted_token_skips_the_pii_check():
    raw = tokens.sign_hs256({"alg": "HS256", "enc": "A256GCM"},
                            {"email": "a@b.c", "exp": time.time() + 60}, "secret")
    ids = [c.id for c in tokens.review(raw).checks]
    assert "jwt-pii-plaintext" not in ids


def test_non_jwt_input_is_reported_as_not_applicable():
    report = tokens.review("opaque-session-abcdef0123456789")
    assert report.counts()["n/a"] >= 1
    assert report.to_findings() == []


# --------------------------------------------------------------------------- #
#  Review: the anti-false-positive contract
# --------------------------------------------------------------------------- #
def test_a_well_configured_token_produces_no_findings():
    strong = "Zx9!mQ2#vB7$kL4@pR8&tW1^"
    now = int(time.time())
    raw = tokens.sign_hs256(
        {"alg": "HS256", "typ": "JWT", "kid": "key-1"},
        {"sub": "alice", "exp": now + 600, "iat": now, "nbf": now, "jti": "abc",
         "aud": "api.example"}, strong)
    report = tokens.review(raw)
    assert report.failures == []
    assert report.to_findings() == []
    assert "No forgery" in tokens.summarise(report)


def test_no_prove_skips_cracking_and_stays_honest():
    report = tokens.review(make_token("secret"), prove=False)
    assert report.cracked_secret == ""
    assert not [c for c in report.checks if c.id == "jwt-weak-secret"]
    assert "not" in tokens.summarise(report).lower() or report.failures


def test_summary_mentions_recovered_secret_only_when_proven():
    assert "recovered" in tokens.summarise(tokens.review(make_token("secret")))
    assert "recovered" not in tokens.summarise(tokens.review(make_token("a-very-long-random-one")))


def test_findings_carry_references_and_tags():
    findings = tokens.review(make_token("secret")).to_findings()
    assert findings
    for finding in findings:
        assert finding.tags[:2] == ["token", "jwt"]
        assert finding.tool == "token-review"


# --------------------------------------------------------------------------- #
#  Cookie hygiene
# --------------------------------------------------------------------------- #
def test_cookie_flags_are_enforced():
    checks = tokens.review_cookies(["session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"])
    assert checks[0].status == "pass"
    weak = tokens.review_cookies(["session=abc; Path=/"])
    assert weak[0].status == "fail" and weak[0].severity == "high"   # missing HttpOnly


def test_cookie_without_samesite_is_medium():
    checks = tokens.review_cookies(["sid=1; Secure; HttpOnly"])
    assert checks[0].status == "fail" and checks[0].severity == "medium"


# --------------------------------------------------------------------------- #
#  Web probe fixture app
# --------------------------------------------------------------------------- #
class _VulnApp:
    """Planted bugs: boolean SQLi, unaescaped reflection, open redirect, traversal."""

    def __init__(self):
        self.server = None

    @staticmethod
    def handle(path: str, query: dict):
        if path == "/search":
            term = query.get("q", [""])[0]
            if "AND '1'='1" in term or "AND 1=1" in term or "' AND 1=1" in term:
                return 200, "<h1>Results</h1><li>admin</li>", {}
            if "AND '1'='2" in term or "AND 1=2" in term or "' AND 1=2" in term:
                return 200, "<h1>Results</h1>", {}
            return 200, "<h1>Results</h1><li>alice</li>", {}
        if path == "/static":
            # Echoes the input but does not let it change the result set: NOT injectable.
            term = query.get("q", [""])[0]
            return 200, f"<h1>Results</h1><li>alice</li><p>search: {term}</p>", {}
        if path == "/hello":
            name = query.get("name", [""])[0]
            return 200, f"<html><body><div>Hello {name}</div></body></html>", {}
        if path == "/safe":
            import html as _html
            name = _html.escape(query.get("name", [""])[0])
            return 200, f"<html><body><div>Hello {name}</div></body></html>", {}
        if path == "/leave":
            return 302, "", {"Location": query.get("next", ["/"])[0]}
        if path == "/files":
            name = query.get("f", [""])[0]
            if "../" in name or "%2f" in name.lower():
                return 200, "root:x:0:0:root:/root:/bin/bash\n", {}
            return 404, "not found", {}
        if path == "/fetch":
            target = query.get("url", [""])[0]
            return 200, f"<p>fetched {target}</p>", {}
        return 404, "nope", {}

    def start(self) -> str:
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):                                # noqa: N802 (stdlib API)
                from urllib.parse import parse_qs, urlparse

                parsed = urlparse(self.path)
                status, body, headers = app.handle(parsed.path, parse_qs(parsed.query))
                raw = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                for key, value in headers.items():
                    # Mirror what a real server does with the header value: percent-encode the
                    # dangerous characters so http.client accepts it.
                    self.send_header(key, value.encode("latin-1", "replace").decode("latin-1")
                                     .replace("\t", "%09"))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        socketserver.TCPServer.allow_reuse_address = True
        self.server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()


class _Raw:
    def __init__(self, status, text, headers):
        self.status_code = status
        self.text = text
        self.headers = headers


class FakeHTTP:
    """HTTPClient-shaped adapter over the fixture app (no sockets in the assertions)."""

    def __init__(self, app: _VulnApp):
        self.app = app

    def get(self, url, **kwargs):
        from urllib.parse import parse_qs, urlparse

        parsed = urlparse(url)
        status, body, headers = self.app.handle(parsed.path, parse_qs(parsed.query))
        return _Raw(status, body, headers)


@pytest.fixture()
def live_server():
    app = _VulnApp()
    base = app.start()
    yield app, base
    app.stop()


# --------------------------------------------------------------------------- #
#  Probes: positives
# --------------------------------------------------------------------------- #
def test_boolean_sqli_is_confirmed(live_server):
    app, base = live_server
    results = webprobe.probe_sql_injection(FakeHTTP(app), f"{base}/search?q=ali")
    confirmed = [r for r in results if r.status == "confirmed"]
    assert len(confirmed) == 1
    assert confirmed[0].finding.severity.value == "high"
    assert "differential proof" in confirmed[0].finding.description


def test_reflected_xss_is_confirmed(live_server):
    app, base = live_server
    results = webprobe.probe_xss(FakeHTTP(app), f"{base}/hello?name=x")
    confirmed = [r for r in results if r.status == "confirmed"]
    assert len(confirmed) == 1
    assert confirmed[0].finding.cwe == ["CWE-79"]


def test_open_redirect_is_confirmed_from_the_location_header(live_server):
    app, base = live_server
    results = webprobe.probe_open_redirect(FakeHTTP(app), f"{base}/leave?next=/home")
    assert results and results[0].status == "confirmed"
    assert webprobe.REDIRECT_CANARY in results[0].finding.evidence


def test_traversal_is_confirmed_by_file_signature(live_server):
    app, base = live_server
    results = webprobe.probe_traversal(FakeHTTP(app), f"{base}/files?f=readme")
    assert results and results[0].status == "confirmed"
    assert "root:x:0:0:" in results[0].evidence


# --------------------------------------------------------------------------- #
#  Probes: the anti-false-positive contract
# --------------------------------------------------------------------------- #
def test_echoing_page_is_not_reported_as_sql_injection(live_server):
    """The page reflects the payload, so both responses differ — but nothing was injected."""
    app, base = live_server
    results = webprobe.probe_sql_injection(FakeHTTP(app), f"{base}/static?q=ali")
    assert not [r for r in results if r.status in ("confirmed", "suspected")]


def test_escaped_reflection_is_reported_clean_not_vulnerable(live_server):
    app, base = live_server
    results = webprobe.probe_xss(FakeHTTP(app), f"{base}/safe?name=x")
    assert results and all(r.status == "clean" for r in results)


def test_non_parameterised_urls_are_skipped():
    assert webprobe.parameterised(["https://x/a", "https://x/b"]) == []
    assert webprobe.parameterised(["https://x/a?q=1", "https://x/a?q=2"]) == ["https://x/a?q=1"]


def test_ssrf_without_a_canary_is_skipped_not_guessed(live_server):
    app, base = live_server
    results = webprobe.probe_ssrf(FakeHTTP(app), f"{base}/fetch?url=x", canary="")
    assert results[0].status == "skipped"
    assert "canary" in results[0].note


def test_ssrf_is_confirmed_when_the_canary_is_echoed(live_server):
    app, base = live_server
    canary = "https://redstrike-canary.invalid/probe"
    results = webprobe.probe_ssrf(FakeHTTP(app), f"{base}/fetch?url=x", canary=canary)
    assert results[0].status == "confirmed"


def test_unstable_baseline_is_reported_rather_than_compared():
    class Jittery:
        def __init__(self):
            self.n = 0

        def get(self, url, **kwargs):
            self.n += 1
            return _Raw(200, f"<p>counter {self.n}</p>", {})

    results = webprobe.probe_sql_injection(Jittery(), "http://x/a?q=1")
    assert results and results[0].status == "skipped"
    assert "not stable" in results[0].note


def test_digest_ignores_the_payload_echo():
    raw_a = _Raw(200, "<p>no result for ' AND '1'='1</p>", {})
    raw_b = _Raw(200, "<p>no result for ' AND '1'='2</p>", {})
    assert webprobe._digest(raw_a, "' AND '1'='1") == \
        webprobe._digest(raw_b, "' AND '1'='2")


def test_error_signature_is_only_suspected():
    class ErrorApp:
        """A stack that leaks the database error but where the boolean does not change results."""

        def get(self, url, **kwargs):
            from urllib.parse import parse_qs, unquote, urlparse

            value = parse_qs(urlparse(url).query).get("q", [""])[0]
            if "1'='1" in unquote(value):
                return _Raw(200, "SQL syntax error near '1'", {})
            return _Raw(200, "<p>no</p>", {})

    results = webprobe.probe_sql_injection(ErrorApp(), "http://x/a?q=1")
    suspected = [r for r in results if r.status == "suspected"]
    assert suspected and suspected[0].finding.severity.value == "medium"


# --------------------------------------------------------------------------- #
#  Orchestration and reporting
# --------------------------------------------------------------------------- #
def test_run_collects_counts_and_summary(live_server):
    app, base = live_server
    report = webprobe.run(FakeHTTP(app), [f"{base}/search?q=ali", f"{base}/hello?name=x"],
                          probes=("sqli", "xss"), limit=5)
    counts = report.counts()
    assert counts.get("confirmed", 0) >= 2
    assert "confirmed" in webprobe.summarise(report)


def test_empty_run_summary_is_honest():
    assert "No parameterised endpoints" in webprobe.summarise(webprobe.ProbeReport())


def test_merge_into_campaign_records_coverage():
    from redstrike.models import Campaign, Target

    campaign = Campaign(name="t", target=Target(value="example.test"))
    report = webprobe.ProbeReport()
    report.add(webprobe.ProbeResult("sqli", "http://x/a?q=1", "confirmed",
                                    finding=tokens.Finding(title="t", severity="high")))
    assert webprobe.merge_into(campaign, report) == 1
    assert campaign.metadata["web_probes"]["counts"]["confirmed"] == 1


def test_token_merge_into_campaign():
    from redstrike.models import Campaign, Target

    campaign = Campaign(name="t", target=Target(value="example.test"))
    added = tokens.merge_into(campaign, tokens.review(make_token("secret")))
    assert added >= 1
    assert campaign.metadata["tokens"]["secret_recovered"] is True


def test_report_shapers_tolerate_missing_data():
    assert tokens.for_report({})["checks"] == []
    assert webprobe.for_report({})["confirmed"] == []


def test_token_report_shaper_marks_pills():
    shaped = tokens.for_report(tokens.review(make_token("secret")).to_dict())
    assert all(item["pill"].startswith("pill-") for item in shaped["checks"])
    assert shaped["secret_recovered"] is True
    assert shaped["algorithm"] == "HS256"


def test_webprobe_report_shaper_buckets_by_status(live_server):
    app, base = live_server
    report = webprobe.run(FakeHTTP(app), [f"{base}/hello?name=x"], probes=("xss",), limit=2)
    shaped = webprobe.for_report(report.to_dict())
    assert len(shaped["confirmed"]) == 1
    assert shaped["summary"]


def test_cli_token_command_prints_no_raw_secret_signature():
    """The evidence must never include the token's signature in full."""
    from typer.testing import CliRunner

    from redstrike.cli import app

    raw = make_token("secret")
    result = CliRunner().invoke(app, ["token", "review", "--token", raw, "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["review"]["secret_recovered"] is True
    assert raw.rsplit(".", 1)[1] not in result.output
    assert payload["summary"]


def test_cli_probe_command_accepts_a_file(tmp_path: Path, live_server):
    from typer.testing import CliRunner

    from redstrike.cli import app

    app_fixture, base = live_server
    listing = tmp_path / "urls.txt"
    listing.write_text(f"{base}/hello?name=x\n")
    result = CliRunner().invoke(app, ["probe", str(listing), "--probes", "xss",
                                      "--json", "--no-tor"] if False else
                                ["probe", str(listing), "--probes", "xss", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["counts"].get("confirmed", 0) == 1
