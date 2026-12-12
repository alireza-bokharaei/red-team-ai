"""Tests for wave 5: authorisation matrix, business logic, and federation review.

The authorisation tests matter more than most: the whole value of the matrix is that it does
*not* cry wolf, so the tests plant a known bug and assert that exactly one finding appears —
and, just as importantly, that a correctly written application produces none.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path

import pytest

from redstrike import authz
from redstrike import logic
from redstrike.intel import federation


# --------------------------------------------------------------------------- #
#  A tiny HTTP fixture application
# --------------------------------------------------------------------------- #
class _App:
    """Configurable target so one test file can model several real applications.

    ``bug_ownership``   — /api/invoices/<id> ignores who is asking (IDOR)
    ``bug_role``        — /admin/users accepts any signed-in user
    ``require_auth``    — /api/invoices rejects unauthenticated requests
    ``object_data``     — whether invoice bodies differ per record
    """

    def __init__(self, bug_ownership: bool = True, bug_role: bool = True,
                 require_auth: bool = True, object_data: bool = True):
        self.bug_ownership = bug_ownership
        self.bug_role = bug_role
        self.require_auth = require_auth
        self.object_data = object_data
        self.records = {1001: "alice", 1002: "bob", 1003: "carol"}
        self.server = None
        self.thread = None

    # -- request handling ------------------------------------------------ #
    def handle(self, path: str, who: str) -> tuple[int, str]:
        if path.startswith("/api/invoices/"):
            if self.require_auth and not who:
                return 401, '{"error":"unauthenticated"}'
            try:
                ident = int(path.rsplit("/", 1)[-1])
            except ValueError:
                return 404, '{"error":"not found"}'
            owner = self.records.get(ident)
            if owner is None:
                return 404, '{"error":"not found"}'
            if not self.bug_ownership and owner != who:
                return 403, '{"error":"forbidden","message":"access denied"}'
            if self.object_data:
                return 200, json.dumps({"invoice": ident, "owner": owner,
                                        "total": 1000 + ident})
            return 200, json.dumps({"invoice": "record"})
        if path == "/admin/users":
            if not who:
                return 401, '{"error":"unauthenticated"}'
            if not self.bug_role and who != "root":
                return 403, '{"error":"forbidden"}'
            return 200, '[{"user":"alice","role":"user"},{"user":"bob","role":"user"}]'
        if path == "/api/public":
            return 200, '{"status":"ok"}'
        if path == "/api/me":
            if not who:
                return 401, '{"error":"unauthenticated"}'
            return 200, json.dumps({"user": who, "role": "admin" if who == "root" else "user"})
        return 404, '{"error":"not found"}'

    def start(self) -> str:
        app = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):                                  # noqa: N802 (stdlib API)
                status, body = app.handle(self.path, self.headers.get("X-User", ""))
                payload = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):                      # silence the test log
                pass

        socketserver.TCPServer.allow_reuse_address = True
        self.server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()


class _Raw:
    """Stand-in for the HTTPClient response object."""

    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text
        self.headers: dict = {}


class FakeHTTP:
    """An HTTPClient-shaped object backed by an in-process app (no sockets needed)."""

    def __init__(self, app: _App):
        self.app = app
        self.calls: list = []

    def request(self, method, url, headers=None, timeout=None):
        path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        who = (headers or {}).get("X-User", "")
        self.calls.append((method, path, who))
        status, body = self.app.handle(path.split("?")[0], who)
        return _Raw(status, body)


@pytest.fixture()
def server():
    app = _App()
    base = app.start()
    yield app, base
    app.stop()


def _identities(objects: bool = True):
    return [authz.Identity.anonymous_user(),
            authz.Identity("alice", "user", headers={"X-User": "alice"},
                           own_object="1001" if objects else ""),
            authz.Identity("bob", "user", headers={"X-User": "bob"},
                           own_object="1002" if objects else ""),
            authz.Identity("root", "admin", headers={"X-User": "root"})]


# --------------------------------------------------------------------------- #
#  Identity and endpoint specification
# --------------------------------------------------------------------------- #
def test_anonymous_identity_is_detected():
    assert authz.Identity.anonymous_user().anonymous is True
    assert authz.Identity("a", "user", headers={"X": "1"}).anonymous is False
    # A named identity that happens to have the anonymous role but carries no credentials.
    assert authz.Identity("ghost", "anonymous").anonymous is True


def test_identity_never_serialises_credentials():
    ident = authz.Identity("alice", "user", headers={"Authorization": "Bearer SECRET"},
                           cookies={"session": "SECRET"}, own_object="1001")
    blob = json.dumps(ident.to_dict())
    assert "SECRET" not in blob
    assert ident.to_dict()["name"] == "alice"


def test_role_rank_orders_privilege():
    assert authz._role_rank("anonymous") < authz._role_rank("user")
    assert authz._role_rank("user") < authz._role_rank("admin")
    assert authz._role_rank("unknown-role") == 1          # treated as a plain user


def test_endpoint_spec_accepts_strings_mappings_and_objects():
    assert authz.EndpointSpec.from_any("https://x/y").path == "https://x/y"
    spec = authz.EndpointSpec.from_any({"path": "https://x/admin", "min_role": "admin"})
    assert spec.min_role == "admin" and spec.privileged is True
    same = authz.EndpointSpec(path="https://x/a")
    assert authz.EndpointSpec.from_any(same) is same


def test_privileged_hint_does_not_imply_policy():
    spec = authz.EndpointSpec(path="https://x/admin/users")
    assert spec.privileged is True and spec.min_role is None


# --------------------------------------------------------------------------- #
#  Response fingerprinting
# --------------------------------------------------------------------------- #
def test_deny_detection_covers_soft_403_pages():
    body = "<html><h1>Access denied</h1></html>"
    assert authz.Response(status=403, body="x").denied is True
    assert authz.Response(status=200, body=body).denied is True
    assert authz.Response(status=200, body='{"status":"ok"}').denied is False


def test_digest_is_content_exact_and_order_sensitive():
    first = authz.Response(status=200, body='{"a":1,"b":2}')
    same = authz.Response(status=200, body='{"a":1,"b":2}')
    other = authz.Response(status=200, body='{"b":2,"a":1}')
    assert first.digest == same.digest
    assert first.digest != other.digest


def test_substantial_rejects_empty_and_tiny_bodies():
    assert authz.Response(status=200, body="").substantial is False
    assert authz.Response(status=200, body="ok").substantial is False
    assert authz.Response(status=401, body="x" * 500).substantial is False
    assert authz.Response(status=200, body='{"a":' + "1" * 100 + "}").substantial is True


def test_object_reference_detection():
    assert authz.looks_like_object_reference("https://x/api/invoices/1001") is True
    assert authz.looks_like_object_reference(
        "https://x/api/doc?id=3f2504e0-4f89-11d3-9a0c-0305e82c3301") is True
    assert authz.looks_like_object_reference("https://x/api/public") is False
    assert authz.looks_like_object_reference("https://x/v2/health") is False


def test_substitute_object_rewrites_the_identifier_only():
    assert authz.substitute_object("https://x/api/invoices/1001", "1002") == \
        "https://x/api/invoices/1002"
    assert authz.substitute_object("https://x/api/public", "1002") is None


# --------------------------------------------------------------------------- #
#  A leaking application: exactly the planted bugs, nothing else
# --------------------------------------------------------------------------- #
def test_planted_bugs_are_found_and_nothing_else(server):
    _, base = server
    matrix = authz.run(FakeHTTP(server[0]), [
        authz.EndpointSpec(f"{base}/api/public"),
        authz.EndpointSpec(f"{base}/api/invoices/1001"),
        authz.EndpointSpec(f"{base}/api/invoices/1002"),
        authz.EndpointSpec(f"{base}/api/me"),
        authz.EndpointSpec(f"{base}/admin/users", min_role="admin"),
    ], _identities())

    kinds = sorted((d.kind, d.endpoint.rsplit("/", 1)[-1]) for d in matrix.divergences)
    assert kinds == [("horizontal", "1001"), ("horizontal", "1002"), ("vertical", "users")]
    assert matrix.divergences[-1].severity == "high"
    # The public endpoint and the per-user profile must never be reported.
    assert not [d for d in matrix.divergences if "public" in d.endpoint or "/me" in d.endpoint]


def test_matrix_summary_is_honest_about_counts(server):
    _, base = server
    matrix = authz.run(FakeHTTP(server[0]), [authz.EndpointSpec(f"{base}/api/invoices/1001")],
                       _identities())
    summary = authz.summarise(matrix)
    assert summary["total"] == len(matrix.divergences) == 1
    assert summary["endpoints_checked"] == 1
    assert "1 authorisation problem" in summary["headline"]


def test_divergence_evidence_names_the_identity_pair(server):
    _, base = server
    matrix = authz.run(FakeHTTP(server[0]), [authz.EndpointSpec(f"{base}/api/invoices/1001")],
                       _identities())
    divergence = matrix.divergences[0]
    assert divergence.privileged.identity == "bob"
    assert divergence.bystander.identity in ("alice",)
    assert "content digest" in divergence.evidence
    assert "bob" in divergence.evidence and "alice" in divergence.evidence


# --------------------------------------------------------------------------- #
#  A correct application must be silent — the anti-false-positive contract
# --------------------------------------------------------------------------- #
def test_correct_application_produces_zero_findings():
    app = _App(bug_ownership=False, bug_role=False)
    fake = FakeHTTP(app)
    matrix = authz.run(fake, [
        authz.EndpointSpec("http://x/api/public"),
        authz.EndpointSpec("http://x/api/invoices/1001"),
        authz.EndpointSpec("http://x/api/invoices/1002"),
        authz.EndpointSpec("http://x/api/me"),
        authz.EndpointSpec("http://x/admin/users", min_role="admin"),
    ], _identities())
    assert matrix.divergences == []
    assert matrix.to_findings() == []
    assert "no authorisation divergence" in authz.summarise(matrix)["headline"]


def test_shared_response_shape_is_not_a_finding():
    """Every record returns the same keys; only the content differs. Shape is not evidence."""
    app = _App(bug_ownership=False, bug_role=False)
    matrix = authz.run(FakeHTTP(app), [
        authz.EndpointSpec("http://x/api/invoices/1001"),
        authz.EndpointSpec("http://x/api/invoices/1002"),
    ], _identities())
    assert matrix.divergences == []


def test_endpoint_serving_identical_data_for_all_objects_is_not_idor():
    """A public page with a numeric path segment must not be reported as object access."""
    app = _App(bug_ownership=False, bug_role=False, require_auth=False, object_data=False)
    matrix = authz.run(FakeHTTP(app),
                       [authz.EndpointSpec("http://x/api/invoices/1001")], _identities())
    assert matrix.divergences == []


def test_vertical_is_capped_at_medium_without_a_declared_policy():
    """An admin path guessed from its name is a review note; a stated policy is a finding."""
    app = _App(bug_ownership=False, bug_role=True)          # /admin/users open to users
    inferred = authz.run(FakeHTTP(app), [authz.EndpointSpec("http://x/admin/users")],
                         _identities())
    assert inferred.divergences and inferred.divergences[0].severity == "medium"
    assert "looks privileged" in inferred.divergences[0].detail
    declared = authz.run(FakeHTTP(app), [
        authz.EndpointSpec("http://x/admin/users", min_role="admin")], _identities())
    assert declared.divergences and declared.divergences[0].severity == "high"
    assert "declared policy" in declared.divergences[0].evidence


def test_anonymous_access_is_critical():
    app = _App(bug_ownership=True, bug_role=False, require_auth=False)
    matrix = authz.run(FakeHTTP(app), [authz.EndpointSpec("http://x/api/invoices/1001")],
                       _identities())
    assert matrix.divergences[0].kind == "anonymous-access"
    assert matrix.divergences[0].severity == "critical"


def test_without_object_ids_idor_is_reported_as_untested():
    matrix = authz.run(FakeHTTP(_App()), [authz.EndpointSpec("http://x/api/invoices/1001")],
                       _identities(objects=False))
    assert any("object id" in note for note in matrix.notes)
    assert all(d.kind != "horizontal" for d in matrix.divergences)


def test_write_methods_are_refused_without_opt_in():
    app = _App()
    fake = FakeHTTP(app)
    matrix = authz.run(fake, [authz.EndpointSpec("http://x/api/public")], _identities(),
                       methods=("GET", "POST"))
    assert all(probe.method == "GET" for probe in matrix.probes)
    assert any("write methods skipped" in note for note in matrix.notes)


def test_single_identity_is_reported_not_guessed():
    matrix = authz.run(FakeHTTP(_App()), [authz.EndpointSpec("http://x/api/public")],
                       [authz.Identity("alice", "user", headers={"X-User": "alice"})])
    assert any("unauthenticated access was not tested" in note for note in matrix.notes)


def test_findings_carry_remediation_and_tagging(server):
    _, base = server
    matrix = authz.run(FakeHTTP(server[0]), [authz.EndpointSpec(f"{base}/api/invoices/1001")],
                       _identities())
    finding = matrix.to_findings()[0]
    assert "authorization" in finding.tags and "horizontal" in finding.tags
    assert "owner" in finding.remediation
    assert finding.tool == "authz-matrix"


# --------------------------------------------------------------------------- #
#  Config and file input
# --------------------------------------------------------------------------- #
def test_identities_from_config_parses_cookie_and_header_strings():
    identities = authz.identities_from_config({"identities": [
        {"name": "alice", "role": "user", "cookie": "session=abc; theme=dark",
         "header": "X-Tenant: acme", "object": "1001"}]})
    alice = identities[1]
    assert identities[0].anonymous is True
    assert alice.cookies == {"session": "abc", "theme": "dark"}
    assert alice.headers == {"X-Tenant": "acme"}
    assert alice.own_object == "1001"


def test_load_endpoints_reads_policy_suffix(tmp_path: Path):
    path = tmp_path / "endpoints.txt"
    path.write_text("# comment\nhttps://x/api/public\n"
                    "https://x/admin/users   min_role=admin\n")
    specs = authz.load_endpoints(str(path))
    assert [s.path for s in specs] == ["https://x/api/public", "https://x/admin/users"]
    assert specs[1].min_role == "admin"


def test_report_shaping_pivots_the_grid(tmp_path: Path):
    payload = {
        "endpoints": ["https://x/a"],
        "identities": [{"name": "anon", "role": "anonymous"}, {"name": "alice", "role": "user"}],
        "grid": [
            {"endpoint": "https://x/a", "method": "GET", "identity": "anon",
             "status": 401, "denied": True, "error": ""},
            {"endpoint": "https://x/a", "method": "GET", "identity": "alice",
             "status": 200, "denied": False, "error": ""},
        ],
        "divergences": [{"kind": "horizontal", "severity": "high", "endpoint": "https://x/a",
                         "method": "GET", "title": "t", "detail": "d", "evidence": "e",
                         "privileged_identity": "bob", "bystander_identity": "alice"}],
        "notes": [],
    }
    shaped = authz.for_report(payload)
    assert shaped["checked"] == 1
    row = shaped["rows"][0]
    assert [c["css"] for c in row["cells"]] == ["cell-deny", "cell-ok"]
    assert shaped["divergences"][0]["identities"] == "bob vs alice"
    assert "2 identities" in authz.report_summary(payload)


# --------------------------------------------------------------------------- #
#  Business-logic playbooks
# --------------------------------------------------------------------------- #
def test_shipped_playbooks_are_valid_and_covered():
    books = logic.catalogue()
    assert len(books) >= 4
    for book in books:
        assert book.steps and book.findings
        # Every step must have a finding template, or a failure would lose its severity.
        assert {s.id for s in book.steps} == {f.step for f in book.findings}


def test_every_shipped_step_has_a_usable_prompt_and_expectation():
    for book in logic.catalogue():
        for step in book.steps:
            assert len(step.prompt) > 15, f"{book.id}/{step.id} prompt too thin"
            assert step.how and step.expect, f"{book.id}/{step.id} lacks procedure or expectation"


def test_failed_steps_become_findings_with_playbook_text():
    book = logic.resolve("ecommerce-pricing")[0]
    negative = book.step("negative-quantity")
    negative.verdict, negative.note = "fails", "total reversed to -42.00"
    run = logic.LogicRun(playbooks=[book])
    findings = run.findings()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity.value == "critical"
    assert "Negative quantity" in finding.title
    assert "negative-quantity" in finding.tags
    assert "-42.00" in finding.evidence
    assert finding.confidence == "high"


def test_passing_and_blocked_steps_do_not_become_findings():
    book = logic.resolve("account-recovery")[0]
    for step in book.steps:
        step.verdict = "pass"
    book.step("reset-host-header").verdict = "blocked"
    book.step("reset-host-header").note = "no mail relay in staging"
    run = logic.LogicRun(playbooks=[book])
    assert run.findings() == []
    coverage = run.coverage()
    assert coverage["blocked"][0]["reason"] == "no mail relay in staging"
    assert coverage["complete"] is True


def test_coverage_editorial_names_the_gap():
    book = logic.resolve("tenant-isolation")[0]
    for step in book.steps:
        step.verdict = "pass"
    book.steps[0].verdict = "fails"
    book.steps[1].verdict = "blocked"
    coverage = logic.LogicRun(playbooks=[book]).coverage()
    assert "failed" in coverage["editorial"] and "could not be exercised" in coverage["editorial"]


def test_unanswered_steps_mark_the_run_incomplete():
    run = logic.LogicRun(playbooks=[logic.resolve("financial-limits")[0]])
    coverage = run.coverage()
    assert coverage["complete"] is False
    assert len(list(logic.unanswered(run))) == 6


def test_unknown_verdict_falls_back_to_medium_severity(tmp_path: Path):
    """A failed step with no template must still report, downgraded — never silently dropped."""
    book = logic.LogicPlaybook(id="custom", title="Custom")
    book.steps.append(logic.Step(id="s1", prompt="try it"))
    book.steps[0].verdict = "fails"
    findings = logic.LogicRun(playbooks=[book]).findings()
    assert len(findings) == 1 and findings[0].severity.value == "medium"


def test_validate_rejects_a_finding_for_an_unknown_step(tmp_path: Path):
    path = tmp_path / "broken.yaml"
    path.write_text("""
- id: broken
  title: Broken
  steps:
    - id: s1
      prompt: do a thing
      how: do it
      expect: it works
  findings:
    - step: s2
      title: unreachable
      severity: high
""")
    with pytest.raises(ValueError):
        logic.load_playbook(path)


def test_saved_run_round_trips_with_templates():
    book = logic.resolve("ecommerce-pricing")[0]
    book.step("cart-race").verdict = "fails"
    run = logic.LogicRun(playbooks=[book], operator="tester", started="2026-01-01T00:00:00Z")
    restored = logic.LogicRun.from_dict(json.loads(json.dumps(run.to_dict())))
    finding = restored.findings()[0]
    assert finding.severity.value == "high"
    assert "Inventory" in finding.title
    assert restored.to_dict()["coverage"]["complete"] is False


def test_resolve_rejects_an_unknown_playbook():
    with pytest.raises(ValueError):
        logic.resolve("no-such-playbook")


def test_resolve_all_returns_every_playbook():
    assert len(logic.resolve("all")) == len(logic.catalogue())


# --------------------------------------------------------------------------- #
#  Federation review: SAML
# --------------------------------------------------------------------------- #
SAML_UNSIGNED_ASSERTION = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
 InResponseTo="_abc">
 <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <saml:Subject><saml:NameID>victim@corp.example</saml:NameID></saml:Subject>
  <saml:Conditions NotOnOrAfter="2030-01-01T00:00:00Z">
   <saml:AudienceRestriction><saml:Audience>urn:sp:app</saml:Audience></saml:AudienceRestriction>
  </saml:Conditions>
 </saml:Assertion>
 <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference>
  <ds:Transforms><ds:Transform
   Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms>
 </ds:Reference></ds:SignedInfo></ds:Signature>
</samlp:Response>"""


def _check(report, check_id):
    return next(c for c in report.checks if c.id == check_id)


def test_saml_response_signature_not_covering_assertion_is_critical():
    report = federation.review(federation.Artefacts(saml_response=SAML_UNSIGNED_ASSERTION))
    check = _check(report, "saml-assertion-unsigned")
    assert check.status == "fail" and check.severity == "critical"
    assert "NameID" in check.evidence


def test_saml_decoding_accepts_all_three_encodings():
    import base64
    import zlib

    plain = federation.decode_saml(SAML_UNSIGNED_ASSERTION)
    b64 = federation.decode_saml(base64.b64encode(
        SAML_UNSIGNED_ASSERTION.encode()).decode())
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = federation.decode_saml(base64.b64encode(
        compressor.compress(SAML_UNSIGNED_ASSERTION.encode()) + compressor.flush()).decode())
    assert plain == b64 == deflated
    assert "<samlp:Response" in plain


def test_saml_audience_and_recipient_pass_when_present():
    report = federation.review(federation.Artefacts(saml_response=SAML_UNSIGNED_ASSERTION))
    assert _check(report, "saml-audience").status == "pass"
    # No Recipient/Destination in the fixture: this must be reported, not assumed.
    assert _check(report, "saml-recipient").status == "fail"


def test_saml_replay_check_flags_an_assertion_without_expiry():
    no_expiry = SAML_UNSIGNED_ASSERTION.replace(
        ' NotOnOrAfter="2030-01-01T00:00:00Z"', "").replace(
        '\n InResponseTo="_abc"', "")
    report = federation.review(federation.Artefacts(saml_response=no_expiry))
    check = _check(report, "saml-replay")
    assert check.status == "fail"
    assert "NotOnOrAfter=(absent)" in check.evidence


def test_saml_allow_unsigned_downgrades_the_unsigned_check():
    body = SAML_UNSIGNED_ASSERTION.replace("<ds:Signature", "<!--").replace(
        "</samlp:Response>", "</samlp:Response>")
    unsigned = body.split("<!--")[0] + "</samlp:Response>"
    report = federation.review(federation.Artefacts(saml_response=unsigned),
                               allow_unsigned=True)
    check = next(c for c in report.checks if c.id == "saml-unsigned-response")
    assert check.status == "pass"


def test_absent_saml_artefact_is_not_a_pass():
    report = federation.review(federation.Artefacts(authorize_url="https://x/a?response_type=code"))
    assert _check(report, "saml-artefacts").status == "n/a"


# --------------------------------------------------------------------------- #
#  Federation review: OAuth / OIDC
# --------------------------------------------------------------------------- #
def _authz_url(**params) -> str:
    from urllib.parse import urlencode

    return "https://idp.example/authorize?" + urlencode(
        {"response_type": "code", "client_id": "app", **params})


def test_pkce_absent_for_public_client_fails():
    report = federation.review(federation.Artefacts(authorize_url=_authz_url(state="s1")))
    check = _check(report, "oauth-pkce")
    assert check.status == "fail" and check.severity == "high"


def test_pkce_s256_passes_and_plain_fails():
    ok = federation.review(federation.Artefacts(authorize_url=_authz_url(
        state="s", code_challenge="a" * 43, code_challenge_method="S256")))
    assert _check(ok, "oauth-pkce").status == "pass"
    plain = federation.review(federation.Artefacts(authorize_url=_authz_url(
        state="s", code_challenge="a" * 43, code_challenge_method="plain")))
    assert _check(plain, "oauth-pkce").status == "fail"
    assert _check(plain, "oauth-pkce").severity == "medium"


def test_state_missing_is_reported_and_present_is_only_verifiable():
    missing = federation.review(federation.Artefacts(authorize_url=_authz_url()))
    assert _check(missing, "oauth-state").status == "fail"
    present = federation.review(federation.Artefacts(authorize_url=_authz_url(state="abc123")))
    assert _check(present, "oauth-state").status == "unknown"


def test_wildcard_redirect_uri_is_high():
    report = federation.review(federation.Artefacts(
        authorize_url=_authz_url(state="s", redirect_uri="https://app.example/*")))
    check = _check(report, "oauth-redirect-uri")
    assert check.status == "fail" and "wildcard" in check.evidence


def test_userinfo_in_redirect_uri_is_caught():
    report = federation.review(federation.Artefacts(
        authorize_url=_authz_url(state="s", redirect_uri="https://app.example@evil.example/cb")))
    assert _check(report, "oauth-redirect-uri").status == "fail"


def test_implicit_flow_is_flagged():
    report = federation.review(federation.Artefacts(
        authorize_url="https://idp.example/authorize?response_type=token&client_id=app"))
    assert _check(report, "oauth-implicit").status == "fail"


def test_oidc_nonce_enforced_when_scope_has_openid():
    without = federation.review(federation.Artefacts(
        authorize_url=_authz_url(state="s", scope="openid profile")))
    assert _check(without, "oidc-nonce").status == "fail"
    with_nonce = federation.review(federation.Artefacts(
        authorize_url=_authz_url(state="s", scope="openid profile", nonce="n1")))
    assert _check(with_nonce, "oidc-nonce").status == "unknown"


def test_client_secret_and_disabled_pkce_in_registration():
    report = federation.review(federation.Artefacts(client_registration=json.dumps({
        "client_id": "app", "client_secret": "hunter2", "pkce": False,
        "grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"]})))
    assert _check(report, "sso-secret-in-artefact").status == "fail"
    assert _check(report, "sso-pkce-disabled").status == "fail"
    assert _check(report, "sso-device-grant").status == "fail"


def test_metadata_without_signed_assertion_requirement_fails():
    metadata = ('<EntityDescriptor entityID="https://idp.example/metadata" '
                'WantAssertionsSigned="false"><X509Certificate>' + "A" * 64 +
                '</X509Certificate></EntityDescriptor>')
    report = federation.review(federation.Artefacts(saml_metadata=metadata))
    assert _check(report, "sso-want-signed").status == "fail"
    # Certificates present: the check must stay "verify", never "pass".
    assert _check(report, "sso-cert-pinning").status == "unknown"


def test_domains_are_enumerated_but_not_judged():
    metadata = '<EntityDescriptor entityID="https://idp.acme.example/md"></EntityDescriptor>'
    report = federation.review(federation.Artefacts(saml_metadata=metadata))
    check = _check(report, "sso-domain-proof")
    assert check.status == "unknown" and "idp.acme.example" in check.evidence


def test_empty_artefacts_produce_no_findings():
    report = federation.review(federation.Artefacts())
    assert report.to_findings() == []
    assert "not reviewed" in federation.summarise(report)


def test_review_counts_and_summary_agree():
    report = federation.review(federation.Artefacts(
        authorize_url=_authz_url(scope="openid"), client_registration='{"pkce": false}'))
    counts = report.counts()
    assert counts["fail"] == len(report.failures)
    assert counts["unknown"] == len(report.unknowns)
    text = federation.summarise(report)
    assert f"{counts['fail']} federation defect" in text
    assert "further controls" in text


def test_federation_findings_carry_references_and_tags():
    report = federation.review(federation.Artefacts(
        authorize_url=_authz_url(scope="openid")))
    findings = report.to_findings()
    assert findings
    for finding in findings:
        assert finding.references and finding.tags.count("sso")
        assert finding.tool == "federation-review"
        assert finding.confidence == "high"


# --------------------------------------------------------------------------- #
#  Report integration
# --------------------------------------------------------------------------- #
def test_merge_into_campaign_adds_findings_and_metadata():
    from redstrike.models import Campaign, Target

    campaign = Campaign(name="t", target=Target(value="example.test"))
    book = logic.resolve("ecommerce-pricing")[0]
    for step in book.steps:
        step.verdict = "pass"
    book.steps[0].verdict = "fails"
    added = logic.merge_into(campaign, logic.LogicRun(playbooks=[book]))
    assert added == 1
    assert campaign.metadata["logic"]["coverage"]["complete"] is True

    report = federation.review(federation.Artefacts(
        authorize_url="https://idp.example/authorize?response_type=code&client_id=a"))
    assert federation.merge_into(campaign, report) >= 3
    assert "federation" in campaign.metadata


def test_report_shapers_tolerate_odd_payloads():
    assert authz.for_report({})["rows"] == []
    assert federation.for_report({})["checks"] == []
    assert logic.for_report({"playbooks": []})["playbooks"] == []


def test_federation_report_shaper_groups_by_protocol():
    report = federation.review(federation.Artefacts(
        authorize_url=_authz_url(scope="openid", state="s")))
    shaped = federation.for_report(report.to_dict())
    names = {group["protocol"] for group in shaped["groups"]}
    assert "OAuth 2.0" in names
    assert all(check["pill"].startswith("pill-") for check in shaped["checks"])


def test_replay_check_reads_subject_confirmation_expiry():
    """NotOnOrAfter on SubjectConfirmationData is the normal location; it must count."""
    saml = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_x1">
 <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <saml:Subject><saml:NameID>a@corp.example</saml:NameID>
   <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
    <saml:SubjectConfirmationData NotOnOrAfter="2030-01-01T00:00:00Z"
      Recipient="https://sp.example/acs"/></saml:SubjectConfirmation>
  </saml:Subject>
  <saml:Conditions><saml:AudienceRestriction><saml:Audience>urn:sp</saml:Audience>
   </saml:AudienceRestriction></saml:Conditions>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Signature>
 </saml:Assertion></samlp:Response>"""
    report = federation.review(federation.Artefacts(saml_response=saml))
    assert _check(report, "saml-replay").status == "pass"
    assert _check(report, "saml-recipient").status == "pass"
    assert _check(report, "saml-signature").status == "pass"


def test_markdown_template_renders_tables_on_separate_lines():
    """Regression: trim_blocks once glued every Markdown table row into a single line."""
    from redstrike.config import Config
    from redstrike.models import Campaign, Target
    from redstrike.report import ReportGenerator

    campaign = Campaign(name="t", target=Target(value="example.test"))
    campaign.metadata["authz"] = {
        "endpoints": ["https://x/a"],
        "identities": [{"name": "anon", "role": "anonymous"}],
        "grid": [{"endpoint": "https://x/a", "method": "GET", "identity": "anon",
                  "status": 401, "denied": True, "error": ""}],
        "divergences": [], "notes": [],
    }
    text = ReportGenerator(Config.load(Path("/nonexistent.yaml"))).render_markdown(campaign)
    assert "| endpoint | anon |" in text
    rows = [line for line in text.splitlines() if line.startswith("| `GET")]
    assert rows and "|" in rows[0]
    # A rendered table must never collapse two rows into one line.
    assert all(line.count("`GET") == 1 for line in rows)
