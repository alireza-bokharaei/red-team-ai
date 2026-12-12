#!/usr/bin/env python3
"""Generate a demo report from synthetic data — no network, no target touched.

    python examples/demo_report.py

Writes examples/demo-report.{html,md,json,csv} so you can see exactly what a
client deliverable looks like before running a real engagement.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hornet.config import Config  # noqa: E402
from hornet.models import (  # noqa: E402
    Campaign, Finding, Phase, Port, Target,
)
from hornet.report import ReportGenerator  # noqa: E402

HERE = Path(__file__).parent


def build_campaign() -> Campaign:
    campaign = Campaign(
        name="acme-corp-external",
        target=Target(value="acme-corp.example", kind="domain"),
        profile="full",
        operator="operator",
        authorization_ref="PO-2026-0142 / Acme Corp, signed 2026-01-08",
    )
    campaign.target.resolved = ["203.0.113.10", "203.0.113.24"]

    edge = campaign.host("203.0.113.10")
    edge.hostname = "www.acme-corp.example"
    edge.technologies = ["nginx", "react", "cloudflare", "php"]
    edge.add_port(Port(port=443, service="https", product="nginx", version="1.24.0"))
    edge.add_port(Port(port=80, service="http", product="nginx", version="1.24.0"))
    edge.add_port(Port(port=22, service="ssh", product="OpenSSH", version="8.2p1"))

    cache = campaign.host("203.0.113.24")
    cache.hostname = "cache.acme-corp.example"
    cache.technologies = ["redis"]
    cache.add_port(Port(port=6379, service="redis", product="Redis", version="6.2.6"))

    campaign.add_finding(
        Finding(
            title="Unauthenticated Redis exposed to the internet",
            severity="critical", phase=Phase.SCANNING,
            asset="203.0.113.24:6379",
            description="Redis accepts commands without authentication on a public interface. "
                        "`PING` returned `PONG` and `CONFIG GET dir` was readable.",
            impact="Full read/write access to the cache, credential and session theft, and "
                   "remote code execution via module loading or cron injection.",
            remediation="Bind Redis to 127.0.0.1 or a private interface, set a strong "
                        "`requirepass`, disable `CONFIG`/`MODULE`, and block 6379 at the edge.",
            evidence="redis-cli -h 203.0.113.24 ping\nPONG\n\n"
                     "redis-cli -h 203.0.113.24 config get dir\n1) \"dir\"\n2) \"/var/lib/redis\"",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            confidence="confirmed", tool="scan", cwe=["CWE-306"],
            tags=["exposure", "network", "credentials"],
            references=["https://redis.io/docs/management/security/"],
        )
    )
    campaign.add_finding(
        Finding(
            title="SQL injection in product category filter",
            severity="high", phase=Phase.EXPLOITATION,
            asset="https://www.acme-corp.example/shop?cat=12",
            description="Appending a single quote to `cat` produced a MySQL syntax error; a "
                        "boolean pair changed the response body by 1.8 KB with the same status.",
            impact="Extraction of the full customer database, including password hashes and "
                   "order history.",
            remediation="Replace string concatenation with parameterised statements in "
                        "`CatalogController::filter()`, disable verbose SQL errors, and add a "
                        "regression test with a malicious `cat` value.",
            evidence="GET /shop?cat=12%27  -> 500\n"
                     "You have an error in your SQL syntax; check the manual ... near ''' at line 1\n\n"
                     "GET /shop?cat=12 AND 1=1  -> 200, 48213 bytes\n"
                     "GET /shop?cat=12 AND 1=2  -> 200, 46401 bytes",
            cvss_score=8.6,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            confidence="high", tool="sqli-probe", cwe=["CWE-89"],
            tags=["injection", "sqli"],
        )
    )
    campaign.add_finding(
        Finding(
            title="CORS reflects arbitrary origins with credentials",
            severity="high", phase=Phase.VULN_ANALYSIS,
            asset="https://api.acme-corp.example/v2/profile",
            description="`Access-Control-Allow-Origin` mirrors the supplied Origin while "
                        "`Access-Control-Allow-Credentials: true` is set.",
            impact="Any website a victim visits can read their authenticated API responses.",
            remediation="Replace origin reflection with a strict allowlist and never combine "
                        "wildcards with credentials.",
            evidence="GET /v2/profile\nOrigin: https://hornet-canary.example\n"
                     "Access-Control-Allow-Origin: https://hornet-canary.example\n"
                     "Access-Control-Allow-Credentials: true",
            cvss_score=8.1,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
            confidence="high", tool="cors-check", cwe=["CWE-942"],
            tags=["cors", "web"],
        )
    )
    campaign.add_finding(
        Finding(
            title="Dangling CNAME: legacy.acme-corp.example",
            severity="medium", phase=Phase.RECON,
            asset="legacy.acme-corp.example",
            description="The hostname points to a decommissioned Heroku app; the provider "
                        "returns 'No such app', meaning the name can be claimed.",
            impact="An attacker can serve content under the client's brand (phishing, cookie "
                   "scoping, OAuth redirect abuse).",
            remediation="Remove the DNS record or re-claim the resource, and add CNAME "
                        "hygiene checks to the deployment pipeline.",
            evidence="dig CNAME legacy.acme-corp.example -> legacy-app.herokuapp.com\n"
                     "GET http://legacy.acme-corp.example -> 'No such app'",
            cvss_score=6.1,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            confidence="medium", tool="http-fingerprint",
            tags=["takeover", "dns", "osint"],
        )
    )
    campaign.add_finding(
        Finding(
            title="CVE-2021-41773: Apache path traversal (version match)",
            severity="medium", phase=Phase.VULN_ANALYSIS,
            asset="203.0.113.10:8080",
            description="Banner reports Apache httpd 2.4.49, affected by a path-traversal flaw "
                        "that escalates to RCE when mod_cgi is enabled.",
            impact="Arbitrary file read, and remote code execution if CGI is configured.",
            remediation="Upgrade httpd to 2.4.51 or later; verify with `httpd -v` and retest.",
            evidence="Server: Apache/2.4.49 (Debian)",
            cvss_score=7.5, cve=["CVE-2021-41773"], cwe=["CWE-22"],
            confidence="medium", tool="banner-map", tags=["cve", "version-based"],
            references=["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
        )
    )
    campaign.add_finding(
        Finding(
            title="Missing HTTP security headers",
            severity="low", phase=Phase.RECON,
            asset="https://www.acme-corp.example",
            description="HSTS, CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy "
                        "are all absent from the origin response.",
            impact="Higher impact from any XSS, clickjacking exposure, and MIME sniffing.",
            remediation="Terminate TLS with HSTS (includeSubDomains, preload) and publish a "
                        "nonce-based CSP at the edge.",
            evidence="strict-transport-security: (absent)\ncontent-security-policy: (absent)\n"
                     "x-frame-options: (absent)",
            cvss_score=3.1, confidence="high", tool="http-fingerprint",
            tags=["web", "hardening"],
        )
    )
    campaign.add_finding(
        Finding(
            title="14 subdomains disclosed via certificate transparency",
            severity="info", phase=Phase.RECON,
            description="CT logs expose staging, dev and internal hostnames that are not "
                        "referenced publicly elsewhere.",
            impact="Expands the attack surface; staging systems often lack production controls.",
            remediation="Inventory every CT-disclosed name, retire unused ones, and monitor "
                        "new certificates for the domain.",
            evidence="dev.acme-corp.example\nstaging.acme-corp.example\n"
                     "jenkins.acme-corp.example\nvpn-old.acme-corp.example",
            confidence="high", tool="crt.sh", tags=["osint", "attack-surface"],
        )
    )

    timeline = [
        ("reconnaissance", "dig +short A acme-corp.example", "Resolve the primary target"),
        ("reconnaissance", "curl -sI https://www.acme-corp.example", "HTTP fingerprint"),
        ("scanning", "nmap -Pn -sV -p 22,80,443,6379 203.0.113.0/24",
         "Service discovery on the in-scope range"),
        ("enumeration", "gobuster dir -u https://www.acme-corp.example -w common.txt",
         "Content discovery"),
        ("vulnerability_analysis", "nuclei -u https://www.acme-corp.example -severity high,critical",
         "Template scan"),
        ("gaining_access", "curl 'https://www.acme-corp.example/shop?cat=12%27'",
         "SQL injection validation (error based)"),
        ("reporting", "hornet report build", "Assemble the deliverable"),
    ]
    durations = {
        "reconnaissance": 214.6, "scanning": 486.2, "enumeration": 173.9,
        "vulnerability_analysis": 302.4, "gaining_access": 61.3,
        "reporting": 2.1, "remediation": 0.4,
    }
    summaries = {
        "reconnaissance": "6 hostnames and 14 CT entries; web stack fingerprinted.",
        "scanning": "3 open ports on the edge, Redis exposed on the cache node.",
        "enumeration": "Login portal and API surface enumerated; no secret paths exposed.",
        "vulnerability_analysis": "CORS misconfiguration validated; one version-based CVE.",
        "gaining_access": "SQL injection confirmed with non-destructive probes.",
        "reporting": "HTML / MD / JSON deliverables generated.",
        "remediation": "Findings bucketed into 24h / 7d / 30d / 90d windows.",
    }
    for phase_name in durations:
        result = campaign.ensure_phase(Phase(phase_name))
        result.status = "ok"
        result.duration = durations[phase_name]
        result.summary = summaries.get(phase_name, "")
    for phase_name, command, purpose in timeline:
        campaign.ensure_phase(Phase(phase_name)).log_command(command, purpose)

    campaign.started = "2026-01-12T09:00:00+00:00"
    campaign.finished = "2026-01-12T11:41:00+00:00"
    # Attack chains are computed from the findings themselves; nothing to add here.
    # A retest section is included so the demo shows the full reporting surface.
    campaign.metadata["retest"] = {
        "headline": "4 of 7 findings on acme-corp.example are fixed; 2 still reproduce and "
                    "1 could not be tested.",
        "generated": "2026-02-03T10:12:00+00:00",
        "tally": {"fixed": 4, "still vulnerable": 2, "not testable": 1},
        "rows": [
            {"finding_id": "RS-E6005569", "before": True, "after": False, "outcome": "fixed",
             "detail": "content-security-policy now present (HTTP 200)"},
            {"finding_id": "RS-130AA963", "before": True, "after": False, "outcome": "fixed",
             "detail": "httpd reports 2.4.62; traversal path returns 404"},
            {"finding_id": "RS-C7E832D1", "before": True, "after": False, "outcome": "fixed",
             "detail": "origin https://rs-retest.invalid → allow-origin absent"},
            {"finding_id": "RS-2977BD29", "before": True, "after": False, "outcome": "fixed",
             "detail": "certificate transparency subdomains removed from DNS"},
            {"finding_id": "RS-C39EE461", "before": True, "after": True,
             "outcome": "still vulnerable", "detail": "tcp/6379 still accepts connections"},
            {"finding_id": "RS-72B86920", "before": True, "after": True,
             "outcome": "still vulnerable", "detail": "boolean pair still changes the body"},
            {"finding_id": "RS-FCCDA7AA", "before": None, "after": None,
             "outcome": "not testable", "detail": "host did not resolve at retest time"},
        ],
    }
    # Wave 5: authorisation matrix, business-logic coverage and federation review. These are
    # built by the real engines from realistic artefacts, so the demo report shows exactly what
    # an engagement produces — no hand-written HTML.
    campaign.metadata["regression"] = _demo_regression(campaign)
    campaign.metadata["reachability"] = _demo_reachability()
    campaign.metadata["tokens"] = _demo_tokens()
    campaign.metadata["web_probes"] = _demo_probes()
    campaign.metadata["authz"] = _demo_authz()
    campaign.metadata["logic"] = _demo_logic()
    campaign.metadata["federation"] = _demo_federation()

    # The same three engines also produce the findings that appear in the body of the report,
    # so the demo exercise the whole path rather than a decorative section.
    from hornet import authz as authz_engine
    from hornet import logic as logic_engine
    from hornet.intel import federation as federation_engine

    _authz_payload = campaign.metadata["authz"]
    _matrix = authz_engine.Matrix(
        endpoints=_authz_payload["endpoints"],
        identities=[authz_engine.Identity(name=i["name"], role=i["role"])
                    for i in _authz_payload["identities"]],
    )
    _matrix.divergences = [
        authz_engine.Divergence(
            endpoint=d["endpoint"], method=d["method"], kind=d["kind"],
            severity=d["severity"], title=d["title"], detail=d["detail"],
            evidence=d["evidence"],
            requester=authz_engine.Probe(endpoint=d["endpoint"],
                                         identity=d["privileged_identity"],
                                         role=d["privileged_role"]),
            reference=authz_engine.Probe(endpoint=d["endpoint"],
                                         identity=d["bystander_identity"],
                                         role=d["bystander_role"]),
        )
        for d in _authz_payload["divergences"]
    ]
    for finding in _matrix.to_findings():
        campaign.add_finding(finding)

    for finding in logic_engine.LogicRun.from_dict(campaign.metadata["logic"]).findings():
        campaign.add_finding(finding)

    for finding in webprobe_engine_probe_findings():
        campaign.add_finding(finding)

    _federation = federation_engine.FederationReport()
    for raw in campaign.metadata["federation"]["checks"]:
        _federation.add(federation_engine.Check(**{k: raw[k] for k in (
            "id", "title", "protocol", "severity", "requirement", "reference", "status",
            "evidence")}))
    for finding in _federation.to_findings():
        campaign.add_finding(finding)
    campaign.metadata["tor"] = {
        "enabled": True, "bootstrap": 100, "version": "0.4.8.10",
        "initial_exit_ip": "185.220.101.4", "rotations": 37, "unique_exit_ips": 29,
    }
    return campaign


def _demo_authz() -> dict:
    """A matrix built the way the CLI builds it: real identities, real digest comparisons."""
    from hornet.authz import (EndpointSpec, Identity, Matrix, Probe, Response, analyse)

    def resp(status: int, body: str) -> Response:
        return Response(status=status, length=len(body), body=body,
                        headers={"content-type": "application/json"})

    def probe(endpoint, identity, role, response, url="", subject="", anonymous=False):
        return Probe(endpoint=endpoint, identity=identity, role=role, response=response,
                     url=url or endpoint, subject=subject, anonymous=anonymous)

    base = "https://portal.acme-corp.example"
    invoice_alice = '{"invoice":4112,"owner":"alice.chen","total":4200.00,"iban":"NL91ABNA0417164300"}'
    invoice_owner = '{"invoice":4112,"owner":"r.moreau","total":1580.00,"iban":"FR7630006000011234567890189"}'
    identities = [Identity.anonymous_user(),
                  Identity("alice.chen", "user", own_object="4112"),
                  Identity("r.moreau", "user", own_object="4408"),
                  Identity("svc-admin", "admin")]
    specs = [EndpointSpec(f"{base}/api/public/status"),
             EndpointSpec(f"{base}/api/invoices/4112"),
             EndpointSpec(f"{base}/api/invoices/4408"),
             EndpointSpec(f"{base}/api/me"),
             EndpointSpec(f"{base}/admin/users", min_role="admin")]
    matrix = Matrix(endpoints=[spec.path for spec in specs], identities=identities,
                    specs={spec.path: spec for spec in specs})

    public = '{"status":"operational","region":"eu-west-1"}'
    for name, role, anon in (("anonymous", "anonymous", True), ("alice.chen", "user", False),
                             ("r.moreau", "user", False), ("svc-admin", "admin", False)):
        matrix.probes.append(probe(specs[0].path, name, role, resp(200, public), anonymous=anon))

    # /api/me — each account sees its own profile (correct behaviour).
    me = {"alice.chen": '{"user":"alice.chen","role":"user","mfa":true}',
          "r.moreau": '{"user":"r.moreau","role":"user","mfa":false}',
          "svc-admin": '{"user":"svc-admin","role":"admin","mfa":true}'}
    for name, role, anon in (("anonymous", "anonymous", True), ("alice.chen", "user", False),
                             ("r.moreau", "user", False), ("svc-admin", "admin", False)):
        matrix.probes.append(probe(specs[3].path, name, role,
                                   resp(401, '{"error":"unauthenticated"}') if anon
                                   else resp(200, me[name]), anonymous=anon))

    # /api/invoices/4112 — the planted IDOR: any signed-in user reads someone else's invoice.
    for name, role, anon in (("anonymous", "anonymous", True), ("alice.chen", "user", False),
                             ("r.moreau", "user", False), ("svc-admin", "admin", False)):
        matrix.probes.append(probe(specs[1].path, name, role,
                                   resp(401, '{"error":"unauthenticated"}') if anon
                                   else resp(200, invoice_alice),
                                   url=f"{base}/api/invoices/4112",
                                   subject="alice.chen" if name != "r.moreau" else "alice.chen",
                                   anonymous=anon))
    matrix.probes.append(probe(specs[1].path, "r.moreau", "user", resp(200, invoice_alice),
                               url=f"{base}/api/invoices/4112", subject="alice.chen"))
    # /api/invoices/4408 — ownership enforced correctly for the other owner's record.
    for name, role, anon in (("anonymous", "anonymous", True), ("alice.chen", "user", False),
                             ("r.moreau", "user", False), ("svc-admin", "admin", False)):
        body = (resp(403, '{"error":"forbidden","message":"access denied"}')
                if name == "alice.chen" else
                resp(401, '{"error":"unauthenticated"}') if anon
                else resp(200, invoice_owner))
        matrix.probes.append(probe(specs[2].path, name, role, body,
                                   url=f"{base}/api/invoices/4408",
                                   subject="r.moreau" if name == "r.moreau" else "",
                                   anonymous=anon))

    # /admin/users — role check missing: a normal user reads the admin listing.
    users = '[{"user":"alice.chen","role":"user","last_login":"2026-01-11T22:14:03Z"},' \
            '{"user":"r.moreau","role":"user","last_login":"2026-01-12T07:02:41Z"}]'
    for name, role, anon in (("anonymous", "anonymous", True), ("alice.chen", "user", False),
                             ("r.moreau", "user", False), ("svc-admin", "admin", False)):
        matrix.probes.append(probe(specs[4].path, name, role,
                                   resp(401, '{"error":"unauthenticated"}') if anon
                                   else resp(200, users), anonymous=anon))

    matrix.notes.append("write methods skipped (POST, PUT): re-run with --allow-write if the "
                        "client has agreed to state-changing tests")
    analyse(matrix, matrix.specs)
    payload = matrix.to_dict()
    payload["identities"] = [{"name": i.name, "role": i.role} for i in identities]
    return payload


def _demo_logic() -> dict:
    """Verdicts recorded against the shipped playbooks, as the terminal runner saves them."""
    from hornet import logic

    verdicts = {
        "ecommerce-pricing": {
            "negative-quantity": ("fails", "quantity=-1 accepted; order total became -€42.00"),
            "price-tampering": ("pass", "server recomputed from catalogue"),
            "coupon-reuse": ("fails", "WELCOME10 applied on two consecutive orders"),
            "coupon-stacking": ("blocked", "no gift-card instrument in the staging tenant"),
            "cart-race": ("pass", "20 concurrent checkouts, stock stayed at 0"),
            "refund-abuse": ("pass", "second refund rejected with 409"),
        },
        "account-recovery": {
            "reset-token-owner": ("pass", "token bound to the requesting account"),
            "reset-token-reuse": ("pass", "replay returned 410"),
            "reset-token-lifetime": ("pass", "expired at 30 minutes as documented"),
            "reset-host-header": ("fails", "reset link used Host: attacker.example"),
            "email-change-verification": ("pass", "new address inert until confirmed"),
            "invite-role-escalation": ("pass", "role capped at the inviter's own"),
        },
        "tenant-isolation": {
            "id-enumeration": ("pass", "cross-tenant id returned 404"),
            "tenant-header-swap": ("pass", "tenant derived from session only"),
            "export-leak": ("blocked", "export queue disabled in staging"),
            "webhook-replay": ("pass", "duplicate delivery ignored, signature verified"),
            "job-crossread": ("pass", "job scoped to the polling tenant"),
            "sequential-approval": ("pass", "out-of-order transition rejected"),
        },
        "financial-limits": {
            "limit-bypass-race": ("n/a", "no money movement in the staging environment"),
            "limit-parameter-tamper": ("n/a", "no money movement in the staging environment"),
            "negative-transfer": ("n/a", "no money movement in the staging environment"),
            "currency-confusion": ("n/a", "no money movement in the staging environment"),
            "retry-amplification": ("n/a", "no money movement in the staging environment"),
            "free-tier-abuse": ("n/a", "single-tenant deployment, no free tier"),
        },
    }
    run = logic.LogicRun(operator="a.bokharaei", started="2026-01-12T10:04:00+00:00")
    for book in logic.catalogue():
        for step in book.steps:
            verdict, note = verdicts.get(book.id, {}).get(step.id, ("", ""))
            step.verdict, step.note = verdict, note
        run.playbooks.append(book)
    return run.to_dict()


def _demo_federation() -> dict:
    """A real review over one correctly configured and one badly configured artefact."""
    from hornet.intel import federation

    saml = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_f1c2a9">
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
    <saml:Subject><saml:NameID>alice.chen@acme-corp.example</saml:NameID></saml:Subject>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2026-01-12T10:05:00Z"
        Recipient="https://portal.acme-corp.example/saml/acs"/>
    </saml:SubjectConfirmation>
    <saml:Conditions>
      <saml:AudienceRestriction><saml:Audience>urn:acme:portal</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
  </saml:Assertion>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference>
    <ds:Transforms>
      <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
      <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    </ds:Transforms>
  </ds:Reference></ds:SignedInfo></ds:Signature>
</samlp:Response>"""
    metadata = ('<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" '
                'entityID="https://idp.acme-corp.example/metadata" WantAssertionsSigned="false">'
                '<IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo><X509Data>'
                '<X509Certificate>' + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A" * 3 +
                '</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor>'
                '</EntityDescriptor>')
    registration = ('{"client_id":"acme-portal","client_secret":"REDACTED-IN-DEMO",'
                    '"grant_types":["authorization_code","urn:ietf:params:oauth:grant-type:device_code"],'
                    '"pkce": false}')
    artefacts = federation.Artefacts(
        saml_response=saml, saml_metadata=metadata, client_registration=registration,
        authorize_url=("https://idp.acme-corp.example/authorize?response_type=code"
                       "&client_id=acme-portal&scope=openid%20profile%20email&state=k29fj3"
                       "&nonce=7d1c8ab4e2&redirect_uri=https%3A%2F%2Fportal.acme-corp.example"
                       "%2Fcallback"))
    report = federation.review(artefacts)
    payload = report.to_dict()
    payload["summary"] = federation.report_summary(payload)
    return payload


def _demo_regression(campaign: Campaign) -> dict:
    """A delivery trend built by the real engine: two runs, with every kind of change present.

    The baseline is derived from this campaign so the diff is a realistic month-to-month picture
    rather than synthetic noise: one finding was worse last month, one has since been fixed, two
    are new, and the rest are unchanged.
    """
    import tempfile
    import time
    from pathlib import Path

    from hornet import regress
    from hornet.models import Finding

    workspace = Path(tempfile.mkdtemp())
    baseline = Campaign(name="baseline", target=Target(value=campaign.target.value))
    skipped = {"Object-level authorisation missing (IDOR)",
               "Privilege boundary not enforced (vertical escalation)"}
    for finding in campaign.findings:
        if finding.title in skipped:
            continue
        clone = Finding(title=finding.title, severity=finding.severity,
                        asset=finding.asset, tool=finding.tool)
        if clone.title == "Missing HTTP security headers":
            clone.severity = "medium"          # since improved to low
        baseline.add_finding(clone)
    baseline.add_finding(Finding(title="Exposed Redis instance on 6379", severity="critical",
                                 asset="203.0.113.10:6379", tool="nmap"))
    regress.record(baseline, workspace, "month-1")
    time.sleep(0.05)
    return regress.record(campaign, workspace, "month-2")


def _demo_reachability() -> dict:
    """A proven SSRF canary and one that could not be reached — the honest pair."""
    from hornet.intel import reachability

    report = reachability.ReachabilityReport(listening=True,
                                             public_base="https://canary.hornet.example")
    proven = reachability.Attempt(
        finding_id="RS-77C1A9E0", kind="ssrf", label="hornet-ssrf-9c41f0d2a7be",
        url="https://canary.hornet.example/canary/ssrf?label=hornet-ssrf-9c41f0d2a7be",
        parameter="image_url", status="proven",
        evidence=("A GET request carrying label hornet-ssrf-9c41f0d2a7be arrived from "
                  "203.0.113.10 4s after the canary was issued "
                  "(path /canary/ssrf/hornet-ssrf-9c41f0d2a7be). This is an observed fetch, "
                  "not a reflection."))
    blocked = reachability.Attempt(
        finding_id="RS-130AA963", kind="xxe", label="hornet-xxe-4b7e01cc55a2",
        url="https://canary.hornet.example/canary/xxe?label=hornet-xxe-4b7e01cc55a2",
        parameter="xml", status="inconclusive",
        evidence="No labelled request arrived within 300s. The parser may resolve entities "
                 "without fetching, or egress from that segment may be blocked.")
    report.add(proven)
    report.add(blocked)
    payload = report.to_dict()
    payload["summary"] = reachability.summarise(report)
    return payload


def _demo_tokens() -> dict:
    """A token review built by the real engine from a weakly signed token."""
    import time
    from hornet.intel import tokens as token_engine

    now = int(time.time())
    raw = token_engine.sign_hs256(
        {"alg": "HS256", "typ": "JWT", "kid": "portal-key-1"},
        {"sub": "alice.chen", "role": "user", "tenant": "acme", "email": "alice.chen@acme.example",
         "iat": now, "exp": now + 86400 * 7}, "acme-portal-2024")
    # The operator supplies a project-specific wordlist: that is how a real secret is found
    # without pretending the built-in dictionary is exhaustive.
    report = token_engine.review(raw, now=now, wordlist=["acme-portal-2024"])
    payload = report.to_dict()
    payload["summary"] = token_engine.summarise(report)
    return payload


def _demo_probes() -> dict:
    """Probe coverage as the vuln phase records it: proven, suspected, rejected, skipped."""
    from hornet.intel import webprobe

    report = webprobe.ProbeReport()
    confirmed = webprobe.ProbeResult(
        "sqli", "https://shop.acme.example/product?category=books", "confirmed",
        note="category (single-quote string): true/false payloads diverge reproducibly")
    confirmed.finding = webprobe._sqli_finding(
        confirmed.url, "category", "single-quote string",
        "<h1>Books</h1><li>SQL and the web</li>", suspected=False)
    report.add(confirmed)
    report.add(webprobe.ProbeResult(
        "traversal", "https://shop.acme.example/download?file=terms.pdf", "clean",
        note="file: all traversal payloads rejected with 404"))
    report.add(webprobe.ProbeResult(
        "xss", "https://shop.acme.example/search?q=shoes", "clean",
        note="q: reflected but encoded (html-context)"))
    report.add(webprobe.ProbeResult(
        "redirect", "https://portal.acme.example/login?next=/dashboard", "clean",
        note="next: only relative paths accepted"))
    report.add(webprobe.ProbeResult(
        "ssrf", "https://portal.acme.example/preview?url=https://x", "skipped",
        note="no --ssrf-canary supplied, so SSRF was not tested"))
    payload = report.to_dict()
    payload["summary"] = webprobe.summarise(report)
    return payload


def webprobe_engine_probe_findings():
    """The demo probe section carries one proven SQLi; it belongs in the findings list too."""
    from hornet.intel import webprobe

    url = "https://shop.acme.example/product?category=books"
    return [webprobe._sqli_finding(url, "category", "single-quote string",
                                   "<h1>Books</h1><li>SQL and the web</li>", suspected=False)]


def main() -> None:
    config = Config.load(Path("/nonexistent/config.yaml"))
    config.report.client = "Acme Corp"
    config.report.company = "Hornet Security"
    campaign = build_campaign()
    generator = ReportGenerator(config)
    outputs = generator.generate(
        campaign, formats=["html", "md", "json", "csv"], ai=True, outdir=HERE
    )
    for fmt, path in sorted(outputs.items()):
        final = HERE / f"demo-report.{path.suffix.lstrip('.')}"
        path.replace(final)
        print(f"{fmt.upper():<4} {final.relative_to(HERE.parent)}  ({final.stat().st_size:,} B)")

    # Bug-bounty submissions are a separate deliverable: one file per finding plus a
    # combined bundle and a JSON manifest that CI can post to a program's API.
    from hornet.report import bugbounty

    bounty_dir = HERE / "bounty"
    for stale in bounty_dir.glob("*") if bounty_dir.exists() else []:
        stale.unlink()
    written = bugbounty.build(campaign, bounty_dir, "hackerone")
    count = len(written) - 2
    print(f"BOUNTY {bounty_dir.relative_to(HERE.parent)}  ({count} submissions + bundle)")


if __name__ == "__main__":
    main()
