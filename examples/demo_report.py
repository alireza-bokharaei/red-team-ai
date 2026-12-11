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

from redstrike.config import Config  # noqa: E402
from redstrike.models import (  # noqa: E402
    Campaign, Finding, Phase, Port, Target,
)
from redstrike.report import ReportGenerator  # noqa: E402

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
            evidence="GET /v2/profile\nOrigin: https://redstrike-canary.example\n"
                     "Access-Control-Allow-Origin: https://redstrike-canary.example\n"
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
        ("reporting", "redstrike report build", "Assemble the deliverable"),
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
    campaign.metadata["tor"] = {
        "enabled": True, "bootstrap": 100, "version": "0.4.8.10",
        "initial_exit_ip": "185.220.101.4", "rotations": 37, "unique_exit_ips": 29,
    }
    return campaign


def main() -> None:
    config = Config.load(Path("/nonexistent/config.yaml"))
    config.report.client = "Acme Corp"
    config.report.company = "RedStrike Security"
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
    from redstrike.report import bugbounty

    bounty_dir = HERE / "bounty"
    for stale in bounty_dir.glob("*") if bounty_dir.exists() else []:
        stale.unlink()
    written = bugbounty.build(campaign, bounty_dir, "hackerone")
    count = len(written) - 2
    print(f"BOUNTY {bounty_dir.relative_to(HERE.parent)}  ({count} submissions + bundle)")


if __name__ == "__main__":
    main()
