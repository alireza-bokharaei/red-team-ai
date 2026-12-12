"""Bug-bounty submission builder.

A bounty report is a different document from a client assessment: a triager has to
reproduce your finding in ten minutes, on a program that receives hundreds of reports a
week. Anything that slows them down gets closed as *informative*.

So this module optimises for the triager:

* a title that names the bug and the impact in one line
* numbered reproduction steps that assume no context
* a proof-of-concept block they can paste into a terminal or a browser
* impact phrased as "what I can do as an attacker", with the exact asset
* the CVSS vector and score, because triagers copy it into their own system
* one file per finding, plus a combined document and a JSON manifest for automation

Program profiles exist because the big platforms ask for slightly different fields; the
content is identical, only the framing and required sections change.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ..models import Campaign, Finding, Severity
from . import voice


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    #: Fields the platform's form asks for, in the order it asks for them.
    required: Sequence[str]
    #: How to open the report — triagers read hundreds, so lead with the impact.
    opener: str


PROFILES: Dict[str, Profile] = {
    "generic": Profile(
        key="generic",
        label="Generic / private program",
        required=("title", "severity", "asset", "summary", "steps", "impact", "remediation",
                  "references"),
        opener="## Summary",
    ),
    "hackerone": Profile(
        key="hackerone",
        label="HackerOne",
        required=("title", "severity", "weakness", "asset", "summary", "steps", "impact",
                  "remediation", "references"),
        opener="## Summary",
    ),
    "bugcrowd": Profile(
        key="bugcrowd",
        label="Bugcrowd",
        required=("title", "severity", "vrt", "asset", "steps", "impact", "remediation"),
        opener="## Description",
    ),
    "intigriti": Profile(
        key="intigriti",
        label="Intigriti",
        required=("title", "severity", "asset", "summary", "steps", "impact", "remediation",
                  "references"),
        opener="## Summary",
    ),
    "yeswehack": Profile(
        key="yeswehack",
        label="YesWeHack",
        required=("title", "severity", "asset", "summary", "steps", "impact", "remediation"),
        opener="## Description",
    ),
}

#: Bugcrowd VRT-ish mapping: their triage taxonomy is category-based, not CWE-based.
_VRT = {
    "injection": "Server-Side Injection > SQL Injection",
    "exposure": "Broken Access Control > Exposed Service",
    "auth": "Broken Authentication and Session Management > Authentication Bypass",
    "crypto": "Sensitive Data Exposure > Weak Transport Encryption",
    "headers": "Application-Level Denial of Service > Misconfigured Security Headers",
    "cve": "Software and Configuration > Known Vulnerable Software",
    "misconfig": "Security Misconfiguration > Default Configuration",
    "disclosure": "Information Disclosure > Version Disclosure",
    "cors": "Broken Access Control > Cross-Origin Resource Sharing",
    "session": "Broken Authentication and Session Management > Session Fixation",
    "datastore": "Broken Access Control > Unauthenticated Datastore",
    "c2": "Network Security > Egress Filtering",
    "privesc": "Broken Access Control > Privilege Escalation",
    "default": "Other",
}


def _asset_url(finding: Finding, campaign: Campaign) -> str:
    """Absolute, clickable asset — triagers refuse to hunt for the host."""
    asset = (finding.asset or "").strip()
    if asset.startswith(("http://", "https://")):
        return asset
    host = campaign.target.host
    if asset and ":" in asset:
        target, _, port = asset.partition(":")
        scheme = "https" if port in ("443", "8443") else "http"
        return f"{scheme}://{target}:{port}"
    if asset and asset != host:
        return f"https://{asset}"
    return f"https://{host}"


def _severity_label(finding: Finding) -> str:
    order = {"critical": "Critical (P1)", "high": "High (P2)", "medium": "Medium (P3)",
             "low": "Low (P4)", "info": "Informational (P5)"}
    return order.get(finding.severity.value, "Informational (P5)")


#: Ports that are not spoken to with a browser. "Browse to :6379" reads like a template.
_NON_WEB_PORTS = {"21", "22", "23", "25", "53", "110", "143", "445", "993", "995",
                  "1433", "1521", "3306", "3389", "5432", "5900", "6379", "8086",
                  "9042", "9200", "11211", "27017"}


def _verb_for(url: str) -> str:
    port = re.search(r":(\d+)(/|$)", url)
    if port and port.group(1) in _NON_WEB_PORTS:
        bare = re.sub(r"^https?://", "", url).rstrip("/")
        service = _SERVICE_NAMES.get(port.group(1), "service")
        return f"Connect to the {service} on {bare} (TCP, no browser involved)."
    return f"Browse to {url}."


#: Readable service names so the first step never says "the service on tcp/6379".
_SERVICE_NAMES = {
    "21": "FTP service", "22": "SSH service", "23": "telnet service", "25": "SMTP service",
    "53": "DNS service", "110": "POP3 service", "143": "IMAP service", "445": "SMB service",
    "1433": "Microsoft SQL Server", "1521": "Oracle listener", "3306": "MySQL service",
    "3389": "RDP service", "5432": "PostgreSQL service", "5900": "VNC service",
    "6379": "Redis instance", "8086": "InfluxDB API", "9200": "Elasticsearch node",
    "11211": "memcached instance", "27017": "MongoDB instance",
}


def _steps(finding: Finding, campaign: Campaign, url: str) -> List[str]:
    """Numbered reproduction steps: reach the asset, send the request, observe."""
    steps: List[str] = []
    steps.append(_verb_for(url))
    evidence = (finding.evidence or "").strip()
    if evidence and re.search(r"(curl|GET |POST |PUT |PATCH )", evidence):
        steps.append("Send the request shown in the proof of concept below.")
    elif evidence:
        steps.append("Prepare the request described in the proof of concept below.")
    else:
        steps.append("Repeat the request captured in the attached evidence.")
    steps.append(
        f"Observe the response described in the impact section: {finding.title[:1].lower()}"
        f"{finding.title[1:]}."
    )
    if finding.cve:
        steps.append(
            f"The affected version is documented in {voice.join_list(finding.cve)}; the fix is "
            f"the vendor's patched release."
        )
    return steps


def _poc(finding: Finding) -> str:
    """A fenced block a triager can copy without reformatting."""
    evidence = (finding.evidence or "").strip()
    if not evidence:
        if finding.cve:
            return "```\n# Version match only; no exploit was run against production.\n```"
        return "```\n# No raw request was recorded for this finding.\n```"
    if evidence.startswith("```") or evidence.startswith("~~~"):
        return evidence
    language = "http" if re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD) ", evidence) else "bash"
    return f"```{language}\n{evidence}\n```"


def _references(finding: Finding) -> List[str]:
    refs = list(finding.references or [])
    for cve in finding.cve:
        ref = f"https://nvd.nist.gov/vuln/detail/{cve}"
        if ref not in refs:
            refs.append(ref)
    for cwe in finding.cwe:
        ref = f"https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html"
        if ref not in refs:
            refs.append(ref)
    return refs


def render_finding(finding: Finding, campaign: Campaign, profile: str = "generic") -> str:
    """One submission, ready to paste into a program's report form."""
    spec = PROFILES.get(profile, PROFILES["generic"])
    narrative = voice.narrative_for(finding)
    technique = voice.classify(finding)
    url = _asset_url(finding, campaign)
    lines: List[str] = []

    lines.append(f"# {narrative.plain_title}")
    lines.append("")
    lines.append(f"**Program:** {campaign.name}  ")
    lines.append(f"**Asset:** {url}  ")
    lines.append(f"**Severity:** {_severity_label(finding)}  ")
    if finding.cvss_score or finding.cvss_vector:
        vector = finding.cvss_vector or "vector not recorded"
        lines.append(f"**CVSS 3.1:** {finding.cvss_score:.1f} — `{vector}`  ")
    if finding.cwe:
        lines.append(f"**Weakness:** {voice.join_list(list(finding.cwe))}  ")
    if finding.cve:
        lines.append(f"**CVE:** {voice.join_list(list(finding.cve))}  ")
    if "vrt" in spec.required:
        lines.append(f"**VRT:** {_VRT.get(technique.key, _VRT['default'])}  ")
    lines.append(f"**Reported:** {datetime.now(timezone.utc).strftime('%Y-%m-%d')}")
    lines.append("")

    body: List[str] = []
    if "weakness" in spec.required and finding.cwe:
        body.append("### Weakness")
        body.append("")
        body.append(voice.join_list([f"{cwe} ({_cwe_name(cwe)})" for cwe in finding.cwe]))
        body.append("")

    body.append("### Summary")
    body.append("")
    body.append(narrative.what_it_is)
    body.append("")
    if _distinct(technique.plain, narrative.what_it_is):
        body.append(technique.plain)
        body.append("")

    body.append("### Steps to reproduce")
    body.append("")
    for index, step in enumerate(_steps(finding, campaign, url), start=1):
        body.append(f"{index}. {step}")
    body.append("")

    body.append("### Proof of concept")
    body.append("")
    body.append(_poc(finding))
    body.append("")

    body.append("### Impact")
    body.append("")
    body.append(narrative.blast_radius)
    body.append("")
    if narrative.verdict:
        body.append(narrative.verdict)
        body.append("")

    body.append("### Remediation")
    body.append("")
    for index, step in enumerate(narrative.fix_steps, start=1):
        body.append(f"{index}. {step}")
    body.append("")

    refs = _references(finding)
    if refs and "references" in spec.required:
        body.append("### References")
        body.append("")
        for ref in refs:
            body.append(f"- {ref}")
        body.append("")

    body.append("---")
    body.append("")
    body.append("*Testing was performed within the program's scope and rules. No data was "
                "modified, and no persistence, denial of service or social engineering was "
                "involved. The evidence above was captured on the date shown.*")

    lines.extend(body)
    return "\n".join(lines).strip() + "\n"


def _distinct(a: str, b: str) -> bool:
    """True when sentence *a* adds words that sentence *b* does not already contain."""
    words_a = {w for w in re.findall(r"[a-z]{5,}", a.lower())}
    words_b = {w for w in re.findall(r"[a-z]{5,}", b.lower())}
    if not words_a:
        return False
    return len(words_a - words_b) / len(words_a) > 0.5


def _cwe_name(cwe: str) -> str:
    names = {
        "CWE-89": "SQL Injection",
        "CWE-79": "Cross-site Scripting",
        "CWE-78": "OS Command Injection",
        "CWE-22": "Path Traversal",
        "CWE-287": "Improper Authentication",
        "CWE-306": "Missing Authentication for Critical Function",
        "CWE-352": "Cross-Site Request Forgery",
        "CWE-918": "Server-Side Request Forgery",
        "CWE-200": "Exposure of Sensitive Information",
        "CWE-16": "Configuration",
        "CWE-1104": "Use of Unmaintained Third Party Components",
        "CWE-693": "Protection Mechanism Failure",
        "CWE-319": "Cleartext Transmission of Sensitive Information",
        "CWE-942": "Permissive Cross-domain Policy",
    }
    return names.get(cwe.upper(), "see reference")


def render_bundle(campaign: Campaign, profile: str = "generic") -> str:
    """All findings in one document, with a summary table a triager can scan."""
    spec = PROFILES.get(profile, PROFILES["generic"])
    ranked = sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True)
    heading = "## Description" if spec.opener == "## Description" else "## Summary"
    lines = [
        f"# {campaign.target.host} — vulnerability report",
        "",
        f"Program: **{spec.label}** · Findings: **{len(ranked)}** · "
        f"Prepared: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
        "",
        heading,
        "",
        f"We tested {campaign.target.host} within the program's scope and found "
        f"{len(ranked)} {'issue' if len(ranked) == 1 else 'issues'}. "
        f"Each one below is independently reproducible from the steps given.",
        "",
        "| # | Severity | Finding | Asset |",
        "|---|---|---|---|",
    ]
    for index, finding in enumerate(ranked, start=1):
        lines.append(
            f"| {index} | {finding.severity.value.title()} | "
            f"{voice.humanise_title(finding.title)} | {finding.asset or campaign.target.host} |"
        )
    lines.append("")
    for index, finding in enumerate(ranked, start=1):
        lines.append(f"---")
        lines.append("")
        lines.append(f"## {index}. {voice.humanise_title(finding.title)}")
        lines.append("")
        rendered = render_finding(finding, campaign, profile)
        # drop the duplicate H1 when embedding
        rendered = re.sub(r"^# .*\n", "", rendered, count=1)
        lines.append(rendered.strip())
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def build(campaign: Campaign, outdir: Path, profile: str = "generic") -> Dict[str, Path]:
    """Write per-finding submissions, a combined bundle and a JSON manifest."""
    spec = PROFILES.get(profile)
    if spec is None:
        raise ValueError(f"unknown profile '{profile}'; choose from {', '.join(PROFILES)}")
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    outputs: Dict[str, Path] = {}
    manifest: List[Dict[str, object]] = []
    ranked = sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True)

    for finding in ranked:
        narrative = voice.narrative_for(finding)
        slug = re.sub(r"[^a-z0-9]+", "-", narrative.plain_title.lower()).strip("-")[:60]
        path = outdir / f"{finding.severity.value}-{slug}.md"
        path.write_text(render_finding(finding, campaign, profile), encoding="utf-8")
        outputs[finding.id] = path
        manifest.append({
            "id": finding.id,
            "title": narrative.plain_title,
            "severity": finding.severity.value,
            "asset": _asset_url(finding, campaign),
            "cvss_score": finding.cvss_score,
            "cvss_vector": finding.cvss_vector,
            "cwe": list(finding.cwe),
            "cve": list(finding.cve),
            "vrt": _VRT.get(voice.classify(finding).key, _VRT["default"]),
            "file": path.name,
            "summary": narrative.what_it_is,
            "impact": narrative.blast_radius,
            "steps": _steps(finding, campaign, _asset_url(finding, campaign)),
            "fix_steps": narrative.fix_steps,
        })

    bundle = outdir / f"all-findings-{profile}.md"
    bundle.write_text(render_bundle(campaign, profile), encoding="utf-8")
    outputs["bundle"] = bundle

    meta = outdir / f"manifest-{profile}.json"
    meta.write_text(
        json.dumps(
            {
                "program": campaign.name,
                "target": campaign.target.value,
                "profile": spec.key,
                "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "count": len(manifest),
                "submissions": manifest,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    outputs["manifest"] = meta
    return outputs


def best_platform(campaign: Campaign) -> str:
    """Suggest a profile from the campaign name, so the common case needs no flag."""
    name = (campaign.name or "").lower()
    for key in ("hackerone", "bugcrowd", "intigriti", "yeswehack"):
        if key in name:
            return key
    return "generic"
