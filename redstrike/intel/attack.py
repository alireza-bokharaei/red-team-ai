"""MITRE ATT&CK coverage: what was tested, what was found, what is still a guess.

A client's board asks one question about an assessment: *what did you actually cover?*
A findings list cannot answer it — you can have forty findings and no coverage of
credential access, or three findings and full coverage of the perimeter.

This module answers it three ways:

1. **Heat map** — the fourteen enterprise tactics, each scored on how much of the kill
   chain we actually exercised against this target.
2. **Blind spots** — tactics with no coverage at all, which is the honest and useful part:
   "nobody tested lateral movement" is a finding about the *assessment*, not the client.
3. **Technique mapping** — every finding mapped to the ATT&CK techniques it demonstrates,
   with the detection and control for each, so the blue team gets a work list.

Everything is offline and deterministic. The technique catalogue is deliberately curated
rather than complete: 40-odd techniques that a network assessment can actually observe,
each with the evidence that would prove it. A map that claims full coverage of 600
techniques would be marketing, not measurement.

Scoring is honest about its own limits:

* ``tested``   — a phase or a finding exercised this tactic against this target
* ``partial``  — exercised indirectly (e.g. we saw credentials but did not use them)
* ``blind``    — nothing in this engagement touched the tactic
* ``n/a``      — out of scope for the profile that was run
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from ..models import Campaign, Finding, Phase

# --------------------------------------------------------------------------- #
#  Catalogue
# --------------------------------------------------------------------------- #
#: Enterprise tactics in kill-chain order. The id is the ATT&CK shortname.
TACTICS: Sequence[Tuple[str, str, str]] = (
    ("TA0043", "reconnaissance", "Reconnaissance"),
    ("TA0042", "resource-development", "Resource Development"),
    ("TA0001", "initial-access", "Initial Access"),
    ("TA0002", "execution", "Execution"),
    ("TA0003", "persistence", "Persistence"),
    ("TA0004", "privilege-escalation", "Privilege Escalation"),
    ("TA0005", "defense-evasion", "Defense Evasion"),
    ("TA0006", "credential-access", "Credential Access"),
    ("TA0007", "discovery", "Discovery"),
    ("TA0008", "lateral-movement", "Lateral Movement"),
    ("TA0009", "collection", "Collection"),
    ("TA0011", "command-and-control", "Command and Control"),
    ("TA0010", "exfiltration", "Exfiltration"),
    ("TA0040", "impact", "Impact"),
)

TACTIC_BY_ID = {tid: (short, title) for tid, short, title in TACTICS}


@dataclass(frozen=True)
class Technique:
    """One ATT&CK technique a network assessment can actually observe."""

    id: str
    tactic: str
    name: str
    #: Keywords that, appearing in a finding's title/description/tags, indicate this technique.
    keywords: Tuple[str, ...] = ()
    #: Which RedStrike phase exercises it, if any.
    phase: Optional[Phase] = None
    detection: str = ""
    control: str = ""


TECHNIQUES: Sequence[Technique] = (
    # ---- reconnaissance ---------------------------------------------------- #
    Technique("T1595", "reconnaissance", "Active Scanning",
              ("port scan", "service scan", "scanning", "nmap"), Phase.SCANNING,
              "Bursts of connection attempts across many ports from one source; IDS port-scan "
              "signature.",
              "Rate-limit at the edge and alert on sequential port probes from a single source."),
    Technique("T1590", "reconnaissance", "Gather Victim Network Information",
              ("subdomain", "dns", "certificate transparency", "dangling", "zone transfer",
               "asn", "netblock"), Phase.RECON,
              "Bulk DNS queries, certificate transparency log scraping, AXFR attempts.",
              "Remove forgotten records; monitor CT logs for your domains; disable AXFR."),
    Technique("T1592", "reconnaissance", "Gather Victim Host Information",
              ("banner", "version", "server header", "technology", "fingerprint"), Phase.RECON,
              "Server banners and error pages revealing versions.",
              "Suppress version strings in production responses."),
    Technique("T1593", "reconnaissance", "Search Open Websites/Domains",
              ("osint", "pastebin", "github", "leaked", "github search", "document metadata"),
              Phase.RECON,
              "No network signal at the victim; detection is brand and repository monitoring.",
              "Monitor for your own domain and credentials in public sources."),
    # ---- resource development ---------------------------------------------- #
    Technique("T1583", "resource-development", "Acquire Infrastructure",
              ("typosquat", "lookalike domain", "similar domain", "phishing domain"),
              Phase.RECON,
              "Newly registered domains resembling yours; CT log entries for lookalikes.",
              "Register defensive lookalikes and monitor CT logs for your brand."),
    Technique("T1587", "resource-development", "Develop Capabilities",
              ("exploit", "0-day", "zero-day", "weaponised", "poc"), None,
              "Not observable from the victim side for a black-box test.",
              "Patch management and exploit mitigation are the only real controls."),
    # ---- initial access ----------------------------------------------------- #
    Technique("T1190", "initial-access", "Exploit Public-Facing Application",
              ("sql injection", "injection", "path traversal", "rce", "deserialization", "cve-"),
              Phase.VULN_ANALYSIS,
              "Attack signatures in WAF and access logs; unusual parameters; 500 bursts.",
              "Patch the exposed component, parameterise queries, keep a WAF in blocking mode."),
    Technique("T1133", "initial-access", "External Remote Services",
              ("vpn", "rdp", "citrix", "remote access", "exposed to the internet",
               "internet-facing", "rdweb"), Phase.SCANNING,
              "Authentication attempts to VPN/RDP from new ASNs or hosting ranges.",
              "MFA on every remote service, geo/IP restrictions, no direct RDP exposure."),
    Technique("T1078", "initial-access", "Valid Accounts",
              ("default credential", "weak password", "valid account", "password spray",
               "unauthenticated", "no authentication"), Phase.EXPLOITATION,
              "Successful login from an unusual source; impossible travel; MFA fatigue prompts.",
              "MFA, conditional access, lockout, breach-list password screening."),
    Technique("T1566", "initial-access", "Phishing",
              ("phishing", "email lure", "macro", "attachment"), None,
              "Mail gateway detections; user reports; lookalike domain resolutions.",
              "Mail filtering, DMARC enforcement, link isolation, user reporting button."),
    Technique("T1195", "initial-access", "Supply Chain Compromise",
              ("dependency", "supply chain", "third-party", "npm package", "typosquat package"),
              Phase.VULN_ANALYSIS,
              "Unexpected package versions or registries; lockfile diffs.",
              "Pin dependencies, verify checksums, review manifests in CI."),
    # ---- execution ---------------------------------------------------------- #
    Technique("T1059", "execution", "Command and Scripting Interpreter",
              ("command injection", "shell", "code execution", "rce", "powershell", "bash"),
              Phase.EXPLOITATION,
              "Shell spawned by a web or database process; unusual parent-child chains.",
              "Never pass user input to a shell; application allow-listing where possible."),
    Technique("T1203", "execution", "Exploitation for Client Execution",
              ("browser exploit", "client-side", "document exploit"), None,
              "Crash reports and exploit-protection alerts on endpoints.",
              "Patch browsers and readers; enable exploit protection."),
    # ---- persistence -------------------------------------------------------- #
    Technique("T1505", "persistence", "Server Software Component",
              ("webshell", "cron", "systemd unit", "service", "startup"), Phase.PERSISTENCE,
              "New scheduled task, service or systemd unit; file writes to web roots.",
              "File integrity monitoring on web roots; alert on new systemd units."),
    Technique("T1098", "persistence", "Account Manipulation",
              ("new user", "account creation", "ssh key", "api key created"), Phase.PERSISTENCE,
              "User creation events, new SSH authorized_keys, new API tokens.",
              "Alert on account and key creation; review authorized_keys on a schedule."),
    Technique("T1136", "persistence", "Create Account",
              ("create account", "new user", "useradd"), Phase.PERSISTENCE,
              "4720 on Windows, useradd on Linux, IAM CreateUser in cloud.",
              "Alert on account creation outside the joiner process."),
    # ---- privilege escalation ---------------------------------------------- #
    Technique("T1068", "privilege-escalation", "Exploitation for Privilege Escalation",
              ("privilege escalation", "kernel exploit", "local root", "privesc"),
              Phase.PRIVESC,
              "Exploit attempts against the kernel; unexpected reboots; EDR exploit alerts.",
              "Patch the kernel, enable exploit mitigations, remove unnecessary setuid bits."),
    Technique("T1548", "privilege-escalation", "Abuse Elevation Control Mechanism",
              ("sudo", "suid", "setuid", "uac bypass"), Phase.PRIVESC,
              "sudo invocations to a shell; changes to SUID binaries.",
              "Least-privilege sudoers, audit SUID inventory, alert on transitions."),
    Technique("T1078.004", "privilege-escalation", "Valid Accounts: Cloud Accounts",
              ("iam", "cloud role", "assume role", "service account"), Phase.PRIVESC,
              "AssumeRole and policy-change events in CloudTrail/Activity Log.",
              "Least privilege IAM, permission boundaries, alert on policy changes."),
    # ---- defense evasion ---------------------------------------------------- #
    Technique("T1070", "defense-evasion", "Indicator Removal",
              ("cleanup", "log deletion", "covering tracks", "artefact removal"),
              Phase.COVERING,
              "Log gaps, cleared event logs, deleted files around the same window.",
              "Ship logs off-host in real time so clearing a host does not erase the record."),
    Technique("T1562", "defense-evasion", "Impair Defenses",
              ("disable antivirus", "disable edr", "firewall disable", "tamper"), None,
              "Security tool service stops; tamper-protection events.",
              "Tamper protection on every agent; alert on service state changes."),
    Technique("T1027", "defense-evasion", "Obfuscated Files or Information",
              ("obfuscated", "encoded", "base64", "packed"), None,
              "High-entropy payloads; encoded command lines.",
              "Command-line logging with script-block logging; entropy-based detection."),
    # ---- credential access -------------------------------------------------- #
    Technique("T1110", "credential-access", "Brute Force",
              ("brute force", "password spray", "credential stuffing", "lockout"), Phase.EXPLOITATION,
              "4625 bursts, lockouts, distributed attempts across many accounts.",
              "Smart lockout, MFA, breached-password screening."),
    Technique("T1552", "credential-access", "Unsecured Credentials",
              ("hardcoded credential", "secret", ".env", "config file password", "api key",
               "private key"), Phase.VULN_ANALYSIS,
              "No runtime signal; leaked secrets surface in repositories and public sources.",
              "Secrets manager, pre-commit scanning, rotation on discovery."),
    Technique("T1003", "credential-access", "OS Credential Dumping",
              ("lsass", "mimikatz", "sam dump", "credential dump"), None,
              "LSASS access events, suspicious process handles.",
              "Credential Guard, EDR on LSASS access, tiered administration."),
    # ---- discovery ---------------------------------------------------------- #
    Technique("T1046", "discovery", "Network Service Discovery",
              ("port scan", "service discovery", "network scan"), Phase.SCANNING,
              "Sequential connection attempts across the address space.",
              "Internal segmentation; alert on scan patterns from unexpected hosts."),
    Technique("T1083", "discovery", "File and Directory Discovery",
              ("directory listing", "file discovery", "path traversal", "index of"), Phase.ENUMERATION,
              "Bulk requests for common paths; 404 bursts.",
              "Disable directory listing; rate-limit and alert on enumeration patterns."),
    Technique("T1018", "discovery", "Remote System Discovery",
              ("subdomain", "host discovery", "internal network", "ping sweep"), Phase.RECON,
              "DNS or ICMP sweeps; internal resolution from unexpected hosts.",
              "Minimise internal DNS exposure; monitor for sweep patterns."),
    # ---- lateral movement --------------------------------------------------- #
    Technique("T1021", "lateral-movement", "Remote Services",
              ("smb", "rdp", "winrm", "ssh", "lateral movement", "psexec"), Phase.ENUMERATION,
              "Remote service logons with network logon type; NTLM lateral auth.",
              "Tiered admin, restrict remote services to jump hosts, disable NTLM where possible."),
    Technique("T1570", "lateral-movement", "Lateral Tool Transfer",
              ("file transfer", "tool transfer", "copy to host"), None,
              "Unusual SMB/SSH file writes between hosts.",
              "Egress and lateral file transfer monitoring; restrict share write access."),
    # ---- collection --------------------------------------------------------- #
    Technique("T1005", "collection", "Data from Local System",
              ("local file", "file read", "lfi"), Phase.EXPLOITATION,
              "Bulk reads of files outside the application's directory.",
              "Run services in a container with a read-only, minimal filesystem."),
    Technique("T1213", "collection", "Data from Information Repositories",
              ("database dump", "bulk export", "customer data", "pii"), Phase.EXPLOITATION,
              "Large query result sets; exports outside business hours.",
              "Query volume anomaly detection; least-privilege database accounts."),
    # ---- command and control ------------------------------------------------ #
    Technique("T1071", "command-and-control", "Application Layer Protocol",
              ("c2", "command and control", "beacon", "http callback"), Phase.PERSISTENCE,
              "Periodic small outbound requests at a fixed interval to a new destination.",
              "Egress allow-list, TLS inspection, beacon-periodicity analytics."),
    Technique("T1573", "command-and-control", "Encrypted Channel",
              ("tls c2", "encrypted channel", "covert channel"), Phase.PERSISTENCE,
              "TLS to a destination with no business justification; self-signed certificates.",
              "Decrypt at a proxy where policy allows; block unknown TLS endpoints."),
    Technique("T1105", "command-and-control", "Ingress Tool Transfer",
              ("download", "second stage", "payload fetch"), None,
              "Outbound fetch followed by execution; unusual User-Agent strings.",
              "Application allow-listing; block direct-to-IP egress."),
    # ---- exfiltration ------------------------------------------------------- #
    Technique("T1041", "exfiltration", "Exfiltration Over C2 Channel",
              ("exfiltration", "data theft", "bulk download"), None,
              "Large outbound transfers on an established channel.",
              "Egress data-volume baselining and alerting."),
    Technique("T1567", "exfiltration", "Exfiltration Over Web Service",
              ("paste site", "cloud storage upload", "webhook"), None,
              "Uploads to consumer file-sharing or paste services.",
              "Block consumer storage at the proxy; alert on large uploads."),
    # ---- impact ------------------------------------------------------------- #
    Technique("T1486", "impact", "Data Encrypted for Impact",
              ("ransomware", "encryption for impact"), None,
              "Mass file rename/encryption; shadow copy deletion.",
              "Offline backups, immutable storage, EDR behavioural rules."),
    Technique("T1489", "impact", "Service Stop",
              ("denial of service", "service stop", "dos"), None,
              "Service stop events; availability drop.",
              "Redundancy, rate limiting, and tested failover."),
    Technique("T1490", "impact", "Inhibit System Recovery",
              ("shadow copy", "backup deletion", "recovery inhibition"), None,
              "vssadmin/backup deletion commands.",
              "Immutable, offline backups and alerting on backup deletion."),
)

TECHNIQUE_BY_ID = {technique.id: technique for technique in TECHNIQUES}


# --------------------------------------------------------------------------- #
#  Mapping
# --------------------------------------------------------------------------- #
#: Which tactics a phase exercises even when it produces no finding. This is the difference
#: between "we tested it and it held" and "we never looked".
PHASE_TACTICS: Dict[Phase, Tuple[str, ...]] = {
    Phase.RECON: ("reconnaissance",),
    Phase.SCANNING: ("reconnaissance", "discovery"),
    Phase.ENUMERATION: ("discovery", "lateral-movement"),
    Phase.VULN_ANALYSIS: ("initial-access", "credential-access"),
    Phase.EXPLOITATION: ("initial-access", "execution", "collection"),
    Phase.PRIVESC: ("privilege-escalation",),
    Phase.PERSISTENCE: ("persistence", "command-and-control"),
    Phase.COVERING: ("defense-evasion",),
    Phase.REPORTING: (),
    Phase.REMEDIATION: (),
}


def techniques_for(finding: Finding) -> List[Technique]:
    """Every technique this finding demonstrates, strongest match first."""
    haystack = " ".join([
        finding.title or "", finding.description or "", " ".join(finding.tags or []),
        " ".join(finding.cwe or []), finding.evidence[:400] if finding.evidence else "",
    ]).lower()
    matched: List[Technique] = []
    for technique in TECHNIQUES:
        if technique.keywords and any(word in haystack for word in technique.keywords):
            matched.append(technique)
    # A finding that matched nothing specific still demonstrates its phase's primary tactic.
    if not matched:
        for technique in TECHNIQUES:
            if technique.phase is finding.phase:
                matched.append(technique)
                break
    return matched


@dataclass
class Coverage:
    """One tactic's coverage for this engagement."""

    tactic_id: str
    short: str
    title: str
    status: str                       # tested | partial | blind | not-applicable
    score: int                        # 0-100, for the heat map
    findings: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "tactic_id": self.tactic_id, "short": self.short, "title": self.title,
            "status": self.status, "score": self.score, "findings": self.findings,
            "techniques": self.techniques, "note": self.note,
        }


def _phase_names_covered(campaign: Campaign) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for result in campaign.phases:
        if result.status in ("ok", "partial"):
            for tactic in PHASE_TACTICS.get(result.phase, ()):
                counts[tactic] = counts.get(tactic, 0) + 1
    return counts


def build(campaign: Campaign, profile: Optional[str] = None) -> List[Coverage]:
    """Compute coverage for all fourteen tactics."""
    phase_hits = _phase_names_covered(campaign)
    finding_hits: Dict[str, List[str]] = {}
    technique_hits: Dict[str, List[str]] = {}
    for finding in campaign.findings:
        for technique in techniques_for(finding):
            finding_hits.setdefault(technique.tactic, []).append(finding.id)
            if technique.id not in technique_hits.get(technique.tactic, []):
                technique_hits.setdefault(technique.tactic, []).append(technique.id)

    # Tactics no network assessment can test from outside, stated rather than scored zero.
    external_only = {"resource-development", "impact"}

    coverage: List[Coverage] = []
    for tactic_id, short, title in TACTICS:
        findings = sorted(set(finding_hits.get(short, [])))
        techniques = sorted(set(technique_hits.get(short, [])))
        phases = phase_hits.get(short, 0)

        if findings:
            status = "tested"
            score = min(100, 60 + 10 * len(techniques) + 5 * min(len(findings), 4))
            note = (f"{len(findings)} finding(s) across {len(techniques)} technique(s). "
                    f"Exercised by {phases} phase(s).")
        elif phases:
            status = "partial"
            score = 35
            note = (f"{phases} phase(s) exercised this tactic and it held. Coverage exists, but "
                    f"no finding proves a technique here.")
        elif short in external_only:
            status = "not-applicable"
            score = 0
            note = ("Out of scope for a network assessment: this tactic happens on attacker "
                    "infrastructure or requires wielding destructive capability.")
        else:
            status = "blind"
            score = 0
            note = ("No phase and no finding touched this tactic. Treat the absence of findings "
                    "here as a gap in the assessment, not a clean result.")

        coverage.append(Coverage(
            tactic_id=tactic_id, short=short, title=title, status=status, score=score,
            findings=findings, techniques=techniques, note=note,
        ))
    return coverage


def summarise(campaign: Campaign) -> Dict[str, object]:
    """Payload for the report, the dashboard and tactics.json."""
    rows = build(campaign)
    tested = [row for row in rows if row.status == "tested"]
    partial = [row for row in rows if row.status == "partial"]
    blind = [row for row in rows if row.status == "blind"]
    na = [row for row in rows if row.status == "not-applicable"]
    applicable = len(rows) - len(na)
    score = round(sum(row.score for row in rows) / max(1, applicable))

    blind_titles = [row.title for row in blind]
    if blind:
        gap_note = (
            f"{len(blind)} tactic(s) were not exercised by this engagement: "
            f"{', '.join(blind_titles)}. If that coverage matters, say so in the next scope — "
            f"an untested tactic is an unknown, not a pass."
        )
    else:
        gap_note = ("Every applicable tactic was exercised. That is unusual and worth "
                    "confirming: check that the phases genuinely ran against this target.")

    return {
        "tactics": [row.to_dict() for row in rows],
        "score": score,
        "tested": len(tested),
        "partial": len(partial),
        "blind": len(blind),
        "not_applicable": len(na),
        "applicable": applicable,
        "techniques_observed": len({t for row in rows for t in row.techniques}),
        "blind_tactics": blind_titles,
        "gap_note": gap_note,
        "headline": (
            f"ATT&CK coverage {score}/100 across {applicable} applicable tactics: "
            f"{len(tested)} exercised with findings, {len(partial)} exercised and held, "
            f"{len(blind)} never tested."
        ),
    }


def for_report(campaign: Campaign) -> Dict[str, object]:
    """The subset the HTML template needs, pre-shaped so the template stays dumb."""
    summary = summarise(campaign)
    # Heat-map colour bands, decided here rather than in CSS conditionals.
    for row in summary["tactics"]:
        score = row["score"]
        row["band"] = ("strong" if score >= 75 else "moderate" if score >= 50 else
                       "thin" if score >= 25 else "blind")
    return summary
