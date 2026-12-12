"""Offline red-team knowledge pack.

A compact, curated set of attacker/defender heuristics used by the analyst when
no language model is available. Each skill maps an observation to the technique
it enables, the detection it should trigger, and the control that stops it.

This is the "skills library" the offline assistant reasons over — written so a
blue team can read exactly what the framework knows, with no black box.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Skill:
    key: str
    title: str
    mitre: List[str] = field(default_factory=list)
    technique: str = ""
    detection: str = ""
    control: str = ""
    next_steps: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)


SKILLS: Dict[str, Skill] = {
    "valid_accounts": Skill(
        key="valid_accounts",
        title="Valid accounts / credential abuse",
        mitre=["T1078"],
        technique="Use harvested usernames with default, sprayed or breached passwords "
                  "against SSO, VPN and mail portals.",
        detection="4625/4624 bursts per account, impossible-travel alerts, MFA fatigue prompts, "
                  "authentication from hosting/Tor ranges.",
        control="MFA everywhere, conditional access, lockout + smart lockout, breached-password "
                "screening, disable legacy auth protocols.",
        next_steps=["Enumerate the SSO/VPN portal", "Confirm lockout thresholds with the client",
                    "Test exactly one default pair per account, then stop"],
        tags=["credentials", "initial-access"],
    ),
    "exposed_service": Skill(
        key="exposed_service",
        title="Internet-exposed management service",
        mitre=["T1133", "T1021"],
        technique="Reach a database/cache/management API directly (Redis, Mongo, Elastic, "
                  "Docker, RDP, SMB) and use missing authentication.",
        detection="New inbound sessions to 6379/27017/9200/2375 from external ranges; "
                  "process trees spawning shells from DB services.",
        control="Default-deny ingress, management plane behind VPN/jump host, authentication "
                "enforced at the service, service inventory reconciled monthly.",
        next_steps=["Verify authentication is actually required", "Check version-based CVEs",
                    "Capture the auth-less proof, then disconnect"],
        tags=["exposure", "network"],
    ),
    "injection": Skill(
        key="injection",
        title="Injection to data access",
        mitre=["T1190"],
        technique="Turn SQL/command injection in the web tier into database read, file read, "
                  "or OS command execution.",
        detection="WAF matches on quote/union/sleep patterns, DB error pages in logs, "
                  "unusual outbound traffic from the app server.",
        control="Parameterised queries, argument arrays instead of shells, least-privilege DB "
                "and service accounts, verbose errors disabled.",
        next_steps=["Extract only schema + one row as proof", "Do not dump tables",
                    "Check whether the DB account can write files"],
        tags=["injection", "web"],
    ),
    "privesc": Skill(
        key="privesc",
        title="Local privilege escalation",
        mitre=["T1068", "T1548"],
        technique="Escalate from a service account to root/SYSTEM via sudo rules, SUID binaries, "
                  "capabilities, cron, kernel bugs.",
        detection="sudo invocations by service accounts, new root-owned processes from unusual "
                  "parents, pkexec/SUID execution, kernel exploit signatures.",
        control="Remove NOPASSWD, audit SUID/capabilities, patch kernel on the security channel, "
                "CIS hardening, EDR with tamper protection.",
        next_steps=["Record the exact command path", "Screenshot before/after id",
                    "Hand the technique to the SOC for detection"],
        tags=["privesc", "post-exploitation"],
    ),
    "lateral": Skill(
        key="lateral",
        title="Lateral movement",
        mitre=["T1021", "T1570"],
        technique="Reuse credentials or trust relationships to move to a higher-value host.",
        detection="SMB/RDP/WinRM connections between workstations, NTLM relay patterns, "
                  "service creation events (7045), PsExec artefacts.",
        control="Tiered admin model, LAPS, SMB signing + LDAP signing, disable NTLM where "
                "possible, network segmentation.",
        next_steps=["Map reachable hosts from the foothold", "Use the least-loud protocol",
                    "Stop before touching domain controllers unless explicitly scoped"],
        tags=["lateral", "ad"],
    ),
    "persistence": Skill(
        key="persistence",
        title="Persistence",
        mitre=["T1053", "T1543", "T1098"],
        technique="Establish durable access via scheduled tasks, services, authorized_keys or "
                  "account manipulation.",
        detection="New systemd units/cron entries, authorized_keys writes, service creation 7045, "
                  "new privileged accounts.",
        control="File integrity monitoring on autostart paths, signed-binary enforcement, "
                "config management drift alerts, EDR autostart rules.",
        next_steps=["Demonstrate persistence with the least invasive mechanism",
                    "Remove it and verify removal", "Give the exact artefact to the SOC"],
        tags=["persistence"],
    ),
    "c2": Skill(
        key="c2",
        title="Command & control channel",
        mitre=["T1071", "T1573"],
        technique="Maintain an interactive channel over HTTPS/DNS to prove egress filtering and "
                  "detection coverage.",
        detection="Beaconing periodicity, TLS JA3/JA4 anomalies, DNS TXT/NXDOMAIN bursts, "
                  "long-lived connections to new domains.",
        control="Egress allowlisting, TLS inspection, DNS sinkholes, beacon analytics in the "
                "NDR/SIEM, proxy categorisation.",
        next_steps=["Use a domain you own, registered for the engagement",
                    "Measure how long the beacon survives before an alert fires",
                    "Document detection latency — that is the deliverable"],
        tags=["c2", "egress"],
    ),
    "takeover": Skill(
        key="takeover",
        title="Subdomain takeover",
        mitre=["T1584"],
        technique="Claim a dangling cloud resource referenced by a DNS record.",
        detection="DNS records pointing at unclaimed provider names; monitoring of CNAME targets.",
        control="CNAME hygiene checks in CI, provider-integrated takeover monitoring, DNS "
                "inventory with owners.",
        next_steps=["Confirm the provider error page", "Do NOT claim the resource without written "
                    "approval", "Report and recommend record removal"],
        tags=["takeover", "dns"],
    ),
    "cors": Skill(
        key="cors",
        title="Cross-origin data theft",
        mitre=["T1185", "T1539"],
        technique="Read authenticated API responses from an attacker page via permissive CORS.",
        detection="Requests with unexpected Origin headers, ACAO reflecting arbitrary origins.",
        control="Strict origin allowlist, never wildcard with credentials, short session lifetimes.",
        next_steps=["Build a harmless PoC page", "Show which data is readable",
                    "Recommend allowlist implementation"],
        tags=["cors", "web"],
    ),
    "logging_gap": Skill(
        key="logging_gap",
        title="Detection blind spot",
        mitre=["T1562.002", "T1070"],
        technique="Operate in a blind spot where no telemetry exists — the real risk is the gap, "
                  "not the technique.",
        detection="Absence of expected events: no auditd, no 4624 forwarding, no DNS logging.",
        control="auditd with CIS rules, centralised SIEM with retention, FIM on persistence paths, "
                "purple-team validation cadence.",
        next_steps=["List which of your actions produced zero telemetry",
                    "Close those gaps first — they matter more than the finding",
                    "Re-run the same actions after fixes to prove coverage"],
        tags=["detection", "blue-team"],
    ),
}


def for_tags(tags: List[str]) -> List[Skill]:
    """Resolve the skills relevant to a finding's tag set."""
    resolved: List[Skill] = []
    seen = set()
    for tag in tags:
        skill = SKILLS.get(tag)
        if skill and skill.key not in seen:
            resolved.append(skill)
            seen.add(skill.key)
    # map a few phase terms onto skills
    aliases = {
        "gaining_access": "injection",
        "privilege_escalation": "privesc",
        "maintaining_access": "persistence",
        "reconnaissance": "takeover",
        "vulnerability_analysis": "injection",
        "scanning": "exposed_service",
    }
    for tag in tags:
        key = aliases.get(tag)
        if key and key not in seen:
            resolved.append(SKILLS[key])
            seen.add(key)
    return resolved


def mitre_coverage(tags: List[str]) -> List[str]:
    techniques = set()
    for skill in for_tags(tags):
        techniques.update(skill.mitre)
    return sorted(techniques)


def brief() -> str:
    """One-paragraph summary of the pack, used in prompts and docs."""
    return (
        f"{len(SKILLS)} offline skills covering "
        + ", ".join(sorted({s.title for s in SKILLS.values()})[:8])
        + ". Each maps technique → detection → control."
    )
