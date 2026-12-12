"""Core data models for Hornet.

Everything is a dataclass so the whole framework stays dependency-light and
serialises cleanly to JSON without extra tooling.
"""
from __future__ import annotations

import enum
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


# --------------------------------------------------------------------------- #
#  Severity / CVSS
# --------------------------------------------------------------------------- #
class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[self.value]

    @property
    def color(self) -> str:
        return {
            "critical": "#b3123f",
            "high": "#e8590c",
            "medium": "#d6a400",
            "low": "#2f7ed8",
            "info": "#6b7785",
        }[self.value]

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @classmethod
    def parse(cls, value: Any) -> "Severity":
        if isinstance(value, Severity):
            return value
        text = str(value or "").strip().lower()
        alias = {
            "crit": cls.CRITICAL, "severe": cls.CRITICAL,
            "moderate": cls.MEDIUM, "med": cls.MEDIUM,
            "informational": cls.INFO, "none": cls.INFO,
        }
        if text in alias:
            return alias[text]
        try:
            return cls(text)
        except ValueError:
            return cls.INFO


class Phase(str, enum.Enum):
    """The ten canonical red-team phases plus orchestration extras."""

    RECON = "reconnaissance"
    SCANNING = "scanning"
    ENUMERATION = "enumeration"
    VULN_ANALYSIS = "vulnerability_analysis"
    EXPLOITATION = "gaining_access"
    PRIVESC = "privilege_escalation"
    PERSISTENCE = "maintaining_access"
    COVERING = "covering_tracks"
    REPORTING = "reporting"
    REMEDIATION = "remediation"
    LATERAL = "lateral_movement"
    OSINT = "osint"


PHASE_ORDER: List[Phase] = [
    Phase.RECON,
    Phase.SCANNING,
    Phase.ENUMERATION,
    Phase.VULN_ANALYSIS,
    Phase.EXPLOITATION,
    Phase.PRIVESC,
    Phase.PERSISTENCE,
    Phase.COVERING,
    Phase.REPORTING,
    Phase.REMEDIATION,
]

PHASE_LABELS = {
    Phase.RECON: ("01", "Reconnaissance", "Passive & active target discovery"),
    Phase.SCANNING: ("02", "Scanning", "Port, service and technology mapping"),
    Phase.ENUMERATION: ("03", "Enumeration", "Users, shares, DNS, banners, content"),
    Phase.VULN_ANALYSIS: ("04", "Vulnerability Analysis", "CVE / CVSS / misconfiguration triage"),
    Phase.EXPLOITATION: ("05", "Gaining Access", "Validated exploitation attempts"),
    Phase.PRIVESC: ("06", "Privilege Escalation", "Local privilege escalation paths"),
    Phase.PERSISTENCE: ("07", "Maintaining Access", "Persistence & tunnelling (controlled)"),
    Phase.COVERING: ("08", "Covering Tracks", "Cleanup & artefact removal verification"),
    Phase.REPORTING: ("09", "Reporting", "Findings, risk, evidence, deliverable"),
    Phase.REMEDIATION: ("10", "Remediation", "Hardening plan for the blue team"),
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
#  Findings
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    """A single security finding, shaped after OWASP/NIST reporting schemas."""

    title: str
    severity: Severity = Severity.INFO
    phase: Phase = Phase.RECON
    description: str = ""
    asset: str = ""
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    cve: List[str] = field(default_factory=list)
    cwe: List[str] = field(default_factory=list)
    cvss_vector: str = ""
    cvss_score: float = 0.0
    confidence: str = "medium"          # low | medium | high | confirmed
    tool: str = ""
    tags: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)
    id: str = ""

    def __post_init__(self) -> None:
        # Both fields accept a plain string as well as the enum: findings are rebuilt from JSON
        # and constructed by helper modules, and a mismatch here must not raise mid-report.
        self.severity = Severity.parse(self.severity)
        if not isinstance(self.phase, Phase):
            self.phase = Phase(str(getattr(self.phase, "value", self.phase)))
        if not self.id:
            digest = hashlib.sha1(
                f"{self.title}|{self.asset}|{self.phase.value}".encode()
            ).hexdigest()[:8]
            self.id = f"RS-{digest.upper()}"
        if self.cvss_score and not self.cvss_vector:
            self.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    @property
    def sort_key(self) -> tuple:
        return (self.severity.rank, self.cvss_score)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["phase"] = self.phase.value
        return data


@dataclass
class Evidence:
    kind: str = "command"              # command | output | screenshot | note
    label: str = ""
    content: str = ""
    timestamp: str = field(default_factory=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
#  Target / host model
# --------------------------------------------------------------------------- #
@dataclass
class Port:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""

    @property
    def label(self) -> str:
        svc = self.service or "unknown"
        if self.product:
            svc = f"{svc} ({self.product}{' ' + self.version if self.version else ''})"
        return f"{self.port}/{self.protocol} {svc}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Host:
    address: str
    hostname: str = ""
    os_hint: str = ""
    ports: List[Port] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def add_port(self, port: Port) -> None:
        for existing in self.ports:
            if existing.port == port.port and existing.protocol == port.protocol:
                if port.service and not existing.service:
                    existing.service = port.service
                if port.version and not existing.version:
                    existing.version = port.version
                    existing.product = port.product
                return
        self.ports.append(port)

    @property
    def open_ports(self) -> List[Port]:
        return [p for p in self.ports if p.state == "open"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "hostname": self.hostname,
            "os_hint": self.os_hint,
            "technologies": self.technologies,
            "notes": self.notes,
            "ports": [p.to_dict() for p in self.ports],
        }


@dataclass
class Target:
    value: str
    kind: str = "auto"                 # domain | ip | cidr | url | auto
    resolved: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_url(self) -> bool:
        return self.value.startswith(("http://", "https://"))

    @property
    def host(self) -> str:
        """Hostname/IP only — always strips scheme, path, port and credentials."""
        if self.is_url:
            from urllib.parse import urlparse

            return urlparse(self.value).hostname or self.value
        raw = self.value.split("/")[0].split("@")[-1]
        if raw.startswith("["):                      # [2001:db8::1]:443
            return raw.split("]")[0].lstrip("[")
        if raw.count(":") == 1:
            return raw.split(":")[0]
        return raw

    @property
    def port(self) -> Optional[int]:
        """Explicit port embedded in the target value, if any."""
        from urllib.parse import urlparse

        try:
            if self.is_url:
                return urlparse(self.value).port
            raw = self.value.split("/")[0].split("@")[-1]
            if raw.startswith("[") and "]" in raw:
                tail = raw.split("]", 1)[1]
                return int(tail.lstrip(":")) if tail.lstrip(":") else None
            if raw.count(":") == 1 and raw.split(":")[1].isdigit():
                return int(raw.split(":")[1])
        except (ValueError, TypeError):
            return None
        return None

    @property
    def base_url(self) -> str:
        if self.is_url:
            return self.value.rstrip("/")
        scheme = "https" if self.port in (443, 8443) else "http"
        return f"{scheme}://{self.value}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
#  Phase / campaign results
# --------------------------------------------------------------------------- #
@dataclass
class PhaseResult:
    phase: Phase
    status: str = "pending"            # pending | running | ok | partial | skipped | failed
    started: str = field(default_factory=utcnow)
    finished: str = ""
    duration: float = 0.0
    findings: List[Finding] = field(default_factory=list)
    commands: List[Dict[str, str]] = field(default_factory=list)
    summary: str = ""
    error: str = ""
    artifacts: List[str] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def log_command(self, cmd: str, purpose: str = "", output: str = "") -> None:
        self.commands.append(
            {"cmd": cmd, "purpose": purpose, "output": output[:4000], "at": utcnow()}
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase.value,
            "status": self.status,
            "started": self.started,
            "finished": self.finished,
            "duration": round(self.duration, 2),
            "summary": self.summary,
            "error": self.error,
            "artifacts": self.artifacts,
            "commands": self.commands,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class Campaign:
    """A complete engagement: scope + phases + findings + metadata."""

    name: str
    target: Target
    profile: str = "standard"
    operator: str = "operator"
    authorization_ref: str = ""
    started: str = field(default_factory=utcnow)
    finished: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    phases: List[PhaseResult] = field(default_factory=list)
    hosts: List[Host] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    ai_summary: str = ""
    ai_remediation: str = ""

    # ------------------------------------------------------------------ #
    def phase(self, phase: Phase) -> Optional[PhaseResult]:
        for result in self.phases:
            if result.phase == phase:
                return result
        return None

    def ensure_phase(self, phase: Phase) -> PhaseResult:
        result = self.phase(phase)
        if result is None:
            result = PhaseResult(phase=phase)
            self.phases.append(result)
        return result

    def add_finding(self, finding: Finding) -> Finding:
        if finding not in self.findings:
            self.findings.append(finding)
        result = self.ensure_phase(finding.phase)
        result.add_finding(finding)
        return finding

    def host(self, address: str) -> Host:
        for host in self.hosts:
            if host.address == address:
                return host
        host = Host(address=address)
        self.hosts.append(host)
        return host

    @property
    def severity_counts(self) -> Dict[str, int]:
        # Findings arriving from JSON carry a plain string; normalise once here so every consumer
        # (reports, dashboards, regression history) sees the same shape.
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[Severity.parse(finding.severity).value] += 1
        return counts

    @property
    def risk_score(self) -> float:
        """0-100 weighted exposure score used on the report cover."""
        weights = {"critical": 40, "high": 15, "medium": 5, "low": 1.5, "info": 0}
        raw = sum(weights[Severity.parse(f.severity).value] for f in self.findings)
        return round(min(100.0, raw), 1)

    @property
    def open_port_count(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)

    def duration_seconds(self) -> float:
        return sum(p.duration for p in self.phases)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "target": self.target.to_dict(),
            "profile": self.profile,
            "operator": self.operator,
            "authorization_ref": self.authorization_ref,
            "started": self.started,
            "finished": self.finished,
            "metadata": self.metadata,
            "ai_summary": self.ai_summary,
            "ai_remediation": self.ai_remediation,
            "risk_score": self.risk_score,
            "severity_counts": self.severity_counts,
            "hosts": [h.to_dict() for h in self.hosts],
            "phases": [p.to_dict() for p in self.phases],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Campaign":
        target = Target(**{k: data["target"].get(k) for k in ("value", "kind", "resolved", "meta")})
        campaign = cls(
            name=data.get("name", "engagement"),
            target=target,
            profile=data.get("profile", "standard"),
            operator=data.get("operator", "operator"),
            authorization_ref=data.get("authorization_ref", ""),
            started=data.get("started", utcnow()),
            finished=data.get("finished", ""),
            id=data.get("id", uuid.uuid4().hex[:12]),
            metadata=data.get("metadata", {}),
            ai_summary=data.get("ai_summary", ""),
            ai_remediation=data.get("ai_remediation", ""),
        )
        for host_data in data.get("hosts", []):
            host = Host(
                address=host_data["address"],
                hostname=host_data.get("hostname", ""),
                os_hint=host_data.get("os_hint", ""),
                technologies=host_data.get("technologies", []),
                notes=host_data.get("notes", []),
            )
            for port_data in host_data.get("ports", []):
                host.ports.append(Port(**port_data))
            campaign.hosts.append(host)
        for phase_data in data.get("phases", []):
            result = PhaseResult(
                phase=Phase(phase_data["phase"]),
                status=phase_data.get("status", "pending"),
                started=phase_data.get("started", ""),
                finished=phase_data.get("finished", ""),
                duration=phase_data.get("duration", 0.0),
                summary=phase_data.get("summary", ""),
                error=phase_data.get("error", ""),
                artifacts=phase_data.get("artifacts", []),
                commands=phase_data.get("commands", []),
            )
            for finding_data in phase_data.get("findings", []):
                finding_data = dict(finding_data)
                finding_data["severity"] = Severity.parse(finding_data.get("severity"))
                finding_data["phase"] = Phase(finding_data["phase"])
                result.findings.append(Finding(**finding_data))
            campaign.phases.append(result)
        for finding_data in data.get("findings", []):
            finding_data = dict(finding_data)
            finding_data["severity"] = Severity.parse(finding_data.get("severity"))
            finding_data["phase"] = Phase(finding_data["phase"])
            existing = {f.id for f in campaign.findings}
            if finding_data.get("id") not in existing:
                campaign.findings.append(Finding(**finding_data))
        return campaign


@dataclass
class ToolInvocation:
    """Bookkeeping entry for every external command the framework runs."""

    tool: str
    command: List[str]
    purpose: str = ""
    returncode: int = 0
    duration: float = 0.0
    stdout: str = ""
    stderr: str = ""
    started_at: float = field(default_factory=time.time)
    dry_run: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.dry_run

    def shell(self) -> str:
        return " ".join(self.command)
