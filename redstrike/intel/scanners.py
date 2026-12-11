"""Commercial & enterprise vulnerability scanner integration.

Two integration styles, both first-class:

  **Ingestion** (works everywhere, no licence needed at runtime)
      A scanner someone already runs produces an export; RedStrike parses it,
      normalises it to :class:`Finding`, enriches with the offline CVE KB,
      de-duplicates against its own findings, and folds it into the report.
      Supported: Nessus (.nessus), Qualys VM (XML), OpenVAS/GVM (XML),
      Nexpose/InsightVM (XML + CSV), Burp Suite (XML), Acunetix (XML),
      Nuclei (JSONL), Snyk (JSON), DefectDojo (generic JSON).

  **Live API** (optional, when reachable and licensed)
      Nessus / Tenable.sc, Qualys VMDR, Greenbone (GVM), DefectDojo.
      Credentials come from the environment, never the config file:
        REDSTRIKE_NESSUS_URL / _ACCESS_KEY / _SECRET_KEY
        REDSTRIKE_QUALYS_URL / _USERNAME / _PASSWORD
        REDSTRIKE_GVM_SOCKET or _HOST/_PORT + _USERNAME/_PASSWORD
        REDSTRIKE_DEFECTDOJO_URL / _API_KEY

Why both: most red teams do not own a Nessus licence but always receive the
client's scan export. Ingestion turns "the client's scanner output" into
correlated, scored, report-ready findings without a single API call.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from ..models import Finding, Phase, Severity


# --------------------------------------------------------------------------- #
#  Format detection
# --------------------------------------------------------------------------- #
def detect(path: Path) -> str:
    """Guess the scanner format from the file content."""
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:4000]
    except OSError:
        return "unknown"
    lowered = head.lower()
    if "<NessusClientData_v2" in head:
        return "nessus"
    if "qualys" in lowered and head.lstrip().startswith("<"):
        return "qualys"
    if head.lstrip().startswith("<") and re.search(r"<vuln\b|<vulnerability\b|<qid\b", head, re.I) \
            and not re.search(r"<report\b", head, re.I):
        return "qualys"
    if "<get_reports_response" in head or "<report " in head and "greenbone" in lowered:
        return "openvas"
    if "<NexposeReport" in head or "nexpose" in lowered:
        return "nexpose"
    if "<issues" in head or ("burp" in lowered and "<issue>" in lowered):
        return "burp"
    if "acunetix" in lowered:
        return "acunetix"
    stripped = head.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        if '"packageName"' in head or '"snyk' in lowered or '"packageManager"' in head:
            return "snyk"
        if '"template-id"' in head or '"templateID"' in head:
            return "nuclei"
        if '"vulnerabilities"' in head and '"cvssScore"' in head:
            return "snyk"
        if '"findings"' in head and '"severity"' in head:
            return "defectdojo-json"
        if '"template-id"' in head:
            return "nuclei"
        return "defectdojo-json"
    if head.startswith("Plugin ID") or "cvss" in lowered.split("\n")[0]:
        return "csv"
    return "unknown"


# --------------------------------------------------------------------------- #
#  Normalised result
# --------------------------------------------------------------------------- #
@dataclass
class ScannerResult:
    source: str
    findings: List[Finding] = field(default_factory=list)
    hosts: List[str] = field(default_factory=list)
    scanned_at: str = ""
    raw_count: int = 0
    errors: List[str] = field(default_factory=list)

    def summary(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return {
            "source": self.source,
            "findings": len(self.findings),
            "raw_items": self.raw_count,
            "hosts": len(self.hosts),
            "severity": counts,
            "scanned_at": self.scanned_at,
            "errors": self.errors,
        }


SEVERITY_WORDS = {
    "critical": Severity.CRITICAL, "4": Severity.CRITICAL, "urgent": Severity.CRITICAL,
    "high": Severity.HIGH, "3": Severity.HIGH, "serious": Severity.HIGH,
    "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM, "2": Severity.MEDIUM,
    "low": Severity.LOW, "1": Severity.LOW, "minor": Severity.LOW,
    "info": Severity.INFO, "informational": Severity.INFO, "0": Severity.INFO,
    "none": Severity.INFO, "log": Severity.INFO,
}


def _severity(value: Any, score: float = 0.0) -> Severity:
    if isinstance(value, Severity):
        return value
    text = str(value or "").strip().lower()
    if text in SEVERITY_WORDS:
        return SEVERITY_WORDS[text]
    if score:
        return Severity.from_score(score)
    return Severity.INFO


def _float(value: Any, default: float = 0.0) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def _cves(*values: Any) -> List[str]:
    found: List[str] = []
    for value in values:
        if not value:
            continue
        items = value if isinstance(value, (list, tuple, set)) else re.split(r"[,;\s]+", str(value))
        for item in items:
            match = re.search(r"CVE-\d{4}-\d{4,7}", str(item).upper())
            if match:
                found.append(match.group(0))
    return sorted(set(found))


def _clean(text: Any, limit: int = 4000) -> str:
    if text is None:
        return ""
    return re.sub(r"\n{3,}", "\n\n", str(text)).strip()[:limit]


# --------------------------------------------------------------------------- #
#  Nessus
# --------------------------------------------------------------------------- #
def parse_nessus(path: Path) -> ScannerResult:
    result = ScannerResult(source="nessus")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        result.errors.append(f"invalid nessus XML: {exc}")
        return result

    for report in root.iter("Report"):
        result.scanned_at = report.get("name", "")
        for host_el in report.findall("ReportHost"):
            host = host_el.get("name", "")
            if host and host not in result.hosts:
                result.hosts.append(host)
            for item in host_el.findall("ReportItem"):
                result.raw_count += 1
                score = _float(
                    item.get("cvss3_base_score") or item.get("cvss_base_score")
                    or item.findtext("cvss3_base_score") or item.findtext("cvss_base_score")
                    or (item.find("cvss3") is not None and item.find("cvss3").get("base_score"))
                    or (item.find("cvss") is not None and item.find("cvss").get("base_score"))
                )
                severity = _severity(item.get("severity"), score)
                plugin = item.get("pluginID", "")
                title = item.get("pluginName", "Nessus finding")
                port = item.get("port", "")
                protocol = item.get("protocol", "tcp")
                asset = f"{host}:{port}/{protocol}" if port else host

                plugin_output = _clean(item.findtext("plugin_output"))
                solution = _clean(item.findtext("solution"))
                synopsis = _clean(item.findtext("synopsis"))
                description = _clean(item.findtext("description"))
                risk = _clean(item.findtext("risk_factor"))
                cves = _cves(
                    item.findtext("cve"),
                    [c.text for c in item.findall("cve")],
                    [r.text for r in item.findall("see_also")],
                )
                refs = [r.text for r in item.findall("see_also") if r.text]

                if not solution:
                    solution = "Apply the vendor patch referenced by the plugin."

                result.findings.append(
                    Finding(
                        title=_clean(title, 240),
                        severity=severity,
                        phase=Phase.VULN_ANALYSIS,
                        description=synopsis or description or f"Nessus plugin {plugin}",
                        asset=asset,
                        evidence=plugin_output or f"Plugin {plugin} reported {risk or severity.value}",
                        impact=(f"Risk factor: {risk}. " if risk else "")
                               + "See plugin description for the full impact.",
                        remediation=solution,
                        cve=cves,
                        cvss_score=score,
                        references=refs[:6],
                        confidence="high",
                        tool=f"nessus/plugin-{plugin}",
                        tags=["nessus", "commercial-scanner"] + (["cve"] if cves else []),
                        extra={"scanner": "nessus", "plugin_id": plugin,
                               "family": item.get("pluginFamily", "")},
                    )
                )
    return result


# --------------------------------------------------------------------------- #
#  Qualys VM
# --------------------------------------------------------------------------- #
def parse_qualys(path: Path) -> ScannerResult:
    result = ScannerResult(source="qualys")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        result.errors.append(f"invalid qualys XML: {exc}")
        return result

    for host_el in root.iter():
        tag = host_el.tag.lower()
        if not (tag.endswith("ip") or tag.endswith("host") or tag == "asset"):
            continue
        host = host_el.get("value") or host_el.get("name") or (host_el.text or "").strip()
        if host and re.match(r"^[0-9a-fA-F.:]+$|^[\w.-]+$", host) and host not in result.hosts:
            result.hosts.append(host)

    for vuln in root.iter():
        tag = vuln.tag.lower()
        has_children = len(list(vuln)) > 0
        if tag not in {"vuln", "detection", "vulnerability", "assetvuln"} and not (
            tag == "qid" and has_children
        ):
            continue
        qid = vuln.get("number") or vuln.get("qid") or vuln.findtext("qid") or ""
        title = ""
        for child in vuln.iter():
            if child.tag.lower() in {"title", "qid_title", "name"} and child.text:
                title = child.text.strip()
                break
        if not title:
            continue
        result.raw_count += 1
        severity = _severity(vuln.get("severity"))
        cves = _cves([c.text for c in vuln if c.tag.lower() == "cve"])
        asset = ""
        parent_host = result.hosts[0] if result.hosts else ""
        for child in vuln.iter():
            if child.tag.lower() in {"ip", "host"} and (child.get("value") or child.text):
                asset = child.get("value") or (child.text or "").strip()
                break
        asset = asset or parent_host
        result.findings.append(
            Finding(
                title=_clean(title, 240),
                severity=severity,
                phase=Phase.VULN_ANALYSIS,
                description=_clean(vuln.findtext("diagnosis") or title),
                asset=asset or "unknown",
                evidence=_clean(vuln.findtext("result") or f"QID {qid}"),
                impact=_clean(vuln.findtext("consequence")) or "See Qualys knowledge base entry.",
                remediation=_clean(vuln.findtext("solution")) or "Apply the vendor patch.",
                cve=cves,
                confidence="high",
                tool=f"qualys/qid-{qid}",
                tags=["qualys", "commercial-scanner"] + (["cve"] if cves else []),
                extra={"scanner": "qualys", "qid": qid},
            )
        )
    return result


# --------------------------------------------------------------------------- #
#  OpenVAS / GVM
# --------------------------------------------------------------------------- #
def parse_openvas(path: Path) -> ScannerResult:
    result = ScannerResult(source="openvas")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        result.errors.append(f"invalid openvas XML: {exc}")
        return result

    for result_el in root.iter("result"):
        result.raw_count += 1
        host = _clean(result_el.findtext("host"), 120)
        if host and host not in result.hosts:
            result.hosts.append(host)
        name = _clean(result_el.findtext("name"), 240) or "OpenVAS finding"
        score = _float(result_el.findtext("severity"))
        cves = _cves(result_el.findtext("nvt/refs"))
        nvt = result_el.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        result.findings.append(
            Finding(
                title=name,
                severity=_severity(result_el.findtext("threat"), score),
                phase=Phase.VULN_ANALYSIS,
                description=_clean(result_el.findtext("description")) or name,
                asset=host or "unknown",
                evidence=_clean(result_el.findtext("description"))[:3000],
                impact=_clean(result_el.findtext("impact")) or "See NVT description.",
                remediation=_clean(result_el.findtext("solution")) or "Apply the vendor patch.",
                cve=cves,
                cvss_score=score,
                confidence="high",
                tool=f"openvas/nvt-{oid}" if oid else "openvas",
                tags=["openvas", "commercial-scanner"] + (["cve"] if cves else []),
                extra={"scanner": "openvas", "nvt": oid, "port": result_el.findtext("port", "")},
            )
        )
    return result


# --------------------------------------------------------------------------- #
#  Burp Suite
# --------------------------------------------------------------------------- #
def parse_burp(path: Path) -> ScannerResult:
    result = ScannerResult(source="burp")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        result.errors.append(f"invalid burp XML: {exc}")
        return result

    for issue in root.iter("issue"):
        result.raw_count += 1
        url = _clean(issue.findtext("location"), 400)
        severity = _severity(issue.findtext("severity"))
        confidence = (_clean(issue.findtext("confidence")) or "certain").lower()
        result.findings.append(
            Finding(
                title=_clean(issue.findtext("name"), 240) or "Burp finding",
                severity=severity,
                phase=Phase.VULN_ANALYSIS,
                description=_clean(issue.findtext("issueBackground")),
                asset=url or "unknown",
                evidence=_clean(
                    "\n\n".join(
                        filter(None, [
                            issue.findtext("issueDetail"),
                            "\n".join(
                                f"{h.findtext('request')[:1500]}\n---\n{h.findtext('response')[:1500]}"
                                for h in issue.findall("requestresponse")[:1]
                            ),
                        ])
                    )
                ),
                impact=_clean(issue.findtext("issueBackground")) or "See Burp issue description.",
                remediation=_clean(issue.findtext("remediationBackground"))
                            or "See Burp remediation guidance.",
                confidence="high" if confidence in ("certain", "firm") else "medium",
                references=[r.text for r in issue.findall("remediationDetail") if r.text][:4],
                tool="burp",
                tags=["burp", "commercial-scanner", "web"],
                extra={"scanner": "burp", "type": issue.get("type", "")},
            )
        )
        if url and url not in result.hosts:
            result.hosts.append(url)
    return result


# --------------------------------------------------------------------------- #
#  Acunetix
# --------------------------------------------------------------------------- #
def parse_acunetix(path: Path) -> ScannerResult:
    result = ScannerResult(source="acunetix")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        # Acunetix also ships JSON exports
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            result.errors.append(f"unreadable acunetix export: {exc}")
            return result
        for vuln in payload.get("vulnerabilities", []):
            result.raw_count += 1
            severity = _severity(vuln.get("severity"))
            result.findings.append(
                Finding(
                    title=_clean(vuln.get("vt_name") or vuln.get("name"), 240),
                    severity=severity,
                    phase=Phase.VULN_ANALYSIS,
                    description=_clean(vuln.get("description")),
                    asset=_clean(vuln.get("affects_url") or vuln.get("url")),
                    evidence=_clean(vuln.get("details") or vuln.get("evidence")),
                    impact=_clean(vuln.get("impact")) or "See Acunetix advisory.",
                    remediation=_clean(vuln.get("recommendation")) or "See vendor guidance.",
                    cvss_score=_float(vuln.get("cvss_score") or vuln.get("cvss3")),
                    tool="acunetix",
                    tags=["acunetix", "commercial-scanner", "web"],
                    extra={"scanner": "acunetix"},
                )
            )
        return result

    for vuln in root.iter():
        if vuln.tag.lower() not in {"vulnerability", "scanresult"}:
            continue
        result.raw_count += 1
        name = vuln.findtext("Name") or vuln.findtext("name") or "Acunetix finding"
        url = vuln.findtext("AffectsUrl") or vuln.findtext("url") or ""
        severity = _severity(vuln.findtext("Severity") or vuln.findtext("severity"))
        result.findings.append(
            Finding(
                title=_clean(name, 240),
                severity=severity,
                phase=Phase.VULN_ANALYSIS,
                description=_clean(vuln.findtext("Description")),
                asset=_clean(url),
                evidence=_clean(vuln.findtext("Details") or vuln.findtext("Details_attack")),
                impact=_clean(vuln.findtext("Impact")) or "See Acunetix advisory.",
                remediation=_clean(vuln.findtext("Recommendation")) or "See vendor guidance.",
                tool="acunetix",
                tags=["acunetix", "commercial-scanner", "web"],
                extra={"scanner": "acunetix"},
            )
        )
        if url:
            result.hosts.append(url)
    return result


# --------------------------------------------------------------------------- #
#  Nexpose / InsightVM
# --------------------------------------------------------------------------- #
def parse_nexpose(path: Path) -> ScannerResult:
    result = ScannerResult(source="nexpose")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        result.errors.append(f"invalid nexpose XML: {exc}")
        return result

    for node in root.iter():
        if node.tag.lower() not in {"vulnerability", "finding"}:
            continue
        result.raw_count += 1
        severity = _severity(node.get("severity"))
        cves = _cves(node.get("cveid"), [c.text for c in node if c.tag.lower() == "cve"])
        title = node.get("title") or node.findtext("title") or node.get("id") or "Nexpose finding"
        ip = node.get("ip") or node.findtext("ip") or ""
        port = node.get("port") or ""
        result.findings.append(
            Finding(
                title=_clean(title, 240),
                severity=severity,
                phase=Phase.VULN_ANALYSIS,
                description=_clean(node.findtext("description") or node.get("description")),
                asset=f"{ip}:{port}" if port else (ip or "unknown"),
                evidence=_clean(node.findtext("proof") or node.get("proof")),
                impact=_clean(node.findtext("riskScore") and f"Risk score {node.findtext('riskScore')}")
                       or "See Nexpose advisory.",
                remediation=_clean(node.findtext("solution") or node.get("solution"))
                            or "Apply the vendor patch.",
                cve=cves,
                cvss_score=_float(node.get("cvssScore") or node.get("cvss_score")),
                tool="nexpose",
                tags=["nexpose", "commercial-scanner"] + (["cve"] if cves else []),
                extra={"scanner": "nexpose"},
            )
        )
        if ip and ip not in result.hosts:
            result.hosts.append(ip)
    return result


# --------------------------------------------------------------------------- #
#  Nuclei / Snyk / DefectDojo JSON
# --------------------------------------------------------------------------- #
def parse_nuclei_jsonl(path: Path) -> ScannerResult:
    result = ScannerResult(source="nuclei")
    text = path.read_text(encoding="utf-8", errors="replace")
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if not records and text.lstrip().startswith(("[", "{")):
        try:
            payload = json.loads(text)
            records = payload if isinstance(payload, list) else [payload]
        except json.JSONDecodeError:
            result.errors.append("no parseable JSON records")
            return result

    for item in records:
        info = item.get("info", {}) or {}
        classification = info.get("classification", {}) or {}
        result.raw_count += 1
        result.findings.append(
            Finding(
                title=_clean(info.get("name") or item.get("template-id"), 240),
                severity=_severity(info.get("severity"),
                                   _float(classification.get("cvss-score"))),
                phase=Phase.VULN_ANALYSIS,
                description=_clean(info.get("description")),
                asset=_clean(item.get("matched-at") or item.get("host")),
                evidence=_clean(item.get("matcher-name") or item.get("extracted-results")),
                remediation=_clean(info.get("remediation")) or "See template documentation.",
                cve=_cves(classification.get("cve-id")),
                cwe=_cves(classification.get("cwe-id")),
                cvss_score=_float(classification.get("cvss-score")),
                confidence="high",
                tool="nuclei",
                tags=["nuclei"] + list(info.get("tags", []))[:5],
                extra={"scanner": "nuclei"},
            )
        )
        host = item.get("host")
        if host and host not in result.hosts:
            result.hosts.append(host)
    return result


def parse_snyk(path: Path) -> ScannerResult:
    result = ScannerResult(source="snyk")
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        result.errors.append(f"invalid snyk JSON: {exc}")
        return result

    vulns = payload.get("vulnerabilities") or []
    for item in vulns:
        result.raw_count += 1
        severity = _severity(item.get("severity"))
        package = ", ".join(
            filter(None, [(item.get("packageName") or ""), (item.get("version") or "")])
        )
        result.findings.append(
            Finding(
                title=_clean(item.get("title") or "Snyk finding", 240),
                severity=severity,
                phase=Phase.VULN_ANALYSIS,
                description=_clean(item.get("description")),
                asset=_clean(package or payload.get("projectName", "dependency")),
                evidence=_clean(json.dumps(item.get("identifiers", {}))[:2000]),
                impact=_clean(item.get("impact")) or "Vulnerable dependency in use.",
                remediation=_clean(item.get("remediation"))
                            or f"Upgrade {item.get('packageName', 'the package')}.",
                cve=_cves(item.get("identifiers", {}).get("CVE")
                          or item.get("identifiers", {}).get("cve")),
                cvss_score=_float((item.get("cvssScore") or 0)),
                confidence="high",
                tool="snyk",
                tags=["snyk", "sca", "dependency"],
                extra={"scanner": "snyk", "package": item.get("packageName", "")},
            )
        )
    return result


def parse_defectdojo(path: Path) -> ScannerResult:
    result = ScannerResult(source="defectdojo")
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        result.errors.append(f"invalid DefectDojo JSON: {exc}")
        return result
    items = payload.get("findings") or (payload if isinstance(payload, list) else [])
    if isinstance(payload, dict) and "results" in payload:
        items = payload["results"]
    for item in items:
        if not isinstance(item, dict):
            continue
        result.raw_count += 1
        result.findings.append(
            Finding(
                title=_clean(item.get("title") or item.get("name"), 240),
                severity=_severity(item.get("severity")),
                phase=Phase.VULN_ANALYSIS,
                description=_clean(item.get("description")),
                asset=_clean(item.get("host") or item.get("endpoint") or item.get("url")),
                evidence=_clean(item.get("evidence") or item.get("steps_to_reproduce")),
                impact=_clean(item.get("impact")) or "See DefectDojo record.",
                remediation=_clean(item.get("mitigation")) or "See DefectDojo record.",
                cve=_cves(item.get("cve"), item.get("vuln_id_from_tool")),
                cvss_score=_float(item.get("cvssv3_score") or item.get("cvss_score")),
                tool="defectdojo",
                tags=["defectdojo", "aggregated"],
                extra={"scanner": "defectdojo", "test": item.get("test")},
            )
        )
    return result


# --------------------------------------------------------------------------- #
#  Generic CSV (Qualys/Nexpose/Nessus tabular exports)
# --------------------------------------------------------------------------- #
def parse_csv_generic(path: Path) -> ScannerResult:
    result = ScannerResult(source="csv")
    text = path.read_text(encoding="utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        lowered = {str(k).strip().lower(): v for k, v in row.items() if k}
        title = (lowered.get("title") or lowered.get("name") or lowered.get("vulnerability")
                 or lowered.get("plugin name") or lowered.get("qid title"))
        if not title:
            continue
        result.raw_count += 1
        score = _float(lowered.get("cvss") or lowered.get("cvss3") or lowered.get("cvss score"))
        result.findings.append(
            Finding(
                title=_clean(title, 240),
                severity=_severity(lowered.get("severity") or lowered.get("risk"), score),
                phase=Phase.VULN_ANALYSIS,
                description=_clean(lowered.get("description") or lowered.get("synopsis")),
                asset=_clean(lowered.get("host") or lowered.get("ip") or lowered.get("asset")
                             or lowered.get("dns name")),
                evidence=_clean(lowered.get("evidence") or lowered.get("plugin output")),
                impact=_clean(lowered.get("impact")) or "See scanner record.",
                remediation=_clean(lowered.get("solution") or lowered.get("remediation"))
                            or "Apply the vendor patch.",
                cve=_cves(lowered.get("cve")),
                cvss_score=score,
                tool="csv-import",
                tags=["csv", "scanner-import"] + (["cve"] if lowered.get("cve") else []),
                extra={"scanner": "csv"},
            )
        )
    return result


PARSERS = {
    "nessus": parse_nessus,
    "qualys": parse_qualys,
    "openvas": parse_openvas,
    "burp": parse_burp,
    "acunetix": parse_acunetix,
    "nexpose": parse_nexpose,
    "nuclei": parse_nuclei_jsonl,
    "snyk": parse_snyk,
    "defectdojo-json": parse_defectdojo,
    "csv": parse_csv_generic,
}


def parse(path: Path, fmt: str = "auto") -> ScannerResult:
    path = Path(path)
    if not path.exists():
        return ScannerResult(source=fmt, errors=[f"{path} not found"])
    fmt = fmt if fmt != "auto" else detect(path)
    parser = PARSERS.get(fmt)
    if parser is None:
        result = ScannerResult(source="unknown")
        result.errors.append(
            f"unsupported scanner format '{fmt}'. Supported: {', '.join(sorted(PARSERS))}"
        )
        return result
    try:
        return parser(path)
    except Exception as exc:  # noqa: BLE001 - malformed client exports are common
        return ScannerResult(source=fmt, errors=[f"{type(exc).__name__}: {exc}"])


def parse_many(paths: Iterable[Path], fmt: str = "auto") -> List[ScannerResult]:
    return [parse(Path(p), fmt) for p in paths]


# --------------------------------------------------------------------------- #
#  Live APIs (optional)
# --------------------------------------------------------------------------- #
def nessus_export(
    base_url: str, access_key: str, secret_key: str, scan_id: Optional[str] = None,
    verify: bool = False, timeout: int = 60,
) -> Optional[Path]:
    """Trigger (or fetch) a Nessus export and return the local .nessus path.

    Requires a licensed Tenable instance; the caller decides whether to use it.
    """
    import tempfile

    import requests

    headers = {"X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}"}
    base = base_url.rstrip("/")
    try:
        if scan_id:
            requests.post(f"{base}/scans/{scan_id}/export",
                          headers=headers, json={"format": "nessus"}, timeout=timeout, verify=verify)
        response = requests.get(f"{base}/scans", headers=headers, timeout=timeout, verify=verify)
        response.raise_for_status()
        scans = response.json().get("scans", [])
        if not scans:
            return None
        target_scan = scan_id or str(scans[0]["id"])
        export = requests.post(
            f"{base}/scans/{target_scan}/export",
            headers=headers, json={"format": "nessus"}, timeout=timeout, verify=verify,
        )
        export.raise_for_status()
        file_id = export.json()["file"]
        for _ in range(30):
            status = requests.get(
                f"{base}/scans/{target_scan}/export/{file_id}/status",
                headers=headers, timeout=timeout, verify=verify,
            ).json()
            if status.get("status") == "ready":
                break
            import time as _time

            _time.sleep(2)
        download = requests.get(
            f"{base}/scans/{target_scan}/export/{file_id}/download",
            headers=headers, timeout=timeout, verify=verify,
        )
        download.raise_for_status()
        path = Path(tempfile.mkdtemp(prefix="rs-nessus-")) / f"scan-{target_scan}.nessus"
        path.write_bytes(download.content)
        return path
    except Exception:
        return None


def env_credentials() -> Dict[str, Dict[str, str]]:
    """Collect scanner credentials from the environment (never from config)."""
    keys = {
        "nessus": ("REDSTRIKE_NESSUS_URL", "REDSTRIKE_NESSUS_ACCESS_KEY",
                   "REDSTRIKE_NESSUS_SECRET_KEY"),
        "qualys": ("REDSTRIKE_QUALYS_URL", "REDSTRIKE_QUALYS_USERNAME",
                   "REDSTRIKE_QUALYS_PASSWORD"),
        "gvm": ("REDSTRIKE_GVM_HOST", "REDSTRIKE_GVM_USERNAME", "REDSTRIKE_GVM_PASSWORD"),
        "defectdojo": ("REDSTRIKE_DEFECTDOJO_URL", "REDSTRIKE_DEFECTDOJO_API_KEY"),
    }
    found: Dict[str, Dict[str, str]] = {}
    for name, variables in keys.items():
        values = [os.environ.get(v, "") for v in variables]
        if any(values):
            found[name] = dict(zip(("url", "user", "secret"), values))
    return found
