"""Commercial scanner import: format detection, parsing, normalisation, enrichment."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from redstrike.intel import scanners
from redstrike.models import Severity

NESSUS = """<?xml version="1.0" ?>
<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.5">
<ReportItem port="443" protocol="tcp" severity="3" pluginID="51192"
  pluginName="SSL Certificate Cannot Be Trusted" pluginFamily="General">
  <description>self-signed</description><synopsis>not trusted</synopsis>
  <solution>Install a CA-signed certificate.</solution><risk_factor>High</risk_factor>
  <plugin_output>CN=localhost</plugin_output>
</ReportItem>
<ReportItem port="6379" protocol="tcp" severity="4" pluginID="99999"
  pluginName="Redis Unauthenticated" pluginFamily="Databases" cvss3_base_score="9.8">
  <description>Redis responds without auth.</description><solution>Set requirepass.</solution>
  <cve>CVE-2022-0543</cve>
</ReportItem></ReportHost></Report></NessusClientData_v2>"""

QUALYS = """<?xml version="1.0"?><SCAN><IP value="10.0.0.9"/>
<VULN number="38739" severity="4"><TITLE>OpenSSH Multiple Vulnerabilities</TITLE>
<CVE>CVE-2018-15473</CVE><DIAGNOSIS>OpenSSH outdated.</DIAGNOSIS>
<SOLUTION>Upgrade OpenSSH.</SOLUTION><RESULT>OpenSSH 7.4</RESULT></VULN></SCAN>"""

BURP = """<?xml version="1.0"?><issues burpVersion="2024.1"><issue>
<type>2097920</type><name>SQL injection</name><severity>High</severity>
<confidence>Certain</confidence><location>https://app.test/shop?cat=1</location>
<issueBackground>SQLi</issueBackground><issueDetail>injectable</issueDetail>
<remediationBackground>Parameterise</remediationBackground></issue></issues>"""

OPENVAS = """<?xml version="1.0"?><get_reports_response><report><results><result>
<host>10.0.0.7</host><port>22/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1">
<name>SSH Weak Algorithms</name></nvt><severity>5.3</severity><threat>Medium</threat>
<description>Weak ciphers enabled.</description><solution>Harden sshd_config.</solution>
</result></results></report></get_reports_response>"""

NUCLEI = '\n'.join(json.dumps(x) for x in [
    {"template-id": "cve-2021-41773", "info": {"name": "Apache Path Traversal",
     "severity": "critical", "classification": {"cve-id": ["cve-2021-41773"]}},
     "matched-at": "https://app.test/cgi-bin/.%2e/", "host": "https://app.test"},
])

SNYK = json.dumps({"vulnerabilities": [{"title": "Prototype Pollution", "severity": "high",
    "packageName": "lodash", "version": "4.17.15", "cvssScore": 7.4,
    "identifiers": {"CVE": ["CVE-2020-8203"]}}]})


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "filename,content,expected",
    [
        ("a.nessus", NESSUS, "nessus"),
        ("b.xml", QUALYS, "qualys"),
        ("c.xml", BURP, "burp"),
        ("d.xml", OPENVAS, "openvas"),
        ("e.jsonl", NUCLEI, "nuclei"),
        ("f.json", SNYK, "snyk"),
    ],
)
def test_format_detection(tmp_path: Path, filename, content, expected):
    assert scanners.detect(_write(tmp_path, filename, content)) == expected


def test_nessus_parsing_normalises_findings(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "a.nessus", NESSUS))
    assert result.source == "nessus"
    assert len(result.findings) == 2
    assert result.hosts == ["10.0.0.5"]
    redis = next(f for f in result.findings if "Redis" in f.title)
    assert redis.severity is Severity.CRITICAL
    assert redis.cvss_score == 9.8
    assert redis.cve == ["CVE-2022-0543"]
    assert redis.asset == "10.0.0.5:6379/tcp"
    assert "nessus" in redis.tags


def test_qualys_parsing(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "b.xml", QUALYS))
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity is Severity.CRITICAL
    assert finding.cve == ["CVE-2018-15473"]
    assert finding.tool == "qualys/qid-38739"


def test_burp_parsing_keeps_confidence(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "c.xml", BURP))
    finding = result.findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.confidence == "high"
    assert finding.asset.startswith("https://app.test")


def test_openvas_parsing_uses_severity_score(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "d.xml", OPENVAS))
    finding = result.findings[0]
    assert finding.severity in (Severity.MEDIUM, Severity.LOW)
    assert finding.cvss_score == 5.3
    assert finding.asset == "10.0.0.7"


def test_nuclei_jsonl_parsing(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "e.jsonl", NUCLEI))
    finding = result.findings[0]
    assert finding.severity is Severity.CRITICAL
    assert finding.cve == ["CVE-2021-41773"]


def test_snyk_parsing(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "f.json", SNYK))
    finding = result.findings[0]
    assert finding.severity is Severity.HIGH
    assert "lodash" in finding.asset
    assert "sca" in finding.tags


def test_csv_parsing(tmp_path: Path):
    path = _write(tmp_path, "g.csv",
                  "Title,Severity,CVSS,Host,CVE,Solution\nOutdated OpenSSL,High,7.5,10.0.0.1,"
                  "CVE-2022-0778,Upgrade\n")
    result = scanners.parse(path)
    finding = result.findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.cvss_score == 7.5
    assert finding.cve == ["CVE-2022-0778"]


def test_unknown_format_returns_error_not_crash(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "h.bin", "just some text"))
    assert result.findings == []
    assert result.errors and "unsupported" in result.errors[0]


def test_missing_file_is_handled(tmp_path: Path):
    result = scanners.parse(tmp_path / "nope.nessus")
    assert result.errors and "not found" in result.errors[0]


def test_malformed_xml_is_handled(tmp_path: Path):
    result = scanners.parse(_write(tmp_path, "bad.nessus", "<NessusClientData_v2><broken>"))
    assert result.findings == []
    assert result.errors


def test_env_credentials_read_only_from_environment(monkeypatch):
    monkeypatch.setenv("REDSTRIKE_NESSUS_URL", "https://tenable.local")
    monkeypatch.setenv("REDSTRIKE_NESSUS_ACCESS_KEY", "ak")
    monkeypatch.setenv("REDSTRIKE_NESSUS_SECRET_KEY", "sk")
    found = scanners.env_credentials()
    assert found["nessus"]["url"] == "https://tenable.local"
    assert found["nessus"]["user"] == "ak"
