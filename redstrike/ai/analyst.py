"""Optional LLM analyst for narrative findings and remediation strategy.

Works with any OpenAI-compatible endpoint (OpenAI, Azure OpenAI, Groq, local
Ollama, LM Studio, or an internal gateway) so the engagement can stay inside a
controlled network. When no key is configured, a deterministic offline analyst
produces the same report sections from structured data — the report never
depends on a network call.

The analyst is deliberately constrained:
  * it receives only findings + asset metadata (never raw loot or credentials);
  * it cannot invent findings: the prompt requires it to reason over the supplied set;
  * its output is advisory text in the report, clearly labelled "AI-assisted".
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List

from ..config import AIConfig
from ..models import Campaign, Severity


SYSTEM_PROMPT = """You are the senior lead of a professional red team writing the analysis
section of a penetration test report for an authorised engagement.

Rules:
1. Only reason about the findings provided. Never invent new vulnerabilities, CVEs or assets.
2. Write for two audiences at once: an executive who needs business risk, and engineers who
   need concrete, ordered remediation steps.
3. Be specific about attack chains — which finding enables which. Name the chain explicitly.
4. Prioritise ruthlessly: what must be fixed in 24 hours, 7 days, 30 days, 90 days.
5. No marketing language, no filler, no emoji. Dense and technical.
6. Never provide instructions for attacking systems outside the described scope.
"""


@dataclass
class AnalystResult:
    executive_summary: str = ""
    attack_chains: str = ""
    remediation_plan: str = ""
    detection_notes: str = ""
    source: str = "offline"
    error: str = ""


class AIAnalyst:
    def __init__(self, config: AIConfig) -> None:
        self.config = config

    # ------------------------------------------------------------------ #
    @property
    def available(self) -> bool:
        return bool(self.config.enabled and self.config.api_key) or self._local_endpoint()

    def _local_endpoint(self) -> bool:
        return bool(self.config.base_url and ("localhost" in self.config.base_url
                                              or "127.0.0.1" in self.config.base_url))

    # ------------------------------------------------------------------ #
    def analyse(self, campaign: Campaign) -> AnalystResult:
        payload = self._payload(campaign)
        if self.config.enabled and self.available:
            try:
                return self._remote(payload)
            except Exception as exc:  # noqa: BLE001
                if not self.config.offline_fallback:
                    raise
                result = self._offline(campaign)
                result.error = f"LLM unavailable ({exc}); offline analysis used."
                return result
        return self._offline(campaign)

    # ------------------------------------------------------------------ #
    def _payload(self, campaign: Campaign) -> Dict[str, Any]:
        findings = []
        for finding in sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True):
            findings.append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "cvss": finding.cvss_score,
                    "asset": finding.asset,
                    "phase": finding.phase.value,
                    "cve": finding.cve,
                    "impact": finding.impact,
                    "remediation": finding.remediation,
                    "confidence": finding.confidence,
                }
            )
        return {
            "engagement": campaign.name,
            "target": campaign.target.value,
            "profile": campaign.profile,
            "risk_score": campaign.risk_score,
            "severity_counts": campaign.severity_counts,
            "hosts": [
                {
                    "address": h.address,
                    "hostname": h.hostname,
                    "os": h.os_hint,
                    "open_ports": [p.label for p in h.open_ports],
                    "technologies": h.technologies,
                }
                for h in campaign.hosts
            ],
            "findings": findings,
        }

    def _remote(self, payload: Dict[str, Any]) -> AnalystResult:
        import requests

        base = self.config.base_url or "https://api.openai.com/v1"
        url = base.rstrip("/") + "/chat/completions"
        user_prompt = (
            "Analyse this engagement data and return STRICT JSON with exactly these keys: "
            "executive_summary, attack_chains, remediation_plan, detection_notes. "
            "Each value is markdown prose (no code fences outside the JSON).\n\n"
            + json.dumps(payload, indent=2)[:60000]
        )
        response = requests.post(
            url,
            headers={
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.config.model,
                "temperature": self.config.temperature,
                "max_tokens": self.config.max_tokens,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                "response_format": {"type": "json_object"},
            },
            timeout=180,
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        data = _extract_json(content)
        return AnalystResult(
            executive_summary=data.get("executive_summary", ""),
            attack_chains=data.get("attack_chains", ""),
            remediation_plan=data.get("remediation_plan", ""),
            detection_notes=data.get("detection_notes", ""),
            source=f"{self.config.provider}:{self.config.model}",
        )

    # ------------------------------------------------------------------ #
    def _offline(self, campaign: Campaign) -> AnalystResult:
        counts = campaign.severity_counts
        top = sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True)
        critical = [f for f in top if f.severity is Severity.CRITICAL]
        high = [f for f in top if f.severity is Severity.HIGH]

        if counts["critical"]:
            posture = "critically exposed"
        elif counts["high"]:
            posture = "significantly exposed"
        elif counts["medium"]:
            posture = "moderately exposed"
        elif counts["low"]:
            posture = "broadly sound with low-severity gaps"
        else:
            posture = "in good shape against the tested surface"

        services = sum(len(h.open_ports) for h in campaign.hosts)
        executive = (
            f"**{campaign.target.value}** is {posture}. The assessment produced "
            f"**{len(campaign.findings)} findings** "
            f"({counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, "
            f"{counts['low']} low, {counts['info']} informational) across "
            f"{len(campaign.hosts)} host(s) and {services} exposed service(s). "
            f"Composite exposure score: **{campaign.risk_score}/100**.\n\n"
        )
        if critical:
            executive += (
                "Immediate attention is required for: "
                + "; ".join(f.title for f in critical[:4])
                + ". These represent paths to direct compromise and should be treated as "
                "incidents in progress until proven otherwise.\n\n"
            )
        elif high:
            executive += (
                "The highest-impact issues are: " + "; ".join(f.title for f in high[:5])
                + ". None alone guarantees compromise, but chained they materially reduce the "
                "cost of an intrusion.\n\n"
            )
        else:
            executive += (
                "No critical or high-severity issues were validated. The remaining items are "
                "hardening opportunities that reduce attack surface and improve detectability.\n\n"
            )
        executive += (
            f"Testing covered {len(campaign.phases)} phases of the red-team lifecycle: "
            + ", ".join(p.phase.value.replace("_", " ") for p in campaign.phases)
            + "."
        )

        chains = self._offline_chains(campaign, top)

        buckets = {
            "Within 24 hours": [f for f in top if f.severity in (Severity.CRITICAL,)],
            "Within 7 days": [f for f in top if f.severity is Severity.HIGH],
            "Within 30 days": [f for f in top if f.severity is Severity.MEDIUM],
            "Within 90 days": [f for f in top if f.severity in (Severity.LOW, Severity.INFO)],
        }
        remediation_lines = []
        for window, items in buckets.items():
            if not items:
                continue
            remediation_lines.append(f"### {window}")
            for finding in items[:8]:
                remediation_lines.append(
                    f"- **{finding.title}** ({finding.asset}) — {finding.remediation}"
                )
            remediation_lines.append("")
        remediation = "\n".join(remediation_lines) or "No remediation items were generated."

        detection = self._offline_detections(campaign)
        return AnalystResult(
            executive_summary=executive,
            attack_chains=chains,
            remediation_plan=remediation,
            detection_notes=detection,
            source="offline-analyst",
        )

    def _offline_chains(self, campaign: Campaign, findings: List[Any]) -> str:
        lines = ["### Validated exposure chains", ""]
        by_tag = {}
        for finding in findings:
            for tag in set(finding.tags + [finding.phase.value]):
                by_tag.setdefault(tag, []).append(finding)

        chains = []
        if "takeover" in by_tag and "phishing" in by_tag:
            chains.append(
                "**Brand-trust chain** — a subdomain takeover plus harvested employee emails lets "
                "an attacker host phishing on the target's own domain, which defeats domain-based "
                "email filtering and user suspicion."
            )
        if "exposure" in by_tag and "credentials" in by_tag:
            chains.append(
                "**Direct-access chain** — an internet-exposed management service with default or "
                "weak credentials converts a port finding into an authenticated foothold without "
                "any application-level exploitation."
            )
        if "sqli" in by_tag or "injection" in by_tag:
            chains.append(
                "**Data-exfiltration chain** — an injection primitive reached through the web tier "
                "provides database read access; combined with any exposed backup or config path it "
                "escalates to full credential disclosure."
            )
        if "privesc" in by_tag:
            chains.append(
                "**Escalation chain** — a low-privilege foothold plus a local escalation vector "
                "(sudo rule, SUID binary or outdated kernel) yields root, which turns a contained "
                "web compromise into full host control."
            )
        if "cors" in by_tag:
            chains.append(
                "**Session-theft chain** — permissive CORS with credentials allows any attacker "
                "page to read authenticated API responses from a victim's browser, bypassing "
                "cookie protections entirely."
            )
        if not chains:
            chains.append(
                "No multi-step chain was validated in this engagement. Individual findings remain "
                "worth fixing, but no confirmed combination currently yields end-to-end compromise."
            )
        lines.extend(f"{i+1}. {c}" for i, c in enumerate(chains))
        return "\n".join(lines)

    def _offline_detections(self, campaign: Campaign) -> str:
        lines = [
            "### Detection opportunities for the blue team",
            "",
            "| Activity | Telemetry source | Suggested detection |",
            "|---|---|---|",
            "| Port/service scanning | Firewall, NetFlow | Alert on a single source touching >20 "
            "distinct ports within 60s |",
            "| Content discovery | Web server logs | Alert on >100 404s from one source in 5 min |",
            "| Injection attempts | WAF, app logs | Match SQL/XSS metacharacter patterns in "
            "query strings |",
            "| Credential attempts | auth.log / Windows 4625 | Alert on >5 failures across "
            "multiple accounts from one source |",
            "| Vulnerability scanning | IDS signatures | Nuclei/Nikto user-agents and template "
            "probe paths |",
            "| Tor egress | Proxy/DNS logs | Block and alert on connections to known Tor "
            "exit-node lists |",
            "",
        ]
        if any(f.tags and "cve" in f.tags for f in campaign.findings):
            lines.append(
                "Because version-based CVEs were identified, ensure vulnerability management "
                "continuously reconciles installed versions against the CVE feed rather than "
                "relying on periodic scans."
            )
        return "\n".join(lines)


def _extract_json(text: str) -> Dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```")[1]
        text = text[4:] if text.lower().startswith("json") else text
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        return {}
