"""Optional LLM analyst for narrative findings and remediation strategy.

Two operating modes, both usable fully offline:

  * **local model** — any OpenAI-compatible server on this machine (Ollama,
    llama.cpp, LM Studio, vLLM). Auto-discovered on localhost; no cloud call,
    no data leaves the host.
  * **offline analyst** — a deterministic engine over the curated skills pack.
    Always available, always the same output for the same input.

The analyst is deliberately constrained:
  * it receives only findings + asset metadata (never loot or credentials);
  * it cannot invent findings: the prompt requires reasoning over the supplied set;
  * its output is advisory text in the report, clearly labelled with its source.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ..config import AIConfig
from ..models import Campaign, Severity
from . import backend
from . import skills


SYSTEM_PROMPT = """You are the senior lead of a professional red team writing the analysis
section of a penetration test report for an authorised engagement.

Rules:
1. Only reason about the findings provided. Never invent new vulnerabilities, CVEs or assets.
2. Write for two audiences at once: an executive who needs business risk, and engineers who
   need concrete, ordered remediation steps.
3. Be specific about attack chains — which finding enables which. Name the chain explicitly.
4. Prioritise ruthlessly: what must be fixed in 24 hours, 7 days, 30 days, 90 days.
5. For every chain, state what the blue team would observe (telemetry + rule idea) and the
   control that breaks the chain. Detection value matters as much as the finding.
6. No marketing language, no filler, no emoji. Dense and technical.
7. Never provide instructions for attacking systems outside the described scope.
"""

RESPONSE_CONTRACT = (
    "Return STRICT JSON with exactly these keys: executive_summary, attack_chains, "
    "remediation_plan, detection_notes. Each value is markdown prose. No text outside the JSON."
)


@dataclass
class AnalystResult:
    executive_summary: str = ""
    attack_chains: str = ""
    remediation_plan: str = ""
    detection_notes: str = ""
    source: str = "offline"
    model: str = ""
    error: str = ""


class AIAnalyst:
    def __init__(self, config: AIConfig) -> None:
        self.config = config
        self._backend: Optional[backend.Backend] = None
        self._probed = False

    # ------------------------------------------------------------------ #
    @property
    def backend(self) -> Optional[backend.Backend]:
        if not self._probed:
            self._probed = True
            try:
                self._backend = backend.resolve(self.config)
            except Exception:
                self._backend = None
        return self._backend

    @property
    def available(self) -> bool:
        return bool(self.backend and self.backend.reachable)

    def describe(self) -> str:
        if not self.config.enabled:
            return "AI analysis disabled (offline analyst will be used)"
        found = self.backend
        if found and found.reachable:
            return f"{found.name} @ {found.base_url} · model {found.model}"
        return "no model reachable — offline analyst will be used"

    # ------------------------------------------------------------------ #
    def analyse(self, campaign: Campaign) -> AnalystResult:
        if self.config.enabled and self.available:
            try:
                return self._remote(campaign)
            except Exception as exc:  # noqa: BLE001
                if not self.config.offline_fallback:
                    raise
                result = self._offline(campaign)
                result.error = f"model call failed ({type(exc).__name__}: {exc}); offline used"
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
                    "tags": finding.tags,
                    "mitre": skills.mitre_coverage(finding.tags + [finding.phase.value]),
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
            "skills_library": (
                [s.title for s in skills.SKILLS.values()] if self.config.skills_pack else []
            ),
        }

    def _remote(self, campaign: Campaign) -> AnalystResult:
        found = self.backend
        assert found is not None
        payload = self._payload(campaign)
        user_prompt = (
            f"Engagement data follows. {RESPONSE_CONTRACT}\n\n"
            + json.dumps(payload, indent=2)[:55000]
        )
        content = backend.chat(
            found.base_url,
            self.config.model or found.model,
            [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            api_key=self.config.api_key,
            temperature=self.config.temperature,
            max_tokens=self.config.max_tokens,
            json_mode=True,
        )
        data = backend.parse_json(content)
        if not data.get("executive_summary"):
            # model returned prose instead of JSON — keep it rather than lose it
            fallback = self._offline(campaign)
            fallback.executive_summary = content[:6000] or fallback.executive_summary
            fallback.source = f"{found.name}:{found.model}"
            fallback.model = found.model
            return fallback
        return AnalystResult(
            executive_summary=data.get("executive_summary", ""),
            attack_chains=data.get("attack_chains", ""),
            remediation_plan=data.get("remediation_plan", ""),
            detection_notes=data.get("detection_notes", ""),
            source=f"{found.name}:{found.model}",
            model=found.model,
        )

    # ------------------------------------------------------------------ #
    #  Offline analyst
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

        techniques = skills.mitre_coverage(
            [t for f in campaign.findings for t in (f.tags + [f.phase.value])]
        )
        executive += (
            f"Testing covered {len(campaign.phases)} phases of the red-team lifecycle"
            + (f", mapping to {len(techniques)} MITRE ATT&CK techniques ({', '.join(techniques[:8])})"
               if techniques else "")
            + "."
        )

        return AnalystResult(
            executive_summary=executive,
            attack_chains=self._offline_chains(campaign, top),
            remediation_plan=self._offline_remediation(top),
            detection_notes=self._offline_detections(campaign, top),
            source="offline-analyst+skills-pack",
        )

    def _offline_chains(self, campaign: Campaign, findings: List[Any]) -> str:
        all_tags = [t for f in findings for t in (f.tags + [f.phase.value])]
        skillset = skills.for_tags(all_tags)
        lines = ["### Validated exposure chains", ""]
        if not skillset:
            lines.append(
                "No multi-step chain was validated in this engagement. Individual findings remain "
                "worth fixing, but no confirmed combination currently yields end-to-end compromise."
            )
            return "\n".join(lines)

        for index, skill in enumerate(skillset, start=1):
            related = [f for f in findings if set(f.tags) & set(skill.tags) or
                       skill.key == {"gaining_access": "injection",
                                     "privilege_escalation": "privesc",
                                     "maintaining_access": "persistence",
                                     "scanning": "exposed_service"}.get(f.phase.value)]
            exemplars = ", ".join(f.title for f in related[:3]) or "see related findings"
            mitre = ", ".join(skill.mitre) if skill.mitre else "—"
            lines.append(f"**{index}. {skill.title}** · MITRE {mitre}")
            lines.append("")
            lines.append(f"- *Technique*: {skill.technique}")
            if related:
                lines.append(f"- *Enabled by*: {exemplars}")
            lines.append(f"- *What the SOC sees*: {skill.detection}")
            lines.append(f"- *Control that breaks it*: {skill.control}")
            lines.append("")
        # explicit combo chains
        by_tag = {}
        for finding in findings:
            for tag in set(finding.tags + [finding.phase.value]):
                by_tag.setdefault(tag, []).append(finding)
        combos = []
        if "takeover" in by_tag and "phishing" in by_tag:
            combos.append(
                "**Brand-trust chain** — a subdomain takeover plus harvested employee emails lets "
                "an attacker host phishing on the target's own domain, defeating domain-based "
                "filtering and user suspicion."
            )
        if "exposure" in by_tag and "credentials" in by_tag:
            combos.append(
                "**Direct-access chain** — an internet-exposed management service with default or "
                "weak credentials converts a port finding into an authenticated foothold without "
                "any application-level exploitation."
            )
        if combos:
            lines.append("### Combined kill paths")
            lines.append("")
            lines.extend(f"- {c}" for c in combos)
        return "\n".join(lines)

    def _offline_remediation(self, findings: List[Any]) -> str:
        buckets = {
            "Within 24 hours": [f for f in findings if f.severity is Severity.CRITICAL],
            "Within 7 days": [f for f in findings if f.severity is Severity.HIGH],
            "Within 30 days": [f for f in findings if f.severity is Severity.MEDIUM],
            "Within 90 days": [f for f in findings if f.severity in (Severity.LOW, Severity.INFO)],
        }
        lines: List[str] = []
        for window, items in buckets.items():
            if not items:
                continue
            lines.append(f"### {window}")
            for finding in items[:8]:
                lines.append(f"- **{finding.title}** ({finding.asset}) — {finding.remediation}")
            lines.append("")
        return "\n".join(lines) or "No remediation items were generated."

    def _offline_detections(self, campaign: Campaign, findings: List[Any]) -> str:
        all_tags = [t for f in findings for t in (f.tags + [f.phase.value])]
        skillset = skills.for_tags(all_tags)
        lines = ["### Detection opportunities for the blue team", ""]
        lines.append("| Activity | Telemetry source | Suggested detection |")
        lines.append("|---|---|---|")
        generic = [
            ("Port/service scanning", "Firewall, NetFlow",
             "One source touching >20 distinct ports within 60s"),
            ("Content discovery", "Web server logs", ">100 404s from one source in 5 min"),
            ("Injection attempts", "WAF, app logs",
             "SQL/XSS metacharacter patterns in query strings"),
            ("Credential attempts", "auth.log / 4625",
             ">5 failures across multiple accounts from one source"),
            ("Vulnerability scanning", "IDS signatures",
             "Nuclei/Nikto user-agents and template probe paths"),
            ("Tor egress", "Proxy/DNS logs",
             "Connections to known Tor exit-node lists"),
        ]
        for activity, source, rule in generic:
            lines.append(f"| {activity} | {source} | {rule} |")
        for skill in skillset:
            lines.append(f"| {skill.title} | {', '.join(skill.mitre) or '—'} | {skill.detection} |")
        lines.append("")
        if any("cve" in f.tags for f in campaign.findings):
            lines.append(
                "Because version-based CVEs were identified, ensure vulnerability management "
                "continuously reconciles installed versions against the CVE feed rather than "
                "relying on periodic scans."
            )
        if skillset:
            lines.append("")
            lines.append("**Purple-team check**: replay each row above in the test window and "
                         "confirm an alert fires. Rows with no alert are the gaps to close first.")
        return "\n".join(lines)
