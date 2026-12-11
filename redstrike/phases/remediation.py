"""Phase 10 — Remediation planning for the blue team."""
from __future__ import annotations

from typing import Dict, List

from ..core import PhaseAgent
from ..models import Phase, Severity


CONTROL_MAP: Dict[str, List[str]] = {
    "web": ["WAF with managed rules", "CSP + HSTS preload", "Secure SDLC with SAST/DAST in CI",
            "Dependency and container scanning"],
    "injection": ["Parameterised queries everywhere", "Input validation at the trust boundary",
                  "Context-aware output encoding", "ORM instead of string-concatenated SQL"],
    "tls": ["TLS 1.2+ only", "Automated certificate lifecycle (ACME)",
            "HSTS with includeSubDomains; preload"],
    "network": ["Default-deny egress/ingress", "Management planes behind VPN + MFA",
                "Network segmentation by function"],
    "exposure": ["Close unused ports", "Jump host for admin access",
                 "Service inventory reconciled monthly"],
    "smb": ["Disable SMBv1", "Require SMB signing", "Block 445 at the perimeter",
            "LAPS + tiered admin model"],
    "privesc": ["Remove NOPASSWD sudo entries", "Audit SUID/capabilities monthly",
                "Patch kernel on the security channel", "CIS Benchmark hardening"],
    "credentials": ["MFA on every external service", "Password manager + breach monitoring",
                    "Disable default accounts at build time"],
    "logging": ["auditd with CIS ruleset", "Centralised SIEM with 90-day hot retention",
                "FIM on persistence paths", "EDR with tamper protection"],
    "persistence": ["EDR autostart monitoring", "Signed binaries only (WDAC/AppArmor)",
                    "CI-enforced config management"],
    "osint": ["Attack-surface monitoring", "Decommission stale DNS records",
              "Security.txt + disclosure policy"],
    "takeover": ["CNAME hygiene checks in CI", "Provider-integrated takeover monitoring"],
    "cors": ["Explicit origin allowlist", "Never reflect Origin with credentials"],
    "dns": ["DNSSEC", "Registry lock", "Subdomain inventory and decommissioning process"],
    "email": ["DMARC p=reject", "DKIM rotation", "SPF -all", "External sender banner"],
    "cloud": ["IMDSv2 enforced", "No long-lived keys", "Least-privilege IAM review"],
    "cookies": ["Secure; HttpOnly; SameSite on all session cookies"],
}


class RemediationAgent(PhaseAgent):
    phase = Phase.REMEDIATION
    key = "10"
    title = "Remediation"
    subtitle = "Prioritised hardening plan and retest criteria"
    active = False
    requires_authorization = False

    def execute(self) -> None:
        plan = self._build_plan()
        self._emit(plan)
        self._retest_criteria()

    # ------------------------------------------------------------------ #
    def _build_plan(self) -> List[Dict[str, object]]:
        buckets = {
            "immediate": ([Severity.CRITICAL], "24 hours", "Stop-the-line items; consider incident "
                                                          "response if exposure is confirmed."),
            "short": ([Severity.HIGH], "7 days", "Fix with the next change window; owner: "
                                                 "app/platform team."),
            "medium": ([Severity.MEDIUM], "30 days", "Scheduled sprint work."),
            "long": ([Severity.LOW, Severity.INFO], "90 days", "Hardening backlog."),
        }
        plan: List[Dict[str, object]] = []
        for bucket, (severities, window, note) in buckets.items():
            items = [f for f in self.ctx.campaign.findings if f.severity in severities]
            if not items:
                continue
            grouped: Dict[str, List[str]] = {}
            for finding in items:
                key = self._primary_tag(finding)
                grouped.setdefault(key, []).append(finding.title)
            plan.append(
                {
                    "bucket": bucket,
                    "window": window,
                    "note": note,
                    "count": len(items),
                    "themes": grouped,
                    "controls": {
                        theme: CONTROL_MAP.get(theme, ["Apply vendor guidance and revalidate."])
                        for theme in grouped
                    },
                }
            )
        return plan

    @staticmethod
    def _primary_tag(finding) -> str:
        priority = ["injection", "credentials", "takeover", "smb", "privesc", "cors", "tls",
                    "email", "dns", "cookies", "logging", "persistence", "exposure", "network",
                    "osint", "cloud", "web"]
        tags = set(finding.tags) | {finding.phase.value}
        for candidate in priority:
            if candidate in tags:
                return candidate
        return "web"

    # ------------------------------------------------------------------ #
    def _emit(self, plan: List[Dict[str, object]]) -> None:
        if not plan:
            self.summary("No findings to remediate.")
            return
        for bucket in plan:
            lines = [f"**{bucket['window']} — {bucket['count']} item(s)**  ", f"_{bucket['note']}_", ""]
            for theme, titles in bucket["themes"].items():  # type: ignore[union-attr]
                lines.append(f"- `{theme}`: " + "; ".join(titles[:6]))
                for control in bucket["controls"][theme]:  # type: ignore[index]
                    lines.append(f"    - {control}")
            self.finding(
                title=f"Remediation bucket: {bucket['window']} ({bucket['count']} finding(s))",
                severity=self._bucket_severity(str(bucket["bucket"])),
                phase=self.phase,
                description=f"Grouped remediation for the {bucket['bucket']} window.",
                evidence="\n".join(lines),
                impact="Unremediated items keep the same exposure profile for the whole window.",
                remediation="Assign an owner per theme, track to closure in the issue tracker, "
                            "and attach proof of fix.",
                tool="remediation", confidence="high", tags=["remediation", str(bucket["bucket"])],
            )
        titles = ", ".join(str(b["window"]) for b in plan)
        self.summary(f"Remediation windows produced: {titles}.")

    @staticmethod
    def _bucket_severity(bucket: str) -> str:
        return {"immediate": "info", "short": "info", "medium": "info", "long": "info"}[bucket]

    # ------------------------------------------------------------------ #
    def _retest_criteria(self) -> None:
        criteria = [
            "Every critical/high finding has a linked fix commit or change record",
            "Re-run phases 01-05 with the same scope and confirm the finding no longer reproduces",
            "Confirm the fix is deployed to all environments (staging parity check)",
            "Verify logging captured the original activity (if not, detection work is incomplete)",
            "Update the asset inventory and close the corresponding risk register entries",
            "Schedule the next full assessment (quarterly for externally exposed assets)",
        ]
        self.ctx.artifacts["retest_criteria"] = criteria
        self.finding(
            title="Retest criteria defined",
            severity="info",
            phase=self.phase,
            description="Objective conditions for closing each finding.",
            evidence="\n".join(f"[ ] {c}" for c in criteria),
            remediation="Run `redstrike run <target> --resume` against the archived campaign to "
                        "compare results after fixes.",
            tool="remediation", confidence="high", tags=["process", "retest"],
        )
