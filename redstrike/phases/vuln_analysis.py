"""Phase 04 — Vulnerability analysis: template scanning, web app checks, triage."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from ..core import PhaseAgent
from ..intel.cvss import score_for, CVSS
from ..models import Phase, Severity


class VulnAnalysisAgent(PhaseAgent):
    phase = Phase.VULN_ANALYSIS
    key = "04"
    title = "Vulnerability Analysis"
    subtitle = "Nuclei templates, Nikto, CVE enrichment and risk triage"
    active = True

    def execute(self) -> None:
        base = self.ctx.wwwroot or self.ctx.campaign.target.base_url
        self._nuclei(base)
        self._nikto(base)
        self._web_checks(base)
        self._cors_check(base)
        self._builtin_probes(base)
        self._triage()

    # ------------------------------------------------------------------ #
    def _nuclei(self, base: str) -> None:
        if not self.has_tool("nuclei"):
            self.console.skip("nuclei not installed — using built-in checks only")
            return
        out = self.ctx.workspace.file(self.phase.value, "nuclei.jsonl")
        invocation = self.run_tool(
            ["nuclei", "-u", base, "-jsonl", "-o", str(out), "-silent",
             "-severity", "info,low,medium,high,critical",
             "-rl", str(max(5, self.ctx.config.runtime.threads)),
             "-stats", "-no-color"],
            "Template-driven vulnerability scan with Nuclei",
            timeout=2400,
        )
        if invocation.dry_run or not out.exists():
            return
        findings = 0
        for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info", {})
            classification = info.get("classification", {}) or {}
            severity = Severity.parse(info.get("severity", "info"))
            self.finding(
                title=info.get("name", item.get("template-id", "nuclei finding")),
                severity=severity,
                phase=self.phase,
                asset=item.get("matched-at") or item.get("host", base),
                description=info.get("description", "") or f"Template: {item.get('template-id')}",
                evidence=(item.get("matcher-name", "") + "\n" +
                          json.dumps(item.get("extracted-results", []))[:1500]),
                impact=", ".join(info.get("tags", [])) or "See template documentation.",
                remediation=info.get("remediation", "Apply the vendor fix referenced by the template."),
                cve=[c.upper() for c in (classification.get("cve-id") or [])],
                cwe=[c.upper() for c in (classification.get("cwe-id") or [])],
                cvss_score=float(classification.get("cvss-score") or 0),
                references=(classification.get("reference") or [])[:6],
                confidence="high", tool="nuclei",
                tags=list(info.get("tags", []))[:8],
            )
            findings += 1
        self.console.ok(f"nuclei: {findings} template match(es)")
        self.result.artifacts.append(str(out))

        # ---- severity normalisation: escalate weak templates with CVEs ----
        for finding in list(self.result.findings):
            if finding.cve and finding.severity.rank <= 2:
                finding.severity = Severity.HIGH

    # ------------------------------------------------------------------ #
    def _nikto(self, base: str) -> None:
        if not self.has_tool("nikto"):
            self.console.skip("nikto not installed")
            return
        out = self.ctx.workspace.file(self.phase.value, "nikto.txt")
        invocation = self.run_tool(
            ["nikto", "-h", base, "-o", str(out), "-Format", "txt", "-nointeractive",
             "-maxtime", "600s", "-Tuning", "123b"],
            "Web server misconfiguration scan with Nikto",
            timeout=900,
        )
        if invocation.dry_run:
            return
        text = out.read_text(encoding="utf-8", errors="replace") if out.exists() else invocation.stdout
        entries = [l.strip() for l in text.splitlines() if l.strip().startswith("+ ")]
        if not entries:
            return
        self.console.ok(f"nikto: {len(entries)} observation(s)")
        interesting = [e for e in entries if re.search(
            r"(outdated|vulnerable|injection|xss|traversal|disclosure|backup|admin|default)", e, re.I)]
        if interesting:
            self.finding(
                title="Web server misconfigurations identified by Nikto",
                severity="medium",
                phase=self.phase,
                asset=base,
                description="Nikto reported server-side weaknesses worth manual validation.",
                evidence="\n".join(interesting[:30]),
                impact="Misconfigurations often chain into information disclosure or RCE.",
                remediation="Harden the web server per CIS benchmark and remove sample content.",
                tool="nikto", confidence="medium", tags=["web", "misconfiguration"],
            )
        self.result.artifacts.append(str(out))

    # ------------------------------------------------------------------ #
    def _web_checks(self, base: str) -> None:
        """Light, safe validation checks (no destructive payloads)."""
        checks = [
            ("/.well-known/security.txt", "Missing security.txt", "low",
             "No vulnerability disclosure contact is published.",
             "Publish /.well-known/security.txt with a security contact and policy."),
            ("/crossdomain.xml", "Permissive crossdomain.xml", "medium",
             "A Flash cross-domain policy may allow cross-origin reads.",
             "Remove crossdomain.xml or restrict allow-access-from to trusted domains."),
            ("/robots.txt", "robots.txt discloses paths", "info",
             "robots.txt can reveal administrative or staging paths.",
             "Do not rely on robots.txt for secrecy; enforce access control."),
        ]
        for path, title, severity, description, remediation in checks:
            response = self.ctx.http.get(base + path, retries=0, timeout=10)
            if response is None or response.status_code != 200:
                continue
            if path == "/crossdomain.xml" and "allow-access-from domain=\"*\"" not in response.text:
                continue
            evidence = (response.text or "")[:800]
            self.finding(
                title=title, severity=severity, phase=self.phase, asset=base + path,
                description=description, evidence=evidence, remediation=remediation,
                tool="web-check", confidence="high", tags=["web"],
            )

        # cookie hygiene
        response = self.ctx.http.get(base, retries=0, timeout=10)
        if response is None:
            return
        set_cookie = response.headers.get("Set-Cookie", "")
        if set_cookie:
            flags = set_cookie.lower()
            missing = [f for f in ("secure", "httponly", "samesite") if f not in flags]
            if missing:
                self.finding(
                    title="Session cookie missing security attributes",
                    severity="low",
                    phase=self.phase,
                    asset=base,
                    description="Cookie flags absent: " + ", ".join(missing),
                    evidence=set_cookie[:400],
                    impact="Cookies can be stolen via XSS or sent over cleartext links.",
                    remediation="Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.",
                    tool="web-check", confidence="high", tags=["web", "cookies"],
                )

    # ------------------------------------------------------------------ #
    def _cors_check(self, base: str) -> None:
        response = self.ctx.http.get(
            base, headers={"Origin": "https://redstrike-canary.example"}, retries=0, timeout=10
        )
        if response is None:
            return
        acao = response.headers.get("Access-Control-Allow-Origin", "")
        acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()
        if acao in ("*", "https://redstrike-canary.example") and acac == "true":
            vector, score, severity = score_for("ssrf_basic")
            self.finding(
                title="CORS reflects arbitrary origins with credentials",
                severity="high",
                phase=self.phase,
                asset=base,
                description="Access-Control-Allow-Origin mirrors an attacker-controlled origin "
                            "while Access-Control-Allow-Credentials is true.",
                evidence=f"ACAO: {acao}\nACAC: {acac}",
                impact="Any website can read authenticated responses from the victim's browser.",
                remediation="Use a strict allowlist of trusted origins; never combine wildcard "
                            "reflection with credentials.",
                cvss_vector=vector, cvss_score=score, confidence="high",
                tool="cors-check", tags=["cors", "web"],
            )

    # ------------------------------------------------------------------ #
    def _builtin_probes(self, base: str) -> None:
        """Active web probes that need no third-party scanner.

        Only parameterised URLs discovered by recon/enumeration are tested, and the probe suite
        is read-only. It runs because a bare install must still find SQLi/XSS/redirect — the
        external scanners deepen coverage, they are not a prerequisite for it.
        """
        from ..intel import webprobe

        urls = [u for u in self.ctx.urls if "?" in u] or [f"{base}/?q=1"]
        canary = str(getattr(self.ctx.config, "raw", {}).get("runtime", {}).get(
            "ssrf_canary", "") or "")
        report = webprobe.run(self.ctx.http, urls, limit=12, ssrf_canary=canary,
                              timeout=min(15, self.ctx.config.runtime.timeout))
        for result in report.results:
            if result.finding is not None:
                self.result.findings.append(result.finding)
        counts = report.counts()
        self.console.ok(
            "web probes: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
            or "web probes: no parameterised URLs")
        self.ctx.artifacts["web_probes"] = report.to_dict()
        path = self.ctx.workspace.write_json(self.phase.value, "web-probes.json",
                                             report.to_dict())
        self.result.artifacts.append(str(path))

    # ------------------------------------------------------------------ #
    def _triage(self) -> None:
        """Reconcile severities, compute CVSS, and de-duplicate noise."""
        relaxed: List[str] = []
        seen: Dict[str, Any] = {}
        for finding in self.result.findings:
            key = f"{finding.title}|{finding.asset}"
            if key in seen:
                relaxed.append(finding.title)
                finding.severity = Severity.INFO
                finding.tags.append("duplicate")
            seen[key] = finding

            if finding.cvss_score and not finding.cvss_vector:
                finding.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            if finding.cvss_vector and not finding.cvss_score:
                model = CVSS.parse(finding.cvss_vector)
                if model:
                    finding.cvss_score = model.base_score()
            if not finding.impact:
                finding.impact = "See description; validate impact in the target context."
            if not finding.remediation:
                finding.remediation = "Apply the vendor patch and validate with a retest."

        counts = {}
        for finding in self.result.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        self.summary("Triage: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        if relaxed:
            self.console.detail(f"de-duplicated {len(relaxed)} finding(s)")
