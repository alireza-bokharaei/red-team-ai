"""Phase 09 — Reporting: assemble the deliverable."""
from __future__ import annotations

from ..core import PhaseAgent
from ..models import Phase
from ..report import ReportGenerator
from ..ai.analyst import AIAnalyst


class ReportingAgent(PhaseAgent):
    phase = Phase.REPORTING
    key = "09"
    title = "Reporting"
    subtitle = "HTML / PDF / Markdown / JSON deliverables with AI-assisted analysis"
    active = False
    requires_authorization = False

    def execute(self) -> None:
        self.console.info("building the report bundle")
        campaign = self.ctx.campaign

        analyst = AIAnalyst(self.ctx.config.ai)
        result = analyst.analyse(campaign)
        campaign.ai_summary = result.executive_summary
        campaign.ai_remediation = result.remediation_plan
        analyst_text = {
            "executive_summary": result.executive_summary,
            "attack_chains": result.attack_chains,
            "remediation_plan": result.remediation_plan,
            "detection_notes": result.detection_notes,
            "source": result.source,
        }
        if result.error:
            self.console.warn(result.error)
        self.console.ok(f"analysis source: {result.source}")

        generator = ReportGenerator(self.ctx.config, self.ctx.workspace)
        outputs = generator.generate(
            campaign,
            formats=self.ctx.config.report.formats,
            ai=False,  # analysed above
            outdir=self.ctx.workspace.path / "report",
            analyst_text=analyst_text,
        )

        for fmt, path in outputs.items():
            self.result.artifacts.append(str(path))
            self.console.ok(f"{fmt.upper():<5} → {path}")

        missing = [f for f in ("pdf",) if f in self.ctx.config.report.formats and f not in outputs]
        if missing:
            self.console.warn(
                "PDF generation unavailable — HTML/MD/JSON were produced instead. "
                "Enable PDF with one of: pip install \"redstrike\\[pdf]\"  (needs libpango), "
                "or install chromium / wkhtmltopdf."
            )

        self.summary(
            f"{len(outputs)} deliverable(s) generated; {len(campaign.findings)} finding(s) "
            f"documented; exposure index {campaign.risk_score}/100."
        )

        self.finding(
            title="Assessment report generated",
            severity="info",
            phase=self.phase,
            description="Executive summary, technical findings, remediation roadmap and detection "
                        "guidance were assembled into client-ready deliverables.",
            evidence="\n".join(f"{k}: {v}" for k, v in outputs.items()),
            remediation="Review, sign off, and schedule the retest window with the client.",
            tool="reporting", confidence="high", tags=["deliverable"],
        )
