"""Report generation: HTML (premium single-file), Markdown, JSON, CSV, PDF."""
from __future__ import annotations

import csv
import io
import re
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..config import Config
from ..models import Campaign, PHASE_LABELS, Phase, Severity
from ..ai.analyst import AIAnalyst
from .. import authz as authz_engine
from .. import logic as logic_engine
from ..intel import attack as attack_engine
from ..intel import chains as chain_engine
from ..intel import federation as federation_engine
from .. import regress as regress_engine
from ..intel import reachability as reachability_engine
from ..intel import tokens as token_engine
from ..intel import webprobe as webprobe_engine
from . import bugbounty, voice
from .markdown import to_html as md_to_html


def _shaped(payload: Optional[Dict[str, Any]], engine, method: str) -> Dict[str, Any]:
    """Run a module's report shaper, tolerating an absent or older payload.

    A campaign captured by an earlier version must still render, so anything unexpected
    degrades to an empty section rather than a traceback in front of a client.
    """
    if not payload:
        return {}
    shaper = getattr(engine, method, None)
    if shaper is None:
        return payload
    try:
        return shaper(payload)
    except Exception:
        return {}


def _story(payload: Optional[Dict[str, Any]], engine) -> str:
    if not payload:
        return ""
    try:
        return getattr(engine, "report_summary", lambda p: "")(payload)
    except Exception:
        return ""


TEMPLATE_DIR = Path(__file__).parent / "templates"
ASSET_DIR = Path(__file__).parent / "assets"


class ReportGenerator:
    def __init__(self, config: Config, workspace=None) -> None:
        self.config = config
        self.workspace = workspace
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        # Markdown needs a literal newline after every table row, so it gets its own
        # environment: trim_blocks (correct for HTML, where whitespace is insignificant)
        # silently glues Markdown table rows into one unreadable line.
        self.env_md = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=False,
            trim_blocks=False,
            lstrip_blocks=False,
            keep_trailing_newline=True,
        )
        self.env.filters["severity_color"] = lambda s: Severity.parse(s).color
        self.env.filters["humanize_phase"] = lambda p: str(p).replace("_", " ").title()
        self.env.filters["markdown"] = md_to_html
        self.env.filters["dejargon"] = voice.dejargon
        self.env.filters["join_list"] = voice.join_list

    # ------------------------------------------------------------------ #
    def build_context(self, campaign: Campaign, analyst_text: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        ordered = sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True)
        counts = campaign.severity_counts
        total = max(1, len(campaign.findings))
        severity_pct = {k: round(v / total * 100, 1) for k, v in counts.items()}

        phases = []
        for result in campaign.phases:
            number, title, subtitle = PHASE_LABELS.get(result.phase, ("--", result.phase.value, ""))
            phases.append(
                {
                    "number": number,
                    "title": title,
                    "subtitle": subtitle,
                    "status": result.status,
                    "duration": result.duration,
                    "findings": len(result.findings),
                    "summary": result.summary or result.error,
                    "commands": len(result.commands),
                }
            )

        analyst = analyst_text or {}
        # Humanised layer: every finding gets prose, steps and a retest recipe so the
        # templates never have to print a raw field.
        narratives = {f.id: voice.narrative_for(f) for f in ordered}
        # Attack chains: combinations that turn moderate findings into a real path.
        chain_summary = chain_engine.summarise(campaign)
        chain_summary["bridges"] = chain_engine.bridging_capabilities(campaign)
        attack_summary = attack_engine.for_report(campaign)
        exec_summary = analyst.get("executive_summary") or voice.executive_story(campaign)
        readability = voice.readability(exec_summary)
        return {
            "narratives": narratives,
            "attack": attack_summary,
            "chain_summary": chain_summary,
            "chains": chain_summary.get("chains", []),
            "single_paths": chain_summary.get("single_paths", []),
            "chain_worst": chain_summary.get("worst"),
            "retest": campaign.metadata.get("retest", {}),
            "authz": _shaped(campaign.metadata.get("authz"), authz_engine, "for_report"),
            "authz_story": _story(campaign.metadata.get("authz"), authz_engine),
            "logic": _shaped(campaign.metadata.get("logic"), logic_engine, "for_report"),
            "logic_story": (campaign.metadata.get("logic") or {}).get("coverage", {}).get(
                "editorial", ""),
            "federation": _shaped(campaign.metadata.get("federation"), federation_engine,
                                  "for_report"),
            "federation_story": (campaign.metadata.get("federation") or {}).get("summary", ""),
            "regression": _shaped(campaign.metadata.get("regression"), regress_engine,
                                  "for_report"),
            "reachability": _shaped(campaign.metadata.get("reachability"),
                                    reachability_engine, "for_report"),
            "tokens": _shaped(campaign.metadata.get("tokens"), token_engine, "for_report"),
            "token_story": (campaign.metadata.get("tokens") or {}).get("summary", ""),
            "web_probes": _shaped(campaign.metadata.get("web_probes"), webprobe_engine,
                                  "for_report"),
            "fix_plan": voice.fix_order(campaign),
            "technical_story": voice.technical_story(campaign),
            "readability": readability,
            "readability_label": voice.readability_label(readability["ease"]),
            "top_findings": [f for f in ordered if f.severity.value in ("critical", "high")][:3],
            "campaign": campaign,
            "findings": ordered,
            "counts": counts,
            "severity_pct": severity_pct,
            "phases": phases,
            "risk_score": campaign.risk_score,
            "risk_label": self._risk_label(campaign.risk_score),
            "risk_color": self._risk_color(campaign.risk_score),
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "config": self.config.report,
            "target": campaign.target.value,
            "resolved": campaign.target.resolved,
            "hosts": campaign.hosts,
            "duration": self._duration(campaign),
            "tool_count": len({f.tool for f in campaign.findings if f.tool}),
            "executive_summary": exec_summary,
            "attack_chains": analyst.get("attack_chains", ""),
            "remediation_plan": analyst.get("remediation_plan", ""),
            "detection_notes": analyst.get("detection_notes", ""),
            "analyst_source": analyst.get("source", "offline-analyst"),
            "evidence": self._evidence_bundle(campaign),
            "tor_meta": campaign.metadata.get("tor", {}),
            "validation": campaign.metadata.get("validation", {}),
            "swarm": campaign.metadata.get("swarm", {}),
            "scanner_import": campaign.metadata.get("scanner_import", {}),
        }

    # ------------------------------------------------------------------ #
    @staticmethod
    def _risk_label(score: float) -> str:
        if score >= 75:
            return "CRITICAL EXPOSURE"
        if score >= 50:
            return "HIGH EXPOSURE"
        if score >= 25:
            return "MODERATE EXPOSURE"
        if score > 0:
            return "LOW EXPOSURE"
        return "MINIMAL EXPOSURE"

    @staticmethod
    def _risk_color(score: float) -> str:
        if score >= 75:
            return "#e01e5a"
        if score >= 50:
            return "#f2703f"
        if score >= 25:
            return "#e3b341"
        return "#3fb950"

    @staticmethod
    def _duration(campaign: Campaign) -> str:
        seconds = campaign.duration_seconds()
        if seconds < 60:
            return f"{int(seconds)}s"
        minutes = int(seconds // 60)
        return f"{minutes}m {int(seconds % 60)}s"

    @staticmethod
    def _evidence_bundle(campaign: Campaign) -> List[Dict[str, Any]]:
        bundle = []
        for result in campaign.phases:
            for command in result.commands[:200]:
                bundle.append(
                    {
                        "phase": result.phase.value,
                        "cmd": command.get("cmd", ""),
                        "purpose": command.get("purpose", ""),
                        "output": (command.get("output") or "")[:1200],
                        "at": command.get("at", ""),
                    }
                )
        return bundle

    # ------------------------------------------------------------------ #
    def render_html(self, campaign: Campaign, analyst_text: Optional[Dict[str, str]] = None) -> str:
        context = self.build_context(campaign, analyst_text)
        template = self.env.get_template("report.html.j2")
        return template.render(**context)

    def render_markdown(self, campaign: Campaign,
                        analyst_text: Optional[Dict[str, str]] = None) -> str:
        context = self.build_context(campaign, analyst_text)
        self.env_md.filters.update(self.env.filters)
        self.env_md.filters["markdown"] = md_to_html
        template = self.env_md.get_template("report.md.j2")
        return template.render(**context)

    # ------------------------------------------------------------------ #
    def generate(self, campaign: Campaign, formats: Optional[List[str]] = None,
                 ai: bool = True, outdir: Optional[Path] = None,
                 analyst_text: Optional[Dict[str, str]] = None) -> Dict[str, Path]:
        formats = formats or self.config.report.formats
        outdir = Path(outdir) if outdir else (
            self.workspace.path / "report" if self.workspace else Path("report")
        )
        outdir.mkdir(parents=True, exist_ok=True)
        stem = "hornet-" + re.sub(r"[^A-Za-z0-9._-]+", "-", campaign.target.host).strip("-")

        analyst_text = dict(analyst_text or {})
        if ai and not analyst_text:
            analyst = AIAnalyst(self.config.ai)
            result = analyst.analyse(campaign)
            analyst_text = {
                "executive_summary": result.executive_summary,
                "attack_chains": result.attack_chains,
                "remediation_plan": result.remediation_plan,
                "detection_notes": result.detection_notes,
                "source": result.source,
            }
            campaign.ai_summary = result.executive_summary
            campaign.ai_remediation = result.remediation_plan
            if result.error:
                analyst_text["executive_summary"] += f"\n\n_(analyst note: {result.error})_"

        outputs: Dict[str, Path] = {}
        if "html" in formats:
            path = outdir / f"{stem}.html"
            path.write_text(self.render_html(campaign, analyst_text), encoding="utf-8")
            outputs["html"] = path
        if "md" in formats or "markdown" in formats:
            path = outdir / f"{stem}.md"
            path.write_text(self.render_markdown(campaign, analyst_text), encoding="utf-8")
            outputs["md"] = path
        if "json" in formats:
            path = outdir / f"{stem}.json"
            payload = campaign.to_dict()
            payload["analyst"] = analyst_text
            path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            outputs["json"] = path
        if "csv" in formats:
            path = outdir / f"{stem}.csv"
            path.write_text(self.render_csv(campaign), encoding="utf-8")
            outputs["csv"] = path
        if "pdf" in formats:
            html_path = outputs.get("html")
            if html_path is None:
                html_path = outdir / f"{stem}.html"
                html_path.write_text(self.render_html(campaign, analyst_text), encoding="utf-8")
            pdf_path = outdir / f"{stem}.pdf"
            if self._html_to_pdf(html_path, pdf_path):
                outputs["pdf"] = pdf_path
        return outputs

    # ------------------------------------------------------------------ #
    def render_csv(self, campaign: Campaign) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            ["ID", "Severity", "CVSS", "Title", "Asset", "Phase", "CVE", "Confidence",
             "Tool", "Remediation"]
        )
        for finding in sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True):
            writer.writerow(
                [
                    finding.id, finding.severity.value.upper(), finding.cvss_score,
                    finding.title, finding.asset, finding.phase.value,
                    ";".join(finding.cve), finding.confidence, finding.tool,
                    finding.remediation.replace("\n", " "),
                ]
            )
        return buffer.getvalue()

    @staticmethod
    def _html_to_pdf(html_path: Path, pdf_path: Path) -> bool:
        """Try weasyprint, then chromium headless, then wkhtmltopdf."""
        try:
            import contextlib
            import io as _io
            import os as _os

            with contextlib.redirect_stdout(_io.StringIO()), \
                    contextlib.redirect_stderr(_io.StringIO()), \
                    open(_os.devnull, "w") as _null:
                from weasyprint import HTML  # type: ignore

                HTML(filename=str(html_path)).write_pdf(str(pdf_path))
            if pdf_path.exists() and pdf_path.stat().st_size > 0:
                return True
        except Exception:
            pass
        for binary, args in (
            ("chromium", ["--headless", "--disable-gpu", "--no-sandbox",
                          f"--print-to-pdf={pdf_path}"]),
            ("chromium-browser", ["--headless", "--disable-gpu", "--no-sandbox",
                                  f"--print-to-pdf={pdf_path}"]),
            ("google-chrome", ["--headless", "--disable-gpu", "--no-sandbox",
                               f"--print-to-pdf={pdf_path}"]),
            ("wkhtmltopdf", ["--enable-local-file-access", str(html_path)]),
        ):
            path = shutil.which(binary)
            if not path:
                continue
            try:
                command = [path] + args
                if binary == "wkhtmltopdf":
                    command.append(str(pdf_path))
                else:
                    command.append(f"file://{html_path.resolve()}")
                subprocess.run(command, check=True, timeout=300,
                               capture_output=True)
                if pdf_path.exists():
                    return True
            except Exception:
                continue
        return False
