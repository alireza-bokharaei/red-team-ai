"""Import commercial/enterprise scanner output into the campaign.

Runs as part of phase 04 (vulnerability analysis) when `--scanner-import` paths
are supplied, and merges everything into one scored, de-duplicated finding set.

The point: the client's Nessus/Qualys/OpenVAS/Burp/Acunetix export is real
evidence. Correlating it with what RedStrike found by hand is where the value
is — "the scanner says medium, we validated it as critical, here is the proof".
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from ..intel import scanners
from ..models import Phase, Severity


def import_scans(ctx, paths: List[Path], phase: Phase = Phase.VULN_ANALYSIS) -> Dict[str, object]:
    """Parse exports, merge findings, enrich with the CVE KB. Returns a summary."""
    results = scanners.parse_many(paths)
    summary: Dict[str, object] = {"sources": [], "imported": 0, "errors": []}
    imported_ids = set()

    for result in results:
        summary["sources"].append(result.summary())  # type: ignore[union-attr]
        summary["errors"].extend(result.errors)      # type: ignore[union-attr]
        if result.errors:
            ctx.console.warn(f"{result.source}: {result.errors[0]}")

        for finding in result.findings:
            # enrich from the offline KB when the scanner gave a CVE but no detail
            if finding.cve and ctx.intel is not None:
                intel = ctx.intel.lookup(finding.cve[0], online=False)
                if not finding.description and intel.description:
                    finding.description = intel.description
                if not finding.remediation or finding.remediation.startswith("Apply the vendor"):
                    finding.remediation = intel.remediation or finding.remediation
                if intel.severity.rank > finding.severity.rank:
                    finding.severity = intel.severity
                    finding.tags.append("severity-raised-by-kb")

            key = f"{finding.title}|{finding.asset}"
            if key in imported_ids:
                continue
            imported_ids.add(key)
            finding.tags = list(dict.fromkeys(finding.tags + ["imported", result.source]))
            ctx.campaign.add_finding(finding)
            if ctx.campaign.phase(phase):
                ctx.campaign.phase(phase).findings.append(finding)
            summary["imported"] = int(summary["imported"]) + 1

        for host in result.hosts[:50]:
            address = host.split(":")[0]
            if address:
                ctx.campaign.host(address)

    if summary["imported"]:  # type: ignore[operator]
        ctx.console.ok(
            f"scanner import: {summary['imported']} finding(s) from "
            f"{len(results)} source(s)"
        )
    return summary


def cross_reference(ctx) -> List[str]:
    """Flag overlaps between hand-found and scanner findings.

    Overlap = high confidence (validated twice). Hand-only criticals that the
    scanner missed are worth calling out: that is the value of manual testing.
    """
    notes: List[str] = []
    by_cve: Dict[str, List] = {}
    for finding in ctx.campaign.findings:
        for cve in finding.cve:
            by_cve.setdefault(cve, []).append(finding)

    confirmed = [cve for cve, items in by_cve.items()
                 if any("imported" in f.tags for f in items)
                 and any("imported" not in f.tags for f in items)]
    if confirmed:
        notes.append(
            "Confirmed by both manual testing and the client's scanner: "
            + ", ".join(sorted(confirmed)[:10])
        )

    missed = [
        f for f in ctx.campaign.findings
        if "imported" not in f.tags and f.severity.rank >= Severity.HIGH.rank
        and f.phase not in (Phase.REPORTING, Phase.REMEDIATION)
    ]
    if missed:
        notes.append(
            f"{len(missed)} high/critical finding(s) were not present in the scanner export — "
            "manual validation surfaced them: "
            + "; ".join(f.title for f in missed[:6])
        )

    if notes:
        ctx.finding(
            title="Scanner cross-reference completed",
            severity="info",
            phase=Phase.VULN_ANALYSIS,
            description="Manual findings were reconciled against the imported commercial "
                        "scanner results.",
            evidence="\n".join(f"- {n}" for n in notes),
            remediation="Keep the scanner subscription for coverage, but budget manual testing "
                        "for what templates and plugins miss.",
            tool="scanner-import", confidence="high",
            tags=["scanner-import", "correlation"],
        )
    return notes
