"""Phase 08 — Covering Tracks → reframed as Cleanup & Artefact Verification.

Anti-forensics ("clear the logs so nobody sees us") is deliberately not
implemented. In an authorised engagement the operator's job is the opposite:
leave the target exactly as found, prove it, and hand the blue team the full
timeline. This phase:

  * records the artefacts RedStrike itself created (files, temp dirs, sessions);
  * verifies nothing was left behind;
  * produces a cleanup checklist and a timeline for the defenders;
  * flags log-integrity weaknesses that make attacks *harder* to detect —
    which is a finding the blue team must fix.
"""
from __future__ import annotations

from pathlib import Path
from typing import List

from ..core import PhaseAgent
from ..models import Phase


class CoverTracksAgent(PhaseAgent):
    phase = Phase.COVERING
    key = "08"
    title = "Covering Tracks"
    subtitle = "Cleanup, artefact verification and defender timeline"
    active = False
    requires_authorization = False

    def execute(self) -> None:
        artefacts = self._collect_artefacts()
        self._verify_clean(artefacts)
        self._log_integrity()
        self._timeline()

    # ------------------------------------------------------------------ #
    def _collect_artefacts(self) -> List[str]:
        created: List[str] = []
        for phase_result in self.ctx.campaign.phases:
            created.extend(phase_result.artifacts)
        loot = self.ctx.workspace.path / "loot"
        if loot.exists():
            created.extend(str(p) for p in loot.iterdir())
        self.ctx.workspace.write_json(
            self.phase.value, "artefacts.json", {"created": created, "count": len(created)}
        )
        self.console.info(f"{len(created)} local artefact(s) recorded for the cleanup register")
        return created

    def _verify_clean(self, artefacts: List[str]) -> None:
        checklist = [
            "Uploaded test files removed from every target host (verify with a fresh listing)",
            "Temporary users/accounts created during testing removed",
            "Any shells closed and sessions terminated on the target",
            "Uploaded enumerators (linpeas/winpeas) deleted from remote hosts",
            "Configuration or permission changes reverted to the documented baseline",
            "Passwords changed during testing rotated again and communicated to the client",
            "Loot directory encrypted at rest and transferred to the client's evidence store",
            "Engagement workspace archived, hash-manifest generated, retained per contract",
        ]
        self.ctx.artifacts["cleanup_checklist"] = checklist
        for item in checklist:
            self.console.detail(f"[ ] {item}")

        self.finding(
            title="Cleanup and artefact-removal register prepared",
            severity="info",
            phase=self.phase,
            description="An explicit register of everything created during testing, with the "
                        "removal verification steps required before sign-off.",
            evidence="\n".join(f"[ ] {item}" for item in checklist),
            remediation="Complete each item and attach evidence of removal to the final report.",
            tool="cleanup", confidence="high", tags=["process", "cleanup"],
        )

    # ------------------------------------------------------------------ #
    def _log_integrity(self) -> None:
        """Weak logging makes attacker activity invisible — report it as a gap."""
        log_paths = {
            "auth": Path("/var/log/auth.log"),
            "syslog": Path("/var/log/syslog"),
            "secure": Path("/var/log/secure"),
            "audit": Path("/var/log/audit/audit.log"),
        }
        missing = [name for name, path in log_paths.items() if not path.exists()]
        auditd = Path("/etc/audit/auditd.conf").exists() or Path("/usr/sbin/auditctl").exists()

        if missing:
            self.finding(
                title="Incomplete host logging coverage",
                severity="medium",
                phase=self.phase,
                description="Expected log sources are absent: " + ", ".join(missing),
                impact="Attacker activity on this host may be invisible or unreconstructable "
                       "after the fact.",
                remediation="Enable auditd with a CIS-aligned ruleset, forward logs to a remote "
                            "SIEM, and verify retention covers the investigation window.",
                cvss_score=4.0, confidence="high", tool="log-audit",
                tags=["logging", "blue-team"],
            )
        if not auditd:
            self.finding(
                title="No audit daemon detected",
                severity="high",
                phase=self.phase,
                description="auditd/auditctl is not installed, so syscall-level evidence is not "
                            "being collected.",
                impact="Persistence, privilege escalation and data access leave minimal traces.",
                remediation="Install auditd, deploy rules for identity, execve, cron and key "
                            "files, and ship events off-host.",
                cvss_score=6.5, confidence="medium", tool="log-audit",
                tags=["logging", "auditd", "blue-team"],
            )

    # ------------------------------------------------------------------ #
    def _timeline(self) -> None:
        entries = []
        for phase_result in self.ctx.campaign.phases:
            for command in phase_result.commands:
                entries.append(
                    {
                        "at": command.get("at", ""),
                        "phase": phase_result.phase.value,
                        "command": command.get("cmd", ""),
                        "purpose": command.get("purpose", ""),
                    }
                )
        entries.sort(key=lambda e: e.get("at", ""))
        self.ctx.workspace.write_json(self.phase.value, "engagement-timeline.json", entries)
        self.ctx.artifacts["timeline"] = entries

        self.finding(
            title="Engagement timeline exported for defender correlation",
            severity="info",
            phase=self.phase,
            description=f"{len(entries)} timestamped actions were exported so the blue team can "
                        "correlate them against SIEM/EDR telemetry and confirm detection coverage.",
            evidence="\n".join(f"{e['at']} {e['command']}" for e in entries[:15]),
            remediation="Ingest the timeline, confirm which actions produced alerts, and close "
                        "the gaps with new detections.",
            tool="timeline", confidence="high", tags=["blue-team", "detection"],
        )
