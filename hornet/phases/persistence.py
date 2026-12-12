"""Phase 07 — Maintaining Access (blue-team oriented).

A red team needs to answer one question here: *if* an attacker got in, how long
could they stay? Instead of installing backdoors, this phase:

  * enumerates the persistence mechanisms that a defender must monitor
    (systemd units, cron, authorized_keys, rc files, LD_PRELOAD, Windows Run
    keys via the generated checklist);
  * detects existing suspicious entries on the audited host, which is often a
    real finding;
  * produces a detection & monitoring plan mapped to each mechanism so the blue
    team can build alerts.

Deliberate design choice: no self-installing implant. Red team engagements that
need a real implant use a licensed C2 under a separate authorisation scope.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

from ..core import PhaseAgent
from ..models import Phase


PERSISTENCE_MECHANISMS = {
    "systemd unit": [
        "/etc/systemd/system/*.service",
        "/etc/systemd/system/*.timer",
        "/usr/lib/systemd/system/*.service",
    ],
    "cron": ["/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*"],
    "ssh authorized_keys": ["/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"],
    "shell rc files": [
        "/etc/profile", "/etc/bash.bashrc", "/root/.bashrc", "/root/.profile",
        "/home/*/.bashrc", "/home/*/.profile",
    ],
    "ld_preload": ["/etc/ld.so.preload"],
    "init scripts": ["/etc/rc.local", "/etc/init.d/*"],
}

SUSPICIOUS_PATTERNS = [
    (r"/dev/(shm|tcp)/", "Execution from /dev/shm or /dev/tcp (fileless style)"),
    (r"base64\s*-d|eval\s*\$\(|curl[^|]*\|\s*(ba)?sh", "Remote payload download-and-execute"),
    (r"nc\s+-[el]|ncat\s+-[el]|socat.*exec", "Reverse shell listener pattern"),
    (r"chmod\s+\+x\s+/tmp/", "Dropper staging binary in /tmp"),
    (r"python[0-9.]*\s+-c\s+['\"].*(socket|subprocess)", "Python reverse shell pattern"),
    (r"/tmp/\.[a-z0-9]{4,}", "Hidden dotfile binary in /tmp"),
]


class PersistenceAgent(PhaseAgent):
    phase = Phase.PERSISTENCE
    key = "07"
    title = "Maintaining Access"
    subtitle = "Persistence surface audit + detection plan (no implants installed)"
    active = False
    requires_authorization = False

    def execute(self) -> None:
        from glob import glob

        inventory: Dict[str, List[str]] = {}
        suspicious: List[str] = []

        for mechanism, patterns in PERSISTENCE_MECHANISMS.items():
            found: List[str] = []
            for pattern in patterns:
                for match in glob(pattern):
                    path = Path(match)
                    if not path.is_file():
                        continue
                    found.append(match)
                    suspicious.extend(self._inspect(mechanism, path))
            inventory[mechanism] = found[:40]

        total = sum(len(v) for v in inventory.values())
        self.console.info(f"{total} persistence-capable artefact(s) present on the audited host")
        self.ctx.artifacts["persistence_inventory"] = inventory

        if suspicious:
            self.finding(
                title="Suspicious persistence-style entries on the audited host",
                severity="high",
                phase=self.phase,
                description="Entries matching known attacker persistence patterns were found. "
                            "Validate each one — some may be legitimate automation.",
                evidence="\n".join(suspicious[:20]),
                impact="If genuine, an attacker already holds durable access to this host.",
                remediation="Triage each entry, remove unauthorised items, rotate credentials, "
                            "and start an incident-response process.",
                cvss_score=8.0, confidence="low", tool="persistence-audit",
                tags=["persistence", "IR"],
            )

        self._detection_plan(inventory)
        self._tunnel_guide()

    # ------------------------------------------------------------------ #
    def _inspect(self, mechanism: str, path: Path) -> List[str]:
        try:
            if path.stat().st_size > 400_000:
                return []
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        hits = []
        for pattern, description in SUSPICIOUS_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                hits.append(f"[{mechanism}] {path}: {description}")
        return hits

    # ------------------------------------------------------------------ #
    def _detection_plan(self, inventory: Dict[str, List[str]]) -> None:
        detections = {
            "systemd unit": "Audit `systemd-analyze verify` on new units; alert on unit creation "
                            "in /etc/systemd/system (auditd: -w /etc/systemd/system -p wa).",
            "cron": "auditd watch on /etc/cron.* and /var/spool/cron; alert on new entries from "
                    "non-config-management sources.",
            "ssh authorized_keys": "auditd watch on authorized_keys files; alert on any append "
                                   "outside the provisioning pipeline.",
            "shell rc files": "File-integrity monitoring on /etc/profile, bash.bashrc and per-user "
                              "rc files.",
            "ld_preload": "Alert if /etc/ld.so.preload ever becomes non-empty.",
            "init scripts": "FIM on /etc/rc.local and /etc/init.d; treat modification as high priority.",
        }
        plan = []
        for mechanism, paths in inventory.items():
            if not paths:
                continue
            plan.append(
                {
                    "mechanism": mechanism,
                    "observed": len(paths),
                    "samples": paths[:5],
                    "detection": detections.get(mechanism, "File-integrity monitoring + change "
                                                           "ticketing."),
                }
            )
        self.ctx.artifacts["persistence_detections"] = plan
        self.ctx.workspace.write_json(self.phase.value, "persistence-inventory.json", inventory)

        self.finding(
            title="Persistence mechanisms mapped to detection coverage",
            severity="info",
            phase=self.phase,
            description="Every persistence class on the host was inventoried and paired with a "
                        "concrete detection rule for the blue team.",
            evidence="\n".join(f"{d['mechanism']}: {d['observed']} artefact(s)" for d in plan),
            remediation="Implement the mapped detections, then re-run this phase to confirm "
                        "coverage.",
            tool="persistence-audit", confidence="high", tags=["detection", "blue-team"],
        )

    # ------------------------------------------------------------------ #
    def _tunnel_guide(self) -> None:
        guide = [
            "# Tunnelling options (authorised engagements only)",
            "## SSH local forward — reach an internal service through the foothold",
            "ssh -N -L 127.0.0.1:8888:internal-host:80 user@foothold",
            "## SSH dynamic forward — SOCKS proxy for the whole toolchain",
            "ssh -N -D 127.0.0.1:1080 user@foothold",
            "proxychains4 -f /etc/proxychains4.conf nmap -sT -Pn internal-host",
            "## chisel — HTTP tunnelling when SSH is filtered",
            "chisel server -p 8080 --reverse --socks5      # operator side",
            "chisel client http://operator:8080 R:socks   # foothold side",
            "## Through Tor as well, chain: Tor SOCKS -> SSH jump -> internal",
            "ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:9050 %h %p' -D 1080 user@foothold",
            "## Record every tunnel in the report: source, destination, lifetime, purpose",
        ]
        self.ctx.artifacts["tunnel_guide"] = guide
        self.console.ok("tunnelling playbook recorded (see runbook)")
