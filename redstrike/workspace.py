"""Engagement workspace: directory layout, artefacts, audit log."""
from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List

from .models import Campaign, utcnow


PHASE_DIRS = {
    "reconnaissance": "01-recon",
    "scanning": "02-scan",
    "enumeration": "03-enum",
    "vulnerability_analysis": "04-vuln",
    "gaining_access": "05-access",
    "privilege_escalation": "06-privesc",
    "maintaining_access": "07-persistence",
    "covering_tracks": "08-cleanup",
    "reporting": "09-report",
    "remediation": "10-remediation",
    "osint": "01-recon/osint",
    "lateral_movement": "05-access/lateral",
}


class Workspace:
    """Filesystem layout for one engagement.

    engagements/<slug>-<stamp>/
        campaign.json      machine-readable state (reload with --resume)
        audit.log          append-only JSONL of every action
        tor/               ip history + circuit snapshots
        loot/              validated artefacts (hashes, creds found, shells)
        01-recon/ ... 10-remediation/
        report/            html / pdf / md / json deliverables
    """

    def __init__(self, root: Path, slug: str) -> None:
        self.root = Path(root)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        self.slug = "".join(c if c.isalnum() or c in "-._" else "-" for c in slug)[:40]
        self.path = self.root / f"{self.slug}-{stamp}"
        self.path.mkdir(parents=True, exist_ok=True)
        for sub in set(PHASE_DIRS.values()) | {"tor", "loot", "report", "logs"}:
            (self.path / sub).mkdir(parents=True, exist_ok=True)
        self._audit = self.path / "audit.log"
        self.campaign_file = self.path / "campaign.json"

    # ------------------------------------------------------------------ #
    def phase_dir(self, phase: str) -> Path:
        directory = self.path / PHASE_DIRS.get(phase, phase)
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def file(self, phase: str, name: str) -> Path:
        target = self.phase_dir(phase) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def write_text(self, phase: str, name: str, content: str) -> Path:
        path = self.file(phase, name)
        path.write_text(content, encoding="utf-8", errors="replace")
        return path

    def write_json(self, phase: str, name: str, payload: Any) -> Path:
        path = self.file(phase, name)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    # ------------------------------------------------------------------ #
    def audit(self, event: str, **fields: Any) -> None:
        record = {"ts": utcnow(), "event": event}
        record.update({k: v for k, v in fields.items() if v is not None})
        with self._audit.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    def save_campaign(self, campaign: Campaign) -> Path:
        self.campaign_file.write_text(campaign.to_json(), encoding="utf-8")
        return self.campaign_file

    def load_campaign(self) -> Campaign:
        return Campaign.from_dict(json.loads(self.campaign_file.read_text(encoding="utf-8")))

    # ------------------------------------------------------------------ #
    def tree(self) -> List[str]:
        lines = []
        for path in sorted(self.path.rglob("*")):
            rel = path.relative_to(self.path)
            depth = len(rel.parts) - 1
            marker = "/" if path.is_dir() else ""
            size = ""
            if path.is_file():
                size = f"  ({path.stat().st_size:,}B)"
            lines.append("  " * depth + rel.name + marker + size)
        return lines

    def archive(self) -> Path:
        base = self.path.parent / f"{self.path.name}"
        shutil.make_archive(str(base), "zip", root_dir=self.path)
        return Path(f"{base}.zip")


def temp_dir(prefix: str = "redstrike-") -> Path:
    return Path(tempfile.mkdtemp(prefix=prefix))
