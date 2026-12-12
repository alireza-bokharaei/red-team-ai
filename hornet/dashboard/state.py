"""Aggregate live state from disk + in-memory runners for the dashboard.

The dashboard never owns the truth: it reads `campaign.json`, `audit.log`,
phase directories and the terminal/validation registries. That means it works
whether the operator started it before or after the engagement, and a crashed
dashboard never affects a running scan.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _tail(path: Path, lines: int = 200) -> List[str]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            content = fh.readlines()
        return [line.rstrip("\n") for line in content[-lines:]]
    except OSError:
        return []


@dataclass
class EngagementState:
    path: Path
    manifest: Dict[str, Any] = field(default_factory=dict)
    audit: List[Dict[str, Any]] = field(default_factory=list)
    files: List[Dict[str, Any]] = field(default_factory=list)
    updated: float = 0.0
    error: str = ""

    @property
    def name(self) -> str:
        return self.manifest.get("name") or self.path.name

    @property
    def target(self) -> str:
        return (self.manifest.get("target") or {}).get("value", "")

    @property
    def running(self) -> bool:
        return not self.manifest.get("finished")

    @property
    def risk(self) -> float:
        return float(self.manifest.get("risk_score") or 0)

    @property
    def counts(self) -> Dict[str, int]:
        return self.manifest.get("severity_counts") or {}

    def phase_rows(self) -> List[Dict[str, Any]]:
        from ..models import PHASE_LABELS, Phase

        rows = []
        known = {p["phase"]: p for p in self.manifest.get("phases", [])}
        for phase in Phase:
            data = known.get(phase.value, {})
            number, title, subtitle = PHASE_LABELS.get(phase, ("--", phase.value, ""))
            rows.append(
                {
                    "number": number,
                    "title": title,
                    "subtitle": subtitle,
                    "phase": phase.value,
                    "status": data.get("status", "pending"),
                    "findings": len(data.get("findings", [])),
                    "duration": data.get("duration", 0),
                    "summary": data.get("summary", ""),
                }
            )
        return rows

    def to_dict(self, include_findings: bool = True) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": self.name,
            "path": str(self.path),
            "target": self.target,
            "profile": self.manifest.get("profile", ""),
            "started": self.manifest.get("started", ""),
            "finished": self.manifest.get("finished", ""),
            "running": self.running,
            "risk": self.risk,
            "counts": self.counts,
            "hosts": len(self.manifest.get("hosts", [])),
            "open_ports": sum(len(h.get("ports", [])) for h in self.manifest.get("hosts", [])),
            "phases": self.phase_rows(),
            "audit_tail": self.audit[-40:],
            "files": self.files[:80],
            "metadata": self.manifest.get("metadata", {}),
            "updated": self.updated,
        }
        if include_findings:
            payload["findings"] = self.manifest.get("findings", [])
            payload["hosts_detail"] = self.manifest.get("hosts", [])
        return payload


class StateStore:
    """Finds engagement workspaces and keeps a small cache."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self._cache: Dict[str, EngagementState] = {}

    def workspaces(self) -> List[Path]:
        if not self.root.exists():
            return []
        found = [p for p in self.root.iterdir()
                 if p.is_dir() and (p / "campaign.json").exists()]
        return sorted(found, key=lambda p: (p / "campaign.json").stat().st_mtime, reverse=True)

    def load(self, path: Path, max_age: float = 0.0) -> EngagementState:
        path = Path(path)
        key = str(path)
        cached = self._cache.get(key)
        manifest_path = path / "campaign.json"
        try:
            mtime = manifest_path.stat().st_mtime
        except OSError:
            mtime = 0

        if cached and (max_age <= 0 or time.time() - cached.updated < max_age) and \
                cached.updated >= mtime:
            return cached

        state = EngagementState(path=path, updated=time.time())
        manifest = _read_json(manifest_path)
        if manifest is None:
            state.error = "campaign.json missing or invalid"
        else:
            state.manifest = manifest
        state.audit = [
            json.loads(line) for line in _tail(path / "audit.log", 400)
            if line.strip().startswith("{")
        ]
        for sub in ("report", "loot", "artefacts"):
            directory = path / sub
            if not directory.exists():
                continue
            for item in sorted(directory.rglob("*")):
                if item.is_file():
                    state.files.append(
                        {
                            "name": item.name,
                            "path": str(item.relative_to(path)),
                            "size": item.stat().st_size,
                            "kind": sub,
                        }
                    )
        self._cache[key] = state
        return state

    def latest(self) -> Optional[EngagementState]:
        workspaces = self.workspaces()
        if not workspaces:
            return None
        return self.load(workspaces[0])

    def by_name(self, name: str) -> Optional[EngagementState]:
        """Look up by workspace directory name or by campaign name."""
        if not name:
            return self.latest()
        for path in self.workspaces():
            if path.name == name:
                return self.load(path)
        for path in self.workspaces():
            state = self.load(path)
            if state.manifest.get("name") == name:
                return state
        return None
