"""Scenario playbooks — declarative engagement recipes.

A playbook pins the phases, runtime options and report settings for a specific
kind of assessment (external perimeter, internal AD, web app, cloud, OSINT-only,
purple-team validation...). They live as YAML next to this module so operators
can copy, tweak and version their own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

from .orchestrator import resolve_phases


PLAYBOOK_DIR = Path(__file__).parent / "playbooks"


@dataclass
class Playbook:
    name: str
    title: str = ""
    description: str = ""
    phases: List[str] = field(default_factory=list)
    tor: Optional[bool] = None
    active: bool = False
    rate_limit: Optional[float] = None
    tools: Dict[str, Any] = field(default_factory=dict)
    report_formats: List[str] = field(default_factory=lambda: ["html", "pdf", "md", "json"])
    notes: List[str] = field(default_factory=list)
    path: Optional[Path] = None

    def phase_objects(self):
        return resolve_phases(self.phases or None, "standard")


def load(path: Path) -> Playbook:
    if yaml is None:
        raise RuntimeError("PyYAML is required to load playbooks")
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    known = {f for f in Playbook.__dataclass_fields__ if f != "path"}
    payload = {k: v for k, v in data.items() if k in known}
    playbook = Playbook(**payload)
    playbook.path = Path(path)
    return playbook


def available() -> Dict[str, Playbook]:
    books: Dict[str, Playbook] = {}
    if not PLAYBOOK_DIR.exists():
        return books
    for path in sorted(PLAYBOOK_DIR.glob("*.yaml")):
        try:
            book = load(path)
        except Exception:
            continue
        books[book.name or path.stem] = book
    return books


def get(name: str) -> Optional[Playbook]:
    books = available()
    return books.get(name) or books.get(name.lower())
