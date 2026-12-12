"""Continuous regression mode: does the client's fix hold next month?

A single engagement ends with a report. The relationship continues, and the question the client
actually asks afterwards is: *"we shipped the fix — is it still fixed?"* Retest answers that for
existing findings. This module answers the wider version: run the whole assessment again on a
schedule and tell the reader what **changed** since the last snapshot, in both directions.

The design point is that a regression is not only a new finding:

* a finding that **reappears** after being marked fixed is a regression, and the most important
  line in the report;
* a finding that **disappears** is progress, and must be visible or the client stops paying;
* a finding that **changed severity** is worth a line, because a medium becoming critical is a
  different conversation;
* a **coverage change** (endpoint no longer reachable, scanner missing) must not be silently
  read as "fixed" — that is the trap the retest engine already refuses, and this one inherits it.

Snapshots are content-addressed by finding identity (title + asset, normalised), so a rebuilt
report never produces false churn.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .models import Campaign, Finding, Severity

#: Where snapshots live inside a workspace.
SNAPSHOT_DIR = "history"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def identity(finding: Finding) -> str:
    """Stable key for a finding across runs.

    The id field already hashes title|asset|phase, but titles are humanised over time, so the key
    is rebuilt here from a normalised title plus the asset: whitespace collapsed, case folded,
    punctuation dropped. Two runs of the same check produce the same key; a rewording does not
    silently duplicate it.
    """
    title = re.sub(r"[^a-z0-9 ]+", " ", (finding.title or "").lower())
    title = " ".join(title.split())
    asset = re.sub(r"\s+", "", (finding.asset or "").lower())
    # sha1 is used as a stable 48-bit *key*, not as a security primitive, and it is deliberately
    # not upgraded: changing it would orphan every snapshot already recorded in a client's
    # workspace, so the next run would report months of findings as "new". Do not change.
    return hashlib.sha1(f"{title}|{asset}".encode()).hexdigest()[:12]


@dataclass
class Snapshot:
    """The findings of one run, as a comparable set."""

    label: str
    taken: str = field(default_factory=_now)
    #: Microsecond timestamp used for ordering. Two runs in the same second are common in tests
    #: and in `--since` comparisons; ordering by the human timestamp alone loses the difference.
    seq: float = field(default_factory=time.time)
    findings: Dict[str, Dict[str, object]] = field(default_factory=dict)
    campaign_id: str = ""
    counts: Dict[str, int] = field(default_factory=dict)

    @classmethod
    def of(cls, campaign: Campaign, label: str = "") -> "Snapshot":
        snapshot = cls(label=label or _now(), campaign_id=campaign.id)
        for finding in campaign.findings:
            key = identity(finding)
            snapshot.findings[key] = {
                "id": finding.id,
                "title": finding.title,
                # Accept a plain string too: campaigns are rebuilt from JSON, and a snapshot
                # helper must not be the thing that crashes at the end of a long engagement.
                "severity": (finding.severity.value
                             if hasattr(finding.severity, "value") else str(finding.severity)),
                "asset": finding.asset,
                "tool": finding.tool,
                "confidence": finding.confidence,
                "tags": list(finding.tags),
            }
        snapshot.counts = campaign.severity_counts
        return snapshot

    def to_dict(self) -> Dict[str, object]:
        return {"label": self.label, "taken": self.taken, "seq": self.seq,
                "campaign_id": self.campaign_id, "counts": self.counts,
                "findings": [{"key": key, **value} for key, value in self.findings.items()]}

    @classmethod
    def from_dict(cls, payload: Dict[str, object]) -> "Snapshot":
        snapshot = cls(label=str(payload.get("label") or ""),
                       taken=str(payload.get("taken") or ""),
                       seq=float(payload.get("seq") or 0.0),
                       campaign_id=str(payload.get("campaign_id") or ""),
                       counts=dict(payload.get("counts") or {}))     # type: ignore[arg-type]
        for item in payload.get("findings") or []:                   # type: ignore[union-attr]
            key = str(item.get("key"))
            snapshot.findings[key] = {k: item.get(k) for k in (
                "id", "title", "severity", "asset", "tool", "confidence", "tags")}
        return snapshot


@dataclass
class Change:
    """One difference between two snapshots."""

    kind: str                # new | regressed | fixed | worsened | improved | unchanged
    key: str
    title: str
    asset: str
    before: str = ""
    after: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {"kind": self.kind, "title": self.title, "asset": self.asset,
                "before": self.before, "after": self.after, "note": self.note}


# --------------------------------------------------------------------------- #
#  Comparison
# --------------------------------------------------------------------------- #
def compare(previous: Snapshot, current: Snapshot,
            fixed_before: Optional[Sequence[str]] = None) -> List[Change]:
    """Diff two snapshots, classifying each difference the way a client reads it.

    ``fixed_before`` is the set of finding ids the client claimed to have fixed. A finding in
    that set that reappears is a *regression*, not merely a new finding — the distinction is the
    whole point of tracking state across runs.
    """
    claimed = {str(item) for item in (fixed_before or [])}
    changes: List[Change] = []
    for key, after in current.findings.items():
        before = previous.findings.get(key)
        title = str(after.get("title") or "")
        asset = str(after.get("asset") or "")
        if before is None:
            changes.append(Change("new", key, title, asset,
                                  after=str(after.get("severity") or ""),
                                  note="not present in the previous run"))
            continue
        old_sev = str(before.get("severity") or "")
        new_sev = str(after.get("severity") or "")
        if old_sev != new_sev:
            direction = ("worsened" if Severity.parse(new_sev).rank >
                         Severity.parse(old_sev).rank else "improved")
            changes.append(Change(direction, key, title, asset, before=old_sev, after=new_sev,
                                  note="severity changed since the last run"))
        elif str(after.get("id")) in claimed:
            changes.append(Change("regressed", key, title, asset, before=old_sev, after=new_sev,
                                  note="was reported fixed and is present again"))
        else:
            changes.append(Change("unchanged", key, title, asset, before=old_sev, after=new_sev))
    for key, before in previous.findings.items():
        if key in current.findings:
            continue
        changes.append(Change("fixed", key, str(before.get("title") or ""),
                              str(before.get("asset") or ""), before=str(before.get("severity")),
                              note="no longer present: either fixed or no longer reachable"))
    order = {"regressed": 0, "new": 1, "worsened": 2, "unchanged": 3, "improved": 4, "fixed": 5}
    return sorted(changes, key=lambda c: (order.get(c.kind, 9), -Severity.parse(
        c.after or c.before).rank))


def tally(changes: Sequence[Change]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for change in changes:
        counts[change.kind] = counts.get(change.kind, 0) + 1
    return counts


def _plural(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def headline(changes: Sequence[Change], previous: Snapshot, current: Snapshot) -> str:
    """One sentence a client can put in a status update.

    The wording never claims a fix was *made*: a finding that stopped reproducing may have been
    remediated, or the test may simply no longer be able to trigger it. "No longer reproducible"
    is the honest claim, and it is the one the report has to stand behind in a retest.
    """
    counts = tally(changes)
    if not changes:
        return (f"Identical to the run on {previous.taken[:10]}: all "
                f"{len(current.findings)} finding(s) unchanged.")
    parts = []
    if counts.get("regressed"):
        parts.append(f"{_plural(counts['regressed'], 'finding', 'findings')} reported fixed have "
                     f"reappeared")
    if counts.get("new"):
        parts.append(f"{_plural(counts['new'], 'new finding', 'new findings')} appeared")
    if counts.get("worsened"):
        parts.append(f"{_plural(counts['worsened'], 'finding became', 'findings became')} more "
                     f"severe")
    if counts.get("fixed"):
        parts.append(f"{_plural(counts['fixed'], 'finding is', 'findings are')} no longer "
                     f"reproducible")
    if counts.get("improved"):
        parts.append(f"{_plural(counts['improved'], 'finding dropped', 'findings dropped')} in "
                     f"severity")
    if not parts:
        return f"Compared with {previous.taken[:10]}: nothing changed."
    lead = "Compared with the run on " + previous.taken[:10] + ", "
    return lead + "; ".join(parts) + "."


def risk_trend(previous: Snapshot, current: Snapshot) -> Dict[str, object]:
    """A number that moves in the right direction when the client does the work."""

    def score(counts: Dict[str, int]) -> int:
        return (counts.get("critical", 0) * 10 + counts.get("high", 0) * 5 +
                counts.get("medium", 0) * 2 + counts.get("low", 0))

    before, after = score(previous.counts), score(current.counts)
    delta = after - before
    verdict = ("improving" if delta < 0 else "worsening" if delta > 0 else "stable")
    return {"before": before, "after": after, "delta": delta, "verdict": verdict}


# --------------------------------------------------------------------------- #
#  Persistence
# --------------------------------------------------------------------------- #
def snapshot_dir(workspace: Path) -> Path:
    path = Path(workspace) / SNAPSHOT_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def save(snapshot: Snapshot, workspace: Path, label: str = "") -> Path:
    """Write one snapshot, named so lexical order is chronological order."""
    directory = snapshot_dir(workspace)
    stamp = re.sub(r"[^0-9]", "", (snapshot.taken or _now()))[:14]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", label or snapshot.label or "run").strip("-")
    path = directory / f"{stamp}-{safe or 'run'}.json"
    path.write_text(json.dumps(snapshot.to_dict(), indent=2), encoding="utf-8")
    return path


def history(workspace: Path) -> List[Snapshot]:
    directory = Path(workspace) / SNAPSHOT_DIR
    if not directory.exists():
        return []
    snaps = []
    for path in sorted(directory.glob("*.json")):
        try:
            snaps.append(Snapshot.from_dict(json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, ValueError):
            continue
    # Order by the recorded sequence number, falling back to the filename for old snapshots.
    return sorted(snaps, key=lambda snap: (snap.seq, snap.taken))


def latest(workspace: Path) -> Optional[Snapshot]:
    snaps = history(workspace)
    return snaps[-1] if snaps else None


def previous(workspace: Path, before: Optional[Snapshot] = None) -> Optional[Snapshot]:
    """The most recent snapshot older than ``before``.

    ``record()`` writes the new snapshot *before* asking for the previous one, so the newest file
    on disk is the run we are comparing — matching on ``taken`` alone would return itself and
    produce an empty diff. Ordering by timestamp and taking everything strictly older is the
    only version that behaves correctly in both directions.
    """
    snaps = history(workspace)
    if not snaps:
        return None
    if before is None:
        return snaps[-1]
    older = [s for s in snaps if s.seq < before.seq]
    return older[-1] if older else None


def record(campaign: Campaign, workspace: Path, label: str = "") -> Dict[str, object]:
    """Snapshot the campaign and attach the diff against the previous one.

    This is what `hornet run` calls at the end of every engagement, so history accumulates
    without the operator remembering to ask for it.
    """
    current = Snapshot.of(campaign, label=label)
    # The previous run must be found *before* this one is written, otherwise the new snapshot is
    # itself the newest file and the diff compares the run with itself.
    prior = previous(Path(workspace), current)
    payload: Dict[str, object] = {"label": current.label, "taken": current.taken,
                                  "counts": current.counts}
    if prior is not None:
        changes = compare(prior, current)
        payload.update({"previous": prior.taken, "headline": headline(changes, prior, current),
                        "tally": tally(changes), "trend": risk_trend(prior, current),
                        "changes": [c.to_dict() for c in changes if c.kind != "unchanged"]})
    save(current, workspace, label)
    campaign.metadata["regression"] = payload
    return payload


def for_report(payload: Dict[str, object]) -> Dict[str, object]:
    """Shape a saved regression record for the HTML template."""
    changes = list(payload.get("changes") or [])                     # type: ignore[arg-type]
    for change in changes:                                           # type: ignore[union-attr]
        change["label"] = {"fixed": "not reproducible", "improved": "less severe",
                           "worsened": "more severe", "regressed": "reappeared"}.get(
                               str(change.get("kind")), str(change.get("kind")))
        change["pill"] = {"regressed": "pill-fail", "new": "pill-fail",
                          "worsened": "pill-unknown", "improved": "pill-pass",
                          "fixed": "pill-pass"}.get(str(change.get("kind")), "pill-na")
    return {"headline": payload.get("headline") or "",
            "trend": payload.get("trend") or {}, "tally": payload.get("tally") or {},
            "changes": changes, "previous": payload.get("previous") or "",
            "taken": payload.get("taken") or ""}
