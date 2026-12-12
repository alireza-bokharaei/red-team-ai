"""Business-logic testing: manual playbooks whose verdicts become report findings.

Scanners find injected payloads. They do not find "the discount can be applied twice", because
that bug is indistinguishable from normal use without knowing what the business intended. This
module carries the intent: a curated playbook per business model, a terminal checklist the
operator works through, and a deterministic mapping from a failing step to a report finding.

Three design decisions worth knowing:

* **Verdicts are explicit.** Every step must be recorded as pass, fails, n/a or blocked.
  "Blocked" is a first-class outcome and is reported as a coverage gap, because telling a client
  what was *not* tested is part of an honest report.
* **The finding text is written before the test runs.** Severity, impact and remediation come
  from the playbook, not from whatever the tester types at 2 a.m. after a long engagement.
* **Results are data.** A run saves to JSON under the workspace, so the report, the retest
  command and a second operator all read the same record.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional

try:                                             # PyYAML is a hard dependency of the package
    import yaml
except ImportError:                              # pragma: no cover - guarded by CLI
    yaml = None

from ..models import Finding, Phase, Severity

PLAYBOOK_DIR = Path(__file__).resolve().parent / "playbooks"

#: Verdicts an operator can record for a step.
VERDICTS = ("pass", "fails", "n/a", "blocked")

#: Short labels shown in the terminal and in the report.
VERDICT_LABELS = {
    "pass": "behaved correctly",
    "fails": "vulnerable",
    "n/a": "not applicable",
    "blocked": "could not test",
}


# --------------------------------------------------------------------------- #
#  Model
# --------------------------------------------------------------------------- #
@dataclass
class Step:
    """One manual check."""

    id: str
    prompt: str
    how: str = ""
    expect: str = ""
    verdict: str = ""
    note: str = ""

    @property
    def answered(self) -> bool:
        return self.verdict in VERDICTS

    def to_dict(self) -> Dict[str, object]:
        return {"id": self.id, "prompt": self.prompt, "how": self.how,
                "expect": self.expect, "verdict": self.verdict, "note": self.note}


@dataclass
class StepFinding:
    """The report finding produced when ``step`` fails."""

    step: str
    title: str
    severity: str = "medium"
    impact: str = ""
    remediation: str = ""


@dataclass
class LogicPlaybook:
    """A business-model playbook: why it matters, what to try, what to report."""

    id: str
    title: str
    why: str = ""
    requires: str = ""
    steps: List[Step] = field(default_factory=list)
    findings: List[StepFinding] = field(default_factory=list)
    source: str = ""

    def step(self, step_id: str) -> Optional[Step]:
        return next((s for s in self.steps if s.id == step_id), None)

    def finding_for(self, step_id: str) -> Optional[StepFinding]:
        return next((f for f in self.findings if f.step == step_id), None)

    @property
    def progress(self) -> Dict[str, int]:
        counts = {verdict: 0 for verdict in VERDICTS}
        counts["unanswered"] = 0
        for step in self.steps:
            if step.answered:
                counts[step.verdict] += 1
            else:
                counts["unanswered"] += 1
        return counts

    @property
    def complete(self) -> bool:
        return all(step.answered for step in self.steps)

    def to_dict(self) -> Dict[str, object]:
        # The finding templates travel with the verdicts: a saved run must be able to produce
        # the same report findings weeks later, without re-reading the playbook file.
        return {"id": self.id, "title": self.title, "why": self.why,
                "requires": self.requires, "progress": self.progress,
                "steps": [step.to_dict() for step in self.steps],
                "findings": [{"step": f.step, "title": f.title, "severity": f.severity,
                              "impact": f.impact, "remediation": f.remediation}
                             for f in self.findings]}


@dataclass
class LogicRun:
    """Verdicts collected in one sitting, plus everything derived from them."""

    playbooks: List[LogicPlaybook] = field(default_factory=list)
    operator: str = "operator"
    started: str = ""

    def playbook(self, playbook_id: str) -> Optional[LogicPlaybook]:
        return next((p for p in self.playbooks if p.id == playbook_id), None)

    def findings(self) -> List[Finding]:
        """Report findings for every step marked vulnerable."""
        out: List[Finding] = []
        for playbook in self.playbooks:
            for step in playbook.steps:
                if step.verdict != "fails":
                    continue
                template = playbook.finding_for(step.id)
                if template is None:
                    # A failed step with no template still deserves a finding; downgrade it to
                    # medium so an unreviewed playbook cannot inflate a report.
                    template = StepFinding(step=step.id, title=f"Business-logic flaw: {step.prompt}",
                                           severity="medium")
                out.append(Finding(
                    title=template.title,
                    severity=Severity.parse(template.severity),
                    phase=Phase.VULN_ANALYSIS,
                    asset=f"{playbook.title} — {step.prompt}",
                    description=_describe_step(playbook, step),
                    impact=template.impact or (
                        "Business rules can be bypassed for financial or confidentiality gain."),
                    remediation=template.remediation,
                    evidence=_evidence(playbook, step),
                    tool="logic-playbook",
                    confidence="high",
                    tags=["business-logic", playbook.id, step.id],
                ))
        return out

    def coverage(self) -> Dict[str, object]:
        """What was tested, what was not, and why — the honesty section of the report."""
        tested, failed, blocked, skipped, unanswered = [], [], [], [], []
        for playbook in self.playbooks:
            for step in playbook.steps:
                if step.verdict == "pass":
                    tested.append({"playbook": playbook.title, "step": step.prompt})
                elif step.verdict == "fails":
                    failed.append({"playbook": playbook.title, "step": step.prompt})
                elif step.verdict == "blocked":
                    blocked.append({"playbook": playbook.title, "step": step.prompt,
                                    "reason": step.note or "no reason recorded"})
                elif step.verdict == "n/a":
                    skipped.append({"playbook": playbook.title, "step": step.prompt})
                else:
                    unanswered.append(step.id)
        total = sum(len(p.steps) for p in self.playbooks)
        return {
            "total_steps": total,
            "passed": tested,
            "failed": failed,
            "blocked": blocked,
            "not_applicable": skipped,
            "unanswered": unanswered,
            "complete": not unanswered,
            "editorial": _editorial(len(failed), len(blocked), total),
        }

    def to_dict(self) -> Dict[str, object]:
        return {"operator": self.operator, "started": self.started,
                "playbooks": [playbook.to_dict() for playbook in self.playbooks],
                "coverage": self.coverage()}

    @classmethod
    def from_dict(cls, payload: Dict[str, object]) -> "LogicRun":
        run = cls(operator=str(payload.get("operator") or "operator"),
                  started=str(payload.get("started") or ""))
        for item in payload.get("playbooks") or []:                       # type: ignore[union-attr]
            book = LogicPlaybook(id=str(item.get("id")), title=str(item.get("title") or ""),
                                 why=str(item.get("why") or ""),
                                 requires=str(item.get("requires") or ""))
            for raw in item.get("steps") or []:                           # type: ignore[union-attr]
                book.steps.append(Step(id=str(raw.get("id")), prompt=str(raw.get("prompt") or ""),
                                       how=str(raw.get("how") or ""),
                                       expect=str(raw.get("expect") or ""),
                                       verdict=str(raw.get("verdict") or ""),
                                       note=str(raw.get("note") or "")))
            for raw in item.get("findings") or []:                        # type: ignore[union-attr]
                book.findings.append(StepFinding(step=str(raw.get("step")),
                                                 title=str(raw.get("title") or ""),
                                                 severity=str(raw.get("severity") or "medium"),
                                                 impact=str(raw.get("impact") or ""),
                                                 remediation=str(raw.get("remediation") or "")))
            run.playbooks.append(book)
        return run


# --------------------------------------------------------------------------- #
#  Loading
# --------------------------------------------------------------------------- #
def playbook_paths(directory: Optional[Path] = None) -> List[Path]:
    root = Path(directory) if directory else PLAYBOOK_DIR
    return sorted(root.glob("*.yaml")) if root.exists() else []


def load_playbook(path: Path) -> LogicPlaybook:
    """Parse and validate one playbook file, raising ``ValueError`` on schema drift."""
    if yaml is None:
        raise RuntimeError("PyYAML is required to load logic playbooks")
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if isinstance(data, dict):                    # accept a single mapping per file
        data = [data]
    if not isinstance(data, list) or not data:
        raise ValueError(f"{path}: expected a list of playbooks")
    raw = data[0]
    book = LogicPlaybook(
        id=str(raw.get("id") or Path(path).stem),
        title=str(raw.get("title") or raw.get("id") or Path(path).stem),
        why=_squash(raw.get("why") or ""),
        requires=_squash(raw.get("requires") or ""),
        source=str(path),
    )
    for item in raw.get("steps") or []:
        book.steps.append(Step(id=str(item.get("id")), prompt=_squash(item.get("prompt") or ""),
                               how=_squash(item.get("how") or ""),
                               expect=_squash(item.get("expect") or "")))
    for item in raw.get("findings") or []:
        book.findings.append(StepFinding(step=str(item.get("step")),
                                         title=_squash(item.get("title") or ""),
                                         severity=str(item.get("severity") or "medium").lower(),
                                         impact=_squash(item.get("impact") or ""),
                                         remediation=_squash(item.get("remediation") or "")))
    validate(book)
    return book


def catalogue(directory: Optional[Path] = None) -> List[LogicPlaybook]:
    """Every playbook shipping with the package, in file order."""
    books: List[LogicPlaybook] = []
    for path in playbook_paths(directory):
        try:
            books.append(load_playbook(path))
        except (ValueError, KeyError, TypeError) as exc:               # skip a broken file
            books.append(LogicPlaybook(id=Path(path).stem, title=Path(path).stem,
                                       why=f"unreadable playbook: {exc}"))
    return books


def validate(book: LogicPlaybook) -> List[str]:
    """Return the schema problems in ``book``; empty means it is usable."""
    problems: List[str] = []
    if not book.id:
        problems.append("missing id")
    if not book.steps:
        problems.append("no steps")
    seen = set()
    for step in book.steps:
        if not step.id:
            problems.append("step without an id")
        elif step.id in seen:
            problems.append(f"duplicate step id {step.id!r}")
        seen.add(step.id)
        if not step.prompt:
            problems.append(f"step {step.id!r} has no prompt")
    step_ids = {step.id for step in book.steps}
    for item in book.findings:
        if item.step not in step_ids:
            problems.append(f"finding references unknown step {item.step!r}")
        if Severity.parse(item.severity).value != item.severity:
            problems.append(f"unknown severity {item.severity!r} for step {item.step!r}")
        if not item.title:
            problems.append(f"finding for step {item.step!r} has no title")
    covered = {item.step for item in book.findings}
    for step in book.steps:
        if step.id not in covered:
            problems.append(f"step {step.id!r} has no finding template")
    if problems:
        raise ValueError(f"{book.source or book.id}: " + "; ".join(problems))
    return problems


def summary(book: LogicPlaybook) -> str:
    """One-line description for a catalogue listing."""
    return (f"{len(book.steps)} checks · "
            f"{len({f.severity for f in book.findings})} severity levels · "
            f"{'ready' if book.steps and book.findings else 'incomplete'}")


# --------------------------------------------------------------------------- #
#  Reporting glue
# --------------------------------------------------------------------------- #
def _describe_step(book: LogicPlaybook, step: Step) -> str:
    """Explain the confirmed bug so a developer who was not there can reproduce it."""
    parts = [f"While testing {book.title.lower()}, the check \u201c{step.prompt}\u201d was "
             f"confirmed to fail against the live application."]
    if step.how:
        parts.append(f"Reproduction: {step.how}")
    if step.expect:
        parts.append(f"Expected behaviour: {step.expect}")
    parts.append("The evidence below is the operator's record of what the application actually "
                 "did; the test was performed manually because the defect is a violation of "
                 "business intent rather than a signature a scanner can match.")
    return " ".join(parts)


def _evidence(book: LogicPlaybook, step: Step) -> str:
    lines = [f"PLAYBOOK  {book.id} — {book.title}",
             f"STEP      {step.id}: {step.prompt}"]
    if step.how:
        lines.append(f"PROCEDURE {step.how}")
    if step.expect:
        lines.append(f"EXPECTED  {step.expect}")
    lines.append(f"RESULT    {VERDICT_LABELS['fails']}")
    if step.note:
        lines.append(f"NOTES     {step.note}")
    return "\n".join(lines)


def _editorial(failed: int, blocked: int, total: int) -> str:
    """A human sentence about the coverage of manual testing."""
    if not total:
        return "No business-logic checks were selected for this engagement."
    if failed and not blocked:
        return (f"{failed} of {total} business-logic checks failed. The failures were reproduced "
                f"manually and are recorded with the exact procedure used, so they can be "
                f"re-verified after the fix.")
    if failed and blocked:
        return (f"{failed} of {total} business-logic checks failed and {blocked} could not be "
                f"exercised in this environment. The blocked checks are listed so the client can "
                f"arrange access and close the gap.")
    if blocked:
        return (f"{blocked} of {total} business-logic checks could not be exercised in this "
                f"environment; the remainder behaved as intended.")
    return (f"All {total} business-logic checks behaved as intended — pricing, recovery, tenancy "
            f"and financial limits held under deliberate abuse.")


def _squash(value: object) -> str:
    """Collapse YAML folded/indented text into a single readable line."""
    return " ".join(str(value or "").split())


def resolve(selector: Optional[str], directory: Optional[Path] = None) -> List[LogicPlaybook]:
    """Playbooks named by ``selector`` (comma-separated ids, or ``all``)."""
    books = {book.id: book for book in catalogue(directory)}
    if not selector or selector.strip().lower() in ("all", "*"):
        return list(books.values())
    wanted: List[LogicPlaybook] = []
    for name in (part.strip() for part in selector.split(",")):
        if not name:
            continue
        book = books.get(name)
        if book is None:
            raise ValueError(f"unknown playbook {name!r}; available: {', '.join(sorted(books))}")
        wanted.append(book)
    return wanted


def save(run: LogicRun, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(run.to_dict(), indent=2), encoding="utf-8")
    return path


def load(path: Path) -> LogicRun:
    return LogicRun.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def merge_into(campaign, run: LogicRun) -> int:
    """Add the run's findings to a campaign and stash the coverage for the report."""
    added = 0
    for finding in run.findings():
        campaign.add_finding(finding)
        added += 1
    existing = campaign.metadata.get("logic") or {}
    merged = existing.get("playbooks") if isinstance(existing, dict) else None
    payload = run.to_dict()
    if merged:
        payload["playbooks"] = list(merged) + [
            book for book in payload["playbooks"]
            if book["id"] not in {b["id"] for b in merged}]
    campaign.metadata["logic"] = payload
    return added


def unanswered(run: LogicRun) -> Iterable[Step]:
    for playbook in run.playbooks:
        for step in playbook.steps:
            if not step.answered:
                yield step


def for_report(payload: Dict[str, object]) -> Dict[str, object]:
    """Shape a saved logic run for the HTML template."""
    books = []
    for book in payload.get("playbooks") or []:                        # type: ignore[union-attr]
        steps = []
        for step in book.get("steps") or []:                           # type: ignore[union-attr]
            verdict = str(step.get("verdict") or "")
            steps.append({**step,
                          "css": {"pass": "did", "fails": "failed", "blocked": "blocked"}.get(
                              verdict, "na" if verdict else "open"),
                          "label": VERDICT_LABELS.get(verdict, "not recorded")})
        books.append({**book, "steps": steps})
    coverage = payload.get("coverage") or {}
    return {"playbooks": books, "coverage": coverage,
            "editorial": (coverage or {}).get("editorial", "")}
