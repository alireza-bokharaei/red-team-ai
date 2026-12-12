"""Scaffolders: generate a valid, commented starting point instead of a blank file.

Every framework loses users at the same place — the first extension. A playbook that fails to
load because one field is misspelled, or a logic checklist whose YAML is not valid, teaches
nothing except that the tool is fussy.

So `hornet playbook new` and `hornet logic new` write files that *already validate*: the
generated file is loaded through the real loader before it is written, and the command refuses to
leave a broken file behind. The generated comments explain the contract in the place the author
will actually read it.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

SLUG_RE = re.compile(r"[^a-z0-9]+")


def _q(value: object) -> str:
    """Quote a scalar for YAML.

    A colon inside a title ("Business-logic flaw: expiry") turns the line into a mapping and the
    file fails to load. Quoting every inserted scalar is the difference between a scaffolder and
    a source of broken files.
    """
    text = str(value).replace("'", "''").replace("\n", " ")
    return f"'{text}'"


def slugify(name: str, fallback: str = "custom") -> str:
    """A stable, filesystem- and CLI-safe identifier."""
    slug = SLUG_RE.sub("-", (name or "").strip().lower()).strip("-")
    return slug or fallback


# --------------------------------------------------------------------------- #
#  Scenario playbook
# --------------------------------------------------------------------------- #
PLAYBOOK_TEMPLATE = """\
# {title_plain}
#
# Scenario playbooks describe *how* an engagement runs: which phases, whether Tor is on, how
# fast to go and what the report must contain. They are loaded by `hornet playbooks` and by
# `hornet run --playbook {slug}`.
#
# Validation happens on load. If this file is wrong, Hornet says exactly which field is wrong
# rather than failing somewhere in the middle of a scan.

name: {slug}
title: {q_title}
description: >
  {description}

# Any of: recon, scan, enum, vuln, exploit, privesc, persistence, cover, report, remedy
# Keep the list honest: a phase you do not run is a gap the report has to admit.
phases: [{phases}]

# Tor is on by default for external work. Turn it off only when the client's allow-list
# requires your real source address (internal assessments, typically).
tor: {tor}

# active: true means the engagement sends packets that a defender could notice.
active: {active}

# Seconds between requests, per client. 0 means "as fast as the target tolerates";
# the HTTP client still backs off per host on 429/503.
rate_limit: {rate_limit}

report_formats: [html, md, json]

notes:
  - "State the authorisation reference before the first packet."
  - "{note}"
"""


def write_playbook(directory: Path, name: str, *, title: str = "", description: str = "",
                   phases: Optional[List[str]] = None, tor: bool = True, active: bool = True,
                   rate_limit: float = 0.4, note: str = "",
                   overwrite: bool = False) -> Path:
    """Write a scenario playbook that has already been validated by the real loader."""
    from .playbooks import load as load_playbook

    slug = slugify(name, "custom-playbook")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{slug}.yaml"
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists (pass --force to replace it)")

    chosen = phases or ["recon", "scan", "vuln", "report"]
    text = PLAYBOOK_TEMPLATE.format(
        slug=slug, q_title=_q(title or slug.replace("-", " ").title()),
        title_plain=(title or slug.replace("-", " ").title()),
        description=description or f"Assessment profile for {slug.replace('-', ' ')}.",
        phases=", ".join(chosen), tor=str(tor).lower(), active=str(active).lower(),
        rate_limit=rate_limit,
        note=note or "Confirm the window and the escalation contact with the client.",
    )
    path.write_text(text, encoding="utf-8")
    # Fail here, not in the middle of an engagement.
    try:
        loaded = load_playbook(path)
        if not loaded.name:
            raise ValueError("playbook has no name")
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path


# --------------------------------------------------------------------------- #
#  Business-logic checklist
# --------------------------------------------------------------------------- #
LOGIC_TEMPLATE = """\
# {title_plain}
#
# A logic checklist is a manual test script. Each step is a judgement call that no scanner can
# make, and each failing step becomes a report finding with the text you write here — so write
# the impact the way the client's finance or compliance team would read it.
#
# Verdicts: pass | fails | n/a | blocked.  Only "fails" produces a finding; "blocked" appears in
# the report as a coverage gap, which is why it is worth recording honestly.

- id: {slug}
  title: {q_title}
  why: >
    {description}
  requires: {q_requires}
  steps:
{steps}
  findings:
{findings}
"""

STEP_TEMPLATE = """\
    - id: {step_id}
      prompt: {prompt}
      how: >
        {how}
      expect: {expect}
"""

FINDING_TEMPLATE = """\
    - step: {step_id}
      title: {q_title}
      severity: {severity}
      impact: >
        {impact}
      remediation: >
        {remediation}
"""


def write_logic(directory: Path, name: str, *, title: str = "", description: str = "",
                requires: str = "Two accounts you control.",
                steps: Optional[List[Dict[str, str]]] = None,
                overwrite: bool = False) -> Path:
    """Write a business-logic checklist that passes schema validation on creation."""
    from . import logic

    slug = slugify(name, "custom-logic")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{slug}.yaml"
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists (pass --force to replace it)")

    chosen = steps or [{
        "id": "first-check",
        "prompt": "Describe the abuse case in one sentence",
        "how": "The exact request or UI sequence, with the values that matter.",
        "expect": "What a correct implementation does with it.",
        "title": "Describe the finding when this check fails",
        "severity": "high",
        "impact": "What the business loses: money, data, trust, regulatory standing.",
        "remediation": "The concrete fix, addressed to the developer who owns it.",
    }]
    step_blocks = []
    finding_blocks = []
    for index, step in enumerate(chosen, 1):
        step_id = step.get("id") or f"check-{index}"
        step_blocks.append(STEP_TEMPLATE.format(
            step_id=step_id,
            prompt=_q(step.get("prompt", "Describe the abuse case")),
            how=step.get("how", "The request sequence."),
            expect=_q(step.get("expect", "The correct behaviour."))))
        finding_blocks.append(FINDING_TEMPLATE.format(
            step_id=step_id,
            q_title=_q(step.get("title", f"Business-logic flaw {step_id}")),
            severity=step.get("severity", "high"),
            impact=step.get("impact", "Business rules can be bypassed."),
            remediation=step.get("remediation", "Enforce the rule server-side.")))

    path.write_text(LOGIC_TEMPLATE.format(
        slug=slug, q_title=_q(title or slug.replace("-", " ").title()),
        title_plain=(title or slug.replace("-", " ").title()),
        description=description or f"Manual checks for {slug.replace('-', ' ')}.",
        q_requires=_q(requires), steps="".join(step_blocks),
        findings="".join(finding_blocks),
    ), encoding="utf-8")
    try:
        book = logic.load_playbook(path)
        logic.validate(book)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path
