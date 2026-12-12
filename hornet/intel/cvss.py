"""CVSS v3.1 base-score calculator (vector parsing + scoring).

Implements the official specification so findings carry honest, reproducible
scores instead of hand-waved severities.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional

from ..models import Severity

AV = {
    "N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2,
}
AC = {
    "L": 0.77, "H": 0.44,
}
PR_UNCHANGED = {
    "N": 0.85, "L": 0.62, "H": 0.27,
}
PR_CHANGED = {
    "N": 0.85, "L": 0.68, "H": 0.5,
}
UI = {
    "N": 0.85, "R": 0.62,
}
CIA = {
    "H": 0.56, "L": 0.22, "N": 0.0,
}


def _roundup(value: float) -> float:
    """CVSS 3.1 Appendix A rounding."""
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


@dataclass
class CVSS:
    av: str = "N"
    ac: str = "L"
    pr: str = "N"
    ui: str = "N"
    scope: str = "U"
    c: str = "H"
    i: str = "H"
    a: str = "H"

    def vector(self) -> str:
        return (
            f"CVSS:3.1/AV:{self.av}/AC:{self.ac}/PR:{self.pr}/UI:{self.ui}/"
            f"S:{self.scope}/C:{self.c}/I:{self.i}/A:{self.a}"
        )

    def base_score(self) -> float:
        changed = self.scope == "C"
        iss = 1 - ((1 - CIA[self.c]) * (1 - CIA[self.i]) * (1 - CIA[self.a]))
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        else:
            impact = 6.42 * iss
        pr = (PR_CHANGED if changed else PR_UNCHANGED)[self.pr]
        exploitability = 8.22 * AV[self.av] * AC[self.ac] * pr * UI[self.ui]
        if impact <= 0:
            return 0.0
        if changed:
            return _roundup(min(1.08 * (impact + exploitability), 10))
        return _roundup(min(impact + exploitability, 10))

    def severity(self) -> Severity:
        return Severity.from_score(self.base_score())

    def temporal(self, exploitability: str = "P", remediation: str = "O",
                 report_confidence: str = "C") -> float:
        e = {"U": 0.91, "P": 0.94, "F": 0.97, "H": 1.0, "X": 1.0}[exploitability]
        rl = {"U": 0.95, "W": 0.96, "T": 0.96, "O": 0.95, "X": 1.0}[remediation]
        rc = {"U": 0.92, "R": 0.96, "C": 1.0, "X": 1.0}[report_confidence]
        return _roundup(self.base_score() * e * rl * rc)

    def to_dict(self) -> Dict[str, object]:
        score = self.base_score()
        return {
            "vector": self.vector(),
            "base_score": score,
            "severity": self.severity().value,
            "temporal_score": self.temporal(),
        }

    @classmethod
    def parse(cls, vector: str) -> Optional["CVSS"]:
        if not vector:
            return None
        parts = {}
        for chunk in vector.strip().split("/"):
            if ":" in chunk:
                key, value = chunk.split(":", 1)
                parts[key.upper()] = value.upper()
        if "CVSS" in parts:
            parts.pop("CVSS")
        try:
            return cls(
                av=parts.get("AV", "N"),
                ac=parts.get("AC", "L"),
                pr=parts.get("PR", "N"),
                ui=parts.get("UI", "N"),
                scope=parts.get("S", "U"),
                c=parts.get("C", "H"),
                i=parts.get("I", "H"),
                a=parts.get("A", "H"),
            )
        except KeyError:
            return None


# Common presets so phase code doesn't re-derive the same vectors.
PRESETS = {
    "rce_unauthenticated": CVSS(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
    "default_credentials": CVSS(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
    "sqli_unauth": CVSS(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="N"),
    "xss_reflected": CVSS(av="N", ac="L", pr="N", ui="R", scope="C", c="L", i="L", a="N"),
    "xss_stored": CVSS(av="N", ac="L", pr="L", ui="R", scope="C", c="L", i="L", a="N"),
    "path_traversal": CVSS(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="N", a="N"),
    "ssrf_basic": CVSS(av="N", ac="L", pr="N", ui="N", scope="C", c="L", i="N", a="N"),
    "open_admin_panel": CVSS(av="N", ac="L", pr="N", ui="N", scope="U", c="H", i="H", a="H"),
    "info_disclosure": CVSS(av="N", ac="L", pr="N", ui="N", scope="U", c="L", i="N", a="N"),
    "missing_headers": CVSS(av="N", ac="H", pr="N", ui="R", scope="U", c="L", i="N", a="N"),
    "weak_tls": CVSS(av="N", ac="H", pr="N", ui="N", scope="U", c="L", i="N", a="N"),
    "smb_signing": CVSS(av="A", ac="H", pr="N", ui="N", scope="U", c="L", i="L", a="N"),
    "priv_esc_local": CVSS(av="L", ac="L", pr="L", ui="N", scope="U", c="H", i="H", a="H"),
    "exposed_service": CVSS(av="N", ac="H", pr="N", ui="N", scope="U", c="L", i="N", a="N"),
    "subdomain_takeover": CVSS(av="N", ac="H", pr="N", ui="R", scope="C", c="L", i="L", a="N"),
}


def score_for(preset: str) -> tuple:
    """Return (vector, score, severity) for a preset name."""
    model = PRESETS.get(preset)
    if model is None:
        model = PRESETS["info_disclosure"]
    return model.vector(), model.base_score(), model.severity()
