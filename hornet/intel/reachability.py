"""Reachability proof: does the server actually fetch what the finding claims?

A finding that says "the server fetched my canary URL" is only as good as the canary. Experienced
testers know the failure mode: the payload appears in the response because the *page* echoes it,
because a proxy cached an earlier probe, or because an unrelated worker retried a queue job long
after the test finished. All three produce a green tick and a finding the client cannot reproduce.

This module closes that gap the way a professional engagement does: it stands up a **labelled,
time-boxed listener** the operator controls, hands the target a unique URL for one specific
finding, and then asks the only question that matters — *did a request actually arrive, from the
target's network, carrying this finding's label?*

It reuses :class:`hornet.validation.ValidationServer` for the socket and the kill switch, because
one listener with one audit trail is safer than two.

What counts as proof
--------------------
* the request **arrived at the listener** (not merely echoed in a response body);
* it carried the **label for this finding** (so it cannot be a stray scan);
* it arrived **inside the window** the operator opened;
* the server's own address is **not** the operator's, when a public callback is configured.

Anything that fails one of those tests is reported as ``inconclusive`` with the reason, and that
distinction is carried all the way into the report. A finding that is not proven keeps its
severity but gains an explicit confidence note; nothing is upgraded on optimism.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from ..models import Campaign, Finding
from ..validation.server import ValidationServer

#: Probe kinds and the parameter name each one is delivered through.
KINDS = ("ssrf", "xxe", "redirect", "webhook")

STATUSES = ("pending", "proven", "inconclusive", "failed")


@dataclass
class Attempt:
    """One finding's canary, and what came back."""

    finding_id: str
    kind: str
    label: str
    url: str
    parameter: str = ""
    status: str = "pending"
    evidence: str = ""
    callbacks: List[Dict[str, object]] = field(default_factory=list)
    opened: float = field(default_factory=time.time)
    closed: float = 0.0

    @property
    def window(self) -> float:
        return (self.closed or time.time()) - self.opened

    def to_dict(self) -> Dict[str, object]:
        return {"finding_id": self.finding_id, "kind": self.kind, "label": self.label,
                "url": self.url, "parameter": self.parameter, "status": self.status,
                "evidence": self.evidence, "callbacks": self.callbacks,
                "window_seconds": int(self.window)}


@dataclass
class ReachabilityReport:
    attempts: List[Attempt] = field(default_factory=list)
    listening: bool = False
    public_base: str = ""

    def add(self, attempt: Attempt) -> Attempt:
        self.attempts.append(attempt)
        return self

    def counts(self) -> Dict[str, int]:
        counts = {status: 0 for status in STATUSES}
        for attempt in self.attempts:
            counts[attempt.status] = counts.get(attempt.status, 0) + 1
        return counts

    @property
    def proven(self) -> List[Attempt]:
        return [a for a in self.attempts if a.status == "proven"]

    def to_dict(self) -> Dict[str, object]:
        return {"listening": self.listening, "public_base": self.public_base,
                "counts": self.counts(), "summary": summarise(self),
                "attempts": [a.to_dict() for a in self.attempts]}

    def to_findings(self) -> List[Finding]:
        """One finding per inconclusive attempt: the gap itself is worth reporting.

        A canary that never fired does not mean the vulnerability is absent — it means the
        evidence for reachability is missing. Saying so is the honest version, and it costs the
        client nothing to read.
        """
        out: List[Finding] = []
        for attempt in self.attempts:
            if attempt.status != "inconclusive":
                continue
            out.append(Finding(
                title=f"Unproven reachability: {attempt.kind.upper()} canary did not fire",
                severity="info",
                phase="vulnerability_analysis",
                asset=attempt.url,
                description=(f"A labelled canary was issued for finding {attempt.finding_id} "
                             f"({attempt.kind}) and no matching request arrived at the operator's "
                             f"listener within the window. {attempt.evidence}"),
                impact=("The vulnerability may still exist; what is missing is the proof that the "
                        "target can reach an attacker-controlled destination. Treat the finding "
                        "as unconfirmed until it is reproduced."),
                remediation=("Re-test with a listener reachable from the target's network "
                             "(egress allow-listing, NAT, or an internal jump host), and confirm "
                             "the parameter is actually fetched server-side."),
                evidence=attempt.evidence,
                tool="reachability",
                confidence="low",
                tags=["reachability", "unproven", attempt.kind],
            ))
        return out


# --------------------------------------------------------------------------- #
#  Labelling
# --------------------------------------------------------------------------- #
def make_label(kind: str) -> str:
    """A short, unique label that survives being placed in a URL, XML or a header."""
    return f"hornet-{kind}-{secrets.token_hex(6)}"


def canary_url(base: str, label: str, kind: str = "ssrf") -> str:
    """Build the URL handed to the target.

    The path carries both the kind and the label so the listener can attribute a hit without
    parsing a query string that the target may have rewritten.
    """
    root = (base or "").rstrip("/")
    return f"{root}/canary/{kind}/{label}"


def extract_label(path: str, query: str = "", body: str = "", headers: str = "") -> str:
    """Find a Hornet label anywhere a callback might carry it.

    Targets rewrite URLs, follow redirects and collapse paths, so the label is searched for in
    the path, the query, the body and the headers rather than assumed to be in one place.
    """
    for blob in (path, query, body, headers):
        if not blob:
            continue
        index = blob.find("hornet-")
        if index < 0:
            continue
        chunk = blob[index:]
        # Labels are hornet-<kind>-<12 hex chars>; stop at the first character that cannot be one.
        cleaned = []
        for char in chunk:
            if char.isalnum() or char in "-_":
                cleaned.append(char)
            else:
                break
        return "".join(cleaned)
    return ""


# --------------------------------------------------------------------------- #
#  Live session
# --------------------------------------------------------------------------- #
class ReachabilitySession:
    """A listener plus a registry of open canaries, for the length of one test."""

    def __init__(self, *, host: str = "0.0.0.0", port: int = 0,
                 public_base: str = "", window_seconds: int = 300,
                 log_path: Optional[Path] = None, tls: Optional[Dict[str, Path]] = None) -> None:
        self.public_base = public_base
        self.window_seconds = window_seconds
        self.attempts: Dict[str, Attempt] = {}
        self.calls: List[Dict[str, object]] = []
        self._stop = False
        # port=0 must reach the OS, not a hard-coded fallback: two concurrent sessions (a test
        # suite, or the operator checking two findings) would otherwise fight over the socket.
        self.server = ValidationServer(
            host=host, port=port, label_prefix="hornet-",
            log_path=log_path,
            certfile=(tls or {}).get("certfile"), keyfile=(tls or {}).get("keyfile"))
        # The validation server answers POST beacons; reachability needs GETs from anything that
        # was told to fetch a URL (an SSRF target, an XML parser, a redirect chain). Wrap the
        # handler so both methods are captured without touching the validation contract.
        self._wrap_get()
        self._loaded = False

    # -- listener -------------------------------------------------------- #
    def _wrap_get(self) -> None:
        session = self

        def on_get(handler, path: str) -> None:
            label = extract_label(path, handler.path, "", str(handler.headers))
            session.record(label, kind=_kind_from_url(path), source=handler.client_address[0],
                           method="GET", path=handler.path,
                           user_agent=handler.headers.get("User-Agent", ""))
            handler._respond({"ok": True, "label": label}, 200)

        self.server.on_get = on_get                                    # type: ignore[attr-defined]

    def start(self) -> "ReachabilitySession":
        self.server.start()
        self._loaded = True
        return self

    def stop(self) -> None:
        for attempt in self.attempts.values():
            if attempt.status == "pending":
                attempt.closed = time.time()
                attempt.status = "inconclusive"
                attempt.evidence = (attempt.evidence or "").rstrip() + (
                    f"\nNo labelled request arrived within {int(attempt.window)}s.")
        self.server.stop()

    @property
    def listening(self) -> bool:
        return self._loaded and getattr(self.server, "_server", None) is not None

    def _is_self(self, source: str) -> bool:
        """True when the callback came from the operator's own host rather than the target.

        This only applies to a *published* canary (ngrok, a jump host): the operator opening their
        own tunnel URL in a browser produces a hit that says nothing about the target. When the
        listener is local and unpublished, a loopback hit is the normal lab path — the target is
        running on the same machine — so it counts.
        """
        from urllib.parse import urlparse

        host = (urlparse(self.public_base).hostname or "") if self.public_base else ""
        return bool(host) and source == host

    @property
    def base(self) -> str:
        """Where the target should send its request."""
        if self.public_base:
            return self.public_base
        return f"http://127.0.0.1:{self.server.port}"

    # -- canaries -------------------------------------------------------- #
    def open(self, finding_id: str, kind: str = "ssrf",
             parameter: str = "") -> Attempt:
        label = make_label(kind)
        attempt = Attempt(finding_id=finding_id, kind=kind, label=label,
                          url=canary_url(self.base, label, kind), parameter=parameter)
        self.attempts[finding_id] = attempt
        return attempt

    def record(self, label: str, *, kind: str = "", source: str = "", method: str = "GET",
               path: str = "", user_agent: str = "") -> Optional[Attempt]:
        """Register a callback and, if it matches an open canary, prove it."""
        if not label:
            return None
        attempt = next((a for a in self.attempts.values() if a.label == label), None)
        call = {"label": label, "kind": kind, "source": source, "method": method,
                "path": path, "user_agent": user_agent, "at": time.time()}
        self.calls.append(call)
        if attempt is None:
            return None
        attempt.callbacks.append(call)
        if self._is_self(source):
            call["self"] = True
            attempt.evidence = (
                (attempt.evidence or "") +
                f"\nA request arrived from {source or 'this machine'}, which is the listener's own "
                f"host: that proves the listener works, not that the target can reach it.")
            return attempt
        if attempt.status == "pending":
            attempt.status = "proven"
            attempt.closed = time.time()
            attempt.evidence = (
                f"A {method} request carrying label {label} arrived from {source} "
                f"{int(attempt.window)}s after the canary was issued "
                f"(path {path or '/'}). This is an observed fetch, not a reflection.")
        return attempt

    def poll(self, fetch=None, *, wait: float = 0.0) -> List[Attempt]:
        """Wait for pending canaries. ``fetch`` is an optional poller for a remote listener.

        In-process sessions are answered by the listener thread itself; when the operator has
        published the canary through a public callback (ngrok, a jump host), ``fetch`` receives
        the listener snapshot so the same registry can be reconciled.
        """
        deadline = time.time() + max(0.0, wait)
        while time.time() < deadline:
            if all(a.status != "pending" for a in self.attempts.values()):
                break
            if fetch is not None:
                try:
                    snapshot = fetch() or {}
                except Exception:
                    snapshot = {}
                for event in snapshot.get("events", []) if isinstance(snapshot, dict) else []:
                    label = str(event.get("label") or "")
                    if label:
                        self.record(label, source=str(event.get("remote", "")),
                                    method="GET", path=str(event.get("path", "")))
            time.sleep(0.25)
        return list(self.attempts.values())

    def report(self) -> ReachabilityReport:
        report = ReachabilityReport(listening=self.listening, public_base=self.public_base)
        report.attempts = list(self.attempts.values())
        return report


def _kind_from_url(path: str) -> str:
    for kind in KINDS:
        if f"/canary/{kind}/" in path:
            return kind
    return "unknown"


# --------------------------------------------------------------------------- #
#  Measuring a real target
# --------------------------------------------------------------------------- #
def probe_target(http, attempt: Attempt, url: str, *, parameter: str = "",
                 timeout: int = 15) -> Attempt:
    """Deliver the canary through ``parameter`` and record whether it fires.

    The target is *asked* to fetch the canary. Whether it does is answered only by the listener,
    which is why the response body is recorded as context and never as proof.
    """
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

    parsed = urlparse(url)
    pairs = [(k, attempt.url if k == parameter else v)
             for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    if not pairs:
        pairs = [(parameter or "url", attempt.url)]
    delivered = urlunparse(parsed._replace(query=urlencode(pairs)))
    response = http.get(delivered, retries=0, timeout=timeout)
    body = ""
    if response is not None:
        try:
            body = response.text or ""
        except Exception:
            body = ""
    # Record the response as context. A canary echoed in the body proves nothing on its own —
    # that is exactly the false positive this module exists to prevent.
    echo = attempt.label in body
    attempt.evidence = (
        f"Delivered {attempt.url} via parameter '{parameter}' ({delivered}). "
        + ("The label appears in the response body, which is only a reflection; "
           "proof requires the listener to see the request. " if echo else ""))
    return attempt


def merge_into(campaign: Campaign, report: ReachabilityReport) -> int:
    """Mark proven findings and attach the coverage record."""
    proven = {a.finding_id for a in report.proven}
    for finding in campaign.findings:
        if finding.id in proven:
            finding.extra["reachability"] = "proven by canary"
            if finding.confidence == "medium":
                finding.confidence = "high"
        elif finding.id in {a.finding_id for a in report.attempts}:
            finding.extra["reachability"] = "canary did not fire"
    campaign.metadata["reachability"] = report.to_dict()
    return len(proven)


def summarise(report: ReachabilityReport) -> str:
    counts = report.counts()
    if not report.attempts:
        return "No canary-based reachability checks were performed."
    if counts.get("proven") and not counts.get("inconclusive"):
        return (f"{counts['proven']} finding(s) were proven reachable by an observed fetch to the "
                f"operator's listener, inside the canary window.")
    if counts.get("proven"):
        return (f"{counts['proven']} finding(s) were proven reachable; {counts['inconclusive']} "
                f"canary(s) did not fire and are recorded as unproven rather than assumed.")
    return (f"None of the {len(report.attempts)} canary-based checks produced an observed fetch. "
            f"The findings they relate to remain unconfirmed: the target may block egress, or the "
            f"parameter may not be fetched server-side.")


def for_report(payload: Dict[str, object]) -> Dict[str, object]:
    """Shape a saved reachability run for the HTML template."""
    attempts = list(payload.get("attempts") or [])                 # type: ignore[arg-type]
    for attempt in attempts:                                       # type: ignore[union-attr]
        status = str(attempt.get("status"))
        attempt["pill"] = {"proven": "pill-fail", "inconclusive": "pill-unknown",
                           "failed": "pill-na", "pending": "pill-unknown"}.get(status, "pill-na")
    return {"summary": payload.get("summary") or summarise(
                ReachabilityReport(attempts=[Attempt(finding_id=str(a.get("finding_id")),
                                                     kind=str(a.get("kind")),
                                                     label=str(a.get("label")),
                                                     url=str(a.get("url")),
                                                     status=str(a.get("status")))
                                            for a in attempts])),
            "attempts": attempts, "counts": payload.get("counts") or {},
            "public_base": payload.get("public_base") or ""}


def load(path: Path) -> ReachabilityReport:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    report = ReachabilityReport(listening=bool(payload.get("listening")),
                                public_base=str(payload.get("public_base") or ""))
    for item in payload.get("attempts") or []:
        report.attempts.append(Attempt(**{k: item[k] for k in (
            "finding_id", "kind", "label", "url") if k in item},
            parameter=item.get("parameter", ""), status=item.get("status", "pending"),
            evidence=item.get("evidence", ""), callbacks=item.get("callbacks") or []))
    return report
