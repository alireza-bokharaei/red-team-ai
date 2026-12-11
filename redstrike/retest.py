"""Retest engine: prove a fix worked, then hand the client the proof.

The most valuable report in a retainer is not the assessment — it is the one that arrives
after the client says "fixed". It closes the loop, it is cheap to produce, and it stops the
same finding being reported three engagements in a row.

How it works:

1. Every finding gets a **check** — a small, deterministic probe that answers one question:
   "is this still true?" Where a check can be generated from the finding itself (HTTP
   status, header presence, TLS version, banner, reachable port) it is; otherwise the
   finding is marked *manual* and the operator records the outcome, because pretending to
   automate a human judgement is worse than admitting it.
2. The first run records the **baseline** (``retest/baseline.json``).
3. Every later run re-executes the checks and diffs against the baseline, producing
   *fixed*, *still vulnerable*, *partially fixed*, *not testable* or *regressed*.

Checks are deliberately harmless: read-only requests, no payloads that change state, no
exploitation. A retest must never be able to break the thing it is checking.
"""
from __future__ import annotations

import json
import re
import ssl
import socket
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlparse

from .models import Campaign, Finding

CHECKABLE = ("exposure", "headers", "crypto", "disclosure", "datastore", "cors", "auth")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
#  Check model
# --------------------------------------------------------------------------- #
@dataclass
class Check:
    """One reproducible question with a boolean answer."""

    finding_id: str
    kind: str                     # http_status | header | tls_version | port | banner | manual
    target: str = ""              # URL or host:port the check talks to
    argument: str = ""            # header name, banner regex, port number…
    expect: str = ""              # what "vulnerable" looks like
    description: str = ""         # shown in the report
    manual: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Observation:
    """The result of running one check once."""

    finding_id: str
    kind: str
    vulnerable: Optional[bool]     # None = could not be tested
    detail: str = ""
    evidence: str = ""
    at: str = field(default_factory=utcnow)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
#  Check generation
# --------------------------------------------------------------------------- #
_BANNER_RE = re.compile(r"(?:server|version|banner)[:\s]+([^\s,;]+)", re.IGNORECASE)


def _host_port(asset: str) -> Optional[tuple]:
    """Parse ``host:port`` or a URL into (host, port, scheme)."""
    asset = (asset or "").strip()
    if not asset:
        return None
    if "://" in asset:
        parsed = urlparse(asset)
        scheme = parsed.scheme
        port = parsed.port or (443 if scheme == "https" else 80)
        return parsed.hostname, port, scheme
    if ":" in asset and not asset.count(":") > 1:
        host, _, port = asset.partition(":")
        try:
            return host, int(port), None
        except ValueError:
            return None
    return None


def check_for(finding: Finding) -> Check:
    """Derive the most specific harmless probe for a finding."""
    from .report import voice

    technique = voice.classify(finding).key
    title = (finding.title or "").lower()
    asset = finding.asset or ""
    parsed = _host_port(asset)

    if "header" in title or technique == "headers":
        return Check(
            finding_id=finding.id, kind="header",
            target=asset if "://" in asset else f"https://{voice.humanise_title(asset)}",
            argument=_missing_header(finding),
            expect="header absent",
            description="Request the page and check whether the security header is present.",
        )
    if technique == "cors" or "cors" in title:
        if "://" not in asset:
            return _manual(finding, "No URL was recorded for this finding, so the cross-origin "
                                    "behaviour must be checked by hand.")
        return Check(
            finding_id=finding.id, kind="cors", target=asset,
            argument="https://rs-retest.invalid",
            expect="Access-Control-Allow-Origin reflects an unrelated origin",
            description="Send a request with an unrelated Origin and inspect the CORS headers.",
        )
    if technique in ("crypto",) or any(k in title for k in ("tls", "ssl", "certificate")):
        host, port, _ = parsed or (None, None, None)
        if not host:
            return _manual(finding, "This finding has no host to connect to, so the TLS "
                                    "version must be checked by hand.")
        return Check(
            finding_id=finding.id, kind="tls_version", target=host or asset,
            argument=str(port or 443),
            expect="TLS 1.0 or 1.1 accepted",
            description="Attempt a handshake with a deprecated TLS version.",
        )
    if technique == "datastore" or any(k in title for k in ("redis", "mongo", "elastic", "memcache")):
        host, port, _ = parsed or (None, None, None)
        return Check(
            finding_id=finding.id, kind="port", target=host or asset,
            argument=str(port or 6379),
            expect="TCP connect succeeds",
            description="Check whether the datastore port is reachable from outside.",
        )
    if any(k in title for k in ("exposed", "open port", "internet-facing", "reachable")):
        host, port, _ = parsed or (None, None, None)
        return Check(
            finding_id=finding.id, kind="port", target=host or asset,
            argument=str(port or 0),
            expect="TCP connect succeeds",
            description="Check whether the service port still answers.",
        )
    if technique == "disclosure" or any(k in title for k in ("version", "banner", "disclos")):
        if not (parsed or "://" in asset):
            return _manual(finding, "This disclosure was found with DNS or OSINT tooling and "
                                    "needs a human to re-check.")
        return Check(
            finding_id=finding.id, kind="banner", target=asset,
            argument=_BANNER_RE.pattern,
            expect="version string present in response",
            description="Request the service and look for a version string in the response.",
        )
    return _manual(finding, "This finding needs a human to confirm the fix.")


def _manual(finding: Finding, description: str) -> Check:
    return Check(finding_id=finding.id, kind="manual", description=description, manual=True)


def _missing_header(finding: Finding) -> str:
    text = f"{finding.title} {finding.description} {finding.evidence}".lower()
    for header in ("content-security-policy", "strict-transport-security",
                   "x-frame-options", "x-content-type-options", "referrer-policy"):
        if header in text:
            return header
    return "content-security-policy"


# --------------------------------------------------------------------------- #
#  Probes — all read-only, short timeouts, no state changes
# --------------------------------------------------------------------------- #
def _http_get(url: str, timeout: float = 8.0, headers: Optional[Dict[str, str]] = None):
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, headers=headers or {"User-Agent": "RedStrike-Retest/1"})
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, dict(response.headers), response.read(65536)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), (exc.read(4096) if exc.fp else b"")
    except Exception as exc:                       # network, DNS, TLS — all "could not test"
        raise RuntimeError(str(exc)) from exc


def _probe_header(check: Check, timeout: float) -> Observation:
    try:
        status, headers, _ = _http_get(check.target, timeout)
    except RuntimeError as exc:
        return Observation(check.finding_id, "header", None, error=str(exc))
    lowered = {key.lower(): value for key, value in headers.items()}
    present = check.argument.lower() in lowered
    return Observation(
        check.finding_id, "header", vulnerable=not present,
        detail=f"{check.argument}: {'present' if present else 'missing'} (HTTP {status})",
        evidence=json.dumps({k: v for k, v in lowered.items() if k.startswith(("content-", "strict-",
                                                                             "x-", "referrer"))},
                            indent=2)[:800],
    )


def _probe_cors(check: Check, timeout: float) -> Observation:
    origin = check.argument or "https://rs-retest.invalid"
    try:
        _, headers, _ = _http_get(check.target, timeout, headers={
            "User-Agent": "RedStrike-Retest/1", "Origin": origin,
        })
    except RuntimeError as exc:
        return Observation(check.finding_id, "cors", None, error=str(exc))
    lowered = {key.lower(): value for key, value in headers.items()}
    allow = lowered.get("access-control-allow-origin", "")
    creds = lowered.get("access-control-allow-credentials", "")
    vulnerable = allow in ("*", origin)
    return Observation(
        check.finding_id, "cors", vulnerable=vulnerable,
        detail=(f"Origin {origin} → allow-origin: {allow or '(absent)'}, "
                f"credentials: {creds or '(absent)'}"),
        evidence=json.dumps({"origin_sent": origin, "allow_origin": allow,
                             "allow_credentials": creds}, indent=2),
    )


def _probe_port(check: Check, timeout: float) -> Observation:
    host = check.target
    try:
        port = int(check.argument)
    except (TypeError, ValueError):
        return Observation(check.finding_id, "port", None, error="no port recorded")
    if not port:
        return Observation(check.finding_id, "port", None, error="no port recorded")
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return Observation(check.finding_id, "port", vulnerable=True,
                               detail=f"tcp/{port} on {host} still accepts connections",
                               evidence=f"connect {host}:{port} → open")
    except OSError as exc:
        # A refusal is only meaningful evidence when the port used to answer. When the host
        # itself is unknown (DNS failure, no route) we cannot conclude anything about the fix.
        unknown_host = isinstance(exc, socket.gaierror) or exc.__class__.__name__ in (
            "gaierror", "herror", "timeout", "TimeoutError")
        return Observation(
            check.finding_id, "port",
            vulnerable=None if unknown_host else False,
            detail=(f"could not resolve or reach {host}:{port} — inconclusive"
                    if unknown_host else f"tcp/{port} on {host} refused or filtered"),
            evidence=f"connect {host}:{port} → {exc.__class__.__name__}",
            error="unreachable host" if unknown_host else "",
        )


def _probe_tls(check: Check, timeout: float) -> Observation:
    host = check.target
    try:
        port = int(check.argument)
    except (TypeError, ValueError):
        port = 443
    for version, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"),
                          (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.minimum_version = version
            context.maximum_version = version
        except (ValueError, ssl.SSLError):
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host):
                    return Observation(check.finding_id, "tls_version", vulnerable=True,
                                       detail=f"{name} still accepted on {host}:{port}",
                                       evidence=f"handshake {host}:{port} with {name} → ok")
        except Exception:
            continue
    return Observation(check.finding_id, "tls_version", vulnerable=False,
                       detail=f"deprecated TLS versions refused on {host}:{port}",
                       evidence="TLS 1.0 and 1.1 handshakes failed")


def _probe_banner(check: Check, timeout: float) -> Observation:
    url = check.target if "://" in check.target else f"https://{check.target}"
    try:
        status, headers, body = _http_get(url, timeout)
    except RuntimeError as exc:
        return Observation(check.finding_id, "banner", None, error=str(exc))
    server = headers.get("Server") or headers.get("server") or ""
    text = body.decode("utf-8", "replace")[:4000]
    match = re.search(r"\d+\.\d+(\.\d+)?", f"{server} {text}")
    vulnerable = bool(match)
    return Observation(
        check.finding_id, "banner", vulnerable=vulnerable,
        detail=(f"version string '{match.group(0)}' still disclosed" if vulnerable
                else "no version string in the response"),
        evidence=f"HTTP {status}\nServer: {server or '(none)'}\n"
                 f"{('body contains ' + match.group(0)) if match else 'no version in body'}",
    )


PROBES: Dict[str, Callable[[Check, float], Observation]] = {
    "header": _probe_header,
    "cors": _probe_cors,
    "port": _probe_port,
    "tls_version": _probe_tls,
    "banner": _probe_banner,
}


def run_check(check: Check, timeout: float = 8.0) -> Observation:
    """Execute one check. Never raises: an untestable finding is a result, not a crash."""
    if check.manual or check.kind not in PROBES:
        return Observation(check.finding_id, "manual", None,
                           detail="needs human confirmation")
    try:
        return PROBES[check.kind](check, timeout)
    except Exception as exc:                       # defensive: a probe must never abort a run
        return Observation(check.finding_id, check.kind, None, error=str(exc))


# --------------------------------------------------------------------------- #
#  Plans, baselines and diffs
# --------------------------------------------------------------------------- #
@dataclass
class RetestPlan:
    campaign: Campaign
    checks: List[Check] = field(default_factory=list)

    @property
    def automated(self) -> List[Check]:
        return [c for c in self.checks if not c.manual]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.campaign.target.value,
            "campaign": self.campaign.name,
            "generated": utcnow(),
            "checks": [check.to_dict() for check in self.checks],
        }


def plan(campaign: Campaign) -> RetestPlan:
    """One check per finding, in the order the report lists them."""
    ordered = sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True)
    return RetestPlan(campaign=campaign, checks=[check_for(f) for f in ordered])


def execute(retest_plan: RetestPlan, timeout: float = 8.0,
            only: Optional[Sequence[str]] = None) -> List[Observation]:
    """Run every automated check (or only the given finding ids)."""
    observations: List[Observation] = []
    for check in retest_plan.checks:
        if only and check.finding_id not in only:
            continue
        observations.append(run_check(check, timeout))
    return observations


def save_baseline(observations: List[Observation], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "recorded": utcnow(),
        "observations": [obs.to_dict() for obs in observations],
    }, indent=2), encoding="utf-8")
    return path


def load_baseline(path: Path) -> Dict[str, Dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return {obs["finding_id"]: obs for obs in payload.get("observations", [])}


#: How a change from baseline is described. The wording is the deliverable.
OUTCOMES = ("fixed", "still vulnerable", "partially fixed", "regressed",
            "not testable", "needs manual check")


def compare(baseline: Dict[str, Dict[str, Any]],
            observations: List[Observation]) -> List[Dict[str, Any]]:
    """Diff a retest run against the baseline, finding by finding."""
    rows: List[Dict[str, Any]] = []
    for obs in observations:
        before = baseline.get(obs.finding_id)
        if obs.vulnerable is None:
            outcome = "needs manual check" if obs.kind == "manual" else "not testable"
        elif before is None:
            outcome = "still vulnerable" if obs.vulnerable else "fixed"
        elif before.get("vulnerable") is True and obs.vulnerable is False:
            # Port checks need care: a host that stopped answering is not the same as a fixed
            # service. Say so instead of claiming a fix that was never verified.
            if obs.kind == "port" and "refused or filtered" in (obs.detail or ""):
                outcome = "not testable"
            else:
                outcome = "fixed"
        elif before.get("vulnerable") is False and obs.vulnerable is True:
            outcome = "regressed"
        elif before.get("vulnerable") is True and obs.vulnerable is True:
            outcome = "still vulnerable"
        else:
            outcome = "fixed"
        rows.append({
            "finding_id": obs.finding_id,
            "kind": obs.kind,
            "before": None if before is None else before.get("vulnerable"),
            "after": obs.vulnerable,
            "outcome": outcome,
            "detail": obs.detail or obs.error,
            "evidence": obs.evidence,
            "checked_at": obs.at,
        })
    return rows


def tally(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {outcome: 0 for outcome in OUTCOMES}
    for row in rows:
        counts[row["outcome"]] = counts.get(row["outcome"], 0) + 1
    return counts


def headline(rows: List[Dict[str, Any]], campaign: Campaign) -> str:
    """One sentence the client can forward to their manager."""
    counts = tally(rows)
    fixed = counts.get("fixed", 0)
    open_now = counts.get("still vulnerable", 0) + counts.get("regressed", 0)
    total = len(rows)
    if total == 0:
        return "No checks were run."
    if open_now == 0 and fixed:
        return (f"All {fixed} re-tested findings on {campaign.target.host} are fixed. "
                f"Nothing we previously reported still reproduces.")
    if fixed and open_now:
        return (f"{fixed} of {total} findings on {campaign.target.host} are fixed; "
                f"{open_now} still reproduce and need another pass.")
    if open_now:
        return (f"None of the {total} re-tested findings on {campaign.target.host} are fixed "
                f"yet. The evidence for each is in the table below.")
    return (f"{total} findings on {campaign.target.host} could not be tested automatically; "
            f"manual confirmation is listed below.")
