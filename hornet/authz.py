"""Multi-role authorisation testing: the bug scanners get wrong most often.

A scanner sends one request and checks the response. Authorisation bugs live in the
*difference* between two requests made by two different identities. That is why broken
access control has sat at the top of the OWASP Top 10 for a decade while automated tools
report it rarely: the tool has no second identity.

This module gives Hornet one.

    ┌────────────┐   same request, four identities
    │ anonymous  │──► GET /api/v2/invoices/1041
    │ user-a     │──► 200 {"invoice": …}      ← the bug
    │ user-b     │──► 403
    │ admin      │──► 200
    └────────────┘

Two failure classes are detected:

* **Horizontal** (IDOR / BOLA) — user B can read user A's object. The request is identical
  except for the object identifier and the session.
* **Vertical** (privilege escalation by role) — a low-privilege session reaches an endpoint
  only an administrator should reach.

Method, deliberately conservative so the report survives review:

1. **Baseline comparison, not guessing.** Every identity is compared against every other.
   A finding requires a difference in *content or status*, not merely "200 vs 200".
2. **Body fingerprinting.** A generic "you are not allowed" page that returns 200 would
   otherwise look identical to success. Bodies are reduced to a shape signature, so an
   access-denied page and a real payload are never confused.
3. **Read-only by default.** Only GET/HEAD are issued unless a method is explicitly
   allowed. A write test can change client data, so it is opt-in and reported as such.
4. **Never invent credentials.** Sessions come from the operator's config. Absent a
   session, the identity simply is not tested — the report says which roles were missing.

Output is a matrix (endpoint × identity) plus findings that name exactly which pair of
identities diverge, because that pair is the proof.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .models import Finding, Phase, Severity

# --------------------------------------------------------------------------- #
#  Identities
# --------------------------------------------------------------------------- #
#: Roles ordered from least to most privileged. A privilege *increase* is what makes a
#: vertical finding; anything else is horizontal or a configuration leak.
ROLE_ORDER = ("anonymous", "user", "staff", "admin")


@dataclass
class Identity:
    """One authenticated (or unauthenticated) view of the application."""

    name: str
    role: str = "user"
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    #: The object this identity is allowed to see, used for IDOR substitution.
    own_object: str = ""

    @property
    def anonymous(self) -> bool:
        return self.role == "anonymous" and not self.headers and not self.cookies

    @property
    def rank(self) -> int:
        try:
            return ROLE_ORDER.index(self.role)
        except ValueError:
            return 1

    def to_dict(self) -> Dict[str, object]:
        # Never serialise secrets: the report needs to know the role, not the token.
        return {
            "name": self.name,
            "role": self.role,
            "authenticated": not self.anonymous,
            "cookie_names": sorted(self.cookies),
            "header_names": sorted(self.headers),
        }

    @classmethod
    def anonymous_user(cls) -> "Identity":
        return cls(name="anonymous", role="anonymous")


#: Responses that mean "the server refused". Used to distinguish a real leak from a wall.
DENY_STATUS = {401, 403, 407, 451}

#: Text that appears in access-denied pages which return 200. Cheap, and catches the most
#: common cause of false positives in authorisation testing.
DENY_MARKERS = (
    "access denied", "not authorized", "not authorised", "unauthorized", "unauthorised",
    "permission denied", "forbidden", "you do not have access", "insufficient privileges",
    "login required", "please sign in", "session expired",
)

#: Identifiers that look like an object reference, for horizontal substitution.
_ID_PATTERNS = (
    # Path segment: /api/orders/1 or /api/orders/1001. One digit is enough — a great many
    # applications number their first records from 1, and requiring two digits silently skipped
    # the most obvious IDOR test. The identifier must follow a "/", so a port (:8080) or a
    # version (v2) is never mistaken for one.
    re.compile(r"(?P<base>/(?:[\w-]+/){0,4})(?P<id>\d+)(?P<tail>(?:/|$|\?|#))"),
    # Query parameter: ?id=1, ?order_id=42, ?uid=7.
    re.compile(r"(?<=[?&])(?P<base>[\w.-]+=)(?P<id>\d+)(?P<tail>(?:&|$|#))"),
    re.compile(r"(?P<base>/(?:[\w-]+/){0,4})(?P<id>[0-9a-f]{8}-[0-9a-f]{4}-"
               r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?P<tail>(?:/|$|\?|#))", re.I),
    re.compile(r"(?<=[?&])(?P<base>[\w.-]+=)(?P<id>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
               r"[0-9a-f]{4}-[0-9a-f]{12})(?P<tail>(?:&|$|#))", re.I),
)


def looks_like_object_reference(url: str) -> bool:
    """True when the URL carries an identifier an attacker could swap."""
    return any(pattern.search(url or "") for pattern in _ID_PATTERNS)


def substitute_object(url: str, new_id: str) -> Optional[str]:
    """Replace the object identifier in a URL. Returns None when there is nothing to swap."""
    for pattern in _ID_PATTERNS:
        match = pattern.search(url or "")
        if match:
            return url[:match.start("id")] + new_id + url[match.end("id"):]
    return None


# --------------------------------------------------------------------------- #
#  Response fingerprinting
# --------------------------------------------------------------------------- #
@dataclass
class Response:
    status: int = 0
    length: int = 0
    body: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    error: str = ""
    elapsed_ms: int = 0

    @property
    def denied(self) -> bool:
        if self.status in DENY_STATUS:
            return True
        if self.status >= 500:
            return True
        lowered = (self.body or "")[:2000].lower()
        return any(marker in lowered for marker in DENY_MARKERS)

    @property
    def shape(self) -> str:
        """A fingerprint of the *structure* of the body, not its content.

        Two users seeing their own invoice should have the same shape. A user seeing an
        access-denied page should not. This is what stops "200 vs 200" being a guess.
        """
        text = self.body or ""
        # Collapse values but keep structure: JSON keys, HTML tags, field counts.
        skeleton = re.sub(r'"[^"]{1,200}"\s*:\s*("[^"]{0,200}"|[\d.]+|true|false|null|\{[^}]*\}|\[[^\]]*\])',
                          '":v"', text)
        skeleton = re.sub(r">[^<]{1,200}<", "><", skeleton)
        skeleton = re.sub(r"\d+", "n", skeleton)
        skeleton = re.sub(r"\s+", " ", skeleton)
        return hashlib.sha256(skeleton[:4000].encode("utf-8", "ignore")).hexdigest()[:16]

    @property
    def keys(self) -> List[str]:
        """Top-level JSON keys, when the body is JSON. Useful evidence for a report."""
        try:
            payload = json.loads(self.body)
        except Exception:
            return []
        if isinstance(payload, dict):
            return sorted(payload)[:12]
        if isinstance(payload, list) and payload and isinstance(payload[0], dict):
            return sorted(payload[0])[:12]
        return []

    def fingerprint(self) -> str:
        return f"{self.status}:{self.shape}:{self.length // 64}"

    @property
    def digest(self) -> str:
        """Exact content digest. Two identities with the same digest saw the same object.

        This — not the shape — is what proves an IDOR: same bytes means same record.
        """
        normalised = re.sub(r"\s+", " ", (self.body or "").strip())
        return hashlib.sha256(normalised.encode("utf-8", "ignore")).hexdigest()[:24]

    @property
    def substantial(self) -> bool:
        """Real content was *served*: a success status and a body worth comparing.

        The status matters as much as the length. A long 401 error page is not data being
        handed to the wrong identity, and treating it as such is exactly how a comparison
        engine ends up reporting a bug that does not exist.
        """
        if not (200 <= int(self.status or 0) < 400):
            return False
        return len((self.body or "").strip()) >= 16


#: Path fragments that usually mean "privileged area". Used only for *review-level*
#: findings, because a guess about intent is not a vulnerability.
PRIVILEGED_HINTS = ("admin", "manage", "internal", "staff", "audit", "roles", "permissions",
                    "settings", "config", "export", "billing", "superuser", "backoffice")


@dataclass
class EndpointSpec:
    """One endpoint plus, optionally, the policy the client says it should enforce.

    ``min_role`` is the important field: when the client states that ``/admin/users``
    requires ``admin``, a lower role receiving the same payload is a proven violation
    rather than an inference from the path name.
    """

    path: str
    methods: Sequence[str] = ("GET",)
    min_role: Optional[str] = None
    note: str = ""

    @property
    def privileged(self) -> bool:
        if self.min_role:
            return True
        return any(hint in self.path.lower() for hint in PRIVILEGED_HINTS)

    def to_dict(self) -> Dict[str, object]:
        return {"path": self.path, "methods": list(self.methods),
                "min_role": self.min_role, "note": self.note}

    @classmethod
    def from_any(cls, item) -> "EndpointSpec":
        if isinstance(item, cls):
            return item
        if isinstance(item, str):
            return cls(path=item)
        if isinstance(item, dict):
            methods = item.get("methods") or item.get("method") or ["GET"]
            if isinstance(methods, str):
                methods = [methods]
            return cls(path=str(item.get("path") or item.get("url") or ""),
                       methods=tuple(str(m).upper() for m in methods),
                       min_role=(str(item["min_role"]).lower()
                                 if item.get("min_role") else None),
                       note=str(item.get("note") or ""))
        raise TypeError(f"cannot interpret endpoint specification: {item!r}")


# --------------------------------------------------------------------------- #
#  Probe results
# --------------------------------------------------------------------------- #
@dataclass
class Probe:
    """One request: *who* sent it, and *whose* object it asked for.

    Those are two different facts and conflating them is the classic authorisation-testing
    bug: when ``alice`` requests invoice ``1002``, the response belongs to ``bob``. The
    ``subject`` field records the owner so a leaked record can be attributed correctly.

    ``url`` is the concrete URL actually requested (after substitution); ``endpoint`` is the
    template it came from, which is what the report groups by.
    """

    endpoint: str
    identity: str
    role: str
    method: str = "GET"
    response: Response = field(default_factory=Response)
    url: str = ""
    subject: str = ""
    anonymous: bool = False

    @property
    def concrete_url(self) -> str:
        return self.url or self.endpoint

    @property
    def name(self) -> str:
        return f"{self.method} {self.endpoint}"


@dataclass
class Divergence:
    """Two identities, one endpoint, and the difference that matters."""

    endpoint: str
    method: str
    requester: Probe             # the identity that should NOT have been served…
    reference: Probe             # …compared with the one the policy intends to serve
    kind: str                    # horizontal | vertical | anonymous-access | inconsistent
    severity: str
    title: str
    detail: str
    evidence: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "endpoint": self.endpoint, "method": self.method, "kind": self.kind,
            "severity": self.severity, "title": self.title, "detail": self.detail,
            "privileged_identity": self.requester.identity,
            "privileged_role": self.requester.role,
            "bystander_identity": self.reference.identity,
            "bystander_role": self.reference.role,
            "evidence": self.evidence,
        }


# --------------------------------------------------------------------------- #
#  Matrix
# --------------------------------------------------------------------------- #
@dataclass
class Matrix:
    """The endpoint × identity grid, plus the divergences found in it."""

    endpoints: List[str] = field(default_factory=list)
    identities: List[Identity] = field(default_factory=list)
    probes: List[Probe] = field(default_factory=list)
    divergences: List[Divergence] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    specs: Dict[str, EndpointSpec] = field(default_factory=dict)

    def get(self, endpoint: str, identity: str) -> Optional[Probe]:
        for probe in self.probes:
            if probe.endpoint == endpoint and probe.identity == identity:
                return probe
        return None

    @property
    def counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for divergence in self.divergences:
            counts[divergence.severity] = counts.get(divergence.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "endpoints": self.endpoints,
            "identities": [identity.to_dict() for identity in self.identities],
            "grid": [
                {
                    "endpoint": probe.endpoint,
                    "method": probe.method,
                    "identity": probe.identity,
                    "role": probe.role,
                    "status": probe.response.status,
                    "length": probe.response.length,
                    "denied": probe.response.denied,
                    "error": probe.response.error,
                }
                for probe in self.probes
            ],
            "divergences": [divergence.to_dict() for divergence in self.divergences],
            "notes": self.notes,
        }

    def to_findings(self) -> List[Finding]:
        findings: List[Finding] = []
        for divergence in self.divergences:
            findings.append(Finding(
                title=divergence.title,
                severity=Severity.parse(divergence.severity),
                phase=Phase.VULN_ANALYSIS,
                asset=f"{divergence.method} {divergence.endpoint}",
                description=divergence.detail,
                impact=(
                    "An attacker only needs a low-privilege account — or none at all — to reach "
                    "data and actions that should be restricted. This is the class of bug that "
                    "turns one compromised user into a full data breach."
                ),
                remediation=(
                    "Enforce the authorisation decision on the server for every request, keyed on "
                    "the authenticated subject and the object's owner — not on the UI hiding the "
                    "button. Write a regression test for the exact identity pair below."
                ),
                evidence=divergence.evidence,
                tool="authz-matrix",
                confidence="high",
                tags=["authorization", "access-control", divergence.kind],
            ))
        return findings


# --------------------------------------------------------------------------- #
#  Analysis
# --------------------------------------------------------------------------- #
def _describe(probe: Probe) -> str:
    keys = f", keys={','.join(probe.response.keys)}" if probe.response.keys else ""
    return (f"{probe.role}: HTTP {probe.response.status}, "
            f"{probe.response.length} bytes{keys}")


def _same_object(a: Probe, b: Probe) -> bool:
    """True when both identities received byte-identical content."""
    return (a.response.substantial and b.response.substantial
            and a.response.status == b.response.status
            and a.response.digest == b.response.digest)


def _role_rank(role: str) -> int:
    try:
        return ROLE_ORDER.index(role)
    except ValueError:
        return 1


def compare_endpoint(endpoint: str, method: str, probes: Sequence[Probe],
                     spec: Optional[EndpointSpec] = None) -> List[Divergence]:
    """Decide what, if anything, is wrong at one endpoint.

    Every rule below needs proof that *the same bytes* reached the wrong identity. Status
    codes and body shapes are deliberately ignored: a public endpoint and an admin endpoint
    routinely share a shape, and treating that as a finding wastes the client's engineers on
    false positives.

    * **anonymous** — no credentials at all read an object-bearing resource. Critical.
    * **horizontal** — a signed-in requester asked for another user's object identifier and
      received the exact payload that other user receives for it (IDOR).
    * **vertical** — the client declared a ``min_role`` and a lower role received the
      privileged payload.

    When no policy is declared the path name alone never produces a finding above *medium*,
    because guessing intent from a URL is not evidence of a vulnerability.
    """
    usable = [p for p in probes if not p.response.error]
    if len(usable) < 1:
        return []
    spec = spec or EndpointSpec(path=endpoint)
    object_url = looks_like_object_reference(endpoint)
    divergences: List[Divergence] = []

    def allowed(probe: Probe) -> bool:
        return not probe.response.denied and probe.response.status < 400

    by_url: Dict[str, List[Probe]] = {}
    for probe in usable:
        by_url.setdefault(probe.concrete_url, []).append(probe)

    # Does this endpoint serve *object-specific* data at all? Two different identifiers must
    # yield different bytes. Without that, a public page that happens to contain a number in
    # its path would be misreported as an authorisation flaw.
    distinct = {p.response.digest for p in usable
                if allowed(p) and p.response.substantial}
    object_specific = object_url and len(distinct) >= 2

    # --- 1. anonymous access to an object-bearing resource -------------- #
    if object_specific:
        for probe in usable:
            if not probe.anonymous or not allowed(probe) or not probe.response.substantial:
                continue
            witness = next((p for p in by_url.get(probe.concrete_url, [])
                            if not p.anonymous and allowed(p) and _same_object(p, probe)), None)
            if witness is None:
                continue
            divergences.append(Divergence(
                endpoint=endpoint, method=method, requester=probe, reference=witness,
                kind="anonymous-access", severity="critical",
                title="Endpoint serves a user's object without authentication",
                detail=(
                    f"An unauthenticated request returned exactly the payload that "
                    f"{witness.identity} receives while signed in, and the content changes "
                    f"between objects. No account is needed to read this record."
                ),
                evidence=(
                    f"REQUEST (no credentials)\n{method} {probe.concrete_url}\n\n"
                    f"anonymous    → {_describe(probe)}\n"
                    f"{witness.identity:<12} → {_describe(witness)}\n"
                    f"content digest {probe.response.digest} — identical bodies"
                ),
            ))
            return divergences

    # --- 2. horizontal (IDOR): requester read someone else's object ----- #
    if object_url:
        for url, group in by_url.items():
            # Proof requires a request that deliberately asked for another identity's object.
            borrowed = [p for p in group
                        if p.subject and p.subject != p.identity
                        and allowed(p) and p.response.substantial]
            for probe in borrowed:
                owner = next((p for p in group
                              if p.identity == probe.subject and allowed(p)
                              and _same_object(p, probe)), None)
                if owner is None:
                    continue
                divergences.append(Divergence(
                    endpoint=endpoint, method=method, requester=probe, reference=owner,
                    kind="horizontal", severity="high",
                    title="Object-level authorisation missing (IDOR)",
                    detail=(
                        f"{probe.identity} asked for the object that belongs to "
                        f"{probe.subject} ({method} {url}) and received byte-identical content "
                        f"to what the owner receives. Ownership is not checked."
                    ),
                    evidence=(
                        f"REQUEST (as {probe.identity})\n{method} {url}\n\n"
                        f"{probe.identity:<12} → {_describe(probe)}\n"
                        f"{owner.identity:<12} → {_describe(owner)}   (owner)\n"
                        f"content digest {probe.response.digest} — identical bodies for a "
                        f"record owned by {probe.subject}"
                    ),
                ))
                return divergences

    # --- 3. vertical escalation ---------------------------------------- #
    if not divergences and spec.min_role:
        rank = _role_rank(spec.min_role)
        reference = next((p for p in usable if p.role == spec.min_role and allowed(p)), None)
        for probe in usable:
            if _role_rank(probe.role) >= rank or not allowed(probe):
                continue
            if reference and _same_object(probe, reference):
                divergences.append(Divergence(
                    endpoint=endpoint, method=method, requester=probe, reference=reference,
                    kind="vertical", severity="high",
                    title="Privilege boundary not enforced (vertical escalation)",
                    detail=(
                        f"The policy declared for this endpoint requires {spec.min_role}, yet a "
                        f"{probe.role} session receives exactly the same payload as "
                        f"{reference.identity}. The role check is missing or applied only in "
                        f"the interface."
                    ),
                    evidence=(
                        f"declared policy: min_role={spec.min_role}\n"
                        f"{probe.identity:<12} ({probe.role}) → {_describe(probe)}\n"
                        f"{reference.identity:<12} ({reference.role}) → {_describe(reference)}\n"
                        f"content digest {probe.response.digest} — identical bodies"
                    ),
                ))
                break
    elif not divergences and spec.privileged and not object_url:
        admins = [p for p in usable if p.role == "admin" and allowed(p)]
        for probe in usable:
            if probe.role == "admin" or not allowed(probe) or not admins:
                continue
            if _same_object(probe, admins[0]):
                divergences.append(Divergence(
                    endpoint=endpoint, method=method, requester=probe, reference=admins[0],
                    kind="vertical", severity="medium",
                    title="Privileged path appears reachable by a lower role",
                    detail=(
                        f"{probe.role} receives the same payload as an administrator from "
                        f"{method} {endpoint}, a path that looks privileged. No policy was "
                        f"declared for this endpoint: confirm the intended rule, and if only "
                        f"administrators should reach it this is a high-severity finding."
                    ),
                    evidence=(
                        f"{probe.identity:<12} ({probe.role}) → {_describe(probe)}\n"
                        f"{admins[0].identity:<12} (admin) → {_describe(admins[0])}\n"
                        f"content digest {probe.response.digest} — identical bodies"
                    ),
                ))
                break

    return divergences


def analyse(matrix: Matrix, specs: Optional[Dict[str, EndpointSpec]] = None) -> Matrix:
    """Fill ``divergences`` from the probes already collected."""
    specs = specs or {}
    grouped: Dict[Tuple[str, str], List[Probe]] = {}
    for probe in matrix.probes:
        grouped.setdefault((probe.endpoint, probe.method), []).append(probe)
    matrix.divergences = []
    for (endpoint, method), probes in grouped.items():
        matrix.divergences.extend(
            compare_endpoint(endpoint, method, probes, specs.get(endpoint)))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    matrix.divergences.sort(key=lambda d: (order.get(d.severity, 9), d.endpoint))
    return matrix


def summarise(matrix: Matrix) -> Dict[str, object]:
    """Short payload for the report and the CLI."""
    counts = matrix.counts
    total = len(matrix.divergences)
    checked = len({(p.endpoint, p.method) for p in matrix.probes})
    if total == 0:
        headline = (
            f"{checked} endpoint(s) checked against {len(matrix.identities)} identities: "
            f"no authorisation divergence found. Access control behaved consistently."
        )
    else:
        headline = (
            f"{total} authorisation problem(s) across {checked} endpoint(s) and "
            f"{len(matrix.identities)} identities "
            f"({counts.get('critical', 0)} critical, {counts.get('high', 0)} high)."
        )
    return {
        "headline": headline,
        "counts": counts,
        "total": total,
        "endpoints_checked": checked,
        "identities": [identity.to_dict() for identity in matrix.identities],
        "notes": matrix.notes,
        "matrix": matrix.to_dict(),
    }


# --------------------------------------------------------------------------- #
#  Execution
# --------------------------------------------------------------------------- #
#: Only these methods are issued unless the operator explicitly allows more. A write test
#: can change client data, so it must be a deliberate decision, recorded in the report.
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def collect(http, endpoint: str, identities: Sequence[Identity], *, method: str = "GET",
            timeout: Optional[int] = None,
            as_identity: Optional[Identity] = None) -> List[Probe]:
    """Issue one request per identity and record the response shape.

    ``http`` is a :class:`hornet.tools.http.HTTPClient`, so every request goes through
    Tor/rate-limiting/backoff exactly like the rest of the framework.

    When ``as_identity`` is given, every request is sent *by* that identity while the object
    identifier in ``endpoint`` is swapped for each identity's own record — the only way to
    prove (or rule out) object-level authorisation. The resulting probes are attributed to
    ``as_identity`` as the requester and to the swapped identity as the ``subject``.
    """
    import time

    requester = as_identity
    probes: List[Probe] = []
    for identity in identities:
        request_method = method.upper()
        url = endpoint
        subject = ""
        if requester is not None:
            # Cross substitution: the requester must never send its own identifier, or the
            # request is authorised by definition and proves nothing.
            if identity.name == requester.name or not identity.own_object:
                continue
            swapped = substitute_object(endpoint, str(identity.own_object))
            if not swapped:
                continue
            url, subject = swapped, identity.name
        started = time.time()
        headers = dict(requester.headers if requester else identity.headers)
        cookies = requester.cookies if requester else identity.cookies
        if cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        response = Response()
        try:
            raw = http.request(request_method, url, headers=headers, timeout=timeout)
            if raw is None:
                response.error = "no response (blocked, timed out or dry-run)"
            else:
                body = ""
                try:
                    body = raw.text if isinstance(raw.text, str) else ""
                except Exception:
                    body = ""
                response = Response(
                    status=raw.status_code,
                    length=len(body),
                    body=body,
                    headers={k.lower(): v for k, v in dict(raw.headers).items()},
                )
        except Exception as exc:                      # a probe must never abort the run
            response.error = f"{type(exc).__name__}: {exc}"
        response.elapsed_ms = int((time.time() - started) * 1000)
        actor = requester or identity
        probes.append(Probe(endpoint=endpoint, identity=actor.name, role=actor.role,
                            method=request_method, response=response, url=url,
                            subject=subject, anonymous=actor.anonymous))
    return probes


def run(http, endpoints: Sequence[object], identities: Sequence[Identity], *,
        methods: Sequence[str] = ("GET",), allow_write: bool = False,
        timeout: Optional[int] = None, on_probe=None, substitute: bool = True) -> Matrix:
    """Build and analyse a full endpoint × identity matrix.

    Two sweeps are performed:

    1. **baseline** — every identity requests the URL as given, which exposes anonymous
       access and vertical escalation.
    2. **cross-substitution** — for URLs that name an object, each identity requests *every
       other* identity's identifier. This is what proves or rules out IDOR; a single URL
       requested by many identities can never do it, because the owner fetching their own
       record is authorised by definition.
    """
    specs_list = [EndpointSpec.from_any(item) for item in endpoints]
    specs_list = [spec for spec in specs_list if spec.path]
    matrix = Matrix(endpoints=[spec.path for spec in specs_list],
                    identities=list(identities),
                    specs={spec.path: spec for spec in specs_list})
    default_methods = [m.upper() for m in methods]
    if not allow_write:
        dropped = [m for m in default_methods if m not in SAFE_METHODS]
        if dropped:
            matrix.notes.append(
                f"write methods skipped ({', '.join(dropped)}): re-run with --allow-write if "
                f"the client has agreed to state-changing tests")
        default_methods = [m for m in default_methods if m in SAFE_METHODS]
    if not identities:
        matrix.notes.append("no identities configured — nothing to compare")
        return matrix
    if not any(identity.anonymous for identity in identities):
        matrix.notes.append(
            "no anonymous identity configured: unauthenticated access was not tested")
    if substitute and not any(identity.own_object for identity in identities):
        matrix.notes.append(
            "no identity declares an object id, so IDOR could not be tested: add "
            "`object: <id>` to each identity in the config")

    def emit(probes: Sequence[Probe]) -> None:
        matrix.probes.extend(probes)
        if on_probe:
            for probe in probes:
                try:
                    on_probe(probe)
                except Exception:
                    pass

    for spec in specs_list:
        chosen = [m.upper() for m in spec.methods] or default_methods
        if not allow_write:
            chosen = [m for m in chosen if m in SAFE_METHODS]
        for method in chosen:
            emit(collect(http, spec.path, identities, method=method, timeout=timeout))
            if substitute and looks_like_object_reference(spec.path):
                for requester in identities:
                    if not requester.own_object:
                        continue
                    emit(collect(http, spec.path, identities, method=method,
                                 timeout=timeout, as_identity=requester))
    return analyse(matrix, matrix.specs)


def identities_from_config(section: Optional[Dict[str, object]]) -> List[Identity]:
    """Build identities from the ``authz:`` config block.

    Shape::

        authz:
          identities:
            - name: alice
              role: user
              cookie: {"session": "…"}
              header: {"Authorization": "Bearer …"}
            - name: admin
              role: admin
              header: {"Authorization": "Bearer …"}
    """
    identities: List[Identity] = []
    for item in (section or {}).get("identities", []) or []:
        if not isinstance(item, dict):
            continue
        cookies = item.get("cookie") or item.get("cookies") or {}
        headers = item.get("header") or item.get("headers") or {}
        if isinstance(cookies, str):
            cookies = {key.strip(): value.strip()
                       for key, _, value in (pair.partition("=") for pair in cookies.split(";"))
                       if key.strip()}
        if isinstance(headers, str):
            headers = {key.strip(): value.strip()
                       for key, _, value in (pair.partition(":") for pair in headers.split("\n"))
                       if key.strip()}
        identities.append(Identity(
            name=str(item.get("name") or f"identity-{len(identities) + 1}"),
            role=str(item.get("role") or "user").lower(),
            headers={str(k): str(v).strip() for k, v in dict(headers).items()},
            cookies={str(k): str(v).strip() for k, v in dict(cookies).items()},
            own_object=str(item.get("object") or ""),
        ))
    if identities and not any(i.anonymous for i in identities):
        identities.insert(0, Identity.anonymous_user())
    return identities


# --------------------------------------------------------------------------- #
#  CLI glue
# --------------------------------------------------------------------------- #
def load_endpoints(source: str, config: Optional[Dict[str, object]] = None) -> List[EndpointSpec]:
    """Read endpoint specifications from a file or from the ``authz.endpoints`` config block.

    The file format is deliberately loose — one URL per line, ``#`` comments, and an optional
    ``min_role=`` suffix so the client's stated policy travels with the URL::

        # checkout
        https://shop.example/api/orders/1001
        https://shop.example/admin/users    min_role=admin
    """
    specs: List[EndpointSpec] = []
    if config:
        for item in (config.get("endpoints") or []):
            specs.append(EndpointSpec.from_any(item))
        return specs
    text = ""
    path = Path(source)
    try:
        if path.exists() and path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    if not text:
        text = source
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        min_role = None
        if "min_role=" in line:
            line, _, role = line.partition("min_role=")
            min_role = role.strip().split()[0].lower() if role.strip() else None
            line = line.strip()
        parts = line.split()
        if not parts:
            continue
        specs.append(EndpointSpec(path=parts[0], min_role=min_role))
    return specs


def merge_into(campaign, matrix: Matrix) -> int:
    """Add the matrix's findings to a campaign and stash the grid for the report."""
    added = 0
    for finding in matrix.to_findings():
        campaign.add_finding(finding)
        added += 1
    campaign.metadata["authz"] = matrix.to_dict()
    return added


def for_report(payload: Dict[str, object]) -> Dict[str, object]:
    """Shape a saved matrix for the HTML template.

    The grid is collapsed to one row per endpoint so a reader can scan the table without
    counting columns, and each cell carries its own class so the template needs no logic.
    """
    grid = payload.get("grid") or []
    identities = [i.get("name") for i in (payload.get("identities") or [])]
    rows: Dict[Tuple[str, str], Dict[str, object]] = {}
    for cell in grid:                                                # type: ignore[union-attr]
        key = (str(cell.get("endpoint")), str(cell.get("method")))
        row = rows.setdefault(key, {"endpoint": key[0], "method": key[1], "cells": {}})
        if cell.get("error"):
            label, css = "error", "cell-deny"
        elif cell.get("denied") or int(cell.get("status") or 0) >= 400:
            label, css = str(cell.get("status")), "cell-deny"
        else:
            label, css = str(cell.get("status")), "cell-ok"
        row["cells"][str(cell.get("identity"))] = {"label": label, "css": css}   # type: ignore[index]
    table = []
    for (endpoint, method), row in rows.items():
        table.append({"endpoint": endpoint, "method": method,
                      "cells": [{"identity": name,
                                 "label": row["cells"].get(name, {}).get("label", "—"),
                                 "css": row["cells"].get(name, {}).get("css", "cell-deny")}
                                for name in identities]})
    divergences = []
    for d in (payload.get("divergences") or []):                      # type: ignore[union-attr]
        pair = d.get("identities") or " vs ".join(
            str(part) for part in (d.get("privileged_identity"), d.get("bystander_identity"))
            if part)
        divergences.append({"kind": d.get("kind"), "severity": d.get("severity"),
                            "endpoint": d.get("endpoint"), "method": d.get("method"),
                            "title": d.get("title"), "identities": pair,
                            "detail": d.get("detail"), "evidence": d.get("evidence")})
    notes = payload.get("notes") or []
    return {"rows": table, "divergences": divergences, "identities": identities,
            "notes": notes, "checked": len(rows)}


def report_summary(payload: Dict[str, object]) -> str:
    """One-paragraph narrative for the section lede."""
    shaped = for_report(payload)
    found = shaped["divergences"]
    count = len(shaped["identities"])
    checked = shaped["checked"]
    if not checked:
        return ""
    if not found:
        return (f"Every one of the {checked} endpoint(s) reviewed was requested as each of the "
                f"{count} identities in scope, including unauthenticated access and deliberate "
                f"object substitution. Access control behaved consistently: no identity reached "
                f"data that was not theirs.")
    critical = len([d for d in found if d.get("severity") == "critical"])
    worst = "Critically, " if critical else ""
    return (f"{worst}the matrix of {checked} endpoint(s) against {count} identities produced "
            f"{len(found)} divergence(s). Each one is a case where a lower-privileged or "
            f"unauthenticated request received the exact bytes another account was entitled to; "
            f"the evidence shows the identity pair and the content digest, so the finding can be "
            f"reproduced without interpretation.")
