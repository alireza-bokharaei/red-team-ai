"""Attack-chain correlation.

A findings list is a database. An attack chain is a story, and stories are what get budget
approved. This module looks for combinations of individually medium findings that together
form a complete path, because that is how real intrusions work:

    CORS misconfiguration (medium)
      + reflected XSS on the same origin (medium)
      = full session theft from any user who opens one link  (critical in combination)

Two design rules:

1. **No invented facts.** A chain only fires when every step maps to a finding that was
   actually recorded, or to an explicitly stated assumption (``requires``) that the report
   prints as an assumption. Nothing is presented as proven when it is inferred.
2. **Deterministic.** The same campaign produces the same chains, in the same order, every
   time. A client comparing two reports six months apart must not see the story change.

The output feeds three places: the report's *Attack Chains* section, the dashboard, and
``chains.json`` in the workspace.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from ..models import Campaign, Finding, Severity


# --------------------------------------------------------------------------- #
#  Capability model
# --------------------------------------------------------------------------- #
#: What an attacker gains from a finding, expressed as a capability rather than a bug.
#: Chains are built by joining capabilities, which is why they read like steps.
CAPABILITIES: Dict[str, str] = {
    "exposure": "a reachable entry point",
    "credential": "usable credentials",
    "session": "a usable session token",
    "browser_trust": "the browser's permission to read across origins",
    "code_exec": "code execution on a host",
    "injection": "input that reaches a data path unescaped",
    "datastore_access": "direct access to a datastore",
    "file_read": "arbitrary file read",
    "internal": "visibility into the internal network",
    "privilege": "administrator rights on a host",
    "pivot": "a foothold inside the perimeter",
    "egress": "an outbound channel that survives a reboot",
}

#: Keyword → capability. Order matters: the first match wins, so put the strongest first.
_CAPABILITY_RULES: Sequence[Tuple[Tuple[str, ...], str]] = (
    (("command injection", "rce", "remote code execution", "deserialization"), "code_exec"),
    (("sql injection", "sqli", "union select", "blind injection"), "injection"),
    (("privilege escalation", "privesc", "suid", "sudo", "kernel exploit"), "privilege"),
    (("redis", "mongodb", "mongo", "elasticsearch", "memcached", "cassandra"),
     "datastore_access"),
    (("default credential", "weak password", "unauthenticated", "no authentication",
      "missing authentication"), "credential"),
    (("cors", "cross-origin"), "browser_trust"),
    (("xss", "cross-site scripting"), "browser_trust"),
    (("path traversal", "directory traversal", "arbitrary file", "lfi ", "file read"), "file_read"),
    (("c2", "command and control", "beacon", "egress"), "egress"),
    (("exposed", "open port", "internet-facing", "publicly accessible", "reachable",
      "internet"), "exposure"),
    (("session", "jwt", "cookie", "fixation", "mfa"), "session"),
    (("subdomain", "certificate transparency", "zone transfer", "dangling", "dns record",
      "shadow it"), "internal"),
)

#: How strong each capability is when it appears in a chain.
_CAPABILITY_WEIGHT = {
    "code_exec": 40, "privilege": 35, "datastore_access": 30, "credential": 30,
    "browser_trust": 28, "session": 26, "injection": 30, "file_read": 20, "pivot": 30,
    "egress": 20, "internal": 10, "exposure": 10,
}


def capabilities(finding: Finding) -> List[str]:
    """Which attacker capabilities a single finding provides."""
    haystack = " ".join([finding.title or "", finding.description or "",
                         " ".join(finding.tags or [])]).lower()
    found: List[str] = []
    for keywords, capability in _CAPABILITY_RULES:
        if any(word in haystack for word in keywords) and capability not in found:
            found.append(capability)
    return found


# --------------------------------------------------------------------------- #
#  Chain definitions
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Pattern:
    """A reusable attack story.

    ``needs`` lists [(capability set, role)] — each role must be filled by at least one
    finding that provides one of the capabilities. ``impact`` and ``fix_root`` are written
    by hand because they are the part that has to read well.
    """

    key: str
    name: str
    needs: Sequence[Tuple[Sequence[str], str]]
    narrative: str
    impact: str
    impact_severity: str
    fix_root: str
    #: Things the reader must know are assumed, not proven.
    requires: Sequence[str] = ()
    #: A single finding that already provides every role is a *complete path*, not half a
    #: chain. Flagging it separately keeps the report honest: one line, not a story.
    single_ok: bool = False
    #: Chain only makes sense when this callable returns True.
    gate: Optional[str] = None
    #: "same_site" = all steps must be on the same registrable domain, otherwise the story
    #: is a coincidence rather than a path.
    gates: str = ""


PATTERNS: Sequence[Pattern] = (
    Pattern(
        key="session_theft",
        name="Session theft from any user who clicks a link",
        needs=((("browser_trust",), "the browser is told to trust another origin"),
               (("session",), "a session token that is readable from that origin")),
        narrative=(
            "The application lets another website read its responses on behalf of a logged-in "
            "user, and its session tokens are not bound tightly enough to stop that read from "
            "being useful. An attacker builds one page, sends the link to a member of staff, and "
            "the browser does the rest: the victim never sees a password prompt, and no malware "
            "is installed."),
        impact=("Full account takeover of anyone who opens the link, including administrators. "
                "From there the attacker inherits every permission the victim has."),
        impact_severity="critical",
        fix_root=("Fix the cross-origin policy first: an explicit allow-list, and never "
                  "credentials with a wildcard. It closes the whole chain, which is why it is "
                  "also the cheapest fix."),
        requires=("The victim is logged in when they open the link.",
                  "The session cookie is sent with cross-origin requests (SameSite=Lax or None)."),
        gates="same_site",
    ),
    Pattern(
        key="exposed_to_data",
        name="Internet exposure to bulk data",
        needs=((("exposure",), "a service that answers the internet"),
               (("datastore_access", "credential", "code_exec"), "a way past its authentication")),
        narrative=(
            "A service that should be private answers to the internet, and its authentication "
            "does not hold. We did not need an exploit: services that fail this way were built "
            "to trust their network, so reaching them is the same as being authorised."),
        impact=("Direct read and write access to the data on the exposed host, without any "
                "credentials. This is the shortest path from the internet to your records."),
        impact_severity="critical",
        fix_root=("Remove the public route to the service. That single change breaks the chain "
                  "even before you harden authentication."),
        requires=("No additional network control (VPN, IP allow-list) sits in front of the host.",),
        single_ok=True,
    ),
    Pattern(
        key="web_to_data",
        name="Web flaw to database disclosure",
        needs=((("injection",), "input reaching a data path unescaped"),
               (("datastore_access", "credential"),
                "why a query can reach data beyond the feature")),
        narrative=(
            "An input the application accepts reaches the database without being separated from "
            "the instruction, and the surrounding controls do not stop a query from returning "
            "more than the feature intended. Reading is enough: customer records, password "
            "hashes and internal identifiers all become visible."),
        impact=("Bulk disclosure of everything the vulnerable query can reach — typically the "
                "whole application database, because most applications use a single account."),
        impact_severity="high",
        fix_root=("Parameterise the query, then reduce the database account's privilege. Do this "
                  "before adding a WAF: a WAF hides the symptom and leaves the code path open."),
        requires=("The database account used by the application can read the affected tables.",),
        gates="same_site",
    ),
    Pattern(
        key="foothold_to_admin",
        name="Foothold to administrator on the same host",
        needs=((("code_exec", "pivot", "credential"), "a foothold on one host"),
               (("privilege",), "a route from that foothold to administrator")),
        narrative=(
            "One compromised host becomes all of them. A low-privilege position plus a path to "
            "administrator rights is the step that turns a single incident into a company-wide "
            "one — and it is the step containment depends on."),
        impact=("Administrative control of the affected systems, and usually of the identity "
                "infrastructure behind them. Recovery becomes a rebuild project."),
        impact_severity="critical",
        fix_root=("Separate the tiers: administrative credentials must never be usable from a "
                  "workstation, and privilege transitions must be logged and alerted on."),
        requires=("The compromised host can reach the management network.",),
        gates="same_site",
    ),
    Pattern(
        key="recon_to_target",
        name="Reconnaissance that hands over the target list",
        needs=((("internal",), "inventory disclosure from public sources"),
               (("exposure", "credential", "datastore_access"),
                "something in that inventory worth attacking")),
        narrative=(
            "Public sources told us which hosts exist and which are forgotten. Combined with an "
            "attack surface that is reachable, this turns guesswork into a worklist — and the "
            "forgotten hosts are usually the unpatched ones."),
        impact=("A prioritised target list assembled entirely from public data, with no traffic "
                "to your network until the attacker is ready to use it."),
        impact_severity="medium",
        fix_root=("Treat forgotten DNS records and shadow IT as vulnerabilities. Maintain an "
                  "inventory that includes what you no longer remember deploying."),
        single_ok=False,
    ),
    Pattern(
        key="detection_gap",
        name="Access that survives a reboot, unseen",
        needs=((("egress", "pivot"), "a channel out of the network"),
               (("exposure", "internal", "credential"), "how the channel gets there")),
        narrative=(
            "We tested whether a labelled implant could call home and whether anyone would "
            "notice. Both halves matter: an outbound channel nobody alerts on is how an "
            "intrusion survives the incident response that follows it."),
        impact=("An attacker who is not detected in the first hours is usually not detected at "
                "all. The metric that matters is the delay between the first beacon and the "
                "first alert."),
        impact_severity="high",
        fix_root=("Restrict egress to an allow-list and alert on new external destinations. "
                  "Detection, not prevention, is what shortens the dwell time."),
        requires=("A validation beacon was observed during this engagement.",),
        gate="has_validation",
    ),
)


def _host_of(finding: Finding) -> str:
    asset = (finding.asset or "").strip().lower()
    asset = asset.split("//")[-1].split("/")[0]
    return asset.split(":")[0]


def _site_of(finding: Finding) -> str:
    """Registrable-ish domain: the last two labels. Good enough for chain plausibility."""
    host = _host_of(finding)
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return host
    # keep three labels for common second-level public suffixes
    if labels[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _related(a: Finding, b: Finding) -> bool:
    """True when two findings touch the same host, which is what makes a chain practical."""
    host_a, host_b = _host_of(a), _host_of(b)
    return bool(host_a and host_b and (host_a == host_b or host_a.endswith("." + host_b)
                                       or host_b.endswith("." + host_a)))


def bridging_capabilities(campaign: Campaign) -> Dict[str, List[str]]:
    """Findings that unlock at least one chain by supplying a shared capability.

    Used by the report to say "fixing this one line of code breaks two attack paths",
    which is a far better argument for prioritisation than a severity score.
    """
    chains = find_chains(campaign)
    if len(chains) < 2:
        return {}
    counts: Dict[str, set] = {}
    titles: Dict[str, str] = {}
    for chain in chains:
        for finding_id in set(chain.finding_ids):
            counts.setdefault(finding_id, set()).add(chain.key)
    from ..report.voice import humanise_title

    for finding in campaign.findings:
        titles[finding.id] = humanise_title(finding.title)
    return {
        titles.get(fid, fid): sorted(keys)
        for fid, keys in counts.items()
        if len(keys) > 1
    }


def _matches(pattern: Pattern, by_capability: Dict[str, List[Finding]]) -> Optional[List[Finding]]:
    """Fill each role of a pattern with a real finding, or return None.

    Candidates are ranked so the chain prefers a finding that lives on a host already in
    the chain (a real path, not a coincidence), then the most severe evidence.
    """
    chosen: List[Finding] = []
    used: set = set()
    for capability_set, _role in pattern.needs:
        candidates: List[Finding] = []
        for capability in capability_set:
            for finding in by_capability.get(capability, []):
                already = any(f.id == finding.id for f in chosen)
                if already and not pattern.single_ok:
                    continue
                if finding not in candidates:
                    candidates.append(finding)
        if not candidates:
            return None
        if pattern.gates == "same_site":
            candidates = [f for f in candidates if _site_of(f) == _site_of(chosen[0])] \
                if chosen else candidates
            if not candidates:
                return None
        candidates.sort(
            key=lambda f: (any(_related(f, c) for c in chosen if c.id != f.id),
                           f.sort_key),
            reverse=True,
        )
        found = candidates[0]
        if not any(f.id == found.id for f in chosen):
            used.add(found.id)
        chosen.append(found)
    if not pattern.single_ok and len({f.id for f in chosen}) < 2:
        return None
    return chosen


def _severity(finding: Finding, cap: str) -> int:
    return _CAPABILITY_WEIGHT.get(cap, 5) + finding.severity.rank * 2


@dataclass
class Chain:
    """A concrete chain built from a campaign's actual findings."""

    key: str
    name: str
    narrative: str
    impact: str
    severity: str
    fix_root: str
    steps: List[Dict[str, str]] = field(default_factory=list)
    requires: List[str] = field(default_factory=list)
    score: int = 0

    @property
    def finding_ids(self) -> List[str]:
        return [step["id"] for step in self.steps]

    @property
    def single_finding(self) -> bool:
        """A complete path contained in one finding — no combination needed."""
        return len(set(self.finding_ids)) == 1

    def to_dict(self) -> Dict[str, object]:
        return {
            "key": self.key, "name": self.name, "narrative": self.narrative,
            "impact": self.impact, "severity": self.severity, "fix_root": self.fix_root,
            "steps": self.steps, "requires": self.requires, "score": self.score,
        }


def _step_for(finding: Finding, role: str) -> Dict[str, str]:
    from ..report.voice import humanise_title

    caps = capabilities(finding)
    return {
        "id": finding.id,
        "title": humanise_title(finding.title),
        "asset": finding.asset or "",
        "severity": finding.severity.value,
        "role": role,
        "gives": ", ".join(CAPABILITIES.get(c, c) for c in caps) or "an opening",
    }


def find_chains(campaign: Campaign, min_steps: int = 2) -> List[Chain]:
    """Build every chain the recorded findings actually support, strongest first."""
    by_capability: Dict[str, List[Finding]] = {}
    for finding in campaign.findings:
        for capability in capabilities(finding):
            by_capability.setdefault(capability, []).append(finding)
    # strongest examples first so the chain names the most severe evidence
    for bucket in by_capability.values():
        bucket.sort(key=lambda f: f.sort_key, reverse=True)

    has_validation = bool(campaign.metadata.get("validation"))
    chains: List[Chain] = []
    for pattern in PATTERNS:
        if pattern.gate == "has_validation" and not has_validation:
            continue
        chosen = _matches(pattern, by_capability)
        if not chosen or len(chosen) < min_steps:
            continue
        steps = [
            _step_for(finding, role)
            for (_, role), finding in zip(pattern.needs, chosen)
        ]
        score = sum(_severity(f, c) for (_, _), f in
                    zip(pattern.needs, chosen) for c in capabilities(f)[:1])
        score += Severity.parse(pattern.impact_severity).rank * 6
        chains.append(Chain(
            key=pattern.key, name=pattern.name, narrative=pattern.narrative,
            impact=pattern.impact, severity=pattern.impact_severity,
            fix_root=pattern.fix_root, steps=steps,
            requires=list(pattern.requires), score=score,
        ))

    # A chain that adds no new evidence over a stronger one is noise.
    seen: set = set()
    unique: List[Chain] = []
    for chain in sorted(chains, key=lambda c: c.score, reverse=True):
        signature = tuple(sorted(chain.finding_ids))
        if signature in seen:
            continue
        seen.add(signature)
        unique.append(chain)
    return unique


def combined_severity(campaign: Campaign) -> Optional[str]:
    """The worst severity implied by any chain — the number the board should hear."""
    chains = find_chains(campaign)
    if not chains:
        return None
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(chains, key=lambda c: order.get(c.severity, 9))[0].severity


def summarise(campaign: Campaign) -> Dict[str, object]:
    """Payload for chains.json, the report and the dashboard."""
    chains = find_chains(campaign)
    paths = [c for c in chains if c.single_finding]
    combined = [c for c in chains if not c.single_finding]
    return {
        "count": len(chains),
        "paths": len(paths),
        "worst": combined_severity(campaign),
        "chains": [chain.to_dict() for chain in combined],
        "single_paths": [chain.to_dict() for chain in paths],
        "note": (
            "Chains combine findings that are individually moderate. Each step names the "
            "finding that provides it; nothing here is hypothetical unless listed under "
            "'assumptions'."
            if chains else
            "No combination of the recorded findings forms a complete attack path. That is a "
            "meaningful result: it means the controls are layered, not just present."
        ),
    }

# NOTE: every chain is a *documentation* aid. It never changes a finding's severity, so the
# raw numbers in the report and in the client's tracking system stay comparable over time.
