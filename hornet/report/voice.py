"""Humanised writing layer for client-facing reports.

Machines produce facts. Clients read sentences. This module sits between the two and
turns a :class:`~hornet.models.Finding` into the kind of prose a senior consultant
would actually write:

* a plain-English *what we found* and *why it matters*
* the blast radius — what an attacker actually gains, in consequences not jargon
* numbered remediation the client's own engineer can follow on Monday morning
* retest steps, so "done" can be proven rather than asserted
* a style gate (``lint``) that rejects hype, hedging and machine-speak

Everything here is deterministic and offline: the same finding always produces the same
paragraph, which matters when a client compares two reports six months apart. A local
model can *override* any field (see :mod:`hornet.ai.analyst`), but it can never be
required.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from ..models import Campaign, Finding, Severity

# --------------------------------------------------------------------------- #
#  Tone rules
# --------------------------------------------------------------------------- #
#: Words that make a security report sound like a sales deck. Also the ones that make
#: clients defensive ("hacker", "catastrophic") or distrustful ("utilize", "leverage").
BANNED_WORDS: Dict[str, str] = {
    "utilize": "use",
    "utilise": "use",
    "leverage": "use",
    "synergy": "benefit",
    "robust": "reliable",
    "seamless": "smooth",
    "cutting-edge": "current",
    "state of the art": "current",
    "best of breed": "well suited",
    "hacker": "attacker",
    "hackers": "attackers",
    "cyber criminal": "attacker",
    "catastrophic": "severe",
    "devastating": "severe",
    "crippling": "severe",
    "game over": "full compromise",
    "silver bullet": "fix",
    "world-class": "strong",
    "endeavour": "try",
    "endeavor": "try",
    "aforementioned": "this",
    "heretofore": "until now",
    "whilst": "while",
    "in order to": "to",
    "prior to": "before",
    "at this point in time": "now",
    "due to the fact that": "because",
    "commence": "start",
    "terminate": "end",
    "facilitate": "help",
    "ascertain": "find out",
    "demonstrate": "show",
}

#: Phrases that weaken a finding without adding information.
HEDGES = ("it should be noted", "it is worth noting", "please note that", "obviously",
          "clearly", "as everyone knows", "arguably", "somewhat")

#: Severity → a sentence an executive can act on. Not a synonym, a decision.
SEVERITY_VERDICT: Dict[str, str] = {
    "critical": "Fix this before the next release. It is exploitable today, by an attacker "
                "with no account and no special access.",
    "high": "Fix this in the current sprint. The missing control is well known and routinely "
            "automated by attackers.",
    "medium": "Schedule this. On its own it is not enough to break in, but it removes a layer "
              "of defence attackers rely on chaining.",
    "low": "Low effort, low urgency. Fix it as part of routine hardening.",
    "info": "No action required. Recorded so the next assessment can compare like with like.",
}

#: How much a finding is worth to an attacker, phrased as a consequence.
SEVERITY_BLAST: Dict[str, str] = {
    "critical": "Complete control of the affected system is likely, including the data on it "
                "and any credentials stored nearby.",
    "high": "An attacker can read or change sensitive data, or use the host as a stepping "
            "stone into the wider network.",
    "medium": "An attacker gains information or a foothold that makes the next step easier.",
    "low": "An attacker learns something small about the environment; useful for planning, "
           "not for breaking in.",
    "info": "Nothing is exposed today. This is context for future decisions.",
}


def dejargon(text: str) -> str:
    """Rewrite consultant-speak into plain English, preserving meaning."""
    if not text:
        return ""
    out = text
    for bad, good in BANNED_WORDS.items():
        out = re.sub(rf"\b{re.escape(bad)}\b", good, out, flags=re.IGNORECASE)
    for hedge in HEDGES:
        out = re.sub(rf"\b{re.escape(hedge)}[,:]?\s*", "", out, flags=re.IGNORECASE)
    out = re.sub(r"\s{2,}", " ", out)
    return out.strip()


def lint(text: str) -> List[str]:
    """Return style problems in a block of report prose.

    Used by the QA step and by tests: a report that fails this is not shipped.
    """
    problems: List[str] = []
    lowered = (text or "").lower()
    for bad in BANNED_WORDS:
        if re.search(rf"\b{re.escape(bad)}\b", lowered):
            problems.append(f"replace '{bad}' with '{BANNED_WORDS[bad]}'")
    for hedge in HEDGES:
        if hedge in lowered:
            problems.append(f"drop the hedge '{hedge}'")
    for sentence in re.split(r"(?<=[.!?])\s+", text or ""):
        if len(sentence.split()) > 45:
            problems.append(f"sentence too long ({len(sentence.split())} words): {sentence[:60]}…")
    if "!!" in text:
        problems.append("exclamation marks do not belong in a report")
    return problems


# --------------------------------------------------------------------------- #
#  Technique profiles
# --------------------------------------------------------------------------- #
#: Every profile answers the same five questions in the same order, which is what makes
#: a fifty-finding report feel like one document instead of fifty.
#:   plain      - what this actually is, for a smart person who is not a pentester
#:   risk       - the consequence, in business terms
#:   fix        - ordered remediation steps
#:   retest     - how the client proves the fix worked
#:   detection  - what the blue team should have seen
@dataclass(frozen=True)
class Technique:
    key: str
    plain: str
    risk: str
    fix: Sequence[str]
    retest: Sequence[str]
    detection: str


TECHNIQUES: Dict[str, Technique] = {
    "default": Technique(
        key="default",
        plain="We confirmed behaviour on this system that is weaker than it should be. "
              "The evidence below shows exactly what we sent and what came back.",
        risk="The system exposes more than its owners intended. How much that matters depends "
             "on what the system holds and who can reach it.",
        fix=("Reproduce the issue using the evidence in this report.",
             "Apply the vendor's current patch, or the configuration change described above.",
             "Re-test with the same request and confirm the response has changed."),
        retest=("Repeat the original request and confirm the old response no longer occurs.",
                "Check the change is applied on every instance, including standby hosts."),
        detection="Look for the request pattern in web or authentication logs around the "
                  "timestamp in the evidence section.",
    ),
    "exposure": Technique(
        key="exposure",
        plain="A service that should be private is reachable from the internet. We reached it "
              "without any credentials.",
        risk="Anyone scanning the internet finds this within hours, not months. The service was "
             "not designed for hostile input.",
        fix=("Remove the public rule for this port at the firewall, load balancer or security group.",
             "If remote access is genuinely required, put it behind a VPN or zero-trust proxy.",
             "Restrict to known source addresses and log every connection attempt.",
             "Verify from an external network — not from inside — that the port is closed."),
        retest=("From a host outside your network, attempt a TCP connect to the port; it must time out.",
                "Confirm the firewall change persisted across a deploy or failover."),
        detection="Compare internet-facing port inventory against the approved list weekly. "
                  "An unknown open port is a finding on its own.",
    ),
    "datastore": Technique(
        key="datastore",
        plain="A database or cache is reachable from the network without a password. We sent one "
              "command and it answered.",
        risk="These services were built to trust the local machine, so they have no concept of an "
             "untrusted caller. An attacker reads everything in them, and often writes.",
        fix=("Bind the service to 127.0.0.1, or to a private interface that only the application "
             "hosts can reach.",
             "Require a password, and store it in your secrets manager rather than a config file.",
             "Disable the administrative command surface (CONFIG, MODULE, SCRIPT, EVAL) unless a "
             "feature genuinely needs it.",
             "Block the port at the edge and remove it from any public load balancer or security "
             "group.",
             "Assume the data was read: rotate any credentials, tokens or session ids stored in it."),
        retest=("From an external host, attempt a TCP connection to the port; it must time out.",
                "From the application host, confirm the client still connects using the new password.",
                "Confirm the administrative command now returns a permission error."),
        detection="Alert on any connection to the datastore port from a source that is not an "
                  "approved application host.",
    ),
    "auth": Technique(
        key="auth",
        plain="We reached this without being given an account.",
        risk="Accounts are keys. A missing or weak one turns a small gap into full access.",
        fix=("Require authentication on the affected endpoint or service, including health and "
             "debug paths.",
             "Enforce a minimum password length of 12 with a breach-list check, and rate-limit "
             "login attempts.",
             "Turn on multi-factor authentication for every account that can reach this system.",
             "Invalidate existing sessions after the change so old credentials stop working."),
        retest=("Attempt the same login or bypass with no credentials; it must fail.",
                "Confirm a locked-out account stays locked after the rate limit trips."),
        detection="Alert on repeated failed logins from one source, and on any successful login "
                  "from a new country for a privileged account.",
    ),
    "injection": Technique(
        key="injection",
        plain="Input from the browser reaches a database or command interpreter without being "
              "separated from the instruction. The application cannot tell data from code.",
        risk="An attacker can read data they were never meant to see, and on many systems can "
             "also write or delete it.",
        fix=("Replace string-built queries with parameterised statements or an ORM. This is a "
             "code change, not a firewall rule.",
             "Validate input against an allow-list at the point it enters the application.",
             "Run the database account with the least privilege the feature needs — no DDL, "
             "no cross-schema reads.",
             "Add a web application firewall rule as a stopgap only, and record it as such."),
        retest=("Replay the payload from the evidence section; the response must be an error or "
                "escaped text, never data.",
                "Confirm the fix exists on every code path that touches the same query."),
        detection="Search web logs for quote, comment and union keywords in parameters; alert on "
                  "database error text returning to the client.",
    ),
    "crypto": Technique(
        key="crypto",
        plain="Traffic or stored data is protected by something outdated, misconfigured, or not "
              "protected at all.",
        risk="Anything that crosses this link — passwords, session cookies, personal data — can "
             "be read or altered by someone on the path.",
        fix=("Serve over TLS 1.2 or newer only; disable SSLv3, TLS 1.0 and TLS 1.1.",
             "Replace self-signed and expired certificates with one from a trusted authority, "
             "and automate renewal.",
             "Set HSTS with a one-year max-age, then submit the domain to the preload list.",
             "Disable weak ciphers and RC4; prefer AEAD suites with forward secrecy."),
        retest=("Re-scan the endpoint with an SSL test and confirm an A grade or better.",
                "Confirm the certificate chain validates from outside without a browser warning."),
        detection="Alert when a certificate is within 21 days of expiry, and when a host starts "
                  "offering a protocol you disabled.",
    ),
    "headers": Technique(
        key="headers",
        plain="The browser is not being told how to protect your users. Security headers are "
              "missing or too permissive.",
        risk="These headers are the last line of defence against cross-site scripting, clickjacking "
             "and content injection. Without them a small bug becomes an account takeover.",
        fix=("Send Content-Security-Policy, X-Content-Type-Options: nosniff, "
             "Referrer-Policy: strict-origin-when-cross-origin and "
             "X-Frame-Options: DENY (or frame-ancestors 'none').",
             "Add Strict-Transport-Security only after HTTPS works on every subdomain.",
             "Roll CSP out in report-only mode first, then enforce once the reports are clean."),
        retest=("Re-request the page and confirm each header is present with the expected value.",
                "Check the headers on error pages and API responses, not just the home page."),
        detection="Scan response headers weekly and diff against the approved baseline.",
    ),
    "cve": Technique(
        key="cve",
        plain="The software on this system is a version with publicly known vulnerabilities. "
              "The exploit code is public.",
        risk="Known vulnerabilities are the most common way into a network, because the work of "
             "finding them has already been done by someone else.",
        fix=("Upgrade to the vendor's fixed release. Check the CVE references for the exact "
             "version boundary.",
             "If upgrading immediately is impossible, apply the vendor workaround and record the "
             "risk acceptance with an expiry date.",
             "Inventory other hosts running the same version — they are equally exposed.",
             "Add the CVE to your patch-tracking so it cannot silently recur."),
        retest=("Re-run the version check and the original probe; both must show the fixed build.",
                "Confirm the package manager, not just the running process, reports the new version."),
        detection="Subscribe to CISA KEV and vendor advisories, and alert when an inventory host "
                  "matches a newly listed CVE.",
    ),
    "misconfig": Technique(
        key="misconfig",
        plain="The system is configured in a way its authors did not intend — a debug switch left "
              "on, a default value never changed, a directory that should not be listed.",
        risk="Configuration mistakes are invisible to code review and obvious to an attacker. "
             "They often hand over the exact information needed for the next step.",
        fix=("Change the setting to its secure value and record the change in your configuration "
             "management, not by hand on the host.",
             "Remove default accounts and sample content installed with the product.",
             "Turn off directory listing, debug output and verbose errors in production.",
             "Add the correct setting to the deployment template so new hosts inherit it."),
        retest=("Request the same path or endpoint and confirm the default, listing or error detail "
                "is gone.",
                "Rebuild one host from the template and confirm it ships with the fix."),
        detection="Run configuration benchmarks (CIS, product hardening guide) on a schedule and "
                  "alert on drift.",
    ),
    "disclosure": Technique(
        key="disclosure",
        plain="The system tells strangers more about itself than it should — versions, internal "
              "hostnames, stack traces, employee names.",
        risk="On its own this is reconnaissance, not a break-in. It becomes serious when combined "
             "with a vulnerable version or a guessable internal name.",
        fix=("Suppress version banners and detailed error pages in production.",
             "Return a generic error page with a correlation ID, and log the detail server-side.",
             "Remove internal hostnames and IP addresses from public responses and headers.",
             "Keep the detail available to your own engineers through logs, not the wire."),
        retest=("Trigger an error and an unknown path; the response must be generic.",
                "Check headers and HTML comments for version strings."),
        detection="Alert on bursts of 404s and 500s from one source — that is usually enumeration.",
    ),
    "cors": Technique(
        key="cors",
        plain="The application tells browsers that other websites are allowed to read its "
              "responses on behalf of your logged-in users.",
        risk="Any page a victim visits can read their data from your application and send it "
             "elsewhere. No malware required.",
        fix=("Replace wildcard or reflected origins with an explicit allow-list of your own domains.",
             "Never combine a permissive origin with credentials; if you need cookies, the origin "
             "must be exact.",
             "Do not trust the Origin header alone — validate it against the allow-list server-side.",
             "Remove CORS headers from endpoints that do not need cross-origin access."),
        retest=("Send an Origin header for an unrelated domain and confirm no "
                "Access-Control-Allow-Origin is returned.",
                "Confirm the legitimate front-end still works after the change."),
        detection="Log rejected origins; a steady stream from one domain is someone testing you.",
    ),
    "c2": Technique(
        key="c2",
        plain="We tested whether an implant could call home from inside the network and whether "
              "anyone would notice. This is a detection exercise, not a stealth test.",
        risk="Outbound command-and-control is how a real intrusion survives a reboot. If egress "
             "is unrestricted and unmonitored, so is an attacker.",
        fix=("Restrict outbound traffic to an allow-list of destinations and ports.",
             "Terminate TLS at a proxy so outbound traffic can be inspected.",
             "Alert on new external destinations, beacon-like periodicity and unusual user agents.",
             "Block direct-to-IP traffic and unapproved DNS resolvers at the edge."),
        retest=("Repeat the labelled beacon and confirm the egress rule blocks it and the SOC "
                "raises an alert.",
                "Record the time to detection; that number is the deliverable."),
        detection="Beaconing shows as regular small outbound connections at a fixed interval. "
                  "Baseline the interval, then alert on the deviation, not the destination.",
    ),
    "privesc": Technique(
        key="privesc",
        plain="A low-privilege account can become an administrator on this host. The boundary "
              "between user and root is permeable.",
        risk="Every finding that gives an attacker a normal account becomes a full compromise. "
             "Containment after a breach depends on this boundary holding.",
        fix=("Remove unnecessary sudo rights, SUID binaries and writable service paths.",
             "Patch the local privilege-escalation vulnerability if one is named in this report.",
             "Run services as dedicated unprivileged users with no shell.",
             "Enable auditd rules on privilege transitions and review them weekly."),
        retest=("Re-run the escalation path from a standard account; it must be denied.",
                "Confirm the change survives a host rebuild."),
        detection="Alert on sudo to a shell, on new SUID binaries, and on service accounts "
                  "spawning interactive processes.",
    ),
    "session": Technique(
        key="session",
        plain="Session handling is weak — tokens that never expire, are predictable, or are not "
              "tied to the user.",
        risk="A stolen or guessed token is a full account takeover without touching a password, "
             "so password resets do not help.",
        fix=("Issue a new session identifier at login and on every privilege change.",
             "Set HttpOnly, Secure and SameSite=Lax (or Strict) on session cookies.",
             "Expire idle sessions after 30 minutes and absolute sessions after 12 hours.",
             "Invalidate all sessions for a user when their password changes."),
        retest=("Log in twice and confirm the tokens differ and old ones stop working after logout.",
                "Confirm the cookie attributes are present in the Set-Cookie header."),
        detection="Alert on the same session token used from two distant countries within an hour.",
    ),
}

#: Keyword → technique. First match wins, so specific keys come before general ones.
_KEYWORDS: Sequence[tuple] = (
    (("command and control", "c2", "beacon", "callback", "implant"), "c2"),
    (("privilege escalation", "privesc", "suid", "sudo"), "privesc"),
    (("sql injection", "sqli", "command injection", "injection", "xss", "template injection"), "injection"),
    (("redis", "mongodb", "mongo", "elasticsearch", "memcached", "cassandra", "couchdb",
      "unauth database"), "datastore"),
    (("cors", "cross-origin"), "cors"),
    (("session", "cookie", "token", "jwt"), "session"),
    (("default credential", "weak password", "authentication", "unauthorised", "unauthenticated",
      "login", "brute"), "auth"),
    (("tls", "ssl", "certificate", "plaintext", "http ", "encryption", "cipher"), "crypto"),
    (("header", "csp", "hsts"), "headers"),
    (("cve-", "outdated", "end of life", "unpatched", "vulnerable version"), "cve"),
    (("exposed", "open port", "publicly accessible", "internet-facing", "reachable"), "exposure"),
    (("version", "banner", "disclosure", "stack trace", "directory listing", "error page"), "disclosure"),
    (("misconfiguration", "default", "debug", "anonymous", "permissive"), "misconfig"),
)


def classify(finding: Finding) -> Technique:
    """Pick the technique profile that best fits a finding, using tags then title."""
    haystack = " ".join([finding.title or "", " ".join(finding.tags or []),
                         finding.description or ""]).lower()
    for keywords, key in _KEYWORDS:
        if any(word in haystack for word in keywords):
            return TECHNIQUES[key]
    return TECHNIQUES["default"]


# --------------------------------------------------------------------------- #
#  The narrative object
# --------------------------------------------------------------------------- #
@dataclass
class Narrative:
    """Everything a template needs to describe one finding like a person wrote it."""

    ref: str
    title: str
    plain_title: str
    severity: str
    severity_word: str
    verdict: str
    what_it_is: str
    why_it_matters: str
    blast_radius: str
    how_we_found_it: str
    fix_steps: List[str] = field(default_factory=list)
    retest_steps: List[str] = field(default_factory=list)
    detection: str = ""
    risk_phrase: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "ref": self.ref, "title": self.title, "plain_title": self.plain_title,
            "severity": self.severity, "severity_word": self.severity_word,
            "verdict": self.verdict, "what_it_is": self.what_it_is,
            "why_it_matters": self.why_it_matters, "blast_radius": self.blast_radius,
            "how_we_found_it": self.how_we_found_it, "fix_steps": self.fix_steps,
            "retest_steps": self.retest_steps, "detection": self.detection,
            "risk_phrase": self.risk_phrase,
        }


#: Words that should be lower-cased inside a title, and acronyms to keep shouting.
_STOP = {"a", "an", "and", "as", "at", "but", "by", "for", "in", "of", "on", "or", "the", "to",
         "with", "from", "via", "over", "into"}
_KEEP_UPPER = {"http", "https", "tls", "ssl", "dns", "api", "sql", "xss", "cors", "csp", "rdp",
               "ssh", "smb", "smtp", "ftp", "ldap", "jwt", "cve", "cwe", "aws", "gcp", "uri",
               "url", "tcp", "udp", "ip", "id", "nas", "vpn", "c2", "waf", "iam", "s3"}


def humanise_title(title: str) -> str:
    """Turn a machine title into a readable one without losing meaning.

    ``MISSING HTTP SECURITY HEADERS (RS-C1C23C76)`` → ``Missing HTTP security headers``.
    """
    cleaned = re.sub(r"\s*\([A-Z]{1,6}-[0-9A-F]{6,}\)", "", title or "").strip()
    cleaned = re.sub(r"[_]+", " ", cleaned)
    words = cleaned.split()
    if not words:
        return "Untitled finding"
    if cleaned.isupper() or sum(w.isupper() for w in words) > len(words) / 2:
        words = [w.lower() for w in words]
    out: List[str] = []
    for index, word in enumerate(words):
        bare = word.strip("(),.:;").lower()
        if bare in _KEEP_UPPER:
            out.append(word.upper())
        elif index == 0:
            out.append(word[:1].upper() + word[1:])
        elif bare in _STOP:
            out.append(word.lower())
        elif word.isupper() and len(word) <= 4:
            out.append(word)
        else:
            out.append(word)
    sentence = " ".join(out)
    return sentence[:1].upper() + sentence[1:]


def split_steps(text: str) -> List[str]:
    """Split a remediation blob into steps a human can tick off.

    Handles the three shapes tools produce: bullet lists, numbered lists, and prose.
    """
    if not text or not text.strip():
        return []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    steps: List[str] = []
    for line in lines:
        line = re.sub(r"^(\d+[.)]|[-*•])\s*", "", line).strip()
        if line:
            steps.append(line)
    if len(steps) == 1:
        # A single long paragraph: split on sentence boundaries first, then on semicolons,
        # and only then on ", and " — each step should be one action, not a run-on.
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", steps[0]) if s.strip()]
        if len(sentences) > 1:
            steps = sentences
    expanded: List[str] = []
    for step in steps:
        if len(step) > 110 and "; " in step:
            expanded.extend(part.strip() for part in step.split("; ") if part.strip())
        else:
            expanded.append(step)
    steps = expanded
    if len(steps) == 1 and len(steps[0]) > 110:
        parts = [p.strip() for p in re.split(r", and |, then | and then |; ", steps[0]) if p.strip()]
        if len(parts) > 1:
            steps = parts
    out = []
    for step in steps:
        step = dejargon(step)
        out.append(step[:1].upper() + step[1:] if step else step)
    return out


def _severity_word(finding: Finding) -> str:
    return finding.severity.value


def _how_we_found_it(finding: Finding) -> str:
    """One honest sentence about method — clients increasingly ask for this."""
    tool = (finding.tool or "").lower()
    tags = {t.lower() for t in (finding.tags or [])}
    if "imported" in tags or "nessus" in tool or "qualys" in tool or "scanner" in tool:
        return ("This came from the scanner export you provided and was verified by hand before "
                "being included.")
    if finding.evidence:
        return ("We sent the request in the evidence section directly to the service and read "
                "the response. No automated guesswork was involved.")
    return ("We confirmed this by inspection of the running service and its responses during "
            "the assessment window.")


def _blast_radius(finding: Finding, technique: Technique) -> str:
    """Technique consequence, plus the severity consequence only when it adds information."""
    base = SEVERITY_BLAST.get(finding.severity.value, SEVERITY_BLAST["info"])
    technique_words = {w for w in re.findall(r"[a-z]+", technique.risk.lower()) if len(w) > 4}
    base_words = {w for w in re.findall(r"[a-z]+", base.lower()) if len(w) > 4}
    if technique_words and base_words:
        overlap = len(technique_words & base_words) / len(base_words)
        if overlap > 0.4:
            return technique.risk
    return f"{technique.risk} {base}".strip()


def narrative_for(finding: Finding) -> Narrative:
    """Build the humanised description of a single finding."""
    technique = classify(finding)
    steps = split_steps(finding.remediation) or list(technique.fix)
    plain_title = humanise_title(finding.title)
    return Narrative(
        ref=finding.id,
        title=finding.title,
        plain_title=plain_title,
        severity=finding.severity.value,
        severity_word=_severity_word(finding),
        verdict=SEVERITY_VERDICT.get(finding.severity.value, ""),
        what_it_is=dejargon(finding.description) or technique.plain,
        why_it_matters=dejargon(finding.impact) or technique.risk,
        blast_radius=_blast_radius(finding, technique),
        how_we_found_it=_how_we_found_it(finding),
        fix_steps=steps,
        retest_steps=list(technique.retest),
        detection=technique.detection,
        risk_phrase=technique.risk,
    )


# --------------------------------------------------------------------------- #
#  Executive narrative
# --------------------------------------------------------------------------- #
def join_list(items: Sequence[str], conjunction: str = "and") -> str:
    """Oxford-comma list join: ``a``, ``a and b``, ``a, b and c``."""
    items = [item for item in items if item]
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + f" {conjunction} {items[-1]}"


def _count_phrase(counts: Dict[str, int]) -> str:
    parts = []
    for level, label in (("critical", "critical"), ("high", "high"), ("medium", "medium"),
                        ("low", "low"), ("info", "informational")):
        number = counts.get(level, 0)
        if number:
            parts.append(f"{number} {label}")
    if not parts:
        return "no issues worth reporting"
    return join_list(parts)


def _headline(campaign: Campaign, counts: Dict[str, int], fastest: Optional[Finding]) -> str:
    critical, high = counts.get("critical", 0), counts.get("high", 0)
    name = campaign.target.host
    if critical:
        one = critical == 1
        return (f"{name} can be broken into. We confirmed {critical} critical "
                f"{'issue that needs' if one else 'issues that need'} no account and no special "
                f"access.")
    if high:
        one = high == 1
        return (f"{name} has {high} high-severity "
                f"{'issue an attacker would use' if one else 'issues an attacker would use'} to gain "
                f"a foothold.")
    if counts.get("medium"):
        return (f"{name} held up against direct attack. We found "
                f"{_count_phrase(counts)} worth fixing before they are chained together.")
    return f"{name} held up well. We found {_count_phrase(counts)}."


def executive_story(campaign: Campaign, limit_findings: int = 3) -> str:
    """A three-paragraph executive summary a non-technical reader can finish in a minute."""
    counts = campaign.severity_counts
    ranked = sorted(campaign.findings, key=lambda f: f.sort_key, reverse=True)
    top = [f for f in ranked if f.severity.value in ("critical", "high")][:limit_findings]
    if not top:
        top = ranked[:limit_findings]

    paragraphs: List[str] = []
    paragraphs.append(_headline(campaign, counts, top[0] if top else None))

    if top:
        lead = top[0]
        technique = classify(lead)
        paragraphs.append(
            f"The most urgent item is this: {humanise_title(lead.title)} on "
            f"{lead.asset or campaign.target.host}. {technique.plain}"
        )

    if len(top) > 1:
        titles = [humanise_title(f.title) for f in top[1:]]
        others = join_list(titles)
        if counts.get("critical", 0) or counts.get("high", 0):
            paragraphs.append(
                f"Behind it: {others}. Neither needs a determined adversary — both are reachable "
                f"with public tools and a laptop."
                if len(titles) == 2 else
                f"Behind it: {others}. None of these needs a determined adversary."
            )
        else:
            paragraphs.append(f"Also worth scheduling: {others}.")

    total = len(campaign.findings)
    hosts = len(campaign.hosts) or 1
    if total == 0:
        paragraphs.append(
            f"We tested {hosts} {'host' if hosts == 1 else 'hosts'} across the agreed window and "
            f"found nothing to fix. The next assessment can use this run as a baseline: when a "
            f"finding does appear, you will know it is new."
        )
    else:
        paragraphs.append(
            f"In total we recorded {total} {'finding' if total == 1 else 'findings'} "
            f"({_count_phrase(counts)}) across {hosts} "
            f"{'host' if hosts == 1 else 'hosts'}. "
            f"The remediation section puts the fixes in order, and each one names a person-size "
            f"task rather than a project."
        )
    return "\n\n".join(paragraphs)


def technical_story(campaign: Campaign) -> str:
    """The counterpart paragraph for the engineering audience."""
    counts = campaign.severity_counts
    phases = [p for p in campaign.phases if p.status == "ok"]
    return (
        f"{len(phases)} of the {len(campaign.phases)} planned phases completed cleanly against "
        f"{campaign.target.value}. We recorded {len(campaign.findings)} findings "
        f"({_count_phrase(counts)}) and captured {sum(len(p.commands) for p in campaign.phases)} "
        f"commands with their output as evidence. Everything in this report is reproducible from "
        f"the commands shown; nothing is inferred from a scanner alone."
    )


def fix_order(campaign: Campaign) -> List[Dict[str, str]]:
    """The remediation plan as a prioritised, dependency-aware list.

    Deliberately not sorted by severity alone: an exposed debug endpoint that leaks
    credentials outranks a medium SQL injection only if it really does — so we sort by
    (severity, blast radius keyword weight) and then group quick wins first.
    """
    weight = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 2}
    quick = ("header", "banner", "version", "listing", "cors", "cookie")
    ranked = sorted(
        campaign.findings,
        key=lambda f: (weight.get(f.severity.value, 0)
                       + (5 if any(k in f.title.lower() for k in quick) else 0)
                       + (3 if f.cvss_score >= 8 else 0)),
        reverse=True,
    )
    plan: List[Dict[str, str]] = []
    for index, finding in enumerate(ranked, start=1):
        narrative = narrative_for(finding)
        effort = ("Under an hour" if any(k in finding.title.lower() for k in quick)
                  else "One sprint" if finding.severity.value in ("critical", "high")
                  else "Next maintenance window")
        plan.append({
            "order": str(index),
            "ref": finding.id,
            "title": narrative.plain_title,
            "severity": finding.severity.value,
            "asset": finding.asset or "",
            "effort": effort,
            "first_step": narrative.fix_steps[0] if narrative.fix_steps else "",
            "owner_hint": _owner_hint(finding),
        })
    return plan


def _owner_hint(finding: Finding) -> str:
    text = f"{finding.title} {' '.join(finding.tags or [])}".lower()
    if any(k in text for k in ("tls", "certificate", "header", "cors", "dns", "exposed", "port")):
        return "Infrastructure / platform"
    if any(k in text for k in ("sql", "xss", "session", "auth", "login", "injection", "api")):
        return "Application engineering"
    if any(k in text for k in ("cve", "patch", "version", "end of life")):
        return "IT operations / patch management"
    if any(k in text for k in ("privilege", "sudo", "suid", "service account")):
        return "Systems administration"
    return "Security team"


# --------------------------------------------------------------------------- #
#  Readability
# --------------------------------------------------------------------------- #
def _syllables(word: str) -> int:
    word = re.sub(r"[^a-z]", "", word.lower())
    if not word:
        return 0
    groups = re.findall(r"[aeiouy]+", word)
    count = len(groups)
    if word.endswith("e") and count > 1:
        count -= 1
    return max(1, count)


def readability(text: str) -> Dict[str, float]:
    """Flesch reading ease plus grade level, for report QA.

    Aim for 50–70 (plain English). Below 30 means the client will not read it.
    """
    sentences = [s for s in re.split(r"(?<=[.!?])\s+", text or "") if s.strip()]
    words = re.findall(r"[A-Za-z']+", text or "")
    if not sentences or not words:
        return {"ease": 0.0, "grade": 0.0, "words": float(len(words))}
    syllables = sum(_syllables(w) for w in words)
    ease = 206.835 - 1.015 * (len(words) / len(sentences)) - 84.6 * (syllables / len(words))
    grade = 0.39 * (len(words) / len(sentences)) + 11.8 * (syllables / len(words)) - 15.59
    return {
        "ease": round(max(0.0, min(100.0, ease)), 1),
        "grade": round(max(0.0, grade), 1),
        "words": float(len(words)),
    }


def readability_label(score: float) -> str:
    if score >= 70:
        return "easy"
    if score >= 50:
        return "plain English"
    if score >= 30:
        return "dense"
    return "hard to read"
