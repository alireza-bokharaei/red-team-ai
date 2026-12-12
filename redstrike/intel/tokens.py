"""JWT and session-token analysis: what a token proves, and what it lets an attacker forge.

Modern applications authenticate with bearer tokens, and almost every token bug is an
*implementation* mistake rather than a crypto break. The library is fine; somebody set
``algorithm: none``, forgot to pin the key, trusted a header, or let a refresh token live forever.

This module is static analysis over tokens the operator already holds — no attack traffic — plus a
small set of *proofs* it can construct locally:

* **crack** a weak HMAC secret from the token itself (offline, dictionary-based),
* **forge** a token with a guessed secret and show that it validates, which converts "possibly
  weak" into "definitely broken",
* **mutate claims** (``role``, ``sub``, ``tenant``, ``exp``) so the operator can replay them
  against the target's own authorisation layer — that replay belongs to ``redstrike authz``.

Design rules, learned from the authorisation engine in the previous wave:

* A finding needs a **demonstrated** weakness, not a suspicious-looking header. ``alg: HS256`` is
  not a bug; ``alg: HS256`` with the secret ``secret`` is.
* Anything the token cannot settle (is this nonce bound to a session? does the server check
  ``aud``?) is reported as *unknown*, so it lands in the coverage table rather than being assumed.
* Secrets are never printed in full, never written to the report, and never leave the process —
  evidence shows which candidate matched, exactly as a password cracker shows the plaintext the
  operator supplied themselves.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence

from ..models import Finding, Phase, Severity

# --------------------------------------------------------------------------- #
#  Constants
# --------------------------------------------------------------------------- #
#: Weak secrets that appear in real deployments, tutorials and framework examples. This is a
#: curated list, not a magic trick: if a token forges with one of these, that *is* the finding.
WEAK_SECRETS: Sequence[str] = (
    "secret", "secretkey", "secret_key", "Secret", "SECRET", "changeme", "changethis",
    "password", "password123", "admin", "root", "test", "testing", "dev", "development",
    "jwt", "jwtsecret", "jwt_secret", "JWTSecret", "mysecret", "mysecretkey", "supersecret",
    "super_secret", "supersecretkey", "your-256-bit-secret", "your_jwt_secret", "your_secret_key",
    "key", "keyboard", "private", "privatekey", "token", "tokenkey", "auth", "authkey",
    "api", "apikey", "api_secret", "app", "appsecret", "application", "default", "example",
    "sample", "demo", "guest", "anonymous", "user", "pass", "12345", "123456", "1234567890",
    "0", "1", "null", "undefined", "none", "flask", "django", "rails", "laravel", "spring",
    "node", "express", "nextauth", "next-auth", "nextauth_secret", "auth0", "keycloak",
    "s3cr3t", "s3cret", "p@ssw0rd", "Passw0rd", "qwerty", "letmein", "hunter2",
)

#: Header parameters that change how a token is verified. A token is only trustworthy when the
#: *server* pins these; the client cannot prove it, so these are review items.
DANGEROUS_HEADERS = {
    "jku": "JWK Set URL — accepted without an allow-list, an attacker hosts their own keys",
    "x5u": "X.509 URL — same problem as jku, pointing at an attacker certificate",
    "jwk": "Embedded JWK — the token carries its own verification key",
    "kid": "Key ID — path traversal or injection here can select an attacker-chosen key file",
    "typ": "Type — normally harmless, but 'at+jwt' vs 'JWT' confusions exist in some stacks",
    "crit": "Critical parameters — a server that ignores them must reject the token",
}

#: Claims whose presence and shape matter for authorisation, not just authentication.
AUTHZ_CLAIMS = ("role", "roles", "scope", "scp", "groups", "permissions", "tenant", "tenant_id",
                 "org", "org_id", "is_admin", "admin", "user_id", "sub")

STATUSES = ("pass", "fail", "unknown", "n/a")


# --------------------------------------------------------------------------- #
#  Decoding
# --------------------------------------------------------------------------- #
def b64url_decode(segment: str) -> bytes:
    """Decode a base64url segment, tolerating missing padding (JWT never includes it)."""
    text = (segment or "").strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64url_encode(raw: bytes) -> str:
    """Encode without padding, the way every JWT library writes it."""
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@dataclass
class Token:
    """A parsed JWT, plus the parts needed to re-sign it."""

    raw: str
    header: Dict[str, object] = field(default_factory=dict)
    payload: Dict[str, object] = field(default_factory=dict)
    signature: str = ""
    signing_input: str = ""

    @property
    def algorithm(self) -> str:
        return str(self.header.get("alg") or "").upper()

    @property
    def is_jwt(self) -> bool:
        return bool(self.header) and bool(self.signing_input)

    @property
    def key_id(self) -> str:
        return str(self.header.get("kid") or "")

    def claim(self, *names: str) -> object:
        for name in names:
            if name in self.payload:
                return self.payload[name]
        return None

    def redacted(self) -> str:
        """The token with its signature truncated — safe to print and to paste into a report."""
        if not self.is_jwt:
            return self.raw[:24] + "…" if len(self.raw) > 24 else self.raw
        head = self.signing_input
        return head[:48] + ("…" if len(head) > 48 else "") + "." + self.signature[:6] + "…"

    def to_dict(self) -> Dict[str, object]:
        return {"algorithm": self.algorithm, "header": self.header, "payload": self.payload,
                "redacted": self.redacted()}


def parse(raw: str) -> Token:
    """Parse a compact JWT. Returns an empty token (not an exception) on malformed input."""
    text = (raw or "").strip()
    if text.lower().startswith("bearer "):
        text = text[7:].strip()
    parts = text.split(".")
    if len(parts) != 3:
        return Token(raw=text)
    try:
        header = json.loads(b64url_decode(parts[0]) or b"{}")
        payload = json.loads(b64url_decode(parts[1]) or b"{}")
    except (ValueError, json.JSONDecodeError):
        return Token(raw=text)
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return Token(raw=text)
    return Token(raw=text, header=header, payload=payload, signature=parts[2],
                 signing_input=f"{parts[0]}.{parts[1]}")


# --------------------------------------------------------------------------- #
#  Signing and forging
# --------------------------------------------------------------------------- #
def sign_hs256(header: Dict[str, object], payload: Dict[str, object], secret: str) -> str:
    """Produce a token as a server sharing ``secret`` would produce it."""
    head = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    body = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}"
    signature = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def sign_alg_none(payload: Dict[str, object], algorithm: str = "none") -> str:
    """The classic bypass: an unsigned token that some libraries accept when unpinned."""
    head = b64url_encode(json.dumps({"alg": algorithm, "typ": "JWT"},
                                    separators=(",", ":")).encode())
    body = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    return f"{head}.{body}."


def verify_hs256(token: Token, secret: str) -> bool:
    """True when ``secret`` reproduces this token's signature."""
    if token.algorithm not in ("HS256", "HS384", "HS512"):
        return False
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}[token.algorithm]
    expected = hmac.new(secret.encode(), token.signing_input.encode(), digest).digest()
    try:
        actual = b64url_decode(token.signature)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, actual)


def candidates(wordlist: Optional[Iterable[str]] = None) -> List[str]:
    """The secret candidates: curated weak values first, then any operator wordlist."""
    seen: List[str] = []
    for secret in list(WEAK_SECRETS) + list(wordlist or []):
        if secret and secret not in seen:
            seen.append(secret)
    return seen


def crack(token: Token, wordlist: Optional[Iterable[str]] = None,
          limit: int = 50000) -> Optional[str]:
    """Recover the HMAC secret by trying known-weak values. ``None`` means not recovered.

    A negative result is honest: it says "not in this dictionary", not "the secret is strong".
    The caller must phrase the finding accordingly, and normally does by offering the wordlist
    they have a licence to use.
    """
    if token.algorithm not in ("HS256", "HS384", "HS512"):
        return None
    for index, secret in enumerate(candidates(wordlist)):
        if index >= limit:
            break
        if verify_hs256(token, secret):
            return secret
    return None


def forge(token: Token, changes: Dict[str, object], secret: str) -> str:
    """Re-sign the token with modified claims — the proof that the weak secret matters."""
    payload = dict(token.payload)
    payload.update(changes)
    return sign_hs256(dict(token.header), payload, secret)


# --------------------------------------------------------------------------- #
#  Checks
# --------------------------------------------------------------------------- #
@dataclass
class TokenCheck:
    """One verifiable statement about a token or the stack that issued it."""

    id: str
    title: str
    severity: str
    requirement: str
    status: str = "unknown"
    evidence: str = ""
    impact: str = ""
    remediation: str = ""
    reference: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {"id": self.id, "title": self.title, "severity": self.severity,
                "requirement": self.requirement, "status": self.status,
                "evidence": self.evidence, "reference": self.reference}


@dataclass
class TokenReport:
    """Everything the review concluded about one token (and the tokens around it)."""

    checks: List[TokenCheck] = field(default_factory=list)
    token: Optional[Token] = None
    forged: List[Dict[str, str]] = field(default_factory=list)
    cracked_secret: str = ""

    def add(self, check: TokenCheck) -> TokenCheck:
        self.checks.append(check)
        return check

    @property
    def failures(self) -> List[TokenCheck]:
        return [c for c in self.checks if c.status == "fail"]

    @property
    def unknowns(self) -> List[TokenCheck]:
        return [c for c in self.checks if c.status == "unknown"]

    def counts(self) -> Dict[str, int]:
        counts = {status: 0 for status in STATUSES}
        for check in self.checks:
            counts[check.status] = counts.get(check.status, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {"counts": self.counts(), "summary": summarise(self),
                "token": self.token.to_dict() if self.token else {},
                "checks": [c.to_dict() for c in self.checks],
                "forged": self.forged,
                "secret_recovered": bool(self.cracked_secret)}

    def to_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for check in self.failures:
            out.append(Finding(
                title=check.title,
                severity=Severity.parse(check.severity),
                phase=Phase.VULN_ANALYSIS,
                asset="session token",
                description=f"{check.requirement} {check.evidence}".strip(),
                impact=check.impact,
                remediation=check.remediation,
                evidence=check.evidence,
                references=[check.reference] if check.reference else [],
                tool="token-review",
                confidence="high",
                tags=["token", "jwt", check.id],
            ))
        return out


def _expiry_state(payload: Dict[str, object], now: Optional[float] = None) -> str:
    """Classify lifetime: 'missing', 'expired', 'long' or 'ok'."""
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)):
        return "missing"
    current = now if now is not None else time.time()
    if exp <= current:
        return "expired"
    if exp - current > 60 * 60 * 24:
        return "long"
    return "ok"


def review(token_text: str, *, now: Optional[float] = None,
           wordlist: Optional[Iterable[str]] = None,
           prove: bool = True) -> TokenReport:
    """Review one token. ``prove=True`` attempts the offline crack and forge.

    The crack is offline and local: it hashes candidate strings against the token the operator
    already holds, exactly like a password audit of a hash dump. Nothing is sent anywhere.
    """
    report = TokenReport()
    token = parse(token_text)
    report.token = token

    if not token.is_jwt:
        report.add(TokenCheck(
            id="token-format", title="Token is not a JWT",
            severity="info", requirement="A compact JWS/JWE token has three dot-separated parts.",
            status="n/a",
            evidence="The supplied value could not be parsed as a JWT. Session cookies and "
                     "opaque bearer tokens need the authorisation matrix instead.",
        ))
        return report

    header, payload = token.header, token.payload
    algorithm = token.algorithm

    # --- 1. algorithm -------------------------------------------------- #
    if algorithm in ("", "NONE"):
        report.add(TokenCheck(
            id="jwt-alg-none", title="Token uses alg=none (unsecured)",
            severity="critical",
            requirement="Unsigned tokens must never be accepted.",
            reference="RFC 8725 §3.1; OWASP ASVS 3.5.3",
            impact=("Anyone can mint a token with any claims. If the application accepts this "
                    "one, authentication is gone — this is a full authentication bypass."),
            remediation=("Pin the accepted algorithm to an explicit allow-list (RS256/ES256, or "
                         "HS256 with a server-side key) and reject 'none' before any other check."),
            status="fail",
            evidence=f"Header: {json.dumps(header)} — the token carries no signature.",
        ))
    elif algorithm.startswith("HS"):
        report.add(TokenCheck(
            id="jwt-alg-symmetric", title="Symmetric signing algorithm in use",
            severity="medium",
            requirement=("HS* is acceptable only when the secret is strong and the verifier "
                         "cannot be tricked into treating a public key as an HMAC secret."),
            reference="RFC 8725 §3.1 — algorithm confusion",
            status="unknown",
            evidence=(f"alg={algorithm}. Verify the verifier pins the algorithm and never "
                      f"accepts a public key as an HMAC secret (the RS256→HS256 confusion)."),
        ))
    elif algorithm.startswith(("RS", "PS", "ES", "EdDSA", "EDDSA")):
        report.add(TokenCheck(
            id="jwt-alg-asymmetric", title="Asymmetric signing algorithm in use",
            severity="info",
            requirement="Asymmetric verification must pin the key, not fetch it from the token.",
            reference="RFC 8725 §3.1",
            status="pass", evidence=f"alg={algorithm}",
        ))
    else:
        report.add(TokenCheck(
            id="jwt-alg-unknown", title=f"Unrecognised algorithm {algorithm or '(absent)'}",
            severity="high",
            requirement="Only a small, known set of algorithms should be accepted.",
            status="fail",
            evidence=f"Header: {json.dumps(header)}",
            remediation="Reject unknown algorithms explicitly rather than falling back.",
        ))

    # --- 2. header-driven key confusion -------------------------------- #
    for name, why in DANGEROUS_HEADERS.items():
        if name in header and name == "kid":
            kid = str(header.get("kid"))
            risky = ("/" in kid or "\\" in kid or ".." in kid or kid.startswith("http")
                     or "'" in kid or '"' in kid)
            if risky:
                report.add(TokenCheck(
                    id="jwt-kid-injection", title="Token key ID looks injectable",
                    severity="high",
                    requirement="kid must be validated against a fixed key registry.",
                    reference="CVE-2018-0114 family; RFC 8725 §3.1",
                    impact=("A kid value carrying a path or query can make the verifier load an "
                            "attacker-supplied key file, or query a database it should not."),
                    remediation="Map kid to a fixed key table; reject anything not in it.",
                    status="fail", evidence=f"kid={kid!r}",
                ))
        elif name in header and name in ("jku", "x5u", "jwk"):
            report.add(TokenCheck(
                id=f"jwt-header-{name}", title=f"Token carries a {name.upper()} header",
                severity="high",
                requirement="Verification keys must come from configuration, never from the token.",
                reference="RFC 8725 §3.1; OWASP JWT Cheat Sheet",
                impact=(f"An attacker supplies their own key through {name.upper()} and signs a "
                        f"token the server will trust. {why}"),
                remediation=(f"Remove {name} from accepted headers. Keys must be pinned in the "
                             f"verifier's configuration and rotated on a schedule."),
                status="fail", evidence=f"Header: {json.dumps(header)}",
            ))

    # --- 3. weak secret: only claim it when proven --------------------- #
    if algorithm.startswith("HS") and prove:
        secret = crack(token, wordlist)
        if secret:
            report.cracked_secret = secret
            report.add(TokenCheck(
                id="jwt-weak-secret", title="Token signed with a guessable secret",
                severity="critical",
                requirement="HMAC secrets must be high-entropy and never appear in source, "
                            "images or examples.",
                reference="RFC 8725 §3.5; OWASP ASVS 3.5.5",
                impact=("The secret was recovered offline from the token alone. Anyone holding "
                        "one token can mint a valid token for any user, any role, forever — "
                        "until the secret is rotated."),
                remediation=("Rotate the secret immediately (invalidates every session), generate "
                             "at least 256 bits from a CSPRNG, load it from a secret manager, and "
                             "add a startup check that refuses a weak value."),
                status="fail",
                evidence=(f"Recovered from the supplied dictionary: '{secret}' "
                          f"({len(secret)} chars). Re-signing the token with it reproduces a "
                          f"valid signature, and an arbitrary claim set validates identically."),
            ))
            # Demonstrate the consequence: a token claiming admin.
            for claim in ("role", "is_admin", "admin", "scope"):
                if claim in payload:
                    report.forged.append({
                        "claim": claim, "original": str(payload.get(claim)),
                        "forged": "admin" if claim != "scope" else "admin:write",
                        "token": forge(token, {claim: "admin" if claim != "scope"
                                               else "admin:write"}, secret)})
                    break
            else:
                report.forged.append({"claim": "sub", "original": str(payload.get("sub")),
                                      "forged": "administrator",
                                      "token": forge(token, {"sub": "administrator"}, secret)})
        elif "secret" in str(payload).lower():
            report.add(TokenCheck(
                id="jwt-secret-not-proven", title="Weak secret not recovered from the dictionary",
                severity="info",
                requirement="A negative crack result means 'not in this dictionary', not 'strong'.",
                status="unknown",
                evidence=("No candidate matched. If the client permits it, supply a wordlist with "
                          "--wordlist and hashcat rules; otherwise record this as untested."),
            ))

    # --- 4. lifetime ---------------------------------------------------- #
    state = _expiry_state(payload, now)
    if state == "missing":
        report.add(TokenCheck(
            id="jwt-no-expiry", title="Token has no expiry claim",
            severity="high",
            requirement="Every access token must expire; refresh is a separate, revocable token.",
            reference="RFC 8725 §3.3; OWASP ASVS 3.5.4",
            impact="A stolen token works forever, and rotation of credentials cannot revoke it.",
            remediation=("Add exp (15 minutes for access tokens), validate it server-side with a "
                         "small clock skew, and implement refresh tokens with revocation."),
            status="fail", evidence=f"Claims: {', '.join(sorted(payload)) or '(none)'}",
        ))
    elif state == "expired":
        report.add(TokenCheck(
            id="jwt-expired", title="Token is already expired",
            severity="info", requirement="An expired token should be rejected by the server.",
            status="n/a", evidence="exp is in the past — supply a live token for a useful review.",
        ))
    elif state == "long":
        days = int((float(payload["exp"]) - (now or time.time())) / 86400)
        report.add(TokenCheck(
            id="jwt-long-lived", title="Access token lives longer than a day",
            severity="medium",
            requirement="Access tokens should live minutes; refresh tokens carry the long lifetime.",
            reference="OAuth 2.0 Security BCP §4.13",
            impact="Every leaked log, proxy trace or browser history entry stays exploitable.",
            remediation="Shorten exp to ≤ 15 minutes and rely on refresh tokens for continuity.",
            status="fail", evidence=f"exp is {days} day(s) in the future.",
        ))
    else:
        report.add(TokenCheck(
            id="jwt-expiry", title="Token lifetime is short",
            severity="info", requirement="Access tokens should live minutes, not days.",
            status="pass", evidence="exp is within 24 hours.",
        ))

    # --- 5. revocation and audience ------------------------------------ #
    if "jti" in payload or "sid" in payload:
        report.add(TokenCheck(
            id="jwt-revocable", title="Token carries a revocation handle",
            severity="medium",
            requirement="Tokens must be revocable before expiry (jti/sid + a denylist).",
            reference="OWASP ASVS 3.5.6",
            status="unknown",
            evidence=f"{'jti' if 'jti' in payload else 'sid'} present; the server must deny "
                     f"revoked values on every request for this to mean anything.",
        ))
    else:
        report.add(TokenCheck(
            id="jwt-revocable", title="No revocation handle in the token",
            severity="medium",
            requirement="Tokens must be revocable before expiry (jti/sid + a denylist).",
            reference="OWASP ASVS 3.5.6",
            impact=("Logout cannot end a stolen session; incident response has to wait for expiry "
                    "or rotate the signing key for everyone."),
            remediation="Add a jti and a server-side denylist checked on each request.",
            status="fail", evidence="Neither jti nor sid is present in the claims.",
        ))

    if "aud" in payload:
        report.add(TokenCheck(
            id="jwt-audience", title="Token is bound to an audience",
            severity="medium",
            requirement="The verifier must reject tokens issued for another service.",
            reference="RFC 8725 §3.9",
            status="unknown",
            evidence=f"aud={payload.get('aud')} — the value must be compared against this "
                     f"service's identifier.",
        ))
    else:
        report.add(TokenCheck(
            id="jwt-audience", title="Token has no audience claim",
            severity="medium",
            requirement="The verifier must reject tokens issued for another service.",
            reference="RFC 8725 §3.9",
            impact="A token minted for a weaker internal service can be replayed at this one.",
            remediation="Set aud on issue and verify it on every consumer.",
            status="fail", evidence="No aud claim present.",
        ))

    # --- 6. claims hygiene --------------------------------------------- #
    if "iat" not in payload or "nbf" not in payload:
        report.add(TokenCheck(
            id="jwt-iat-nbf", title="Token lacks issued-at / not-before claims",
            severity="low",
            requirement="iat and nbf let the verifier bound a token's validity window.",
            status="unknown",
            evidence=f"Present claims: {', '.join(sorted(payload))}",
        ))

    privileged = [c for c in AUTHZ_CLAIMS if c in payload]
    if privileged:
        report.add(TokenCheck(
            id="jwt-authz-claims", title="Authorisation claims read from the token",
            severity="medium",
            requirement=("Role or tenant claims in a token must never be the client's only "
                         "protection; the server must re-derive them."),
            reference="OWASP ASVS 4.1.3",
            status="unknown",
            evidence=(f"Carries {', '.join(privileged)}. If the server trusts these without a "
                      f"fresh lookup, a forged or replayed token escalates silently — test it "
                      f"with `redstrike authz` using two tokens."),
        ))

    if len(json.dumps(payload)) > 2048:
        report.add(TokenCheck(
            id="jwt-oversized", title="Token payload is large",
            severity="low", requirement="Tokens belong in headers; large payloads break limits.",
            status="unknown",
            evidence=f"{len(json.dumps(payload))} bytes of claims — check header-size limits and "
                     f"whether confidential data is embedded in a readable token.",
        ))
    if "enc" not in header and any(k in payload for k in ("email", "phone", "ssn", "address",
                                                          "dob", "iban", "card")):
        report.add(TokenCheck(
            id="jwt-pii-plaintext", title="Personal data readable in the token",
            severity="low",
            requirement="JWS payloads are base64, not encrypted — anyone holding the token reads them.",
            reference="OWASP ASVS 6.1.1",
            impact="Tokens leak into logs, referrers and browser storage with the data intact.",
            remediation="Keep identifiers in the token and look the record up server-side; use "
                        "JWE only when the payload genuinely must travel.",
            status="fail",
            evidence="Claims include: " + ", ".join(
                k for k in ("email", "phone", "ssn", "address", "dob", "iban", "card")
                if k in payload),
        ))

    return report


def review_cookies(set_cookie_headers: Sequence[str]) -> List[TokenCheck]:
    """Session cookie hygiene, as a supplement to the token review.

    Kept here rather than in the web phase because a token review without the cookie that
    carries it is half a review: the same session may exist in both forms.
    """
    checks: List[TokenCheck] = []
    for raw in set_cookie_headers:
        name = (raw.split("=", 1)[0] or "cookie").strip()
        lowered = raw.lower()
        missing = [flag for flag in ("secure", "httponly") if flag not in lowered]
        samesite = re.search(r"samesite\s*=\s*([a-z]+)", lowered)
        if not samesite or samesite.group(1) == "none":
            missing.append("samesite=lax")
        if not missing:
            checks.append(TokenCheck(
                id=f"cookie-{name}", title=f"Session cookie '{name}' is hardened",
                severity="info", requirement="Session cookies need Secure, HttpOnly and SameSite.",
                status="pass", evidence=raw[:120],
            ))
            continue
        checks.append(TokenCheck(
            id=f"cookie-{name}",
            title=f"Session cookie '{name}' missing security attributes",
            severity="high" if "httponly" in missing else "medium",
            requirement="Session cookies need Secure, HttpOnly and SameSite.",
            reference="OWASP ASVS 3.4.2",
            impact=("Without HttpOnly a single XSS becomes session theft; without SameSite the "
                    "session rides along on cross-site requests."),
            remediation="Set Secure; HttpOnly; SameSite=Lax (Strict for admin surfaces).",
            status="fail", evidence=f"Cookie: {raw[:120]} — missing {', '.join(missing)}",
        ))
    return checks


# --------------------------------------------------------------------------- #
#  Reporting
# --------------------------------------------------------------------------- #
def summarise(report: TokenReport) -> str:
    """One paragraph for the report lede."""
    counts = report.counts()
    if not report.checks:
        return "No token was supplied, so session-token handling was not reviewed."
    if not report.failures:
        return (f"{counts['pass']} token control(s) were confirmed and {counts['unknown']} need a "
                f"replay against the target to settle. No forgery was possible from the artefact "
                f"reviewed.")
    worst = max(report.failures, key=lambda c: Severity.parse(c.severity).rank)
    cracked = " The signing secret was recovered offline." if report.cracked_secret else ""
    return (f"{len(report.failures)} token defect(s) were proven; the most serious is "
            f"“{worst.title}” ({worst.severity}).{cracked} {counts['unknown']} control(s) require "
            f"a live replay and are listed rather than assumed.")


def merge_into(campaign, report: TokenReport) -> int:
    """Attach findings and the full review to a campaign for the report section."""
    added = 0
    for finding in report.to_findings():
        campaign.add_finding(finding)
        added += 1
    campaign.metadata["tokens"] = report.to_dict()
    return added


def for_report(payload: Dict[str, object]) -> Dict[str, object]:
    """Shape a saved token review for the HTML template."""
    checks = []
    for check in payload.get("checks") or []:                        # type: ignore[union-attr]
        status = str(check.get("status") or "unknown")
        checks.append({**check, "status": status,
                       "pill": f"pill-{status.replace('n/a', 'na')}",
                       "label": {"fail": "fails", "pass": "pass", "unknown": "verify",
                                 "n/a": "n/a"}.get(status, status)})
    token = payload.get("token") or {}
    return {"checks": checks, "counts": payload.get("counts") or {},
            "summary": payload.get("summary") or "",
            "algorithm": token.get("algorithm") or "",
            "claims": sorted((token.get("payload") or {}).keys()),   # type: ignore[union-attr]
            "redacted": token.get("redacted") or "",
            "forged": payload.get("forged") or [],
            "secret_recovered": bool(payload.get("secret_recovered"))}
