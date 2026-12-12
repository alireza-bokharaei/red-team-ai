"""Federation review: SAML, OAuth 2.0, OIDC, and the SSO edge around them.

Single sign-on is the highest-leverage target in a modern estate. Break it once and you do not
get one account — you get the identity provider's whole user base, and every application that
trusts it. The bugs are also stubbornly non-obvious: they live inside an assertion or a
redirect, they look like normal traffic, and no web scanner will ever find them.

This module is a *review* engine, not an attacker. It reads what the operator can legitimately
see — the SAML `AuthnRequest`, the assertion itself, the OAuth authorisation response, the
client registration, the IdP metadata — plus a small number of safe probes (is `redirect_uri`
validated? does the state parameter survive?) and turns each observation into an evidence-backed
finding keyed to the relevant OWASP ASVS / RFC requirement.

Design rules that keep the output trustworthy:

* **Every check is bound to a place in the protocol.** "Assertion signature not verified" is a
  statement about `<Response>` handling, not a guess about the codebase.
* **Absence of evidence is reported as absence, not as a pass.** A check that could not be
  evaluated returns ``unknown`` and appears in the coverage table, so a report never implies
  more testing than happened.
* **References are specific**: the RFC or ASVS clause, so a developer can read the norm rather
  than trust us.

Nothing here sends exploit payloads to a production IdP without ``--active``; the passive
checks parse artefacts the client already provided.
"""
from __future__ import annotations

import base64
import re
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from ..models import Finding, Phase, Severity

# --------------------------------------------------------------------------- #
#  Check catalogue
# --------------------------------------------------------------------------- #
STATUSES = ("pass", "fail", "unknown", "n/a")


@dataclass
class Check:
    """One verifiable statement about a federation configuration."""

    id: str
    title: str
    protocol: str                      # saml | oauth | oidc | sso
    severity: str
    requirement: str                   # the norm being tested, in one sentence
    reference: str = ""                # RFC / ASVS / OWASP pointer
    impact: str = ""
    remediation: str = ""
    status: str = "unknown"
    evidence: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {"id": self.id, "title": self.title, "protocol": self.protocol,
                "severity": self.severity, "requirement": self.requirement,
                "reference": self.reference, "status": self.status,
                "evidence": self.evidence}


# --------------------------------------------------------------------------- #
#  Artefacts the operator supplies
# --------------------------------------------------------------------------- #
@dataclass
class Artefacts:
    """Everything the review can look at. All fields are optional; missing is 'unknown'.

    ``saml_response`` and ``saml_request`` accept raw XML, base64, or base64+deflate (the
    encoding a real HTTP trace carries), so the operator can paste what their proxy captured.
    """

    saml_response: str = ""
    saml_request: str = ""
    saml_metadata: str = ""
    authorize_url: str = ""            # full /authorize? URL or the redirect Location
    token_response: str = ""           # JSON body of a token exchange
    jwks: str = ""                     # JWKS JSON of the IdP
    client_registration: str = ""      # JSON of the client config
    notes: str = ""

    def is_empty(self) -> bool:
        return not any((self.saml_response, self.saml_request, self.saml_metadata,
                        self.authorize_url, self.token_response, self.jwks,
                        self.client_registration, self.notes))


@dataclass
class FederationReport:
    """Checks grouped by protocol plus the summary the report needs."""

    checks: List[Check] = field(default_factory=list)
    protocol_hints: List[str] = field(default_factory=list)

    def add(self, check: Check) -> Check:
        self.checks.append(check)
        return check

    def by_protocol(self) -> Dict[str, List[Check]]:
        grouped: Dict[str, List[Check]] = {}
        for check in self.checks:
            grouped.setdefault(check.protocol, []).append(check)
        return grouped

    @property
    def failures(self) -> List[Check]:
        return [c for c in self.checks if c.status == "fail"]

    @property
    def unknowns(self) -> List[Check]:
        return [c for c in self.checks if c.status == "unknown"]

    def counts(self) -> Dict[str, int]:
        counts = {status: 0 for status in STATUSES}
        for check in self.checks:
            counts[check.status] = counts.get(check.status, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {"counts": self.counts(),
                "protocols": self.protocol_hints,
                "checks": [c.to_dict() for c in self.checks],
                "summary": summarise(self)}

    def to_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for check in self.failures:
            out.append(Finding(
                title=check.title,
                severity=Severity.parse(check.severity),
                phase=Phase.VULN_ANALYSIS,
                asset=f"{check.protocol.upper()} federation",
                description=(f"{check.requirement} The configuration reviewed does not satisfy it: "
                             f"{check.evidence}" if check.evidence else check.requirement),
                impact=check.impact,
                remediation=check.remediation,
                evidence=check.evidence,
                references=[check.reference] if check.reference else [],
                tool="federation-review",
                confidence="high" if check.status == "fail" else "medium",
                tags=["sso", check.protocol, check.id],
            ))
        return out


# --------------------------------------------------------------------------- #
#  Decoding helpers
# --------------------------------------------------------------------------- #
_XML_HINT = re.compile(r"<\s*(?:\?xml|samlp?:|Response|Assertion|EntityDescriptor)", re.I)


def decode_saml(value: str) -> str:
    """Return SAML XML from whatever encoding the trace used.

    Handles the three forms that appear in practice: plain XML, base64 (what a POST binding
    carries) and base64 of a raw-deflated document (the redirect binding).
    """
    text = (value or "").strip()
    if not text:
        return ""
    if _XML_HINT.search(text):
        return text
    compact = re.sub(r"\s+", "", text)
    try:
        raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=False)
    except Exception:
        return ""
    for candidate in (raw, _inflate(raw)):
        if not candidate:
            continue
        try:
            decoded = candidate.decode("utf-8", "replace")
        except Exception:
            continue
        if _XML_HINT.search(decoded):
            return decoded
    return ""


def _inflate(raw: bytes) -> bytes:
    """Raw-deflate a redirect-binding payload; tolerate gzip/zlib wrappers too."""
    for wbits in (-15, 15, 31):
        try:
            return zlib.decompress(raw, wbits)
        except zlib.error:
            continue
    return b""


def _attr(xml: str, name: str) -> str:
    """Attribute value from XML, namespace-prefix insensitive."""
    pattern = re.compile(rf'{re.escape(name)}\s*=\s*"([^"]*)"', re.I)
    match = pattern.search(xml or "")
    return match.group(1) if match else ""


def _tag_attr(xml: str, tag: str, name: str) -> str:
    """Attribute of the first ``<tag>`` element, self-closing or not.

    SAML elements such as ``SubjectConfirmationData`` are usually written self-closing, so a
    helper that requires a matching end tag would silently miss the value and report a correct
    assertion as broken.
    """
    opening = re.search(rf"<(?:\w+:{tag}|{tag})\b([^>]*)>", xml or "", re.I)
    return _attr(opening.group(1), name) if opening else ""


def _block(xml: str, tag: str) -> str:
    """Inner text of the first ``<tag>`` element (prefix-insensitive)."""
    pattern = re.compile(rf"<(?:\w+:)?{tag}\b[^>]*>(.*?)</(?:\w+:)?{tag}>", re.I | re.S)
    match = pattern.search(xml or "")
    return match.group(1) if match else ""


def _has(xml: str, tag: str) -> bool:
    return re.search(rf"<(?:\w+:)?{tag}\b", xml or "", re.I) is not None


# --------------------------------------------------------------------------- #
#  SAML
# --------------------------------------------------------------------------- #
def review_saml(artefacts: Artefacts, *, allow_unsigned: bool = False) -> List[Check]:
    """Evaluate the SAML assertions and requests supplied.

    The order matters: signature *verification* is not something a static artefact can prove,
    so the review states what the artefact shows (is it signed, is it signed where it counts)
    and leaves key trust to the IdP metadata review.
    """
    checks: List[Check] = []
    response = decode_saml(artefacts.saml_response)
    request = decode_saml(artefacts.saml_request)

    # --- signature placement ------------------------------------------- #
    if response:
        signed_response = _has(_block(response, "Response"), "Signature")
        assertions = re.findall(r"<(?:\w+:)?Assertion\b.*?</(?:\w+:)?Assertion>", response,
                                re.I | re.S)
        unsigned_assertions = [a for a in assertions if not _has(a, "Signature")]
        if assertions and unsigned_assertions and signed_response:
            checks.append(Check(
                id="saml-assertion-unsigned",
                title="SAML response signature does not cover the assertion",
                protocol="saml", severity="critical",
                requirement=("The signature must cover the assertion that is consumed, not only "
                             "the enclosing Response element."),
                reference="SAML 2.0 Core §5.4.2; OWASP SAML Security Cheat Sheet",
                impact=("An attacker who can modify the response in transit can swap the NameID "
                        "or attributes while the signed Response wrapper stays untouched — a full "
                        "authentication bypass for any account in the IdP."),
                remediation=("Require the assertion itself to be signed and validate the "
                             "signature against the configured IdP certificate before reading "
                             "any attribute. Reject unsigned assertions outright."),
                status="fail",
                evidence=(f"The Response is signed, but {len(unsigned_assertions)} of "
                          f"{len(assertions)} Assertion element(s) carry no <ds:Signature>. "
                          f"NameID observed: {_block(response, 'NameID')[:60] or '(none)'}"),
            ))
        elif assertions and not signed_response and all(not _has(a, "Signature") for a in assertions):
            status = "fail" if not allow_unsigned else "pass"
            checks.append(Check(
                id="saml-unsigned-response",
                title="SAML assertion accepted without a signature",
                protocol="saml", severity="critical",
                requirement="Every assertion consumed for authentication must be signed and verified.",
                reference="SAML 2.0 Core §5.4; OWASP ASVS 3.5.1",
                impact=("Anyone who can reach the assertion-consumer endpoint can mint an "
                        "identity by posting their own XML — no IdP involvement required."),
                remediation=("Reject unsigned assertions, validate the signature with the pinned "
                             "IdP certificate, and add a regression test that posts an unsigned "
                             "assertion and expects a rejection."),
                status=status,
                evidence=("Neither the Response nor its Assertion contains a <ds:Signature> "
                          "element."),
            ))
        else:
            checks.append(Check(
                id="saml-signature", title="SAML assertion signature present",
                protocol="saml", severity="critical",
                requirement="Every assertion consumed for authentication must be signed and verified.",
                reference="SAML 2.0 Core §5.4",
                status="pass",
                evidence="The assertion carries a <ds:Signature>; verification still depends on "
                         "the pinned certificate in the consumer's configuration.",
            ))

        # --- audience restriction -------------------------------------- #
        audience = _block(response, "Audience")
        if audience:
            checks.append(Check(
                id="saml-audience", title="Audience restriction declared",
                protocol="saml", severity="high",
                requirement="The consumer must reject assertions whose Audience is not its own SP entity ID.",
                reference="SAML 2.0 Profiles §4.1.4.2",
                status="pass",
                evidence=f"Audience in the assertion: {audience.strip()}. Confirm the SP "
                         f"compares this value and rejects mismatches.",
            ))
        else:
            checks.append(Check(
                id="saml-audience", title="No audience restriction in the assertion",
                protocol="saml", severity="high",
                requirement="The consumer must reject assertions whose Audience is not its own SP entity ID.",
                reference="SAML 2.0 Profiles §4.1.4.2",
                impact="An assertion minted for a weaker SP can be replayed into this one.",
                remediation="Emit and enforce AudienceRestriction, and pin the SP entity ID.",
                status="fail",
                evidence="No <AudienceRestriction>/<Audience> element was present.",
            ))

        # --- recipient / destination binding --------------------------- #
        destination = _tag_attr(response, "Response", "Destination")
        recipient = _tag_attr(response, "SubjectConfirmationData", "Recipient")
        if destination or recipient:
            checks.append(Check(
                id="saml-recipient", title="Assertion is bound to a single recipient",
                protocol="saml", severity="high",
                requirement="Destination and SubjectConfirmationData Recipient must match the consumer's ACS URL.",
                reference="SAML 2.0 Profiles §4.1.4.3",
                status="pass",
                evidence=f"Destination={destination or '(absent)'}; Recipient={recipient or '(absent)'}",
            ))
        else:
            checks.append(Check(
                id="saml-recipient", title="Assertion not bound to a recipient endpoint",
                protocol="saml", severity="medium",
                requirement="Destination and SubjectConfirmationData Recipient must match the consumer's ACS URL.",
                reference="SAML 2.0 Profiles §4.1.4.3",
                impact="An assertion observed by one service can be replayed at another.",
                remediation="Set and validate Destination/Recipient on every assertion.",
                status="fail",
                evidence="Neither Destination nor Recipient was present in the response.",
            ))

        # --- replay protection ----------------------------------------- #
        # NotOnOrAfter legitimately lives on either Conditions or SubjectConfirmationData;
        # checking only the first would report a correctly built assertion as broken.
        not_on_or_after = (_tag_attr(response, "SubjectConfirmationData", "NotOnOrAfter")
                           or _tag_attr(response, "Conditions", "NotOnOrAfter"))
        in_response_to = (_tag_attr(response, "Conditions", "InResponseTo")
                          or _tag_attr(response, "SubjectConfirmationData", "InResponseTo")
                          or _tag_attr(response, "Response", "InResponseTo"))
        one_time = _block(response, "OneTimeUse")
        if not_on_or_after and (in_response_to or one_time):
            checks.append(Check(
                id="saml-replay", title="Assertion carries replay protections",
                protocol="saml", severity="high",
                requirement=("Assertions must expire quickly and be single-use, keyed on "
                             "InResponseTo or OneTimeUse."),
                reference="SAML 2.0 Profiles §4.1.4.5; OWASP ASVS 3.5.4",
                status="pass",
                evidence=f"NotOnOrAfter={not_on_or_after}; InResponseTo={in_response_to or '(absent)'}; "
                         f"OneTimeUse={'yes' if one_time else 'no'}",
            ))
        else:
            checks.append(Check(
                id="saml-replay", title="Assertion replay protection incomplete",
                protocol="saml", severity="high",
                requirement=("Assertions must expire quickly and be single-use, keyed on "
                             "InResponseTo or OneTimeUse."),
                reference="SAML 2.0 Profiles §4.1.4.5; OWASP ASVS 3.5.4",
                impact="A captured assertion can be replayed to open a session as the victim.",
                remediation=("Enforce a short NotOnOrAfter, track consumed assertion IDs for the "
                             "validity window, and correlate InResponseTo with the request the SP "
                             "actually issued."),
                status="fail",
                evidence=(f"NotOnOrAfter={not_on_or_after or '(absent)'}; "
                          f"InResponseTo={in_response_to or '(absent)'}; "
                          f"OneTimeUse={'present' if one_time else 'absent'}"),
            ))

        # --- XML signature hygiene ------------------------------------- #
        transform_hits = re.findall(r"<(?:\w+:)?Transform[^>]*Algorithm=\"([^\"]+)\"", response, re.I)
        weak = [t for t in transform_hits if "enveloped-signature" not in t and "c14n" not in t
                and "exc-c14n" not in t]
        if weak:
            checks.append(Check(
                id="saml-xsw", title="Non-standard XML signature transform could enable wrapping",
                protocol="saml", severity="high",
                requirement="Only enveloped-signature and canonicalisation transforms are needed.",
                reference="CVE-2017-11427 family; OWASP SAML Security Cheat Sheet",
                impact=("Exotic transforms widen the XML Signature Wrapping attack surface, where "
                        "a signed element is moved so a forged one is consumed."),
                remediation="Reject assertions containing transforms outside the expected pair.",
                status="fail",
                evidence="Transforms observed: " + ", ".join(sorted(set(weak))),
            ))

    if request:
        acs = _attr(request, "AssertionConsumerServiceURL")
        destination = _attr(request, "Destination")
        if acs:
            parsed = urlparse(acs)
            checks.append(Check(
                id="saml-acs-registered", title="ACS URL declared in the AuthnRequest",
                protocol="saml", severity="medium",
                requirement="The SP must only accept assertions at a registered ACS URL.",
                reference="SAML 2.0 Profiles §4.1.4",
                status="pass",
                evidence=f"AssertionConsumerServiceURL={acs} (host {parsed.hostname})",
            ))
        if destination:
            checks.append(Check(
                id="saml-idp-destination", title="AuthnRequest targeted at a named IdP",
                protocol="saml", severity="low",
                requirement="Requests should name their IdP so assertions cannot be redirected.",
                reference="SAML 2.0 Core §3.4",
                status="pass", evidence=f"Destination={destination}",
            ))

    if not response and not request:
        checks.append(Check(
            id="saml-artefacts", title="No SAML artefact supplied for review",
            protocol="saml", severity="info",
            requirement="A real AuthnRequest and Response are needed to review SAML handling.",
            status="n/a",
            evidence="Supply --saml-response / --saml-request (raw XML, base64 or redirect-binding).",
        ))
    return checks


# --------------------------------------------------------------------------- #
#  OAuth 2.0 / OIDC
# --------------------------------------------------------------------------- #
def review_oauth(artefacts: Artefacts) -> List[Check]:
    """Evaluate the authorisation request, token response and client registration."""
    checks: List[Check] = []
    url = (artefacts.authorize_url or "").strip()
    params: Dict[str, str] = {}
    if url:
        query = url.split("?", 1)[1] if "?" in url else ""
        params = {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}
        if not params and url.startswith("{"):
            params = {}                      # JSON registration handled separately

    redirect_uri = params.get("redirect_uri", "")
    response_type = params.get("response_type", "")
    code_challenge = params.get("code_challenge", "")
    code_challenge_method = params.get("code_challenge_method", "")
    state = params.get("state", "")
    nonce = params.get("nonce", "")
    scope = params.get("scope", "")

    if url:
        # --- redirect_uri validation ---------------------------------- #
        if redirect_uri:
            parsed = urlparse(redirect_uri)
            risky = []
            if parsed.scheme not in ("https",) and parsed.hostname not in ("localhost", "127.0.0.1"):
                risky.append(f"non-TLS scheme {parsed.scheme}")
            if "*" in redirect_uri or ".." in redirect_uri:
                risky.append("wildcard or traversal in the URI")
            if parsed.username or parsed.password:
                risky.append("userinfo component present (parser-confusion vector)")
            if risky:
                checks.append(Check(
                    id="oauth-redirect-uri", title="Authorisation redirect URI is loosely matched",
                    protocol="oauth", severity="high",
                    requirement="redirect_uri must be compared exactly against a registered value.",
                    reference="RFC 6749 §3.1.2.3; OWASP ASVS 3.7.2",
                    impact=("A loose match lets an attacker receive the authorisation code — and "
                            "with it the user's account — from a domain they control."),
                    remediation=("Compare the full URI string exactly, register every URI per "
                                 "client, and forbid wildcards, fragments and userinfo."),
                    status="fail",
                    evidence=f"redirect_uri={redirect_uri} — " + "; ".join(risky),
                ))
            else:
                checks.append(Check(
                    id="oauth-redirect-uri", title="Redirect URI is fully qualified",
                    protocol="oauth", severity="high",
                    requirement="redirect_uri must be compared exactly against a registered value.",
                    reference="RFC 6749 §3.1.2.3",
                    status="unknown",
                    evidence=(f"redirect_uri={redirect_uri} looks well formed; exact-match "
                              f"enforcement was not observable passively — confirm with an "
                              f"active probe using a modified path and host."),
                ))
        else:
            checks.append(Check(
                id="oauth-redirect-uri", title="Authorisation request omits redirect_uri",
                protocol="oauth", severity="medium",
                requirement="redirect_uri must be present and exact-matched when a client has more than one.",
                reference="RFC 6749 §3.1.2.3",
                impact="Omission pushes the IdP onto a default or prefix match, widening the attack surface.",
                remediation="Require redirect_uri on every authorisation request and register one URI per client.",
                status="fail",
                evidence="No redirect_uri in the authorisation request.",
            ))

        # --- PKCE ------------------------------------------------------ #
        public_client = response_type == "code"
        if code_challenge and code_challenge_method.upper() in ("S256",):
            checks.append(Check(
                id="oauth-pkce", title="PKCE in use with S256",
                protocol="oauth", severity="high",
                requirement="Public clients must send a code_challenge using S256.",
                reference="RFC 7636; OAuth 2.0 Security BCP §2.1",
                status="pass",
                evidence=f"code_challenge present ({len(code_challenge)} chars, method S256).",
            ))
        elif code_challenge:
            checks.append(Check(
                id="oauth-pkce", title="PKCE downgraded to plain method",
                protocol="oauth", severity="medium",
                requirement="PKCE must use S256; plain is not a cryptographic binding.",
                reference="RFC 7636 §4.2; OAuth 2.0 Security BCP",
                impact="An intercepted authorisation code can be redeemed without the verifier digest protection.",
                remediation="Reject code_challenge_method=plain at the authorisation endpoint.",
                status="fail",
                evidence=f"code_challenge_method={code_challenge_method or '(absent)'}",
            ))
        elif public_client:
            checks.append(Check(
                id="oauth-pkce", title="Public client without PKCE",
                protocol="oauth", severity="high",
                requirement="Public clients must send a code_challenge using S256.",
                reference="RFC 7636; OAuth 2.0 Security BCP §2.1",
                impact=("Any application able to intercept the redirect (custom scheme, embedded "
                        "browser, malicious app on the device) can redeem the code."),
                remediation="Make PKCE mandatory for every client that cannot keep a secret.",
                status="fail",
                evidence=f"response_type={response_type} with no code_challenge in the request.",
            ))

        # --- state / nonce --------------------------------------------- #
        if not state:
            checks.append(Check(
                id="oauth-state", title="Authorisation request has no state parameter",
                protocol="oauth", severity="high",
                requirement="Every authorisation request must carry an unguessable state bound to the user's session.",
                reference="RFC 6749 §10.12; OWASP ASVS 3.7.1",
                impact="Login CSRF: an attacker silently logs the victim into the attacker's account and reads what they do next.",
                remediation="Generate per-request state, store it server-side with the session, and reject a mismatch.",
                status="fail", evidence="state parameter absent from the authorisation request.",
            ))
        else:
            checks.append(Check(
                id="oauth-state", title="State parameter present",
                protocol="oauth", severity="high",
                requirement="Every authorisation request must carry an unguessable state bound to the user's session.",
                reference="RFC 6749 §10.12",
                status="unknown",
                evidence=(f"state={state[:12]}… observed in the request; its uniqueness and "
                          f"server-side binding need an active replay check."),
            ))

        if "openid" in scope.split():
            if nonce:
                checks.append(Check(
                    id="oidc-nonce", title="OIDC nonce present",
                    protocol="oidc", severity="high",
                    requirement="OIDC requests must carry a nonce and the ID token must echo it.",
                    reference="OpenID Connect Core §3.1.2.1",
                    status="unknown",
                    evidence=f"nonce={nonce[:12]}… present; the ID token must be checked for the same value.",
                ))
            else:
                checks.append(Check(
                    id="oidc-nonce", title="OIDC request without nonce",
                    protocol="oidc", severity="medium",
                    requirement="OIDC requests must carry a nonce and the ID token must echo it.",
                    reference="OpenID Connect Core §3.1.2.1",
                    impact="ID token replay across sessions is not detectable by the client.",
                    remediation="Send a nonce per request and reject ID tokens that do not echo it.",
                    status="fail", evidence="scope includes openid but no nonce was sent.",
                ))

        if response_type in ("token", "id_token", "id_token token"):
            checks.append(Check(
                id="oauth-implicit", title="Implicit flow in use",
                protocol="oauth", severity="high",
                requirement="Tokens must not be returned in the front channel.",
                reference="OAuth 2.0 Security BCP §2.1.2",
                impact="Access tokens leak through browser history, referrers and extensions.",
                remediation="Move to authorisation code with PKCE and rotate any token issued through the implicit flow.",
                status="fail", evidence=f"response_type={response_type}",
            ))

    # --- token endpoint ------------------------------------------------ #
    token = artefacts.token_response or ""
    if token:
        lowered = token.lower()
        if '"refresh_token"' in lowered and '"expires_in"' not in lowered:
            checks.append(Check(
                id="oauth-refresh-rotation", title="Refresh token issued without a stated lifetime",
                protocol="oauth", severity="medium",
                requirement="Refresh tokens must expire and rotate on use.",
                reference="OAuth 2.0 Security BCP §4.13",
                impact="A stolen refresh token grants long-lived access that never needs the password again.",
                remediation="Rotate refresh tokens on every use, bind them to the client, and enforce an absolute lifetime.",
                status="fail", evidence="token response contains refresh_token but no expires_in.",
            ))
        else:
            checks.append(Check(
                id="oauth-token-shape", title="Token response reviewed",
                protocol="oauth", severity="info",
                requirement="Token responses should scope tokens minimally and state lifetimes.",
                reference="RFC 6749 §5.1",
                status="unknown",
                evidence="Token response parsed; per-token scope and rotation verified only if expires_in and scope are present.",
            ))

    if not url and not token:
        checks.append(Check(
            id="oauth-artefacts", title="No OAuth artefact supplied for review",
            protocol="oauth", severity="info",
            requirement="An authorisation request and token response are needed to review the flow.",
            status="n/a",
            evidence="Supply --authorize-url and/or --token-response.",
        ))
    return checks


# --------------------------------------------------------------------------- #
#  SSO edge
# --------------------------------------------------------------------------- #
_DOMAIN_RE = re.compile(r"\b([a-z0-9][a-z0-9-]{1,62}(?:\.[a-z0-9-]{2,62})+)\b", re.I)


def review_sso_edge(artefacts: Artefacts) -> List[Check]:
    """Domain-level observations that decide whether an SSO takeover is possible at all.

    Two questions decide most real incidents: can an outsider prove control of a domain the
    tenant trusts, and can they register a client the IdP will trust? Both are answerable from
    metadata and configuration, without touching the IdP.
    """
    checks: List[Check] = []
    metadata = artefacts.saml_metadata or ""
    registration = artefacts.client_registration or ""

    if metadata:
        entity = _attr(metadata, "entityID") or "the IdP entity ID"
        x509 = re.findall(r"<(?:\w+:)?X509Certificate>\s*([A-Za-z0-9+/=\s]{40,})", metadata, re.I)
        if x509:
            checks.append(Check(
                id="sso-cert-pinning", title="IdP signing certificate exposed in metadata",
                protocol="sso", severity="info",
                requirement="The SP must pin the IdP certificate and reject unknown signers.",
                reference="SAML 2.0 Metadata §2.4.1",
                status="unknown",
                evidence=(f"{len(x509)} certificate(s) published for {entity}. Certificate "
                          f"roll-over is the operative risk: confirm the SP pins a specific key "
                          f"and treats an unknown signer as fatal."),
            ))
        if _attr(metadata, "WantAssertionsSigned").lower() not in ("true", "1"):
            checks.append(Check(
                id="sso-want-signed", title="IdP metadata does not require signed assertions",
                protocol="sso", severity="high",
                requirement="WantAssertionsSigned must be true on the SP side.",
                reference="SAML 2.0 Metadata §2.4.4",
                impact="Unsigned assertions may be accepted, removing any cryptographic proof of identity.",
                remediation="Set WantAssertionsSigned=true and enforce it in the consumer, not only in metadata.",
                status="fail",
                evidence="WantAssertionsSigned was absent or false in the supplied metadata.",
            ))

    if registration:
        lowered = registration.lower()
        if '"client_secret"' in lowered:
            checks.append(Check(
                id="sso-secret-in-artefact", title="Client secret present in a supplied configuration",
                protocol="sso", severity="high",
                requirement="Secrets must never be stored in a document that is shared or versioned.",
                reference="OWASP ASVS 2.10.3",
                impact="Anyone who received this artefact can act as the application.",
                remediation="Rotate the secret immediately, load it from a secret manager, and remove it from the artefact.",
                status="fail",
                evidence="The client registration JSON contains a client_secret value.",
            ))
        if '"pkce_required": false' in lowered or '"pkce"' in lowered and "false" in lowered:
            checks.append(Check(
                id="sso-pkce-disabled", title="PKCE not required for the registered client",
                protocol="oidc", severity="high",
                requirement="PKCE must be mandatory for public and first-party clients.",
                reference="OAuth 2.0 Security BCP §2.1.1",
                impact="Authorisation codes can be redeemed by anyone who intercepts the redirect.",
                remediation="Enable PKCE requirement on the client registration and reject code exchanges without a verifier.",
                status="fail", evidence="The client registration disables PKCE.",
            ))
        if "urn:ietf:params:oauth:grant-type:device_code" in lowered:
            checks.append(Check(
                id="sso-device-grant", title="Device authorisation grant enabled",
                protocol="oauth", severity="medium",
                requirement="Device grants must be limited to clients that need them.",
                reference="RFC 8628 §5.4",
                impact="Phishing-resistant flow becomes phishable: the victim approves a code issued to the attacker.",
                remediation="Disable the grant for web clients and require user-code confirmation with device context.",
                status="fail", evidence="Device grant is listed in the client's allowed grants.",
            ))

    domains = sorted({d.lower() for d in _DOMAIN_RE.findall(metadata)})
    if domains:
        checks.append(Check(
            id="sso-domain-proof", title="Trusted domains enumerated for takeover review",
            protocol="sso", severity="high",
            requirement=("Every domain an IdP trusts for signup or JIT provisioning must be proven "
                         "against dangling DNS and unclaimed providers."),
            reference="OWASP SAML Security Cheat Sheet — domain ownership",
            status="unknown",
            evidence=("Domains referenced by the provided metadata: " + ", ".join(domains[:12])
                      + ". Verify MX/NS delegation and that no trusted domain resolves to a "
                        "claimable cloud resource; that check needs DNS lookups, so it is left "
                        "explicit rather than assumed."),
        ))

    if not metadata and not registration:
        checks.append(Check(
            id="sso-artefacts", title="No SSO edge artefact supplied",
            protocol="sso", severity="info",
            requirement="IdP metadata and the client registration are needed for the edge review.",
            status="n/a", evidence="Supply --saml-metadata and/or --client-registration.",
        ))
    return checks


# --------------------------------------------------------------------------- #
#  Orchestration
# --------------------------------------------------------------------------- #
PROTOCOL_LABELS = {"saml": "SAML 2.0", "oauth": "OAuth 2.0", "oidc": "OpenID Connect",
                   "sso": "SSO edge"}


def review(artefacts: Artefacts, *, allow_unsigned: bool = False) -> FederationReport:
    """Run every applicable family of checks and summarise the result."""
    report = FederationReport()
    if preflight(artefacts):
        # Nothing parseable: report the absence honestly rather than reviewing an empty string.
        report.add(Check(
            id="federation-input", title="Supplied artefacts could not be parsed",
            protocol="sso", severity="info",
            requirement="A review needs at least one well-formed artefact.",
            status="n/a",
            evidence="; ".join(preflight(artefacts))))
        return report
    if not artefacts.is_empty():
        for check in review_saml(artefacts, allow_unsigned=allow_unsigned):
            report.add(check)
        for check in review_oauth(artefacts):
            report.add(check)
        for check in review_sso_edge(artefacts):
            report.add(check)
    present: List[str] = []
    if artefacts.saml_response or artefacts.saml_request:
        present.append("saml")
    if artefacts.authorize_url or artefacts.token_response:
        present.append("oauth")
    if artefacts.jwks or "openid" in (artefacts.authorize_url or ""):
        present.append("oidc")
    if artefacts.saml_metadata or artefacts.client_registration:
        present.append("sso")
    report.protocol_hints = [PROTOCOL_LABELS[p] for p in dict.fromkeys(present)]
    return report


def summarise(report: FederationReport) -> str:
    """A single human paragraph — the sentence that goes in the executive summary."""
    counts = report.counts()
    fails = report.failures
    if not report.checks:
        return "No federation artefacts were supplied, so SAML/OAuth configuration was not reviewed."
    if not fails:
        return (f"{counts['pass']} federation controls were confirmed and {counts['unknown']} "
                f"need an active check to settle. No configuration defect was proven from the "
                f"artefacts reviewed.")
    worst = max(fails, key=lambda c: Severity.parse(c.severity).rank)
    protocols = ", ".join(sorted({c.protocol.upper() for c in fails}))
    return (f"{len(fails)} federation defect(s) were proven in {protocols}; the most serious is "
            f"“{worst.title}” ({worst.severity}). {counts['unknown']} further controls could not "
            f"be settled from the artefacts alone and are listed for active verification.")


def merge_into(campaign, report: FederationReport) -> int:
    """Attach findings and the full review to a campaign for the report section."""
    added = 0
    for finding in report.to_findings():
        campaign.add_finding(finding)
        added += 1
    campaign.metadata["federation"] = report.to_dict()
    return added


def preflight(artefacts: Artefacts) -> List[str]:
    """Reject inputs that cannot support a review, before any verdict is drawn.

    The failure this prevents is embarrassing rather than dangerous: a pasted blob that is not a
    URL produces a confident "no state parameter" finding. A review that cannot parse its input
    must say so instead of reviewing nothing and reporting defects.
    """
    from urllib.parse import urlparse

    problems: List[str] = []
    if artefacts.authorize_url:
        parsed = urlparse(artefacts.authorize_url.strip())
        if not parsed.scheme or " " in artefacts.authorize_url.strip():
            problems.append("--authorize-url is not a URL (expected https://idp.example/authorize?…)")
    if artefacts.saml_response and not decode_saml(artefacts.saml_response):
        problems.append("--saml-response does not decode to SAML XML (plain, base64 or deflate)")
    if artefacts.saml_request and not decode_saml(artefacts.saml_request):
        problems.append("--saml-request does not decode to SAML XML")
    if artefacts.token_response and not artefacts.token_response.lstrip().startswith("{"):
        problems.append("--token-response is not JSON")
    return problems


def load_artefacts(sources: Dict[str, str]) -> Artefacts:
    """Build artefacts from path-or-literal values supplied on the command line."""
    from pathlib import Path

    def read(value: Optional[str]) -> str:
        if not value:
            return ""
        candidate = Path(value)
        try:
            if candidate.exists() and candidate.is_file():
                return candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        return value

    return Artefacts(
        saml_response=read(sources.get("saml_response")),
        saml_request=read(sources.get("saml_request")),
        saml_metadata=read(sources.get("saml_metadata")),
        authorize_url=read(sources.get("authorize_url")).strip(),
        token_response=read(sources.get("token_response")),
        jwks=read(sources.get("jwks")),
        client_registration=read(sources.get("client_registration")),
        notes=read(sources.get("notes")),
    )


def for_report(payload: Dict[str, object]) -> Dict[str, object]:
    """Shape a saved review for the HTML template (status pill class per row)."""
    checks = []
    for check in payload.get("checks") or []:                          # type: ignore[union-attr]
        status = str(check.get("status") or "unknown")
        checks.append({**check, "status": status,
                       "pill": f"pill-{status.replace('n/a', 'na')}",
                       "label": {"fail": "fails", "pass": "pass", "unknown": "verify",
                                 "n/a": "n/a"}.get(status, status)})
    grouped: Dict[str, List[Dict[str, object]]] = {}
    for check in checks:
        grouped.setdefault(PROTOCOL_LABELS.get(str(check.get("protocol")),
                                               str(check.get("protocol"))), []).append(check)
    return {"groups": [{"protocol": name, "checks": items} for name, items in grouped.items()],
            "counts": payload.get("counts") or {}, "checks": checks,
            "summary": payload.get("summary") or ""}


def report_summary(payload: Dict[str, object]) -> str:
    """Narrative lede for the federation section."""
    checks = payload.get("checks") or []
    if not checks:
        return ""
    counts = {"fail": 0, "pass": 0, "unknown": 0, "n/a": 0}
    for check in checks:                                              # type: ignore[union-attr]
        counts[str(check.get("status"))] = counts.get(str(check.get("status")), 0) + 1
    protocols = sorted({PROTOCOL_LABELS.get(str(c.get("protocol")), str(c.get("protocol")))
                        for c in checks if c.get("status") == "fail"})  # type: ignore[union-attr]
    if not counts.get("fail"):
        return (f"{counts.get('pass', 0)} federation control(s) were confirmed against the "
                f"artefacts supplied and {counts.get('unknown', 0)} would need an active probe to "
                f"settle. Nothing observed disproves the configuration.")
    return (f"The federation configuration was reviewed against {len(checks)} protocol "
            f"requirements across SAML, OAuth and OIDC handling. {counts['fail']} requirement(s) "
            f"are not met in {' and '.join(protocols) or 'the supplied artefacts'}; "
            f"{counts.get('unknown', 0)} need an active check and are marked as such rather than "
            f"assumed. Each finding names the norm it violates so the fix is unambiguous.")
