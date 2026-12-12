"""Scope enforcement + authorization gates.

Every phase that touches the network calls :class:`ScopeGuard`. Nothing leaves
the framework without passing through here, which is what keeps an accidental
`/24` from turning into a 65k-host scan.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

from .config import ScopeConfig
from .errors import ScopeViolation, AuthorizationError
from .models import Target


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*\.?$")


def _normalise_domain(value: str) -> str:
    value = value.strip().lower()
    if value.startswith(("http://", "https://")):
        from urllib.parse import urlparse

        value = urlparse(value).hostname or ""
    return value.strip(".").strip()


def _looks_like_yaml(text: str) -> bool:
    return any(re.match(r"^\s*(scope|domains|ip_ranges|excluded|authorization_ref)\s*:", line)
               for line in text.splitlines())


def _scope_from_yaml(text: str, base: ScopeConfig) -> ScopeConfig:
    """Merge a `scope:` block (either nested under a key or at the top level)."""
    try:
        import yaml

        data = yaml.safe_load(text) or {}
    except Exception:                                    # noqa: BLE001 - fall back to plain text
        return base
    block = data.get("scope", data) if isinstance(data, dict) else {}
    if not isinstance(block, dict):
        return base
    for value in block.get("domains") or []:
        base.domains.append(_normalise_domain(str(value)))
    for value in block.get("ip_ranges") or block.get("cidrs") or []:
        base.ip_ranges.append(str(value))
    for value in block.get("excluded") or []:
        base.excluded.append(_normalise_domain(str(value)))
    if block.get("authorization_ref") and not base.authorization_ref:
        base.authorization_ref = str(block["authorization_ref"])
    if "allow_external" in block:
        base.allow_external = bool(block["allow_external"])
    return base


def _as_network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


@dataclass
class ScopeGuard:
    scope: ScopeConfig
    authorized: bool = False
    authorization_ref: str = ""
    violations: List[str] = field(default_factory=list)

    # ------------------------------------------------------------------ #
    @classmethod
    def from_file(cls, path: Path, scope: Optional[ScopeConfig] = None) -> "ScopeGuard":
        """Load a scope from a text file: one domain / CIDR per line, `!` excludes.

        A YAML file using the same keys as `config.yaml` (`scope: domains: …`) is accepted too,
        because that is the file most operators already have to hand. Reading it line-by-line as
        a plain list would add "scope:" and "- 10.0.0.0/24" as *domains* and then silently deny
        every real host — a scope guard that denies the engagement is not dangerous, but an
        operator who works around it is.
        """
        text = Path(path).read_text(encoding="utf-8")
        base = scope or ScopeConfig()
        if _looks_like_yaml(text):
            base = _scope_from_yaml(text, base)
            return cls(scope=base)
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("!"):
                base.excluded.append(_normalise_domain(line[1:]))
            elif "/" in line and _as_network(line):
                base.ip_ranges.append(line)
            else:
                base.domains.append(_normalise_domain(line))
        return cls(scope=base)

    # ------------------------------------------------------------------ #
    def require_authorization(self, ref: str, acknowledge: bool) -> None:
        """Hard gate. Active testing is impossible without explicit intent."""
        if not acknowledge:
            raise AuthorizationError(
                "Active operations require --i-have-authorization. "
                "Only test systems you own or hold written permission to test."
            )
        if not ref or len(ref.strip()) < 4:
            raise AuthorizationError(
                "Provide a written-authorization reference (contract/ticket id) "
                "via --authorization-ref. It is printed on the report cover."
            )
        self.authorized = True
        self.authorization_ref = ref.strip()

    # ------------------------------------------------------------------ #
    def classify(self, value: str) -> str:
        value = value.strip()
        if value.startswith(("http://", "https://")):
            return "url"
        if "/" in value and _as_network(value):
            return "cidr"
        try:
            ipaddress.ip_address(value)
            return "ip"
        except ValueError:
            pass
        return "domain"

    def is_private(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return address.is_private or address.is_loopback or address.is_link_local

    def check(self, value: str, *, strict: bool = True) -> bool:
        """Return True when `value` is in scope. Raises ScopeViolation if strict."""
        host = Target(value).host
        result = self._contains(host)
        if result:
            return True
        message = f"'{value}' is outside the declared scope"
        self.violations.append(message)
        if strict:
            raise ScopeViolation(
                message + " — add it to scope (--scope-file / config.yaml) before testing."
            )
        return False

    def _contains(self, host: str) -> bool:
        # explicit exclusions always win
        for ex in self.scope.excluded:
            ex_n = _normalise_domain(ex)
            if host == ex_n or host.endswith("." + ex_n):
                return False

        if not self.scope.domains and not self.scope.ip_ranges:
            return True  # un-restricted engagement profile

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None

        if address is not None:
            for cidr in self.scope.ip_ranges:
                network = _as_network(cidr)
                if network and address in network:
                    return True
            for domain in self.scope.domains:
                d = _normalise_domain(domain)
                if d and (host == d):
                    return True
            return False

        for domain in self.scope.domains:
            d = _normalise_domain(domain)
            if not d:
                continue
            if host == d or host.endswith("." + d):
                return True
            # A fully-qualified name may carry the root label ("example.test."); the trailing dot
            # is the same host, so it must not be treated as a scope escape.
            if host.rstrip(".") == d:
                return True
        return False

    def filter_hosts(self, hosts: Iterable[str]) -> List[str]:
        allowed: List[str] = []
        for host in hosts:
            if self._contains(_normalise_domain(host)):
                allowed.append(host)
            if len(allowed) >= self.scope.max_hosts:
                break
        return allowed

    def summary(self) -> str:
        bits = []
        if self.scope.domains:
            bits.append("domains: " + ", ".join(self.scope.domains[:8]))
        if self.scope.ip_ranges:
            bits.append("cidrs: " + ", ".join(self.scope.ip_ranges[:8]))
        if self.scope.excluded:
            bits.append("excluded: " + ", ".join(self.scope.excluded[:8]))
        return " | ".join(bits) or "unrestricted (single-target engagement)"
