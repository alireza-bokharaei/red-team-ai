"""Small shared helpers (no third-party imports)."""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Dict, Iterable, List
from urllib.parse import urlparse


def unique(items: Iterable[Any]) -> List[Any]:
    seen = set()
    out = []
    for item in items:
        key = item if isinstance(item, (int, float, tuple)) else str(item)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except ValueError:
        return False


def is_subdomain_of(name: str, domain: str) -> bool:
    name = name.strip().lower().lstrip("*.").strip(".")
    domain = domain.strip().lower()
    return name == domain or name.endswith("." + domain)


def bare_host(value: str) -> str:
    if value.startswith(("http://", "https://")):
        return urlparse(value).hostname or value
    return value.split("/")[0].split(":")[0]


def domains_from_text(text: str) -> List[str]:
    return unique(re.findall(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
                             text.lower()))


def urls_from_text(text: str) -> List[str]:
    return unique(re.findall(r"https?://[^\s'\"<>()]+", text))


def ports_from_nmap(xml_text: str) -> List[Dict[str, Any]]:
    """Parse nmap XML without lxml — tolerant of partial output."""
    import xml.etree.ElementTree as ET

    results: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return results
    for host in root.findall("host"):
        address_el = host.find("address")
        address = address_el.get("addr") if address_el is not None else ""
        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            results.append(
                {
                    "host": address,
                    "port": int(port.get("portid", 0)),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state_el.get("state") if state_el is not None else "unknown",
                    "service": service_el.get("name", "") if service_el is not None else "",
                    "product": service_el.get("product", "") if service_el is not None else "",
                    "version": service_el.get("version", "") if service_el is not None else "",
                    "extrainfo": service_el.get("extrainfo", "") if service_el is not None else "",
                }
            )
        os_el = host.find("./os/osmatch")
        if os_el is not None:
            for item in results:
                if item["host"] == address:
                    item["os"] = os_el.get("name", "")
    return results


def greppable(text: str, pattern: str) -> List[str]:
    return unique(re.findall(pattern, text, re.IGNORECASE | re.MULTILINE))


def elide(text: str, limit: int = 800) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + f"\n... [{len(text) - limit} chars elided]"


def human_duration(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


def slugify(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")
    return value[:60] or "engagement"


def resolve_all(domain: str) -> List[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
    except socket.gaierror:
        return []


def version_tuple(value: str) -> tuple:
    """'4.17.21' -> (4, 17, 21). Non-numeric parts become 0 so comparison never raises."""
    parts = []
    for chunk in str(value or "").replace("-", ".").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def version_less_than(left: str, right: str) -> bool:
    """True when *left* is an older version than *right*. Never raises."""
    left_tuple, right_tuple = version_tuple(left), version_tuple(right)
    width = max(len(left_tuple), len(right_tuple))
    left_tuple += (0,) * (width - len(left_tuple))
    right_tuple += (0,) * (width - len(right_tuple))
    return left_tuple < right_tuple
