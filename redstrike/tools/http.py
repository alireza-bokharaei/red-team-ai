"""HTTP client with Tor routing, rotation, retry and rate limiting.

All web-facing modules use this instead of `requests` directly so that traffic
can never accidentally bypass the configured proxy.
"""
from __future__ import annotations

import random
import time
from typing import Any, Dict, List, Optional

import requests

from ..config import Config
from ..errors import TorError

try:  # urllib3 v1/v2 compatibility
    import urllib3

    urllib3.disable_warnings()  # noqa: S101
except Exception:  # pragma: no cover
    pass


DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "smtp": 25, "ssh": 22}


class HTTPClient:
    def __init__(self, config: Config, rotator=None, workspace=None) -> None:
        self.config = config
        self.rotator = rotator
        self.workspace = workspace
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": config.runtime.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Connection": "close",
            }
        )
        if config.tor.enabled:
            self.session.proxies.update(config.proxy_dict() or {})
        self._requests_since_rotation = 0
        self.history: List[Dict[str, Any]] = []
        self.dry_run = config.runtime.dry_run
        # Adaptive pacing: a host that answers 429/503 slows *that host* down, not the run.
        # Populated by attach_pacing() when the caller has a queue-level RateLimiter, so
        # batch runs share one view of which hosts are currently angry.
        self.limiter = None
        self._strikes: Dict[str, int] = {}
        self._host_backoff: Dict[str, float] = {}
        self.status_counts: Dict[int, int] = {}

    # ------------------------------------------------------------------ #
    def attach_pacing(self, limiter) -> None:
        """Share a queue RateLimiter so pacing survives sweeps across many targets."""
        self.limiter = limiter

    def _host_of(self, url: str) -> str:
        from ..utils import bare_host

        return bare_host(url)

    def _respect_backoff(self, host: str) -> None:
        """Honour a server's Retry-After before spending another request on that host."""
        delay = self._host_backoff.get(host, 0.0) - time.time()
        if delay > 0:
            time.sleep(min(delay, 60.0))
        if self.limiter is not None:
            self.limiter.acquire(host, max_wait=30.0)

    def _note_status(self, url: str, status: int) -> None:
        """Learn from 429/503: back off exponentially, and remember it between runs."""
        self.status_counts[status] = self.status_counts.get(status, 0) + 1
        if status not in (429, 503, 420):
            return
        host = self._host_of(url)
        strikes = self._strikes.get(host, 0) + 1
        self._strikes[host] = strikes
        delay = min(300.0, 5.0 * (2 ** (strikes - 1)))
        self._host_backoff[host] = time.time() + delay
        if self.limiter is not None:
            self.limiter.penalise(host, delay)
        if self.workspace is not None:
            self.workspace.audit("http_rate_limited", host=host, status=status,
                                 backoff_seconds=round(delay, 1))

    # ------------------------------------------------------------------ #
    def _maybe_rotate(self) -> None:
        if not (self.config.tor.enabled and self.rotator):
            return
        interval = max(1, self.config.tor.rotate_every)
        self._requests_since_rotation += 1
        if self._requests_since_rotation >= interval:
            self._requests_since_rotation = 0
            try:
                self.rotator.rotate(confirm=False)
            except TorError:
                pass

    def _rate_limit(self) -> None:
        delay = self.config.runtime.rate_limit
        if delay > 0:
            time.sleep(delay + random.uniform(0, delay * 0.4))

    # ------------------------------------------------------------------ #
    def request(
        self,
        method: str,
        url: str,
        *,
        retries: int = 2,
        timeout: Optional[int] = None,
        allow_redirects: bool = True,
        **kwargs: Any,
    ) -> Optional[requests.Response]:
        if self.dry_run:
            # A dry run must not touch the network at all.
            self.history.append({"method": method, "url": url, "status": 0,
                                 "length": 0, "at": time.time(), "dry_run": True})
            if self.workspace is not None:
                self.workspace.audit("http_planned", method=method, url=url)
            return None

        self._maybe_rotate()
        self._respect_backoff(self._host_of(url))
        self._rate_limit()
        timeout = timeout or min(self.config.runtime.timeout, 30)
        last_error: Optional[Exception] = None

        for attempt in range(retries + 1):
            try:
                response = self.session.request(
                    method,
                    url,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    verify=False,
                    **kwargs,
                )
                self.history.append(
                    {
                        "method": method,
                        "url": url,
                        "status": response.status_code,
                        "length": len(response.content or b""),
                        "at": time.time(),
                    }
                )
                self._note_status(url, response.status_code)
                if response.status_code in (429, 503) and attempt < retries:
                    retry_after = response.headers.get("Retry-After", "")
                    wait = None
                    if retry_after.isdigit():
                        wait = min(float(retry_after), 120.0)
                    time.sleep(wait if wait is not None else min(30.0, 2.0 * (attempt + 1)))
                    continue
                if response.status_code not in (429, 503):
                    # A clean response forgives one strike, so recovery is possible.
                    self._strikes.pop(self._host_of(url), None)
                    if self.limiter is not None:
                        self.limiter.reward(self._host_of(url))
                return response
            except requests.RequestException as exc:
                last_error = exc
                if attempt < retries:
                    time.sleep(1.5 * (attempt + 1))
        if self.workspace is not None:
            self.workspace.audit("http_error", url=url, error=str(last_error))
        return None

    # ------------------------------------------------------------------ #
    def get(self, url: str, **kwargs: Any) -> Optional[requests.Response]:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Optional[requests.Response]:
        kwargs.setdefault("allow_redirects", True)
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Optional[requests.Response]:
        return self.request("POST", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Optional[requests.Response]:
        return self.request("OPTIONS", url, **kwargs)

    # ------------------------------------------------------------------ #
    def normalize_url(self, target: str, port: Optional[int] = None, scheme: str = "") -> str:
        if target.startswith(("http://", "https://")):
            return target.rstrip("/")
        guessed = scheme or ("https" if port in (443, 8443) else "http")
        netloc = target
        if port and port not in (80, 443):
            netloc = f"{target}:{port}"
        return f"{guessed}://{netloc}"

    def probe(self, target: str) -> Optional[Dict[str, Any]]:
        """Find the live scheme for a host, following http->https redirects."""
        candidates = [target] if target.startswith("http") else [f"http://{target}", f"https://{target}"]
        for candidate in candidates:
            response = self.get(candidate, retries=1, timeout=10)
            if response is None:
                continue
            final = response.url
            return {
                "url": final.rstrip("/") or candidate,
                "status": response.status_code,
                "server": response.headers.get("Server", ""),
                "powered_by": response.headers.get("X-Powered-By", ""),
                "redirected": final != candidate,
                "headers": dict(response.headers),
            }
        return None

    def fingerprint(self, url: str) -> Dict[str, Any]:
        response = self.get(url, retries=1, timeout=15)
        if response is None:
            return {}
        body = (response.text or "")[:400_000]
        headers = {k.lower(): v for k, v in response.headers.items()}
        tech: List[str] = []

        signatures = {
            "wordpress": ["wp-content", "wp-includes", "wp-json"],
            "drupal": ["drupal-settings-json", "sites/default/files"],
            "joomla": ["/media/system/js/", "option=com_"],
            "react": ["__react", "data-reactroot"],
            "next.js": ["__NEXT_DATA__", "_next/static"],
            "angular": ["ng-version", "ng-app"],
            "vue": ["vue.js", "__vue__"],
            "jquery": ["jquery.min.js", "jquery-"],
            "bootstrap": ["bootstrap.min.css", "bootstrap.css"],
            "laravel": ["laravel_session", "XSRF-TOKEN"],
            "django": ["csrfmiddlewaretoken", "__admin__"],
            "rails": ["csrf-token", "action_dispatch"],
            "php": ["PHPSESSID", ".php"],
            "asp.net": ["__VIEWSTATE", "ASP.NET"],
            "cloudflare": ["cf-ray", "__cf_bm"],
            "akamai": ["akamai", "ak-bmsc"],
            "nginx": ["nginx"],
            "apache": ["apache"],
            "iis": ["microsoft-iis"],
            "graphql": ["graphql", "__schema"],
            "swagger": ["swagger-ui", "openapi.json"],
        }
        haystack = body.lower() + " " + " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
        for name, needles in signatures.items():
            if any(n.lower() in haystack for n in needles):
                tech.append(name)

        cookies = {c.name: c.secure for c in response.cookies}
        return {
            "url": response.url,
            "status": response.status_code,
            "server": headers.get("server", ""),
            "x_powered_by": headers.get("x-powered-by", ""),
            "technologies": sorted(set(tech)),
            "security_headers": {
                "strict-transport-security": headers.get("strict-transport-security", ""),
                "content-security-policy": headers.get("content-security-policy", ""),
                "x-frame-options": headers.get("x-frame-options", ""),
                "x-content-type-options": headers.get("x-content-type-options", ""),
                "referrer-policy": headers.get("referrer-policy", ""),
                "permissions-policy": headers.get("permissions-policy", ""),
            },
            "cookies": cookies,
            "title": _extract_title(body),
            "length": len(response.content or b""),
        }

    def fetch_text(self, url: str, limit: int = 500_000) -> str:
        response = self.get(url, retries=1)
        return (response.text or "")[:limit] if response is not None else ""


def _extract_title(html: str) -> str:
    import re

    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:160] if match else ""


def check_tor(config: Config, timeout: int = 20) -> Dict[str, Any]:
    """Verify that the configured proxy is really Tor."""
    proxies = config.proxy_dict() or {}
    try:
        response = requests.get(config.tor.check_url, proxies=proxies or None, timeout=timeout)
        payload = response.json()
        return {"ok": True, "ip": payload.get("IP", ""), "is_tor": bool(payload.get("IsTor"))}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "is_tor": False}


def check_clearnet_ip(timeout: int = 12) -> str:
    try:
        response = requests.get("https://api.ipify.org", timeout=timeout)
        return response.text.strip()
    except Exception:
        return "unknown"
