"""Phase 01 — Reconnaissance: passive footprinting, DNS, OSINT, subdomains."""
from __future__ import annotations

import re
import socket
from typing import Dict, List

from ..core import PhaseAgent
from ..models import Phase, Port
from ..intel.cvss import score_for
from ..utils import is_ip, is_subdomain_of, unique


class ReconAgent(PhaseAgent):
    phase = Phase.RECON
    key = "01"
    title = "Reconnaissance"
    subtitle = "Passive footprinting, DNS intelligence, certificate transparency"
    active = False

    ip_target: bool = False

    # ------------------------------------------------------------------ #
    def execute(self) -> None:
        target = self.ctx.target_host
        self.ip_target = is_ip(target)
        domain = self.ctx.domain or target
        self.ctx.domain = domain

        self._resolve(domain)
        if not self.ip_target:
            self._dns_records(domain)
        self._reverse_lookup()
        if not self.ip_target:
            self._certificate_transparency(domain)
        if not self.ip_target:
            self._subdomains(domain)
            self._whois(domain)
            self._harvester(domain)
        self._http_fingerprint()
        if not self.ip_target:
            self._wayback(domain)
            self._breach_exposure(domain)

    # ------------------------------------------------------------------ #
    def _resolve(self, domain: str) -> None:
        if is_ip(domain):
            self.ctx.campaign.target.resolved = [domain]
            self.ctx.campaign.host(domain)
            self.console.info(f"target is an IP address: {domain}")
            return
        try:
            infos = socket.getaddrinfo(domain, None)
            addresses = sorted({i[4][0] for i in infos})
        except socket.gaierror as exc:
            self.console.fail(f"DNS resolution failed for {domain}: {exc}")
            return
        self.ctx.campaign.target.resolved = addresses
        self.console.ok(f"{domain} resolves to {', '.join(addresses)}")
        for address in addresses:
            host = self.ctx.campaign.host(address)
            host.hostname = domain
            host.notes.append(f"resolved from {domain}")

    # ------------------------------------------------------------------ #
    def _dns_records(self, domain: str) -> None:
        records: Dict[str, List[str]] = {}
        if self.has_tool("dig") and not self.ctx.dry_run:
            for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "SRV"):
                invocation = self.run_tool(
                    ["dig", "+short", rtype, domain],
                    f"Query {rtype} records for {domain}",
                    timeout=30,
                    through_tor=False,
                )
                values = [line.strip() for line in invocation.stdout.splitlines() if line.strip()]
                if values:
                    records[rtype] = values
        else:
            records = self._dns_python(domain)

        if records:
            self.ctx.workspace.write_json(self.phase.value, "dns.json", records)
            self.console.ok(f"DNS: {', '.join(f'{k}({len(v)})' for k, v in records.items())}")

        # interesting TXT records often leak third-party SaaS / SPF posture
        txt = " ".join(records.get("TXT", []))
        if "v=spf1" in txt.lower():
            if "-all" not in txt.lower() and "~all" not in txt.lower():
                vector, score, severity = score_for("missing_headers")
                self.finding(
                    title="SPF record lacks a strong qualifier",
                    severity=severity,
                    phase=self.phase,
                    description=f"SPF policy does not end with -all: {txt[:300]}",
                    impact="Possibility of email spoofing of the target domain.",
                    remediation="Publish a strict SPF policy and pair it with DMARC/DKIM.",
                    cvss_vector=vector, cvss_score=score, tool="dig", confidence="high",
                    tags=["email", "dns"],
                )
        if "v=dmarc1" not in txt.lower() and not any("dmarc" in t.lower() for t in records.get("TXT", [])):
            self.finding(
                title="No DMARC record published",
                severity="low",
                phase=self.phase,
                description="No _dmarc TXT record was found for the domain.",
                impact="Weak protection against direct-domain spoofing and phishing.",
                remediation="Publish `v=DMARC1; p=reject; rua=mailto:...` after monitoring.",
                tool="dig", confidence="medium", tags=["email", "dns"],
            )
        if records.get("MX"):
            self.ctx.artifacts["mx"] = records["MX"]

    def _dns_python(self, domain: str) -> Dict[str, List[str]]:
        """Fallback resolver when dig/host are unavailable."""
        import urllib.parse

        records: Dict[str, List[str]] = {}
        query = self.ctx.http.get(
            f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type=ANY", timeout=15
        )
        if query is not None and query.status_code == 200:
            try:
                payload = query.json()
            except ValueError:
                payload = {}
            for answer in payload.get("Answer", []):
                rtype = {1: "A", 5: "CNAME", 15: "MX", 16: "TXT", 2: "NS", 28: "AAAA"}.get(
                    answer.get("type")
                )
                if rtype:
                    records.setdefault(rtype, []).append(answer.get("data", ""))
        return records

    # ------------------------------------------------------------------ #
    def _reverse_lookup(self) -> None:
        addresses = self.ctx.campaign.target.resolved
        if not addresses:
            return
        findings = []
        for address in addresses[:5]:
            try:
                name, aliases, _ = socket.gethostbyaddr(address)
                findings.append(f"{address} → {name}")
            except OSError:
                continue
        if findings:
            self.console.ok("PTR: " + "; ".join(findings))
            self.ctx.artifacts["ptr"] = findings

    # ------------------------------------------------------------------ #
    def _certificate_transparency(self, domain: str) -> None:
        """crt.sh → every hostname ever put in a certificate. Free gold."""
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response = self.ctx.http.get(url, timeout=60)
        if response is None or response.status_code != 200:
            self.console.skip("certificate transparency lookup unavailable")
            return
        try:
            entries = response.json()
        except ValueError:
            self.console.skip("crt.sh returned non-JSON (rate limited)")
            return

        names: List[str] = []
        for entry in entries:
            for name in str(entry.get("name_value", "")).split("\n"):
                cleaned = name.strip().lower().lstrip("*.").strip(".")
                if cleaned and is_subdomain_of(cleaned, domain):
                    names.append(cleaned)
        names = unique(names)
        self.ctx.subdomains = unique(self.ctx.subdomains + names)
        if names:
            self.ctx.workspace.write_text(self.phase.value, "subdomains.txt", "\n".join(sorted(names)))
            self.console.ok(f"certificate transparency: {len(names)} hostname(s)")
            vector, score, severity = score_for("info_disclosure")
            self.finding(
                title=f"{len(names)} subdomains disclosed via certificate transparency",
                severity="info",
                phase=self.phase,
                description="Public CT logs expose internal/dev/staging hostnames: "
                            + ", ".join(sorted(names)[:12]),
                impact="Expands the attack surface; dev and staging hosts are often weaker.",
                remediation="Inventory every CT-disclosed name, decommission stale hosts, "
                            "and consider wildcard certs scoped tightly.",
                cvss_vector=vector, cvss_score=0.0, confidence="high", tool="crt.sh",
                tags=["osint", "attack-surface"], evidence="\n".join(sorted(names)[:200]),
            )
        self.ctx.artifacts["subdomains"] = sorted(set(self.ctx.subdomains))

    # ------------------------------------------------------------------ #
    def _subdomains(self, domain: str) -> None:
        discovered: List[str] = list(self.ctx.subdomains)

        if self.has_tool("subfinder") and not self.ctx.dry_run:
            invocation = self.run_tool(
                ["subfinder", "-d", domain, "-silent", "-all"],
                "Passive subdomain enumeration with Subfinder",
                timeout=600,
            )
            discovered += [l.strip() for l in invocation.stdout.splitlines() if l.strip()]
        elif self.has_tool("amass") and not self.ctx.dry_run:
            invocation = self.run_tool(
                ["amass", "enum", "-passive", "-d", domain, "-silent"],
                "Passive subdomain enumeration with OWASP Amass",
                timeout=900,
            )
            discovered += [l.strip() for l in invocation.stdout.splitlines() if l.strip()]

        # DNS brute force fallback (small, curated wordlist)
        if not discovered:
            discovered += self._bruteforce_dns(domain)

        discovered = unique([d for d in discovered if is_subdomain_of(d, domain)])
        if discovered:
            self.ctx.subdomains = discovered
            self.ctx.workspace.write_text(
                self.phase.value, "subdomains.txt", "\n".join(sorted(discovered))
            )
            self.console.ok(f"subdomains: {len(discovered)} unique")
            self._check_takeover(discovered)
        else:
            self.console.skip("no subdomains discovered")
        self.ctx.artifacts["subdomains"] = discovered

    def _bruteforce_dns(self, domain: str) -> List[str]:
        words = [
            "www", "mail", "api", "dev", "staging", "test", "admin", "portal", "vpn",
            "ftp", "git", "ci", "jenkins", "sso", "auth", "app", "cdn", "static",
            "db", "mysql", "postgres", "redis", "monitor", "grafana", "kibana",
            "backup", "docs", "blog", "shop", "beta", "intranet", "internal",
        ]
        found: List[str] = []
        for word in words:
            candidate = f"{word}.{domain}"
            try:
                socket.getaddrinfo(candidate, None)
                found.append(candidate)
            except socket.gaierror:
                continue
        if found:
            self.console.ok(f"DNS brute force: {len(found)} live record(s)")
        return found

    def _check_takeover(self, subdomains: List[str]) -> None:
        """Dangling CNAME -> provider fingerprint = takeover candidate."""
        fingerprints = {
            "github.io": "There isn't a GitHub Pages site here",
            "herokuapp.com": "No such app",
            "s3.amazonaws.com": "NoSuchBucket",
            "azurewebsites.net": "Error 404 - Web app not found",
            "cloudfront.net": "Bad request",
            "fastly.net": "Fastly error: unknown domain",
            "netlify.app": "Not found - Request ID",
            "surge.sh": "project not found",
            "bitbucket.io": "Repository not found",
            "wordpress.com": "doesn't exist",
        }
        candidates: List[str] = []
        for sub in subdomains[:60]:
            response = self.ctx.http.get(f"http://{sub}", retries=0, timeout=12)
            if response is None:
                continue
            body = (response.text or "")[:5000].lower()
            for provider, marker in fingerprints.items():
                if marker.lower() in body:
                    candidates.append(f"{sub} -> {provider}")
                    self._takeover_finding(sub, provider, marker, response.status_code)
                    break
        self.ctx.artifacts["takeover_candidates"] = candidates
        if candidates:
            self.console.warn(f"takeover candidates: {len(candidates)}")

    def _takeover_finding(self, sub: str, provider: str, marker: str, status: int):
        vector, score, severity = score_for("subdomain_takeover")
        return self.finding(
            title=f"Potential subdomain takeover: {sub}",
            severity=severity,
            phase=self.phase,
            asset=sub,
            description=f"Dangling reference to {provider} answered with '{marker}' — "
                        "the provider no longer serves this name.",
            evidence=f"HTTP {status} body contained: {marker}",
            impact="An attacker can register the provider resource and serve content under "
                   "the target's brand (phishing, cookie theft, OAuth redirect abuse).",
            remediation="Remove the DNS record or re-claim the resource; monitor CNAME "
                        "targets for takeover fingerprints.",
            cvss_vector=vector, cvss_score=score, confidence="medium",
            tool="http-fingerprint", tags=["takeover", "dns"],
        )

    # ------------------------------------------------------------------ #
    def _whois(self, domain: str) -> None:
        if not self.has_tool("whois") or is_ip(domain):
            return
        invocation = self.run_tool(
            ["whois", domain], f"WHOIS registration data for {domain}", timeout=45, through_tor=False
        )
        text = invocation.stdout
        if not text:
            return
        self.ctx.workspace.write_text(self.phase.value, "whois.txt", text)
        registrar = re.search(r"Registrar:\s*(.+)", text, re.I)
        created = re.search(r"Creation Date:\s*(.+)", text, re.I)
        expiry = re.search(r"Registry Expiry Date:\s*(.+)", text, re.I)
        nameservers = re.findall(r"Name Server:\s*(\S+)", text, re.I)
        facts = {
            "registrar": registrar.group(1).strip() if registrar else "",
            "created": created.group(1).strip() if created else "",
            "expires": expiry.group(1).strip() if expiry else "",
            "nameservers": nameservers[:6],
        }
        self.ctx.campaign.target.meta["whois"] = facts
        self.console.ok(f"whois: registrar={facts['registrar'] or '?'} ns={len(nameservers)}")

        if expiry:
            self.finding(
                title="Domain registration expiry recorded",
                severity="info",
                phase=self.phase,
                description=f"Domain expires on {facts['expires']}. Registrar: {facts['registrar']}.",
                remediation="Enable registrar lock + auto-renew; monitor expiry.",
                tool="whois", confidence="high", tags=["osint"],
            )

    # ------------------------------------------------------------------ #
    def _harvester(self, domain: str) -> None:
        if not self.has_tool("theHarvester") or is_ip(domain):
            return
        invocation = self.run_tool(
            ["theHarvester", "-d", domain, "-b", "all", "-l", "200", "-f",
             str(self.ctx.workspace.file(self.phase.value, "harvester"))],
            "OSINT harvesting (emails, hosts, employee names)",
            timeout=600,
        )
        text = invocation.stdout + invocation.stderr
        emails = unique(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", text))
        if emails:
            self.ctx.workspace.write_text(self.phase.value, "emails.txt", "\n".join(emails))
            self.console.ok(f"theHarvester: {len(emails)} email address(es)")
            self.ctx.artifacts["emails"] = emails
            self.finding(
                title=f"{len(emails)} email addresses harvested from public sources",
                severity="low",
                phase=self.phase,
                description="Employee emails were collected from public sources — a direct "
                            "entry point for credential phishing and password spraying.",
                evidence="\n".join(emails[:25]),
                impact="Enables targeted phishing and username enumeration on SSO/VPN portals.",
                remediation="Reduce public exposure, enforce MFA everywhere, run phishing "
                            "simulations and DMARC enforcement.",
                tool="theHarvester", confidence="high", tags=["osint", "phishing"],
            )

    # ------------------------------------------------------------------ #
    def _http_fingerprint(self) -> None:
        target = self.ctx.campaign.target
        url = target.base_url
        self.console.info(f"fingerprinting {url}")
        info = self.ctx.http.fingerprint(url)
        if not info:
            self.console.skip("web service did not respond")
            return
        self.ctx.wwwroot = info["url"]
        self.ctx.artifacts["web"] = info
        self.ctx.workspace.write_json(self.phase.value, "web-fingerprint.json", info)
        self.console.ok(
            f"{info['status']} | server={info['server'] or '?'} | "
            f"tech={', '.join(info['technologies'][:6]) or 'none identified'}"
        )
        for address in target.resolved or [target.host]:
            host = self.ctx.campaign.host(address)
            host.technologies = unique(host.technologies + info["technologies"])
            if target.port:
                scheme = "https" if info["url"].startswith("https") else "http"
                host.add_port(
                    Port(port=target.port, service=scheme,
                         product=info.get("server", ""), banner=f"HTTP {info['status']}")
                )

        missing = [k for k, v in info["security_headers"].items() if not v]
        if len(missing) >= 3:
            self.finding(
                title="Missing HTTP security headers",
                severity="low",
                phase=self.phase,
                asset=info["url"],
                description="Absent response headers: " + ", ".join(missing),
                impact="Increases exposure to clickjacking, MIME sniffing and XSS impact.",
                remediation="Add HSTS, CSP, X-Frame-Options, X-Content-Type-Options and "
                            "Referrer-Policy at the edge.",
                tool="http-fingerprint", confidence="high", tags=["web", "hardening"],
            )

        if "http://" in info["url"] and info["status"] < 400:
            self.finding(
                title="Web service served over plaintext HTTP",
                severity="medium",
                phase=self.phase,
                asset=info["url"],
                description="The site answers without TLS and did not redirect to HTTPS.",
                impact="Credentials and session cookies are exposed to network attackers.",
                remediation="Force HTTPS with HSTS preload; redirect 301 from :80.",
                tool="http-fingerprint", confidence="high", tags=["web", "tls"],
            )

    # ------------------------------------------------------------------ #
    def _wayback(self, domain: str) -> None:
        url = (
            "http://web.archive.org/cdx/search/cdx?url="
            f"{domain}/*&output=json&fl=original,timestamp&collapse=urlkey&limit=500"
        )
        response = self.ctx.http.get(url, timeout=45)
        if response is None or response.status_code != 200:
            return
        try:
            rows = response.json()[1:]
        except (ValueError, IndexError):
            return
        urls = unique([row[0] for row in rows if row and row[0]])
        if not urls:
            return
        self.ctx.workspace.write_text(self.phase.value, "wayback-urls.txt", "\n".join(urls))
        params = sorted({u.split("?")[1] for u in urls if "?" in u})[:25]
        interesting = [
            u for u in urls
            if re.search(r"\.(env|git|bak|sql|zip|tar\.gz|log|old|swp|ds_store)$", u, re.I)
            or re.search(r"(admin|debug|phpinfo|server-status|\.well-known)", u, re.I)
        ]
        self.console.ok(f"wayback: {len(urls)} archived URL(s), {len(params)} with parameters")
        self.ctx.artifacts["wayback"] = {"urls": len(urls), "sample": interesting[:20]}
        if interesting:
            self.finding(
                title="Sensitive paths present in archived history",
                severity="medium",
                phase=self.phase,
                description="Historical archives reference potentially sensitive paths that "
                            "may still exist on the live host.",
                evidence="\n".join(interesting[:20]),
                impact="Backups, env files or debug endpoints historically existed and may "
                       "still be reachable.",
                remediation="Purge archives where possible, rotate any leaked secrets and "
                            "block dangerous extensions at the edge.",
                tool="wayback", confidence="low", tags=["osint", "web"],
            )

    # ------------------------------------------------------------------ #
    def _breach_exposure(self, domain: str) -> None:
        """Check HIBP public domain endpoint (no API key needed for domain search)."""
        url = f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"
        response = self.ctx.http.get(url, timeout=20)
        if response is None:
            return
        if response.status_code == 404:
            self.console.skip("no breach exposure recorded for the domain")
        elif response.status_code == 401:
            self.console.skip("breach lookup needs an HIBP API key (skipped)")
        elif response.status_code == 200:
            self.finding(
                title="Domain appears in public breach data",
                severity="medium",
                phase=self.phase,
                description="HaveIBeenPwned reports credentials for this domain in public breaches.",
                impact="Credential stuffing will very likely succeed against exposed users.",
                remediation="Force password resets, enable MFA, and monitor for reused credentials.",
                tool="hibp", confidence="high", tags=["osint", "credentials"],
            )
