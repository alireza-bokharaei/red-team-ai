"""Phase 02 — Scanning: port/service discovery, WAF, web stack, TLS."""
from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List

from ..core import PhaseAgent
from ..intel.cvss import score_for
from ..models import Phase, Port
from ..utils import ports_from_nmap, unique


COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 512, 513, 514,
    587, 636, 873, 990, 993, 995, 1080, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3128,
    3268, 3306, 3389, 4369, 4444, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001,
    8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9001, 9090, 9200, 9300, 10000,
    11211, 27017, 50000,
]

DANGEROUS_SERVICES = {
    23: ("Telnet service exposed", "high", "Telnet transmits credentials in cleartext."),
    21: ("FTP service exposed", "medium", "FTP is unencrypted; anonymous access is common."),
    445: ("SMB service exposed", "high", "SMB exposure enables relay, EternalBlue and ransomware."),
    3389: ("RDP service exposed", "high", "RDP exposure invites BlueKeep and password spraying."),
    5900: ("VNC service exposed", "high", "VNC frequently has no or weak authentication."),
    6379: ("Redis service exposed", "critical", "Unauthenticated Redis gives RCE via cron/module load."),
    27017: ("MongoDB service exposed", "critical", "Historically unauthenticated; full data access."),
    9200: ("Elasticsearch exposed", "critical", "Often unauthenticated; full index read/write."),
    11211: ("Memcached exposed", "high", "Amplification vector and cache data disclosure."),
    2375: ("Docker API exposed (plaintext)", "critical", "Unauthenticated Docker = host root."),
    2376: ("Docker API exposed", "high", "Verify client cert authentication is enforced."),
    1433: ("MSSQL exposed", "high", "Brute-force and xp_cmdshell RCE surface."),
    3306: ("MySQL exposed", "high", "Brute-force surface; check bind-address and grants."),
    5432: ("PostgreSQL exposed", "high", "Brute-force surface; check pg_hba.conf."),
    5984: ("CouchDB exposed", "high", "Admin party misconfiguration gives full control."),
    5000: ("Web/app service on 5000", "medium", "Often a debug or development server."),
    10000: ("Webmin exposed", "high", "Historically affected by CVE-2019-15107 RCE."),
}


class ScanAgent(PhaseAgent):
    phase = Phase.SCANNING
    key = "02"
    title = "Scanning"
    subtitle = "Port, service, WAF and TLS posture discovery"
    active = True

    def execute(self) -> None:
        hosts = self._targets()
        for host in hosts:
            self.ctx.scope.check(host)
            self._scan_host(host)
        if self.ctx.wwwroot or self.ctx.campaign.target.is_url:
            self._waf()
            self._tls()
        self._summarise()

    # ------------------------------------------------------------------ #
    def _targets(self) -> List[str]:
        resolved = self.ctx.campaign.target.resolved
        if resolved:
            return resolved
        return [self.ctx.target_host]

    def _scan_host(self, host: str) -> None:
        self.console.info(f"scanning {host}")
        if self.has_tool("nmap"):
            self._nmap(host)
        elif self.has_tool("naabu"):
            self._naabu(host)
        else:
            self.console.skip("nmap/naabu not installed — falling back to TCP connect scan")
            self._python_scan(host)
        self._banner_grab(host)

    # ------------------------------------------------------------------ #
    def _nmap(self, host: str) -> None:
        profile = self.ctx.config.tools.get("nmap_profile", "default")
        base = ["nmap", "-Pn", "-T4", "--open", "-sV", "--version-intensity", "5"]
        extra: List[str] = []
        if profile == "deep":
            extra += ["-sC", "-O", "--script", "vuln,safe"]
        elif profile == "stealth":
            base = ["nmap", "-sS", "-T2", "-Pn", "--open", "-f"]
        else:
            extra += ["--script", "banner,http-title,ssl-cert"]

        xml_path = self.ctx.workspace.file(self.phase.value, f"nmap-{host}.xml")
        port_list = list(COMMON_PORTS)
        extra_port = self.ctx.campaign.target.port
        if extra_port and extra_port not in port_list:
            port_list.append(extra_port)
        command = base + ["-p-"] if profile == "deep" else base + ["-p", ",".join(map(str, port_list))]
        command += extra + ["-oX", str(xml_path), host]

        invocation = self.run_tool(command, f"Service/version scan of {host} with Nmap", timeout=1800)
        if invocation.dry_run:
            return
        xml_text = xml_path.read_text(encoding="utf-8", errors="replace") if xml_path.exists() else ""
        parsed = ports_from_nmap(xml_text)
        if not parsed and invocation.stdout:
            parsed = self._parse_nmap_greppable(invocation.stdout, host)

        for item in parsed:
            if item.get("state") != "open":
                continue
            port = Port(
                port=item["port"],
                protocol=item.get("protocol", "tcp"),
                service=item.get("service", ""),
                product=item.get("product", ""),
                version=item.get("version", ""),
                banner=item.get("extrainfo", ""),
            )
            self.ctx.campaign.host(host).add_port(port)
            self._assess_port(host, port)

        open_count = len(self.ctx.campaign.host(host).open_ports)
        self.console.ok(f"{host}: {open_count} open port(s)")
        if xml_path.exists():
            self.result.artifacts.append(str(xml_path))

    @staticmethod
    def _parse_nmap_greppable(output: str, host: str) -> List[Dict[str, Any]]:
        parsed = []
        for line in output.splitlines():
            match = re.match(r"\s*(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)", line)
            if not match:
                continue
            port, proto, service, rest = match.groups()
            product, version = "", ""
            rest = rest.strip()
            if rest:
                parts = rest.split()
                product = parts[0]
                version = " ".join(parts[1:3])
            parsed.append(
                {
                    "host": host, "port": int(port), "protocol": proto, "state": "open",
                    "service": service, "product": product, "version": version,
                }
            )
        return parsed

    def _naabu(self, host: str) -> None:
        invocation = self.run_tool(
            ["naabu", "-host", host, "-top-ports", "1000", "-silent", "-rate", "1000"],
            f"Fast port discovery on {host} with Naabu",
            timeout=900,
        )
        for line in invocation.stdout.splitlines():
            match = re.search(r":(\d+)$", line.strip())
            if match:
                port = Port(port=int(match.group(1)))
                self.ctx.campaign.host(host).add_port(port)
                self._assess_port(host, port)

    def _python_scan(self, host: str) -> None:
        self.ctx.record_command(
            self.phase, f"(builtin) tcp-connect scan {host}", "Fallback scan without nmap"
        )
        open_ports: List[int] = []
        candidates = list(COMMON_PORTS)
        explicit = self.ctx.campaign.target.port
        if explicit and explicit not in candidates:
            candidates.insert(0, explicit)
        for port in candidates:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.8)
                if sock.connect_ex((host, port)) == 0:
                    open_ports.append(port)
        for port in open_ports:
            model = Port(port=port, service=self._guess_service(port))
            self.ctx.campaign.host(host).add_port(model)
            self._assess_port(host, model)
        self.console.ok(f"{host}: {len(open_ports)} open port(s) (connect scan)")

    @staticmethod
    def _guess_service(port: int) -> str:
        return {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
            110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
            161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds", 587: "submission",
            636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
            2049: "nfs", 2375: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
            5601: "kibana", 5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
            9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
        }.get(port, "unknown")

    # ------------------------------------------------------------------ #
    def _banner_grab(self, host: str) -> None:
        for port in list(self.ctx.campaign.host(host).open_ports)[:25]:
            if port.banner:
                continue
            if port.port in (443, 8443):
                banner = self._tls_banner(host, port.port)
            else:
                banner = self._raw_banner(host, port.port)
            if banner:
                port.banner = banner.strip()[:300]
                self.console.detail(f"{port.port} banner: {port.banner[:80]}")

    @staticmethod
    def _raw_banner(host: str, port: int) -> str:
        try:
            with socket.create_connection((host, port), timeout=3.5) as sock:
                sock.settimeout(3.5)
                if port in (80, 8080, 8000, 8888, 3000, 9000):
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                return sock.recv(1024).decode("utf-8", "replace")
        except OSError:
            return ""

    @staticmethod
    def _tls_banner(host: str, port: int) -> str:
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    return f"{tls.version()} {tls.cipher()[0] if tls.cipher() else ''}"
        except OSError:
            return ""

    # ------------------------------------------------------------------ #
    def _assess_port(self, host: str, port: Port) -> None:
        label = port.label
        if port.port in DANGEROUS_SERVICES:
            title, severity, rationale = DANGEROUS_SERVICES[port.port]
            vector, score, _ = score_for("exposed_service")
            self.finding(
                title=f"{title} on {host}:{port.port}",
                severity=severity,
                phase=self.phase,
                asset=f"{host}:{port.port}",
                description=f"{label}. {rationale}",
                evidence=port.banner or f"Port {port.port}/{port.protocol} reported open.",
                impact="Directly reachable management/data service widens the blast radius.",
                remediation="Restrict to a management network or VPN, enforce strong auth, "
                            "and place the service behind a reverse proxy with MFA.",
                cvss_vector=vector, cvss_score=score, confidence="high", tool="scan",
                tags=["exposure", "network"],
            )

        # version-based CVE hints from the offline knowledge base
        if port.product or port.banner:
            from ..intel.feeds import IntelStore

            store = self.ctx.intel or IntelStore()
            for cve in store.map_banner(f"{port.product} {port.version} {port.banner}"):
                intel = store.lookup(cve, online=False)
                self.finding(
                    title=f"{intel.cve}: {intel.title} ({host}:{port.port})",
                    severity=intel.severity,
                    phase=self.phase,
                    asset=f"{host}:{port.port}",
                    description=intel.description or intel.title,
                    evidence=f"Detected: {port.product} {port.version} {port.banner}".strip(),
                    impact=intel.affected and f"Affects {intel.affected}",
                    remediation=intel.remediation,
                    cve=[intel.cve], references=intel.references,
                    cvss_score=intel.score, confidence="medium", tool="banner-map",
                    tags=["cve", "version-based"],
                )

    # ------------------------------------------------------------------ #
    def _waf(self) -> None:
        url = self.ctx.wwwroot or self.ctx.campaign.target.base_url
        if self.has_tool("wafw00f") and not self.ctx.dry_run:
            invocation = self.run_tool(
                ["wafw00f", url, "-a"], f"WAF fingerprinting on {url}", timeout=180
            )
            text = invocation.stdout
        else:
            text = self._python_waf(url)
        if not text:
            return
        if re.search(r"is behind (.+?) WAF", text, re.I):
            vendor = re.search(r"is behind (.+?) WAF", text, re.I).group(1)
            self.console.ok(f"WAF detected: {vendor}")
            self.ctx.artifacts["waf"] = vendor
            self.finding(
                title=f"Web application firewall in front of target ({vendor})",
                severity="info",
                phase=self.phase,
                asset=url,
                description=f"{vendor} was fingerprintable from the response behaviour.",
                impact="Evasion techniques and payload encoding will be needed during "
                       "exploitation; rate limits may be enforced.",
                remediation="Keep WAF rules current; do not rely on it as the only control.",
                tool="waf", confidence="high", tags=["waf", "web"],
            )
        else:
            self.console.skip("no WAF identified")
            self.finding(
                title="No web application firewall detected",
                severity="info",
                phase=self.phase,
                asset=url,
                description="Responses matched the origin server directly with no WAF "
                            "signature or blocking behaviour.",
                impact="Application-layer attacks reach the backend unfiltered.",
                remediation="Deploy a WAF/CDN with managed rules, but keep the app secure "
                            "independently.",
                tool="waf", confidence="medium", tags=["waf", "web"],
            )

    def _python_waf(self, url: str) -> str:
        probe = url + "/?rs_probe=<script>alert(1)</script>"
        response = self.ctx.http.get(probe, retries=0, timeout=15)
        if response is None:
            return ""
        headers = {k.lower(): v for k, v in response.headers.items()}
        for header, vendor in (
            ("cf-ray", "Cloudflare"), ("x-sucuri-id", "Sucuri"),
            ("x-akamai-transformed", "Akamai"), ("server", ""),
        ):
            if header in headers and vendor:
                return f"The site {url} is behind {vendor} WAF."
        server = headers.get("server", "")
        if re.search(r"(cloudflare|akamai|imperva|incapsula|f5|barracuda|sucuri)", server, re.I):
            return f"The site {url} is behind {server} WAF."
        return ""

    # ------------------------------------------------------------------ #
    def _tls(self) -> None:
        host = self.ctx.target_host
        port = 443
        for candidate in self.ctx.campaign.hosts:
            for p in candidate.open_ports:
                if p.port in (443, 8443):
                    host, port = candidate.address, p.port
                    break
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    version = tls.version()
                    cipher = tls.cipher()
        except (OSError, ssl.SSLError) as exc:
            self.console.detail(f"TLS inspection skipped: {exc}")
            return

        self.console.ok(f"TLS {version} · {cipher[0] if cipher else '?'}")
        self.ctx.artifacts["tls"] = {"version": version, "cipher": cipher[0] if cipher else ""}

        if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            self.finding(
                title=f"Deprecated TLS version negotiated ({version})",
                severity="medium",
                phase=self.phase,
                asset=f"{host}:{port}",
                description=f"The server accepts {version}, which is deprecated by RFC 8996.",
                impact="Known protocol weaknesses allow downgrade and decryption attacks.",
                remediation="Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or 1.3 only.",
                cvss_score=4.8, confidence="high", tool="tls", tags=["tls", "crypto"],
            )

        expiry = cert.get("notAfter", "")
        if expiry:
            try:
                expires = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                days = (expires - datetime.now(timezone.utc)).days
                if days < 30:
                    self.finding(
                        title=f"TLS certificate expires in {days} day(s)",
                        severity="medium" if days < 7 else "low",
                        phase=self.phase,
                        asset=f"{host}:{port}",
                        description=f"Certificate notAfter={expiry}.",
                        impact="Expiry causes browser trust failures and service outages.",
                        remediation="Automate renewal (ACME) and monitor expiry.",
                        confidence="high", tool="tls", tags=["tls"],
                    )
            except ValueError:
                pass

    # ------------------------------------------------------------------ #
    def _summarise(self) -> None:
        total = sum(len(h.open_ports) for h in self.ctx.campaign.hosts)
        parts = [f"{h.address}: {len(h.open_ports)} port(s)" for h in self.ctx.campaign.hosts]
        self.summary(f"{total} open port(s) across {len(self.ctx.campaign.hosts)} host(s). "
                     + "; ".join(parts))
        self.ctx.live_hosts = unique(
            self.ctx.live_hosts + [h.address for h in self.ctx.campaign.hosts if h.open_ports]
        )
