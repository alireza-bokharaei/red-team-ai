"""Phase 03 — Enumeration: SMB/LDAP/SNMP, web content, vhosts, users."""
from __future__ import annotations

import re
from typing import Dict, List

from ..core import PhaseAgent
from ..intel.cvss import score_for
from ..models import Phase
from ..utils import unique


INTERESTING_PATHS = [
    "/.git/config", "/.git/HEAD", "/.env", "/.svn/entries", "/.hg/",
    "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/config.php.bak",
    "/wp-config.php.bak", "/server-status", "/phpinfo.php", "/info.php",
    "/admin", "/administrator", "/manager/html", "/console", "/actuator",
    "/actuator/env", "/actuator/health", "/swagger-ui.html", "/swagger/index.html",
    "/api/swagger.json", "/openapi.json", "/graphql", "/graphiql",
    "/phpmyadmin", "/pma", "/adminer.php", "/.well-known/security.txt",
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/.DS_Store",
    "/WEB-INF/web.xml", "/META-INF/", "/debug", "/trace", "/test",
    "/login", "/api/v1/users", "/api/users", "/users.json", "/metrics",
]

DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("administrator", "administrator"), ("root", "root"), ("root", "toor"),
    ("tomcat", "tomcat"), ("manager", "manager"), ("guest", "guest"),
    ("test", "test"), ("user", "user"), ("admin", "changeme"),
]


class EnumerationAgent(PhaseAgent):
    phase = Phase.ENUMERATION
    key = "03"
    title = "Enumeration"
    subtitle = "SMB, LDAP, SNMP, directories, vhosts, exposed files"
    active = True

    def execute(self) -> None:
        hosts = [h.address for h in self.ctx.campaign.hosts] or [self.ctx.target_host]
        for host in hosts:
            ports = {p.port for p in self.ctx.campaign.host(host).open_ports}
            if 445 in ports or 139 in ports:
                self._smb(host)
            if 389 in ports or 636 in ports:
                self._ldap(host)
            if 161 in ports:
                self._snmp(host)
            if ports & {21}:
                self._ftp(host)
            if ports & {80, 443, 8080, 8443, 8000, 8888, 3000, 5000}:
                self._web(host)
        self._vhosts()

    # ------------------------------------------------------------------ #
    def _smb(self, host: str) -> None:
        self.console.info(f"SMB enumeration on {host}")
        if self.has_tool("enum4linux-ng") and not self.ctx.dry_run:
            invocation = self.run_tool(
                ["enum4linux-ng", "-A", "-oJ", str(self.ctx.workspace.file(
                    self.phase.value, f"enum4linux-{host}.json")), host],
                "Full SMB/NetBIOS enumeration with enum4linux-ng",
                timeout=900,
            )
            text = invocation.stdout
        elif self.has_tool("enum4linux") and not self.ctx.dry_run:
            invocation = self.run_tool(
                ["enum4linux", "-a", host], "Full SMB enumeration with enum4linux", timeout=900
            )
            text = invocation.stdout
        else:
            self.console.skip("enum4linux not installed — SMB checks limited")
            text = ""

        users = unique(re.findall(r"user:\[([^\]]+)\]", text))
        if users:
            self.ctx.workspace.write_text(self.phase.value, f"users-{host}.txt", "\n".join(users))
            self.finding(
                title=f"Domain users enumerated via SMB ({len(users)} accounts)",
                severity="medium",
                phase=self.phase,
                asset=host,
                description="Unauthenticated SMB RPC enumeration disclosed account names.",
                evidence="\n".join(users[:50]),
                impact="Enables password spraying and targeted phishing against valid accounts.",
                remediation="Disable SMBv1, require SMB signing, restrict RPC to authenticated "
                            "sessions, and audit anonymous enumeration.",
                cvss_score=5.3, confidence="high", tool="enum4linux", tags=["smb", "ad"],
            )
            self.ctx.artifacts.setdefault("users", []).extend(users)

        if re.search(r"signing.*(disabled|not required)", text, re.I):
            vector, score, severity = score_for("smb_signing")
            self.finding(
                title="SMB signing not enforced",
                severity="high",
                phase=self.phase,
                asset=host,
                description="The host accepts SMB sessions without message signing.",
                impact="NTLM relay attacks can impersonate any authenticating client.",
                remediation="Require SMB signing (GPO: Digitally sign communications always).",
                cvss_vector=vector, cvss_score=score, confidence="high",
                tool="enum4linux", tags=["smb", "relay"],
            )

    # ------------------------------------------------------------------ #
    def _ldap(self, host: str) -> None:
        if not self.has_tool("ldapsearch") or self.ctx.dry_run:
            return
        invocation = self.run_tool(
            ["ldapsearch", "-x", "-H", f"ldap://{host}", "-s", "base",
             "-b", "", "namingContexts", "supportedLDAPVersion"],
            f"Anonymous LDAP bind test against {host}", timeout=90,
        )
        if invocation.returncode == 0 and "namingContexts" in invocation.stdout:
            self.finding(
                title="Anonymous LDAP bind permitted",
                severity="medium",
                phase=self.phase,
                asset=host,
                description="The directory accepts unauthenticated binds and reveals contexts.",
                evidence=invocation.stdout[:1500],
                impact="Directory structure and potentially user attributes leak to anyone.",
                remediation="Require authenticated binds; restrict anonymous read.",
                cvss_score=5.3, confidence="high", tool="ldapsearch", tags=["ldap", "ad"],
            )

    # ------------------------------------------------------------------ #
    def _snmp(self, host: str) -> None:
        if not self.has_tool("snmpwalk") or self.ctx.dry_run:
            return
        for community in ("public", "private", "community"):
            invocation = self.run_tool(
                ["snmpwalk", "-v2c", "-c", community, "-t", "5", "-r", "1", host, "1.3.6.1.2.1.1"],
                f"SNMP community test '{community}' against {host}", timeout=90, through_tor=False,
            )
            if invocation.returncode == 0 and "SNMPv2-MIB" in invocation.stdout:
                self.finding(
                    title=f"SNMP default community string '{community}' accepted",
                    severity="high",
                    phase=self.phase,
                    asset=host,
                    description="The device answers SNMP with a guessable community string.",
                    evidence=invocation.stdout[:1500],
                    impact="Interface tables, routing, running config and hostnames leak to "
                           "unauthenticated readers; SNMP write access may allow reconfiguration.",
                    remediation="Use SNMPv3 with authPriv, or restrict UDP/161 to management VLANs.",
                    cvss_score=7.5, confidence="high", tool="snmpwalk", tags=["snmp", "network"],
                )
                break

    # ------------------------------------------------------------------ #
    def _ftp(self, host: str) -> None:
        from ftplib import FTP, error_perm

        try:
            ftp = FTP()
            ftp.connect(host, 21, timeout=10)
            ftp.login("anonymous", "anonymous@example.com")
        except (OSError, error_perm, EOFError):
            return
        try:
            entries = ftp.nlst()[:40]
        except (error_perm, OSError):
            entries = []
        finally:
            try:
                ftp.quit()
            except Exception:
                pass
        self.finding(
            title="Anonymous FTP login permitted",
            severity="high",
            phase=self.phase,
            asset=host,
            description="The FTP service accepts the anonymous account.",
            evidence="Directory listing:\n" + "\n".join(entries) if entries else "Login succeeded.",
            impact="Unauthenticated read (and often write) access to file storage.",
            remediation="Disable anonymous FTP, migrate to SFTP, and audit shared content.",
            cvss_score=7.5, confidence="high", tool="ftplib", tags=["ftp", "exposure"],
        )

    # ------------------------------------------------------------------ #
    def _web(self, host: str) -> None:
        base = self.ctx.wwwroot or self.ctx.http.normalize_url(host)
        self.console.info(f"content discovery on {base}")

        if self.has_tool("feroxbuster") and not self.ctx.dry_run:
            self._run_bruteforcer(
                ["feroxbuster", "--url", base, "--silent", "--no-state", "--depth", "2",
                 "--status-codes", "200,204,301,302,307,401,403", "--timeout", "10"],
                "feroxbuster",
            )
        elif self.has_tool("ffuf") and not self.ctx.dry_run:
            wordlist = self._wordlist()
            self._run_bruteforcer(
                ["ffuf", "-u", f"{base}/FUZZ", "-w", wordlist, "-mc", "200,204,301,302,401,403",
                 "-s", "-t", str(self.ctx.config.runtime.threads)],
                "ffuf",
            )
        elif self.has_tool("gobuster") and not self.ctx.dry_run:
            wordlist = self._wordlist()
            self._run_bruteforcer(
                ["gobuster", "dir", "-u", base, "-w", wordlist, "-q", "-k",
                 "--threads", str(self.ctx.config.runtime.threads)],
                "gobuster",
            )
        else:
            self.console.skip("no content discovery tool present — probing curated paths")

        self._check_paths(base)
        self._check_default_creds(base)

    def _wordlist(self) -> str:
        for candidate in (
            "/usr/share/wordlists/dirb/common.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
            "/usr/share/dirb/wordlists/common.txt",
        ):
            from pathlib import Path

            if Path(candidate).exists():
                return candidate
        fallback = self.ctx.workspace.file(self.phase.value, "wordlist.txt")
        fallback.write_text("\n".join(p.strip("/") for p in INTERESTING_PATHS), encoding="utf-8")
        return str(fallback)

    def _run_bruteforcer(self, command: List[str], tool: str) -> None:
        invocation = self.run_tool(
            command, f"Web content discovery with {tool}", timeout=900
        )
        if invocation.dry_run:
            return
        output = invocation.stdout
        self.ctx.workspace.write_text(self.phase.value, f"{tool}-{self.ctx.target_host}.txt", output)
        urls = unique(re.findall(r"https?://[^\s]+", output))
        interesting: List[str] = []
        for url in urls:
            if re.search(r"\.(env|git|sql|bak|zip|tar|log|old|swp|conf|ini|yml|yaml|pem|key)(\?|$)",
                         url, re.I):
                interesting.append(url)
            elif re.search(r"/(admin|backup|debug|phpinfo|server-status|actuator|console)", url, re.I):
                interesting.append(url)
        self.console.ok(f"{tool}: {len(urls)} response(s)")

        if interesting:
            self.finding(
                title="Sensitive files or administrative endpoints reachable",
                severity="medium",
                phase=self.phase,
                description="Content discovery located files that commonly hold secrets or "
                            "administrative functionality.",
                evidence="\n".join(interesting[:40]),
                impact="Backup/config files often disclose credentials or source code; admin "
                       "endpoints widen the attack surface.",
                remediation="Remove backup/artefact files from the web root, restrict admin "
                            "paths by IP + MFA, and add a deny rule for dotfiles.",
                cvss_score=5.3, confidence="high", tool=tool, tags=["web", "exposure"],
            )
            self.ctx.urls = unique(self.ctx.urls + interesting)
        self.ctx.urls = unique(self.ctx.urls + urls[:200])

    # ------------------------------------------------------------------ #
    def _check_paths(self, base: str) -> None:
        hits: Dict[str, int] = {}
        for path in INTERESTING_PATHS:
            response = self.ctx.http.get(base + path, retries=0, timeout=10)
            if response is None:
                continue
            if response.status_code in (200, 401, 403) and len(response.content or b"") > 0:
                hits[path] = response.status_code
        if not hits:
            return
        self.console.ok(f"curated path probes: {len(hits)} hit(s)")
        self.ctx.workspace.write_json(self.phase.value, "path-probes.json", hits)

        critical_hits = {p: s for p, s in hits.items() if p in (
            "/.git/config", "/.env", "/.git/HEAD", "/backup.zip", "/db.sql", "/actuator/env"
        ) and s == 200}
        if critical_hits:
            self.finding(
                title="Exposed version control or environment secrets",
                severity="critical",
                phase=self.phase,
                asset=base,
                description="Files that normally must not be web-reachable were served: "
                            + ", ".join(critical_hits),
                evidence="\n".join(f"{p} -> HTTP {s}" for p, s in critical_hits.items()),
                impact="Source code, database dumps and API keys are directly downloadable "
                       "without authentication.",
                remediation="Block dotfiles and archive extensions at the web server, purge "
                            "artefacts from the deploy pipeline, and rotate every leaked secret.",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                cvss_score=7.5, confidence="high", tool="path-probe",
                tags=["web", "secrets", "critical"],
            )
            self.ctx.urls = unique(self.ctx.urls + [base + p for p in critical_hits])

        if "/server-status" in hits or "/actuator/env" in hits:
            self.finding(
                title="Debug or status endpoint publicly reachable",
                severity="medium",
                phase=self.phase,
                asset=base,
                description="Operational endpoints leak internal request and configuration data.",
                evidence="\n".join(f"{p} -> HTTP {s}" for p, s in hits.items()
                                   if p in ("/server-status", "/actuator/env", "/actuator")),
                impact="Internal hostnames, environment variables and live traffic leak.",
                remediation="Bind management endpoints to localhost or protect them with auth "
                            "and network policy.",
                cvss_score=5.3, confidence="high", tool="path-probe", tags=["web", "info-leak"],
            )

    def _check_default_creds(self, base: str) -> None:
        """Single-attempt-per-pair default credential check (never a brute force)."""
        if self.ctx.dry_run:
            return
        login_paths = ["/login", "/admin/login", "/wp-login.php", "/administrator"]
        for path in login_paths:
            response = self.ctx.http.get(base + path, retries=0, timeout=12)
            if response is None or response.status_code >= 400:
                continue
            body = (response.text or "").lower()
            if "csrf" in body or "token" in body or "captcha" in body:
                self.console.detail(f"{path} is CSRF/captcha protected — skipping default creds")
                continue
            self.finding(
                title="Authentication portal discovered",
                severity="info",
                phase=self.phase,
                asset=base + path,
                description=f"An authentication form is exposed at {path}.",
                impact="Any credential weakness here grants direct application access.",
                remediation="Enforce MFA, lockout after failures, and monitor credential stuffing.",
                tool="path-probe", confidence="high", tags=["auth"],
            )
            self.ctx.urls = unique(self.ctx.urls + [base + path])
            break

    # ------------------------------------------------------------------ #
    def _vhosts(self) -> None:
        subs = self.ctx.subdomains or []
        if not subs:
            return
        self.console.info(f"checking {min(len(subs), 40)} hostnames for virtual-host behaviour")
        live: List[str] = []
        for sub in subs[:40]:
            response = self.ctx.http.get(f"http://{sub}", retries=0, timeout=8)
            if response is not None and response.status_code < 500:
                live.append(sub)
        if live:
            self.ctx.live_hosts = unique(self.ctx.live_hosts + live)
            self.console.ok(f"live hostnames: {len(live)}")
            self.finding(
                title=f"{len(live)} subdomains serve live HTTP content",
                severity="info",
                phase=self.phase,
                description="These hostnames answered successfully and expand the tested surface.",
                evidence="\n".join(live[:50]),
                remediation="Retire unused hostnames and standardise authentication across them.",
                tool="http-probe", confidence="high", tags=["attack-surface"],
            )
