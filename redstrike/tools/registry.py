"""Known external security tools, their purpose, install hints and output parsers."""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class ToolSpec:
    name: str
    binary: str
    category: str
    purpose: str
    install: str = ""
    package: str = ""
    supports_proxy: bool = True
    needs_root: bool = False
    aliases: List[str] = field(default_factory=list)
    fallback: Optional[str] = None      # pure-python alternative inside RedStrike
    notes: str = ""

    def available(self) -> bool:
        if shutil.which(self.binary):
            return True
        return any(shutil.which(a) for a in self.aliases)

    def path(self) -> Optional[str]:
        found = shutil.which(self.binary)
        if found:
            return found
        for alias in self.aliases:
            found = shutil.which(alias)
            if found:
                return found
        return None


KALI = "sudo apt install -y"
PIPX = "pipx install"

TOOLS: Dict[str, ToolSpec] = {
    # ---------------- recon ----------------
    "whois": ToolSpec("whois", "whois", "recon", "Domain registration & registrar data",
                      f"{KALI} whois", supports_proxy=False),
    "dig": ToolSpec("dig", "dig", "recon", "DNS records, AXFR, resolver behaviour",
                    f"{KALI} dnsutils", supports_proxy=False),
    "host": ToolSpec("host", "host", "recon", "Simple DNS lookups", f"{KALI} dnsutils",
                     supports_proxy=False),
    "nslookup": ToolSpec("nslookup", "nslookup", "recon", "Resolver queries",
                         f"{KALI} dnsutils", supports_proxy=False),
    "theHarvester": ToolSpec("theHarvester", "theHarvester", "recon",
                             "Emails, hosts, employee names from public sources",
                             f"{KALI} theharvester", package="theHarvester"),
    "amass": ToolSpec("amass", "amass", "recon", "Subdomain enumeration (OWASP)",
                      f"{KALI} amass", supports_proxy=False),
    "subfinder": ToolSpec("subfinder", "subfinder", "recon", "Passive subdomain discovery",
                          "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    "assetfinder": ToolSpec("assetfinder", "assetfinder", "recon", "Related domains & subdomains",
                            "go install github.com/tomnomnom/assetfinder@latest"),
    "dnsx": ToolSpec("dnsx", "dnsx", "recon", "Bulk DNS resolution & wildcard filtering",
                     "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    "dnsrecon": ToolSpec("dnsrecon", "dnsrecon", "recon", "DNS enumeration suites",
                         f"{KALI} dnsrecon"),
    "fierce": ToolSpec("fierce", "fierce", "recon", "DNS recon & zone walking",
                       f"{KALI} fierce"),
    "whoisxml": ToolSpec("whoisxml", "", "recon", "reverse-whois API", "", supports_proxy=True),
    # ---------------- scanning ----------------
    "nmap": ToolSpec("nmap", "nmap", "scan", "Port/service/OS discovery and NSE scripts",
                     f"{KALI} nmap", needs_root=True),
    "masscan": ToolSpec("masscan", "masscan", "scan", "Internet-scale port scanning",
                        f"{KALI} masscan", needs_root=True, supports_proxy=False),
    "naabu": ToolSpec("naabu", "naabu", "scan", "Fast SYN/CONNECT port scanner (Go)",
                      "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    "rustscan": ToolSpec("rustscan", "rustscan", "scan", "Ultra-fast port discovery",
                         "cargo install rustscan"),
    "whatweb": ToolSpec("whatweb", "whatweb", "scan", "Web technology fingerprinting",
                        f"{KALI} whatweb"),
    "wafw00f": ToolSpec("wafw00f", "wafw00f", "scan", "WAF detection & vendor identification",
                        f"{KALI} wafw00f"),
    "nikto": ToolSpec("nikto", "nikto", "scan", "Web server misconfiguration scanner",
                      f"{KALI} nikto"),
    "nuclei": ToolSpec("nuclei", "nuclei", "scan", "Template-driven vulnerability scanner",
                       "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    # ---------------- enumeration ----------------
    "enum4linux": ToolSpec("enum4linux", "enum4linux", "enum", "SMB/NetBIOS enumeration",
                          f"{KALI} enum4linux"),
    "enum4linux-ng": ToolSpec("enum4linux-ng", "enum4linux-ng", "enum",
                             "Modernised SMB enumeration (JSON output)",
                             f"{KALI} enum4linux-ng"),
    "smbclient": ToolSpec("smbclient", "smbclient", "enum", "SMB share listing & access",
                          f"{KALI} smbclient"),
    "snmpwalk": ToolSpec("snmpwalk", "snmpwalk", "enum", "SNMP OID walking",
                         f"{KALI} snmp", supports_proxy=False),
    "ldapsearch": ToolSpec("ldapsearch", "ldapsearch", "enum", "LDAP directory queries",
                           f"{KALI} ldap-utils"),
    "gobuster": ToolSpec("gobuster", "gobuster", "enum", "Directory/DNS/vhost brute forcing",
                         f"{KALI} gobuster"),
    "feroxbuster": ToolSpec("feroxbuster", "feroxbuster", "enum", "Recursive content discovery",
                            "cargo install feroxbuster"),
    "ffuf": ToolSpec("ffuf", "ffuf", "enum", "Fast web fuzzing",
                     "go install github.com/ffuf/ffuf/v2@latest"),
    "dirsearch": ToolSpec("dirsearch", "dirsearch", "enum", "Web path brute forcing",
                          f"{KALI} dirsearch"),
    "nbtscan": ToolSpec("nbtscan", "nbtscan", "enum", "NetBIOS name scanning",
                        f"{KALI} nbtscan", supports_proxy=False),
    # ---------------- vulnerability ----------------
    "searchsploit": ToolSpec("searchsploit", "searchsploit", "vuln", "Local Exploit-DB search",
                             f"{KALI} exploitdb", supports_proxy=False),
    "msfconsole": ToolSpec("metasploit", "msfconsole", "vuln", "Exploit modules & auxiliary scanners",
                           "curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > /tmp/msfinstall && chmod 755 /tmp/msfinstall && sudo /tmp/msfinstall",
                           supports_proxy=False, notes="Requires PostgreSQL: sudo msfdb init"),
    "openvas": ToolSpec("openvas", "gvm-cli", "vuln", "Greenbone/OpenVAS vulnerability management",
                        f"{KALI} gvm", supports_proxy=False),
    "nmap-vuln": ToolSpec("nmap vuln", "nmap", "vuln", "NSE vuln category scanning",
                          f"{KALI} nmap"),
    # ---------------- exploitation ----------------
    "sqlmap": ToolSpec("sqlmap", "sqlmap", "exploit", "SQL injection detection & exploitation",
                       f"{KALI} sqlmap"),
    "commix": ToolSpec("commix", "commix", "exploit", "OS command injection exploitation",
                       f"{KALI} commix"),
    "xsstrike": ToolSpec("XSStrike", "xsstrike", "exploit", "XSS fuzzing & payload generation",
                         f"{PIPX} xsstrike"),
    "dalfox": ToolSpec("dalfox", "dalfox", "exploit", "XSS scanner with DOM analysis",
                       "go install github.com/hahwul/dalfox/v2@latest"),
    "hydra": ToolSpec("hydra", "hydra", "exploit", "Online credential brute forcing",
                      f"{KALI} hydra"),
    "medusa": ToolSpec("medusa", "medusa", "exploit", "Parallel network login brute forcing",
                       f"{KALI} medusa"),
    "john": ToolSpec("john", "john", "exploit", "Offline password cracking",
                     f"{KALI} john"),
    "hashcat": ToolSpec("hashcat", "hashcat", "exploit", "GPU accelerated hash cracking",
                        f"{KALI} hashcat"),
    "crackmapexec": ToolSpec("crackmapexec", "crackmapexec", "exploit", "AD/SMB credential spraying",
                             f"{KALI} crackmapexec", aliases=["nxc", "netexec"]),
    "responder": ToolSpec("responder", "Responder.py", "exploit", "LLMNR/NBT-NS poisoning",
                          f"{KALI} responder", needs_root=True, supports_proxy=False),
    # ---------------- privesc ----------------
    "linpeas": ToolSpec("linpeas", "linpeas.sh", "privesc", "Linux privilege escalation audit",
                        "curl -L https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -o /opt/linpeas.sh",
                        supports_proxy=False),
    "winpeas": ToolSpec("winpeas", "winPEASx64.exe", "privesc", "Windows privilege escalation audit",
                        "Download from github.com/peass-ng/PEASS-ng/releases", supports_proxy=False),
    "linux-exploit-suggester": ToolSpec("les", "linux-exploit-suggester.sh", "privesc",
                                        "Kernel exploit suggester",
                                        "curl -L https://raw.githubusercontent.com/mzet-/linux-exploit-suggester/master/linux-exploit-suggester.sh -o /opt/les.sh",
                                        supports_proxy=False),
    "gtfobins": ToolSpec("gtfobins", "", "privesc", "SUID/sudo escape database (offline dataset)",
                         fallback="gtfobins-dataset", supports_proxy=False),
    # ---------------- post ----------------
    "chisel": ToolSpec("chisel", "chisel", "post", "TCP/UDP tunnelling over HTTP",
                       "go install github.com/jpillora/chisel@latest", supports_proxy=False),
    "ligolo": ToolSpec("ligolo", "ligolo-ng", "post", "Reverse tunnelling with TUN interface",
                       "Download from github.com/nicocha30/ligolo-ng/releases", supports_proxy=False),
    "ssh": ToolSpec("ssh", "ssh", "post", "Tunnels, port forwarding, SOCKS proxies",
                    f"{KALI} openssh-client", supports_proxy=False),
    "evil-winrm": ToolSpec("evil-winrm", "evil-winrm", "post", "WinRM shell for Windows hosts",
                           f"{KALI} evil-winrm"),
    # ---------------- utility ----------------
    "curl": ToolSpec("curl", "curl", "utility", "HTTP requests & proxy verification",
                     f"{KALI} curl"),
    "jq": ToolSpec("jq", "jq", "utility", "JSON parsing in pipelines", f"{KALI} jq",
                   supports_proxy=False),
    "proxychains4": ToolSpec("proxychains4", "proxychains4", "utility",
                             "Force non-proxy-aware tools through Tor",
                             f"{KALI} proxychains4", supports_proxy=False),
    "tor": ToolSpec("tor", "tor", "utility", "Anonymising overlay network",
                    f"{KALI} tor tor-geoipdb", supports_proxy=False),
    "torsocks": ToolSpec("torsocks", "torsocks", "utility", "LD_PRELOAD Tor wrapper",
                         f"{KALI} torsocks", supports_proxy=False),
}

# Fix the accidental walrus above by normalising the enum4linux-ng entry.
TOOLS["enum4linux-ng"] = ToolSpec(
    "enum4linux-ng", "enum4linux-ng", "enum",
    "Modernised SMB enumeration with JSON output",
    f"{KALI} enum4linux-ng", package="enum4linux-ng",
)


def get(name: str) -> Optional[ToolSpec]:
    return TOOLS.get(name) or next(
        (t for t in TOOLS.values() if name in (t.name, t.binary) or name in t.aliases), None
    )


def available() -> Dict[str, ToolSpec]:
    return {name: spec for name, spec in TOOLS.items() if spec.available()}


def missing() -> Dict[str, ToolSpec]:
    return {name: spec for name, spec in TOOLS.items() if not spec.available()}


def by_category(category: str) -> Dict[str, ToolSpec]:
    return {n: s for n, s in TOOLS.items() if s.category == category}


def install_plan() -> Dict[str, List[str]]:
    plan: Dict[str, List[str]] = {}
    for name, spec in missing().items():
        if spec.install:
            plan.setdefault(spec.install, []).append(name)
    return plan
