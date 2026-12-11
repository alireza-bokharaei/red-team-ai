"""Source, dependency and infrastructure-as-code review.

Black-box testing sees behaviour; it cannot see the line that caused it. This module reads
the client's repository and reports the things a scanner would miss and a reviewer would
take a day to find:

* **secrets in the tree** — committed keys, tokens and private keys, with the file and line
* **dangerous code patterns** — injection sinks, unsafe deserialisation, disabled TLS
  verification, weak hashing, shell invocation — each with a concrete replacement
* **dependency risk** — unpinned or end-of-life packages in requirements/npm manifests
* **infrastructure** — a root container, an open security group, a privileged pod, a
  secret written into an image

Every result carries ``file:line`` and, where it is mechanical, a **suggested fix line**, so
the engineering team can act without translating a paragraph into a change.

False positives are suppressed the way developers already expect: a ``nosec``-style comment
on the line, or an entry in ``.redstrike-ignore`` (``rule path`` or ``rule path:line``) with
an optional reason. A review tool that cries wolf gets switched off, so suppression has to
be one line of effort.

Pure Python, no external tooling, no network. Files are read with a size cap and binary
detection; the scanner never executes, imports or shells out to the code it inspects.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ..models import Finding, Phase, Severity

# --------------------------------------------------------------------------- #
#  What we look at
# --------------------------------------------------------------------------- #
#: Directories never worth reading: vendored dependencies produce noise, and vcs metadata
#: produces duplicate hits for every commit.
SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist",
             "build", ".next", ".mypy_cache", ".pytest_cache", "site-packages", "target",
             ".tox", "coverage", "bower_components", ".idea", ".vscode"}

TEXT_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php", ".java", ".kt", ".cs",
    ".rs", ".scala", ".sh", ".bash", ".ps1", ".sql", ".yml", ".yaml", ".json", ".toml",
    ".ini", ".conf", ".tf", ".tfvars", ".env", ".txt", ".md", ".dockerfile", ".cfg",
    ".properties", ".xml", ".pem", ".key", ".crt", ".pkl", ".jsp", ".vue", ".svelte",
}
SPECIAL_NAMES = {"Dockerfile", "Makefile", "docker-compose.yml", "docker-compose.yaml",
                ".env", ".env.local", ".env.production", ".npmrc", ".pypirc", "id_rsa",
                "requirements.txt", "Pipfile", "package.json", "go.mod", "composer.json"}

MAX_FILE_BYTES = 2_000_000
MAX_FILES = 20_000

# --------------------------------------------------------------------------- #
#  Rules
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    """One pattern, with the why and the replacement written by hand."""

    key: str
    title: str
    pattern: str
    severity: str
    why: str
    fix: str
    languages: Tuple[str, ...] = ()      # empty = every text file
    replace: str = ""                    # suggested replacement, if mechanical


SECRET_RULES: Sequence[Rule] = (
    Rule("aws_access_key", "AWS access key committed to the repository",
         r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "critical",
         "Anyone with read access to this repository — including a fork, a CI log or a "
         "leaked laptop — has a usable AWS credential.",
         "Revoke the key in IAM now, then read it from the environment or a secrets manager.",
         replace="os.environ['AWS_ACCESS_KEY_ID']"),
    Rule("private_key", "Private key committed to the repository",
         r"-----BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----", "critical",
         "A private key in version control is compromised the moment it is pushed. Rotation, "
         "not deletion, is the fix.",
         "Remove the key, regenerate the pair, and add a pre-commit hook that blocks key material."),
    Rule("generic_api_key", "API key or token hard-coded in source",
         r"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token)"
         r"\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "high",
         "A hard-coded credential cannot be rotated per environment and is visible to every "
         "developer, contractor and CI runner.",
         "Load it from the environment or a secrets manager, then rotate the value.",
         replace="os.environ['API_KEY']"),
    Rule("password_literal", "Password literal in source code",
         r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]", "high",
         "The password is shared by every deployment and cannot be changed without a release.",
         "Use a secrets manager and a per-environment value.", replace="os.environ['DB_PASSWORD']"),
    Rule("slack_token", "Service token committed to the repository",
         r"xox[baprs]-[0-9A-Za-z\-]{10,}", "critical",
         "A workspace token grants access to messages and files.",
         "Revoke the token in the app's settings and rotate it."),
    Rule("jwt_hardcoded", "JWT signing secret hard-coded in source",
         r"(?i)jwt[_-]?secret\s*[:=]\s*['\"][^'\"]{8,}['\"]", "critical",
         "Anyone with the signing secret can mint a valid token for any user, including admin.",
         "Generate the secret at deploy time and store it in the platform's secret store."),
)

CODE_RULES: Sequence[Rule] = (
    Rule("shell_true", "Shell invocation with untrusted input",
         r"subprocess\.(run|call|Popen|check_output)\([^)]*shell\s*=\s*True",
         "high", "With shell=True the string is interpreted by the shell, so a semicolon in a "
                "parameter becomes a second command.",
         "Pass an argument list and leave shell=False (the default).",
         ("py",), "subprocess.run(['prog', arg], check=True)"),
    Rule("os_system", "OS command built from a string",
         r"\bos\.(system|popen)\(", "high",
         "The command string is interpreted by the shell; any interpolated value is a "
         "command-injection point.",
         "Use subprocess with an argument list, or the standard library equivalent.",
         ("py",), "subprocess.run(['prog', '--flag', value], check=True)"),
    Rule("eval_exec", "Dynamic code evaluation",
         r"\b(eval|exec)\s*\(", "high",
         "Anything that reaches this call can run arbitrary code in your process.",
         "Replace with an explicit mapping (a dict of allowed operations) or a parser.", ("py",)),
    Rule("pickle_loads", "Unsafe deserialisation of untrusted data",
         r"pickle\.(loads?|Unpickler)\b|yaml\.load\((?![^)]*Loader)",
         "high", "Deserialising untrusted data with pickle or an unsafe YAML loader allows "
                 "arbitrary code execution.",
         "Use json, or yaml.safe_load, or a signed and versioned format.",
         ("py",), "yaml.safe_load(data)"),
    Rule("sql_concat", "SQL built by string concatenation",
         r"(?i)(execute|query)\s*\(\s*[\"'][^\"']*(select|insert|update|delete)[^\"']*[\"']\s*\+"
         r"|f[\"'][^\"']*(select|insert|update|delete)[^\"']*\{",
         "high", "The query text is assembled from variables, so a quote in the input changes "
                 "the query rather than being treated as data.",
         "Use parameterised queries: the driver separates the statement from the values.",
         ("py", "js", "php", "rb", "java"), "cursor.execute('... WHERE id = ?', (user_id,))"),
    Rule("tls_no_verify", "TLS certificate verification disabled",
         r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CERT_NONE|InsecureSkipVerify\s*:\s*true",
         "high", "Disabling verification makes every TLS connection on that code path "
                 "interceptable, which defeats the point of using TLS.",
         "Remove the flag and fix the trust chain instead: pin the CA, not the certificate.",
         (), "# do not pass verify=False"),
    Rule("weak_hash", "Weak hash function used for a security purpose",
         r"hashlib\.(md5|sha1)\b|MessageDigest\.getInstance\(\"(MD5|SHA-?1)\"\)",
         "medium", "MD5 and SHA-1 are broken for collision resistance and are far too fast for "
                   "password storage.",
         "Use SHA-256 or better for integrity; use bcrypt/argon2/scrypt for passwords.",
         (), "hashlib.sha256(data).hexdigest()"),
    Rule("random_secret", "Non-cryptographic randomness used for a security value",
         r"random\.(random|randint|choice)\([^)]*\)\s*(#.*)?$",
         "medium", "Python's random module is predictable once the seed is known; it must not "
                   "produce tokens, ids or password resets.",
         "Use the secrets module for anything an attacker must not guess.",
         ("py",), "secrets.token_urlsafe(32)"),
    Rule("debug_true", "Debug mode enabled in code",
         r"(?i)(DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)", "medium",
         "Debug mode exposes stack traces, source snippets and an interactive console if the "
         "framework provides one.",
         "Read the flag from the environment and never enable it in production.",
         (), "DEBUG = os.environ.get('DEBUG', '0') == '1'"),
    Rule("inner_html", "Raw HTML injection sink in the front end",
         r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(", "medium",
         "Assigning HTML from a variable is how client-side XSS becomes exploitable.",
         "Use textContent, or sanitise with a maintained library before rendering.",
         ("js", "jsx", "ts", "tsx", "vue", "svelte"), "el.textContent = value"),
    Rule("cors_wildcard", "Permissive cross-origin policy in code",
         r"(?i)access-control-allow-origin['\"]?\s*[:,]\s*['\"]\*['\"]", "high",
         "A wildcard origin lets any site read responses; combined with credentials it is an "
         "account-takeover primitive.",
         "Reflect only an explicit allow-list of your own origins.",
         (), "Access-Control-Allow-Origin: https://app.example"),
    Rule("hardcoded_ip", "Hard-coded internal address or bind to all interfaces",
         r"0\.0\.0\.0\s*[:,)]|host\s*=\s*['\"]0\.0\.0\.0['\"]", "low",
         "Binding to every interface publishes the service on all networks the host is on, "
         "including ones you forgot about.",
         "Bind to 127.0.0.1 or a specific private address; put a proxy in front.",
         (), "host='127.0.0.1'"),
)

IAC_RULES: Sequence[Rule] = (
    Rule("docker_root", "Container runs as root",
         r"^USER\s+root\s*$", "medium",
         "A container running as root turns any remote code execution into host-level risk if "
         "it can escape or mount anything.",
         "Create a non-root user and end the Dockerfile with USER appuser.",
         ("dockerfile", "dockerfile"),
         "USER appuser"),
    Rule("docker_add_remote", "Dockerfile pulls remote content with ADD",
         r"^ADD\s+https?://", "medium",
         "ADD of a remote URL downloads and extracts without checksum verification of the "
         "intent, and is not cached predictably.",
         "Use COPY for local files and RUN curl with an explicit checksum for remote ones.",
         ("dockerfile",), "COPY ./file /app/file"),
    Rule("docker_secret_env", "Secret baked into the image",
         r"(?i)^ENV\s+.*(PASSWORD|SECRET|TOKEN|API_KEY)\s*=", "high",
         "Image layers are permanent: the secret stays in the registry and in every cache.",
         "Pass secrets at runtime with --env-file from the orchestrator's secret store.",
         ("dockerfile",)),
    Rule("tf_open_cidr", "Security group open to the internet",
         r"cidr_blocks\s*=\s*\[\s*[\"']0\.0\.0\.0/0[\"']\s*\]", "high",
         "0.0.0.0/0 means every address on the internet, including the ones scanning you now.",
         "Restrict to the addresses that need access, or place the service behind a VPN.",
         ("tf",), 'cidr_blocks = ["203.0.113.0/24"]'),
    Rule("tf_public_acl", "Storage bucket or ACL set to public",
         r"(?i)(acl\s*=\s*[\"']public-read|publicly_accessible\s*=\s*true)", "high",
         "A public object store is the most common cause of large data leaks, and it is silent "
         "until someone finds the URL.",
         "Set private access and use signed URLs for sharing.",
         ("tf",), 'acl = "private"'),
    Rule("k8s_privileged", "Kubernetes container runs privileged",
         r"(?i)privileged\s*:\s*true", "high",
         "A privileged container has effectively the host's capabilities and can escape.",
         "Drop the flag, then add only the capabilities the workload needs.",
         ("yml", "yaml"), "privileged: false"),
    Rule("k8s_hostpath", "Kubernetes container mounts a host path",
         r"(?i)hostPath\s*:", "high",
         "A host path mount exposes the node's filesystem to the pod.",
         "Use a PersistentVolume or ConfigMap instead of the node's filesystem.",
         ("yml", "yaml")),
    Rule("k8s_latest_tag", "Container image uses the latest tag",
         r"image\s*:\s*[\w./:-]+:latest\b", "low",
         "The latest tag moves: two deployments of the same manifest can run different code.",
         "Pin a specific version or digest.", ("yml", "yaml")),
)

#: Packages that no longer receive security fixes, or that are dangerous by default.
EOL_PACKAGES = {
    "django<2.2": "Django 1.x and 2.0–2.1 are end of life and receive no security fixes.",
    "flask<1.0": "Flask below 1.0 has known issues and no support.",
    "pyyaml<5.1": "PyYAML below 5.1 used the unsafe load path by default.",
    "requests<2.20": "Requests below 2.20 has a known credential-leak issue on redirect.",
    "lodash<4.17.21": "lodash below 4.17.21 has prototype-pollution issues.",
    "express<4.17.3": "Express below 4.17.3 has open-redirect and header issues.",
}


@dataclass
class CodeFinding:
    """A review result before it becomes a Finding."""

    rule: str
    title: str
    severity: str
    path: str
    line: int
    snippet: str
    why: str
    fix: str
    suggestion: str = ""

    @property
    def location(self) -> str:
        return f"{self.path}:{self.line}"


@dataclass
class ReviewResult:
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[CodeFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "counts": self.counts,
            "findings": [finding.__dict__ for finding in self.findings],
            "errors": self.errors,
        }

    def to_findings(self) -> List[Finding]:
        """Convert to the framework's Finding objects so they flow into the report."""
        converted: List[Finding] = []
        for item in self.findings:
            converted.append(Finding(
                title=item.title,
                severity=Severity.parse(item.severity),
                phase=Phase.VULN_ANALYSIS,
                asset=item.location,
                description=f"{item.why}\n\nAt {item.location}:\n{item.snippet}",
                impact=item.why,
                remediation=(f"{item.fix}\n\nSuggested change: {item.suggestion}"
                             if item.suggestion else item.fix),
                evidence=f"{item.location}\n{item.snippet}",
                tool="codereview",
                confidence="high",
                tags=["code", "static", item.rule],
            ))
        return converted


# --------------------------------------------------------------------------- #
#  Scanning
# --------------------------------------------------------------------------- #
def _suppressed(rule: str, path: str, line: int, lines: Sequence[str],
                suppressions: Optional[set]) -> bool:
    """Honour ``nosec`` markers and .redstrike-ignore entries."""
    if suppressions:
        # An entry may name a file exactly, a line, or a directory prefix ("tests/").
        for entry in suppressions:
            rule_name, _, pattern = entry.partition(" ")
            if rule_name != rule or not pattern:
                continue
            if pattern == "*" or path == pattern or path.startswith(pattern.rstrip("/") + "/"):
                return True
            if pattern.startswith("*") and path.endswith(pattern[1:]):
                return True
    if 0 < line <= len(lines):
        text = lines[line - 1].lower()
        if "nosec" in text or "redstrike: ignore" in text:
            return True
    return False


def load_suppressions(root: Path) -> set:
    """Read .redstrike-ignore: one ``rule path[:line]`` per line, # starts a comment."""
    path = Path(root) / ".redstrike-ignore"
    if not path.exists():
        return set()
    entries = set()
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            entry = raw.split("#", 1)[0].strip()
            if entry:
                entries.add(entry)
    except OSError:
        return set()
    return entries


def _is_text(path: Path) -> bool:
    suffix = path.suffix.lower().lstrip(".")
    if path.suffix.lower() in TEXT_SUFFIXES or suffix in TEXT_SUFFIXES:
        return True
    return path.name in SPECIAL_NAMES or path.name.lower().startswith("dockerfile")


def _language(path: Path) -> str:
    if path.name.lower().startswith("dockerfile"):
        return "dockerfile"
    return path.suffix.lower().lstrip(".")


def _iter_files(root: Path) -> Iterable[Path]:
    seen = 0
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        seen += 1
        if seen > MAX_FILES:
            return
        yield path


def _redact(value: str) -> str:
    """Never copy a live secret into a report. Show enough to locate it, not to use it."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * max(4, len(value) - 8) + value[-4:]


def _scan_text(path: Path, relative: str, rules: Sequence[Rule], suppressions=None) -> List[CodeFinding]:
    findings: List[CodeFinding] = []
    language = _language(path)
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    if len(content.encode("utf-8", "ignore")) > MAX_FILE_BYTES:
        return findings

    lines = content.splitlines()
    for rule in rules:
        if rule.languages and language not in rule.languages and path.name.lower() not in rule.languages:
            continue
        try:
            compiled = re.compile(rule.pattern, re.MULTILINE)
        except re.error:
            continue
        for match in compiled.finditer(content):
            line_number = content.count("\n", 0, match.start()) + 1
            snippet = match.group(0).strip()
            # credential rules must mask the value itself, keeping only the key name
            if rule in SECRET_RULES:
                key_name = re.match(r"[A-Za-z_][\w\-]*", snippet)
                literal = re.search(r"['\"]([^'\"]{6,})['\"]", snippet)
                if key_name and literal:
                    snippet = (f"{key_name.group(0)}{snippet[key_name.end():literal.start()]}"
                               f"\"{_redact(literal.group(1))}\"")
                elif len(snippet) > 12:
                    snippet = _redact(snippet)
            if _suppressed(rule.key, relative, line_number, lines, suppressions):
                continue
            findings.append(CodeFinding(
                rule=rule.key, title=rule.title, severity=rule.severity,
                path=relative, line=line_number, snippet=snippet[:200],
                why=rule.why, fix=rule.fix, suggestion=rule.replace,
            ))
    return findings


def _scan_dependencies(root: Path, result: ReviewResult) -> None:
    """Flag end-of-life or dangerously old pins in manifest files."""
    from ..utils import version_less_than  # local helper; falls back to string compare

    for name in ("requirements.txt", "Pipfile", "package.json", "go.mod"):
        path = root / name
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            result.errors.append(f"{name}: {exc}")
            continue
        lowered = text.lower()
        for spec, reason in EOL_PACKAGES.items():
            package, _, boundary = spec.partition("<")
            if package in lowered:
                match = re.search(rf"{re.escape(package)}[=~>=<\s]+([0-9][0-9.]*)", lowered)
                if match and version_less_than(match.group(1), boundary):
                    result.findings.append(CodeFinding(
                        rule="eol_dependency", title=f"End-of-life dependency: {package} {match.group(1)}",
                        severity="high" if package in ("django", "lodash", "express") else "medium",
                        path=name, line=text[:match.start()].count("\n") + 1,
                        snippet=f"{package}=={match.group(1)}",
                        why=reason, fix="Upgrade to a supported release and re-run the tests.",
                        suggestion=f"{package}>={boundary}",
                    ))


def review_tree(root: Path) -> ReviewResult:
    """Scan a directory. Never raises: unreadable files are reported, not fatal."""
    root = Path(root)
    result = ReviewResult(root=str(root))
    suppressions = load_suppressions(root) if root.is_dir() else set()
    if not root.exists():
        result.errors.append(f"{root} does not exist")
        return result
    if root.is_file():
        result.files_scanned = 1
        result.findings.extend(_scan_text(root, root.name, SECRET_RULES + CODE_RULES,
                                          suppressions))
        return result

    for path in _iter_files(root):
        if not _is_text(path):
            result.files_skipped += 1
            continue
        try:
            relative = str(path.relative_to(root))
        except ValueError:
            relative = path.name
        if path.suffix.lower() in (".md", ".txt", ".rst"):
            # Prose quotes insecure code on purpose; only credential patterns are meaningful.
            rules = list(SECRET_RULES)
        else:
            rules = list(SECRET_RULES) + list(CODE_RULES) + list(IAC_RULES)
        result.files_scanned += 1
        result.findings.extend(_scan_text(path, relative, rules, suppressions))

    _scan_dependencies(root, result)
    # stable ordering: worst first, then file, then line
    weight = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.findings.sort(key=lambda f: (weight.get(f.severity, 9), f.path, f.line))
    return result


def summarise(result: ReviewResult) -> Dict[str, object]:
    """Short payload for the report and the CLI."""
    counts = result.counts
    total = len(result.findings)
    by_rule: Dict[str, int] = {}
    for finding in result.findings:
        by_rule[finding.title] = by_rule.get(finding.title, 0) + 1
    return {
        "root": result.root,
        "files_scanned": result.files_scanned,
        "counts": counts,
        "total": total,
        "top_rules": sorted(by_rule.items(), key=lambda kv: kv[1], reverse=True)[:8],
        "headline": (
            "No issues found in the reviewed code. That is unusual: treat it as a prompt to "
            "confirm the scan covered the right paths."
            if total == 0 else
            f"{total} issue{'s' if total != 1 else ''} in {result.files_scanned} files "
            f"({counts['critical']} critical, {counts['high']} high). "
            f"Each one names the file, the line and the change to make."
        ),
        "errors": result.errors,
    }
