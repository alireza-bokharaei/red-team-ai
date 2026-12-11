"""Configuration loading & defaults for RedStrike."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

try:  # PyYAML is a declared dependency but degrade gracefully
    import yaml
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]


DEFAULT_CONFIG_PATH = Path(
    os.environ.get("REDSTRIKE_CONFIG", Path.home() / ".redstrike" / "config.yaml")
)


@dataclass
class TorConfig:
    enabled: bool = False
    socks_host: str = "127.0.0.1"
    socks_port: int = 9050
    control_port: int = 9051
    control_password: str = ""
    rotate_every: int = 10          # requests between NEWNYM calls
    rotate_seconds: float = 0.0
    check_url: str = "https://check.torproject.org/api/ip"
    require_tor: bool = True        # abort traffic if Tor circuit is not confirmed
    stream_isolation: bool = True
    bridges: str = ""
    strict_nodes: str = ""

    @property
    def socks_url(self) -> str:
        return f"socks5h://{self.socks_host}:{self.socks_port}"

    @property
    def http_proxy(self) -> str:
        return f"http://{self.socks_host}:{self.socks_port}"


@dataclass
class ScopeConfig:
    domains: List[str] = field(default_factory=list)
    authorization_ref: str = ""
    ip_ranges: List[str] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    allow_external: bool = False
    max_hosts: int = 256


@dataclass
class RuntimeConfig:
    workspace: str = "engagements"
    rate_limit: float = 0.0          # seconds between requests
    burst: int = 60                  # token bucket capacity per host in the job queue
    max_retries: int = 3             # attempts before a queued job is marked failed
    heartbeat_timeout: int = 300     # seconds before an abandoned job is requeued
    timeout: int = 300
    threads: int = 10
    dry_run: bool = False
    non_interactive: bool = True
    allow_active_exploitation: bool = False
    require_authorization: bool = True
    user_agent: str = "Mozilla/5.0 (X11; Linux x86_64) RedStrike/2.0"
    max_output_bytes: int = 2_000_000


@dataclass
class AIConfig:
    enabled: bool = False
    provider: str = "local"          # local | openai | azure | groq | custom
    model: str = ""                  # empty -> auto-detect from the local backend
    api_key: str = ""
    base_url: str = ""               # empty -> auto-discover a local server
    temperature: float = 0.2
    max_tokens: int = 1800
    offline_fallback: bool = True
    autodiscover: bool = True        # scan localhost for Ollama/llama.cpp/LM Studio
    skills_pack: bool = True         # feed the curated skills library into the prompt


@dataclass
class DashboardConfig:
    enabled: bool = True
    host: str = "0.0.0.0"
    port: int = 8787
    refresh_seconds: int = 3
    token: str = ""
    auth_token: str = ""             # alias kept for clarity


@dataclass
class RunnerConfig:
    """Terminal multiplexing for parallel phase execution."""
    max_workers: int = 4
    backend: str = "thread"          # thread | tmux | screen
    session_name: str = "redstrike"
    keep_tmux: bool = True
    isolate_phases: bool = True


@dataclass
class C2Config:
    """Depth-of-access validation (blue-team telemetry exercise)."""
    enabled: bool = False
    operator_host: str = "127.0.0.1"
    port: int = 8443
    tls: bool = True
    heartbeat_seconds: int = 15
    jitter: float = 0.3
    max_session_minutes: int = 45
    allow_shell: bool = False        # shell is opt-in per session, never a backdoor
    self_cleanup: bool = True
    label_prefix: str = "RS-VALIDATION"
    require_authorization: bool = True


@dataclass
class ReportConfig:
    formats: List[str] = field(default_factory=lambda: ["html", "json", "md"])
    company: str = "RedStrike Security"
    client: str = ""
    classification: str = "CONFIDENTIAL"
    logo: str = ""
    theme: str = "midnight"
    include_evidence: bool = True
    include_commands: bool = True


@dataclass
class Config:
    tor: TorConfig = field(default_factory=TorConfig)
    scope: ScopeConfig = field(default_factory=ScopeConfig)
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    ai: AIConfig = field(default_factory=AIConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    runner: RunnerConfig = field(default_factory=RunnerConfig)
    c2: C2Config = field(default_factory=C2Config)
    tools: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ #
    def to_dict(self) -> Dict[str, Any]:
        """Serialise every section. Used by backup, --json output and the dashboard."""
        from dataclasses import asdict

        return {
            "tor": asdict(self.tor),
            "scope": asdict(self.scope),
            "runtime": asdict(self.runtime),
            "ai": asdict(self.ai),
            "report": asdict(self.report),
            "dashboard": asdict(self.dashboard),
            "runner": asdict(self.runner),
            "c2": asdict(self.c2),
            "tools": self.tools,
        }

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "Config":
        path = Path(path) if path else DEFAULT_CONFIG_PATH
        data: Dict[str, Any] = {}
        if path.exists() and yaml is not None:
            with path.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        config = cls.from_dict(data)
        config._apply_env()
        config.raw = data
        return config

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Config":
        def build(dc_cls, section: Dict[str, Any]):
            fields = {f for f in dc_cls.__dataclass_fields__}
            return dc_cls(**{k: v for k, v in (section or {}).items() if k in fields})

        return cls(
            tor=build(TorConfig, data.get("tor", {})),
            scope=build(ScopeConfig, data.get("scope", {})),
            runtime=build(RuntimeConfig, data.get("runtime", {})),
            ai=build(AIConfig, data.get("ai", {})),
            report=build(ReportConfig, data.get("report", {})),
            dashboard=build(DashboardConfig, data.get("dashboard", {})),
            runner=build(RunnerConfig, data.get("runner", {})),
            c2=build(C2Config, data.get("c2", {})),
            tools=data.get("tools", {}) or {},
            raw=data,
        )

    def _apply_env(self) -> None:
        """Environment variables win over the config file.

        REDSTRIKE_TOR=1            enable Tor
        REDSTRIKE_DRY_RUN=1        plan only, never execute
        REDSTRIKE_AI_KEY=...       provider API key
        REDSTRIKE_AI_MODEL=...     model override
        REDSTRIKE_WORKSPACE=dir    output directory
        """
        env = os.environ
        if env.get("REDSTRIKE_TOR", "").lower() in {"1", "true", "yes", "on"}:
            self.tor.enabled = True
        if env.get("REDSTRIKE_DRY_RUN", "").lower() in {"1", "true", "yes", "on"}:
            self.runtime.dry_run = True
        if env.get("REDSTRIKE_AI_KEY"):
            self.ai.api_key = env["REDSTRIKE_AI_KEY"]
            self.ai.enabled = True
        if env.get("REDSTRIKE_AI_MODEL"):
            self.ai.model = env["REDSTRIKE_AI_MODEL"]
        if env.get("REDSTRIKE_AI_BASE_URL"):
            self.ai.base_url = env["REDSTRIKE_AI_BASE_URL"]
        if env.get("REDSTRIKE_WORKSPACE"):
            self.runtime.workspace = env["REDSTRIKE_WORKSPACE"]
        if env.get("REDSTRIKE_TOR_PASSWORD"):
            self.tor.control_password = env["REDSTRIKE_TOR_PASSWORD"]

    def proxy_dict(self) -> Optional[Dict[str, str]]:
        if not self.tor.enabled:
            return None
        url = self.tor.socks_url
        return {"http": url, "https": url}

    def as_dict(self) -> Dict[str, Any]:
        from dataclasses import asdict

        return asdict(self)


TEMPLATE_CONFIG = """\
# RedStrike configuration
tor:
  enabled: true
  socks_host: 127.0.0.1
  socks_port: 9050
  control_port: 9051
  control_password: ""        # set CookieAuthentication or a HashedControlPassword
  rotate_every: 10            # request count between identity switches
  rotate_seconds: 0           # optional time based rotation
  require_tor: true           # refuse to leak traffic if Tor is down
  stream_isolation: true

scope:
  domains: []
  authorization_ref: ""       # written authorisation reference, printed on the report
  ip_ranges: []
  excluded: []
  allow_external: false
  max_hosts: 256

runtime:
  workspace: engagements
  timeout: 300
  threads: 10
  dry_run: false
  allow_active_exploitation: false
  require_authorization: true
  user_agent: "Mozilla/5.0 (X11; Linux x86_64) RedStrike/2.0"

ai:
  enabled: false
  provider: local              # local | openai | groq | custom (any OpenAI-compatible API)
  model: ""                    # empty = auto-detect from the local server
  api_key: ""
  base_url: ""                 # empty = auto-discover ollama / llama.cpp / lmstudio / vllm
  temperature: 0.2
  offline_fallback: true
  autodiscover: true
  skills_pack: true

dashboard:
  enabled: true
  host: 0.0.0.0                 # 127.0.0.1 to keep it local only
  port: 8787
  refresh_seconds: 3
  token: ""                     # optional shared secret for the dashboard API

runner:
  max_workers: 4
  backend: thread               # thread | tmux | screen
  session_name: redstrike
  keep_tmux: true

c2:
  enabled: false                # requires explicit authorisation + scope entries
  operator_host: 127.0.0.1
  port: 8443
  tls: true
  heartbeat_seconds: 15
  jitter: 0.3
  max_session_minutes: 45
  allow_shell: false            # opt-in per session
  self_cleanup: true
  label_prefix: RS-VALIDATION

report:
  formats: [html, json, md]
  company: RedStrike Security
  client: ""
  classification: CONFIDENTIAL
  theme: midnight
  include_evidence: true
  include_commands: true
"""


def write_default_config(path: Path = DEFAULT_CONFIG_PATH, force: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not force:
        return path
    path.write_text(TEMPLATE_CONFIG, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path
