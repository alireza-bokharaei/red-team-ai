"""RedStrike — multi-agent red team operations framework.

Authorised security testing only. Every active action is gated behind explicit
authorisation and scope validation; see README.md for the rules of engagement.
"""
from .config import Config, TorConfig, ScopeConfig, RuntimeConfig, AIConfig, ReportConfig
from .models import Campaign, Finding, Host, Port, Phase, Severity, Target
from .orchestrator import Orchestrator, PROFILES, resolve_phases
from .scope import ScopeGuard

__version__ = "2.6.0"

__all__ = [
    "Config",
    "TorConfig",
    "ScopeConfig",
    "RuntimeConfig",
    "AIConfig",
    "ReportConfig",
    "Campaign",
    "Finding",
    "Host",
    "Port",
    "Phase",
    "Severity",
    "Target",
    "Orchestrator",
    "ScopeGuard",
    "PROFILES",
    "resolve_phases",
    "__version__",
]
