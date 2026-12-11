"""Red-team phase agents (the ten-phase lifecycle)."""
from .base_recon import ReconAgent
from .cover_tracks import CoverTracksAgent
from .enumerate import EnumerationAgent
from .exploitation import ExploitationAgent
from .persistence import PersistenceAgent
from .privesc import PrivescAgent
from .remediation import RemediationAgent
from .reporting import ReportingAgent
from .scan import ScanAgent
from .vuln_analysis import VulnAnalysisAgent

__all__ = [
    "ReconAgent",
    "ScanAgent",
    "EnumerationAgent",
    "VulnAnalysisAgent",
    "ExploitationAgent",
    "PrivescAgent",
    "PersistenceAgent",
    "CoverTracksAgent",
    "ReportingAgent",
    "RemediationAgent",
]
