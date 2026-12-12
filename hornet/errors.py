"""Exception hierarchy for Hornet."""
from __future__ import annotations


class HornetError(Exception):
    """Base class for every framework error."""


class ConfigError(HornetError):
    """Invalid or missing configuration."""


class ScopeViolation(HornetError):
    """Target is outside the authorised scope."""


class AuthorizationError(HornetError):
    """Operator did not confirm authorisation."""


class ToolMissing(HornetError):
    """A required external binary is not installed."""


class ToolFailed(HornetError):
    """An external tool returned a failure code."""

    def __init__(self, tool: str, returncode: int, stderr: str = "") -> None:
        self.tool = tool
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"{tool} exited with {returncode}: {stderr.strip()[:400]}")


class TorError(HornetError):
    """Tor daemon, control port or circuit failure."""


class PhaseError(HornetError):
    """A phase could not complete."""
