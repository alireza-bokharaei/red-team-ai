"""Exception hierarchy for RedStrike."""
from __future__ import annotations


class RedStrikeError(Exception):
    """Base class for every framework error."""


class ConfigError(RedStrikeError):
    """Invalid or missing configuration."""


class ScopeViolation(RedStrikeError):
    """Target is outside the authorised scope."""


class AuthorizationError(RedStrikeError):
    """Operator did not confirm authorisation."""


class ToolMissing(RedStrikeError):
    """A required external binary is not installed."""


class ToolFailed(RedStrikeError):
    """An external tool returned a failure code."""

    def __init__(self, tool: str, returncode: int, stderr: str = "") -> None:
        self.tool = tool
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"{tool} exited with {returncode}: {stderr.strip()[:400]}")


class TorError(RedStrikeError):
    """Tor daemon, control port or circuit failure."""


class PhaseError(RedStrikeError):
    """A phase could not complete."""
