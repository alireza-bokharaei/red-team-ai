"""Optional AI analysis layer (local-first, offline capable)."""
from .analyst import AIAnalyst, AnalystResult
from .backend import Backend, discover, resolve, chat
from . import skills

__all__ = ["AIAnalyst", "AnalystResult", "Backend", "discover", "resolve", "chat", "skills"]
