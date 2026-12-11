"""Depth-of-access validation: labelled, time-boxed C2 channel for purple-team work."""
from .payloads import PayloadSet, Artefact, build
from .server import ValidationServer, Session, self_signed_cert

__all__ = ["PayloadSet", "Artefact", "build", "ValidationServer", "Session", "self_signed_cert"]
