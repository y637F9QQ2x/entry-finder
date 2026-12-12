"""Exception types raised on purpose by the core."""

from __future__ import annotations

__all__ = ["Cancelled", "EntryFinderError", "ModelError", "ParseError"]


class EntryFinderError(Exception):
    """Base class of every error the core raises deliberately."""


class ParseError(EntryFinderError, ValueError):
    """Malformed, truncated or oversized input: header bytes, JSON documents, call descriptors."""


class Cancelled(ParseError):
    """A scan stopped because the caller's ``cancelled`` callback asked it to."""


class ModelError(EntryFinderError, ValueError):
    """A model, pattern or limit was constructed with an invalid field value."""
