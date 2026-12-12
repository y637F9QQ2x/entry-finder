"""Pure-Python core of Main Finder: models, recognizer tables, matcher, header parsers.

Nothing in this package imports Binary Ninja; it only uses the standard library.
"""

from __future__ import annotations

from .crt_patterns import DEFAULT_PATTERNS, Hop, Pattern, pattern_from_pairs
from .errors import Cancelled, EntryFinderError, ModelError, ParseError
from .matcher import MatchReport, analyze, find_entry_points, match_crt
from .models import BinaryInfo, Call, EntryPoint, Limits, Ref, param, parse_calls
from .prototypes import PROTOTYPES

__all__ = [
    "DEFAULT_PATTERNS",
    "PROTOTYPES",
    "BinaryInfo",
    "Call",
    "Cancelled",
    "EntryFinderError",
    "EntryPoint",
    "Hop",
    "Limits",
    "MatchReport",
    "ModelError",
    "ParseError",
    "Pattern",
    "Ref",
    "analyze",
    "find_entry_points",
    "match_crt",
    "param",
    "parse_calls",
    "pattern_from_pairs",
]
