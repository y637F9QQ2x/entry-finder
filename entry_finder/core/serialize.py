"""JSON round trip of results (stored in the view's metadata and exported by the plugin).

Two documents exist.  ``{"format": "entry-finder/1", "entries": [...]}``
holds one object per :class:`~.models.EntryPoint` (:func:`dumps_results`,
:func:`loads_results`).  ``entry-finder/2`` adds a ``"run"`` object that
describes the search (:class:`SearchRecord`: mode, threshold, where it
started, the binary, notes and changes), so that a stored search can be
shown exactly as it was reported (:func:`dumps_record`, :func:`loads_record`,
which also reads version 1).  The writers produce a canonical form (sorted
keys, no whitespace, ASCII only); the readers validate strictly and raise
only :class:`ParseError`.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .errors import EntryFinderError, ParseError
from .models import EntryPoint

__all__ = ["FORMAT_ID", "FORMAT_ID_V2", "MAX_DOCUMENT", "MAX_ENTRIES", "SearchRecord", "dumps_record",
           "dumps_results", "entry_from_dict", "entry_to_dict", "loads_record", "loads_results"]

FORMAT_ID = "entry-finder/1"
FORMAT_ID_V2 = "entry-finder/2"
MAX_LINES = 64
MAX_LINE = 1024
_MODES = ("", "annotate", "report")
_RUN_FIELDS = frozenset({"mode", "threshold", "root", "binary", "notes", "changes", "view"})
MAX_DOCUMENT = 1 << 20
MAX_ENTRIES = 64
MAX_INT_DIGITS = 24
_REQUIRED = ("addr", "kind", "name", "prototype", "confidence")
_OPTIONAL = ("crt", "evidence", "alternatives", "current_name", "pattern", "parent")
_FIELDS = frozenset(_REQUIRED + _OPTIONAL)


def entry_to_dict(entry: EntryPoint) -> Dict[str, Any]:
    if not isinstance(entry, EntryPoint):
        raise ParseError(f"expected an EntryPoint, not {type(entry).__name__}")
    data: Dict[str, Any] = {
        "addr": entry.addr, "kind": entry.kind, "name": entry.name, "prototype": entry.prototype,
        "confidence": entry.confidence, "crt": entry.crt, "evidence": list(entry.evidence),
        "alternatives": list(entry.alternatives), "current_name": entry.current_name, "pattern": entry.pattern,
    }
    if entry.parent is not None:
        data["parent"] = entry.parent
    return data


def dumps_results(entries: Sequence[EntryPoint]) -> str:
    if isinstance(entries, (str, bytes)) or not isinstance(entries, (list, tuple)):
        raise ParseError("entries must be a list or tuple of EntryPoint objects")
    if len(entries) > MAX_ENTRIES:
        raise ParseError(f"more than {MAX_ENTRIES} entries")
    document = {"format": FORMAT_ID, "entries": [entry_to_dict(e) for e in entries]}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _no_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _bounded_int(text: str) -> int:
    digits = text.lstrip("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ParseError("integer literal too long")
    return int(text)


def _reject_constant(text: str) -> Any:
    raise ParseError(f"{text} is not allowed")


def _expect(value: Any, kind: Union[type, Tuple[type, ...]], what: str) -> Any:
    if isinstance(value, bool) and kind is not bool:
        raise ParseError(f"{what} must not be a boolean")
    if not isinstance(value, kind):
        raise ParseError(f"{what} has the wrong type ({type(value).__name__})")
    return value


def entry_from_dict(data: Any, *, index: int = 0) -> EntryPoint:
    what = f"entry #{index}"
    _expect(data, dict, what)
    unknown = sorted(set(data) - _FIELDS)
    if unknown:
        raise ParseError(f"{what} has unknown fields: {', '.join(unknown)}")
    missing = [key for key in _REQUIRED if key not in data]
    if missing:
        raise ParseError(f"{what} lacks {', '.join(missing)}")
    confidence = _expect(data["confidence"], (int, float), f"{what}.confidence")
    if not math.isfinite(confidence):
        raise ParseError(f"{what}.confidence is not finite")
    evidence = _expect(data.get("evidence", []), list, f"{what}.evidence")
    alternatives = _expect(data.get("alternatives", []), list, f"{what}.alternatives")
    for item in evidence:
        _expect(item, str, f"{what}.evidence item")
    for item in alternatives:
        _expect(item, int, f"{what}.alternatives item")
    parent = data.get("parent")
    if parent is not None:
        _expect(parent, int, f"{what}.parent")
    try:
        return EntryPoint(
            addr=_expect(data["addr"], int, f"{what}.addr"), kind=_expect(data["kind"], str, f"{what}.kind"),
            name=_expect(data["name"], str, f"{what}.name"),
            prototype=_expect(data["prototype"], str, f"{what}.prototype"), confidence=confidence,
            crt=_expect(data.get("crt", ""), str, f"{what}.crt"), evidence=tuple(evidence),
            alternatives=tuple(alternatives), current_name=_expect(data.get("current_name", ""), str,
                                                                   f"{what}.current_name"),
            pattern=_expect(data.get("pattern", ""), str, f"{what}.pattern"), parent=parent)
    except EntryFinderError as exc:
        if isinstance(exc, ParseError):
            raise
        raise ParseError(f"{what}: {exc}") from None


def _parse_document(text: Union[str, bytes, bytearray]) -> Any:
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_DOCUMENT:
            raise ParseError(f"the document is larger than {MAX_DOCUMENT} bytes")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParseError(f"the document is not UTF-8: {exc.reason}") from None
    if not isinstance(text, str):
        raise ParseError(f"expected a JSON string, not {type(text).__name__}")
    if len(text) > MAX_DOCUMENT:
        raise ParseError(f"the document is larger than {MAX_DOCUMENT} characters")
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_int=_bounded_int,
                              parse_constant=_reject_constant)
    except ParseError:
        raise
    except (ValueError, RecursionError) as exc:  # json.JSONDecodeError is a ValueError
        raise ParseError(f"invalid JSON: {type(exc).__name__}") from None
    return _expect(document, dict, "the document")


def _entries(document: Dict[str, Any]) -> Tuple[EntryPoint, ...]:
    entries = _expect(document["entries"], list, "entries")
    if len(entries) > MAX_ENTRIES:
        raise ParseError(f"more than {MAX_ENTRIES} entries")
    return tuple(entry_from_dict(item, index=index) for index, item in enumerate(entries))


def loads_results(text: Union[str, bytes, bytearray]) -> Tuple[EntryPoint, ...]:
    """Parse a document written by :func:`dumps_results` (strict)."""
    document = _parse_document(text)
    if set(document) != {"format", "entries"}:
        raise ParseError("the document must have exactly the keys 'format' and 'entries'")
    if document["format"] != FORMAT_ID:
        raise ParseError("unsupported document format " + repr(document["format"])[:80])
    return _entries(document)


# --------------------------------------------------------------------------- search records (version 2)


def _check_line(value: Any, what: str) -> str:
    _expect(value, str, what)
    if len(value) > MAX_LINE or "\x00" in value:
        raise ParseError(f"{what} is longer than {MAX_LINE} characters or contains a NUL character")
    return value


def _check_lines(value: Any, what: str) -> Tuple[str, ...]:
    if isinstance(value, tuple):
        value = list(value)
    _expect(value, list, what)
    if len(value) > MAX_LINES:
        raise ParseError(f"{what} has more than {MAX_LINES} lines")
    return tuple(_check_line(item, f"{what} item") for item in value)


@dataclass(frozen=True)
class SearchRecord:
    """A stored search: its entries and how it ran.

    ``mode`` is ``"annotate"``, ``"report"`` or ``""`` (unknown, version 1);
    ``threshold`` the minimum confidence for annotation (``None``: unknown);
    ``root`` where the search started; ``binary`` the header line; ``notes``
    and ``changes`` the report's lists; ``view`` the file name.
    """

    entries: Tuple[EntryPoint, ...] = ()
    mode: str = ""
    threshold: Optional[float] = None
    root: str = ""
    binary: str = ""
    notes: Tuple[str, ...] = ()
    changes: Tuple[str, ...] = ()
    view: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.entries, tuple) or not all(isinstance(e, EntryPoint) for e in self.entries):
            raise ParseError("SearchRecord.entries must be a tuple of EntryPoint objects")
        if len(self.entries) > MAX_ENTRIES:
            raise ParseError(f"more than {MAX_ENTRIES} entries")
        if self.mode not in _MODES:
            raise ParseError("SearchRecord.mode must be 'annotate', 'report' or ''")
        if self.threshold is not None:
            _expect(self.threshold, (int, float), "SearchRecord.threshold")
            if not math.isfinite(self.threshold) or not 0.0 <= self.threshold <= 1.0:
                raise ParseError("SearchRecord.threshold must be a number in 0..1")
        for name in ("root", "binary", "view"):
            _check_line(getattr(self, name), f"SearchRecord.{name}")
        object.__setattr__(self, "notes", _check_lines(self.notes, "SearchRecord.notes"))
        object.__setattr__(self, "changes", _check_lines(self.changes, "SearchRecord.changes"))

    @property
    def accepted(self) -> Tuple[EntryPoint, ...]:
        """The entries at or above the threshold (all of them when it is unknown)."""
        if self.threshold is None:
            return self.entries
        return tuple(e for e in self.entries if e.confidence >= self.threshold)

    @property
    def below(self) -> Tuple[EntryPoint, ...]:
        if self.threshold is None:
            return ()
        return tuple(e for e in self.entries if e.confidence < self.threshold)


def dumps_record(record: SearchRecord) -> str:
    """The ``entry-finder/2`` document of ``record`` (canonical JSON)."""
    if not isinstance(record, SearchRecord):
        raise ParseError(f"expected a SearchRecord, not {type(record).__name__}")
    run: Dict[str, Any] = {"mode": record.mode, "root": record.root, "binary": record.binary,
                           "notes": list(record.notes), "changes": list(record.changes), "view": record.view,
                           "threshold": record.threshold}
    document = {"format": FORMAT_ID_V2, "entries": [entry_to_dict(e) for e in record.entries], "run": run}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def loads_record(text: Union[str, bytes, bytearray]) -> SearchRecord:
    """Parse an ``entry-finder/2`` document, or an ``entry-finder/1`` one (whose run is unknown)."""
    document = _parse_document(text)
    form = document.get("format")
    if form == FORMAT_ID:
        if set(document) != {"format", "entries"}:
            raise ParseError("the document must have exactly the keys 'format' and 'entries'")
        return SearchRecord(entries=_entries(document))
    if form != FORMAT_ID_V2:
        raise ParseError("unsupported document format " + repr(form)[:80])
    if set(document) != {"format", "entries", "run"}:
        raise ParseError("the document must have exactly the keys 'format', 'entries' and 'run'")
    run = _expect(document["run"], dict, "run")
    unknown = sorted(set(run) - _RUN_FIELDS)
    if unknown:
        raise ParseError(f"run has unknown fields: {', '.join(unknown)}")
    threshold = run.get("threshold")
    if threshold is not None:
        _expect(threshold, (int, float), "run.threshold")
    return SearchRecord(entries=_entries(document), mode=_check_line(run.get("mode", ""), "run.mode"),
                        threshold=threshold, root=run.get("root", ""), binary=run.get("binary", ""),
                        notes=_check_lines(run.get("notes", []), "run.notes"),
                        changes=_check_lines(run.get("changes", []), "run.changes"), view=run.get("view", ""))
