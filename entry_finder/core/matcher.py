"""Walk call chains from an entry point and match them against the recognizer tables.

The input is the list of calls made by the entry function (the
``list[tuple[str, list]]`` of :func:`match_crt`, or :class:`Call` objects),
optionally with inline call lists for the callees, and/or a *resolver* that
returns the calls of any function on demand.  Resolution is lazy and capped,
so only the few functions on the start-up path are ever analyzed.

Each pattern yields candidate entry points with a confidence; candidates for
the same role (slot) are merged when they agree and penalized when they
compete.  Everything is deterministic: no set or dict iteration order, no
randomness, no global state.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .crt_patterns import (DEFAULT_PATTERNS, IMAGE_BASE, PICK_FIRST, ROOT_ENTRY, ROOT_FOUND, ROOT_NAMED, SELF_NAMES,
                           Hop, Pattern, coerce_patterns, is_crt_helper, is_fn_vtable, is_runtime_stub)
from .errors import Cancelled, ModelError, ParseError
from .models import (DEFAULT_LIMITS, KIND_DLLMAIN, KIND_DRIVERENTRY, KIND_GO_MAIN, KIND_MAIN, KINDS,
                     MAX_ALTERNATIVES, MAX_EVIDENCE, MAX_EVIDENCE_LENGTH, SLOT_ORDER, BinaryInfo, Call, EntryPoint,
                     Limits, Ref, check_address, kind_slot, parse_calls, to_ref)
from .names import is_auto_name, normalize, rust_v0_has_path
from .prototypes import MAIN_APPLE, canonical_name, prototype
from .report import best_entry, kind_label

__all__ = ["MatchReport", "analyze", "find_entry_points", "match_crt"]

#: Confidence of an entry point named by the Mach-O LC_MAIN load command.
HEADER_CONFIDENCE = 0.9
#: Confidence when the entry function itself carries a user entry name.
SELF_CONFIDENCE = 0.97
#: Confidence of Go's main.main as named by the pclntab (runtime metadata, not a symbol).
PCLNTAB_CONFIDENCE = 0.95
#: A DLL or driver entry function without a C-runtime stub that calls imports itself.
NO_STUB_CONFIDENCE = 0.55
NO_STUB_PARAM_BONUS = 0.1  # ... and passes its parameter 0 (hinstDLL, DriverObject) to an import
#: Factor for refinements that start at a function found only by its name.
ROOT_NAME_FACTOR = 0.97
PATH_BONUS = 0.03          # per intermediate hop matched by name
MAX_PATH_BONUS = 0.06
ENTRY_NAME_BONUS = 0.03    # the root function has a name the pattern expects
WINDOW_PENALTY = 0.05      # per further candidate in a structural window
MAX_WINDOW_PENALTY = 0.2
OPEN_WINDOW_PENALTY = 0.1  # no terminator followed the window
UNCERTAIN_PENALTY = 0.1    # a candidate could not be fully checked against the exclusion list
AGREEMENT_BONUS = 0.02     # per further pattern agreeing on the same address and kind
CLOSE_MARGIN = 0.1         # competitors closer than this make a result ambiguous
AMBIGUOUS_PENALTY = 0.2
CONFLICT_PENALTY = 0.05
CONFIDENCE_CAP = 0.99
MAX_NOTES = 32
MAX_SEARCH_DEPTH = 12
MAX_FORWARDS = 3
MAX_SYMBOLS = 64
MAX_RUNTIMES = 16
EXCLUDE_BUDGET = 32        # functions read per exclusion or reach check
_NAME_CACHE_LIMIT = 65536
_CANCEL_POLL = 64  # candidates between two polls of the cancellation callback
#: Calls of a DLL or driver entry that show it is runtime start-up code rather than the user's entry point.
_STUB_SIGNS = ("_initterm", "_initterm_e", "_CRT_INIT", "__security_init_cookie", "WdfVersionBind",
               "__scrt_initialize_crt", "_pei386_runtime_relocator", "dllmain_dispatch", "__DllMainCRTStartup",
               "SysInit.@InitLib", "@InitLib", "SysInit.@InitPkg", "@InitPkg", "_startupd", "__startupd",
               "_wstartupd", "__wstartupd")

Resolver = Callable[[Ref], Any]


@dataclass(frozen=True)
class MatchReport:
    """All entry points found (best first) and diagnostic notes."""

    entries: Tuple[EntryPoint, ...]
    notes: Tuple[str, ...] = ()

    @property
    def best(self) -> Optional[EntryPoint]:
        """The user entry point: the most confident one, or the language-level entry derived from it."""
        return best_entry(self.entries)


@dataclass(frozen=True)
class _Fn:
    """A function on the walk: how it was reached and, for call trees, its inline calls."""

    ref: Ref
    key: Tuple[Any, ...]
    inline: Optional[Tuple[Call, ...]] = None


#: A function on one level of a walk and its calls (None when they could not be read).
_Member = Tuple[_Fn, Optional[Tuple[Call, ...]]]


@dataclass(frozen=True)
class _Hit:
    call: Call
    owner: _Fn
    level: int
    value: Ref
    by_name: bool
    window: int = 1
    open_ended: bool = False
    uncertain: bool = False
    others: Tuple[int, ...] = ()
    strong: bool = False
    notes: Tuple[str, ...] = ()


@dataclass(frozen=True)
class _Pick:
    call: Call
    value: Ref
    uncertain: bool
    fit: int
    strong: bool


@dataclass(frozen=True)
class _Reach:
    found: bool
    complete: bool
    imports: bool = False
    exhausted: bool = False


@dataclass(frozen=True)
class _State:
    fn: _Fn
    bonus: float
    evidence: Tuple[str, ...]
    extra_depth: int = 0  # levels added by skipped optional hops


def _key(ref: Ref, call: Optional[Call] = None) -> Tuple[Any, ...]:
    if ref.addr is not None:
        return ("addr", ref.addr)
    if ref.name:
        return ("name", normalize(ref.name))
    return ("call", id(call))


def _clamp(value: float) -> float:
    return round(min(CONFIDENCE_CAP, max(0.0, value)), 3)


def _clip(text: str, limit: int = MAX_EVIDENCE_LENGTH) -> str:
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _bounded(lines: Sequence[str]) -> Tuple[str, ...]:
    return tuple(_clip(line) for line in lines[:MAX_EVIDENCE])


def _rank(entry: EntryPoint) -> Tuple[Any, ...]:
    return (-entry.confidence, KINDS.index(entry.kind), entry.addr, entry.pattern)


def _argument(call: Call, index: int) -> Optional[Ref]:
    return call.args[index] if index < len(call.args) else None


def _is_constant(ref: Optional[Ref]) -> bool:
    return ref is not None and ref.addr is not None and ref.param is None


def _maps(call: Call, hop: Hop, *, skip: Optional[int] = None) -> bool:
    """The call's arguments are the caller's parameters as ``hop.mapping`` says.

    Binary Ninja hides parameters a callee never uses, so trailing positions
    may be missing -- but at least ``hop.min_passthrough`` (or all, if fewer)
    must be present, and every present one must match.  ``skip`` leaves one
    argument position out (the retried argument of :attr:`Hop.retry`).
    """
    mapping = [(i, j) for i, j in hop.mapping if i != skip]
    present = [(i, j) for i, j in mapping if i < len(call.args)]
    if len(present) < min(hop.min_passthrough, len(mapping)):
        return False
    return all(call.args[i].param == j for i, j in present)


def _as_resolver(resolve: Any) -> Optional[Resolver]:
    if resolve is None:
        return None
    if isinstance(resolve, Mapping):
        table = resolve

        def lookup(ref: Ref) -> Any:
            if ref.addr is not None and ref.addr in table:
                return table[ref.addr]
            for name in ref.names:
                if name in table:
                    return table[name]
            canonical = normalize(ref.name)
            if canonical and canonical in table:
                return table[canonical]
            return None

        return lookup
    if callable(resolve):
        return resolve
    raise ParseError("resolve must be a callable or a mapping")


def _runtimes(value: Any) -> frozenset:
    """Validated names of the language runtimes a binary shows evidence of (``"rust"``)."""
    if value is None:
        return frozenset()
    if not isinstance(value, (list, tuple, set, frozenset)):
        raise ParseError("runtimes must be a list, tuple or set of runtime names (or a callable returning one)")
    if len(value) > MAX_RUNTIMES:
        raise ParseError(f"more than {MAX_RUNTIMES} runtimes")
    names = set()
    for name in value:
        if not isinstance(name, str) or not name or len(name) > 64 or "\x00" in name:
            raise ParseError("runtime names must be non-empty strings of at most 64 characters")
        names.add(name.lower())
    return frozenset(names)


def _symbols(value: Any) -> Dict[str, int]:
    """Validated ``name -> address`` pairs from runtime metadata (Go's pclntab)."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ParseError("symbols must be a mapping of names to addresses")
    if len(value) > MAX_SYMBOLS:
        raise ParseError(f"more than {MAX_SYMBOLS} symbols")
    out: Dict[str, int] = {}
    for name in sorted(value, key=str):
        address = value[name]
        if not isinstance(name, str) or not name or len(name) > 256 or "\x00" in name:
            raise ParseError("symbol names must be non-empty strings of at most 256 characters")
        try:
            out[name] = check_address(address, f"the address of {name}")
        except ModelError as exc:
            raise ParseError(str(exc)) from None
    return out


class _Analysis:
    """One analysis run: the lazily resolved call graph, name caches and notes."""

    def __init__(self, resolve: Any, limits: Limits, info: Optional[BinaryInfo] = None,
                 symbols: Optional[Dict[str, int]] = None, runtimes: Any = None,
                 cancelled: Optional[Callable[[], Any]] = None) -> None:
        self.limits = limits
        self._cancelled = cancelled
        self.info = info
        self.symbols = symbols or {}
        self._runtime_source = runtimes
        self._runtime_names: Optional[frozenset] = None if callable(runtimes) else _runtimes(runtimes)
        self._resolve = _as_resolver(resolve)
        self._calls: Dict[Tuple[Any, ...], Optional[Tuple[Call, ...]]] = {}
        self._inline: Dict[Tuple[Any, ...], Tuple[Call, ...]] = {}
        self._fetched = 0
        self._normalized: Dict[str, str] = {}
        self._helpers: Dict[str, bool] = {}
        self._reach_cache: Dict[Tuple[Any, ...], _Reach] = {}
        self._dispatcher_cache: Dict[Tuple[Any, ...], bool] = {}
        self.notes: List[str] = []
        self._kept: Set[str] = set()
        self._omitted: Set[str] = set()
        self._where = "the search"  # the pattern and hop being matched, for the notes of truncating caps

    def check(self) -> None:
        """Raise :class:`Cancelled` when the caller's ``cancelled`` callback says so."""
        if self._cancelled is not None and self._cancelled():
            raise Cancelled("the search was cancelled")

    # ------------------------------------------------------------------ bookkeeping

    def note(self, text: str, *, keep: bool = False) -> None:
        """Add a note once; past :data:`MAX_NOTES` notes are counted as omitted (see :meth:`report_notes`).

        A ``keep`` note (a cap that truncated the search) takes the place of
        the latest ordinary note when the list is full, so it is never lost.
        """
        text = _clip(text)
        if text in self.notes or text in self._omitted:
            return
        if len(self.notes) >= MAX_NOTES:
            if not keep or not self._evict():
                self._omitted.add(text)
                return
        self.notes.append(text)
        if keep:
            self._kept.add(text)

    def _evict(self) -> bool:
        """Move the latest ordinary note to the omitted ones (False when every note is a kept one)."""
        for index in range(len(self.notes) - 1, -1, -1):
            if self.notes[index] not in self._kept:
                self._omitted.add(self.notes.pop(index))
                return True
        return False

    def report_notes(self) -> Tuple[str, ...]:
        """The notes, the last one saying how many further notes were omitted when there were too many."""
        if not self._omitted:
            return tuple(self.notes)
        notes = list(self.notes)
        if len(notes) >= MAX_NOTES:
            for index in range(len(notes) - 1, -1, -1):
                if notes[index] not in self._kept:
                    del notes[index]
                    break
        shown = notes[:MAX_NOTES - 1]
        omitted = len(self._omitted) + len(self.notes) - len(shown)  # every note left out, a kept one included
        return tuple(shown) + (f"{omitted} further note(s) omitted",)

    def prime(self, key: Tuple[Any, ...], calls: Tuple[Call, ...]) -> None:
        self._calls[key] = calls
        self.index(calls)

    def index(self, calls: Tuple[Call, ...]) -> None:
        """Remember the inline call lists of a call tree by target.

        A function that is reached later by address or name (a refinement
        root, a function pointer argument) then still finds its calls.
        """
        pending = [calls]
        while pending:
            for call in pending.pop():
                if call.calls is None or not call.target.known:
                    continue
                key = _key(call.target)
                if key not in self._inline:
                    self._inline[key] = call.calls
                    pending.append(call.calls)

    # ------------------------------------------------------------------ runtime evidence

    def has_runtime(self, name: str) -> bool:
        """Does the binary show evidence of the language runtime ``name``?  A callable source is asked once."""
        if self._runtime_names is None:
            names: frozenset = frozenset()
            try:
                names = _runtimes(self._runtime_source())
            except ParseError as exc:
                self.note(f"ignored the runtime evidence: {exc}")
            except Exception as exc:  # caller code: a failing probe means "no evidence"
                self.note(f"could not look for runtime evidence: {type(exc).__name__}: {exc}")
            self._runtime_names = names
        return name in self._runtime_names

    def gated(self, pattern: Pattern, results: List[EntryPoint]) -> List[EntryPoint]:
        """Drop the results of a pattern whose language runtime (:attr:`Pattern.runtime`) the binary does not show."""
        if not results or not pattern.runtime or self.has_runtime(pattern.runtime):
            return results
        where = ", ".join(f"{e.addr:#x}" for e in results[:4])
        self.note(f"{pattern.id}: {where} would match, but the binary shows no {pattern.runtime} evidence "
                  "(runtime strings or symbols), so it is not reported")
        return []

    # ------------------------------------------------------------------ names

    def _norm(self, name: str) -> str:
        value = self._normalized.get(name)
        if value is None:
            value = normalize(name)
            if len(self._normalized) < _NAME_CACHE_LIMIT:
                self._normalized[name] = value
        return value

    def named(self, ref: Ref, wanted: Tuple[str, ...]) -> bool:
        """Same rules as :func:`~.names.name_matches`, with cached normalization."""
        if not wanted:
            return False
        for name in ref.names:
            text = self._norm(name)
            for want in wanted:
                if name == want:
                    return True
                canonical = self._norm(want)
                if text == canonical or text == "_" + canonical:
                    return True
                if "::" in canonical and name.startswith(("_R", "__R")) and rust_v0_has_path(name, canonical):
                    return True
        return False

    def helper(self, ref: Ref) -> bool:
        for name in ref.names:
            value = self._helpers.get(name)
            if value is None:
                value = is_crt_helper(name)
                if len(self._helpers) < _NAME_CACHE_LIMIT:
                    self._helpers[name] = value
            if value:
                return True
        return False

    @staticmethod
    def real_name(ref: Ref) -> bool:
        return any(not is_auto_name(name) for name in ref.names)

    # ------------------------------------------------------------------ call graph

    def fn_for_call(self, call: Call) -> Optional[_Fn]:
        target = call.target
        if target.imported:
            return None
        if call.calls is not None:
            return _Fn(target, _key(target, call), call.calls)
        if not target.known:
            return None
        return _Fn(target, _key(target))

    def fn_for_ref(self, ref: Ref) -> Optional[_Fn]:
        if ref.imported or not ref.known:
            return None
        return _Fn(ref, _key(ref))

    def calls(self, fn: _Fn) -> Optional[Tuple[Call, ...]]:
        if fn.inline is not None:
            return fn.inline
        if fn.key in self._inline:
            return self._inline[fn.key]
        if fn.key not in self._calls:
            fetched = self._fetch(fn.ref)
            self._calls[fn.key] = fetched
            if fetched is not None:
                self.index(fetched)
        return self._calls[fn.key]

    def _fetch(self, ref: Ref) -> Optional[Tuple[Call, ...]]:
        if self._resolve is None:
            return None
        if self._fetched >= self.limits.max_functions:
            self.note(f"stopped reading functions after {self.limits.max_functions}", keep=True)
            return None
        self._fetched += 1
        try:
            raw = self._resolve(ref)
        except Exception as exc:  # the resolver is caller code: one failure must not end the analysis
            self.note(f"could not read the calls of {ref.label()}: {type(exc).__name__}: {exc}")
            return None
        if raw is None:
            return None
        try:
            return parse_calls(raw, limits=self.limits)
        except ParseError as exc:
            self.note(f"ignored the calls of {ref.label()}: {exc}")
            return None

    def levels(self, start: _Fn, depth: int) -> Iterator[Tuple[int, List[_Member]]]:
        """Breadth-first by level: ``start`` (level 0), then the functions it calls, ``depth`` levels in total.

        A level is read only when the previous one did not settle the search,
        so functions deeper than needed are never fetched.
        """
        seen: Set[Tuple[Any, ...]] = {start.key}
        frontier = [start]
        for level in range(depth):
            members = [(fn, self.calls(fn)) for fn in frontier]
            yield level, members
            if level + 1 >= depth:
                return
            following: List[_Fn] = []
            for _fn, calls in members:
                for call in calls or ():
                    child = self.fn_for_call(call)
                    if child is None or child.key in seen:
                        continue
                    seen.add(child.key)
                    following.append(child)
            if not following:
                return
            frontier = following

    # ------------------------------------------------------------------ hop matching

    def consistent(self, calls: Tuple[Call, ...], hop: Hop, *, structural: bool = False) -> bool:
        if hop.require and not any(self.named(c.target, hop.require) for c in calls):
            return False
        if hop.forbid and any(self.named(c.target, hop.forbid) for c in calls):
            return False
        if hop.no_imports and any(c.target.imported for c in calls):
            return False
        if structural and hop.max_calls is not None and len(calls) > hop.max_calls:
            return False  # a shape constraint: a call found by its name needs no shape
        return True

    def _unique(self, hits: List[_Hit]) -> List[_Hit]:
        out: List[_Hit] = []
        keys: Set[Tuple[Any, ...]] = set()
        for hit in hits:
            key = ("addr", hit.value.addr) if hit.value.addr is not None else ("name", self._norm(hit.value.name))
            if key not in keys:
                keys.add(key)
                out.append(hit)
        cap = self.limits.max_candidates
        if len(out) > cap:
            self.note(f"{self._where}: {len(out)} named candidates, only the first {cap} were followed", keep=True)
        return out[:cap]

    def find_hits(self, start: _Fn, hop: Hop, depth: int) -> List[_Hit]:
        """Hits of ``hop`` in the shallowest level that has one.

        Within a level, calls to the hop's names win over structural matches.
        A structural match whose candidates could not all be checked is kept
        as a fallback while deeper levels are searched for a certain one.
        """
        fallback: Optional[_Hit] = None
        for level, members in self.levels(start, depth):
            self.check()
            if hop.names:
                for fn, calls in members:
                    if calls:
                        hits = self._named_in(fn, level, calls, hop)
                        if hits:
                            return hits
            if not hop.structural:
                continue
            for fn, calls in members:
                if not calls:
                    continue
                self.check()
                hit, settled = self._structural_in(fn, level, calls, hop)
                if hit is None:
                    continue
                if settled:
                    return [hit]
                if fallback is None:
                    fallback = hit
        return [] if fallback is None else [fallback]

    @staticmethod
    def _value(call: Call, hop: Hop) -> Optional[Ref]:
        """What an ``arg`` hop continues with: the argument, or a word of the structure it points to."""
        value = call.target if hop.arg is None else _argument(call, hop.arg)
        if value is not None and hop.field is not None:
            value = value.fields[hop.field] if hop.field < len(value.fields) else None
        return value

    def _named_in(self, fn: _Fn, level: int, calls: Tuple[Call, ...], hop: Hop) -> List[_Hit]:
        hits: List[_Hit] = []
        for call in calls:
            if not self.named(call.target, hop.names):
                continue
            if hop.owner:  # the calling function itself is the result (Delphi's program block)
                hits.append(_Hit(call=call, owner=fn, level=level, value=fn.ref, by_name=True))
                continue
            value = self._value(call, hop)
            if value is None or not value.known or (value.imported and not value.stub):
                continue
            hits.append(_Hit(call=call, owner=fn, level=level, value=value, by_name=True))
        if hits and self.consistent(calls, hop):
            return self._unique(hits)
        return []

    def _image_base(self) -> Optional[int]:
        if self.info is None or not self.info.image_base:
            return None
        return self.info.image_base

    def _fit(self, call: Call, hop: Hop) -> Optional[int]:
        """How well a candidate call fits the hop's preferences; ``None`` when its arguments contradict them."""
        fit = 0
        for index, allowed in hop.arg_equals:
            value = _argument(call, index)
            if not _is_constant(value):
                continue  # missing (hidden) or computed: neutral
            wanted = []
            for item in allowed:
                if item == IMAGE_BASE:
                    base = self._image_base()
                    if base is not None:
                        wanted.append(base)
                else:
                    wanted.append(item)
            if not wanted:
                continue
            if value.addr not in wanted:  # type: ignore[union-attr]
                return None
            fit += 1
        if hop.min_args is not None and len(call.args) >= hop.min_args:
            fit += 1
        elif hop.strict_args:
            return None
        return fit

    def _strong(self, call: Call, hop: Hop) -> bool:
        if not (hop.evidence_noreturn or hop.evidence_stack):
            return False
        if hop.evidence_noreturn and not call.noreturn:
            return False
        for index in hop.evidence_stack:
            value = _argument(call, index)
            if value is None or not (value.stack or value.param is not None):
                return False
        return True

    def _candidate(self, calls: Tuple[Call, ...], index: int, hop: Hop) -> Optional[_Pick]:
        call = calls[index]
        if hop.max_args is not None and len(call.args) > hop.max_args:
            return None
        if hop.mapping and not _maps(call, hop):
            return None
        for position in hop.data_args:
            value = _argument(call, position)
            if not _is_constant(value) or value.code or value.imported:  # type: ignore[union-attr]
                return None
        if hop.const_free and any(_is_constant(a) for a in call.args):
            return None
        if hop.vtable_arg is not None and not is_fn_vtable(_argument(call, hop.vtable_arg)):
            return None
        if hop.callee_vtable_arg is not None and not self._callee_vtable(call, hop.callee_vtable_arg):
            return None
        fit = self._fit(call, hop)
        if fit is None:
            return None
        if hop.returned and not (call.returned or call.tail):
            return None
        strong = self._strong(call, hop)
        if hop.evidence_required and not strong:
            return None
        target = call.target
        if hop.arg is None:
            if target.addr is None or (target.imported and not target.stub):
                return None
            if self.named(target, hop.after + hop.before + hop.require + hop.forbid + hop.feeds):
                return None  # an anchor is never the entry point
            if self.helper(target) or self.named(target, hop.skip):
                return None
            if hop.unnamed and self.real_name(target):
                return None
            value: Optional[Ref] = target
        else:
            if hop.unnamed and (target.imported or self.real_name(target)):
                return None
            value = self._value(call, hop)
            if value is None or value.addr is None or value.imported:
                return None
            if hop.code_arg and not value.code:
                return None
            if self.helper(value) or self.named(value, hop.skip):
                return None
        if hop.reach and not self.reaches(call, hop.reach, hop.reach_depth).found:
            return None
        if hop.leaf_before and not self._leaf_before(calls, index):
            return None
        if (hop.feeds or hop.feeds_noreturn) and not self._feeds(calls, index, hop):
            return None
        return _Pick(call=call, value=value, uncertain=False, fit=fit, strong=strong)

    def _callee_vtable(self, call: Call, position: int) -> bool:
        """The call's target makes a call whose argument ``position`` points to a ``dyn Fn`` vtable."""
        fn = self.fn_for_call(call)
        own = self.calls(fn) if fn is not None else None
        return bool(own) and any(is_fn_vtable(_argument(c, position)) for c in own)  # type: ignore[union-attr]

    def _leaf_before(self, calls: Tuple[Call, ...], index: int) -> bool:
        """The call before ``index`` is an argument-less call of a function that calls no import."""
        if index == 0:
            return False
        before = calls[index - 1]
        if before.args or before.target.imported or before.target.addr is None:
            return False
        fn = self.fn_for_call(before)
        own = self.calls(fn) if fn is not None else None
        return own is None or not any(c.target.imported for c in own)

    def _feeds(self, calls: Tuple[Call, ...], index: int, hop: Hop) -> bool:
        """The return value of ``calls[index]`` is passed to a terminating call (see :attr:`Hop.feeds`)."""
        site = calls[index].site
        if site is None:
            return False
        for position, other in enumerate(calls):
            if position == index or not any(a.result_of == site for a in other.args):
                continue
            if self.named(other.target, hop.feeds) or (hop.feeds_noreturn and other.noreturn):
                return True
            if hop.feeds and hop.feeds_reach and self.reaches(other, hop.feeds, hop.feeds_reach).found:
                return True
        return False

    def reaches(self, call: Call, names: Tuple[str, ...], depth: int) -> _Reach:
        """Does the call's target reach a call to ``names`` within ``depth`` levels?

        At most :data:`EXCLUDE_BUDGET` functions are read per check: runtime
        dispatchers reach their initialization calls within a few small
        functions, so a larger tree without them is taken as user code.  The
        callees of small functions are read first, so that a large user
        function called by a dispatcher cannot use up the budget before the
        dispatcher's own runtime helpers are seen.  ``complete`` is False when
        a function on the way could not be read, ``imports`` tells whether any
        import was called on the way and ``exhausted`` whether the budget ran out.
        """
        start = self.fn_for_call(call)
        if start is None:
            return _Reach(False, True)
        cache_key = (start.key, names, depth)
        cached = self._reach_cache.get(cache_key)
        if cached is not None:
            return cached
        result = self._reaches(start, names, depth)
        if len(self._reach_cache) < _NAME_CACHE_LIMIT:
            self._reach_cache[cache_key] = result
        return result

    def _reaches(self, start: _Fn, names: Tuple[str, ...], depth: int) -> _Reach:
        complete = True
        imports = False
        seen: Set[Tuple[Any, ...]] = {start.key}
        frontier = [start]
        visited = 0
        for level in range(depth):
            following: List[Tuple[int, int, _Fn]] = []
            for fn in frontier:
                if visited >= EXCLUDE_BUDGET:
                    return _Reach(False, complete, imports, True)
                visited += 1
                calls = self.calls(fn)
                if calls is None:
                    complete = False
                    continue
                if any(self.named(c.target, names) for c in calls):
                    return _Reach(True, True, True)
                imports = imports or any(c.target.imported for c in calls)
                if level + 1 < depth:
                    for child_call in calls:
                        child = self.fn_for_call(child_call)
                        if child is not None and child.key not in seen:
                            seen.add(child.key)
                            following.append((len(calls), len(following), child))
            if not following:
                break
            frontier = [child for _size, _order, child in sorted(following, key=lambda item: item[:2])]
        return _Reach(False, complete, imports)

    def _retry_call(self, calls: Tuple[Call, ...], hop: Hop) -> Optional[Call]:
        """The first call that repeats a pass-through call with the retried argument set (``Hop.retry``)."""
        if hop.retry is None:
            return None
        position, constant = hop.retry
        through = {_key(c.target) for c in calls if c.target.addr and _maps(c, hop)}
        for call in calls:
            value = _argument(call, position)
            if (_is_constant(value) and value.addr == constant and call.target.addr  # type: ignore[union-attr]
                    and _maps(call, hop, skip=position) and _key(call.target) in through):
                return call  # (a call of address 0 is the null _pRawDllMain: never the result)
        return None

    def _dispatcher(self, call: Call, hop: Hop) -> bool:
        """The call's target is itself a dispatcher (dllmain_dispatch, __DllMainCRTStartup).

        A dispatcher passes its parameters through to two or more functions
        (the runtime's own dispatcher and the user's entry point), or makes
        the retry calls of :attr:`Hop.retry`.
        """
        fn = self.fn_for_call(call)
        if fn is None:
            return False
        # the same target is a candidate in every caller (and every level): decide it once per hop
        # (the calls of a target never change once read, except that an inline call tree indexed
        # later takes precedence: the key records which source :meth:`calls` answers from)
        cache_key = (fn.key, id(fn.inline) if fn.inline is not None else None, fn.key in self._inline, id(hop))
        cached = self._dispatcher_cache.get(cache_key)
        if cached is not None:
            return cached
        own = self.calls(fn)
        result = False
        if own:
            through = {_key(c.target) for c in own if (c.target.addr or c.target.name) and _maps(c, hop)}
            result = len(through) >= 2 or self._retry_call(own, hop) is not None
        if len(self._dispatcher_cache) < _NAME_CACHE_LIMIT:
            self._dispatcher_cache[cache_key] = result
        return result

    def _retry_hit(self, fn: _Fn, level: int, calls: Tuple[Call, ...], hop: Hop) -> Optional[_Hit]:
        call = self._retry_call(calls, hop)
        if call is None or self.helper(call.target) or (call.target.imported and not call.target.stub):
            return None
        if hop.exclude and self.reaches(call, hop.exclude, hop.exclude_depth).found:
            return None
        # use the pass-through call (not the retry) as the evidence
        first = next(c for c in calls if _key(c.target) == _key(call.target) and _maps(c, hop))
        position, constant = hop.retry  # type: ignore[misc]
        detail = f"called again with argument {position} = {constant} after a failed call"
        return _Hit(call=first, owner=fn, level=level, value=first.target, by_name=False, notes=(detail,))

    def _structural_in(self, fn: _Fn, level: int, calls: Tuple[Call, ...],
                       hop: Hop) -> Tuple[Optional[_Hit], bool]:
        """(hit, settled): the picked candidate of the first window of ``fn`` that has one.

        A candidate whose exclusion check could not be completed (calls that
        could not be read) is *uncertain*; ``settled`` is False when every
        candidate of the window is uncertain, and later windows are tried first.
        Among the remaining candidates, those that fit the hop's preferences
        best (argument count, argument values) are picked.
        """
        fallback: Optional[_Hit] = None
        if not self.consistent(calls, hop, structural=True):
            return None, False
        retried = self._retry_hit(fn, level, calls, hop) if hop.retry is not None else None
        if retried is not None:
            return retried, True
        for window, open_ended in _windows(self, calls, hop):
            picks: List[_Pick] = []
            keys: Set[Tuple[Any, ...]] = set()
            for count, index in enumerate(window):
                if not count % _CANCEL_POLL:
                    self.check()
                pick = self._candidate(calls, index, hop)
                if pick is None:
                    continue
                if hop.arg is None and hop.retry is not None and self._dispatcher(pick.call, hop):
                    continue  # a dispatcher: the wanted call is inside it (next level)
                uncertain = False
                if hop.arg is None and (hop.exclude or hop.want_imports):
                    reach = self.reaches(pick.call, hop.exclude, hop.exclude_depth)
                    if reach.found:
                        continue
                    uncertain = not reach.complete or (hop.want_imports and not reach.imports
                                                       and not reach.exhausted)
                key = _key(pick.value)
                if key in keys:
                    continue
                if len(picks) >= self.limits.max_candidates:  # a further distinct candidate: the cap drops it
                    self.note(f"{self._where}: at least {len(picks)} candidates in {fn.ref.label()}, only the "
                              f"first {self.limits.max_candidates} were compared", keep=True)
                    break
                keys.add(key)
                picks.append(replace(pick, uncertain=uncertain))
            if not picks:
                continue
            certain = [p for p in picks if not p.uncertain]
            pool = certain or picks
            strong = [p for p in pool if p.strong]
            pool = strong or pool
            best_fit = max(p.fit for p in pool)
            pool = [p for p in pool if p.fit == best_fit]
            chosen = pool[0] if hop.pick == PICK_FIRST else pool[-1]
            value = chosen.value
            others = sorted({p.value.addr for p in picks if p.value.addr is not None and p.value.addr != value.addr})
            hit = _Hit(call=chosen.call, owner=fn, level=level, value=value, by_name=False, window=len(picks),
                       open_ended=open_ended, uncertain=len(certain) != len(picks),
                       others=tuple(others[:MAX_ALTERNATIVES]), strong=chosen.strong)
            if certain:
                return hit, True
            if fallback is None:
                fallback = hit
        return fallback, False

    def forward(self, hit: _Hit, hop: Hop) -> Tuple[Ref, Tuple[str, ...]]:
        """Follow functions that only forward to another one (see :attr:`Hop.forward`)."""
        value, call = hit.value, hit.call
        lines: List[str] = []
        for _round in range(MAX_FORWARDS):
            fn = self.fn_for_ref(value)
            own = self.calls(fn) if fn is not None else None
            if not own:
                break
            returned = [c for c in own if c.returned or c.tail]
            if len(returned) != 1:
                break
            following = returned[0]
            target = following.target
            if target.addr is None or target.imported or self.helper(target) or target.addr == value.addr:
                break
            forwards = len(own) == 1 and bool(hop.mapping) and _maps(following, hop)
            argless = [c for c in own if c is not following]
            # invoke_main: argument-less getters (__p___argc, __p___argv, the environment) and then main(...)
            wrapper = (not call.args and len(argless) >= 2 and all(not c.args for c in argless)
                       and len(following.args) >= max(hop.min_args or 0, len(argless)))
            if not forwards and not wrapper:
                break
            lines.append(f"{value.label()} only forwards to {target.label()}")
            value, call = target, following
        return value, tuple(lines)

    # ------------------------------------------------------------------ patterns

    def run(self, pattern: Pattern, root: _Fn, root_ref: Ref, *, scale: float = 1.0,
            parent: Optional[EntryPoint] = None) -> List[EntryPoint]:
        bonus = ENTRY_NAME_BONUS if pattern.entry_names and self.named(root_ref, pattern.entry_names) else 0.0
        states = [_State(root, bonus, (f"start: {_describe_root(pattern, root_ref, parent)}",))]
        results: List[EntryPoint] = []
        last = len(pattern.hops) - 1
        branches = self.limits.max_branches
        for index, hop in enumerate(pattern.hops):
            self._where = f"{pattern.id} (step {index + 1} of {last + 1})"
            following: List[_State] = []
            for state in states:
                depth = min(MAX_SEARCH_DEPTH, hop.depth + state.extra_depth)
                hits = self.find_hits(state.fn, hop, depth)
                if not hits:
                    if hop.optional:
                        following.append(replace(state, extra_depth=state.extra_depth + hop.depth))
                    continue
                if len(hits) > branches:
                    self.note(f"{self._where}: {len(hits)} matches, only the first {branches} were followed",
                              keep=True)
                for hit in hits[:branches]:
                    line = _evidence_line(hop, hit)
                    if index == last:
                        entry = self._entry(pattern, hit, state, line, scale, parent)
                        if entry is not None:
                            results.append(entry)
                        continue
                    following_fn = self.fn_for_call(hit.call) if hop.arg is None else self.fn_for_ref(hit.value)
                    if following_fn is None:
                        continue
                    gained = min(state.bonus + PATH_BONUS, bonus + MAX_PATH_BONUS) if hit.by_name else state.bonus
                    following.append(_State(following_fn, gained, state.evidence + (line,)))
            if len(following) > branches:
                self.note(f"{self._where}: {len(following)} partial matches, only the first {branches} were "
                          "followed", keep=True)
            states = following[:branches]
            if not states:
                break
        return results

    def _entry(self, pattern: Pattern, hit: _Hit, state: _State, line: str, scale: float,
               parent: Optional[EntryPoint]) -> Optional[EntryPoint]:
        final = pattern.hops[-1]
        value = hit.value
        evidence = state.evidence + (line,) + hit.notes
        if final.forward and not hit.by_name:
            value, forwarded = self.forward(hit, final)
            evidence += forwarded
        if value.addr is None:
            self.note(f"{pattern.id}: {value.label()} matched but has no address")
            return None
        confidence = pattern.named if hit.by_name and final.arg is None else pattern.base
        if not hit.by_name:
            if hit.strong and pattern.strong:
                confidence = pattern.strong
                evidence += ("the call does not return and its arguments come from the start-up stack",)
            if hit.window > 1:
                confidence -= min(MAX_WINDOW_PENALTY, WINDOW_PENALTY * (hit.window - 1))
            if hit.open_ended:
                confidence -= OPEN_WINDOW_PENALTY
            if hit.uncertain:
                confidence -= UNCERTAIN_PENALTY
        alternatives = tuple(a for a in hit.others if a != value.addr)
        if alternatives:
            evidence += ("other candidates: " + ", ".join(f"{a:#x}" for a in alternatives[:8]),)
        text = prototype(pattern.kind) if pattern.prototype is None else pattern.prototype
        return EntryPoint(
            addr=value.addr, kind=pattern.kind, name=canonical_name(pattern.kind), prototype=text,
            confidence=_clamp((confidence + state.bonus) * scale), crt=pattern.crt, evidence=_bounded(evidence),
            alternatives=alternatives, current_name=value.name, pattern=pattern.id,
            parent=None if parent is None else parent.addr)

    def evaluate(self, pattern: Pattern, root: Optional[_Fn], root_ref: Ref,
                 found: Sequence[EntryPoint]) -> List[EntryPoint]:
        if pattern.root == ROOT_ENTRY:
            return [] if root is None else self.run(pattern, root, root_ref)
        if pattern.root == ROOT_NAMED:
            return self._run_named(pattern, scale=1.0)
        results: List[EntryPoint] = []
        for parent in found:
            if parent.kind not in pattern.root_kinds:
                continue
            if pattern.root_crts and parent.crt not in pattern.root_crts:
                continue
            if root is not None and root_ref.addr == parent.addr:
                start, start_ref = root, root_ref
            else:
                start_ref = Ref(name=parent.current_name, addr=parent.addr)
                start = _Fn(start_ref, _key(start_ref))
            results += self.run(pattern, start, start_ref, scale=parent.confidence, parent=parent)
        if not results and pattern.root_names:
            results = self._run_named(pattern, scale=ROOT_NAME_FACTOR)
        return results

    def _run_named(self, pattern: Pattern, *, scale: float) -> List[EntryPoint]:
        for name in pattern.root_names:
            start = self.fn_for_ref(Ref(name=name, addr=self.symbols.get(name)))
            if start is None or self.calls(start) is None:
                continue
            results = self.run(pattern, start, start.ref, scale=scale)
            if results:
                return results
        return []


def _windows(work: _Analysis, calls: Tuple[Call, ...], hop: Hop) -> Iterator[Tuple[range, bool]]:
    """Index ranges between an anchor (``after``/``after_reach``) and the next terminator (``before``).

    Yields ``(range, open_ended)``; ``open_ended`` marks a final window that no
    terminator closed although terminators were expected.
    """
    count = len(calls)
    anchored = bool(hop.after or hop.after_reach)
    if not anchored and not hop.before:
        yield range(count), False
        return
    anchor: Optional[int] = None if anchored else -1
    for index, call in enumerate(calls):
        if anchored and (work.named(call.target, hop.after)
                         or (hop.after_reach and work.reaches(call, hop.after_reach, hop.reach_depth).found)):
            anchor = index
        elif hop.before and work.named(call.target, hop.before):
            if anchor is not None:
                yield range(anchor + 1, index), False
            anchor = None if anchored else index
    if anchor is not None:
        yield range(anchor + 1, count), bool(hop.before)


def _describe_root(pattern: Pattern, ref: Ref, parent: Optional[EntryPoint]) -> str:
    if parent is not None:
        return f"the {kind_label(parent.kind)} at {parent.addr:#x} (found by {parent.pattern})"
    if pattern.root == ROOT_NAMED:
        return ref.label()
    return f"entry function {ref.label()}" if ref.known else "entry function"


def _evidence_line(hop: Hop, hit: _Hit) -> str:
    owner = hit.owner.ref.label() if hit.owner.ref.known else "the root function"
    site = f" at {hit.call.site:#x}" if hit.call.site is not None else ""
    target = hit.call.target.label()
    how = "by name" if hit.by_name else "by structure"
    if hop.arg is not None:
        where = f"argument {hop.arg}" if hop.field is None else f"word {hop.field} of the block in argument {hop.arg}"
        text = f"{owner} calls {target}{site} ({how}); {where} is {hit.value.label()}"
        if hop.vtable_arg is not None:
            text += f"; argument {hop.vtable_arg} points to a dyn Fn vtable"
        if hop.callee_vtable_arg is not None:
            text += f"; {target} passes a dyn Fn vtable as argument {hop.callee_vtable_arg} of a call"
    elif hit.by_name:
        text = f"{owner} calls {target}{site} ({how})"
        if hop.owner:
            text += f"; {owner} itself is the result"
    else:
        details = []
        if hop.after:
            details.append("after " + "/".join(hop.after[:3]))
        if hop.after_reach:
            details.append("after the call that reaches " + "/".join(hop.after_reach[:2]))
        if hop.before:
            details.append("before " + "/".join(hop.before[:3]))
        if hop.mapping:
            details.append("passes parameters " + ",".join(f"{j}" for _i, j in hop.mapping) + " through")
        if hop.feeds or hop.feeds_noreturn:
            details.append("its result goes to " + ("/".join(hop.feeds[:2]) if hop.feeds else "a call that "
                                                    "does not return"))
        if hop.returned:
            details.append("its result is returned")
        details.append(f"{hop.pick} of {hit.window} candidate(s)")
        text = f"{owner} calls {target}{site} ({how}: " + "; ".join(details) + ")"
    return _clip(text)


def _merge(group: List[EntryPoint]) -> EntryPoint:
    """Combine candidates for the same address and slot."""
    ranked = sorted(group, key=_rank)
    top = ranked[0]
    if len(ranked) == 1:
        return top
    agreeing: List[str] = []
    for entry in ranked:
        if entry.kind == top.kind and entry.pattern not in agreeing:
            agreeing.append(entry.pattern)
    other_kinds = sorted({e.kind for e in ranked if e.kind != top.kind}, key=KINDS.index)
    confidence = top.confidence + AGREEMENT_BONUS * (len(agreeing) - 1)
    evidence = top.evidence
    if len(agreeing) > 1:
        evidence += ("also matched by " + ", ".join(agreeing[1:]),)
    if other_kinds:
        confidence -= CONFLICT_PENALTY
        evidence += ("other patterns read it as " + ", ".join(kind_label(k) for k in other_kinds),)
    alternatives: Set[int] = set()
    for entry in ranked:
        alternatives.update(entry.alternatives)
    alternatives.discard(top.addr)
    current_name = next((e.current_name for e in ranked if e.current_name), "")
    parent = next((e.parent for e in ranked if e.parent is not None), None)
    return replace(top, confidence=_clamp(confidence), evidence=_bounded(evidence),
                   alternatives=tuple(sorted(alternatives)[:MAX_ALTERNATIVES]), current_name=current_name,
                   parent=parent)


def _resolve(candidates: Sequence[EntryPoint]) -> List[EntryPoint]:
    """One entry per slot: merge agreeing candidates, penalize the winner of a contested slot."""
    groups: Dict[Tuple[str, int], List[EntryPoint]] = {}
    order: List[Tuple[str, int]] = []
    for candidate in candidates:
        key = (candidate.slot, candidate.addr)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(candidate)
    merged = [_merge(groups[key]) for key in order]
    out: List[EntryPoint] = []
    for slot in SLOT_ORDER:
        members = sorted((m for m in merged if m.slot == slot), key=_rank)
        if not members:
            continue
        best, rivals = members[0], members[1:]
        if rivals:
            margin = best.confidence - rivals[0].confidence
            penalty = AMBIGUOUS_PENALTY if margin < CLOSE_MARGIN else CONFLICT_PENALTY
            alternatives = sorted({r.addr for r in rivals} | set(best.alternatives))[:MAX_ALTERNATIVES]
            listing = ", ".join(f"{r.addr:#x} ({r.pattern}, {r.confidence:.2f})" for r in rivals[:4])
            best = replace(best, confidence=_clamp(best.confidence - penalty), alternatives=tuple(alternatives),
                           evidence=_bounded(best.evidence + (f"competing candidates for this role: {listing}",)))
        out.append(best)
    return out


def _self_entries(work: _Analysis, root_ref: Ref, info: Optional[BinaryInfo]) -> List[EntryPoint]:
    if root_ref.addr is None:
        return []
    macho = info is not None and info.format == "macho"
    for name, kind in SELF_NAMES:
        if work.named(root_ref, (name,)):
            text = MAIN_APPLE if macho and kind == KIND_MAIN else prototype(kind)  # dyld passes apple too
            return [EntryPoint(addr=root_ref.addr, kind=kind, name=canonical_name(kind), prototype=text,
                               confidence=SELF_CONFIDENCE, crt="symbol", pattern="self", current_name=root_ref.name,
                               evidence=(_clip(f"the entry function itself is named {root_ref.name or name}"),))]
    return []


def _header_entries(work: _Analysis, info: Optional[BinaryInfo], root_ref: Ref) -> List[EntryPoint]:
    if info is None or info.main is None:
        return []
    if any(is_runtime_stub(name) for name in root_ref.names):
        work.note("LC_MAIN points at a language-runtime start stub; it is not reported as main")
        return []
    return [EntryPoint(addr=info.main, kind=KIND_MAIN, name=canonical_name(KIND_MAIN), prototype=MAIN_APPLE,
                       confidence=HEADER_CONFIDENCE, crt="mach-o", pattern="macho-lc-main",
                       current_name=root_ref.name if root_ref.addr == info.main else "",
                       evidence=("the Mach-O LC_MAIN load command points at this address",))]


def _symbol_entries(work: _Analysis) -> List[EntryPoint]:
    address = work.symbols.get("main.main")
    if address is None:
        return []
    return [EntryPoint(addr=address, kind=KIND_GO_MAIN, name=canonical_name(KIND_GO_MAIN),
                       prototype=prototype(KIND_GO_MAIN), confidence=PCLNTAB_CONFIDENCE, crt="go",
                       pattern="go-pclntab",
                       evidence=("the Go runtime's function table (pclntab) names this function main.main",))]


def _no_stub_entries(work: _Analysis, info: Optional[BinaryInfo], root_calls: Optional[Tuple[Call, ...]],
                     root_ref: Ref, filled: Set[str]) -> List[EntryPoint]:
    """A DLL or driver whose entry function is the user's DllMain/DriverEntry itself (no C-runtime stub).

    Images linked with ``/NODEFAULTLIB /ENTRY:DllMain`` or drivers built
    without ``/GS`` start directly in the user's code: the entry function
    calls imports itself and none of the start-up helpers.
    """
    if info is None or info.format != "pe" or root_calls is None or root_ref.addr is None:
        return []
    kind = {"dll": KIND_DLLMAIN, "driver": KIND_DRIVERENTRY}.get(info.image_type)
    if kind is None or kind_slot(kind) in filled:
        return []
    imports = [c for c in root_calls if c.target.imported]
    if not imports or any(work.named(c.target, _STUB_SIGNS) for c in root_calls):
        return []
    confidence = NO_STUB_CONFIDENCE
    evidence = [f"the entry function {root_ref.label()} calls {len(imports)} import(s) itself and no C-runtime "
                "start-up helper, so it is the program's own entry point"]
    if any(c.args and c.args[0].param == 0 for c in imports):
        confidence += NO_STUB_PARAM_BONUS
        evidence.append("it passes its first parameter to an import")
    return [EntryPoint(addr=root_ref.addr, kind=kind, name=canonical_name(kind), prototype=prototype(kind),
                       confidence=_clamp(confidence), crt="none (no CRT stub)", pattern="entry-itself",
                       current_name=root_ref.name, evidence=_bounded(evidence))]


def _parent_prototypes(table: Sequence[Pattern], entries: List[EntryPoint]) -> List[EntryPoint]:
    """Apply :attr:`Pattern.parent_prototype` of refinements to the entries they started from."""
    by_id = {p.id: p for p in table}
    wanted: Dict[int, str] = {}
    for entry in entries:
        pattern = by_id.get(entry.pattern)
        if entry.parent is not None and pattern is not None and pattern.parent_prototype is not None:
            wanted.setdefault(entry.parent, pattern.parent_prototype)
    return [replace(e, prototype=wanted[e.addr]) if e.addr in wanted and e.parent is None else e for e in entries]


def _go_under_c_main(entries: List[EntryPoint]) -> List[EntryPoint]:
    """In a Go binary with a C ``main`` (cgo, external linking) that ``main`` is the Go runtime's start-up code.

    Go's ``main.main`` becomes its child, so that :attr:`MatchReport.best`
    is ``main.main`` -- as Rust's ``main`` is the child of rustc's C ``main``.
    """
    mains = [e for e in entries if e.kind == KIND_MAIN and e.parent is None]
    if not mains:
        return entries
    c_main = max(mains, key=lambda e: e.confidence)
    note = f"the C main at {c_main.addr:#x} is the Go runtime's start-up code (cgo or external linking)"
    return [replace(e, parent=c_main.addr, evidence=_bounded(e.evidence + (note,)))
            if e.kind == KIND_GO_MAIN and e.parent is None and e.addr != c_main.addr else e for e in entries]


def analyze(entry_func_calls: Any, patterns: Any = None, *, resolve: Any = None, info: Optional[BinaryInfo] = None,
            entry: Any = None, limits: Limits = DEFAULT_LIMITS, min_confidence: float = 0.0,
            symbols: Any = None, runtimes: Any = None, cancelled: Any = None) -> MatchReport:
    """Find every user entry point reachable from the entry function.

    ``entry_func_calls``  calls made by the entry function (see :func:`~.models.parse_calls`),
                          or ``None`` when there is no entry function
    ``patterns``          :class:`~.crt_patterns.Pattern` objects or pair lists;
                          ``None`` uses :data:`~.crt_patterns.DEFAULT_PATTERNS`
    ``resolve``           callable ``Ref -> calls`` (or a mapping from addresses or
                          names to call lists) used to read deeper functions
    ``info``              the executable header (:mod:`~.binfmt`); restricts patterns
    ``entry``             the entry function itself (name, address, ``(name, address)`` or Ref)
    ``min_confidence``    drop results below this confidence
    ``symbols``           ``name -> address`` of functions named by runtime metadata rather
                          than symbols (Go's pclntab: ``main.main``, ``runtime.main``)
    ``runtimes``          names of the language runtimes the binary shows evidence of
                          (``("rust",)``), or a callable returning them, called at most once
                          and only when a pattern that needs the evidence matched; patterns
                          with a :attr:`~.crt_patterns.Pattern.runtime` report nothing without it
    ``cancelled``         optional callable polled during the walk; when it returns true,
                          :class:`~.errors.Cancelled` is raised

    Malformed arguments raise :class:`ParseError`; problems inside resolved
    functions only produce notes.
    """
    if cancelled is not None and not callable(cancelled):
        raise ParseError("cancelled must be callable or None")
    if not isinstance(limits, Limits):
        raise ParseError("limits must be a Limits instance")
    if info is not None and not isinstance(info, BinaryInfo):
        raise ParseError("info must be a BinaryInfo or None")
    if (isinstance(min_confidence, bool) or not isinstance(min_confidence, (int, float))
            or not math.isfinite(min_confidence) or not 0.0 <= min_confidence <= 1.0):
        raise ParseError("min_confidence must be a number in 0..1")
    table = DEFAULT_PATTERNS if patterns is None else coerce_patterns(patterns)
    root_calls = None if entry_func_calls is None else parse_calls(entry_func_calls, limits=limits)
    root_ref = to_ref(entry, what="entry", max_name=limits.max_name)
    work = _Analysis(resolve, limits, info, _symbols(symbols), runtimes, cancelled)
    root: Optional[_Fn] = None
    if root_calls is not None:
        root_key = _key(root_ref) if root_ref.known else ("root",)
        root = _Fn(root_ref, root_key, root_calls)
        work.prime(root_key, root_calls)
    candidates: List[EntryPoint] = (_self_entries(work, root_ref, info) + _header_entries(work, info, root_ref)
                                    + _symbol_entries(work))
    applicable = [p for p in table if p.applies_to(info)]
    for pattern in applicable:
        if pattern.root != ROOT_FOUND and not pattern.fallback:
            candidates += work.gated(pattern, work.evaluate(pattern, root, root_ref, ()))
    filled = {c.slot for c in candidates}
    for pattern in applicable:
        if pattern.root != ROOT_FOUND and pattern.fallback and kind_slot(pattern.kind) not in filled:
            candidates += work.gated(pattern, work.evaluate(pattern, root, root_ref, ()))
    if patterns is None:
        candidates += _no_stub_entries(work, info, root_calls, root_ref, {c.slot for c in candidates})
    base = _resolve(candidates)
    for pattern in applicable:
        if pattern.root == ROOT_FOUND:
            candidates += work.gated(pattern, work.evaluate(pattern, root, root_ref, base))
    resolved = _go_under_c_main(_parent_prototypes(table, _resolve(candidates)))
    entries = sorted((e for e in resolved if e.confidence >= min_confidence), key=_rank)
    return MatchReport(entries=tuple(entries), notes=work.report_notes())


def find_entry_points(entry_func_calls: Any, patterns: Any = None, *, resolve: Any = None,
                      info: Optional[BinaryInfo] = None, entry: Any = None, limits: Limits = DEFAULT_LIMITS,
                      min_confidence: float = 0.0, symbols: Any = None,
                      runtimes: Any = None) -> Tuple[EntryPoint, ...]:
    """All entry points found, most confident first (one per role); see :func:`analyze`."""
    return analyze(entry_func_calls, patterns, resolve=resolve, info=info, entry=entry, limits=limits,
                   min_confidence=min_confidence, symbols=symbols, runtimes=runtimes).entries


def match_crt(entry_func_calls: Any, patterns: Any = None, *, resolve: Any = None, info: Optional[BinaryInfo] = None,
              entry: Any = None, limits: Limits = DEFAULT_LIMITS, min_confidence: float = 0.0,
              symbols: Any = None, runtimes: Any = None) -> Optional[EntryPoint]:
    """The user entry point behind the entry function's C runtime, or ``None`` for an unknown runtime.

    ``entry_func_calls`` is a list of ``(call_target_name, args)`` tuples (or
    :class:`~.models.Call` objects) for the calls the entry function makes, in
    address order; ``patterns`` the recognizers to try.  The walk descends
    into callees through inline call lists or ``resolve``.  When a
    language-level entry point (a Rust ``main``) was derived from the C
    ``main``, that one is returned.
    """
    return analyze(entry_func_calls, patterns, resolve=resolve, info=info, entry=entry, limits=limits,
                   min_confidence=min_confidence, symbols=symbols, runtimes=runtimes).best
