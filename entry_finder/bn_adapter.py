"""Binary Ninja glue: turn views and functions into core inputs and write core results back.

Only this module and ``plugin.py`` import :mod:`binaryninja`.  Every access
to the API is defensive (``getattr`` with defaults, exceptions caught per
item) so that one odd function or symbol cannot abort an analysis.

The public functions double as a small scripting API (see the README).
"""

from __future__ import annotations

import bisect
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from itertools import islice
from types import MappingProxyType
from typing import Any, Callable, Collection, Dict, Iterator, List, Optional, Sequence, Set, Tuple

import binaryninja as bn

from .core import binfmt, gopclntab, runtimes
from .core.crt_patterns import SELF_NAMES
from .core.errors import Cancelled, ParseError
from .core.matcher import MatchReport, analyze
from .core.models import DEFAULT_LIMITS, MAX_ADDRESS, BinaryInfo, Call, CappedNotes, EntryPoint, Limits, Ref, cap_note
from .core.names import is_auto_name, name_matches
from .core.prototypes import candidates_for
from .core.reader import PagedSource
from .core.report import comment_text, kind_label, merge_comment
from .core.serialize import SearchRecord, dumps_record, dumps_results, loads_record

__all__ = [
    "LEGACY_METADATA_KEYS",
    "LOGGER_NAME",
    "METADATA_KEY",
    "TAG_TYPE",
    "ApplySummary",
    "CallExtractor",
    "ViewAnalysis",
    "analysis_state",
    "analyze_view",
    "apply_entry_points",
    "binary_info",
    "go_symbols",
    "load_record",
    "load_results",
    "log",
    "navigate",
    "runtime_evidence",
    "show_message",
    "show_report",
    "store_record",
    "store_results",
    "ui_enabled",
    "undo_group",
    "UndoGroup",
]

LOGGER_NAME = "Main Finder"
#: Where the newest search of a view is stored (an ``entry-finder/2`` JSON document).
METADATA_KEY = "entry_finder.state"
#: Keys of earlier versions, read when :data:`METADATA_KEY` is missing and removed when the next search is
#: stored, so that a database saved by an earlier version keeps its results.
LEGACY_METADATA_KEYS: Tuple[str, ...] = ("entry_finder.results",)
TAG_TYPE = "Main Finder"
TAG_ICON = "\U0001F6A9"  # triangular flag
MAX_RAW_SIZE = 1 << 40  # headers are read lazily, page by page
IMAGE_HEADER_READ = 0x10000
MAX_INSTRUCTIONS = 200_000
CANCEL_POLL = 256  # instructions (or call sites) between two polls of the cancellation callback
MAX_NAME = 1024
MAX_ALIASES = 4
MAX_CALLEES_PER_SITE = 4
MAX_CHAIN = 8           # variable definitions followed to find an argument's value
MAX_THUNKS = 4          # jump thunks followed in a row
MAX_BLOCKS = 4096       # basic blocks ordered by reverse post-order
MAX_FIELDS = 4          # words read from a start-up info block (PowerPC)
MAX_TABLE_FIELDS = 8    # words read from a module table (C++Builder MODULE_DATA, 32-bit x86)
MAX_VTABLE_FIELDS = 6   # words read from a data table elsewhere (a Rust dyn Fn vtable)
MAX_GO_SCAN = 256 * 1024 * 1024
MAX_MARKER_SCAN = 256 * 1024 * 1024
GO_PAGE = 0x10000

_CALLS = frozenset({"MLIL_CALL", "MLIL_CALL_UNTYPED", "MLIL_TAILCALL", "MLIL_TAILCALL_UNTYPED"})
_TAIL_CALLS = frozenset({"MLIL_TAILCALL", "MLIL_TAILCALL_UNTYPED"})
_CONSTANTS = frozenset({"MLIL_CONST", "MLIL_CONST_PTR", "MLIL_EXTERN_PTR", "MLIL_IMPORT"})
_WRAPPERS = frozenset({"MLIL_SX", "MLIL_ZX", "MLIL_LOW_PART"})
_VARIABLES = frozenset({"MLIL_VAR", "MLIL_VAR_FIELD"})
_ARITHMETIC = frozenset({"MLIL_ADD", "MLIL_SUB"})
_NO_RETURN = frozenset({"MLIL_NORET", "MLIL_TRAP", "MLIL_BP", "MLIL_UNDEF"})
_OTHER_OPERATIONS = frozenset({"MLIL_SET_VAR", "MLIL_LOAD", "MLIL_ADDRESS_OF", "MLIL_RET", "MLIL_JUMP", "MLIL_NOP"})
_DATAFLOW_CONSTANTS = frozenset({"ConstantValue", "ConstantPointerValue", "ImportedAddressValue",
                                 "ExternalPointerValue"})
_IMPORT_SYMBOLS = frozenset({"ImportAddressSymbol", "ImportedFunctionSymbol", "ImportedDataSymbol",
                             "ExternalSymbol"})
_VIEW_FORMATS = MappingProxyType({"PE": "pe", "ELF": "elf", "Mach-O": "macho"})
_BUSY_STATES = frozenset({"DiscoveryState", "DisassembleState", "AnalyzeState", "ExtendedAnalyzeState"})
_GO_SECTIONS = (".gopclntab", "__gopclntab")
_GO_MARKERS = frozenset({".gopclntab", "__gopclntab", ".go.buildinfo", "__go_buildinfo", ".typelink",
                         ".itablink", "__typelink", "__itablink"})
_TEXT_SECTIONS = (".text", "__text")
_ENTRY_NAMES = frozenset(name for name, _kind in SELF_NAMES)


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def _where(item: Any) -> str:
    """A function, call instruction or call-site address as notes name it."""
    if isinstance(item, int):
        return f"call {item:#x}"
    start, at = _int(getattr(item, "start", None)), _int(getattr(item, "address", None))
    return f"function {start:#x}" if start is not None else "a call" if at is None else f"call {at:#x}"


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


def navigate(bv: Any, address: int) -> bool:
    """Move the UI to ``address`` (on the main thread); False when the view cannot navigate."""
    view = getattr(bv, "view", None)
    if not isinstance(view, str) or not view:
        view = f"Linear:{getattr(bv, 'view_type', '')}"
    mover = getattr(bv, "navigate", None)
    if not callable(mover):
        return False

    def move() -> None:
        try:
            mover(view, address)
        except Exception as exc:  # navigation is a convenience
            log("debug", f"could not navigate to {address:#x}: {exc}")

    runner = getattr(bn, "execute_on_main_thread", None)
    if callable(runner):
        runner(move)
    else:
        move()
    return True


def analysis_state(bv: Any) -> str:
    """The name of the view's analysis state (``IdleState`` ...), or "" when it cannot be read."""
    try:
        progress = getattr(bv, "analysis_progress", None)
    except Exception:
        return ""
    name = getattr(getattr(progress, "state", None), "name", "")
    return name if isinstance(name, str) else ""


def analysis_busy(state: str) -> bool:
    return state in _BUSY_STATES


# --------------------------------------------------------------------------- small helpers


def _api(obj: Any, name: str, *args: Any) -> Any:
    """Call ``obj.name(*args)``; ``None`` when the method is missing or raises."""
    method = getattr(obj, name, None)
    if not callable(method):
        return None
    try:
        return method(*args)
    except Exception:
        return None


def _int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value & MAX_ADDRESS


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value).replace("\x00", "").strip()
    return text[:MAX_NAME]


def _items(obj: Any, name: str) -> List[Any]:
    """``list(obj.name)``; empty when the operand is missing or cannot be read."""
    try:
        return list(getattr(obj, name, None) or [])
    except Exception:  # an IL operand of an unexpected shape
        return []


def _operation(expr: Any) -> str:
    name = getattr(getattr(expr, "operation", None), "name", None)
    return name if isinstance(name, str) else ""


def _unwrap(expr: Any) -> Any:
    for _round in range(8):
        if _operation(expr) not in _WRAPPERS:
            break
        expr = getattr(expr, "src", None)
    return expr


def _constant(expr: Any) -> Optional[int]:
    value = _int(getattr(expr, "constant", None))
    if value is None:
        return None
    if _operation(expr) == "MLIL_EXTERN_PTR":
        offset = getattr(expr, "offset", 0)
        if isinstance(offset, int) and not isinstance(offset, bool):
            value = (value + offset) & MAX_ADDRESS
    return value


def _dataflow(expr: Any) -> Optional[int]:
    """A constant that Binary Ninja's data flow knows for ``expr`` (``expr.value``)."""
    try:
        value = getattr(expr, "value", None)
    except Exception:
        return None
    if getattr(getattr(value, "type", None), "name", None) not in _DATAFLOW_CONSTANTS:
        return None
    number = _int(getattr(value, "value", None))
    offset = getattr(value, "offset", 0)
    if number is not None and isinstance(offset, int) and not isinstance(offset, bool) and \
            getattr(value.type, "name", "") == "ExternalPointerValue":
        number = (number + offset) & MAX_ADDRESS
    return number


def _symbol_names(symbol: Any) -> Tuple[str, Tuple[str, ...]]:
    if symbol is None:
        return "", ()
    full = _text(getattr(symbol, "full_name", None)) or _text(getattr(symbol, "name", None))
    aliases: List[str] = []
    for attribute in ("raw_name", "short_name", "name"):
        alias = _text(getattr(symbol, attribute, None))
        if alias and alias != full and alias not in aliases:
            aliases.append(alias)
    return full, tuple(aliases[:MAX_ALIASES])


def _is_import(symbol: Any) -> bool:
    return getattr(getattr(symbol, "type", None), "name", None) in _IMPORT_SYMBOLS


def _is_stack(var: Any) -> bool:
    return getattr(getattr(var, "source_type", None), "name", None) == "StackVariableSourceType"


def _param_index(params: Sequence[Any], var: Any) -> Optional[int]:
    if var is None:
        return None
    for index, candidate in enumerate(params):
        try:
            if candidate == var:
                return index if index <= 255 else None
        except Exception:
            return None
    return None


def _lookup(stores: Dict[Any, Any], var: Any) -> Any:
    try:
        return stores.get(var)
    except TypeError:  # an unhashable variable object
        return None


def _read(view: Any, start: Optional[int], length: int) -> bytes:
    if view is None or start is None or length <= 0:
        return b""
    data = _api(view, "read", start, length)
    return bytes(data) if isinstance(data, (bytes, bytearray)) else b""


def _view_length(view: Any) -> int:
    length = getattr(view, "length", None)
    if isinstance(length, int) and not isinstance(length, bool) and length >= 0:
        return length
    start, end = getattr(view, "start", None), getattr(view, "end", None)
    if isinstance(start, int) and isinstance(end, int) and end >= start:
        return end - start
    return 0


def _source(view: Any, start: int, length: int, page: int = 0x1000) -> PagedSource:
    return PagedSource(lambda offset, size: _read(view, start + offset, size), length, page_size=page)


def _entry_point(bv: Any) -> Optional[int]:
    try:
        return _int(getattr(bv, "entry_point", None))
    except Exception:
        return None


def _entry_function(bv: Any) -> Any:
    try:
        func = getattr(bv, "entry_function", None)
    except Exception:
        func = None
    if func is None:
        address = _entry_point(bv)
        func = _api(bv, "get_function_at", address) if address is not None else None
    return func


def _arch_name(bv: Any, func: Any = None) -> str:
    arch = getattr(func, "arch", None) or getattr(bv, "arch", None)
    return str(getattr(arch, "name", "") or "")


def _mode_bit_arch(name: str) -> bool:
    """Architectures whose code pointers carry a mode bit (ARM Thumb, MIPS16/microMIPS)."""
    lowered = name.lower()
    if lowered.startswith(("aarch64", "arm64")):
        return False
    return lowered.startswith(("arm", "thumb", "mips", "nanomips"))


# --------------------------------------------------------------------------- header


def binary_info(bv: Any) -> BinaryInfo:
    """Header information for ``bv``, rebased to the view's addresses.

    The file behind the view (its parent ``Raw`` view) is parsed first, read
    lazily page by page so that import and delay-load directories anywhere
    in the file are seen; when that is not the expected format (for example
    a universal Mach-O) the header mapped at the view's start is used.
    """
    expected = _VIEW_FORMATS.get(str(getattr(bv, "view_type", "") or ""))
    info: Optional[BinaryInfo] = None
    raw = getattr(bv, "parent_view", None)
    if raw is not None:
        start = getattr(raw, "start", 0)
        start = start if isinstance(start, int) and not isinstance(start, bool) else 0
        candidate = binfmt.sniff(_source(raw, start, min(_view_length(raw), MAX_RAW_SIZE)),
                                 layout=binfmt.LAYOUT_FILE)
        if candidate.format != "unknown" and expected in (None, candidate.format):
            info = candidate
    if info is None:
        candidate = binfmt.sniff(_read(bv, getattr(bv, "start", None), IMAGE_HEADER_READ), layout=binfmt.LAYOUT_IMAGE)
        if candidate.format != "unknown" and expected in (None, candidate.format):
            info = candidate
    if info is None:
        return BinaryInfo(format=expected or "unknown", notes=("the executable header could not be read",))
    entry = _entry_point(bv)
    if info.entry is not None and entry is not None and entry != info.entry:
        info = info.shifted(entry - info.entry)
    return info


# --------------------------------------------------------------------------- Go runtime metadata


def _sections(bv: Any) -> Dict[str, Any]:
    try:
        sections = getattr(bv, "sections", None) or {}
        return dict(sections) if hasattr(sections, "items") else {}
    except Exception:
        return {}


def _looks_like_go(bv: Any, sections: Dict[str, Any], info: Optional[BinaryInfo]) -> bool:
    if _GO_MARKERS & set(sections):
        return True
    if info is not None and info.format == "pe" and ".symtab" in sections:
        return True  # the Go linker always writes a .symtab section into PE files
    return False


def _text_start(bv: Any, sections: Dict[str, Any]) -> Optional[int]:
    for name in _TEXT_SECTIONS:
        start = _int(getattr(sections.get(name), "start", None))
        if start is not None:
            return start
    starts = [_int(getattr(s, "start", None)) for s in list(getattr(bv, "segments", None) or [])
              if getattr(s, "executable", False)]
    starts = [s for s in starts if s is not None]
    return min(starts) if starts else None


def _data_segments(bv: Any) -> List[Tuple[int, int]]:
    """(start, length) of the view's non-executable segments, in address order."""
    out = []
    for segment in list(getattr(bv, "segments", None) or []):
        start, end = _int(getattr(segment, "start", None)), _int(getattr(segment, "end", None))
        if start is not None and end is not None and end > start and not getattr(segment, "executable", False):
            out.append((start, end - start))
    return sorted(out)


def _go_tables(bv: Any, sections: Dict[str, Any], cancelled: Optional[Callable[[], bool]] = None,
               notes: Optional[List[str]] = None) -> Iterator[Tuple[int, PagedSource]]:
    """(address, source) of each pclntab of ``bv``: its section, else headers found in the data segments."""
    for name in _GO_SECTIONS:
        section = sections.get(name)
        start, length = _int(getattr(section, "start", None)), getattr(section, "length", 0)
        if start is not None and isinstance(length, int) and length > 0:
            yield start, _source(bv, start, length, GO_PAGE)
    budget = MAX_GO_SCAN
    for start, length in _data_segments(bv):
        if budget <= 0:
            return
        length = min(length, budget)
        budget -= length
        segment = _source(bv, start, length, GO_PAGE)
        unreadable: List[int] = []
        try:
            offsets = gopclntab.find_tables(segment, cancelled=cancelled, unreadable=unreadable)
        except Cancelled:
            return
        except ParseError:
            continue
        text = gopclntab.scan_gap(unreadable, length, start)
        if text and len(unreadable) * gopclntab.SCAN_CHUNK < length:  # none read: no file bytes (.bss)
            log("warn", text)
            if notes is not None:
                notes.append(text)
        for offset in offsets:
            yield start + offset, _source(bv, start + offset, length - offset, GO_PAGE)


def _go_bases(bv: Any, address: int, table: PagedSource, sections: Dict[str, Any],
              cancelled: Optional[Callable[[], bool]] = None) -> List[Tuple[str, Optional[int]]]:
    """Text bases to decode a pclntab with, best first (see :mod:`.core.gopclntab`).

    Before Go 1.18 the entries are absolute: ``[("absolute entries", None)]``.
    :class:`~.core.errors.Cancelled` is passed on.
    """
    header = gopclntab.header_text_start(table)
    if header is None:
        return [("absolute entries", None)]
    bases: List[Tuple[str, Optional[int]]] = []
    budget = MAX_GO_SCAN
    for start, length in _data_segments(bv):
        if budget <= 0:
            break
        length = min(length, budget)
        budget -= length
        try:
            text = gopclntab.moduledata_text(_source(bv, start, length, GO_PAGE), start, table, address,
                                             cancelled=cancelled)
        except Cancelled:
            raise
        except ParseError:
            continue
        if text is not None:
            bases.append(("moduledata.text", text))
            break
    if header and _api(bv, "is_offset_executable", header):
        bases.append(("the pclntab header's textStart", header))
    section = _text_start(bv, sections)
    if section is not None:
        bases.append(("the start of the text section", section))
    unique: List[Tuple[str, Optional[int]]] = []
    for label, base in bases:
        if all(base != other for _label, other in unique):
            unique.append((label, base))
    return unique


def _go_problem(bv: Any, found: Dict[str, int]) -> str:
    """Why decoded pclntab addresses cannot be right ("" when they can): each must start a function, or be
    executable and inside no other function, and agree with a function Binary Ninja already names so."""
    for name in gopclntab.GO_ENTRY_NAMES:
        address = found.get(name)
        if address is None:
            continue
        named = [_int(getattr(f, "start", None)) for f in _api(bv, "get_functions_by_name", name) or []]
        named = [n for n in named if n is not None]
        if named and address not in named:
            return f"{name} decodes to {address:#x}, but Binary Ninja names the function at {min(named):#x} {name}"
        if _api(bv, "get_function_at", address) is not None:
            continue
        if not _api(bv, "is_offset_executable", address):
            return f"{name} decodes to {address:#x}, which is not executable"
        for func in _api(bv, "get_functions_containing", address) or []:
            start = _int(getattr(func, "start", None))
            if start is not None and start != address:
                return f"{name} decodes to {address:#x}, inside the function at {start:#x}"
    return ""


def go_symbols(bv: Any, info: Optional[BinaryInfo] = None, notes: Optional[List[str]] = None,
               cancelled: Optional[Callable[[], bool]] = None) -> Dict[str, int]:
    """``main.main`` and ``runtime.main`` from the Go pclntab of ``bv`` (``{}`` for other binaries).

    Go 1.18+ tables use the text base of ``moduledata``, else textStart (when
    executable) or the text section; a result that does not fit the view
    (:func:`_go_problem`) is dropped and explained in ``notes``.  Cancelled
    scans return ``{}``.
    """
    sections = _sections(bv)
    if not _looks_like_go(bv, sections, info):
        return {}
    problems: List[str] = []
    seen: Set[int] = set()
    for address, table in _go_tables(bv, sections, cancelled, notes):
        if cancelled is not None and cancelled():
            return {}
        if address in seen:
            continue
        seen.add(address)
        if len(seen) > gopclntab.MAX_TABLES:
            break
        try:
            bases = _go_bases(bv, address, table, sections, cancelled)
        except Cancelled:
            return {}
        except ParseError:
            continue
        for label, base in bases:
            try:
                found = gopclntab.lookup(table, base=base, cancelled=cancelled)
            except Cancelled:
                return {}
            except ParseError:
                continue
            if "main.main" not in found:
                break
            problem = _go_problem(bv, found)
            if not problem:
                if notes is not None and base is not None:
                    notes.append(f"Go: the pclntab at {address:#x} was decoded with {label} ({base:#x})")
                return found
            problems.append(f"{problem} (text base: {label})")
    if notes is not None and problems:
        notes.append("Go: the pclntab was not used because no text base gives addresses that fit the view: "
                     + "; ".join(problems[:3]))
    return {}


# --------------------------------------------------------------------------- language-runtime evidence


def runtime_evidence(bv: Any, cancelled: Optional[Callable[[], bool]] = None) -> Tuple[str, ...]:
    """The language runtimes ``bv`` shows evidence of (``("rust",)`` or ``()``), see :mod:`.core.runtimes`.

    Symbols are looked up by name first; then the view's data is scanned for
    the standard library's panic locations, non-executable segments first,
    at most :data:`MAX_MARKER_SCAN` bytes in all.  The scan stops (with
    ``()``) when ``cancelled`` returns true.
    """
    for name in runtimes.RUST_SYMBOLS:
        if _api(bv, "get_symbols_by_name", name) or _api(bv, "get_symbols_by_name", "_" + name):
            return (runtimes.RUST,)
    if ".rustc" in _sections(bv):  # the metadata section of Rust dynamic libraries
        return (runtimes.RUST,)
    ranges = _data_segments(bv)
    for segment in list(getattr(bv, "segments", None) or []):
        start, end = _int(getattr(segment, "start", None)), _int(getattr(segment, "end", None))
        if start is not None and end is not None and end > start and getattr(segment, "executable", False):
            ranges.append((start, end - start))  # old ELF layouts keep .rodata in the text segment
    budget = MAX_MARKER_SCAN
    for start, length in ranges:
        if budget <= 0:
            break
        length = min(length, budget)
        budget -= length
        try:
            if runtimes.find_markers(_source(bv, start, length, GO_PAGE), cancelled=cancelled):
                return (runtimes.RUST,)
        except Cancelled:
            return ()
        except ParseError:  # a segment without file bytes (.bss): nothing to find there
            continue
    return ()


# --------------------------------------------------------------------------- calls


@dataclass
class _Context:
    """What the extractor knows about one function's variables."""

    params: List[Any]
    defs: Dict[Any, List[Any]] = field(default_factory=dict)
    stores: Dict[Any, int] = field(default_factory=dict)
    returned: Set[int] = field(default_factory=set)

    def define(self, var: Any, instruction: Any) -> None:
        try:
            self.defs.setdefault(var, []).append(instruction)
        except TypeError:
            pass

    def definitions(self, var: Any) -> List[Any]:
        return _lookup(self.defs, var) or []


class CallExtractor:
    """Reads the calls of Binary Ninja functions (MLIL, or call sites as a fallback) as core :class:`Call` objects.

    How argument values are recovered: README, "What it recognizes".
    ``create_functions`` lets the extractor create a user function where a
    followed code pointer has none.
    """

    def __init__(self, bv: Any, cancelled: Optional[Callable[[], bool]] = None, *,
                 limits: Limits = DEFAULT_LIMITS, max_instructions: int = MAX_INSTRUCTIONS,
                 create_functions: bool = False) -> None:
        self.bv = bv
        self._cancelled = cancelled or (lambda: False)
        self._limits = limits
        self._max_instructions = max_instructions
        self._create = create_functions
        self._calls: Dict[int, Tuple[Call, ...]] = {}
        self._refs: Dict[int, Ref] = {}
        self._thunks: Dict[int, Optional[Ref]] = {}
        arch = _arch_name(bv)
        self._mode_bit = _mode_bit_arch(arch)
        self._ppc = arch.lower().startswith(("ppc", "powerpc"))
        self._x86 = arch.lower() in ("x86", "i386", "i686")
        self.functions_read = 0
        self.thumb: Set[int] = set()       # code addresses that were reached through odd (Thumb) pointers
        self._pointers: Set[int] = set()   # code passed as data (a function-pointer argument, a loaded slot)
        self.created: List[int] = []       # functions created to follow a code pointer
        self.cap_notes = CappedNotes(16, " of the call reader")
        self.notes = self.cap_notes.items

    def note(self, text: str) -> bool:
        return self.cap_notes.add(text)

    def _capped(self, items: List[Any], cap: int, where: Any, what: str) -> List[Any]:
        """The first ``cap`` items; a cut is noted and logged as a warning."""
        if len(items) > cap:
            text = self.cap_notes.warning(cap_note(_where(where), len(items), what, cap))
            if text:
                log("warn", text)
        return items[:cap]

    # ------------------------------------------------------------------ resolver for the core

    def resolve(self, ref: Ref) -> Optional[Tuple[Call, ...]]:
        if self._cancelled():
            return None
        func = self.function_for(ref)
        return None if func is None else self.calls(func)

    def function_for(self, ref: Ref) -> Any:
        if ref.addr is not None:
            func = _api(self.bv, "get_function_at", ref.addr)
            if func is not None:
                return func
        for name in ref.names:
            functions = _api(self.bv, "get_functions_by_name", name) or []
            starts = sorted((f for f in functions if _int(getattr(f, "start", None)) is not None),
                            key=lambda f: f.start)
            if starts:
                return starts[0]
        if ref.addr is not None and ref.addr in self._pointers:
            return self._missing_function(ref.addr)
        return None

    def _missing_function(self, address: int) -> Any:
        """Code passed as a pointer but without a function: create one (annotate mode) or explain why the walk stops.

        The function is a *user* function, like the ones the annotation
        creates; the annotating commands run the walk inside the same undo
        group as the annotation (see :func:`undo_group`).
        """
        if not self._create:
            self.note(f"{address:#x} is code without a function, so its calls could not be read; "
                      "the annotating searches create the function")
            return None
        platform = getattr(self.bv, "platform", None)
        if address in self.thumb and platform is not None:
            found = _api(platform, "get_associated_platform_by_address", address | 1)
            if isinstance(found, tuple) and len(found) == 2:
                platform = found[0]
        if platform is not None:
            func = _api(self.bv, "create_user_function", address, platform)
        else:
            func = _api(self.bv, "create_user_function", address)
        if func is None:
            self.note(f"no function could be created at {address:#x}; its calls were not read")
            return None
        _api(self.bv, "update_analysis_and_wait")
        self.created.append(address)
        self.note(f"created a user function at {address:#x} to follow the start-up code")
        return _api(self.bv, "get_function_at", address) or func

    def ref_for_function(self, func: Any) -> Ref:
        start = _int(getattr(func, "start", None))
        return Ref() if start is None else self.ref_at(start)

    # ------------------------------------------------------------------ functions

    def calls(self, func: Any) -> Tuple[Call, ...]:
        start = _int(getattr(func, "start", None))
        if start is not None and start in self._calls:
            return self._calls[start]
        try:
            calls = self._from_mlil(func)
        except Exception as exc:  # IL generation failed for this function
            log("debug", f"MLIL of {start if start is None else hex(start)} unavailable: {exc}")
            calls = None
        if calls is None:
            calls = self._from_call_sites(func)
        self.functions_read += 1
        if start is not None:
            self._calls[start] = calls
        return calls

    @staticmethod
    def _mlil(func: Any) -> Any:
        mlil = getattr(func, "mlil", None)
        if mlil is None:
            mlil = getattr(func, "medium_level_il", None)
        return mlil

    def _from_mlil(self, func: Any) -> Optional[Tuple[Call, ...]]:
        mlil = self._mlil(func)
        source = getattr(mlil, "instructions", None) if mlil is not None else None
        if source is None:
            return None
        instructions = self._capped(list(islice(source, self._max_instructions + 1)), self._max_instructions,
                                    func, "MLIL instructions")
        rank = _block_order(mlil, len(instructions))
        context = _Context(list(getattr(func, "parameter_vars", None) or []))
        for index, instruction in enumerate(instructions):
            if not index % CANCEL_POLL and self._cancelled():
                return None  # the search ends: nothing more is read
            operation = _operation(instruction)
            if operation == "MLIL_SET_VAR":
                context.define(getattr(instruction, "dest", None), instruction)
            elif operation in _CALLS:
                for var in _items(instruction, "output"):
                    context.define(var, instruction)
        found: List[Tuple[Tuple[int, int, int], Call]] = []
        for index, instruction in enumerate(instructions):
            if not index % CANCEL_POLL and self._cancelled():
                return None
            operation = _operation(instruction)
            if operation == "MLIL_SET_VAR":
                self._record_store(instruction, context.stores)
            elif operation in _CALLS:
                following = instructions[index + 1] if index + 1 < len(instructions) else None
                call = self._call(instruction, operation, context, following)
                site = MAX_ADDRESS if call.site is None else call.site
                position = getattr(instruction, "instr_index", index)
                found.append(((rank(position if isinstance(position, int) else index), site, index), call))
                if len(found) >= self._limits.max_calls:
                    if any(_operation(i) in _CALLS for i in instructions[index + 1:]):
                        self._capped(found + [None], len(found), func, "calls")
                    break
            elif operation == "MLIL_RET":
                for value in _items(instruction, "src"):
                    produced = self._value(value, context).result_of
                    if produced is not None:
                        context.returned.add(produced)
        found.sort(key=lambda item: item[0])
        return tuple(replace(call, returned=True) if call.site is not None and call.site in context.returned
                     else call for _key, call in found)

    @staticmethod
    def _record_store(instruction: Any, stores: Dict[Any, int]) -> None:
        dest = getattr(instruction, "dest", None)
        if dest is None:
            return
        source = _unwrap(getattr(instruction, "src", None))
        value = _constant(source) if _operation(source) in _CONSTANTS else None
        try:
            if value is None:
                stores.pop(dest, None)
            else:
                stores[dest] = value
        except TypeError:
            pass

    def _call(self, instruction: Any, operation: str, context: _Context, following: Any) -> Call:
        raw = self._capped(_items(instruction, "params"), self._limits.max_args, instruction, "arguments")
        target = self._target(getattr(instruction, "dest", None), context)
        return Call(target=target, args=tuple(self._fields(self._value(p, context)) for p in raw),
                    site=_int(getattr(instruction, "address", None)), tail=operation in _TAIL_CALLS,
                    noreturn=self._noreturn(target, following))

    def _noreturn(self, target: Ref, following: Any) -> bool:
        if _operation(following) in _NO_RETURN:
            return True
        if target.addr is None or target.imported:
            return False
        func = _api(self.bv, "get_function_at", target.addr)
        if func is None:
            return False
        try:
            return not bool(getattr(func, "can_return", True))
        except Exception:
            return False

    def _from_call_sites(self, func: Any) -> Tuple[Call, ...]:
        sites = []
        for site in list(getattr(func, "call_sites", None) or []):
            address = _int(getattr(site, "address", None))
            if address is not None:
                sites.append(address)
        calls: List[Call] = []
        for count, address in enumerate(self._capped(sorted(set(sites)), self._limits.max_calls, func, "call sites")):
            if not count % CANCEL_POLL and self._cancelled():
                break
            callees = list(_api(self.bv, "get_callees", address, func) or [])
            targets = [t for t in (_int(c) for c in self._capped(callees, MAX_CALLEES_PER_SITE, address, "targets"))
                       if t is not None]
            if not targets:
                calls.append(Call(target=Ref(), site=address))
            for target in targets:
                calls.append(Call(target=self.code_ref(target), site=address))
        return tuple(self._capped(calls, self._limits.max_calls, func, "call targets"))

    # ------------------------------------------------------------------ expressions

    def _target(self, dest: Any, context: Optional[_Context] = None) -> Ref:
        dest = _unwrap(dest)
        operation = _operation(dest)
        if operation in _CONSTANTS:
            value = _constant(dest)
            if value is None:
                return Ref()
            return self.ref_at(value, slot=True) if operation == "MLIL_IMPORT" else self.code_ref(value)
        if operation == "MLIL_LOAD":
            slot = self._address(getattr(dest, "src", None), context)
            if slot is not None:
                return self._through_slot(slot)
            return Ref()
        if operation in _VARIABLES and context is not None:
            value = self._value(dest, context)
            if value.addr is not None and value.param is None and value.code:
                return value
            return Ref()
        flow = _dataflow(dest)
        return Ref() if flow is None else self.code_ref(flow)

    def _through_slot(self, slot: int) -> Ref:
        """``call [slot]``: an import address table entry, or a pointer to a function (a Go func value)."""
        symbol = _api(self.bv, "get_symbol_at", slot)
        if _is_import(symbol):
            return self.ref_at(slot, slot=True)
        pointer = _int(_api(self.bv, "read_pointer", slot))
        if pointer is None:
            return Ref()
        ref = self.code_ref(pointer)
        if _api(self.bv, "get_function_at", ref.addr) is None and ref.via is None:
            return Ref()
        return ref

    def _address(self, expr: Any, context: Optional[_Context], depth: int = 0) -> Optional[int]:
        """The address ``expr`` computes when it is a constant (directly, by data flow or by definition)."""
        expr = _unwrap(expr)
        if _operation(expr) in _CONSTANTS:
            return _constant(expr)
        if context is not None and _operation(expr) in _VARIABLES and depth < MAX_CHAIN:
            value = self._value(expr, context, depth + 1)
            if value.addr is not None and value.param is None:
                return value.addr
        return _dataflow(expr)

    def _value(self, expr: Any, context: _Context, depth: int = 0) -> Ref:
        expr = _unwrap(expr)
        operation = _operation(expr)
        if operation in _CONSTANTS:
            value = _constant(expr)
            return Ref() if value is None else self.code_ref(value, pointer=True)
        if operation in _VARIABLES:
            offset = getattr(expr, "offset", 0)
            if operation == "MLIL_VAR_FIELD" and offset not in (0, None):
                return Ref()
            ref = self._variable(getattr(expr, "src", None), context, depth)
            if ref.known or ref.param is not None or ref.result_of is not None or ref.stack:
                return ref
        elif operation == "MLIL_ADDRESS_OF":
            # Rust release builds: lang_start_internal(&closure, ...) where the closure's first word is main
            var = getattr(expr, "src", None)
            value = self._stored_constant(var, context, depth)
            if value is not None:
                ref = self.code_ref(value, pointer=True)
                if ref.code:
                    return ref
            return Ref(stack=True) if _is_stack(var) else Ref()
        elif operation == "MLIL_LOAD":
            slot = self._address(getattr(expr, "src", None), context, depth)
            if slot is not None:
                return self._load(slot)
            if self._derived(getattr(expr, "src", None), context, depth):
                return Ref(stack=True)
        elif operation in _ARITHMETIC and self._derived(expr, context, depth):
            return Ref(stack=True)
        flow = _dataflow(expr)
        return Ref() if flow is None else self.code_ref(flow)

    def _variable(self, var: Any, context: _Context, depth: int) -> Ref:
        index = _param_index(context.params, var)
        definitions = context.definitions(var)
        if index is not None and not definitions:
            return Ref(param=index)
        if len(definitions) == 1 and depth < MAX_CHAIN:
            definition = definitions[0]
            if _operation(definition) in _CALLS:
                site = _int(getattr(definition, "address", None))
                return Ref() if site is None else Ref(result_of=site)
            return self._value(getattr(definition, "src", None), context, depth + 1)
        value = _lookup(context.stores, var)
        if value is not None:
            return self.code_ref(value)
        return Ref(stack=True) if _is_stack(var) else Ref()

    def _stored_constant(self, var: Any, context: _Context, depth: int) -> Optional[int]:
        definitions = context.definitions(var)
        if len(definitions) == 1 and depth < MAX_CHAIN:
            source = _unwrap(getattr(definitions[0], "src", None))
            if _operation(source) in _CONSTANTS:
                return _constant(source)
        value = _lookup(context.stores, var)
        return value if isinstance(value, int) else None

    def _derived(self, expr: Any, context: _Context, depth: int) -> bool:
        """``expr`` is computed from the stack pointer or a pointer parameter (argc/argv at process start)."""
        if depth >= MAX_CHAIN:
            return False
        expr = _unwrap(expr)
        operation = _operation(expr)
        if operation == "MLIL_ADDRESS_OF":
            return _is_stack(getattr(expr, "src", None))
        if operation in _VARIABLES:
            var = getattr(expr, "src", None)
            if _is_stack(var) or (_param_index(context.params, var) is not None and not context.definitions(var)):
                return True
            definitions = context.definitions(var)
            return len(definitions) == 1 and _operation(definitions[0]) == "MLIL_SET_VAR" and \
                self._derived(getattr(definitions[0], "src", None), context, depth + 1)
        if operation in _ARITHMETIC:
            return any(self._derived(getattr(expr, side, None), context, depth + 1) for side in ("left", "right"))
        if operation == "MLIL_LOAD":
            return self._derived(getattr(expr, "src", None), context, depth + 1)
        return False

    def _load(self, slot: int) -> Ref:
        """The value loaded from a constant slot: an import, or a relocated pointer to code (GOT, literal pool)."""
        symbol = _api(self.bv, "get_symbol_at", slot)
        if _is_import(symbol):
            return self.ref_at(slot, slot=True)
        pointer = _int(_api(self.bv, "read_pointer", slot))
        if pointer is None:
            return Ref()
        ref = self.code_ref(pointer, pointer=True)
        return ref if ref.code else Ref()

    def _fields(self, ref: Ref) -> Ref:
        """The words of the data structure an argument points to.

        PowerPC: glibc's start-up info block {sda_base, main, init, fini};
        32-bit x86: C++Builder's MODULE_DATA table, whose word 6 is main;
        every architecture: a Rust ``dyn Fn`` vtable {drop_in_place, size,
        align, call_once, call_mut, call} (rustc's ``lang_start_internal``).
        Outside PowerPC only for a pointer into non-executable memory.
        """
        if ref.addr is None or ref.code or ref.imported or ref.param is not None:
            return ref
        if not self._ppc and (ref.addr < 0x10000 or _api(self.bv, "is_offset_executable", ref.addr)):
            return ref  # small constants and code are not tables
        size = getattr(self.bv, "address_size", 4)
        size = size if size in (4, 8) else 4
        count = MAX_FIELDS if self._ppc else MAX_TABLE_FIELDS if self._x86 else MAX_VTABLE_FIELDS
        words: List[Ref] = []
        for index in range(count):
            word = _int(_api(self.bv, "read_pointer", ref.addr + index * size))
            if word is None:
                break
            item = self.code_ref(word)
            if self._ppc and not item.code and size == 8:  # ELFv1: a function descriptor {entry, toc, env} in .opd
                entry = _int(_api(self.bv, "read_pointer", word))
                if entry is not None and self.code_ref(entry).code:
                    item = self.code_ref(entry)
            words.append(replace(item, fields=()))
        return replace(ref, fields=tuple(words)) if words else ref

    def code_ref(self, address: int, *, pointer: bool = False) -> Ref:
        """:meth:`ref_at` for a code pointer: the mode bit cleared and jump thunks followed.

        ``pointer`` marks code passed as data (an argument or a loaded value);
        only such places get a function created when the walk needs one.
        """
        if self._mode_bit and address & 1:
            even = address & ~1
            if _api(self.bv, "get_function_at", even) is not None or _api(self.bv, "is_offset_executable", even):
                self.thumb.add(even)
                address = even
        ref = self._follow(self.ref_at(address))
        if pointer and ref.code and ref.addr is not None and len(self._pointers) < 4096:
            self._pointers.add(ref.addr)
        return ref

    def _follow(self, ref: Ref) -> Ref:
        if ref.addr is None or not ref.code:
            return ref
        first = ref.addr
        current = ref
        seen = {first}
        for _round in range(MAX_THUNKS):
            if current.names and _entry_named(current):
                break  # a function called main (WinMain, ...) is the entry point, whatever it forwards to
            target = self._thunk_target(current.addr)  # type: ignore[arg-type]
            if target is None:
                break
            if target.imported:  # an import thunk: the stub itself, named after the import
                current = target
                break
            if target.addr in seen:
                break
            current = target
            seen.add(target.addr)  # type: ignore[arg-type]
        if current is ref:
            return ref
        return current if current.imported else replace(current, via=first)

    def _thunk_target(self, address: int) -> Optional[Ref]:
        """Where a jump thunk at ``address`` goes: one tail call or jump, passing its own parameters only."""
        if address in self._thunks:
            return self._thunks[address]
        self._thunks[address] = None
        func = _api(self.bv, "get_function_at", address)
        result: Optional[Ref] = None
        try:
            mlil = self._mlil(func) if func is not None else None
            source = getattr(mlil, "instructions", None) if mlil is not None else None
            body = [i for i in islice(source or (), 4) if _operation(i) != "MLIL_NOP"]
        except Exception:
            body = []
        if len(body) == 1 and _operation(body[0]) in _TAIL_CALLS | {"MLIL_JUMP"}:
            params = list(getattr(func, "parameter_vars", None) or [])
            passed = _items(body[0], "params")
            if all(_operation(_unwrap(p)) in _VARIABLES and _param_index(params, getattr(_unwrap(p), "src", None))
                   == position for position, p in enumerate(passed)):
                dest = _unwrap(getattr(body[0], "dest", None))
                operation = _operation(dest)
                if operation in _CONSTANTS and operation != "MLIL_IMPORT":
                    value = _constant(dest)
                    if value is not None and value != address:
                        if self._mode_bit:
                            value &= ~1
                        if _api(self.bv, "get_function_at", value) is not None:
                            result = self.ref_at(value)
                elif operation == "MLIL_LOAD":
                    slot = self._address(getattr(dest, "src", None), None)
                    symbol = _api(self.bv, "get_symbol_at", slot) if slot is not None else None
                    if _is_import(symbol):
                        name, aliases = _symbol_names(symbol)
                        result = Ref(name=name, addr=address, imported=True, stub=True, aliases=aliases)
        self._thunks[address] = result
        return result

    def ref_at(self, address: int, *, slot: bool = False) -> Ref:
        """What lives at ``address``: name, import status and whether it is code."""
        key = address if not slot else -1 - address
        cached = self._refs.get(key)
        if cached is not None:
            return cached
        func = None if slot else _api(self.bv, "get_function_at", address)
        symbol = getattr(func, "symbol", None) if func is not None else None
        if symbol is None:
            symbol = _api(self.bv, "get_symbol_at", address)
        name, aliases = _symbol_names(symbol)
        if not name and func is not None:
            name = _text(getattr(func, "name", None))
        imported = slot or _is_import(symbol)
        stub = imported and not slot and func is not None  # an import thunk: jmp [__imp_name]
        code = not imported and (func is not None or bool(_api(self.bv, "is_offset_executable", address)))
        ref = Ref(name=name, addr=address, imported=imported, code=code, aliases=aliases, stub=stub)
        if len(self._refs) < 65536:
            self._refs[key] = ref
        return ref


def _entry_named(ref: Ref) -> bool:
    """``ref`` carries the exact name of a user entry point (``main``, ``WinMain`` ...; ``j_main`` does not)."""
    return any(name in _ENTRY_NAMES or name.lstrip("_") in _ENTRY_NAMES for name in ref.names)


def _block_order(mlil: Any, count: int) -> Callable[[int], int]:
    """Instruction index -> position of its basic block in reverse post-order (0 when blocks are unknown).

    Execution order rather than address order: hot/cold splitting and
    out-of-order block layout place blocks anywhere, but a block always
    comes after the blocks that dominate it.  Successors are visited so
    that, between unrelated blocks, the lower address comes first.
    """
    try:
        blocks = list(islice(getattr(mlil, "basic_blocks"), MAX_BLOCKS + 1))
    except Exception:
        return lambda index: 0
    starts = [b.start for b in blocks if isinstance(getattr(b, "start", None), int)]
    if not blocks or len(blocks) > MAX_BLOCKS or len(starts) != len(blocks):
        return lambda index: 0
    by_start = {b.start: b for b in blocks}
    order: List[int] = []
    visited: Set[int] = set()
    stack: List[Tuple[int, bool]] = [(blocks[0].start, False)]
    while stack:
        start, done = stack.pop()
        if done:
            order.append(start)
            continue
        if start in visited:
            continue
        visited.add(start)
        stack.append((start, True))
        successors = []
        for edge in list(getattr(by_start[start], "outgoing_edges", None) or []):
            following = getattr(getattr(edge, "target", None), "start", None)
            if following in by_start and following not in visited:
                successors.append(following)
        for following in sorted(set(successors)):  # pushed low to high: the highest is finished first
            stack.append((following, False))
    rpo = {start: position for position, start in enumerate(reversed(order))}
    sorted_starts = sorted(starts)
    unreachable = len(rpo)

    def rank(index: int) -> int:
        position = bisect.bisect_right(sorted_starts, index) - 1
        if position < 0:
            return unreachable
        return rpo.get(sorted_starts[position], unreachable)

    return rank


def _past_entry_thunk(bv: Any, extractor: CallExtractor, func: Any, notes: List[str]) -> Any:
    """The start-up function when the entry function is only a jump thunk to it.

    With incremental linking (Debug builds) the image entry point is an ILT
    entry, ``jmp mainCRTStartup``; the runtime's levels then start one call
    deeper than the recognizers expect.
    """
    start = _int(getattr(func, "start", None))
    if start is None:
        return func
    ref = extractor.code_ref(start)
    if ref.via != start or ref.addr is None or ref.imported:
        return func
    target = _api(bv, "get_function_at", ref.addr)
    if target is None:
        return func
    notes.append(f"the entry function {start:#x} only jumps to {ref.addr:#x} (an incremental-linking thunk); "
                 "the search starts there")
    return target


@dataclass(frozen=True)
class ViewAnalysis:
    report: MatchReport
    info: BinaryInfo
    root: Optional[Ref]
    functions_read: int
    notes: Tuple[str, ...] = ()
    thumb: frozenset = frozenset()
    created: Tuple[int, ...] = ()


def analyze_view(bv: Any, *, root_function: Any = None, cancelled: Optional[Callable[[], bool]] = None,
                 limits: Limits = DEFAULT_LIMITS, create_functions: bool = False) -> ViewAnalysis:
    """Run the core matcher on ``bv`` starting at its entry function (or ``root_function``).

    ``create_functions`` allows creating user functions at code addresses the
    walk needs to follow (listed in ``created``); otherwise such places
    produce a note.  Run it inside :func:`undo_group` to make those functions
    part of the annotation's undo step.
    When the entry function only jumps to the start-up code (an incremental-
    linking thunk), the search starts at the target; the stripped Rust rules
    ask :func:`runtime_evidence` whether the binary contains Rust.
    """
    info = binary_info(bv)
    extractor = CallExtractor(bv, cancelled, limits=limits, create_functions=create_functions)
    func = root_function if root_function is not None else _entry_function(bv)
    root: Optional[Ref] = None
    entry_calls: Optional[Tuple[Call, ...]] = None
    notes: List[str] = []
    if func is not None and root_function is None:
        func = _past_entry_thunk(bv, extractor, func, notes)
    if func is not None:
        root = extractor.ref_for_function(func)
        entry_calls = extractor.calls(func)
    else:
        entry = _entry_point(bv)
        where = f" at the entry point {entry:#x}" if entry is not None else ""
        notes.append(f"the view has no entry function{where}; open the start-up code and use "
                     "Main Finder > Find From Current Function (Report Only)")
    try:
        symbols = go_symbols(bv, info, notes, cancelled=extractor._cancelled)
    except Exception as exc:  # metadata parsing must not end the search
        log("debug", f"Go pclntab not read: {exc}")
        symbols = {}
    if symbols:
        notes.append("Go: main.main and runtime.main were located through the pclntab")
    try:
        report = analyze(entry_calls, None, resolve=extractor.resolve, info=info, entry=root, limits=limits,
                         symbols=symbols, runtimes=lambda: runtime_evidence(bv, extractor._cancelled),
                         cancelled=extractor._cancelled)
    except Cancelled:
        report = MatchReport(entries=(), notes=("the search was cancelled",))
    return ViewAnalysis(report=report, info=info, root=root, functions_read=extractor.functions_read,
                        notes=tuple(notes) + extractor.cap_notes.lines(), thumb=frozenset(extractor.thumb),
                        created=tuple(extractor.created))


# --------------------------------------------------------------------------- results -> view


@dataclass
class ApplySummary:
    renamed: int = 0
    typed: int = 0
    commented: int = 0
    tagged: int = 0
    created: int = 0
    kept_names: int = 0
    name_conflicts: int = 0
    untyped: int = 0
    errors: int = 0
    changes: List[str] = field(default_factory=list)


class UndoGroup:
    """The undo step of :func:`undo_group`; :meth:`discard` reverts everything done in it when it closes."""

    def __init__(self) -> None:
        self.discarded = False
        self.reverted = False

    def discard(self) -> None:
        self.discarded = True


@contextmanager
def undo_group(bv: Any) -> Iterator[UndoGroup]:
    """Make the changes done inside one undo step of ``bv``.

    An exception, or :meth:`UndoGroup.discard`, reverts them instead (when
    the view can revert undo actions; ``reverted`` tells whether it did).
    Views without ``begin_undo_actions`` use ``undoable_transaction``, which
    reverts only on exceptions.
    """
    group = UndoGroup()
    begin = getattr(bv, "begin_undo_actions", None)
    commit = getattr(bv, "commit_undo_actions", None)
    revert = getattr(bv, "revert_undo_actions", None)
    if callable(begin) and callable(commit):
        state = begin()
        try:
            yield group
        except BaseException:
            (revert if callable(revert) else commit)(state)
            raise
        if group.discarded and callable(revert):
            revert(state)
            group.reverted = True
        else:
            commit(state)
        return
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield group
        return
    yield group


def _replaceable(symbol: Any) -> bool:
    """Only analysis-generated names are replaced: ``sub_401000``, or the auto name of an import thunk.

    User, export and debug-information names are never replaced.  An import
    thunk is replaceable because a found entry point that is one (a ``main``
    that only jumps to an imported ``AppMain``) is named after the import
    by the analysis, not by the program.
    """
    if not getattr(symbol, "auto", False):
        return False
    return is_auto_name(_text(getattr(symbol, "name", None))) or _is_import(symbol)


def _name_taken(bv: Any, name: str, address: int) -> Optional[int]:
    """The address of another symbol called ``name``, or ``None``."""
    for symbol in _api(bv, "get_symbols_by_name", name) or []:
        other = _int(getattr(symbol, "address", None))
        if other != address:
            return other if other is not None else MAX_ADDRESS
    return None


def _create_function(bv: Any, address: int, thumb: Collection[int]) -> Any:
    if not _api(bv, "is_offset_executable", address):
        return None
    platform = None
    if address in thumb:
        found = _api(getattr(bv, "platform", None), "get_associated_platform_by_address", address | 1)
        if isinstance(found, tuple) and len(found) == 2:
            platform = found[0]
    created = _api(bv, "create_user_function", address, platform) if platform is not None else \
        _api(bv, "create_user_function", address)
    return created if created is not None else _api(bv, "get_function_at", address)


def _rename(bv: Any, func: Any, entry: EntryPoint, summary: ApplySummary) -> None:
    symbol = getattr(func, "symbol", None) if func is not None else _api(bv, "get_symbol_at", entry.addr)
    current = _text(getattr(symbol, "name", None)) if symbol is not None else ""
    if current and name_matches(current, entry.name):
        return  # already named (also _main on Mach-O and _WinMain@16 on x86)
    if symbol is not None and current and not _replaceable(symbol):
        summary.kept_names += 1
        summary.changes.append(f"kept the existing name {current} at {entry.addr:#x} (not renamed to {entry.name})")
        return
    other = _name_taken(bv, entry.name, entry.addr)
    if other is not None:
        summary.name_conflicts += 1
        where = f"at {other:#x}" if other != MAX_ADDRESS else "elsewhere"
        summary.changes.append(f"{entry.name} is already the name of the symbol {where}; {entry.addr:#x} was "
                               "not renamed")
        return
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, entry.addr, entry.name))
    summary.renamed += 1
    if current:
        summary.changes.append(f"renamed {current} at {entry.addr:#x} to {entry.name}")
    else:
        what = "the function at" if func is not None else "the address"
        summary.changes.append(f"named {what} {entry.addr:#x} {entry.name}")


def _apply_prototype(bv: Any, func: Any, entry: EntryPoint, summary: ApplySummary) -> None:
    if getattr(func, "has_user_type", False) or not entry.prototype:
        return
    keep_cc = _arch_name(bv, func) == "x86"
    for text in candidates_for(entry.prototype, keep_calling_convention=keep_cc):
        try:
            parsed = bv.parse_type_string(text)
        except Exception:  # SyntaxError for unknown types; try the next spelling
            continue
        parsed_type = parsed[0] if isinstance(parsed, tuple) else parsed
        if parsed_type is None:
            continue
        func.set_user_type(parsed_type)
        summary.typed += 1
        summary.changes.append(f"set the type of {entry.name} to {text}")
        return
    summary.untyped += 1
    summary.changes.append(f"no spelling of the {entry.name} prototype could be parsed in this view")


def _comment(bv: Any, func: Any, entry: EntryPoint, summary: ApplySummary) -> None:
    text = comment_text(entry)
    if func is not None and hasattr(func, "comment"):
        before = getattr(func, "comment", "") or ""
        merged = merge_comment(before, text)
        if merged == before:
            return
        func.comment = merged
    else:
        before = _api(bv, "get_comment_at", entry.addr) or ""
        merged = merge_comment(before, text)
        if merged == before:
            return
        bv.set_comment_at(entry.addr, merged)
    summary.commented += 1
    verb = "updated" if "[Main Finder]" in before else "added"
    summary.changes.append(f"{verb} the Main Finder comment of {entry.name} at {entry.addr:#x}")


def _tag(bv: Any, func: Any, entry: EntryPoint, summary: ApplySummary) -> None:
    if func is None or not callable(getattr(func, "add_tag", None)):
        return
    data = f"{entry.name}: {kind_label(entry.kind)} ({entry.crt or 'runtime unknown'}, {entry.confidence:.2f})"
    existing = _api(func, "get_function_tags", None, TAG_TYPE) or []
    if any(getattr(tag, "data", None) == data for tag in existing):
        return
    if _api(bv, "get_tag_type", TAG_TYPE) is None:
        bv.create_tag_type(TAG_TYPE, TAG_ICON)
    if existing:
        _api(func, "remove_user_function_tags_of_type", TAG_TYPE)
    func.add_tag(TAG_TYPE, data)
    summary.tagged += 1
    summary.changes.append(f"tagged {entry.name} at {entry.addr:#x} (Tags: {TAG_TYPE})")


def apply_entry_points(bv: Any, entries: Sequence[EntryPoint], *, rename: bool = True, prototypes: bool = True,
                       comments: bool = True, tags: bool = False, thumb: Collection[int] = (),
                       undo: bool = True) -> ApplySummary:
    """Annotate ``bv`` in one undo group: names, prototypes, comments and tags for each entry point.

    The rules are in the README ("What it changes"); ``thumb`` lists Thumb
    addresses.  Every change and failure is listed in the summary.
    ``undo=False`` opens no undo group, for a caller that holds one.
    """
    summary = ApplySummary()
    if not entries:
        return summary
    with undo_group(bv) if undo else nullcontext():
        for entry in entries:
            try:
                func = _api(bv, "get_function_at", entry.addr)
                if func is None and (rename or prototypes or comments or tags):
                    func = _create_function(bv, entry.addr, thumb)
                    if func is not None:
                        summary.created += 1
                        summary.changes.append(f"created a function at {entry.addr:#x}")
                if rename:
                    _rename(bv, func, entry, summary)
                if prototypes and func is not None:
                    _apply_prototype(bv, func, entry, summary)
                if comments:
                    _comment(bv, func, entry, summary)
                if tags:
                    _tag(bv, func, entry, summary)
            except Exception as exc:  # one bad address must not abort the batch
                summary.errors += 1
                summary.changes.append(f"could not annotate {entry.addr:#x}: {exc}")
                log("warn", f"could not annotate {entry.addr:#x}: {exc}")
    return summary


# --------------------------------------------------------------------------- metadata


def _store(bv: Any, document: Callable[[], str]) -> bool:
    """Write ``document()`` under :data:`METADATA_KEY`, then drop the keys of earlier versions it replaces."""
    try:
        bv.store_metadata(METADATA_KEY, document())
    except Exception as exc:
        log("warn", f"could not store the results in the view: {exc}")
        return False
    for key in LEGACY_METADATA_KEYS:
        try:
            bv.query_metadata(key)
        except Exception:  # KeyError: nothing stored under the old key
            continue
        try:
            bv.remove_metadata(key)
        except Exception as exc:  # the new key is written; an old one left behind is only shadowed
            log("debug", f"could not remove the old results ({key}): {exc}")
    return True


def store_record(bv: Any, record: SearchRecord) -> bool:
    """Store a search in the view (:data:`METADATA_KEY`, an ``entry-finder/2`` document)."""
    return _store(bv, lambda: dumps_record(record))


def load_record(bv: Any) -> Optional[SearchRecord]:
    """The search stored in the view, or ``None`` (nothing stored, or unreadable).

    :data:`METADATA_KEY` is read first; only when it is missing are the keys
    of earlier versions (:data:`LEGACY_METADATA_KEYS`) read, so results saved
    by an earlier version are still shown.  A document that cannot be read
    (damaged, or written by a newer version) is logged and ignored.
    """
    for key in (METADATA_KEY,) + LEGACY_METADATA_KEYS:
        try:
            stored = bv.query_metadata(key)
        except KeyError:
            continue
        except Exception as exc:
            log("warn", f"could not read the stored results: {exc}")
            return None
        try:
            return loads_record(stored)
        except ParseError as exc:
            log("warn", f"ignoring unreadable stored results ({key}): {exc}")
            return None
    return None


def store_results(bv: Any, entries: Sequence[EntryPoint]) -> bool:
    """Store bare entries (an ``entry-finder/1`` document)."""
    return _store(bv, lambda: dumps_results(list(entries)))


def load_results(bv: Any) -> Optional[Tuple[EntryPoint, ...]]:
    """Entries stored by the last run (either document version), or ``None``."""
    record = load_record(bv)
    return None if record is None else record.entries
