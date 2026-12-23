"""Data model shared by the matcher, the header parsers and the Binary Ninja adapter.

Everything here is immutable (frozen dataclasses, tuples) and validated on
construction, so a model that exists is a model that is well-formed.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, List, Optional, Sequence, Tuple

from .errors import ModelError, ParseError

__all__ = [
    "DEFAULT_LIMITS",
    "FORMATS",
    "IMAGE_TYPES",
    "KINDS",
    "KIND_DLLMAIN",
    "KIND_DRIVERENTRY",
    "KIND_DELPHI_MAIN",
    "KIND_D_MAIN",
    "KIND_EFI_MAIN",
    "KIND_GO_MAIN",
    "KIND_MAIN",
    "KIND_NIM_MAIN",
    "KIND_RUST_MAIN",
    "KIND_WINMAIN",
    "KIND_WMAIN",
    "KIND_WWINMAIN",
    "MAX_ADDRESS",
    "SLOT_ORDER",
    "BinaryInfo",
    "Call",
    "EntryPoint",
    "CappedNotes",
    "Limits",
    "Ref",
    "calls_to_tuples",
    "cap_note",
    "check_address",
    "check_text",
    "kind_slot",
    "param",
    "parse_calls",
    "to_ref",
]

# --------------------------------------------------------------------------- entry kinds

KIND_MAIN = "MAIN"
KIND_WMAIN = "WMAIN"
KIND_WINMAIN = "WINMAIN"
KIND_WWINMAIN = "WWINMAIN"
KIND_DLLMAIN = "DLLMAIN"
KIND_DRIVERENTRY = "DRIVERENTRY"
KIND_GO_MAIN = "GO_MAIN"
KIND_RUST_MAIN = "RUST_MAIN"
KIND_D_MAIN = "D_MAIN"
KIND_NIM_MAIN = "NIM_MAIN"
KIND_DELPHI_MAIN = "DELPHI_MAIN"
KIND_EFI_MAIN = "EFI_MAIN"
KINDS: Tuple[str, ...] = (KIND_MAIN, KIND_WMAIN, KIND_WINMAIN, KIND_WWINMAIN, KIND_DLLMAIN, KIND_DRIVERENTRY,
                          KIND_GO_MAIN, KIND_RUST_MAIN, KIND_D_MAIN, KIND_NIM_MAIN, KIND_EFI_MAIN,
                          KIND_DELPHI_MAIN)

#: Kinds that compete for the same role.  A program has one console main (narrow or
#: wide) and at most one WinMain (narrow or wide); MinGW GUI programs have both,
#: because the runtime's own main calls WinMain.
_SLOTS = MappingProxyType({
    KIND_MAIN: "main",
    KIND_WMAIN: "main",
    KIND_WINMAIN: "winmain",
    KIND_WWINMAIN: "winmain",
    KIND_DLLMAIN: "dllmain",
    KIND_DRIVERENTRY: "driverentry",
    KIND_GO_MAIN: "go",
    KIND_RUST_MAIN: "rust",
    KIND_D_MAIN: "d",
    KIND_NIM_MAIN: "nim",
    KIND_EFI_MAIN: "efi",
    KIND_DELPHI_MAIN: "delphi",
})
#: Slot order used for tie-breaks: language-level entries first, then the C-level ones.
SLOT_ORDER: Tuple[str, ...] = ("rust", "go", "d", "nim", "delphi", "winmain", "main", "dllmain", "driverentry", "efi")

FORMATS: Tuple[str, ...] = ("pe", "elf", "macho", "unknown")
IMAGE_TYPES: Tuple[str, ...] = ("exe", "dll", "driver", "shared", "unknown")
_ENDIANS = ("", "little", "big")

MAX_ADDRESS = (1 << 64) - 1
MAX_NAME_LENGTH = 4096
MAX_ALIASES = 8
MAX_ARGS = 64
MAX_PARAM_INDEX = 255
MAX_EVIDENCE = 32
MAX_EVIDENCE_LENGTH = 512
MAX_ALTERNATIVES = 16
MAX_LIBRARIES = 256
MAX_NOTES = 32
MAX_FIELDS = 8


def kind_slot(kind: str) -> str:
    """The role (slot) an entry kind competes for."""
    try:
        return _SLOTS[kind]
    except (KeyError, TypeError):
        raise ModelError(f"unknown entry kind {kind!r}") from None


# --------------------------------------------------------------------------- validators


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_address(value: object, what: str) -> int:
    if not _is_int(value):
        raise ModelError(f"{what} must be an integer, not {type(value).__name__}")
    if not 0 <= value <= MAX_ADDRESS:  # type: ignore[operator]
        raise ModelError(f"{what} {value} is outside 0..2**64-1")
    return value  # type: ignore[return-value]


def _check_optional_address(value: object, what: str) -> None:
    if value is not None:
        check_address(value, what)


def check_text(value: object, what: str, *, limit: int = MAX_NAME_LENGTH, empty_ok: bool = True) -> str:
    if not isinstance(value, str):
        raise ModelError(f"{what} must be a string, not {type(value).__name__}")
    if not empty_ok and not value:
        raise ModelError(f"{what} must not be empty")
    if len(value) > limit:
        raise ModelError(f"{what} is longer than {limit} characters")
    if "\x00" in value:
        raise ModelError(f"{what} contains a NUL character")
    return value


def _check_bool(value: object, what: str) -> None:
    if not isinstance(value, bool):
        raise ModelError(f"{what} must be True or False")


def _check_text_tuple(value: object, what: str, *, count: int, limit: int) -> None:
    if not isinstance(value, tuple):
        raise ModelError(f"{what} must be a tuple")
    if len(value) > count:
        raise ModelError(f"{what} has more than {count} items")
    for item in value:
        check_text(item, f"{what} item", limit=limit)


# --------------------------------------------------------------------------- call graph input


@dataclass(frozen=True)
class Ref:
    """A call target or a call argument as seen at a call site.

    ``name``      symbol name ("" when unknown)
    ``addr``      address or constant value (None when unknown)
    ``param``     index of the *calling* function's own parameter when the value is
                  that parameter passed through unchanged
    ``imported``  an import or external symbol: it has no body in this binary and
                  is never a user entry point
    ``code``      ``addr`` is known to be code (a function start or executable memory)
    ``aliases``   further spellings of the name, for example the mangled raw name
    ``stub``      ``addr`` is a jump stub in this binary that forwards to the import ``name``
                  (``jmp [__imp_name]``); it is imported, but it has an address of its own
    ``via``       the jump thunk (an incremental-linking stub) the reference was reached through
    ``stack``     the value is computed from the stack pointer or from a pointer parameter
                  (``argc`` and ``argv`` in process start-up code)
    ``result_of`` call site of the call whose return value this argument is
    ``fields``    the words of the data structure the value points to (a start-up info block)
    """

    name: str = ""
    addr: Optional[int] = None
    param: Optional[int] = None
    imported: bool = False
    code: bool = False
    aliases: Tuple[str, ...] = ()
    stub: bool = False
    via: Optional[int] = None
    stack: bool = False
    result_of: Optional[int] = None
    fields: Tuple["Ref", ...] = ()

    def __post_init__(self) -> None:
        check_text(self.name, "Ref.name")
        _check_optional_address(self.addr, "Ref.addr")
        if self.param is not None and (not _is_int(self.param) or not 0 <= self.param <= MAX_PARAM_INDEX):
            raise ModelError(f"Ref.param must be an integer 0..{MAX_PARAM_INDEX}")
        _check_bool(self.imported, "Ref.imported")
        _check_bool(self.code, "Ref.code")
        _check_text_tuple(self.aliases, "Ref.aliases", count=MAX_ALIASES, limit=MAX_NAME_LENGTH)
        _check_bool(self.stub, "Ref.stub")
        _check_optional_address(self.via, "Ref.via")
        _check_bool(self.stack, "Ref.stack")
        _check_optional_address(self.result_of, "Ref.result_of")
        if (not isinstance(self.fields, tuple) or len(self.fields) > MAX_FIELDS
                or not all(isinstance(f, Ref) and not f.fields for f in self.fields)):
            raise ModelError(f"Ref.fields must be a tuple of at most {MAX_FIELDS} Ref objects without fields")

    @property
    def known(self) -> bool:
        """True when the reference names or addresses something."""
        return bool(self.name) or self.addr is not None

    @property
    def names(self) -> Tuple[str, ...]:
        """The name followed by the aliases, empty strings left out."""
        return tuple(n for n in (self.name,) + self.aliases if n)

    def label(self) -> str:
        through = f", through the thunk at {self.via:#x}" if self.via is not None else ""
        if self.name and self.addr is not None:
            return f"{self.name} ({self.addr:#x}{through})"
        if self.addr is not None and through:
            return f"{self.addr:#x} ({through[2:]})"
        if self.name:
            return self.name
        if self.addr is not None:
            return f"{self.addr:#x}"
        if self.param is not None:
            return f"parameter {self.param}"
        return "an unknown target"


def param(index: int) -> Ref:
    """A call argument that is the calling function's parameter ``index``, passed through unchanged."""
    return Ref(param=index)


@dataclass(frozen=True)
class Call:
    """One call made by a function, in address order within that function.

    ``calls`` optionally carries the calls made by the target itself (a
    synthetic call tree); ``None`` means "ask the resolver".  ``noreturn``
    marks a call that does not return (the callee cannot return, or a halt
    or trap follows it); ``returned`` a call whose return value is the
    calling function's own return value (``return f(...)``).
    """

    target: Ref
    args: Tuple[Ref, ...] = ()
    site: Optional[int] = None
    tail: bool = False
    calls: Optional[Tuple["Call", ...]] = None
    noreturn: bool = False
    returned: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.target, Ref):
            raise ModelError("Call.target must be a Ref")
        if (not isinstance(self.args, tuple) or len(self.args) > MAX_ARGS
                or not all(isinstance(a, Ref) for a in self.args)):
            raise ModelError(f"Call.args must be a tuple of at most {MAX_ARGS} Ref objects")
        _check_optional_address(self.site, "Call.site")
        _check_bool(self.tail, "Call.tail")
        _check_bool(self.noreturn, "Call.noreturn")
        _check_bool(self.returned, "Call.returned")
        if self.calls is not None and (not isinstance(self.calls, tuple)
                                       or not all(isinstance(c, Call) for c in self.calls)):
            raise ModelError("Call.calls must be None or a tuple of Call objects")


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class EntryPoint:
    """A user entry point found behind a C runtime.

    ``addr``, ``kind``, ``name``, ``prototype`` and ``confidence`` (0..1) are
    the result proper.  ``crt`` names the runtime family, ``pattern`` the
    recognizer that produced it, ``evidence`` lists human-readable reasons,
    ``alternatives`` other candidate addresses for the same role (sorted),
    ``current_name`` the name the function had when it was found and
    ``parent`` the entry this one was derived from (the C ``main`` of a Rust
    program, for example).
    """

    addr: int
    kind: str
    name: str
    prototype: str
    confidence: float
    crt: str = ""
    evidence: Tuple[str, ...] = ()
    alternatives: Tuple[int, ...] = ()
    current_name: str = ""
    pattern: str = ""
    parent: Optional[int] = None

    def __post_init__(self) -> None:
        check_address(self.addr, "EntryPoint.addr")
        if self.kind not in KINDS:
            raise ModelError(f"unknown entry kind {self.kind!r}")
        check_text(self.name, "EntryPoint.name", limit=256, empty_ok=False)
        check_text(self.prototype, "EntryPoint.prototype", limit=1024)
        confidence = self.confidence
        if (isinstance(confidence, bool) or not isinstance(confidence, (int, float))
                or not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0):
            raise ModelError("EntryPoint.confidence must be a finite number in 0..1")
        object.__setattr__(self, "confidence", float(confidence))
        check_text(self.crt, "EntryPoint.crt", limit=64)
        _check_text_tuple(self.evidence, "EntryPoint.evidence", count=MAX_EVIDENCE, limit=MAX_EVIDENCE_LENGTH)
        if not isinstance(self.alternatives, tuple) or len(self.alternatives) > MAX_ALTERNATIVES:
            raise ModelError(f"EntryPoint.alternatives must be a tuple of at most {MAX_ALTERNATIVES} addresses")
        for alternative in self.alternatives:
            check_address(alternative, "EntryPoint.alternatives item")
        if list(self.alternatives) != sorted(set(self.alternatives)) or self.addr in self.alternatives:
            raise ModelError("EntryPoint.alternatives must be sorted, unique and must not contain addr")
        check_text(self.current_name, "EntryPoint.current_name")
        check_text(self.pattern, "EntryPoint.pattern", limit=64)
        _check_optional_address(self.parent, "EntryPoint.parent")

    @property
    def slot(self) -> str:
        return kind_slot(self.kind)


@dataclass(frozen=True)
class BinaryInfo:
    """What the executable header says, as far as entry-point search cares.

    Addresses are the header's own (not rebased); see :meth:`shifted`.
    ``main`` is set only when the header itself names main (Mach-O ``LC_MAIN``).
    ``clr`` marks a .NET image (a PE with a CLR header); ``clr_entry`` is its
    managed entry-point token (``0x06xxxxxx``) when it has one, and
    ``clr_native_entry`` the address of the native code the CLR header names
    instead (``COMIMAGE_FLAGS_NATIVE_ENTRYPOINT``, mixed-mode C++/CLI images).
    """

    format: str = "unknown"
    bits: int = 0
    machine: str = ""
    endian: str = ""
    image_type: str = "unknown"
    subsystem: str = ""
    image_base: int = 0
    entry: Optional[int] = None
    main: Optional[int] = None
    interpreter: str = ""
    libraries: Tuple[str, ...] = ()
    notes: Tuple[str, ...] = ()
    clr: bool = False
    clr_entry: Optional[int] = None
    clr_native_entry: Optional[int] = None

    def __post_init__(self) -> None:
        if self.format not in FORMATS:
            raise ModelError(f"unknown binary format {self.format!r}")
        if not _is_int(self.bits) or self.bits not in (0, 32, 64):
            raise ModelError("BinaryInfo.bits must be 0, 32 or 64")
        check_text(self.machine, "BinaryInfo.machine", limit=32)
        if self.endian not in _ENDIANS:
            raise ModelError("BinaryInfo.endian must be '', 'little' or 'big'")
        if self.image_type not in IMAGE_TYPES:
            raise ModelError(f"unknown image type {self.image_type!r}")
        check_text(self.subsystem, "BinaryInfo.subsystem", limit=32)
        check_address(self.image_base, "BinaryInfo.image_base")
        _check_optional_address(self.entry, "BinaryInfo.entry")
        _check_optional_address(self.main, "BinaryInfo.main")
        check_text(self.interpreter, "BinaryInfo.interpreter", limit=4096)
        _check_text_tuple(self.libraries, "BinaryInfo.libraries", count=MAX_LIBRARIES, limit=512)
        _check_text_tuple(self.notes, "BinaryInfo.notes", count=MAX_NOTES, limit=MAX_EVIDENCE_LENGTH)
        _check_bool(self.clr, "BinaryInfo.clr")
        if self.clr_entry is not None and (not _is_int(self.clr_entry) or not 0 <= self.clr_entry <= 0xFFFFFFFF):
            raise ModelError("BinaryInfo.clr_entry must be None or a 32-bit token")
        _check_optional_address(self.clr_native_entry, "BinaryInfo.clr_native_entry")

    def shifted(self, delta: int) -> "BinaryInfo":
        """The same information with every address moved by ``delta`` (for a rebased view)."""
        if not _is_int(delta):
            raise ModelError("the shift must be an integer")
        if delta == 0:
            return self

        def move(address: Optional[int]) -> Optional[int]:
            return None if address is None else (address + delta) & MAX_ADDRESS

        return replace(self, image_base=(self.image_base + delta) & MAX_ADDRESS, entry=move(self.entry),
                       main=move(self.main), clr_native_entry=move(self.clr_native_entry))


# --------------------------------------------------------------------------- limits


def cap_note(where: str, count: int, what: str, cap: int, verb: str = "read") -> str:
    """The note for a cap that dropped work: at least ``count`` ``what`` at ``where``, only ``cap`` used."""
    return f"{where}: at least {count} {what}; only the first {cap} were {verb}"


class CappedNotes:
    """Notes without repeats; past ``limit`` further notes are counted, and :meth:`lines` says how many.

    The texts of counted notes are remembered (to count each once) only up
    to ``MAX_OMITTED_TEXTS``; further ones are not counted, and the count
    then reads "at least N", so memory stays bounded on hostile input.
    """

    MAX_OMITTED_TEXTS = 4096

    def __init__(self, limit: int, label: str = "") -> None:
        self.limit = limit
        self.label = label
        self.items: List[str] = []
        self.omitted: set = set()
        self.saturated = False  # counted notes past MAX_OMITTED_TEXTS were not counted
        self.warned_counted = False  # :meth:`warning` said that further notes are only counted

    def add(self, text: str) -> bool:
        """Add ``text``; False when it was already added (kept or counted)."""
        if text in self.items or text in self.omitted:
            return False
        if len(self.items) < self.limit:
            self.items.append(text)
        elif len(self.omitted) < self.MAX_OMITTED_TEXTS:
            self.omitted.add(text)
        else:
            self.saturated = True
        return True

    def warning(self, text: str) -> Optional[str]:
        """Add ``text``; the line to log at warn level: ``text`` when it is kept, once a line saying that
        further notes are only counted, else None (a repeat, or a note counted after that line)."""
        if not self.add(text):
            return None
        if text in self.items:
            return text
        if self.warned_counted:
            return None
        self.warned_counted = True
        return f"further notes{self.label} are counted, not logged"

    def lines(self) -> Tuple[str, ...]:
        if not self.omitted:
            return tuple(self.items)
        prefix = "at least " if self.saturated else ""
        return tuple(self.items) + (f"{prefix}{len(self.omitted)} further note(s){self.label} omitted",)



@dataclass(frozen=True)
class Limits:
    """Hard caps that keep parsing and matching bounded on hostile input."""

    max_calls: int = 4096          # calls per function
    max_args: int = 32             # arguments per call
    max_name: int = 1024           # characters per name
    max_nesting: int = 32          # nesting of inline call trees
    max_total_calls: int = 100_000  # calls in one inline call tree
    max_functions: int = 128       # functions fetched from the resolver per analysis
    max_candidates: int = 32       # hits kept per hop
    max_branches: int = 8          # partial matches followed per pattern

    def __post_init__(self) -> None:
        bounds = (("max_calls", 1_000_000), ("max_args", MAX_ARGS), ("max_name", MAX_NAME_LENGTH),
                  ("max_nesting", 64), ("max_total_calls", 10_000_000), ("max_functions", 100_000),
                  ("max_candidates", 1024), ("max_branches", 256))
        for name, upper in bounds:
            value = getattr(self, name)
            if not _is_int(value) or not 1 <= value <= upper:
                raise ModelError(f"Limits.{name} must be an integer 1..{upper}")


DEFAULT_LIMITS = Limits()


# --------------------------------------------------------------------------- descriptor parsing


def to_ref(value: Any, *, what: str = "reference", max_name: int = MAX_NAME_LENGTH) -> Ref:
    """Coerce a reference descriptor.

    Accepted: a :class:`Ref`; ``None`` (unknown); an ``int`` address; a ``str``
    name; or a ``(name, address)`` pair.
    """
    if isinstance(value, Ref):
        ref = value
    elif value is None:
        return Ref()
    elif isinstance(value, bool):
        raise ParseError(f"{what}: True/False is neither an address nor a name")
    else:
        try:
            if isinstance(value, int):
                ref = Ref(addr=value)
            elif isinstance(value, str):
                ref = Ref(name=value)
            elif (isinstance(value, (tuple, list)) and len(value) == 2 and isinstance(value[0], str)
                  and _is_int(value[1])):
                ref = Ref(name=value[0], addr=value[1])
            else:
                raise ParseError(f"{what}: expected a name, an address, a (name, address) pair, a Ref or None, "
                                 f"not {type(value).__name__}")
        except ModelError as exc:
            raise ParseError(f"{what}: {exc}") from None
    if any(len(name) > max_name for name in ref.names):
        raise ParseError(f"{what}: a name is longer than {max_name} characters")
    return ref


def parse_calls(value: Any, *, limits: Limits = DEFAULT_LIMITS) -> Tuple[Call, ...]:
    """Normalize call descriptors into :class:`Call` objects.

    ``value`` is a list or tuple whose items are :class:`Call` objects or
    ``(target, args)`` / ``(target, args, calls)`` tuples, where ``target`` and
    every argument are reference descriptors (see :func:`to_ref`) and ``calls``
    is the target's own call list in the same format (or ``None``).  Nesting,
    counts and name lengths are capped by ``limits``; any violation raises
    :class:`ParseError`.
    """
    if not isinstance(limits, Limits):
        raise ParseError("limits must be a Limits instance")
    budget = [limits.max_total_calls]
    return _parse_call_list(value, 0, limits, budget)


def _parse_call_list(value: Any, depth: int, limits: Limits, budget: List[int]) -> Tuple[Call, ...]:
    if depth > limits.max_nesting:
        raise ParseError(f"call lists are nested more than {limits.max_nesting} levels deep")
    if not isinstance(value, (list, tuple)):
        raise ParseError(f"a call list must be a list or a tuple, not {type(value).__name__}")
    if len(value) > limits.max_calls:
        raise ParseError(f"a function has more than {limits.max_calls} calls")
    calls = []
    for index, item in enumerate(value):
        budget[0] -= 1
        if budget[0] < 0:
            raise ParseError(f"the call tree has more than {limits.max_total_calls} calls")
        calls.append(_parse_call(item, index, depth, limits, budget))
    return tuple(calls)


def _parse_call(item: Any, index: int, depth: int, limits: Limits, budget: List[int]) -> Call:
    what = f"call #{index}"
    if isinstance(item, Call):
        if len(item.args) > limits.max_args:
            raise ParseError(f"{what} has more than {limits.max_args} arguments")
        for ref in (item.target,) + item.args:
            to_ref(ref, what=what, max_name=limits.max_name)
        if item.calls is not None:
            _parse_call_list(item.calls, depth + 1, limits, budget)
        return item
    if not isinstance(item, (list, tuple)) or not 2 <= len(item) <= 3:
        raise ParseError(f"{what}: expected a Call or a (target, args[, calls]) tuple, not {type(item).__name__}")
    target = to_ref(item[0], what=f"{what} target", max_name=limits.max_name)
    raw_args = item[1]
    if raw_args is None:
        args: Tuple[Ref, ...] = ()
    elif isinstance(raw_args, (list, tuple)):
        if len(raw_args) > limits.max_args:
            raise ParseError(f"{what} has more than {limits.max_args} arguments")
        args = tuple(to_ref(a, what=f"{what} argument {i}", max_name=limits.max_name) for i, a in enumerate(raw_args))
    else:
        raise ParseError(f"{what}: the arguments must be a list or a tuple, not {type(raw_args).__name__}")
    nested = None
    if len(item) == 3 and item[2] is not None:
        nested = _parse_call_list(item[2], depth + 1, limits, budget)
    return Call(target=target, args=args, calls=nested)


def _ref_descriptor(ref: Ref) -> Any:
    """The shortest descriptor that :func:`to_ref` turns back into ``ref``."""
    if (ref.param is not None or ref.imported or ref.code or ref.aliases or ref.stub or ref.via is not None
            or ref.stack or ref.result_of is not None or ref.fields):
        return ref
    if ref.name and ref.addr is not None:
        return (ref.name, ref.addr)
    if ref.name:
        return ref.name
    if ref.addr is not None:
        return ref.addr
    return None


def calls_to_tuples(calls: Sequence[Call], *, limits: Limits = DEFAULT_LIMITS) -> List[Any]:
    """Inverse of :func:`parse_calls` for calls without call sites or tail flags.

    Calls that carry a ``site`` or a ``tail``, ``noreturn`` or ``returned``
    flag are kept as :class:`Call` objects so that nothing is lost.
    """
    return _calls_to_tuples(calls, 0, limits)


def _calls_to_tuples(calls: Sequence[Call], depth: int, limits: Limits) -> List[Any]:
    if depth > limits.max_nesting:
        raise ParseError(f"call lists are nested more than {limits.max_nesting} levels deep")
    out: List[Any] = []
    for call in calls:
        if not isinstance(call, Call):
            raise ParseError("calls_to_tuples expects Call objects")
        if call.site is not None or call.tail or call.noreturn or call.returned:
            out.append(call)
            continue
        target = _ref_descriptor(call.target)
        args = [_ref_descriptor(a) for a in call.args]
        if call.calls is None:
            out.append((target, args))
        else:
            out.append((target, args, _calls_to_tuples(call.calls, depth + 1, limits)))
    return out
