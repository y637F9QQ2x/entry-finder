"""Offline stand-in for the parts of the Binary Ninja Python API used by Main Finder (tests only).

Signatures follow the real API (``tests/test_fake_api_conformance.py``
compares them with the real Python sources when an installation is found),
so a wrong argument list fails here as it would in the product.  Module-level
lists record what the plugin did; ``_reset_all()`` clears all shared state.

Test-only helpers (not part of the real API) are prefixed ``fake_`` or
``mlil_``, or are methods named ``add_fake_*``.
"""

from __future__ import annotations

import enum
import itertools
import json
import re
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------- enums (the API's numeric values)


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class MediumLevelILOperation(enum.IntEnum):
    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_SET_VAR_FIELD = 2
    MLIL_LOAD = 6
    MLIL_STORE = 8
    MLIL_VAR = 10
    MLIL_VAR_FIELD = 11
    MLIL_ADDRESS_OF = 13
    MLIL_CONST = 17
    MLIL_CONST_PTR = 19
    MLIL_EXTERN_PTR = 20
    MLIL_IMPORT = 22
    MLIL_ADD = 23
    MLIL_SUB = 25
    MLIL_SX = 50
    MLIL_ZX = 51
    MLIL_LOW_PART = 52
    MLIL_JUMP = 53
    MLIL_CALL = 56
    MLIL_CALL_UNTYPED = 57
    MLIL_RET = 64
    MLIL_NORET = 65
    MLIL_IF = 66
    MLIL_GOTO = 67
    MLIL_TAILCALL = 83
    MLIL_TAILCALL_UNTYPED = 84
    MLIL_BP = 87
    MLIL_TRAP = 88
    MLIL_UNDEF = 89


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []        # (level, text, logger)
MESSAGES: List[tuple] = []   # (title, text, buttons, icon)
REPORTS: List[tuple] = []    # (view or None, title, contents, plaintext)
STATE: Dict[str, Any] = {"ui": False}
MAIN_THREAD: List[Any] = []  # callables passed to execute_on_main_thread


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    RESPONSES.clear()
    MAIN_THREAD.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, "number"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, value, resource, "number")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    """Runs ``func`` right away (there is no UI thread in the tests) and records it."""
    MAIN_THREAD.append(func)
    func()


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    return MessageBoxButtonResult.OKButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((None, title, contents, contents))


RESPONSES: Dict[str, List[Any]] = {}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str) -> Any:
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else None


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("get_choice_input")


def get_text_line_input(prompt: str, title: str) -> Optional[str]:
    return _answer("get_text_line_input")


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input")


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str, address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"

    def get_associated_arch_by_address(self, addr: int) -> Tuple["Architecture", int]:
        if self.name == "armv7" and addr & 1:
            return Architecture("thumb2", self.address_size), addr & ~1
        return self, addr


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None) -> None:
        self.name = name
        self.arch = arch

    def get_associated_platform_by_address(self, addr):
        if self.arch is not None and self.arch.name == "armv7" and addr & 1:
            return Platform(self.name.replace("armv7", "thumb2"), Architecture("thumb2", self.arch.address_size)), \
                addr & ~1
        return self, addr


class AnalysisProgress:
    def __init__(self, state: AnalysisState, count: int = 0, total: int = 0) -> None:
        self.state = state
        self.count = count
        self.total = total

    def __str__(self) -> str:
        return f"{self.state.name} ({self.count}/{self.total})"


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class RegisterValue:
    """What ``MediumLevelILInstruction.value`` returns: a dataflow value and its type."""

    def __init__(self, value_type: RegisterValueType = RegisterValueType.UndeterminedValue, value: int = 0,
                 offset: int = 0) -> None:
        self.type = value_type
        self.value = value
        self.offset = offset


class Type:
    """What ``parse_type_string`` returns: remembers the text it was parsed from."""

    def __init__(self, text: str) -> None:
        self.text = text

    def immutable_copy(self) -> "Type":
        return self

    def __str__(self) -> str:
        return self.text


class QualifiedName:
    def __init__(self, name: str) -> None:
        self.name = [name]

    def __str__(self) -> str:
        return "::".join(self.name)


class Symbol:
    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        self.type = sym_type
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name
        self.name = self.raw_name  # as in the real API: CoreSymbol.name is the raw (mangled) name
        self.binding = binding if binding is not None else SymbolBinding.NoBinding
        self.auto = False

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.name!r} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


def fake_auto_symbol(sym_type: SymbolType, addr: int, name: str, raw_name: Optional[str] = None) -> Symbol:
    symbol = Symbol(sym_type, addr, name, raw_name=raw_name)
    symbol.auto = True
    return symbol


class Segment:
    def __init__(self, start: int, end: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable) -> None:
        self.start = start
        self.end = end
        self.flags = int(flags)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)


class Section:
    def __init__(self, name: str, start: int, length: int, section_type: str = "") -> None:
        self.name = name
        self.start = start
        self.length = length
        self.type = section_type

    @property
    def end(self) -> int:
        return self.start + self.length

    def __contains__(self, i: int) -> bool:
        return self.start <= i < self.end


_SESSION_IDS = itertools.count(1)


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self._session_id = next(_SESSION_IDS)

    @property
    def session_id(self) -> int:
        """Unique per opened file, as in the real API."""
        return self._session_id


class ReferenceSource:
    def __init__(self, function: Any, arch: Any, address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address


class Variable:
    """MLIL variable: compared and hashed by name within the fake."""

    def __init__(self, name: str, source_type: VariableSourceType = VariableSourceType.RegisterVariableSourceType,
                 storage: int = 0) -> None:
        self.name = name
        self.source_type = source_type
        self.storage = storage

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Variable) and other.name == self.name

    def __hash__(self) -> int:
        return hash(("var", self.name))

    def __repr__(self) -> str:
        return f"<var {self.name}>"


class MediumLevelILInstruction:
    """Generic MLIL expression or instruction: ``operation`` plus the operands given as keywords."""

    def __init__(self, operation: MediumLevelILOperation, address: int = 0, **operands: Any) -> None:
        self.operation = operation
        self.address = address
        for name, value in operands.items():
            setattr(self, name, value)

    def __repr__(self) -> str:
        return f"<{self.operation.name} @ {self.address:#x}>"


class BasicBlockEdge:
    def __init__(self, source: Any, target: Any) -> None:
        self.source = source
        self.target = target


class MediumLevelILBasicBlock:
    """Instruction indices ``start`` (inclusive) to ``end`` (exclusive), as in the real API."""

    def __init__(self, start: int, end: int) -> None:
        self.start = start
        self.end = end
        self.outgoing_edges: List[BasicBlockEdge] = []

    def add_fake_successor(self, block: "MediumLevelILBasicBlock") -> None:
        self.outgoing_edges.append(BasicBlockEdge(self, block))


class MediumLevelILFunction:
    def __init__(self, source_function: "Function", instructions: Sequence[MediumLevelILInstruction],
                 blocks: Optional[Sequence[MediumLevelILBasicBlock]] = None) -> None:
        self.source_function = source_function
        self._instructions = list(instructions)
        self._blocks = list(blocks) if blocks is not None else None

    @property
    def instructions(self) -> Iterator[MediumLevelILInstruction]:
        yield from self._instructions

    @property
    def basic_blocks(self) -> List[MediumLevelILBasicBlock]:
        if self._blocks is None:
            raise AttributeError("no basic blocks in this fake function")
        return list(self._blocks)


_Op = MediumLevelILOperation


def mlil_const(value: int) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_CONST, constant=value)


def mlil_const_ptr(value: int) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_CONST_PTR, constant=value)


def mlil_import(value: int) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_IMPORT, constant=value)


def mlil_extern_ptr(value: int, offset: int = 0) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_EXTERN_PTR, constant=value, offset=offset)


def mlil_var(var: Variable) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_VAR, src=var)


def mlil_var_field(var: Variable, offset: int) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_VAR_FIELD, src=var, offset=offset)


def mlil_address_of(var: Variable) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_ADDRESS_OF, src=var)


def mlil_load(src: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_LOAD, src=src)


def mlil_add(left: MediumLevelILInstruction, right: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_ADD, left=left, right=right)


def mlil_valued(expr: MediumLevelILInstruction, value: int,
                value_type: RegisterValueType = RegisterValueType.ConstantPointerValue) -> MediumLevelILInstruction:
    """``expr`` with a dataflow value (what Binary Ninja's ``expr.value`` would report)."""
    expr.value = RegisterValue(value_type, value)
    return expr


def mlil_set_var_field(address: int, dest: Variable, offset: int,
                       src: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_SET_VAR_FIELD, address, dest=dest, offset=offset, src=src)


def mlil_jump(address: int, dest: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_JUMP, address, dest=dest)


def mlil_noret(address: int) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_NORET, address)


def mlil_sx(src: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_SX, src=src)


def mlil_zx(src: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_ZX, src=src)


def mlil_set_var(address: int, dest: Variable, src: MediumLevelILInstruction) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_SET_VAR, address, dest=dest, src=src)


def mlil_call(address: int, dest: MediumLevelILInstruction, params: Sequence[MediumLevelILInstruction] = (), *,
              tail: bool = False, untyped: bool = False,
              output: Sequence[Variable] = ()) -> MediumLevelILInstruction:
    if tail:
        operation = _Op.MLIL_TAILCALL_UNTYPED if untyped else _Op.MLIL_TAILCALL
    else:
        operation = _Op.MLIL_CALL_UNTYPED if untyped else _Op.MLIL_CALL
    return MediumLevelILInstruction(operation, address, dest=dest, params=list(params), output=list(output))


def mlil_ret(address: int, src: Sequence[MediumLevelILInstruction] = ()) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(_Op.MLIL_RET, address, src=list(src))


class Function:
    def __init__(self, view: "BinaryView", start: int, *, name: Optional[str] = None, user_name: bool = False,
                 symbol_type: SymbolType = SymbolType.FunctionSymbol, raw_name: Optional[str] = None,
                 instructions: Optional[Sequence[MediumLevelILInstruction]] = None,
                 params: Sequence[Variable] = (), call_sites: Sequence[int] = (),
                 mlil_error: Optional[Exception] = None, arch: Optional[Architecture] = None,
                 can_return: bool = True, blocks: Optional[Sequence[MediumLevelILBasicBlock]] = None,
                 size: int = 1) -> None:
        self._view = view
        self._start = start
        self.size = max(1, size)  # the function's body covers [start, start + size)
        self._instructions = list(instructions) if instructions is not None else None
        self._blocks = blocks
        self.can_return = can_return
        self.tags: List[Tag] = []
        self.parameter_vars = list(params)
        self.call_sites = [ReferenceSource(self, arch, a) for a in call_sites]
        self.mlil_error = mlil_error
        self.has_user_type = False
        self.user_type: Optional[Type] = None
        self._comment = ""
        self.comments: Dict[int, str] = {}
        self._arch = arch
        symbol = Symbol(symbol_type, start, name or f"sub_{start:x}", raw_name=raw_name)
        symbol.auto = not user_name
        self._symbol = symbol

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def arch(self) -> Optional[Architecture]:
        return self._arch or self._view.arch

    @property
    def symbol(self) -> Symbol:
        return self._view.user_symbols.get(self._start) or self._symbol

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: str) -> None:
        self._view.define_user_symbol(Symbol(SymbolType.FunctionSymbol, self._start, value))

    @property
    def mlil(self) -> Optional[MediumLevelILFunction]:
        if self.mlil_error is not None:
            raise self.mlil_error
        if self._instructions is None:
            return None
        return MediumLevelILFunction(self, self._instructions, self._blocks)

    @property
    def medium_level_il(self) -> Optional[MediumLevelILFunction]:
        return self.mlil

    @property
    def comment(self) -> str:
        return self._comment

    @comment.setter
    def comment(self, comment: str) -> None:
        self._view.mutations.append(("function_comment", self._start))
        self._comment = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("comment", addr))
        self.comments[addr] = comment

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Optional[Architecture] = None) -> None:
        found = self._view.get_tag_type(tag_type)
        if found is None:
            return
        self.tags.append(Tag(found, data))
        self._view.mutations.append(("tag", self._start))

    def get_function_tags(self, auto: Optional[bool] = None, tag_type: Optional[str] = None) -> List[Tag]:
        return [t for t in self.tags if tag_type is None or t.type.name == tag_type]

    def remove_user_function_tags_of_type(self, tag_type: str) -> None:
        self.tags = [t for t in self.tags if t.type.name != tag_type]

    def set_user_type(self, value: Any) -> None:
        if isinstance(value, str):
            value, _name = self._view.parse_type_string(value)
        self.user_type = value.immutable_copy()
        self.has_user_type = True
        self._view.mutations.append(("type", self._start))


_C_WORDS = frozenset({"void", "int", "char", "short", "long", "signed", "unsigned", "const", "float", "double",
                      "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
                      "size_t", "wchar16", "wchar32", "__stdcall", "__cdecl", "__fastcall"})
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DEFAULT_TYPE_NAMES = frozenset({"HINSTANCE", "LPSTR", "LPWSTR", "LPVOID", "BOOL", "DWORD", "wchar_t", "NTSTATUS",
                                "PDRIVER_OBJECT", "PUNICODE_STRING"})


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView used by the plugin."""

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[str] = "x86_64", address_size: int = 8,
                 view_type: str = "ELF", filename: str = "sample", parent_view: Optional["BinaryView"] = None,
                 entry_point: Optional[int] = None, segments: Optional[Sequence[Segment]] = None,
                 type_names: Sequence[str] = DEFAULT_TYPE_NAMES, platform: Optional[Platform] = None) -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = Architecture(arch, address_size) if arch else None
        self.platform = platform or (Platform(f"fake-{arch}", self.arch) if arch else None)
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.parent_view = parent_view
        self.segments = list(segments) if segments is not None else [Segment(start, start + len(data))]
        self._sections: Dict[str, Section] = {}
        self._entry = entry_point if entry_point is not None else start
        self.type_names = set(type_names)
        self.reject_calling_conventions = False
        self.functions: List[Function] = []
        self.user_symbols: Dict[int, Symbol] = {}
        self.other_symbols: List[Symbol] = []
        self.callees_at: Dict[int, List[int]] = {}
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.metadata_error: Optional[Exception] = None
        self.undo_groups = 0
        self.reverted_undo = 0
        self.open_undo: Optional[str] = None
        self.mutations: List[tuple] = []
        self.parsed_types: List[str] = []
        self.analysis_states: List[AnalysisState] = []  # consumed by analysis_progress; then idle
        self.analysis_waits = 0
        self.tag_type_list: Dict[str, TagType] = {}
        self.navigations: List[tuple] = []
        self.current_view = f"Linear:{view_type}"

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self.arch.address_size if self.arch else 8

    def read(self, addr: int, length: int) -> bytes:
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo and addr >= self._start else b""

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        """Overwrite bytes inside the view; returns the number of bytes written (0 outside it)."""
        if addr < self._start or addr >= self.end:
            return 0
        offset = addr - self._start
        count = min(len(data), len(self._data) - offset)
        self._data[offset:offset + count] = data[:count]
        self.mutations.append(("write", addr))
        return count

    @property
    def sections(self) -> Dict[str, Section]:
        return dict(self._sections)

    def add_fake_section(self, section: Section) -> Section:
        self._sections[section.name] = section
        return section

    def get_sections_at(self, addr: int) -> List[Section]:
        return [s for s in self._sections.values() if addr in s]

    def read_pointer(self, address: int, size: Optional[int] = None) -> int:
        if size is None:
            if self.arch is None:
                raise ValueError("Can't read pointer for BinaryView without an architecture")
            size = self.arch.address_size
        data = self.read(address, size)
        if len(data) != size:
            raise ValueError(f"Couldn't read {size} bytes from address: {address:#x}")
        return int.from_bytes(data, "little")

    def is_offset_executable(self, addr: int) -> bool:
        return any(s.start <= addr < s.end and s.executable for s in self.segments)

    # -- analysis
    @property
    def analysis_progress(self) -> AnalysisProgress:
        state = self.analysis_states.pop(0) if self.analysis_states else AnalysisState.IdleState
        return AnalysisProgress(state, 1, 2)

    def update_analysis_and_wait(self) -> None:
        self.analysis_waits += 1

    # -- navigation and tags
    @property
    def view(self) -> str:
        return self.current_view

    def navigate(self, view_name: str, offset: int) -> bool:
        self.navigations.append((view_name, offset))
        return True

    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self.tag_type_list[name] = tag_type
        self.mutations.append(("tag_type", name))
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_type_list.get(name)

    # -- entry point
    @property
    def entry_point(self) -> int:
        return self._entry

    @property
    def entry_function(self) -> Optional[Function]:
        found = self.get_function_at(self._entry)
        if found is None and self._entry & 1 and self.arch is not None and self.arch.name.startswith(("arm", "thumb")):
            found = self.get_function_at(self._entry & ~1)  # an ELF entry point with the Thumb bit set
        return found

    # -- functions / symbols
    def add_fake_function(self, start: int, **kwargs: Any) -> Function:
        func = Function(self, start, **kwargs)
        self.functions.append(func)
        return func

    def add_fake_symbol(self, symbol: Symbol) -> Symbol:
        self.other_symbols.append(symbol)
        return symbol

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return next((f for f in self.functions if f.start == addr), None)

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [f for f in self.functions if f.start <= addr < f.start + f.size]

    def get_functions_by_name(self, name: str, plat: Optional[Platform] = None,
                              ordered_filter: Optional[List[SymbolType]] = None) -> List[Function]:
        return [f for f in self.functions if name in (f.symbol.name, f.symbol.raw_name, f.symbol.short_name)]

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        if addr in self.user_symbols:
            return self.user_symbols[addr]
        for symbol in self.other_symbols:
            if symbol.address == addr:
                return symbol
        func = self.get_function_at(addr)
        return func.symbol if func is not None else None

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[Symbol]:
        found = list(self.user_symbols.values()) + self.other_symbols + [f._symbol for f in self.functions]
        seen, result = set(), []
        for symbol in found:
            if symbol.name == name and (symbol.address, symbol.name) not in seen:
                seen.add((symbol.address, symbol.name))
                result.append(symbol)
        return result

    def define_user_symbol(self, sym: Symbol) -> None:
        sym.auto = False
        self.user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def get_callees(self, addr: int, func: Optional[Function] = None, arch: Optional[Architecture] = None) -> List[int]:
        return list(self.callees_at.get(addr, []))

    def create_user_function(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        if plat is None and self.platform is None:
            raise Exception("Attempting to call create_user_function with no specified platform")
        func = self.get_function_at(addr) or self.add_fake_function(addr, user_name=False, instructions=[])
        func.platform = plat or self.platform
        func.created_in_undo = self.open_undo
        self.mutations.append(("function", addr))
        return func

    def add_function(self, addr: int, plat: Optional[Platform] = None, auto_discovered: bool = False,
                     func_type: Optional[Function] = None) -> Optional[Function]:
        if self.platform is None and plat is None:
            raise Exception("Default platform not set in BinaryView")
        func = self.get_function_at(addr) or self.add_fake_function(addr, user_name=False, instructions=[])
        func.platform = plat or self.platform
        self.mutations.append(("auto_function", addr))
        return func

    # -- types
    def parse_type_string(self, text: str, import_dependencies: bool = True) -> Tuple[Type, QualifiedName]:
        if not isinstance(text, str):
            raise ValueError("Source must be a string")
        self.parsed_types.append(text)
        if self.reject_calling_conventions and re.search(r"__(stdcall|cdecl|fastcall)\b", text):
            raise SyntaxError("calling convention not supported for this architecture")
        name = ""
        for match in _IDENT.finditer(text):
            word = match.group(0)
            following = text[match.end():].lstrip()[:1]
            if following == "(" and not name:
                name = word
                continue
            if following in (",", ")") or word in _C_WORDS:
                continue  # parameter names and builtin types
            if word not in self.type_names:
                raise SyntaxError(f"unknown type name '{word}'")
        return Type(text), QualifiedName(name)

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # -- metadata
    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        if self.metadata_error is not None:
            raise self.metadata_error
        self.metadata[key] = md
        self.mutations.append(("metadata", key))

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return self.metadata[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    # -- undo
    @contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.undo_groups += 1
        self.open_undo = "transaction"
        try:
            yield
        finally:
            self.open_undo = None

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.open_undo = f"undo-{self.undo_groups}"
        self._undo_snapshot = (list(self.functions), dict(self.user_symbols), dict(self.comments),
                               dict(self.metadata), len(self.mutations))
        return self.open_undo

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        snapshot = getattr(self, "_undo_snapshot", None)
        if snapshot is not None:
            functions, symbols, comments, metadata, logged = snapshot
            self.reverted_mutations = self.mutations[logged:]
            del self.mutations[logged:]
            self.functions[:] = functions
            self.user_symbols = symbols
            self.comments = comments
            self.metadata = metadata
        self.reverted_undo += 1  # reverting is not a change of its own: the mutations made since begin are undone
        self.open_undo = None

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        self.open_undo = None

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        REPORTS.append((self, title, contents, contents))


FakeBinaryView = BinaryView
