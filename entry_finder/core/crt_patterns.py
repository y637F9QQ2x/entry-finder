"""Recognizer tables: how each C runtime reaches the user's entry point.

A :class:`Pattern` is a chain of :class:`Hop` objects -- the
``(call_target_name, arg_index_for_main)`` pairs of :attr:`Pattern.pairs`.
Starting at a root function (normally the binary's entry point), each hop
finds a call to ``call_target_name`` and continues with that call's target
(arg index ``None``) or with the function pointer passed in argument
``arg_index``.  The last hop yields the entry point.

Names are matched first.  In stripped binaries the C runtime's own functions
have no names, so a hop can also be matched *structurally*: by the imports
called around the wanted call (``after`` / ``before``), by required imports,
by parameters passed through unchanged, by where the call's return value
goes (``feeds``: ``exit(main(...))``), by what the call's target reaches
(``reach``), and by excluding candidates whose own calls reveal C-runtime
code.  The call structures come from the runtime sources (paths inside each
project's source tree):

=========  ===================================================================
glibc      csu/libc-start.c: __libc_start_main(main, argc, argv, init, fini, rtld_fini, stack_end);
           PowerPC: sysdeps/powerpc/libc-start.c: __libc_start_main(argc, argv, envp, auxvec,
           rtld_fini, stinfo, stack_on_entry) with stinfo = {sda_base, main, init, fini}
musl       crt/crt1.c: _start_c -> __libc_start_main(main, argc, argv, _init, _fini, 0)
uClibc     libc/misc/internals/__uClibc_main.c: __uClibc_main(main, argc, argv, ...)
bionic     libc/arch-common/bionic/crtbegin.c: __libc_init(raw_args, onexit, main, structors)
FreeBSD    lib/libc/csu/libc_start1.c: __libc_start1(argc, argv, env, cleanup, main);
           13 and older (lib/csu/*/crt1_c.c), NetBSD, OpenBSD, DragonFly, illumos, dietlibc,
           newlib crt0: exit(main(argc, argv, env))
Mach-O     Csu crt1 (pre-LC_MAIN): start -> _start: exit(main(argc, argv, envp, apple))
MSVC       crt/src/vcruntime/exe_common.inl: __scrt_common_main_seh -> invoke_main -> main/wmain/WinMain/wWinMain;
           the result of main goes to exit; WinMain(image base, NULL, command line, show mode)
           crt/src/vcruntime/dll_dllmain.cpp: _DllMainCRTStartup -> dllmain_dispatch -> DllMain;
           when DllMain fails on DLL_PROCESS_ATTACH: DllMain(instance, DLL_PROCESS_DETACH, reserved)
           crt/src/vcruntime/gs_support.c: __security_init_cookie -> GetSystemTimeAsFileTime,
           QueryPerformanceCounter (the anchor of the static-CRT /MT rules)
MinGW-w64  mingw-w64-crt/crt/crtexe.c: __tmainCRTStartup -> main; crtdll.c: __DllMainCRTStartup -> DllMain;
           crtexewin.c: main -> WinMain((HINSTANCE)&__ImageBase, NULL, cmdline, nShowCmd)
Cygwin     winsup/cygwin/lib/cygwin_crt0.c: mainCRTStartup -> cygwin_crt0(main) -> _dll_crt0
Rust       library/std/src/rt.rs: main -> std::rt::lang_start(main, argc, argv, sigpipe)
           (release builds inline it: lang_start_internal(&closure, &vtable, argc, argv, sigpipe))
D          druntime/src/rt/dmain2.d: C main -> _d_run_main(argc, argv, &_Dmain)
Delphi     SysInit.pas: the program block (the entry function itself) starts with _InitExe(InitTable)
           (_InitLib for libraries), then runs the begin...end block of the .dpr
C++Builder RTL source/startup/c0nt.asm: the entry code (__acrtused) passes the address of its module
           table to __startup / __wstartup (__startupd / __wstartupd for DLLs); word 6 of the table (32-bit
           words) is main / wmain / WinMain / wWinMain / DllEntryPoint
Nim        the generated C main -> NimMain -> NimMainInner -> NimMainModule
Go         src/runtime/proc.go: runtime.main: fn := main_main; fn()
WDK        GsDriverEntry: __security_init_cookie(); return DriverEntry(DriverObject, RegistryPath)
KMDF       Windows-Driver-Frameworks src/framework/kmdf/src/dynamic/stub/stub.cpp:
           FxDriverEntryWorker: WdfVersionBind(...) ... DriverEntry(DriverObject, RegistryPath)
UMDF 2     the user-mode stub: FxDriverEntryUm(loader, context, DriverObject, RegistryPath) -> DriverEntry
UEFI       EDK2 MdePkg/Library/UefiApplicationEntryPoint, UefiDriverEntryPoint: _ModuleEntryPoint ->
           ProcessModuleEntryPointList(ImageHandle, SystemTable) -> the module's entry point;
           gnu-efi crt0: _start -> efi_main(ImageHandle, SystemTable)
=========  ===================================================================
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, List, Mapping, Optional, Sequence, Tuple, Union

from .errors import ModelError, ParseError
from .models import (FORMATS, IMAGE_TYPES, KIND_D_MAIN, KIND_DELPHI_MAIN, KIND_DLLMAIN, KIND_DRIVERENTRY,
                     KIND_EFI_MAIN, KIND_GO_MAIN, KIND_MAIN, KIND_NIM_MAIN, KIND_RUST_MAIN, KIND_WINMAIN, KIND_WMAIN,
                     KIND_WWINMAIN, KINDS,
                     BinaryInfo, Ref)
from .names import normalize
from .prototypes import MAIN_APPLE, MAIN_NO_ENVP

__all__ = [
    "CRT_HELPERS",
    "CRT_HELPER_PREFIXES",
    "DEFAULT_PATTERNS",
    "IMAGE_BASE",
    "PATTERNS_BY_ID",
    "PICK_FIRST",
    "PICK_LAST",
    "ROOT_ENTRY",
    "ROOT_FOUND",
    "ROOT_NAMED",
    "RUNTIME_STUB_PREFIXES",
    "SELF_NAMES",
    "Hop",
    "Pattern",
    "coerce_patterns",
    "is_crt_helper",
    "is_fn_vtable",
    "is_runtime_stub",
    "pattern_from_pairs",
]

ROOT_ENTRY = "entry"   # start at the entry function
ROOT_NAMED = "named"   # start at a function found by name anywhere in the binary
ROOT_FOUND = "found"   # start at an entry point found by another pattern (refinement)
_ROOTS = (ROOT_ENTRY, ROOT_NAMED, ROOT_FOUND)
PICK_FIRST = "first"
PICK_LAST = "last"
#: Symbolic value of :attr:`Hop.arg_equals`: the image base from the header (``&__ImageBase``).
IMAGE_BASE = "image_base"

MAX_HOPS = 8
MAX_HOP_DEPTH = 8
MAX_EXCLUDE_DEPTH = 4
MAX_REACH_DEPTH = 4
MAX_ARG_INDEX = 63
MAX_NAMES = 64
MAX_PATTERNS = 256
MAX_FIELD_INDEX = 7
_ID = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")

ArgValue = Union[int, str]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_names(value: object, what: str) -> None:
    if not isinstance(value, tuple):
        raise ModelError(f"{what} must be a tuple of names")
    if len(value) > MAX_NAMES:
        raise ModelError(f"{what} has more than {MAX_NAMES} names")
    for name in value:
        if not isinstance(name, str) or not name or len(name) > 256 or "\x00" in name:
            raise ModelError(f"{what} must contain non-empty names of at most 256 characters")


def _check_bools(owner: object, names: Sequence[str]) -> None:
    for name in names:
        if not isinstance(getattr(owner, name), bool):
            raise ModelError(f"{type(owner).__name__}.{name} must be True or False")


def _check_fraction(value: object, what: str) -> None:
    if (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)
            or not 0.0 <= value <= 1.0):
        raise ModelError(f"{what} must be a number in 0..1")


def _check_indices(value: object, what: str, *, sorted_unique: bool = True) -> None:
    if (not isinstance(value, tuple) or len(value) > 8
            or not all(_is_int(p) and 0 <= p <= MAX_ARG_INDEX for p in value)
            or (sorted_unique and list(value) != sorted(set(value)))):
        raise ModelError(f"{what} must be a sorted tuple of at most 8 unique indices 0..{MAX_ARG_INDEX}")


def _check_range(value: object, what: str, low: int, high: int, *, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not _is_int(value) or not low <= value <= high:  # type: ignore[operator]
        raise ModelError(f"{what} must be {'None or ' if optional else ''}an integer {low}..{high}")


def _check_pass_map(value: object) -> None:
    if not isinstance(value, tuple) or len(value) > 8:
        raise ModelError("Hop.pass_map must be a tuple of at most 8 (argument, parameter) pairs")
    seen = []
    for pair in value:
        if (not isinstance(pair, tuple) or len(pair) != 2
                or not all(_is_int(p) and 0 <= p <= MAX_ARG_INDEX for p in pair)):
            raise ModelError("Hop.pass_map items must be (argument, parameter) index pairs")
        seen.append(pair[0])
    if seen != sorted(set(seen)):
        raise ModelError("Hop.pass_map must be sorted by argument index without duplicates")


def _check_arg_equals(value: object) -> None:
    if not isinstance(value, tuple) or len(value) > 8:
        raise ModelError("Hop.arg_equals must be a tuple of at most 8 (argument, values) pairs")
    seen = []
    for item in value:
        if (not isinstance(item, tuple) or len(item) != 2 or not _is_int(item[0])
                or not 0 <= item[0] <= MAX_ARG_INDEX or not isinstance(item[1], tuple)
                or not 1 <= len(item[1]) <= 16):
            raise ModelError("Hop.arg_equals items must be (argument index, tuple of 1..16 values)")
        for allowed in item[1]:
            if allowed != IMAGE_BASE and not (_is_int(allowed) and 0 <= allowed < 1 << 64):
                raise ModelError(f"Hop.arg_equals values must be addresses or {IMAGE_BASE!r}")
        seen.append(item[0])
    if seen != sorted(set(seen)):
        raise ModelError("Hop.arg_equals must be sorted by argument index without duplicates")


#: Words of a Rust ``&dyn Fn() -> i32`` vtable: drop_in_place, size, align, call_once, call_mut, call.
FN_VTABLE_WORDS = 6
#: Largest closure alignment :func:`is_fn_vtable` accepts (rustc's own limit is 2**29).
MAX_VTABLE_ALIGN = 1 << 12
#: Largest closure size :func:`is_fn_vtable` accepts.
MAX_VTABLE_SIZE = 1 << 20


def is_fn_vtable(ref: Optional[Ref]) -> bool:
    """True if ``ref`` points to words shaped like rustc's vtable of a ``dyn Fn() -> i32`` closure.

    rustc lays a trait-object vtable out as {drop_in_place, size, align, methods...}
    (``compiler/rustc_middle/src/ty/vtable.rs``); for ``Fn`` the methods are
    ``call_once``, ``call_mut`` and ``call``.  ``drop_in_place`` is 0 for a type
    without drop glue (current rustc) or a function, size and align are small
    numbers that are not code (align a power of two dividing the size), and the
    three methods are code.  ``ref.fields`` holds the words (``Ref.addr`` of each).
    """
    if ref is None or ref.addr is None or ref.param is not None or ref.code or ref.imported:
        return False
    words = ref.fields
    if len(words) < FN_VTABLE_WORDS:
        return False
    drop, size, align = words[0], words[1], words[2]
    if drop.imported or not (drop.code or drop.addr == 0):
        return False
    if size.addr is None or align.addr is None or size.code or align.code:
        return False
    if not 1 <= align.addr <= MAX_VTABLE_ALIGN or align.addr & (align.addr - 1):
        return False
    if size.addr > MAX_VTABLE_SIZE or size.addr % align.addr:
        return False
    return all(word.code and not word.imported and word.addr for word in words[3:FN_VTABLE_WORDS])


@dataclass(frozen=True)
class Hop:
    """One step of a recognizer chain.

    ``names``         aliases of the call target ("" never); empty: structural only
    ``arg``           argument holding the next function; ``None``: the call target itself
    ``field``         ``arg`` hops: the argument points to a structure and the next function is
                      its word ``field`` (``stinfo->main`` of glibc on PowerPC)
    ``depth``         1 = a call of the current function; n = also calls up to n-1 levels below it
    ``optional``      a hop that is skipped when not found (CRT functions that only have names
                      when symbols or signatures are available); name-only.  When it is
                      skipped, the following hop searches ``depth`` levels deeper instead
    ``after``         structural: the call follows the last call to one of these (anchors)
    ``after_reach``   structural: calls whose target reaches one of these within ``reach_depth``
                      levels are anchors too (the security-cookie initializer of a static CRT)
    ``before``        structural: ... and precedes the next call to one of these (terminators)
    ``require``       structural: the function must call at least one of these
    ``forbid``        structural: the function must call none of these
    ``pick``          structural: ``first`` or ``last`` candidate between anchors and terminators
    ``passthrough``   structural: argument i is the caller's own parameter i
    ``pass_map``      structural: (i, j) pairs: argument i is the caller's own parameter j
    ``min_passthrough`` how many of the ``passthrough`` / ``pass_map`` arguments must be present;
                      Binary Ninja hides parameters a callee never uses, so trailing ones may be
                      missing (a present argument must always match)
    ``max_args``      structural: calls with more arguments are rejected
    ``min_args``      structural: calls with at least this many arguments are preferred
    ``strict_args``   ... or required, when True
    ``arg_equals``    structural: (i, values) pairs: argument i, when it is a known constant, must be
                      one of ``values`` (:data:`IMAGE_BASE` stands for the image base); a match is
                      preferred, a missing or computed argument is neutral
    ``data_args``     structural: these arguments must be constants that are not code
    ``vtable_arg``    structural: this argument must point to a Rust ``&dyn Fn() -> i32`` vtable:
                      the words {drop_in_place (0 or code), size, align, call_once, call_mut, call}
                      with a power-of-two align that divides the size and three code pointers
                      (see :func:`is_fn_vtable`; read from :attr:`Ref.fields`)
    ``callee_vtable_arg`` structural: the call's target must itself make a call whose argument
                      ``callee_vtable_arg`` points to such a vtable (a non-inlined
                      ``std::rt::lang_start<T>`` calling ``lang_start_internal(&closure, &vtable, ...)``)
    ``const_free``    structural: no argument may be a known constant -- ``main``'s argc, argv and envp
                      never are, unlike those of the calls around it (MinGW-w64's TLS callback
                      ``__dyn_tls_init_callback(NULL, DLL_THREAD_ATTACH, NULL)``)
    ``unnamed``       structural: the call target must have no meaningful name
    ``code_arg``      structural ``arg`` hops: the argument must be known to point at code
    ``no_imports``    structural: the function must not call any import (CRT stubs do not)
    ``max_calls``     structural: the function makes at most this many calls
    ``leaf_before``   structural: the call just before the candidate is an argument-less call of a
                      function that calls no import (the security-cookie initializer)
    ``reach``         structural: the call's target must reach one of these within ``reach_depth``
    ``reach_depth``   levels for ``reach`` and ``after_reach`` (1 = the target's own calls)
    ``feeds``         structural: the call's return value must be passed to a later call of one
                      of these (``exit(main(...))``), or of a function that reaches one of them
                      within ``feeds_reach`` levels
    ``feeds_noreturn`` structural: ... or to a later call that does not return
    ``returned``      structural: the call's return value is the function's own return value
    ``forward``       a found function that only forwards its parameters to one other function
                      (or an argument-less wrapper that returns another call's result) is
                      replaced by that function
    ``retry``         structural: (i, value): a dispatcher calls the wanted function again with
                      argument i set to ``value`` (DllMain(..., DLL_PROCESS_DETACH, ...) after a
                      failed attach); the target of the first such call is the result, and a
                      candidate that makes such calls itself is a dispatcher, not the result
    ``exclude``       structural: reject candidates that call one of these within ``exclude_depth``
    ``want_imports``  structural: a candidate whose small call tree (``exclude_depth`` levels,
                      read completely) calls no import at all is uncertain (static runtime code)
    ``evidence_noreturn`` / ``evidence_stack``  structural: the call should not return / these
                      arguments should come from the stack pointer (``argc``, ``argv``); a match
                      with all evidence gets :attr:`Pattern.strong` confidence
    ``evidence_required`` candidates without that evidence are rejected
    ``skip``          names that are never candidates, in addition to :data:`CRT_HELPERS`
    ``owner``         name-only last hop: the function that *makes* the call is the result (Delphi's
                      program block is the entry function, which starts by calling _InitExe)
    """

    names: Tuple[str, ...] = ()
    arg: Optional[int] = None
    depth: int = 1
    optional: bool = False
    after: Tuple[str, ...] = ()
    before: Tuple[str, ...] = ()
    require: Tuple[str, ...] = ()
    forbid: Tuple[str, ...] = ()
    pick: str = PICK_FIRST
    passthrough: Tuple[int, ...] = ()
    max_args: Optional[int] = None
    unnamed: bool = False
    code_arg: bool = False
    no_imports: bool = False
    exclude: Tuple[str, ...] = ()
    exclude_depth: int = 2
    skip: Tuple[str, ...] = ()
    field: Optional[int] = None
    pass_map: Tuple[Tuple[int, int], ...] = ()
    min_passthrough: int = 2
    min_args: Optional[int] = None
    strict_args: bool = False
    arg_equals: Tuple[Tuple[int, Tuple[ArgValue, ...]], ...] = ()
    data_args: Tuple[int, ...] = ()
    after_reach: Tuple[str, ...] = ()
    reach: Tuple[str, ...] = ()
    reach_depth: int = 2
    feeds: Tuple[str, ...] = ()
    feeds_reach: int = 0
    feeds_noreturn: bool = False
    returned: bool = False
    forward: bool = False
    max_calls: Optional[int] = None
    leaf_before: bool = False
    retry: Optional[Tuple[int, int]] = None
    want_imports: bool = False
    evidence_noreturn: bool = False
    evidence_stack: Tuple[int, ...] = ()
    evidence_required: bool = False
    owner: bool = False
    const_free: bool = False
    vtable_arg: Optional[int] = None
    callee_vtable_arg: Optional[int] = None

    def __post_init__(self) -> None:
        for name in ("names", "after", "before", "require", "forbid", "exclude", "skip", "after_reach", "reach",
                     "feeds"):
            _check_names(getattr(self, name), f"Hop.{name}")
        _check_range(self.arg, "Hop.arg", 0, MAX_ARG_INDEX, optional=True)
        _check_range(self.depth, "Hop.depth", 1, MAX_HOP_DEPTH)
        _check_range(self.exclude_depth, "Hop.exclude_depth", 1, MAX_EXCLUDE_DEPTH)
        _check_range(self.reach_depth, "Hop.reach_depth", 1, MAX_REACH_DEPTH)
        _check_range(self.feeds_reach, "Hop.feeds_reach", 0, MAX_REACH_DEPTH)
        _check_range(self.field, "Hop.field", 0, MAX_FIELD_INDEX, optional=True)
        _check_range(self.vtable_arg, "Hop.vtable_arg", 0, MAX_ARG_INDEX, optional=True)
        _check_range(self.callee_vtable_arg, "Hop.callee_vtable_arg", 0, MAX_ARG_INDEX, optional=True)
        _check_range(self.min_passthrough, "Hop.min_passthrough", 0, 8)
        _check_range(self.max_args, "Hop.max_args", 0, 64, optional=True)
        _check_range(self.min_args, "Hop.min_args", 0, 64, optional=True)
        _check_range(self.max_calls, "Hop.max_calls", 1, 4096, optional=True)
        if self.strict_args and self.min_args is None:
            raise ModelError("Hop.strict_args needs Hop.min_args")
        _check_bools(self, ("optional", "unnamed", "code_arg", "no_imports", "feeds_noreturn", "returned",
                            "strict_args", "forward", "leaf_before", "want_imports", "evidence_noreturn",
                            "evidence_required", "owner", "const_free"))
        if self.pick not in (PICK_FIRST, PICK_LAST):
            raise ModelError("Hop.pick must be 'first' or 'last'")
        _check_indices(self.passthrough, "Hop.passthrough")
        _check_indices(self.data_args, "Hop.data_args")
        _check_indices(self.evidence_stack, "Hop.evidence_stack")
        _check_pass_map(self.pass_map)
        _check_arg_equals(self.arg_equals)
        if self.retry is not None and (not isinstance(self.retry, tuple) or len(self.retry) != 2
                                       or not _is_int(self.retry[0]) or not 0 <= self.retry[0] <= MAX_ARG_INDEX
                                       or not _is_int(self.retry[1]) or not 0 <= self.retry[1] < 1 << 64):
            raise ModelError("Hop.retry must be None or an (argument index, constant) pair")
        if self.retry is not None and (self.arg is not None or not (self.passthrough or self.pass_map)):
            raise ModelError("Hop.retry needs a call-target hop with passthrough arguments")
        if self.code_arg and self.arg is None:
            raise ModelError("Hop.code_arg needs Hop.arg")
        if self.field is not None and self.arg is None:
            raise ModelError("Hop.field needs Hop.arg")
        if self.evidence_required and not (self.evidence_noreturn or self.evidence_stack):
            raise ModelError("Hop.evidence_required needs evidence_noreturn or evidence_stack")
        if self.optional and (not self.names or self.structural or self.arg is not None):
            raise ModelError("an optional hop must be a name-only hop to a call target")
        if self.owner and (not self.names or self.structural or self.arg is not None or self.optional
                           or self.forward):
            raise ModelError("an owner hop must be a required name-only hop to a call target")

    @property
    def structural(self) -> bool:
        """True if the hop may be matched without its names."""
        return not self.names or bool(self.after or self.before or self.require or self.passthrough
                                      or self.pass_map or self.unnamed or self.code_arg or self.after_reach
                                      or self.reach or self.feeds or self.feeds_noreturn or self.retry
                                      or self.data_args or self.returned or self.evidence_required
                                      or self.const_free or self.vtable_arg is not None
                                      or self.callee_vtable_arg is not None)

    @property
    def mapping(self) -> Tuple[Tuple[int, int], ...]:
        """``passthrough`` and ``pass_map`` as (argument, parameter) pairs, by argument index.

        Computed once per hop (the matcher asks for it for every candidate call) and kept
        outside the dataclass fields, so equality and hashing are unchanged.
        """
        cached = self.__dict__.get("_mapping")
        if cached is None:
            pairs = {p: p for p in self.passthrough}
            pairs.update(dict(self.pass_map))
            cached = tuple(sorted(pairs.items()))
            object.__setattr__(self, "_mapping", cached)
        return cached

    @property
    def pair(self) -> Tuple[str, Optional[int]]:
        """``(call_target_name, arg_index_for_main)``; ``*`` stands for a structural-only hop."""
        return (self.names[0] if self.names else "*", self.arg)


@dataclass(frozen=True)
class Pattern:
    """A recognizer: a root, a chain of hops and how confident a match is.

    ``base`` is the confidence of a structural (or argument) match, ``named``
    the confidence when the final call target is found by its own name, and
    ``strong`` (when not 0) the confidence of a structural match that has all
    the evidence its hop asks for.  ``entry_names`` are names the root
    function has in this runtime (a match adds a little confidence).
    ``formats``/``image_types``/``subsystems``/``machines``/``libraries``
    restrict the pattern to fitting binaries when the header is known
    (``without_libraries`` excludes images that import a library whose name
    starts with one of these).  A ``fallback`` pattern only runs when no other pattern filled its slot.
    ``prototype`` replaces the kind's documented prototype ("" means: apply
    none); ``parent_prototype`` replaces the prototype of the entry point a
    refinement started from (rustc's ``main`` has no ``envp``).  A pattern with a
    ``runtime`` only reports what it found when the binary shows evidence of that
    language runtime (see the ``runtimes`` argument of :func:`~.matcher.analyze`):
    the structural Rust rules would otherwise read an ordinary C ``main`` that
    makes one call with a function pointer as Rust.
    """

    id: str
    kind: str
    hops: Tuple[Hop, ...]
    crt: str = ""
    base: float = 0.8
    named: float = 0.97
    root: str = ROOT_ENTRY
    root_names: Tuple[str, ...] = ()
    root_kinds: Tuple[str, ...] = ()
    root_crts: Tuple[str, ...] = ()
    entry_names: Tuple[str, ...] = ()
    formats: Tuple[str, ...] = ()
    image_types: Tuple[str, ...] = ()
    subsystems: Tuple[str, ...] = ()
    fallback: bool = False
    description: str = ""
    machines: Tuple[str, ...] = ()
    libraries: Tuple[str, ...] = ()
    without_libraries: Tuple[str, ...] = ()
    strong: float = 0.0
    prototype: Optional[str] = None
    parent_prototype: Optional[str] = None
    runtime: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _ID.fullmatch(self.id):
            raise ModelError("Pattern.id must be 1-64 lowercase letters, digits, '.' or '-'")
        if self.kind not in KINDS:
            raise ModelError(f"unknown entry kind {self.kind!r}")
        if (not isinstance(self.hops, tuple) or not 1 <= len(self.hops) <= MAX_HOPS
                or not all(isinstance(h, Hop) for h in self.hops)):
            raise ModelError(f"Pattern.hops must be a tuple of 1..{MAX_HOPS} Hop objects")
        if self.hops[-1].optional:
            raise ModelError("the last hop of a pattern cannot be optional")
        if any(hop.owner for hop in self.hops[:-1]):
            raise ModelError("only the last hop of a pattern can be an owner hop")
        if not isinstance(self.runtime, str) or (self.runtime and not _ID.fullmatch(self.runtime)):
            raise ModelError("Pattern.runtime must be '' or 1-64 lowercase letters, digits, '.' or '-'")
        if not isinstance(self.crt, str) or len(self.crt) > 64:
            raise ModelError("Pattern.crt must be a string of at most 64 characters")
        _check_fraction(self.base, "Pattern.base")
        _check_fraction(self.named, "Pattern.named")
        _check_fraction(self.strong, "Pattern.strong")
        if self.root not in _ROOTS:
            raise ModelError(f"Pattern.root must be one of {', '.join(_ROOTS)}")
        for name in ("root_names", "root_crts", "entry_names", "subsystems", "machines", "libraries",
                     "without_libraries"):
            _check_names(getattr(self, name), f"Pattern.{name}")
        if not isinstance(self.root_kinds, tuple) or not all(k in KINDS for k in self.root_kinds):
            raise ModelError("Pattern.root_kinds must be a tuple of entry kinds")
        if self.root == ROOT_NAMED and not self.root_names:
            raise ModelError("a 'named' pattern needs root_names")
        if self.root == ROOT_FOUND and not self.root_kinds:
            raise ModelError("a 'found' pattern needs root_kinds")
        if not isinstance(self.formats, tuple) or not all(f in FORMATS and f != "unknown" for f in self.formats):
            raise ModelError("Pattern.formats must be a tuple of known formats")
        if (not isinstance(self.image_types, tuple)
                or not all(t in IMAGE_TYPES and t != "unknown" for t in self.image_types)):
            raise ModelError("Pattern.image_types must be a tuple of known image types")
        _check_bools(self, ("fallback",))
        if not isinstance(self.description, str) or len(self.description) > 512:
            raise ModelError("Pattern.description must be a string of at most 512 characters")
        for name in ("prototype", "parent_prototype"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or len(value) > 1024 or "\x00" in value):
                raise ModelError(f"Pattern.{name} must be None or a string of at most 1024 characters")
        if self.parent_prototype is not None and self.root != ROOT_FOUND:
            raise ModelError("Pattern.parent_prototype needs a 'found' pattern")

    @property
    def pairs(self) -> Tuple[Tuple[str, Optional[int]], ...]:
        """The chain as ``(call_target_name, arg_index_for_main)`` pairs."""
        return tuple(hop.pair for hop in self.hops)

    def applies_to(self, info: Optional[BinaryInfo]) -> bool:
        """False when the header contradicts the pattern; unknown fields never exclude it.

        Patterns restricted to subsystems need a known subsystem.
        """
        if info is None:
            return not self.subsystems
        if self.formats and info.format != "unknown" and info.format not in self.formats:
            return False
        if self.image_types and info.image_type != "unknown" and info.image_type not in self.image_types:
            return False
        if self.subsystems and info.subsystem not in self.subsystems:
            return False
        if self.machines and info.machine and info.machine not in self.machines:
            return False
        wanted = {name.lower() for name in self.libraries}
        if wanted and info.libraries and not wanted & set(info.libraries):
            return False
        unwanted = tuple(name.lower() for name in self.without_libraries)
        if unwanted and any(library.startswith(unwanted) for library in info.libraries):
            return False
        return True


# --------------------------------------------------------------------------- helper names

#: Functions of C runtimes and language runtimes that are never the user's entry point.
CRT_HELPERS = frozenset({
    # generic start code
    "_start", "start", "__start", "___start", "_start_c", "_start_main", "_start1", "_init", "_fini", "frame_dummy",
    "register_tm_clones", "deregister_tm_clones", "__do_global_dtors_aux", "__do_global_ctors_aux",
    "__stack_chk_fail", "abort", "exit", "_exit", "_Exit", "atexit", "__cxa_atexit", "__cxa_finalize",
    "__gmon_start__", "_dl_relocate_static_pie", "__uClibc_main", "__libc_init", "__libc_start1",
    "__libc_init_array", "__libc_fini_array", "__libc_csu_init", "__libc_csu_fini", "handle_static_init",
    "handle_argv", "_init_tls", "__init_libc", "SystemInit", "Reset_Handler", "_mainCRTStartup",
    # MSVC
    "mainCRTStartup", "wmainCRTStartup", "WinMainCRTStartup", "wWinMainCRTStartup", "invoke_main",
    "_DllMainCRTStartup", "DllMainCRTStartup", "__DllMainCRTStartup", "_CRT_INIT", "_initterm", "_initterm_e",
    "_cexit", "_c_exit", "_amsg_exit", "_o_exit", "_o__exit", "_o__cexit", "_o__c_exit", "_seh_filter_exe",
    "_seh_filter_dll", "_set_app_type", "__set_app_type",
    "_configure_narrow_argv", "_configure_wide_argv", "_initialize_narrow_environment",
    "_initialize_wide_environment", "_get_initial_narrow_environment", "_get_initial_wide_environment",
    "_get_narrow_winmain_command_line", "_get_wide_winmain_command_line", "__p___argc", "__p___argv", "__p___wargv",
    "__p__acmdln", "__p__wcmdln", "__getmainargs", "__wgetmainargs", "_register_thread_local_exe_atexit_callback",
    "_initialize_onexit_table", "_register_onexit_function", "_execute_onexit_table", "_crt_atexit",
    "__isa_available_init", "_RTC_Initialize", "_RTC_Terminate", "_IsNonwritableInCurrentImage",
    "_ValidateImageBase", "_FindPESection", "_setargv", "_wsetargv", "_setenvp", "_wsetenvp", "_cinit",
    "_wincmdln", "_wwincmdln", "_XcptFilter", "__tmainCRTStartup", "__wmainCRTStartup", "pre_c_init",
    "pre_cpp_init", "_matherr", "__setusermatherr", "_fpreset", "_set_invalid_parameter_handler",
    "SetUnhandledExceptionFilter", "GetStartupInfoA", "GetStartupInfoW", "GetModuleHandleA", "GetModuleHandleW",
    "ExitProcess", "Sleep", "common_exit", "exit_or_terminate_process", "try_cor_exit_process",
    # MinGW-w64 and Cygwin
    "__main", "__do_global_ctors", "__do_global_dtors", "duplicate_ppstrings", "_gnu_exception_handler",
    "__dyn_tls_init", "__dyn_tls_dtor", "__tlregdtor", "_setjmp", "cygwin_crt0", "_cygwin_crt0_common",
    "_dll_crt0", "dll_crt0", "dll_crt0__FP11per_process", "cygwin_premain0",
    # WDK / KMDF / UMDF / UEFI
    "GsDriverEntry", "FxDriverEntry", "FxDriverEntryWorker", "FxStubBindClasses", "FxStubUnbindClasses",
    "FxStubInitTypes", "FxStubDriverUnload", "WdfVersionBind", "WdfVersionUnbind", "WdfVersionBindClass",
    "WdfVersionUnbindClass", "FxDriverEntryUm", "_ModuleEntryPoint", "ProcessModuleEntryPointList",
    "ProcessLibraryConstructorList", "ProcessLibraryDestructorList", "_relocate",
    # D and Nim
    "_d_run_main", "_d_run_main2", "_d_wrun_main", "NimMain", "NimMainInner", "PreMain", "PreMainInner",
    # Delphi (SysInit/System magic routines, normalized spelling) and C++Builder (c0nt.asm, startup.c)
    "sysinit.@initexe", "sysinit.@initlib", "sysinit.@initpkg", "system.@startexe", "system.@startlib",
    "system.@halt0", "system.@halt", "InitExe", "InitLib", "StartExe", "StartLib", "Halt0",
    "_startup", "_wstartup", "_startupd", "_wstartupd", "__startup", "__wstartup", "__startupd", "__wstartupd",
    "__acrtused", "_ExceptInit", "___CRTL_VCL_Init",
})
CRT_HELPER_PREFIXES: Tuple[str, ...] = (
    "__scrt_", "__acrt_", "__vcrt_", "_RTC_", "__security_", "__GSHandler", "__report_", "__raise_securityfailure",
    "dllmain_", "_pei386_", "__mingw_", "_CRT_", "__crt_", "__libc_", "_dl_", "FxStub", "FxDriverEntry",
    "WdfVersion", "runtime.", "runtime_", "_rt0_", "rt0_", "std::rt::", "std::panicking::", "__rust_",
    "_TLS_Entry_",  # Binary Ninja's name for TLS callbacks
)
#: Go's per-platform entry stubs; an entry function with such a name is not main.
RUNTIME_STUB_PREFIXES: Tuple[str, ...] = ("_rt0_", "rt0_")

#: Entry functions that already carry the name of a user entry point.
SELF_NAMES: Tuple[Tuple[str, str], ...] = (
    ("main", KIND_MAIN), ("wmain", KIND_WMAIN), ("WinMain", KIND_WINMAIN), ("wWinMain", KIND_WWINMAIN),
    ("DllMain", KIND_DLLMAIN), ("DriverEntry", KIND_DRIVERENTRY), ("main.main", KIND_GO_MAIN),
    ("UefiMain", KIND_EFI_MAIN), ("efi_main", KIND_EFI_MAIN),
)


def is_crt_helper(name: object) -> bool:
    """True if ``name`` (any spelling) is a runtime function that is never a user entry point."""
    text = normalize(name)
    if not text:
        return False
    spellings = (text, text[1:]) if text.startswith("_") and len(text) > 1 else (text,)
    return any(s in CRT_HELPERS or s.startswith(CRT_HELPER_PREFIXES) for s in spellings)


def is_runtime_stub(name: object) -> bool:
    """True for language-runtime start stubs such as Go's ``_rt0_amd64_linux``."""
    text = normalize(name)
    return bool(text) and text.startswith(RUNTIME_STUB_PREFIXES)


# --------------------------------------------------------------------------- shared name groups

#: exit() and its relatives; the _o_ names are the api-ms-win-crt-private spellings of OneCore builds (Windows).
_EXIT = ("exit", "_exit", "_cexit", "_c_exit", "__scrt_is_managed_app", "ExitProcess", "_o_exit", "_o__exit",
         "_o__cexit", "_o__c_exit")
_C_EXIT = ("exit", "_exit", "_Exit")
#: What exit() reaches in a static Visual C++ runtime (exit -> common_exit -> exit_or_terminate_process).
_PROCESS_EXIT = ("ExitProcess", "exit", "_exit", "TerminateProcess")
#: The imports of __security_init_cookie's __get_entropy (gs_support.c).
_COOKIE_ENTROPY = ("GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime", "QueryPerformanceCounter")
_UCRT_ONLY = ("_get_initial_narrow_environment", "_get_initial_wide_environment",
              "_get_narrow_winmain_command_line", "_get_wide_winmain_command_line", "__p___argc", "__p___argv",
              "__p___wargv", "_register_thread_local_exe_atexit_callback", "_configure_narrow_argv",
              "_configure_wide_argv", "_initialize_narrow_environment", "_initialize_wide_environment")
_MSVC_PATH = (
    Hop(("__scrt_common_main",), optional=True),
    Hop(("__scrt_common_main_seh",), optional=True),
    Hop(("invoke_main",), optional=True),
)
_MINGW_AFTER = ("SetUnhandledExceptionFilter", "_set_invalid_parameter_handler", "_fpreset", "malloc", "strlen",
                "memcpy", "__mingw_init_ehandler", "_pei386_runtime_relocator", "__main", "_initterm")
_DLL_CRT_INIT = ("_initterm", "_initterm_e", "_execute_onexit_table", "_initialize_onexit_table",
                 "_register_onexit_function", "_amsg_exit", "_CRT_INIT", "__scrt_initialize_crt",
                 "__scrt_dllmain_before_initialize_c", "__scrt_dllmain_after_initialize_c",
                 "__scrt_dllmain_crt_thread_attach", "__scrt_dllmain_crt_thread_detach",
                 "__scrt_dllmain_uninitialize_c", "dllmain_crt_dispatch", "dllmain_crt_process_attach",
                 "dllmain_crt_process_detach", "_pei386_runtime_relocator", "__dyn_tls_init", "_cexit")
_GO_AFTER = ("runtime.unlockOSThread", "runtime.closechan", "runtime.doInit", "runtime.doInit1",
             "runtime.gcenable", "runtime.main.func1")
_GO_BEFORE = ("runtime.exit", "runtime.runExitHooks", "runtime.racefini", "runtime.gopark", "runtime.Gosched",
              "runtime.fatalpanic")
#: WinMain(image base, NULL, ...) in UCRT, legacy MSVC and MinGW-w64 alike.
_WINMAIN_ARGS = ((0, (IMAGE_BASE,)), (1, (0,)))
_EFI_SUBSYSTEMS = ("efi-application", "efi-boot-driver", "efi-runtime-driver", "efi-rom")
_RUST_SIGPIPE = (0, 1, 2, 3)  # sigpipe::DEFAULT, INHERIT, SIG_IGN, SIG_DFL
#: Images importing a C runtime DLL are handled by the dynamic-CRT rules.
_CRT_DLLS = ("api-ms-win-crt-", "ucrtbase", "vcruntime", "msvcr", "msvcp", "cygwin1", "msys-")


def _msvc_exe(kind: str, pattern_id: str, name: str, anchors: Tuple[str, ...], require: Tuple[str, ...],
              entry: str) -> Pattern:
    winmain = kind in (KIND_WINMAIN, KIND_WWINMAIN)
    return Pattern(
        id=pattern_id, kind=kind, crt="msvc", base=0.85, entry_names=(entry,), formats=("pe",),
        image_types=("exe",),
        hops=_MSVC_PATH + (Hop((name,), after=anchors, require=require, before=_EXIT, pick=PICK_FIRST,
                               min_args=4 if winmain else 2, arg_equals=_WINMAIN_ARGS if winmain else ()),),
        description=f"Visual C++ 2015+ (UCRT): invoke_main calls {name} right after {require[0]}")


def _msvc_static(kind: str, pattern_id: str, name: str, subsystem: str, entries: Tuple[str, ...]) -> Pattern:
    winmain = kind == KIND_WINMAIN
    return Pattern(
        id=pattern_id, kind=kind, crt="msvc (static)", base=0.75, named=0.9, entry_names=entries, formats=("pe",),
        image_types=("exe",), subsystems=(subsystem,), without_libraries=_CRT_DLLS,
        hops=(Hop(("__scrt_common_main_seh",), depth=2, after_reach=_COOKIE_ENTROPY, reach_depth=2, pick=PICK_FIRST),
              Hop((name,), feeds=_PROCESS_EXIT, feeds_reach=3, forward=True, pick=PICK_FIRST,
                  min_args=4 if winmain else 2, arg_equals=_WINMAIN_ARGS if winmain else ())),
        description=f"Visual C++ /MT (static CRT): after __security_init_cookie, __scrt_common_main_seh passes "
                    f"the result of {name} to exit, which reaches ExitProcess")


def _elf_start(pattern_id: str, crt: str, arg: int, stack: Tuple[int, ...], *, base: float, strong: float,
               required: bool, max_args: Optional[int], text: str) -> Pattern:
    return Pattern(
        id=pattern_id, kind=KIND_MAIN, crt=crt, base=base, strong=strong, formats=("elf",), fallback=True,
        hops=(Hop((), arg=arg, depth=2, pick=PICK_LAST, unnamed=True, code_arg=True, max_args=max_args,
                  evidence_noreturn=True, evidence_stack=stack, evidence_required=required),),
        description=text)


_PE_SUBSYSTEMS = ("console", "gui")
_RUST_STRIPPED = ("stripped release builds: rustc's C main makes one call, lang_start_internal(&closure, &vtable, "
                  "argc, argv, sigpipe), the vtable is a dyn Fn vtable and the closure holds the user's main")
_RUST_STRIPPED_DEBUG = ("stripped debug builds: rustc's C main makes one call, lang_start(main, argc, argv, sigpipe), "
                        "which passes a dyn Fn vtable to lang_start_internal")


def _rust_stripped(pattern_id: str, formats: Tuple[str, ...], *, strict: bool) -> Pattern:
    """lang_start_internal(&closure, &vtable, argc, argv, sigpipe) as the only call of rustc's C main."""
    if strict:
        hop = Hop((), arg=0, code_arg=True, unnamed=True, data_args=(1, 4), pass_map=((2, 0), (3, 1)),
                  min_passthrough=2, min_args=5, strict_args=True, max_args=5, max_calls=1,
                  arg_equals=((4, _RUST_SIGPIPE),), vtable_arg=1)
        text = _RUST_STRIPPED + "; argc, argv and the sigpipe constant must be passed"
    else:
        hop = Hop((), arg=0, code_arg=True, unnamed=True, data_args=(1,), pass_map=((2, 0), (3, 1)),
                  min_passthrough=0, max_args=5, max_calls=1, arg_equals=((4, _RUST_SIGPIPE),), vtable_arg=1)
        text = _RUST_STRIPPED + "; Binary Ninja may hide argc, argv and sigpipe in PE files"
    return Pattern(id=pattern_id, kind=KIND_RUST_MAIN, crt="rust", base=0.8, root=ROOT_FOUND, root_kinds=(KIND_MAIN,),
                   root_names=("main",), prototype="", parent_prototype=MAIN_NO_ENVP, formats=formats,
                   subsystems=() if strict else _PE_SUBSYSTEMS, runtime="rust", hops=(hop,),
                   description=text + " (only with Rust evidence in the binary)")


def _rust_stripped_debug(pattern_id: str, formats: Tuple[str, ...], *, strict: bool) -> Pattern:
    """lang_start(main, argc, argv, sigpipe) as the only call of rustc's C main."""
    hop = Hop((), arg=0, code_arg=True, unnamed=True, pass_map=((1, 0), (2, 1)), min_passthrough=2, min_args=4,
              strict_args=True, max_args=4, max_calls=1, data_args=(3,) if strict else (),
              arg_equals=((3, _RUST_SIGPIPE),), callee_vtable_arg=1)
    return Pattern(id=pattern_id, kind=KIND_RUST_MAIN, crt="rust", base=0.8, root=ROOT_FOUND, root_kinds=(KIND_MAIN,),
                   root_names=("main",), prototype="", parent_prototype=MAIN_NO_ENVP, formats=formats,
                   subsystems=() if strict else _PE_SUBSYSTEMS, runtime="rust", hops=(hop,),
                   description=_RUST_STRIPPED_DEBUG + " (only with Rust evidence in the binary)")


#: SysInit's start routines as Delphi tools, Borland mangling (runtime packages) and map files spell them.
_DELPHI_INIT_EXE = ("SysInit.@InitExe", "@InitExe")
_DELPHI_INIT_LIB = ("SysInit.@InitLib", "@InitLib", "SysInit.@InitPkg", "@InitPkg")
#: The module table's word 6: main / wmain / WinMain / wWinMain / DllEntryPoint (c0nt.asm, 32-bit).
_MODULE_MAIN = 6
_MODULE_ENTRIES = MappingProxyType({KIND_MAIN: "main", KIND_WMAIN: "wmain", KIND_WINMAIN: "WinMain",
                                    KIND_WWINMAIN: "wWinMain", KIND_DLLMAIN: "DllEntryPoint (DllMain)"})


def _cbuilder(pattern_id: str, kind: str, names: Tuple[str, ...], *, subsystem: str = "",
              image_type: str = "exe") -> Pattern:
    return Pattern(
        id=pattern_id, kind=kind, crt="c++builder", base=0.9, formats=("pe",), image_types=(image_type,),
        subsystems=(subsystem,) if subsystem else (), machines=("x86",), entry_names=("__acrtused", "_acrtused"),
        hops=(Hop(names, arg=0, field=_MODULE_MAIN),),
        description=f"C++Builder c0nt.asm: the entry code passes its MODULE_DATA table to {names[-1]}; word "
                    f"{_MODULE_MAIN} of the table is the {_MODULE_ENTRIES[kind]}")


DEFAULT_PATTERNS: Tuple[Pattern, ...] = (
    # ---------------------------------------------------------------- ELF libcs: main is an argument
    Pattern(id="glibc", kind=KIND_MAIN, crt="glibc", base=0.95, formats=("elf",), entry_names=("_start",),
            hops=(Hop(("__libc_start_main",), arg=0, depth=2),),
            description="_start (or musl's _start_c) passes main as argument 0 of __libc_start_main"),
    Pattern(id="glibc-ppc", kind=KIND_MAIN, crt="glibc", base=0.93, formats=("elf",), machines=("ppc", "ppc64"),
            entry_names=("_start", "_start_in_C"),
            hops=(Hop(("__libc_start_main",), arg=5, field=1, depth=2),),
            description="PowerPC: _start passes a startup_info block {sda_base, main, init, fini} as argument 5 "
                        "of __libc_start_main"),
    Pattern(id="uclibc", kind=KIND_MAIN, crt="uclibc", base=0.92, formats=("elf",), entry_names=("_start",),
            hops=(Hop(("__uClibc_main",), arg=0, depth=2),),
            description="_start passes main as argument 0 of __uClibc_main"),
    Pattern(id="bionic", kind=KIND_MAIN, crt="bionic", base=0.9, formats=("elf",), entry_names=("_start",),
            hops=(Hop(("__libc_init",), arg=2, depth=2),),
            description="Android: _start_main passes main as argument 2 of __libc_init"),
    Pattern(id="freebsd", kind=KIND_MAIN, crt="freebsd", base=0.9, formats=("elf",), entry_names=("_start",),
            hops=(Hop(("__libc_start1",), arg=4, depth=2),),
            description="FreeBSD 14+: _start passes main as argument 4 of __libc_start1"),
    _elf_start("elf-start", "libc (unnamed)", 0, (1, 2), base=0.45, strong=0.75, required=False, max_args=None,
               text="stripped static binaries: the start code passes a code pointer as argument 0 of an unnamed "
                    "function (an unnamed __libc_start_main); 0.75 when that call does not return and argc/argv "
                    "come from the initial stack"),
    _elf_start("elf-start-bionic", "bionic (unnamed)", 2, (0,), base=0.7, strong=0.7, required=True, max_args=4,
               text="stripped static Android binaries: an unnamed __libc_init(raw_args, NULL, main, structors) "
                    "that does not return"),
    _elf_start("elf-start-freebsd", "freebsd (unnamed)", 4, (0, 1), base=0.7, strong=0.7, required=True,
               max_args=8, text="stripped static FreeBSD 14+ binaries: an unnamed __libc_start1(argc, argv, env, "
                                "cleanup, main) that does not return (Binary Ninja may add the _start parameters "
                                "left in argument registers: up to 8 arguments)"),
    Pattern(id="crt1-exit", kind=KIND_MAIN, crt="crt1", base=0.8, formats=("elf",), fallback=True,
            entry_names=("_start", "__start", "___start", "_mainCRTStartup"),
            hops=(Hop(("main",), feeds=_C_EXIT, depth=2, min_args=2, pick=PICK_FIRST),),
            description="FreeBSD 13 and older, NetBSD, OpenBSD, DragonFly, illumos, dietlibc and newlib crt0: "
                        "the start code calls exit(main(argc, argv, env))"),
    Pattern(id="crt1-noreturn", kind=KIND_MAIN, crt="crt1 (unnamed)", base=0.6, formats=("elf",), fallback=True,
            hops=(Hop((), feeds_noreturn=True, unnamed=True, depth=2, min_args=2, pick=PICK_FIRST),),
            description="stripped static binaries of those systems: the result of an unnamed call is passed to "
                        "a function that does not return (exit)"),
    Pattern(id="crt0-init-array", kind=KIND_MAIN, crt="newlib", base=0.7, formats=("elf",), fallback=True,
            hops=(Hop(("main",), after=("__libc_init_array", "SystemInit"), before=_C_EXIT, pick=PICK_FIRST,
                      depth=2),),
            description="newlib/picolibc crt0 and Cortex-M Reset_Handler: SystemInit, __libc_init_array, main"),
    # ---------------------------------------------------------------- Mach-O without LC_MAIN
    Pattern(id="macho-crt1", kind=KIND_MAIN, crt="crt1 (Mach-O)", base=0.8, formats=("macho",), fallback=True,
            prototype=MAIN_APPLE, entry_names=("start",),
            hops=(Hop(("main",), feeds=("exit",), feeds_noreturn=True, depth=3, min_args=2, pick=PICK_FIRST),),
            description="crt1 'start' (macOS before 10.8, LC_UNIXTHREAD): _start calls "
                        "exit(main(argc, argv, envp, apple))"),
    # ---------------------------------------------------------------- Visual C++ 2015+ (UCRT)
    _msvc_exe(KIND_MAIN, "msvc-main", "main",
              ("_get_initial_narrow_environment", "__p___argv", "__p___argc"),
              ("_get_initial_narrow_environment", "__p___argv"), "mainCRTStartup"),
    _msvc_exe(KIND_WMAIN, "msvc-wmain", "wmain",
              ("_get_initial_wide_environment", "__p___wargv", "__p___argc"),
              ("_get_initial_wide_environment", "__p___wargv"), "wmainCRTStartup"),
    _msvc_exe(KIND_WINMAIN, "msvc-winmain", "WinMain",
              ("_get_narrow_winmain_command_line", "GetStartupInfoW", "__scrt_get_show_window_mode"),
              ("_get_narrow_winmain_command_line",), "WinMainCRTStartup"),
    _msvc_exe(KIND_WWINMAIN, "msvc-wwinmain", "wWinMain",
              ("_get_wide_winmain_command_line", "GetStartupInfoW", "__scrt_get_show_window_mode"),
              ("_get_wide_winmain_command_line",), "wWinMainCRTStartup"),
    # ---------------------------------------------------------------- Visual C++ /MT (static CRT)
    _msvc_static(KIND_MAIN, "msvc-static-main", "main", "console", ("mainCRTStartup", "wmainCRTStartup")),
    _msvc_static(KIND_WINMAIN, "msvc-static-winmain", "WinMain", "gui",
                 ("WinMainCRTStartup", "wWinMainCRTStartup")),
    # ---------------------------------------------------------------- Visual C++ 2005-2013 (msvcrXX.dll)
    Pattern(id="msvc-legacy-main", kind=KIND_MAIN, crt="msvc (legacy)", base=0.6, formats=("pe",),
            image_types=("exe",), entry_names=("mainCRTStartup", "wmainCRTStartup"),
            hops=(Hop(("__tmainCRTStartup",), optional=True),
                  Hop(("main",), after=("_initterm", "_initterm_e"), before=_EXIT, pick=PICK_LAST, min_args=2,
                      forbid=_UCRT_ONLY + ("GetStartupInfoA", "GetStartupInfoW", "SetUnhandledExceptionFilter"),
                      const_free=True, skip=("wmain", "WinMain", "wWinMain"))),
            description="__tmainCRTStartup calls main between _initterm and exit"),
    Pattern(id="msvc-legacy-wmain", kind=KIND_WMAIN, crt="msvc (legacy)", formats=("pe",), image_types=("exe",),
            entry_names=("wmainCRTStartup",),
            hops=(Hop(("__tmainCRTStartup",), optional=True),
                  Hop(("wmain",), forbid=_UCRT_ONLY + ("GetStartupInfoA", "GetStartupInfoW"))),
            description="__tmainCRTStartup (Unicode) calls wmain; by name only: without names the legacy rules "
                        "cannot tell wmain from main"),
    Pattern(id="msvc-legacy-winmain", kind=KIND_WINMAIN, crt="msvc (legacy)", base=0.55, formats=("pe",),
            image_types=("exe",), entry_names=("WinMainCRTStartup", "wWinMainCRTStartup"),
            hops=(Hop(("__tmainCRTStartup",), optional=True),
                  Hop(("WinMain",), after=("_initterm", "_initterm_e"), before=_EXIT, pick=PICK_LAST,
                      require=("GetStartupInfoA", "GetStartupInfoW"), min_args=4, arg_equals=_WINMAIN_ARGS,
                      forbid=_UCRT_ONLY + ("SetUnhandledExceptionFilter",))),
            description="__tmainCRTStartup (GUI) calls WinMain between _initterm and exit"),
    # ---------------------------------------------------------------- MinGW-w64 and Cygwin/MSYS2
    Pattern(id="mingw-main", kind=KIND_MAIN, crt="mingw", base=0.7, formats=("pe",), image_types=("exe",),
            entry_names=("mainCRTStartup", "WinMainCRTStartup"),
            hops=(Hop(("__tmainCRTStartup",), optional=True),
                  Hop(("main",), after=_MINGW_AFTER, before=("exit", "_cexit"), pick=PICK_LAST, min_args=2,
                      require=("SetUnhandledExceptionFilter", "__main", "_pei386_runtime_relocator"),
                      forbid=_UCRT_ONLY + ("wcslen",), const_free=True)),
            description="__tmainCRTStartup calls __main and then main right before exit"),
    Pattern(id="mingw-wmain", kind=KIND_WMAIN, crt="mingw", base=0.7, formats=("pe",), image_types=("exe",),
            entry_names=("mainCRTStartup", "WinMainCRTStartup"),
            hops=(Hop(("__tmainCRTStartup",), optional=True),
                  Hop(("wmain",), after=_MINGW_AFTER + ("wcslen",), before=("exit", "_cexit"), pick=PICK_LAST,
                      min_args=2, require=("wcslen",), forbid=_UCRT_ONLY + ("strlen",), const_free=True)),
            description="-municode: __tmainCRTStartup copies argv with wcslen, calls __main and then wmain"),
    Pattern(id="mingw-winmain", kind=KIND_WINMAIN, crt="mingw", base=0.8, root=ROOT_FOUND,
            root_kinds=(KIND_MAIN,), root_crts=("mingw", "cygwin"), formats=("pe",), subsystems=("gui",),
            hops=(Hop(("WinMain",), after=("GetStartupInfoA",), require=("GetStartupInfoA",), pick=PICK_FIRST,
                      min_args=4, arg_equals=_WINMAIN_ARGS),),
            description="GUI programs: the runtime's own main (MinGW-w64 crtexewin.c, Cygwin libcmain.c) calls "
                        "WinMain after GetStartupInfoA"),
    Pattern(id="mingw-wwinmain", kind=KIND_WWINMAIN, crt="mingw", base=0.8, root=ROOT_FOUND,
            root_kinds=(KIND_WMAIN, KIND_MAIN), root_crts=("mingw",), formats=("pe",), subsystems=("gui",),
            hops=(Hop(("wWinMain",), after=("GetStartupInfoW",), require=("GetStartupInfoW",), pick=PICK_FIRST,
                      min_args=4, arg_equals=_WINMAIN_ARGS),),
            description="GUI programs (-municode): the CRT's wmain calls wWinMain after GetStartupInfoW"),
    Pattern(id="cygwin", kind=KIND_MAIN, crt="cygwin", base=0.95, formats=("pe",), image_types=("exe",),
            entry_names=("mainCRTStartup", "WinMainCRTStartup", "_mainCRTStartup"),
            hops=(Hop(("cygwin_crt0", "_cygwin_crt0_common"), arg=0, depth=2),),
            description="Cygwin and MSYS2: mainCRTStartup passes main as argument 0 of cygwin_crt0"),
    Pattern(id="cygwin-stripped", kind=KIND_MAIN, crt="cygwin", base=0.85, formats=("pe",), image_types=("exe",),
            libraries=("cygwin1.dll", "msys-2.0.dll"),
            hops=(Hop((), arg=0, depth=2, code_arg=True, unnamed=True, max_args=1,
                      reach=("_dll_crt0", "dll_crt0", "dll_crt0__FP11per_process"), reach_depth=1),),
            description="Cygwin and MSYS2, stripped: the start code passes main to an unnamed cygwin_crt0 that "
                        "calls _dll_crt0 in cygwin1.dll / msys-2.0.dll"),
    # ---------------------------------------------------------------- DLLs (Visual C++ and MinGW-w64)
    Pattern(id="dllmain", kind=KIND_DLLMAIN, crt="msvc/mingw", base=0.75, formats=("pe",), image_types=("dll",),
            entry_names=("_DllMainCRTStartup", "DllMainCRTStartup"),
            hops=(Hop(("dllmain_dispatch", "__DllMainCRTStartup"), optional=True),
                  Hop(("DllMain", "DllEntryPoint"), passthrough=(0, 1, 2), max_args=3, pick=PICK_FIRST,
                      exclude=_DLL_CRT_INIT, exclude_depth=3, retry=(1, 0), want_imports=True)),
            description="dllmain_dispatch passes (hinstDLL, fdwReason, lpvReserved) to DllMain and calls it again "
                        "with DLL_PROCESS_DETACH when the attach fails; candidates that reach CRT initialization "
                        "are dllmain_crt_dispatch / _CRT_INIT"),
    # ---------------------------------------------------------------- kernel and user-mode drivers, UEFI
    Pattern(id="wdk-gs", kind=KIND_DRIVERENTRY, crt="wdk", base=0.7, formats=("pe",), image_types=("driver",),
            entry_names=("GsDriverEntry",),
            hops=(Hop(("DriverEntry",), passthrough=(0, 1), min_passthrough=1, max_args=2, pick=PICK_LAST,
                      no_imports=True, max_calls=2, leaf_before=True, exclude=("WdfVersionBind",)),),
            description="GsDriverEntry initializes the security cookie and passes "
                        "(DriverObject, RegistryPath) to DriverEntry; the stub makes no other call"),
    Pattern(id="wdk-kmdf", kind=KIND_DRIVERENTRY, crt="kmdf", base=0.85, formats=("pe",), image_types=("driver",),
            entry_names=("FxDriverEntry",),
            hops=(Hop(("FxDriverEntryWorker",), optional=True),
                  Hop(("DriverEntry",), after=("WdfVersionBind",), require=("WdfVersionBind",),
                      passthrough=(0, 1), min_passthrough=1, max_args=2, pick=PICK_FIRST)),
            description="KMDF: FxDriverEntryWorker binds the framework (WdfVersionBind) and then calls DriverEntry"),
    Pattern(id="umdf", kind=KIND_DRIVERENTRY, crt="umdf", base=0.8, root=ROOT_NAMED, root_names=("FxDriverEntryUm",),
            formats=("pe",), image_types=("dll",),
            hops=(Hop(("DriverEntry",), pass_map=((0, 2), (1, 3)), min_passthrough=1, max_args=2, pick=PICK_LAST,
                      depth=2),),
            description="UMDF 2: the exported FxDriverEntryUm passes (DriverObject, RegistryPath), its parameters "
                        "2 and 3, to DriverEntry"),
    Pattern(id="uefi", kind=KIND_EFI_MAIN, crt="uefi", base=0.75, formats=("pe",), subsystems=_EFI_SUBSYSTEMS,
            entry_names=("_ModuleEntryPoint", "_start"),
            hops=(Hop(("ProcessModuleEntryPointList",), optional=True),
                  Hop(("UefiMain", "efi_main"), passthrough=(0, 1), max_args=2, returned=True, forward=True,
                      pick=PICK_FIRST, skip=("ProcessLibraryConstructorList", "ProcessLibraryDestructorList"))),
            description="EDK2 _ModuleEntryPoint returns the result of ProcessModuleEntryPointList(ImageHandle, "
                        "SystemTable), which calls the module's entry point; gnu-efi _start returns efi_main's"),
    # ---------------------------------------------------------------- language runtimes
    Pattern(id="rust", kind=KIND_RUST_MAIN, crt="rust", base=0.95, root=ROOT_FOUND, root_kinds=(KIND_MAIN,),
            root_names=("main",), prototype="", parent_prototype=MAIN_NO_ENVP,
            hops=(Hop(("std::rt::lang_start", "std::rt::lang_start_internal"), arg=0),),
            description="the C main generated by rustc passes the user's main (or a closure holding it) "
                        "as argument 0 of std::rt::lang_start"),
    # Stripped Rust: only reported when the binary shows Rust evidence (Pattern.runtime).  ELF and Mach-O
    # mains take (argc, argv), which rustc's main passes on, so both and the sigpipe constant are required;
    # Binary Ninja often hides them in PE files (a /MT Rust program's main(argc) only), where the lenient form applies.
    _rust_stripped("rust-stripped", ("elf", "macho"), strict=True),
    _rust_stripped("rust-stripped-pe", ("pe",), strict=False),
    _rust_stripped_debug("rust-stripped-debug", ("elf", "macho"), strict=True),
    _rust_stripped_debug("rust-stripped-debug-pe", ("pe",), strict=False),
    Pattern(id="d", kind=KIND_D_MAIN, crt="d", base=0.95, root=ROOT_FOUND, root_kinds=(KIND_MAIN,),
            root_names=("main",), prototype="",
            hops=(Hop(("_d_run_main", "_d_wrun_main"), arg=2),),
            description="D (DMD, LDC, GDC): the generated C main passes _Dmain as argument 2 of _d_run_main"),
    Pattern(id="nim", kind=KIND_NIM_MAIN, crt="nim", base=0.95, root=ROOT_FOUND, root_kinds=(KIND_MAIN,),
            root_names=("main",),
            hops=(Hop(("NimMain",), optional=True), Hop(("NimMainInner",), optional=True),
                  Hop(("NimMainModule",))),
            description="Nim: the generated C main calls NimMain, NimMainInner and then the main module's code"),
    Pattern(id="delphi", kind=KIND_DELPHI_MAIN, crt="delphi", named=0.95, formats=("pe",), image_types=("exe",),
            prototype="", hops=(Hop(_DELPHI_INIT_EXE, owner=True),),
            description="Delphi: the program block (begin...end of the .dpr) is the entry function itself; it "
                        "starts by calling SysInit's _InitExe with the unit initialization table"),
    Pattern(id="delphi-library", kind=KIND_DELPHI_MAIN, crt="delphi", named=0.95, formats=("pe",),
            image_types=("dll",), prototype="", hops=(Hop(_DELPHI_INIT_LIB, owner=True),),
            description="Delphi libraries and packages: the library block is the entry function itself; it "
                        "starts by calling SysInit's _InitLib (or _InitPkg)"),
    _cbuilder("cbuilder-main", KIND_MAIN, ("_startup", "__startup"), subsystem="console"),
    _cbuilder("cbuilder-wmain", KIND_WMAIN, ("_wstartup", "__wstartup"), subsystem="console"),
    _cbuilder("cbuilder-winmain", KIND_WINMAIN, ("_startup", "__startup"), subsystem="gui"),
    _cbuilder("cbuilder-wwinmain", KIND_WWINMAIN, ("_wstartup", "__wstartup"), subsystem="gui"),
    _cbuilder("cbuilder-dll", KIND_DLLMAIN, ("_startupd", "__startupd", "_wstartupd", "__wstartupd"),
              image_type="dll"),
    Pattern(id="go", kind=KIND_GO_MAIN, crt="go", base=0.7, root=ROOT_NAMED,
            root_names=("runtime.main", "runtime_main"),
            hops=(Hop(("main.main", "main_main"), after=_GO_AFTER, before=_GO_BEFORE, pick=PICK_FIRST),),
            description="runtime.main calls main.main through the main_main function value"),
)

PATTERNS_BY_ID: Mapping[str, Pattern] = MappingProxyType({pattern.id: pattern for pattern in DEFAULT_PATTERNS})


# --------------------------------------------------------------------------- user-supplied patterns


def pattern_from_pairs(pairs: Any, *, kind: str = KIND_MAIN, pattern_id: str = "custom", crt: str = "custom",
                       base: float = 0.8, depth: int = 1) -> Pattern:
    """Build a pattern from ``(call_target_name, arg_index_for_main)`` pairs.

    Every hop is required and matched by name; ``call_target_name`` may also
    be a tuple of aliases.  A last pair with ``arg_index`` ``None`` means "the
    call target with that name is the entry point".
    """
    if not isinstance(pairs, (list, tuple)):
        raise ParseError(f"a pattern must be a list of (name, arg_index) pairs, not {type(pairs).__name__}")
    if not 1 <= len(pairs) <= MAX_HOPS:
        raise ParseError(f"a pattern needs 1..{MAX_HOPS} pairs")
    hops: List[Hop] = []
    for index, pair in enumerate(pairs):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ParseError(f"pair #{index} must be a (name, arg_index) pair")
        names, arg = pair
        if isinstance(names, str):
            names = (names,)
        elif isinstance(names, (list, tuple)) and names:
            names = tuple(names)
        else:
            raise ParseError(f"pair #{index}: the call target name must be a string or a tuple of strings")
        try:
            hops.append(Hop(names=names, arg=arg, depth=depth))
        except ModelError as exc:
            raise ParseError(f"pair #{index}: {exc}") from None
    try:
        return Pattern(id=pattern_id, kind=kind, crt=crt, base=base, hops=tuple(hops))
    except ModelError as exc:
        raise ParseError(str(exc)) from None


def coerce_patterns(patterns: Any) -> Tuple[Pattern, ...]:
    """Accept :class:`Pattern` objects and pair lists (see :func:`pattern_from_pairs`)."""
    if isinstance(patterns, Pattern):
        patterns = (patterns,)
    if not isinstance(patterns, (list, tuple)):
        raise ParseError(f"patterns must be a list, not {type(patterns).__name__}")
    if len(patterns) > MAX_PATTERNS:
        raise ParseError(f"more than {MAX_PATTERNS} patterns")
    out: List[Pattern] = []
    for index, item in enumerate(patterns):
        if isinstance(item, Pattern):
            out.append(item)
        else:
            out.append(pattern_from_pairs(item, pattern_id=f"custom-{index}"))
    ids = [p.id for p in out]
    if len(ids) != len(set(ids)):
        raise ParseError("pattern ids must be unique")
    return tuple(out)
