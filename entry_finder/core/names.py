"""Symbol-name normalization so that one pattern name matches every spelling of a function.

Binary Ninja (and other tools whose names end up in a view) spell the same
function in many ways: ``__imp_exit``, ``exit@plt``, ``__libc_start_main@GLIBC_2.34``,
``_WinMain@16``, ``_main`` (x86 cdecl or Mach-O), ``.main`` (PPC64 ELFv1),
``_ZN3std2rt10lang_start17h0123456789abcdefE`` or ``std::rt::lang_start<()>``.
:func:`normalize` reduces such spellings to one canonical form and
:func:`name_matches` compares a name with a canonical pattern name.

Every function here is total: any input string yields a result, nothing raises.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .errors import ParseError
from .reader import ByteReader

__all__ = [
    "demangle_itanium",
    "is_auto_name",
    "name_matches",
    "normalize",
    "rust_v0_has_path",
    "strip_decorations",
]

MAX_INPUT = 4096
MAX_ROUNDS = 8
MAX_COMPONENTS = 64
_MAX_IDENT_DIGITS = 4

#: Names that analysis tools generate for unnamed code (Binary Ninja, IDA, Ghidra, radare2).
_AUTO_NAME = re.compile(r"(?:(?:sub|j_sub|nullsub|fcn|func|loc|thunk|unknown|data|lab|code|FUN|LAB|thunk_FUN)_"
                        r"|fcn\.)[0-9A-Fa-f]{1,16}")
#: ELF symbol versions and PLT/GOT suffixes: exit@plt, __libc_start_main@GLIBC_2.34, f@@VERS_1.0, x@LIBC.
_VERSION_SUFFIX = re.compile(r"@{1,2}[A-Za-z_][A-Za-z0-9_.]*$")
#: x86 stdcall/fastcall decoration: _WinMain@16, @f@8.
_STDCALL_SUFFIX = re.compile(r"@[0-9]{1,4}$")
_IMPORT_PREFIXES = ("__imp_", "_imp_", "j_")
_RUST_HASH = re.compile(r"h[0-9a-f]{16}")
_RUST_HASH_SUFFIX = re.compile(r"::h[0-9a-f]{16}$")
_RUST_UNICODE = re.compile(r"\$u([0-9a-f]{1,6})\$")
_RUST_ESCAPES = (("$SP$", "@"), ("$BP$", "*"), ("$RF$", "&"), ("$LT$", "<"), ("$GT$", ">"), ("$LP$", "("),
                 ("$RP$", ")"), ("$C$", ","))
_QUALIFIERS = b"rVKRO"
#: Borland/Embarcadero mangling of Delphi and C++Builder names: ``@Sysinit@@InitExe$qqrpv`` is
#: ``SysInit.@InitExe`` (the second ``@`` belongs to the name of a compiler-magic routine).
_BORLAND = re.compile(r"@((?:[A-Za-z_][A-Za-z0-9_]*@)+)(@?[A-Za-z_][A-Za-z0-9_]*)(?:\$[A-Za-z0-9_$@%]*)?")
#: Delphi's own spelling of a compiler-magic routine: ``SysInit.@InitExe``, ``System.@Halt0``.
_DELPHI_MAGIC = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+@[A-Za-z_][A-Za-z0-9_]*")


def _pascal(text: str) -> Optional[str]:
    """The canonical (dotted, lower-case: Pascal ignores case) form of a Delphi name, or ``None``."""
    match = _BORLAND.fullmatch(text)
    if match is not None:
        return (match.group(1).replace("@", ".") + match.group(2)).lower()
    if _DELPHI_MAGIC.fullmatch(text):
        return text.lower()
    return None


def is_auto_name(name: object) -> bool:
    """True for empty names and analysis-generated names such as ``sub_401000``."""
    if not isinstance(name, str):
        return False
    text = name.strip()
    return not text or bool(_AUTO_NAME.fullmatch(text))


def strip_decorations(name: str) -> str:
    """Remove import, thunk, PLT, symbol-version and calling-convention decorations."""
    if not isinstance(name, str):
        return ""
    text = name.strip()
    if not text or len(text) > MAX_INPUT or text.startswith("?"):
        return text  # MSVC C++ decorated names (?f@@YAXXZ) are not touched
    for _round in range(MAX_ROUNDS):
        before = text
        for prefix in _IMPORT_PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix):]
                break
        text = _VERSION_SUFFIX.sub("", text) or text
        text = _STDCALL_SUFFIX.sub("", text) or text
        if text.startswith("@") and len(text) > 1:
            text = text[1:]
        if text.startswith(".") and len(text) > 1 and (text[1].isalpha() or text[1] == "_"):
            text = text[1:]
        if text == before:
            break
    return text


def _identifier(reader: ByteReader, pos: int) -> Tuple[str, int]:
    length = 0
    digits = 0
    while 0x30 <= reader.u8(pos) <= 0x39:
        length = length * 10 + reader.u8(pos) - 0x30
        pos += 1
        digits += 1
        if digits > _MAX_IDENT_DIGITS:
            raise ParseError("identifier length has too many digits")
    if length == 0:
        raise ParseError("empty identifier")
    return reader.read(pos, length).decode("ascii"), pos + length


def _rust_unescape(part: str) -> str:
    if "$" not in part and ".." not in part:
        return part
    text = part[1:] if part.startswith("_$") else part
    for escaped, plain in _RUST_ESCAPES:
        text = text.replace(escaped, plain)

    def unicode(match: "re.Match[str]") -> str:
        value = int(match.group(1), 16)
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            return match.group(0)
        return chr(value)

    text = _RUST_UNICODE.sub(unicode, text)
    return text.replace("..", "::")


def demangle_itanium(symbol: object) -> Optional[str]:
    """The ``a::b::c`` path of an Itanium C++ or legacy Rust symbol, or ``None``.

    Only plain (nested) source names are decoded: ``_ZN3foo3barEv`` gives
    ``foo::bar`` and ``_ZN3std2rt10lang_start17h0123456789abcdefE`` gives
    ``std::rt::lang_start`` (the Rust hash component is dropped).  Templates,
    substitutions, constructors and operators are not decoded (``None``).
    The Mach-O spelling with one more leading underscore is accepted.
    """
    if not isinstance(symbol, str) or len(symbol) > MAX_INPUT:
        return None
    text = symbol[1:] if symbol.startswith("__Z") else symbol
    if not text.startswith("_Z"):
        return None
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError:
        return None
    reader = ByteReader(raw)
    parts: List[str] = []
    try:
        pos = 2
        if reader.u8(pos) == ord("N"):
            pos += 1
            while reader.u8(pos) in _QUALIFIERS:
                pos += 1
            while reader.u8(pos) != ord("E"):
                if not 0x30 <= reader.u8(pos) <= 0x39:
                    return None  # template arguments, substitutions, ctor/dtor names: not decoded
                ident, pos = _identifier(reader, pos)
                parts.append(ident)
                if len(parts) > MAX_COMPONENTS:
                    return None
        else:
            if not 0x30 <= reader.u8(pos) <= 0x39:
                return None
            ident, pos = _identifier(reader, pos)
            parts.append(ident)
    except ParseError:
        return None
    if parts and _RUST_HASH.fullmatch(parts[-1]):
        parts.pop()
    if not parts:
        return None
    return "::".join(_rust_unescape(part) for part in parts)


def rust_v0_has_path(symbol: object, path: object) -> bool:
    """True if a Rust v0 symbol (``_R...``) contains the identifiers of ``path`` (``a::b::c``) in sequence.

    The v0 scheme writes ``std::rt::lang_start`` as ``...3std2rt10lang_start...``;
    the sequence must start an identifier and must not be followed by a
    further identifier of the same nested path.
    """
    if not isinstance(symbol, str) or not isinstance(path, str) or len(symbol) > MAX_INPUT:
        return False
    text = symbol[1:] if symbol.startswith("__R") else symbol
    if not text.startswith("_R"):
        return False
    parts = path.split("::")
    if not all(parts) or any(not part.isascii() for part in parts):
        return False
    token = "".join(f"{len(part)}{part}" for part in parts)
    index = text.find(token)
    while index > 0:  # text starts with "_R", so a match is never at index 0
        end = index + len(token)
        if not text[index - 1].isdigit() and (end >= len(text) or not text[end].isdigit()):
            return True
        index = text.find(token, index + 1)
    return False


def _strip_balanced_suffix(text: str, opening: str, closing: str) -> str:
    """Remove one trailing balanced ``opening ... closing`` group (generic arguments, parameter lists)."""
    if not text.endswith(closing):
        return text
    depth = 0
    for index in range(len(text) - 1, -1, -1):
        char = text[index]
        if char == closing:
            depth += 1
        elif char == opening:
            depth -= 1
            if depth == 0:
                head = text[:index]
                return head[:-2] if head.endswith("::") else head
    return text


def normalize(name: object) -> str:
    """Canonical spelling of a symbol name (see the module documentation)."""
    if not isinstance(name, str):
        return ""
    text = name.strip()
    if not text or len(text) > MAX_INPUT:
        return text
    for prefix in _IMPORT_PREFIXES:  # __imp_@Sysinit@@InitExe$qqrpv
        if text.startswith(prefix + "@"):
            text = text[len(prefix):]
            break
    pascal = _pascal(text)
    if pascal is not None:
        return pascal
    text = strip_decorations(text)
    if text.startswith(("_Z", "__Z")):
        path = demangle_itanium(text)
        if path:
            text = path
    for _round in range(4):
        before = text
        text = _RUST_HASH_SUFFIX.sub("", text)
        if text.endswith(")") and not text.endswith("operator()"):
            text = _strip_balanced_suffix(text, "(", ")")
        if text.endswith(">") and not text.endswith(("operator>", "operator->", "operator>>")):
            text = _strip_balanced_suffix(text, "<", ">")
        if text == before or not text:
            break
    return text or name.strip()


def name_matches(name: object, wanted: object) -> bool:
    """True if ``name`` is a spelling of the canonical ``wanted`` name.

    One extra leading underscore is tolerated (x86 cdecl and Mach-O add it);
    Rust v0 symbols are compared by their identifier sequence.
    """
    if not isinstance(name, str) or not isinstance(wanted, str) or not name or not wanted:
        return False
    if name == wanted:
        return True
    canonical = normalize(wanted)
    text = normalize(name)
    if text == canonical or text == "_" + canonical:
        return True
    return "::" in canonical and rust_v0_has_path(name, canonical)
