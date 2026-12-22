"""Find functions by name in a Go binary's pclntab (``runtime.pclntab``), even when the binary is stripped.

Every Go binary carries the function table the runtime uses for stack
traces, whatever ``-ldflags=-s -w`` removed.  Its header starts with a magic
number that identifies the layout (``src/debug/gosym/pclntab.go``):

==========  ============================================================
0xFFFFFFFB  Go 1.2-1.15: nfunc, functab of (entry pc, funcoff) words
0xFFFFFFFA  Go 1.16-1.17: nfunc, nfiles, funcnametab, cutab, filetab, pctab, functab offsets
0xFFFFFFF0  Go 1.18-1.19: as 1.16 plus textStart; functab entries are 32-bit offsets
0xFFFFFFF1  Go 1.20+: same layout as 1.18
==========  ============================================================

followed by two zero bytes, the instruction size quantum (1, 2 or 4) and
the pointer size (4 or 8).  Each function record (``_func``) starts with its
entry (a pointer, or a 32-bit offset from textStart since 1.18) followed by
the 32-bit offset of its name.

Since Go 1.18 every entry depends on the text base.  The runtime itself uses
``moduledata.text`` (``src/runtime/symtab.go``: ``textAddr``), the address of
``runtime.text``.  That is not always the start of the text section: an
externally linked ELF binary (cgo) has the C start files (``crt1.o``,
``crti.o``) in ``.text`` before Go's code.  The header's textStart word is
``runtime.text`` too when the linker filled it in, but it is 0 in Windows
executables and in the ELF files of Go 1.26.  So the bases to try, best
first, are :func:`moduledata_text`
(found by the first two words of ``moduledata``, which point at the pclntab
and its function-name table, and checked against its ``minpc``/``maxpc``),
the header's own textStart when it is not 0, and last the text section's
address -- and callers should check the decoded addresses (see
:func:`lookup`'s ``base``).

Only the names asked for are compared, so a lookup reads a few bytes per
function.  Everything is bounds-checked; bad input raises :class:`ParseError`
(:func:`find_functions` never raises).  The scans and the lookup take an
optional ``cancelled`` callback, polled once per chunk (every 4096 functions
in a lookup); when it returns true they raise :class:`~.errors.Cancelled`, a
:class:`ParseError`.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .errors import Cancelled, ParseError
from .reader import ByteReader, PagedSource

__all__ = ["GO_ENTRY_NAMES", "MAGICS", "find_functions", "find_tables", "header_text_start", "lookup",
           "moduledata_text", "scan_gap"]

MAGICS: Mapping[int, str] = MappingProxyType({0xFFFFFFFB: "1.2", 0xFFFFFFFA: "1.16", 0xFFFFFFF0: "1.18",
                                              0xFFFFFFF1: "1.20"})
#: The functions Main Finder asks for.
GO_ENTRY_NAMES: Tuple[str, ...] = ("main.main", "runtime.main")
MAX_FUNCTIONS = 4_000_000
MAX_TABLES = 8
MAX_SCAN = 512 * 1024 * 1024
SCAN_CHUNK = 1 << 20
MAX_MODULEDATA_HITS = 64
#: Matches of the moduledata needle (aligned or not) examined per search.
MAX_NEEDLE_MATCHES = 4096
LOOKUP_POLL = 4096
#: Word indices in runtime.moduledata (Go 1.18+): pcHeader, funcnametab, cutab, filetab, pctab, pclntable
#: and ftab (three words per slice), findfunctab, minpc, maxpc, text.
_MD_MINPC, _MD_MAXPC, _MD_TEXT = 20, 21, 22
_MAGIC_BYTES = tuple(sorted({magic.to_bytes(4, order) for magic in MAGICS for order in ("little", "big")}))


def _header(reader: ByteReader, offset: int) -> Optional[Tuple[str, bool, int]]:
    """(version, little endian, pointer size) of a plausible header at ``offset``, else ``None``."""
    if not reader.contains(offset, 8):
        return None
    for little in (True, False):
        magic = reader.u32(offset, little=little)
        if magic in MAGICS:
            break
    else:
        return None
    if reader.u8(offset + 4) or reader.u8(offset + 5):
        return None
    if reader.u8(offset + 6) not in (1, 2, 4) or reader.u8(offset + 7) not in (4, 8):
        return None
    return MAGICS[magic], little, reader.u8(offset + 7)


class _Table:
    """A validated pclntab header and the word reader over it."""

    def __init__(self, data: object, offset: int) -> None:
        reader = ByteReader(data)  # type: ignore[arg-type]
        header = _header(reader, offset)
        if header is None:
            raise ParseError(f"no pclntab header at offset {offset:#x}")
        self.version, self.little, self.size = header
        self.reader = reader.with_byte_order(self.little)
        self.offset = offset
        self.count = self.word(0)
        if self.count > MAX_FUNCTIONS:
            raise ParseError(f"the pclntab claims {self.count} functions")

    @property
    def relative(self) -> bool:
        """Go 1.18+: entries are offsets from the text base."""
        return self.version not in ("1.2", "1.16")

    def word(self, index: int) -> int:
        return self.reader.uint(self.offset + 8 + index * self.size, self.size)

    def layout(self) -> Tuple[int, int, int, int]:
        """(names, functab, field size, records) offsets of the table."""
        if self.version == "1.2":
            return self.offset, self.offset + 8 + self.size, self.size, self.offset
        if self.version == "1.16":
            return self.offset + self.word(2), self.offset + self.word(6), self.size, self.offset + self.word(6)
        return self.offset + self.word(3), self.offset + self.word(7), 4, self.offset + self.word(7)

    def entry_offset(self, index: int) -> int:
        """Go 1.18+: functab entry ``index`` (``count`` is the end-of-text sentinel)."""
        _names, table, field, _records = self.layout()
        return self.reader.uint(table + 2 * index * field, field)


def header_text_start(data: object, offset: int = 0) -> Optional[int]:
    """The header's own textStart word (Go 1.18+; ``None`` for older tables, whose entries are absolute)."""
    table = _Table(data, offset)
    return table.word(2) if table.relative else None


def _not_a_header(chunk: bytes, at: int) -> bool:
    """True when the bytes after the magic at ``at`` fail :func:`_header`'s checks (``False`` past the chunk)."""
    return at + 8 <= len(chunk) and bool(chunk[at + 4] or chunk[at + 5] or chunk[at + 6] not in (1, 2, 4)
                                         or chunk[at + 7] not in (4, 8))


def find_tables(data: object, *, start: int = 0, limit: int = MAX_TABLES,
                cancelled: Optional[Callable[[], bool]] = None,
                unreadable: Optional[List[int]] = None) -> Tuple[int, ...]:
    """Offsets of plausible pclntab headers in ``data`` (bytes or a :class:`~.reader.PagedSource`).

    A chunk that cannot be read (a page of a :class:`~.reader.PagedSource`
    raised) is skipped, so the headers of the other chunks are still found;
    the start offset of each skipped chunk is appended to ``unreadable``.
    """
    reader = ByteReader(data)  # type: ignore[arg-type]
    end = min(reader.size, start + MAX_SCAN)
    found: List[int] = []
    position = max(start, 0)
    while position < end and len(found) < limit:
        if cancelled is not None and cancelled():
            raise Cancelled("pclntab scan cancelled")
        try:
            chunk = reader.read(position, min(SCAN_CHUNK + 8, end - position))
        except ParseError:
            if unreadable is not None:
                unreadable.append(position)
            position += SCAN_CHUNK
            continue
        hits = []
        for magic in _MAGIC_BYTES:
            at = chunk.find(magic)
            while at >= 0:
                # The in-chunk test is _header's own, so (nearly) every survivor is a header and ``limit``
                # also bounds the _header calls; the results are the same as without it.
                if at < SCAN_CHUNK and (position + at) % 4 == 0 and not _not_a_header(chunk, at):
                    hits.append(position + at)
                at = chunk.find(magic, at + 1)
        for offset in sorted(set(hits)):
            if _header(reader, offset) is not None:
                found.append(offset)
                if len(found) >= limit:
                    break
        position += SCAN_CHUNK
    return tuple(found)


def scan_gap(unreadable: Sequence[int], size: int, base: int = 0) -> str:
    """A note on the chunks :func:`find_tables` could not read in ``size`` bytes at ``base`` ("" for none)."""
    if not unreadable:
        return ""
    chunks = -(-min(size, MAX_SCAN) // SCAN_CHUNK)
    return (f"Go: the pclntab scan could not read {len(unreadable)} of {chunks} chunk(s) of {SCAN_CHUNK} bytes "
            f"at {base:#x} (first at {base + unreadable[0]:#x}); tables there were not searched")


def _text_base(table: _Table, text_start: Optional[int], is_code: Optional[Callable[[int], bool]],
               base: Optional[int]) -> Optional[int]:
    if not table.relative:
        return None
    if base is not None:
        return base
    header = table.word(2)
    if header and (is_code is None or _safe(is_code, header)):
        return header
    if text_start is not None:
        return text_start
    raise ParseError("the pclntab's textStart is 0 (or not code) and no text address was given")


def _safe(predicate: Callable[[int], bool], value: int) -> bool:
    try:
        return bool(predicate(value))
    except Exception:  # caller code: a failing check rejects the value
        return False


def lookup(data: object, names: Sequence[str] = GO_ENTRY_NAMES, *, offset: int = 0,
           text_start: Optional[int] = None, is_code: Optional[Callable[[int], bool]] = None,
           base: Optional[int] = None, cancelled: Optional[Callable[[], bool]] = None) -> Dict[str, int]:
    """Entry addresses of the functions called ``names`` in the pclntab at ``offset`` of ``data``.

    Go 1.18+ entries are offsets from the text base: ``base`` when given
    (for example :func:`moduledata_text`), else the header's own textStart
    when it is not 0 and ``is_code`` (if given) accepts it, else
    ``text_start`` (the text section's address).  Without any of them a
    :class:`ParseError` is raised.  Older tables hold absolute entries.  A
    function table shorter than the header's function count is a
    :class:`ParseError` as well.
    """
    table = _Table(data, offset)
    reader = table.reader
    wanted = {name.encode("utf-8") + b"\x00": name for name in names if isinstance(name, str) and name}
    if not wanted:
        return {}
    longest = max(len(key) for key in wanted)
    names_at, functab, field, records = table.layout()
    if table.count and not reader.contains(functab, 2 * table.count * field):
        raise ParseError("the function table is shorter than its function count")
    text = _text_base(table, text_start, is_code, base)
    found: Dict[str, int] = {}
    for index in range(table.count):
        if cancelled is not None and index % LOOKUP_POLL == 0 and cancelled():
            raise Cancelled("pclntab lookup cancelled")
        record = records + reader.uint(functab + (2 * index + 1) * field, field)
        if not reader.contains(record, field + 4):
            raise ParseError(f"function record {index} lies outside the data")
        name_at = names_at + reader.u32(record + field)
        raw = reader.read(name_at, min(longest, reader.size - name_at)) if 0 <= name_at < reader.size else b""
        for key, name in wanted.items():
            if raw.startswith(key) and name not in found:
                entry = reader.uint(record, field)
                found[name] = (entry + text) & ((1 << (8 * table.size)) - 1) if text is not None else entry
        if len(found) == len(wanted):
            break
    return found


def moduledata_text(segment: object, segment_start: int, table_data: object, table_address: int, *,
                    table_offset: int = 0, limit: int = MAX_SCAN,
                    cancelled: Optional[Callable[[], bool]] = None) -> Optional[int]:
    """``moduledata.text`` (the runtime's own text base) for the Go 1.18+ pclntab at ``table_address``.

    ``segment`` holds the bytes of a data segment that starts at
    ``segment_start``; ``table_data`` the bytes of the pclntab, whose header
    is at ``table_offset``.  ``moduledata`` is recognized by its first two
    words -- the addresses of the pclntab header and of its function-name
    table -- and accepted only when its ``minpc`` and ``maxpc`` are ``text``
    plus the first and the end-of-text entries of the function table.
    ``None`` when the table is older than 1.18, no such moduledata is found,
    or the two words occur more than :data:`MAX_NEEDLE_MATCHES` times.  A
    ``table_address`` that does not fit the table's pointer size, or a
    ``segment_start`` that is not a non-negative integer, is a
    :class:`ParseError`.
    """
    table = _Table(table_data, table_offset)
    if not table.relative:
        return None
    size, order = table.size, "little" if table.little else "big"
    mask = (1 << (8 * size)) - 1
    if isinstance(table_address, bool) or not isinstance(table_address, int) or not 0 <= table_address <= mask:
        raise ParseError(f"the table address does not fit the table's {size}-byte pointers")
    if isinstance(segment_start, bool) or not isinstance(segment_start, int) or segment_start < 0:
        raise ParseError("segment_start must be a non-negative integer")
    names = (table_address + table.word(3)) & mask
    first, last = table.entry_offset(0), table.entry_offset(table.count)
    needle = table_address.to_bytes(size, order) + names.to_bytes(size, order)
    reader = ByteReader(segment).with_byte_order(table.little)  # type: ignore[arg-type]
    end = min(reader.size, limit)
    position = 0
    hits = 0
    matches = 0
    while position < end and hits < MAX_MODULEDATA_HITS:
        if cancelled is not None and cancelled():
            raise Cancelled("moduledata search cancelled")
        chunk = reader.read(position, min(SCAN_CHUNK + len(needle) - 1, end - position))
        at = chunk.find(needle)
        while 0 <= at < SCAN_CHUNK and hits < MAX_MODULEDATA_HITS:
            if matches >= MAX_NEEDLE_MATCHES:
                return None
            matches += 1
            start = position + at
            if (segment_start + start) % size == 0 and reader.contains(start, (_MD_TEXT + 1) * size):
                hits += 1
                text = reader.uint(start + _MD_TEXT * size, size)
                minpc = reader.uint(start + _MD_MINPC * size, size)
                maxpc = reader.uint(start + _MD_MAXPC * size, size)
                if text and minpc == (text + first) & mask and maxpc == (text + last) & mask:
                    return text
            at = chunk.find(needle, at + 1)
        position += SCAN_CHUNK
    return None


def find_functions(data: object, names: Sequence[str] = GO_ENTRY_NAMES, *, offsets: Sequence[int] = (),
                   scan: bool = True, text_start: Optional[int] = None,
                   is_code: Optional[Callable[[int], bool]] = None,
                   notes: Optional[List[str]] = None) -> Dict[str, int]:
    """Like :func:`lookup` over the first table that names ``names[0]``; ``{}`` when there is none.

    ``offsets`` are tried first (a ``.gopclntab`` section, a ``runtime.pclntab``
    symbol); with ``scan`` the data is searched for headers as well.  Never
    raises: a damaged table is skipped.  When parts of the data could not be
    scanned, a line saying so is appended to ``notes``.
    """
    if not isinstance(data, (bytes, bytearray, memoryview, PagedSource)):
        return {}
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)  # copied once here, not by every ByteReader of the candidate tables
    candidates = list(offsets)
    if scan:
        unreadable: List[int] = []
        try:
            candidates += [o for o in find_tables(data, unreadable=unreadable) if o not in candidates]
        except ParseError:
            pass
        if unreadable and notes is not None:
            notes.append(scan_gap(unreadable, len(data)))
    for offset in candidates[:MAX_TABLES * 2]:
        try:
            found = lookup(data, names, offset=offset, text_start=text_start, is_code=is_code)
        except ParseError:
            continue
        if names and names[0] in found:
            return found
    return {}
