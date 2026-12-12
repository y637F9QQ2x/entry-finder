"""Evidence that a binary was built with a particular language runtime.

Some recognizers match a shape that ordinary C code can have too: rustc's C
``main`` makes one call that passes a function pointer, and so does a C
``main`` that is ``return run(handler, &config)``.  Such recognizers
(:attr:`~.crt_patterns.Pattern.runtime`) only report what they found when the
binary shows that the runtime is there.  For Rust that is

* the panic locations of the standard library, which every Rust binary
  carries (``/rustc/<commit>/library/core/src/...``; ``src/libstd`` before Rust
  1.47), and which survive ``strip``, or
* the names of the runtime's own symbols (``rust_begin_unwind``,
  ``__rust_alloc``, ...) when symbols are present.

:func:`find_markers` scans bytes (or a :class:`~.reader.PagedSource`) in
bounded chunks; it raises only :class:`~.errors.ParseError` (and its
:class:`~.errors.Cancelled` when the caller's ``cancelled`` callback asks it
to stop).
"""

from __future__ import annotations

from typing import Callable, Optional, Tuple

from .errors import Cancelled, ParseError
from .reader import ByteReader

__all__ = ["MARKERS", "RUST", "RUST_MARKERS", "RUST_SYMBOLS", "find_markers"]

RUST = "rust"
#: Byte strings that only Rust's standard library puts into a binary (panic locations, both path styles).
RUST_MARKERS: Tuple[bytes, ...] = (
    b"/rustc/", b"\\rustc\\", b"library/core/src/", b"library\\core\\src\\", b"library/std/src/",
    b"library\\std\\src\\", b"library/alloc/src/", b"src/libcore/", b"src/libstd/",
)
#: Symbols of the Rust runtime (std, alloc, panic_unwind); their names are not mangled.
RUST_SYMBOLS: Tuple[str, ...] = (
    "rust_begin_unwind", "rust_panic", "rust_eh_personality", "__rust_alloc", "__rust_dealloc", "__rust_realloc",
    "__rust_alloc_zeroed", "__rust_start_panic", "__rust_probestack", "__rust_alloc_error_handler",
    "__rustc_debug_gdb_scripts_section__",
)
MARKERS: Tuple[Tuple[str, Tuple[bytes, ...]], ...] = ((RUST, RUST_MARKERS),)
MAX_SCAN = 512 * 1024 * 1024
SCAN_CHUNK = 1 << 20


def find_markers(data: object, markers: Tuple[bytes, ...] = RUST_MARKERS, *, limit: int = MAX_SCAN,
                 cancelled: Optional[Callable[[], bool]] = None) -> bool:
    """True if one of ``markers`` occurs in the first ``limit`` bytes of ``data``.

    ``data`` is bytes-like or a :class:`~.reader.PagedSource`; markers that
    straddle a chunk boundary are found.  Malformed arguments and unreadable
    pages raise :class:`ParseError`; ``cancelled`` is polled before each
    chunk, and :class:`~.errors.Cancelled` is raised when it returns true.
    """
    if not isinstance(markers, tuple) or not markers or not all(isinstance(m, bytes) and m for m in markers):
        raise ParseError("markers must be a non-empty tuple of non-empty byte strings")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ParseError("limit must be a non-negative integer")
    reader = ByteReader(data)  # type: ignore[arg-type]
    end = min(reader.size, limit)
    overlap = max(len(m) for m in markers) - 1
    position = 0
    while position < end:
        if cancelled is not None and cancelled():
            raise Cancelled("marker scan cancelled")
        length = min(SCAN_CHUNK + overlap, end - position)
        chunk = reader.read(position, length)
        if any(marker in chunk for marker in markers):
            return True
        position += SCAN_CHUNK
    return False

