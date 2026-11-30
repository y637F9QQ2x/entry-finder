"""Bounds-checked random-access reads used by every byte-level parser of the core."""

from __future__ import annotations

from typing import Callable, Dict, Optional, Union

from .errors import ParseError

__all__ = ["ByteReader", "PagedSource"]

_INT_SIZES = (1, 2, 4, 8)
PAGE_SIZE = 0x1000
MAX_CACHED_BYTES = 16 * 1024 * 1024


class PagedSource:
    """A large byte source read lazily in pages through ``read(offset, length) -> bytes``.

    Only the pages a parser touches are fetched, and at most
    :data:`MAX_CACHED_BYTES` are kept, so a header parser can follow offsets
    anywhere in a big file without copying it.  A page that cannot be read
    completely (``read`` raised or returned too few bytes) makes every access
    to it a :class:`ParseError`.
    """

    __slots__ = ("_read", "_size", "_pages", "_page_size", "_max_pages")

    def __init__(self, read: Callable[[int, int], bytes], size: int, *, page_size: int = PAGE_SIZE) -> None:
        if not callable(read):
            raise ParseError("PagedSource needs a read(offset, length) callable")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ParseError("PagedSource needs a non-negative size")
        if (not isinstance(page_size, int) or isinstance(page_size, bool) or not 16 <= page_size <= MAX_CACHED_BYTES
                or page_size & (page_size - 1)):
            raise ParseError("PagedSource needs a page size that is a power of two of at least 16 bytes")
        self._read = read
        self._size = size
        self._pages: Dict[int, bytes] = {}
        self._page_size = page_size
        self._max_pages = MAX_CACHED_BYTES // page_size

    def __len__(self) -> int:
        return self._size

    def _page(self, number: int) -> bytes:
        page = self._pages.get(number)
        if page is None:
            start = number * self._page_size
            length = min(self._page_size, self._size - start)
            try:
                data = self._read(start, length)
            except Exception as exc:  # the source is caller code (a view read)
                raise ParseError(f"could not read {length} byte(s) at offset {start:#x}: {exc}") from None
            if not isinstance(data, (bytes, bytearray)) or len(data) < length:
                raise ParseError(f"could not read {length} byte(s) at offset {start:#x}")
            if len(self._pages) >= self._max_pages:
                self._pages.clear()
            page = bytes(data[:length])
            self._pages[number] = page
        return page

    def __getitem__(self, item: slice) -> bytes:
        if not isinstance(item, slice) or item.step not in (None, 1):
            raise ParseError("PagedSource only supports contiguous slices")
        start, stop, _step = item.indices(self._size)
        if stop <= start:
            return b""
        parts = []
        size = self._page_size
        for number in range(start // size, (stop - 1) // size + 1):
            base = number * size
            page = self._page(number)
            parts.append(page[max(start - base, 0):min(stop - base, len(page))])
        return b"".join(parts)

    def find(self, sub: bytes, start: int, stop: int) -> int:
        """Index of ``sub`` (one byte) in ``[start, stop)``, or -1."""
        start = max(start, 0)
        stop = min(stop, self._size)
        position = start
        while position < stop:
            chunk_end = min(stop, (position // self._page_size + 1) * self._page_size)
            found = self[position:chunk_end].find(sub)
            if found >= 0:
                return position + found
            position = chunk_end
        return -1


BytesLike = Union[bytes, bytearray, memoryview, PagedSource]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class ByteReader:
    """Random-access reads over an immutable copy of a byte buffer.

    Every out-of-bounds or malformed access raises :class:`ParseError`, so no
    ``IndexError``, ``struct.error`` or negative-index slicing surprise can
    escape a parser built on it.  Integers are unsigned and use the reader's
    byte order unless a call overrides it.
    """

    __slots__ = ("_data", "_little")

    _data: Union[bytes, PagedSource]

    def __init__(self, data: BytesLike, *, little: bool = True) -> None:
        if isinstance(data, (bytes, PagedSource)):
            self._data = data
        elif isinstance(data, (bytearray, memoryview)):
            self._data = bytes(data)
        else:
            raise ParseError(f"expected a bytes-like buffer, got {type(data).__name__}")
        self._little = bool(little)

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def little(self) -> bool:
        return self._little

    def with_byte_order(self, little: bool) -> "ByteReader":
        """A reader over the same bytes with another default byte order (no copy)."""
        reader = ByteReader.__new__(ByteReader)
        reader._data = self._data
        reader._little = bool(little)
        return reader

    def contains(self, offset: int, length: int) -> bool:
        """True if ``length`` bytes at ``offset`` lie inside the buffer."""
        return (_is_int(offset) and _is_int(length) and offset >= 0 and length >= 0
                and offset + length <= len(self._data))

    def check(self, offset: int, length: int) -> None:
        if not self.contains(offset, length):
            if not _is_int(offset) or not _is_int(length):
                raise ParseError("read with a non-integer offset or length")
            raise ParseError(f"read of {length} byte(s) at offset {offset:#x} is outside "
                             f"the {len(self._data):#x}-byte buffer")

    def read(self, offset: int, length: int) -> bytes:
        self.check(offset, length)
        return self._data[offset:offset + length]

    def uint(self, offset: int, size: int, *, little: Optional[bool] = None) -> int:
        if size not in _INT_SIZES or isinstance(size, bool):
            raise ParseError(f"unsupported integer size {size!r}")
        self.check(offset, size)
        order = self._little if little is None else bool(little)
        return int.from_bytes(self._data[offset:offset + size], "little" if order else "big")

    def u8(self, offset: int) -> int:
        return self.uint(offset, 1)

    def u16(self, offset: int, *, little: Optional[bool] = None) -> int:
        return self.uint(offset, 2, little=little)

    def u32(self, offset: int, *, little: Optional[bool] = None) -> int:
        return self.uint(offset, 4, little=little)

    def u64(self, offset: int, *, little: Optional[bool] = None) -> int:
        return self.uint(offset, 8, little=little)

    def cstring(self, offset: int, max_length: int) -> bytes:
        """The NUL-terminated string at ``offset`` (without the NUL).

        At most ``max_length`` bytes may precede the terminator; a longer or
        unterminated string is a :class:`ParseError`.
        """
        if not _is_int(max_length) or max_length < 0:
            raise ParseError("invalid string length limit")
        self.check(offset, 1)
        stop = min(len(self._data), offset + max_length + 1)
        end = self._data.find(b"\x00", offset, stop)
        if end < 0:
            raise ParseError(f"no NUL terminator within {max_length} bytes at offset {offset:#x}")
        return self._data[offset:end]

    def fixed_string(self, offset: int, length: int) -> bytes:
        """A NUL-padded fixed-size field (for example a Mach-O segment name), cut at the first NUL."""
        raw = self.read(offset, length)
        end = raw.find(b"\x00")
        return raw if end < 0 else raw[:end]
