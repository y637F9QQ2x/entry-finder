"""ByteReader: every out-of-bounds or malformed access is a ParseError."""

import pytest

from entry_finder.core.errors import ParseError
from entry_finder.core.reader import ByteReader


def test_integers_in_both_byte_orders():
    reader = ByteReader(bytes(range(16)))
    assert reader.size == 16 and reader.little
    assert reader.u8(0) == 0 and reader.u8(15) == 15
    assert reader.u16(1) == 0x0201
    assert reader.u32(4) == 0x07060504
    assert reader.u64(8) == 0x0F0E0D0C0B0A0908
    assert reader.u16(1, little=False) == 0x0102
    assert reader.u32(4, little=False) == 0x04050607
    big = reader.with_byte_order(False)
    assert not big.little and big.u32(0) == 0x00010203 and big.u32(0, little=True) == 0x03020100
    assert reader.uint(0, 8) == reader.u64(0)


@pytest.mark.parametrize("offset, length", [(-1, 1), (16, 1), (15, 2), (0, 17), (8, -1), (2 ** 64, 1)])
def test_out_of_bounds_reads(offset, length):
    reader = ByteReader(bytes(16))
    assert not reader.contains(offset, length)
    with pytest.raises(ParseError):
        reader.read(offset, length)


def test_integer_reads_past_the_end():
    reader = ByteReader(b"\x01\x02\x03")
    with pytest.raises(ParseError, match="outside"):
        reader.u32(0)
    with pytest.raises(ParseError):
        reader.u16(2)
    with pytest.raises(ParseError):
        reader.u64(0)
    assert reader.read(0, 0) == b"" and reader.read(3, 0) == b""


@pytest.mark.parametrize("offset", [None, 1.0, "1", True])
def test_non_integer_offsets(offset):
    reader = ByteReader(bytes(8))
    assert not reader.contains(offset, 1)
    with pytest.raises(ParseError, match="non-integer"):
        reader.read(offset, 1)


@pytest.mark.parametrize("size", [0, 3, 16, True, None])
def test_unsupported_integer_sizes(size):
    with pytest.raises(ParseError, match="unsupported integer size"):
        ByteReader(bytes(16)).uint(0, size)


def test_cstring():
    reader = ByteReader(b"abc\x00def\x00ghi")
    assert reader.cstring(0, 16) == b"abc"
    assert reader.cstring(4, 3) == b"def"
    assert reader.cstring(3, 0) == b""
    with pytest.raises(ParseError, match="NUL terminator"):
        reader.cstring(4, 2)  # longer than the limit
    with pytest.raises(ParseError, match="NUL terminator"):
        reader.cstring(8, 100)  # unterminated at the end of the buffer
    with pytest.raises(ParseError):
        reader.cstring(11, 4)  # offset at the end
    with pytest.raises(ParseError):
        reader.cstring(0, -1)
    with pytest.raises(ParseError):
        reader.cstring(0, None)


def test_fixed_string():
    reader = ByteReader(b"__TEXT\x00\x00\x00\x00junk\x00\x00\x00\x00ABCDEFGH")
    assert reader.fixed_string(0, 16) == b"__TEXT"
    assert reader.fixed_string(18, 8) == b"ABCDEFGH"
    assert reader.fixed_string(6, 4) == b""
    with pytest.raises(ParseError):
        reader.fixed_string(20, 8)


def test_accepts_bytes_like_and_copies():
    source = bytearray(b"\x01\x02\x03\x04")
    reader = ByteReader(source)
    source[0] = 0xFF
    assert reader.u8(0) == 1
    assert ByteReader(memoryview(b"\x05\x06")).u16(0) == 0x0605
    for bad in ("text", 42, None, [1, 2]):
        with pytest.raises(ParseError, match="bytes-like"):
            ByteReader(bad)
