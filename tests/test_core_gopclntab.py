"""Go pclntab lookup: every header version, byte order and pointer size; damaged tables; scanning."""

import random

import pytest

from entry_finder.core import gopclntab
from entry_finder.core.errors import ParseError
from entry_finder.core.reader import PagedSource
from headers import build_moduledata, build_pclntab

FUNCTIONS = [("runtime.rt0_go", 0x401000), ("runtime.main", 0x436000), ("main.init", 0x4A1000),
             ("main.main", 0x4A1B20), ("main.mainly", 0x4A1C00)]


@pytest.mark.parametrize("version", ["1.2", "1.16", "1.18", "1.20"])
@pytest.mark.parametrize("ptrsize, little", [(8, True), (4, True), (8, False), (4, False)])
def test_lookup_every_layout(version, ptrsize, little):
    table = build_pclntab(FUNCTIONS, version=version, ptrsize=ptrsize, little=little)
    found = gopclntab.lookup(table)
    assert found == {"runtime.main": 0x436000, "main.main": 0x4A1B20}
    assert gopclntab.lookup(table, ("main.mainly",)) == {"main.mainly": 0x4A1C00}
    assert gopclntab.lookup(table, ("nothing",)) == {}
    assert gopclntab.lookup(table, ()) == {} and gopclntab.lookup(table, ("", 5)) == {}


def test_text_start_override_and_unrelocated_headers():
    table = build_pclntab(FUNCTIONS, header_text=0)  # Windows: textStart is 0 in the file
    with pytest.raises(ParseError, match="textStart"):
        gopclntab.lookup(table)
    assert gopclntab.lookup(table, text_start=0x401000)["main.main"] == 0x4A1B20
    relocated = build_pclntab(FUNCTIONS, header_text=0x401000)
    # a relocated header wins over the text section: in cgo binaries .text starts with crt1.o, before runtime.text
    assert gopclntab.lookup(relocated, text_start=0x400F00)["main.main"] == 0x4A1B20
    # ... unless the caller's check rejects it (not code), or an explicit base (moduledata.text) is given
    assert gopclntab.lookup(relocated, text_start=0x400F00, is_code=lambda a: False)["main.main"] == 0x4A1A20
    assert gopclntab.lookup(relocated, is_code=lambda a: a == 0x401000)["main.main"] == 0x4A1B20
    with pytest.raises(ParseError, match="textStart"):
        gopclntab.lookup(relocated, is_code=lambda a: 1 // 0)  # a failing check rejects the header
    assert gopclntab.lookup(relocated, base=0x10401000)["main.main"] == 0x104A1B20
    assert gopclntab.header_text_start(relocated) == 0x401000 and gopclntab.header_text_start(table) == 0
    old = build_pclntab(FUNCTIONS, version="1.16")
    assert gopclntab.lookup(old, text_start=0x10401000)["main.main"] == 0x4A1B20  # absolute entries
    assert gopclntab.lookup(old, base=0x10401000)["main.main"] == 0x4A1B20
    assert gopclntab.header_text_start(old) is None
    small = build_pclntab([("main.main", 0xFFFFFFC0)], ptrsize=4, text_start=0xFFFFFF00)
    assert gopclntab.lookup(small, ("main.main",), base=0xFFFFFF80)["main.main"] == 0x40  # wraps at 32 bits


def test_headers_are_validated():
    good = build_pclntab(FUNCTIONS)
    assert gopclntab.find_tables(good) == (0,)
    for offset, value in ((4, 1), (5, 1), (6, 3), (7, 2)):
        bad = bytearray(good)
        bad[offset] = value
        assert gopclntab.find_tables(bytes(bad)) == ()
        with pytest.raises(ParseError):
            gopclntab.lookup(bytes(bad))
    with pytest.raises(ParseError, match="no pclntab header"):
        gopclntab.lookup(b"\x00" * 64)
    with pytest.raises(ParseError):
        gopclntab.lookup(good[:6])


def test_damaged_tables_raise_parse_errors():
    table = bytearray(build_pclntab(FUNCTIONS))
    table[8:16] = (5_000_000).to_bytes(8, "little")  # absurd function count
    with pytest.raises(ParseError, match="claims"):
        gopclntab.lookup(bytes(table))
    truncated = build_pclntab(FUNCTIONS)[:-12]
    with pytest.raises(ParseError):
        gopclntab.lookup(truncated, ("absent",))
    far = bytearray(build_pclntab(FUNCTIONS, version="1.2"))
    far[16 + 8:16 + 16] = (0x7FFFFFFF).to_bytes(8, "little")  # funcoff of record 0 outside the data
    with pytest.raises(ParseError, match="outside"):
        gopclntab.lookup(bytes(far))


def test_names_outside_the_data_are_skipped():
    table = bytearray(build_pclntab([("main.main", 0x4A1B20)], version="1.2"))
    record = 8 + 8 + 3 * 8
    table[record + 8:record + 12] = (0x7FFFFFF0).to_bytes(4, "little")  # name offset beyond the end
    assert gopclntab.lookup(bytes(table)) == {}


def test_find_tables_scans_aligned_headers_in_both_byte_orders():
    little = build_pclntab(FUNCTIONS)
    big = build_pclntab(FUNCTIONS, little=False, version="1.18")
    data = bytes(0x103) + b"\xfb\xff\xff\xff" + bytes(0x2F9) + little + bytes(12) + big
    found = gopclntab.find_tables(data)
    assert found == (0x400, 0x400 + len(little) + 12)
    assert gopclntab.find_tables(data, limit=1) == (0x400,)
    assert gopclntab.find_tables(data, start=0x401) == (0x400 + len(little) + 12,)


def test_find_tables_across_chunk_boundaries(monkeypatch):
    monkeypatch.setattr(gopclntab, "SCAN_CHUNK", 64)
    table = build_pclntab(FUNCTIONS)
    data = bytes(60) + table
    assert gopclntab.find_tables(data) == (60,)


def test_find_functions():
    table = build_pclntab(FUNCTIONS)
    assert gopclntab.find_functions(bytes(16) + table)["main.main"] == 0x4A1B20
    assert gopclntab.find_functions(table, offsets=(0,), scan=False)["runtime.main"] == 0x436000
    assert gopclntab.find_functions(bytearray(table))["main.main"] == 0x4A1B20
    assert gopclntab.find_functions(memoryview(table))["main.main"] == 0x4A1B20
    assert gopclntab.find_functions(b"no go here") == {}
    assert gopclntab.find_functions("text") == {}
    assert gopclntab.find_functions(table, offsets=(3,), scan=False) == {}  # not a header
    no_main = build_pclntab([("runtime.main", 0x436000)])
    assert gopclntab.find_functions(no_main) == {}
    unrelocated = build_pclntab(FUNCTIONS, header_text=0)
    assert gopclntab.find_functions(unrelocated) == {}
    assert gopclntab.find_functions(unrelocated, text_start=0x401000)["main.main"] == 0x4A1B20


def test_find_functions_through_a_paged_source():
    table = bytes(0x3000) + build_pclntab(FUNCTIONS)
    reads = []

    def read(offset, length):
        reads.append(offset)
        return table[offset:offset + length]

    source = PagedSource(read, len(table), page_size=0x1000)
    assert gopclntab.find_functions(source)["main.main"] == 0x4A1B20

    def broken(offset, length):
        raise OSError("gone")

    assert gopclntab.find_functions(PagedSource(broken, 0x10000)) == {}


def test_fuzzed_tables_never_crash():
    rng = random.Random(42)
    seeds = [build_pclntab(FUNCTIONS, version=v, ptrsize=p) for v in ("1.2", "1.16", "1.20") for p in (4, 8)]
    for iteration in range(1500):
        data = bytearray(seeds[iteration % len(seeds)])
        for _ in range(rng.randint(1, 6)):
            at = rng.randrange(len(data))
            data[at] = rng.randrange(256)
        if rng.random() < 0.3:
            del data[rng.randrange(len(data)):]
        try:
            found = gopclntab.lookup(bytes(data), text_start=rng.choice([None, 0x401000]))
        except ParseError:
            continue
        assert all(isinstance(v, int) for v in found.values())
        assert isinstance(gopclntab.find_functions(bytes(data)), dict)


@pytest.mark.parametrize("ptrsize, little", [(8, True), (4, True), (8, False), (4, False)])
def test_moduledata_text_is_the_runtimes_own_text_base(ptrsize, little):
    # cgo, externally linked: crt1.o and crti.o come first in .text, runtime.text (0x401000) follows them
    table = build_pclntab(FUNCTIONS, ptrsize=ptrsize, little=little, header_text=0)
    address = 0x4C0000
    moduledata = build_moduledata(address, table, 0x401000, ptrsize=ptrsize, little=little)
    segment = bytes(0x40) + moduledata + bytes(0x40)
    assert gopclntab.moduledata_text(segment, 0x500000, table, address) == 0x401000
    base = gopclntab.moduledata_text(segment, 0x500000, table, address)
    assert gopclntab.lookup(table, base=base, text_start=0x400E40)["main.main"] == 0x4A1B20
    # another copy of the two pointers that is not moduledata (minpc/maxpc do not fit) is skipped
    fake = build_moduledata(address, table, 0x401000, ptrsize=ptrsize, little=little, minpc=0x1234)
    assert gopclntab.moduledata_text(fake + moduledata, 0x500000, table, address) == 0x401000
    assert gopclntab.moduledata_text(fake, 0x500000, table, address) is None
    assert gopclntab.moduledata_text(bytes(1) + moduledata, 0x500000, table, address) is None  # misaligned
    assert gopclntab.moduledata_text(segment, 0x500000, table, address + 8) is None  # another table
    assert gopclntab.moduledata_text(moduledata[:22 * ptrsize], 0x500000, table, address) is None  # no text word
    zero = build_moduledata(address, table, 0, ptrsize=ptrsize, little=little)
    assert gopclntab.moduledata_text(zero, 0x500000, table, address) is None


def test_moduledata_text_edge_cases(monkeypatch):
    old = build_pclntab(FUNCTIONS, version="1.16")
    assert gopclntab.moduledata_text(bytes(256), 0, old, 0x4C0000) is None  # absolute entries need no base
    with pytest.raises(ParseError):
        gopclntab.moduledata_text(bytes(256), 0, b"\x00" * 64, 0x4C0000)
    table = build_pclntab(FUNCTIONS, header_text=0)
    moduledata = build_moduledata(0x4C0000, table, 0x401000)
    monkeypatch.setattr(gopclntab, "SCAN_CHUNK", 64)  # the match straddles a chunk boundary
    data = bytes(48) + moduledata
    assert gopclntab.moduledata_text(data, 0x500000, table, 0x4C0000) == 0x401000
    assert gopclntab.moduledata_text(data, 0x500000, table, 0x4C0000, limit=40) is None
    monkeypatch.setattr(gopclntab, "MAX_MODULEDATA_HITS", 1)
    fake = build_moduledata(0x4C0000, table, 0x401000, maxpc=1)
    assert gopclntab.moduledata_text(fake + moduledata, 0x500000, table, 0x4C0000) is None  # hits are capped
