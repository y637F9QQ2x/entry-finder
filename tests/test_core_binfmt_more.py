"""Header details added later: mode bits, LC_UNIXTHREAD, CLR headers, delay-load imports, lazy sources."""

import struct

import pytest

from entry_finder.core import binfmt
from entry_finder.core.errors import ParseError
from entry_finder.core.reader import ByteReader, PagedSource
from headers import build_elf, build_macho, build_pe

OPTIONAL = 0x80 + 4 + 20


def _directory(data: bytearray, index: int, rva: int, size: int = 0x48, bits: int = 64) -> None:
    struct.pack_into("<II", data, OPTIONAL + (112 if bits == 64 else 96) + 8 * index, rva, size)


def pe_with(*, clr=None, delay=None, bits=64):
    """build_pe plus a CLR header at RVA 0x2100 and/or delay-load descriptors at RVA 0x2140."""
    data = bytearray(build_pe(bits=bits, machine=0x8664 if bits == 64 else 0x14C))
    rdata = 0x600
    if clr is not None:
        flags, token = clr
        struct.pack_into("<IHHIIII", data, rdata + 0x100, 0x48, 2, 5, 0x2050, 0x100, flags, token)
        _directory(data, 14, 0x2100, bits=bits)
    if delay is not None:
        for index, (attributes, name_rva, name) in enumerate(delay):
            struct.pack_into("<8I", data, rdata + 0x140 + 32 * index, attributes, name_rva, 0, 0, 0, 0, 0, 0)
            if name is not None:
                offset = rdata + (name_rva & 0xFFF) - 0x000
                text = name.encode() + b"\x00"
                data[offset:offset + len(text)] = text
        _directory(data, 13, 0x2140, bits=bits)
    return bytes(data)


def test_thumb_and_micromips_entry_points_lose_the_mode_bit():
    arm = binfmt.parse_header(build_elf(bits=32, machine=40, entry=0x10401, e_type=2, interp=None))
    assert arm.entry == 0x10400 and arm.machine == "arm"
    mips = binfmt.parse_header(build_elf(bits=32, little=False, machine=8, entry=0x400301, e_type=2, interp=None))
    assert mips.entry == 0x400300
    x86 = binfmt.parse_header(build_elf(entry=0x1061))
    assert x86.entry == 0x1061  # only architectures with a mode bit
    armnt = binfmt.parse_header(build_pe(bits=32, machine=0x1C4, entry_rva=0x1401, image_base=0x400000))
    assert armnt.entry == 0x401400 and armnt.machine == "thumb2"
    assert binfmt.parse_header(build_pe(bits=32, machine=0x1C2)).machine == "thumb"


def test_macho_arm_lc_main_loses_the_thumb_bit():
    info = binfmt.parse_header(build_macho(bits=32, cputype=12, entryoff=0x3F51,
                                           segments=[("__TEXT", 0x4000, 0x4000, 0, 0x4000)]))
    assert info.main == 0x7F50 and info.machine == "arm"


def unixthread(flavor, state, *, little=True, header=None):
    body = (header or b"") + state
    count = len(body) // 4
    end = "<" if little else ">"
    return struct.pack(end + "IIII", 5, 16 + len(body), flavor, count) + body


@pytest.mark.parametrize("cputype, bits, flavor, offset, size, pc, expected", [
    (7, 32, 1, 40, 4, 0x1F40, 0x1F40),                          # x86_THREAD_STATE32: eip
    (0x01000007, 64, 4, 128, 8, 0x100000F00, 0x100000F00),     # x86_THREAD_STATE64: rip
    (12, 32, 1, 60, 4, 0x2001, 0x2000),                         # ARM_THREAD_STATE: pc (Thumb bit dropped)
    (0x0100000C, 64, 6, 256, 8, 0x100007F00, 0x100007F00),     # ARM_THREAD_STATE64: pc
    (18, 32, 1, 0, 4, 0x3C00, 0x3C00),                          # PPC_THREAD_STATE: srr0
])
def test_lc_unixthread_program_counter(cputype, bits, flavor, offset, size, pc, expected):
    state = bytearray(max(offset + size, 16) + 8)
    state[offset:offset + size] = pc.to_bytes(size, "little")
    segments = [("__TEXT", 0x1000, 0x4000, 0, 0x4000)] if bits == 32 else None
    kwargs = {"segments": segments} if segments else {}
    info = binfmt.parse_header(build_macho(bits=bits, cputype=cputype, entryoff=None,
                                           extra=unixthread(flavor, bytes(state)), **kwargs))
    assert info.entry == expected and info.main is None


def test_lc_unixthread_unified_flavor_and_odd_states():
    state = bytearray(168)
    state[128:136] = (0x100000E00).to_bytes(8, "little")
    unified = unixthread(7, bytes(state), header=struct.pack("<II", 4, 42))
    assert binfmt.parse_header(build_macho(entryoff=None, extra=unified)).entry == 0x100000E00
    unknown = binfmt.parse_header(build_macho(entryoff=None, extra=unixthread(99, bytes(16))))
    assert unknown.entry is None and any("no thread state" in n for n in unknown.notes)
    truncated = struct.pack("<IIII", 5, 24, 4, 1000) + bytes(8)
    info = binfmt.parse_header(build_macho(entryoff=None, extra=truncated))
    assert info.entry is None and any("truncated" in n for n in info.notes)
    zero = binfmt.parse_header(build_macho(entryoff=None, extra=unixthread(4, bytes(168))))
    assert zero.entry is None
    big = build_macho(bits=32, little=False, cputype=18, entryoff=None,
                      segments=[("__TEXT", 0x1000, 0x4000, 0, 0x4000)],
                      extra=unixthread(1, (0x1F00).to_bytes(4, "big") + bytes(12), little=False))
    assert binfmt.parse_header(big).entry == 0x1F00
    lc_main_wins = binfmt.parse_header(build_macho(extra=unixthread(4, bytes(168))))
    assert lc_main_wins.entry == lc_main_wins.main == 0x100003F50


def test_clr_header():
    managed = binfmt.parse_header(pe_with(clr=(1, 0x06000001)))
    assert managed.clr and managed.clr_entry == 0x06000001
    native_entry = binfmt.parse_header(pe_with(clr=(0x10, 0x1234)))
    assert native_entry.clr and native_entry.clr_entry is None
    library = binfmt.parse_header(pe_with(clr=(1, 0)))
    assert library.clr and library.clr_entry is None
    plain = binfmt.parse_header(build_pe())
    assert not plain.clr and plain.clr_entry is None
    data = bytearray(build_pe())
    _directory(data, 14, 0x9000)  # outside every section
    broken = binfmt.parse_header(bytes(data))
    assert broken.clr and any("CLR header unreadable" in n for n in broken.notes)
    few = bytearray(pe_with(clr=(1, 0x06000001)))
    struct.pack_into("<I", few, OPTIONAL + 108, 14)  # NumberOfRvaAndSizes stops before directory 14
    assert not binfmt.parse_header(bytes(few)).clr


def test_delay_load_imports_count_for_driver_detection():
    info = binfmt.parse_header(pe_with(delay=[(1, 0x2180, "NTOSKRNL.exe")]))
    assert info.libraries == ("kernel32.dll", "ntoskrnl.exe") and info.image_type == "driver"
    old_style = binfmt.parse_header(pe_with(delay=[(0, 0x402180, "user32.dll")], bits=32))
    assert old_style.libraries == ("kernel32.dll", "user32.dll")
    duplicate = binfmt.parse_header(pe_with(delay=[(1, 0x2180, "KERNEL32.dll")]))
    assert duplicate.libraries == ("kernel32.dll",)
    nameless = binfmt.parse_header(pe_with(delay=[(1, 0, None)]))
    assert nameless.libraries == ("kernel32.dll",)
    unreadable = binfmt.parse_header(pe_with(delay=[(1, 0x9000, None)]))
    assert any("delay-load import directory unreadable" in n for n in unreadable.notes)


def test_sniff_and_detect_accept_paged_sources():
    data = build_pe(imports=("a.dll", "b.dll"))
    reads = []

    def read(offset, length):
        reads.append((offset, length))
        return data[offset:offset + length]

    info = binfmt.sniff(PagedSource(read, len(data), page_size=0x100))
    assert info.libraries == ("a.dll", "b.dll")
    assert binfmt.detect_format(PagedSource(read, len(data))) == "pe"

    def failing(offset, length):
        raise OSError("closed")

    assert binfmt.detect_format(PagedSource(failing, 100)) == "unknown"
    assert binfmt.sniff(PagedSource(failing, 100)).format == "unknown"
    assert binfmt.sniff(bytearray(data)).format == "pe" and binfmt.sniff(memoryview(data)).format == "pe"


# --------------------------------------------------------------------------- PagedSource


def test_paged_source_reads_lazily_and_bounds_its_cache():
    data = bytes(range(256)) * 64  # 16 KiB
    reads = []

    def read(offset, length):
        reads.append(offset)
        return data[offset:offset + length]

    source = PagedSource(read, len(data), page_size=0x1000)
    assert len(source) == len(data)
    assert source[0x0FFE:0x1002] == data[0x0FFE:0x1002] and reads == [0, 0x1000]
    assert source[0x0FFE:0x1002] == data[0x0FFE:0x1002] and reads == [0, 0x1000]  # cached
    assert source[5:5] == b"" and source[-4:] == data[-4:]
    assert source.find(b"\xff", 0, len(data)) == 255 and source.find(b"\xff", 256, 300) == -1
    assert source.find(b"\x00", 0x1001, len(data)) == 0x1100
    reader = ByteReader(source)
    assert reader.u32(0x10) == int.from_bytes(data[0x10:0x14], "little")
    assert reader.cstring(0x101, 300) == data[0x101:0x200]
    with pytest.raises(ParseError):
        reader.read(len(data) - 2, 4)


def test_paged_source_cache_is_capped(monkeypatch):
    import entry_finder.core.reader as reader_module

    monkeypatch.setattr(reader_module, "MAX_CACHED_BYTES", 64)
    source = PagedSource(lambda offset, length: bytes(length), 1024, page_size=16)
    for start in range(0, 1024, 16):
        assert source[start:start + 16] == bytes(16)
    assert len(source._pages) <= 4


@pytest.mark.parametrize("kwargs", [{"read": None, "size": 1}, {"read": len, "size": -1}, {"read": len, "size": True},
                                    {"read": len, "size": 1, "page_size": 3}, {"read": len, "size": 1, "page_size": 8},
                                    {"read": len, "size": 1, "page_size": True}])
def test_paged_source_validation(kwargs):
    with pytest.raises(ParseError):
        PagedSource(**kwargs)


def test_paged_source_read_failures():
    short = PagedSource(lambda offset, length: b"\x00", 100)
    with pytest.raises(ParseError, match="could not read"):
        short[0:10]
    wrong_type = PagedSource(lambda offset, length: "text", 100)
    with pytest.raises(ParseError):
        wrong_type[0:1]
    with pytest.raises(ParseError, match="contiguous"):
        short[0:10:2]
    with pytest.raises(ParseError, match="contiguous"):
        short[3]


def test_lc_unixthread_arm64_unified_flavor_is_1_not_7():
    """ARM_UNIFIED_THREAD_STATE is ARM_THREAD_STATE (1); 7 is ARM_EXCEPTION_STATE64 (xnu thread_status.h)."""
    state = bytearray(272)
    state[256:264] = (0x100007F00).to_bytes(8, "little")
    for cputype in (0x0100000C, 0x0200000C):
        unified = unixthread(1, bytes(state), header=struct.pack("<II", 6, 68))
        info = binfmt.parse_header(build_macho(cputype=cputype, entryoff=None, extra=unified))
        assert info.entry == 0x100007F00 and not info.notes
    # an exception state (flavor 7: far, esr, exception) before the thread state is skipped, not misread
    exception = struct.pack("<IIQII", 7, 4, 0x6, 0x92000006, 0x1)
    plain = struct.pack("<II", 6, 68) + bytes(state)
    command = struct.pack("<II", 5, 8 + len(exception) + len(plain)) + exception + plain
    info = binfmt.parse_header(build_macho(cputype=0x0100000C, entryoff=None, extra=command))
    assert info.entry == 0x100007F00
    # 32-bit ARM flavor 1 stays the plain arm_thread_state (pc at 60)
    arm = bytearray(68)
    arm[60:64] = (0x2001).to_bytes(4, "little")
    info = binfmt.parse_header(build_macho(bits=32, cputype=12, entryoff=None, extra=unixthread(1, bytes(arm)),
                                           segments=[("__TEXT", 0x1000, 0x4000, 0, 0x4000)]))
    assert info.entry == 0x2000


def test_one_unreadable_import_name_keeps_the_other_libraries():
    from headers import PE_RDATA_RAW
    data = bytearray(build_pe(imports=("a.dll", "bad.dll", "ntoskrnl.exe")))
    struct.pack_into("<I", data, PE_RDATA_RAW + 20 + 12, 0x9000)  # descriptor 1: name outside every section
    info = binfmt.parse_header(bytes(data))
    assert info.libraries == ("a.dll", "ntoskrnl.exe") and info.image_type == "driver"
    assert [n for n in info.notes if "import directory" in n] == [
        "import directory unreadable in part: 1 library name(s) could not be read (first: descriptor 1: "
        "RVA 0x9000 is not inside any section)"]


def test_one_unreadable_delay_load_name_keeps_the_other_libraries():
    info = binfmt.parse_header(pe_with(delay=[(1, 0x9000, None), (1, 0x21A0, "NTOSKRNL.exe")]))
    assert info.libraries == ("kernel32.dll", "ntoskrnl.exe") and info.image_type == "driver"
    assert any(n.startswith("delay-load import directory unreadable in part: 1 library name(s)")
               for n in info.notes)


def test_delay_load_caps_are_noted(monkeypatch):
    monkeypatch.setattr(binfmt, "MAX_LIBRARIES", 2)
    info = binfmt.parse_header(pe_with(delay=[(1, 0x21A0, "a.dll"), (1, 0x21B0, "b.dll")]))
    assert info.libraries == ("kernel32.dll", "a.dll")
    assert "more than 2 delay-loaded libraries; the rest are ignored" in info.notes
    assert "at least 3 imported and delay-loaded libraries; only the first 2 are used" in info.notes
    monkeypatch.setattr(binfmt, "MAX_LIBRARIES", 256)
    monkeypatch.setattr(binfmt, "MAX_IMPORT_DESCRIPTORS", 1)
    info = binfmt.parse_header(pe_with(delay=[(1, 0x21A0, "a.dll"), (1, 0x21B0, "b.dll")]))
    assert info.libraries == ("kernel32.dll", "a.dll")
    assert "more than 1 delay-load import descriptors; the rest are ignored" in info.notes


def test_notes_are_deduplicated_and_overflow_is_counted():
    notes = binfmt._Notes()
    for index in range(binfmt.MAX_NOTES + 4):
        notes.add(f"note {index}")
        notes.add(f"note {index}")
    result = notes.tuple()
    assert len(result) == binfmt.MAX_NOTES
    assert result[:-1] == tuple(f"note {index}" for index in range(binfmt.MAX_NOTES - 1))
    assert result[-1] == "5 further note(s) omitted"
    full = binfmt._Notes()
    for index in range(binfmt.MAX_NOTES):
        full.add(f"note {index}")
    assert full.tuple() == tuple(f"note {index}" for index in range(binfmt.MAX_NOTES))
    names = ("caf\xe9.dll", "na\xefve.dll", "kernel32.dll")
    info = binfmt.parse_header(build_pe(imports=names))
    assert info.libraries == ("kernel32.dll",)
    assert info.notes.count("an imported library name is not ASCII") == 1
