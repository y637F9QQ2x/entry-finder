"""Header sniffing: known-answer bytes, writer/parser round trips and every damaged-header path."""

import struct

import pytest

from entry_finder.core.binfmt import LAYOUT_FILE, LAYOUT_IMAGE, detect_format, parse_header, sniff
from entry_finder.core.errors import ParseError
from entry_finder.core.models import BinaryInfo
from headers import (DEFAULT_SEGMENTS, PE_RDATA_RAW, build_elf, build_macho, build_pe, macho_main, macho_segment)

# --------------------------------------------------------------------------- known-answer vectors

def test_elf_known_header_fields():
    # The 64-byte ELF header of an x86-64 position-independent executable (gcc, glibc), field by
    # field per the System V gABI: ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ET_DYN, EM_X86_64 (62),
    # e_entry 0x1060, e_phoff 64, e_shoff 0x3698, e_ehsize 64, e_phentsize 56, e_phnum 0 (patched
    # from 13 so that the header can stand alone), e_shentsize 64, e_shnum 31, e_shstrndx 30.
    header = bytes.fromhex("7f454c46020101000000000000000000" "03003e00010000006010000000000000"
                           "40000000000000009836000000000000" "000000004000380000004000" "1f001e00")
    assert len(header) == 64
    info = parse_header(header)
    assert (info.format, info.bits, info.machine, info.endian) == ("elf", 64, "x86_64", "little")
    # without the program headers there is no PT_INTERP, so ET_DYN with an entry stays undecided
    assert info.entry == 0x1060 and info.image_type == "unknown" and info.interpreter == ""
    # with e_phnum 13 but no program header table behind the header: noted, not fatal
    truncated = header[:0x38] + struct.pack("<H", 13) + header[0x3A:]
    info = parse_header(truncated)
    assert info.entry == 0x1060 and any("truncated" in n for n in info.notes)


def test_pe_known_header_fields():
    # DOS header (e_lfanew = 0x40) + "PE\0\0" + COFF (AMD64, 0 sections, optional header 0xF0 bytes,
    # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL) + PE32+ optional header with AddressOfEntryPoint
    # 0x1234, ImageBase 0x180000000, Subsystem 2 (WINDOWS_GUI), NumberOfRvaAndSizes 16.
    optional = bytearray(0xF0)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 16, 0x1234)
    struct.pack_into("<Q", optional, 24, 0x180000000)
    struct.pack_into("<H", optional, 68, 2)
    struct.pack_into("<I", optional, 108, 16)
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    data = bytes(dos) + b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0xF0, 0x2022) + bytes(optional)
    info = parse_header(data)
    assert (info.format, info.bits, info.machine, info.subsystem, info.image_type) == ("pe", 64, "x86_64", "gui",
                                                                                      "dll")
    assert info.image_base == 0x180000000 and info.entry == 0x180001234 and info.libraries == ()


def test_macho_known_header_fields():
    # mach_header_64: MH_MAGIC_64, CPU_TYPE_ARM64, MH_EXECUTE, then __PAGEZERO, __TEXT and LC_MAIN
    # (entryoff 0x3F50) as written by ld64 for a small program.
    data = build_macho(cputype=0x0100000C)
    assert data[:4] == bytes.fromhex("cffaedfe")
    info = parse_header(data)
    assert (info.format, info.bits, info.machine, info.image_type) == ("macho", 64, "aarch64", "exe")
    assert info.image_base == 0x100000000 and info.main == info.entry == 0x100003F50


# --------------------------------------------------------------------------- PE round trips


@pytest.mark.parametrize("bits, machine, name", [(64, 0x8664, "x86_64"), (32, 0x14C, "x86"), (64, 0xAA64, "aarch64"),
                                                 (32, 0x1C4, "thumb2"), (64, 0x1234, "pe-0x1234")])
def test_pe_machines_and_word_sizes(bits, machine, name):
    info = parse_header(build_pe(bits=bits, machine=machine))
    assert (info.bits, info.machine) == (bits, name)
    base = 0x140000000 if bits == 64 else 0x400000
    assert info.image_base == base and info.entry == base + 0x1400


@pytest.mark.parametrize("subsystem, name", [(1, "native"), (2, "gui"), (3, "console"), (10, "efi-application"),
                                             (99, "subsystem-99")])
def test_pe_subsystems(subsystem, name):
    assert parse_header(build_pe(subsystem=subsystem, imports=("ntdll.dll",))).subsystem == name


@pytest.mark.parametrize("kwargs, image_type", [
    ({}, "exe"),
    ({"dll": True}, "dll"),
    ({"subsystem": 1, "imports": ("ntoskrnl.exe", "HAL.dll")}, "driver"),
    ({"subsystem": 1, "imports": ("WDFLDR.SYS",)}, "driver"),
    ({"subsystem": 1, "imports": ()}, "driver"),
    ({"subsystem": 1, "imports": ("ntdll.dll",)}, "exe"),  # native user-mode program (smss.exe-like)
    ({"subsystem": 1, "dll": True, "imports": ("ntoskrnl.exe",)}, "driver"),  # kernel export driver
    ({"subsystem": 1, "dll": True, "imports": ()}, "dll"),
])
def test_pe_image_types(kwargs, image_type):
    assert parse_header(build_pe(**kwargs)).image_type == image_type


def test_pe_import_names_file_and_image_layouts():
    names = ("KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "VCRUNTIME140.dll", "kernel32.dll")
    expected = ("kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "vcruntime140.dll")
    assert parse_header(build_pe(imports=names)).libraries == expected
    image = build_pe(imports=names, layout="image")
    assert parse_header(image, layout=LAYOUT_IMAGE).libraries == expected
    # the file layout read as an image misses the names but keeps the header
    info = parse_header(build_pe(imports=names), layout=LAYOUT_IMAGE)
    assert info.format == "pe" and info.libraries == ()


def test_pe_damaged_import_directory_is_a_note():
    data = bytearray(build_pe(imports=("KERNEL32.dll",)))
    struct.pack_into("<I", data, PE_RDATA_RAW + 12, 0x9000)  # name RVA outside every section
    info = parse_header(bytes(data))
    assert info.libraries == () and any("import directory" in n for n in info.notes)
    data = bytearray(build_pe(imports=("KERNEL32.dll",)))
    data[PE_RDATA_RAW + 40:PE_RDATA_RAW + 52] = b"\xffKERNEL32.dl"  # not ASCII
    info = parse_header(bytes(data))
    assert info.libraries == () and any("ASCII" in n for n in info.notes)
    data = bytearray(build_pe(imports=("KERNEL32.dll",)))
    struct.pack_into("<I", data, PE_RDATA_RAW + 12, 0)  # descriptor without a name is skipped
    assert parse_header(bytes(data)).libraries == ()


def test_pe_rva_in_uninitialized_section_data():
    data = bytearray(build_pe())
    section = 0x80 + 4 + 20 + 0xF0 + 40  # the .rdata section header
    struct.pack_into("<I", data, section + 8, 0x2000)   # VirtualSize grows ...
    struct.pack_into("<I", data, section + 16, 0x10)    # ... while SizeOfRawData shrinks
    info = parse_header(bytes(data))
    assert info.libraries == () and any("uninitialized" in n for n in info.notes)


def test_pe_without_import_directory_and_without_data_directories():
    assert parse_header(build_pe(imports=())).libraries == ()
    assert parse_header(build_pe(number_of_rva=1)).libraries == ()


def test_pe_many_sections_and_descriptors_are_capped():
    data = bytearray(build_pe())
    struct.pack_into("<H", data, 0x80 + 4 + 2, 300)
    info = parse_header(bytes(data))
    assert any("300 sections" in n for n in info.notes) and any("section table" in n for n in info.notes)


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d.__setitem__(slice(0x3C, 0x40), struct.pack("<I", 0x20000000)), "implausibly large"),
    (lambda d: d.__setitem__(slice(0x3C, 0x40), struct.pack("<I", 0x10)), "PE signature"),
    (lambda d: d.__setitem__(slice(0x80, 0x84), b"NE\x00\x00"), "PE signature"),
    (lambda d: d.__setitem__(slice(0x98, 0x9A), b"\x07\x01"), "optional header magic"),
])
def test_pe_broken_mandatory_headers(mutate, message):
    data = bytearray(build_pe())
    mutate(data)
    with pytest.raises(ParseError, match=message):
        parse_header(bytes(data))


# --------------------------------------------------------------------------- ELF round trips


@pytest.mark.parametrize("bits, little, machine, name", [(64, True, 62, "x86_64"), (32, True, 3, "x86"),
                                                         (32, False, 8, "mips"), (64, False, 21, "ppc64"),
                                                         (64, True, 183, "aarch64"), (64, True, 999, "elf-999")])
def test_elf_classes_and_byte_orders(bits, little, machine, name):
    info = parse_header(build_elf(bits=bits, little=little, machine=machine, loads=(0x400000, 0x401000)))
    assert (info.bits, info.endian, info.machine) == (bits, "little" if little else "big", name)
    assert info.interpreter == "/lib64/ld-linux-x86-64.so.2" and info.image_base == 0x400000


@pytest.mark.parametrize("kwargs, image_type", [
    ({"e_type": 2}, "exe"),
    ({"e_type": 3}, "exe"),                               # PIE: ET_DYN with PT_INTERP
    ({"e_type": 3, "interp": None, "entry": 0}, "shared"),
    ({"e_type": 3, "interp": None, "entry": 0x1040}, "unknown"),  # static-pie or a library with an entry
    ({"e_type": 1}, "unknown"),
    ({"e_type": 4}, "unknown"),
])
def test_elf_image_types(kwargs, image_type):
    info = parse_header(build_elf(**kwargs))
    assert info.image_type == image_type
    if kwargs.get("interp", "x") is None and kwargs.get("entry"):
        assert any("static-pie" in n for n in info.notes)


def test_elf_layouts_and_interpreter():
    data = build_elf(interp=b"/system/bin/linker64", loads=(0,))
    assert parse_header(data).interpreter == "/system/bin/linker64"
    assert parse_header(data, layout=LAYOUT_IMAGE).interpreter == "/system/bin/linker64"
    shifted = build_elf(interp=b"/lib/ld-musl-x86_64.so.1", loads=(0x1000,))
    info = parse_header(shifted, layout=LAYOUT_IMAGE)  # vaddr below the image base: unreadable
    assert info.interpreter == "?" and any("PT_INTERP" in n for n in info.notes)


def test_elf_damaged_program_headers_are_notes():
    info = parse_header(build_elf(phentsize=16))
    assert any("16 bytes" in n for n in info.notes) and info.interpreter == ""
    data = bytearray(build_elf())
    struct.pack_into("<H", data, 56, 5000)  # e_phnum
    info = parse_header(bytes(data))
    assert any("5000 program headers" in n for n in info.notes)
    data = bytearray(build_elf())
    struct.pack_into("<Q", data, 64 + 56 + 32, 0x7FFFFFFF)  # PT_INTERP p_filesz huge, string unterminated
    data = bytes(data)[:-1]
    info = parse_header(data)
    assert info.interpreter == "?" and any("PT_INTERP" in n for n in info.notes)
    empty = bytearray(build_elf())
    struct.pack_into("<Q", empty, 64 + 56 + 32, 0)  # PT_INTERP with p_filesz 0
    assert parse_header(bytes(empty)).interpreter == "?"


@pytest.mark.parametrize("offset, value, message", [(4, 3, "ELF class"), (5, 0, "data encoding")])
def test_elf_broken_identification(offset, value, message):
    data = bytearray(build_elf())
    data[offset] = value
    with pytest.raises(ParseError, match=message):
        parse_header(bytes(data))


# --------------------------------------------------------------------------- Mach-O round trips


@pytest.mark.parametrize("bits, little, cputype, name", [(64, True, 0x01000007, "x86_64"), (32, True, 7, "x86"),
                                                         (32, False, 18, "ppc"), (64, False, 0x01000012, "ppc64"),
                                                         (64, True, 0x0200000C, "arm64_32"),
                                                         (64, True, 0x77, "macho-0x77")])
def test_macho_variants(bits, little, cputype, name):
    segments = [("__PAGEZERO", 0, 0x1000, 0, 0), ("__TEXT", 0x1000, 0x4000, 0, 0x4000)]
    info = parse_header(build_macho(bits=bits, little=little, cputype=cputype, segments=segments, entryoff=0x1F00))
    assert (info.bits, info.endian, info.machine) == (bits, "little" if little else "big", name)
    assert info.main == 0x2F00 and info.image_base == 0x1000


@pytest.mark.parametrize("filetype, image_type", [(2, "exe"), (6, "shared"), (8, "shared"), (0xB, "driver"),
                                                  (1, "unknown")])
def test_macho_file_types(filetype, image_type):
    assert parse_header(build_macho(filetype=filetype, entryoff=None)).image_type == image_type


def test_macho_main_resolution():
    segments = (("__PAGEZERO", 0, 0x100000000, 0, 0), ("__TEXT", 0x100000000, 0x4000, 0, 0x4000),
                ("__DATA", 0x100008000, 0x4000, 0x8000, 0x4000))
    assert parse_header(build_macho(segments=segments, entryoff=0x8010)).main == 0x100008010
    # outside every segment but __TEXT exists: __TEXT.vmaddr + entryoff
    assert parse_header(build_macho(segments=segments, entryoff=0x20000)).main == 0x100020000
    # no __TEXT and outside the segments: noted, no main
    info = parse_header(build_macho(segments=[("__DATA", 0x2000, 0x1000, 0x1000, 0x100)], entryoff=0x9000))
    assert info.main is None and any("outside every segment" in n for n in info.notes)
    assert info.image_base == 0x2000
    assert parse_header(build_macho(segments=[], entryoff=None)).image_base == 0


def test_macho_damaged_load_commands_are_notes():
    info = parse_header(build_macho(sizeofcmds=0x10000))
    assert any("truncated" in n for n in info.notes) and info.main == 0x100003F50
    info = parse_header(build_macho(ncmds=10))
    assert any("end after" in n for n in info.notes)
    bad_size = struct.pack("<II", 0x19, 4)
    info = parse_header(build_macho(segments=[], entryoff=None, extra=bad_size))
    assert any("invalid size" in n for n in info.notes)
    thread = struct.pack("<II", 0x5, 16) + bytes(8)
    info = parse_header(build_macho(extra=thread))
    assert any("LC_UNIXTHREAD" in n for n in info.notes)


def test_macho_rejects_absurd_command_counts():
    with pytest.raises(ParseError, match="implausibly many"):
        parse_header(build_macho(ncmds=5000))


def test_macho_header_truncated():
    with pytest.raises(ParseError):
        parse_header(build_macho()[:20])


# --------------------------------------------------------------------------- dispatch, strictness, sniff


def test_detect_format():
    assert detect_format(b"MZ\x90\x00") == "pe"
    assert detect_format(b"\x7fELF\x02") == "elf"
    for magic in ("cefaedfe", "cffaedfe", "feedface", "feedfacf"):
        assert detect_format(bytes.fromhex(magic)) == "macho"
    assert detect_format(b"\xca\xfe\xba\xbe") == "unknown"
    assert detect_format(b"") == "unknown" and detect_format(b"M") == "unknown"
    assert detect_format("MZ") == "unknown"


def test_fat_binaries_and_java_classes():
    fat = struct.pack(">II", 0xCAFEBABE, 2) + bytes(40)
    with pytest.raises(ParseError, match="universal"):
        parse_header(fat)
    java = struct.pack(">IHH", 0xCAFEBABE, 0, 52) + bytes(8)
    with pytest.raises(ParseError, match="not a PE, ELF or Mach-O"):
        parse_header(java)


def test_parse_header_rejects_unknown_input():
    for data in (b"", b"hello world", bytes(64)):
        with pytest.raises(ParseError):
            parse_header(data)
    with pytest.raises(ParseError, match="layout"):
        parse_header(build_pe(), layout="disk")
    with pytest.raises(ParseError):
        parse_header("MZ")


@pytest.mark.parametrize("builder", [build_pe, build_elf, build_macho])
def test_every_truncation_is_handled(builder):
    data = builder()
    for length in range(len(data) + 1):
        prefix = data[:length]
        try:
            info = parse_header(prefix)
        except ParseError:
            info = None
        assert info is None or isinstance(info, BinaryInfo)
        assert isinstance(sniff(prefix), BinaryInfo)


def test_sniff_never_raises():
    assert sniff(build_pe()).format == "pe"
    assert sniff(bytearray(build_elf())).format == "elf"
    assert sniff(memoryview(build_macho())).format == "macho"
    for bad in (None, "text", 5, b"", b"MZ"):
        info = sniff(bad)
        assert info.format == "unknown" and info.notes and info.notes[0].startswith("header not recognized")
    assert sniff(build_pe(), layout="bogus").format == "unknown"


def test_model_errors_become_parse_errors(monkeypatch):
    from entry_finder.core import binfmt
    from entry_finder.core.errors import ModelError

    def broken(*_args, **_kwargs):
        raise ModelError("field too long")

    monkeypatch.setattr(binfmt, "_parse_elf", broken)
    with pytest.raises(ParseError, match="field too long"):
        parse_header(build_elf())


def test_segment_and_main_writers_are_self_consistent():
    assert len(macho_segment("__TEXT", 0, 0, 0, 0)) == 72
    assert len(macho_segment("__TEXT", 0, 0, 0, 0, bits=32)) == 56
    assert len(macho_main(0)) == 24
    assert DEFAULT_SEGMENTS[1][0] == "__TEXT"
    assert LAYOUT_FILE == "file"
