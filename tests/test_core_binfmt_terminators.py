"""PE import tables end at a nameless descriptor; mixed-mode .NET images keep their native entry point."""

import struct

import pytest

from entry_finder.core import binfmt
from entry_finder.core.errors import ModelError
from entry_finder.core.models import BinaryInfo
from entry_finder.core.reader import ByteReader
from entry_finder.core.report import describe_info, markdown_report, plaintext_report
from headers import PE_RDATA_RAW, build_pe
from test_core_binfmt_more import pe_with

IMPORT_NOTE = "import descriptor 0 has no DLL name, which ends the table; the descriptors after it are ignored"
DELAY_NOTE = ("delay-load import descriptor 0 has no DLL name, which ends the table; "
              "the descriptors after it are ignored")


def _nameless_first_import(*imports):
    data = bytearray(build_pe(imports=imports))
    struct.pack_into("<II", data, PE_RDATA_RAW + 12, 0, 0x2100)  # descriptor 0: no Name, but a FirstThunk
    return bytes(data)


def test_import_walk_stops_at_a_nameless_descriptor():
    info = binfmt.parse_header(_nameless_first_import("KERNEL32.dll", "NTOSKRNL.exe"))
    assert info.libraries == () and info.image_type == "exe"  # the loader never loads ntoskrnl.exe here
    assert IMPORT_NOTE in info.notes
    plain = binfmt.parse_header(build_pe(imports=("KERNEL32.dll", "NTOSKRNL.exe")))
    assert plain.image_type == "driver" and not any("ends the table" in n for n in plain.notes)


def test_a_single_nameless_descriptor_needs_no_note():
    info = binfmt.parse_header(_nameless_first_import("KERNEL32.dll"))
    assert info.libraries == () and not any("ends the table" in n for n in info.notes)


def test_a_nameless_descriptor_at_the_end_of_the_data_needs_no_note():
    data = bytearray(build_pe(imports=("KERNEL32.dll",)))
    struct.pack_into("<II", data, PE_RDATA_RAW + 12, 0, 0x2100)
    info = binfmt.parse_header(bytes(data[:PE_RDATA_RAW + 20]))
    assert not any("ends the table" in n for n in info.notes)


def test_delay_load_walk_stops_at_a_nameless_descriptor():
    info = binfmt.parse_header(pe_with(delay=[(1, 0, None), (1, 0x21A0, "NTOSKRNL.exe")]))
    assert info.libraries == ("kernel32.dll",) and info.image_type == "exe"
    assert DELAY_NOTE in info.notes
    # Visual C++ 6 descriptors hold virtual addresses: the image base itself is a zero name RVA
    old_style = binfmt.parse_header(pe_with(delay=[(0, 0x400000, None), (0, 0x4021A0, "NTOSKRNL.exe")], bits=32))
    assert old_style.libraries == ("kernel32.dll",) and DELAY_NOTE in old_style.notes
    assert not any("unreadable" in n for n in old_style.notes)  # a zero name is the end, not a broken name


def test_mixed_mode_clr_image_keeps_its_native_entry_point():
    info = binfmt.parse_header(pe_with(clr=(0x10, 0x1234)))
    assert info.clr and info.clr_entry is None and info.clr_native_entry == 0x140000000 + 0x1234
    assert info.shifted(0x1000).clr_native_entry == 0x140000000 + 0x2234
    assert binfmt.parse_header(pe_with(clr=(0x10, 0))).clr_native_entry is None
    assert binfmt.parse_header(pe_with(clr=(1, 0x06000001))).clr_native_entry is None
    assert binfmt.parse_header(build_pe()).clr_native_entry is None


def test_clr_native_entry_outside_every_section_is_noted_and_dropped():
    info = binfmt.parse_header(pe_with(clr=(0x10, 0x9000)))
    assert info.clr and info.clr_entry is None and info.clr_native_entry is None
    assert "CLR native entry RVA 0x9000 is not inside any section" in info.notes
    inside = binfmt.parse_header(pe_with(clr=(0x10, 0x1234)))  # .text as mapped: 0x1000 to 0x2000
    assert inside.clr_native_entry == 0x140001234 and not any("CLR native" in n for n in inside.notes)
    sections = [(0x1000, 0x200, 0x400, 0x200)]
    assert binfmt._in_mapped_section(0x1FFF, sections, 0x1000) and not binfmt._in_mapped_section(0x2000, sections, 0x1000)
    assert not binfmt._in_mapped_section(0x1234, sections, 0x1001)  # not a power of two: the sizes as written
    assert not binfmt._in_mapped_section(0x1234, sections, 0)


def test_clr_native_entry_is_kept_when_the_section_table_was_not_read_in_full():
    reader = ByteReader(pe_with(clr=(0x10, 0x1010)))  # native code in .text; the CLR header is in .rdata
    rdata_only = [(0x2000, 0x200, 0x600, 0x200)]  # only the section holding the CLR header was read
    notes = binfmt._Notes()
    assert binfmt._pe_clr(reader, "file", 0x2100, rdata_only, notes, 0x1000, sections_complete=False) == (
        True, None, 0x1010)
    assert not any("CLR native" in n for n in notes.tuple())
    complete = binfmt._Notes()  # a table read in full still drops an RVA outside every section
    assert binfmt._pe_clr(reader, "file", 0x2100, rdata_only, complete, 0x1000) == (True, None, None)
    assert "CLR native entry RVA 0x1010 is not inside any section" in complete.tuple()
    capped = bytearray(pe_with(clr=(0x10, 0x9000)))
    struct.pack_into("<H", capped, 0x80 + 4 + 2, binfmt.MAX_PE_SECTIONS + 1)  # NumberOfSections past the cap
    info = binfmt.parse_header(bytes(capped))
    assert info.clr_native_entry == 0x140009000
    assert not any("CLR native" in n for n in info.notes)
    assert any("only the first" in n or "truncated" in n for n in info.notes)


def test_clr_native_entry_is_validated():
    assert BinaryInfo(format="pe", clr=True, clr_native_entry=0x401000).clr_native_entry == 0x401000
    for bad in (-1, "0x10", True, 1 << 64):
        with pytest.raises(ModelError):
            BinaryInfo(format="pe", clr=True, clr_native_entry=bad)


def test_reports_name_the_native_entry_of_a_mixed_mode_image():
    info = BinaryInfo(format="pe", image_type="dll", clr=True, clr_native_entry=0x10001234)
    assert describe_info(info) == "PE dll (.NET, mixed-mode)"
    text = markdown_report([], info=info)
    assert "mixed-mode .NET assembly" in text and "`0x10001234`" in text and "managed method, as" in text
    assert "only the" not in text  # not the _CorExeMain/_CorDllMain stub text of a managed image
    plain = plaintext_report([], info=info)
    assert "(mixed-mode: native entry point at 0x10001234)." in plain
    assert "real entry point is a managed method" not in plain
    managed = BinaryInfo(format="pe", image_type="exe", clr=True, clr_entry=0x06000001)
    assert "real entry point is a managed method" in plaintext_report([], info=managed)
    assert describe_info(managed) == "PE exe (.NET)"
