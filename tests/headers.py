"""Writers for minimal PE, ELF and Mach-O headers (test-only), laid out per the format specifications.

Field offsets follow the Microsoft PE/COFF specification, the System V gABI
and ``<mach-o/loader.h>``; the parser under test is checked against these
independent writers (read/write round trip) and against fixed byte strings.
"""

from __future__ import annotations

import struct
from typing import Iterable, Optional, Sequence, Tuple

# --------------------------------------------------------------------------- PE

PE_TEXT_RVA = 0x1000
PE_RDATA_RVA = 0x2000
PE_TEXT_RAW = 0x400
PE_RDATA_RAW = 0x600
PE_SECTION_RAW_SIZE = 0x200


def build_pe(*, bits: int = 64, machine: int = 0x8664, subsystem: int = 3, dll: bool = False,
             entry_rva: int = 0x1400, image_base: Optional[int] = None, imports: Sequence[str] = ("KERNEL32.dll",),
             e_lfanew: int = 0x80, layout: str = "file", number_of_rva: int = 16) -> bytes:
    """A PE image with .text and .rdata sections; .rdata holds the import descriptors and DLL names."""
    if image_base is None:
        image_base = 0x140000000 if bits == 64 else 0x400000
    optional_size = 0xF0 if bits == 64 else 0xE0
    characteristics = 0x0022 | (0x2000 if dll else 0)
    header = bytearray(e_lfanew)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, e_lfanew)
    header += b"PE\x00\x00"
    header += struct.pack("<HHIIIHH", machine, 2, 0x5F000000, 0, 0, optional_size, characteristics)
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B if bits == 64 else 0x10B)
    struct.pack_into("<I", optional, 16, entry_rva)
    if bits == 64:
        struct.pack_into("<Q", optional, 24, image_base)
    else:
        struct.pack_into("<I", optional, 28, image_base)
    struct.pack_into("<II", optional, 32, 0x1000, 0x200)
    struct.pack_into("<I", optional, 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", optional, 60, 0x400)   # SizeOfHeaders
    struct.pack_into("<HH", optional, 68, subsystem, 0x8160)
    rva_count_at, directories = (108, 112) if bits == 64 else (92, 96)
    struct.pack_into("<I", optional, rva_count_at, number_of_rva)
    rdata = bytearray(PE_SECTION_RAW_SIZE)
    if imports:
        names_at = 20 * (len(imports) + 1)
        for index, name in enumerate(imports):
            struct.pack_into("<IIIII", rdata, 20 * index, 0, 0, 0, PE_RDATA_RVA + names_at, 0)
            encoded = name.encode("latin-1") + b"\x00"
            rdata[names_at:names_at + len(encoded)] = encoded
            names_at += len(encoded)
        if number_of_rva > 1:
            struct.pack_into("<II", optional, directories + 8, PE_RDATA_RVA, 20 * (len(imports) + 1))
    header += optional
    header += _pe_section(b".text", PE_TEXT_RVA, PE_TEXT_RAW, 0x60000020)
    header += _pe_section(b".rdata", PE_RDATA_RVA, PE_RDATA_RAW, 0x40000040)
    text = b"\xCC" * PE_SECTION_RAW_SIZE
    if layout == "file":
        image = bytearray(header.ljust(PE_TEXT_RAW, b"\x00"))
        image += text
        image += rdata
    else:  # the image as mapped: section contents at their RVAs
        image = bytearray(header.ljust(PE_TEXT_RVA, b"\x00"))
        image += text.ljust(PE_RDATA_RVA - PE_TEXT_RVA, b"\x00")
        image += rdata
    return bytes(image)


def _pe_section(name: bytes, rva: int, raw: int, flags: int) -> bytes:
    return struct.pack("<8sIIIIIIHHI", name, PE_SECTION_RAW_SIZE, rva, PE_SECTION_RAW_SIZE, raw, 0, 0, 0, 0, flags)


# --------------------------------------------------------------------------- ELF

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_PHDR = 1, 2, 3, 6


def build_elf(*, bits: int = 64, little: bool = True, e_type: int = 3, machine: int = 62, entry: int = 0x1060,
              interp: Optional[bytes] = b"/lib64/ld-linux-x86-64.so.2", loads: Sequence[int] = (0, 0x1000),
              dynamic: bool = True, phentsize: Optional[int] = None) -> bytes:
    """An ELF header and program header table (PT_PHDR, [PT_INTERP], PT_LOAD..., [PT_DYNAMIC])."""
    end = "<" if little else ">"
    header_size = 64 if bits == 64 else 52
    entry_size = 56 if bits == 64 else 32
    programs = [(PT_PHDR, 0, 0)]
    if interp is not None:
        programs.append((PT_INTERP, 0, 0))
    programs += [(PT_LOAD, 0, vaddr) for vaddr in loads]
    if dynamic:
        programs.append((PT_DYNAMIC, 0, 0x3DF8))
    phoff = header_size
    interp_offset = phoff + entry_size * len(programs)
    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if little else 2, 1, 0]) + bytes(8)
    if bits == 64:
        head = ident + struct.pack(end + "HHIQQQIHHHHHH", e_type, machine, 1, entry, phoff, 0, 0, header_size,
                                   phentsize if phentsize is not None else entry_size, len(programs), 64, 0, 0)
    else:
        head = ident + struct.pack(end + "HHIIIIIHHHHHH", e_type, machine, 1, entry, phoff, 0, 0, header_size,
                                   phentsize if phentsize is not None else entry_size, len(programs), 40, 0, 0)
    table = b""
    for kind, _offset, vaddr in programs:
        offset, size = 0, 0
        if kind == PT_INTERP:
            offset, size, vaddr = interp_offset, len(interp or b"") + 1, interp_offset
        if bits == 64:
            table += struct.pack(end + "IIQQQQQQ", kind, 4, offset, vaddr, vaddr, size, size, 8)
        else:
            table += struct.pack(end + "IIIIIIII", kind, offset, vaddr, vaddr, size, size, 4, 4)
    data = head + table
    if interp is not None:
        data += interp + b"\x00"
    return data


# --------------------------------------------------------------------------- Mach-O

LC_SEGMENT, LC_SEGMENT_64, LC_MAIN, LC_UNIXTHREAD = 0x1, 0x19, 0x80000028, 0x5
DEFAULT_SEGMENTS: Tuple[Tuple[str, int, int, int, int], ...] = (
    ("__PAGEZERO", 0, 0x100000000, 0, 0),
    ("__TEXT", 0x100000000, 0x4000, 0, 0x4000),
    ("__LINKEDIT", 0x100004000, 0x4000, 0x4000, 0x200),
)


def macho_segment(name: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int, *, bits: int = 64,
                  little: bool = True) -> bytes:
    end = "<" if little else ">"
    if bits == 64:
        return struct.pack(end + "II16sQQQQiiII", LC_SEGMENT_64, 72, name.encode(), vmaddr, vmsize, fileoff,
                           filesize, 5, 5, 0, 0)
    return struct.pack(end + "II16sIIIIiiII", LC_SEGMENT, 56, name.encode(), vmaddr, vmsize, fileoff, filesize,
                       5, 5, 0, 0)


def macho_main(entryoff: int, *, little: bool = True) -> bytes:
    return struct.pack(("<" if little else ">") + "IIQQ", LC_MAIN, 24, entryoff, 0)


def build_macho(*, bits: int = 64, little: bool = True, cputype: int = 0x01000007, filetype: int = 2,
                segments: Iterable[Tuple[str, int, int, int, int]] = DEFAULT_SEGMENTS,
                entryoff: Optional[int] = 0x3F50, extra: bytes = b"", ncmds: Optional[int] = None,
                sizeofcmds: Optional[int] = None) -> bytes:
    end = "<" if little else ">"
    commands = [macho_segment(*segment, bits=bits, little=little) for segment in segments]
    if entryoff is not None:
        commands.append(macho_main(entryoff, little=little))
    body = b"".join(commands) + extra
    count = len(commands) + (1 if extra else 0) if ncmds is None else ncmds
    size = len(body) if sizeofcmds is None else sizeofcmds
    magic = 0xFEEDFACF if bits == 64 else 0xFEEDFACE
    head = struct.pack(end + "IiiIIII", magic, cputype, 3, filetype, count, size, 0x00200085)
    if bits == 64:
        head += b"\x00" * 4
    return head + body


# --------------------------------------------------------------------------- Go pclntab

GO_MAGICS = {"1.2": 0xFFFFFFFB, "1.16": 0xFFFFFFFA, "1.18": 0xFFFFFFF0, "1.20": 0xFFFFFFF1}


def build_moduledata(table_address: int, table: bytes, text: int, *, ptrsize: int = 8, little: bool = True,
                     minpc: Optional[int] = None, maxpc: Optional[int] = None) -> bytes:
    """The start of runtime.moduledata (Go 1.18+) for the pclntab ``table`` placed at ``table_address``."""
    end = "<" if little else ">"
    word = "Q" if ptrsize == 8 else "I"
    names = struct.unpack_from(end + word, table, 8 + 3 * ptrsize)[0]
    functab = struct.unpack_from(end + word, table, 8 + 7 * ptrsize)[0]
    count = struct.unpack_from(end + word, table, 8)[0]
    first = struct.unpack_from(end + "I", table, functab)[0]
    last = struct.unpack_from(end + "I", table, functab + 8 * count)[0]
    words = [table_address, table_address + names, 1, 1] + [0] * 16  # pcHeader, funcnametab ..., findfunctab
    words += [text + first if minpc is None else minpc, text + last if maxpc is None else maxpc, text, text + last]
    return b"".join(struct.pack(end + word, w & ((1 << (8 * ptrsize)) - 1)) for w in words)


def build_pclntab(functions: Sequence[Tuple[str, int]], *, version: str = "1.20", ptrsize: int = 8,
                  little: bool = True, text_start: int = 0x401000, header_text: Optional[int] = None,
                  quantum: int = 1) -> bytes:
    """A pclntab as written by the Go linker of ``version`` (src/debug/gosym/pclntab.go)."""
    end = "<" if little else ">"
    word = "Q" if ptrsize == 8 else "I"
    names = b""
    name_offsets = []
    for name, _entry in functions:
        name_offsets.append(len(names))
        names += name.encode() + b"\x00"
    count = len(functions)
    head = struct.pack(end + "I", GO_MAGICS[version]) + bytes([0, 0, quantum, ptrsize])
    if version == "1.2":
        table = 8 + ptrsize
        records = table + (2 * count + 1) * ptrsize
        record_size = ptrsize + 4
        names_at = records + record_size * count
        body = struct.pack(end + word, count)
        for index, (_name, entry) in enumerate(functions):
            body += struct.pack(end + word + word, entry, records + record_size * index)
        body += struct.pack(end + word, 0)
        for index, (_name, entry) in enumerate(functions):
            body += struct.pack(end + word + "I", entry, names_at + name_offsets[index])
        return head + body + names
    words = 7 if version == "1.16" else 8
    names_at = 8 + words * ptrsize
    field = ptrsize if version == "1.16" else 4
    table = names_at + len(names)
    records = (2 * count + 1) * field
    record_size = field + 4
    values = [count, 0]
    if version != "1.16":
        values.append(text_start if header_text is None else header_text)
    values += [names_at, table, table, table, table]
    body = b"".join(struct.pack(end + word, v) for v in values)
    fmt = end + (word if field == ptrsize else "I")
    functab = b""
    for index, (_name, entry) in enumerate(functions):
        pc = entry if version == "1.16" else entry - text_start
        functab += struct.pack(fmt, pc) + struct.pack(fmt, records + record_size * index)
    end_pc = max((entry for _name, entry in functions), default=text_start) + 0x40  # the end-of-text sentinel
    functab += struct.pack(fmt, end_pc if version == "1.16" else end_pc - text_start)
    func_records = b""
    for index, (_name, entry) in enumerate(functions):
        pc = entry if version == "1.16" else entry - text_start
        func_records += struct.pack(fmt, pc) + struct.pack(end + "I", name_offsets[index])
    return head + body + names + functab + func_records
