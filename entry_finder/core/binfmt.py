"""Executable header sniffing (PE, ELF, Mach-O) for recognizer selection.

Only the fields the matcher needs are decoded: format, word size, machine,
byte order, image type (exe / dll / driver / shared), PE subsystem, imported
and delay-loaded DLL names and the CLR (.NET) header, ELF interpreter, the
header entry point (the ``LC_UNIXTHREAD`` program counter on old Mach-O
files) and the Mach-O ``LC_MAIN`` target (the address of ``main`` itself).
Entry addresses of ARM (and MIPS) code are reported without the Thumb /
microMIPS mode bit.

Field offsets follow the Microsoft PE/COFF specification, the System V gABI
(ELF) and ``<mach-o/loader.h>``.  :func:`parse_header` is strict and raises
:class:`ParseError`; :func:`sniff` never raises and degrades to an
"unknown" result.  A damaged optional part (import directory, program
headers, load commands) is skipped with a note instead of failing the
whole header.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import List, Mapping, Optional, Set, Tuple

from .errors import EntryFinderError, ParseError
from .models import MAX_ADDRESS, BinaryInfo
from .reader import ByteReader, PagedSource

__all__ = [
    "KERNEL_LIBRARIES",
    "LAYOUT_FILE",
    "LAYOUT_IMAGE",
    "detect_format",
    "parse_header",
    "sniff",
]

LAYOUT_FILE = "file"    # the bytes of the file on disk
LAYOUT_IMAGE = "image"  # the bytes as mapped at the image base (PE: offset == RVA)

MAX_PE_HEADER_OFFSET = 0x1000_0000
MAX_PE_SECTIONS = 256
MAX_IMPORT_DESCRIPTORS = 1024
MAX_THREAD_STATES = 16
MAX_LIBRARY_NAME = 512
MAX_LIBRARIES = 256
MAX_PROGRAM_HEADERS = 4096
MAX_INTERPRETER = 4096
MAX_LOAD_COMMANDS = 4096
MAX_NOTES = 16

PE_MACHINES: Mapping[int, str] = MappingProxyType({
    0x014C: "x86", 0x8664: "x86_64", 0x01C0: "arm", 0x01C2: "thumb", 0x01C4: "thumb2", 0xAA64: "aarch64",
    0xA641: "arm64ec",
    0x0200: "ia64", 0x5032: "riscv32", 0x5064: "riscv64", 0x6264: "loongarch64",
})
PE_SUBSYSTEMS: Mapping[int, str] = MappingProxyType({
    1: "native", 2: "gui", 3: "console", 5: "os2-console", 7: "posix-console", 8: "native-windows",
    9: "windows-ce-gui", 10: "efi-application", 11: "efi-boot-driver", 12: "efi-runtime-driver", 13: "efi-rom",
    14: "xbox", 16: "windows-boot-application",
})
ELF_MACHINES: Mapping[int, str] = MappingProxyType({
    2: "sparc", 3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390", 40: "arm", 43: "sparcv9", 62: "x86_64",
    183: "aarch64", 243: "riscv", 258: "loongarch",
})
MACHO_CPUS: Mapping[int, str] = MappingProxyType({
    7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "aarch64", 0x0200000C: "arm64_32", 18: "ppc",
    0x01000012: "ppc64",
})
#: Import libraries that only kernel-mode images (drivers) link against.
KERNEL_LIBRARIES = frozenset({"ntoskrnl.exe", "hal.dll", "wdfldr.sys", "ndis.sys", "fltmgr.sys", "ksecdd.sys",
                              "cng.sys", "wdmsec.sys", "storport.sys", "classpnp.sys", "netio.sys", "ks.sys",
                              "portcls.sys", "usbd.sys", "wmilib.sys", "tdi.sys", "videoprt.sys"})

_IMAGE_FILE_DLL = 0x2000
_PE_ARM_MACHINES = frozenset({0x01C0, 0x01C2, 0x01C4})
_ELF_MODE_BIT_MACHINES = frozenset({8, 40})  # EM_MIPS (microMIPS / MIPS16), EM_ARM (Thumb)
_DIRECTORY_DELAY_IMPORT = 13
_DIRECTORY_CLR = 14
_COMIMAGE_FLAGS_NATIVE_ENTRYPOINT = 0x10
_CPU_X86 = 7
_CPU_X86_64 = 0x01000007
_CPU_ARM = 12
_CPU_ARM64 = 0x0100000C
_CPU_ARM64_32 = 0x0200000C
_CPU_PPC = 18
_CPU_PPC64 = 0x01000012
#: (cputype, thread-state flavor) -> (offset of the program counter, its size); see <mach/*/thread_status.h>.
_THREAD_PC = MappingProxyType({
    (_CPU_X86, 1): (40, 4),          # x86_THREAD_STATE32: eip
    (_CPU_X86_64, 4): (128, 8),      # x86_THREAD_STATE64: rip
    (_CPU_ARM, 1): (60, 4),          # ARM_THREAD_STATE: pc
    (_CPU_ARM64, 6): (256, 8),       # ARM_THREAD_STATE64: pc
    (_CPU_ARM64_32, 6): (256, 8),
    (_CPU_PPC, 1): (0, 4),           # PPC_THREAD_STATE: srr0
    (_CPU_PPC64, 5): (0, 8),         # PPC_THREAD_STATE64: srr0
})
#: Flavors whose state starts with a {flavor, count} header: x86_THREAD_STATE (7) and, on arm64 and arm64_32,
#: ARM_UNIFIED_THREAD_STATE, which <mach/arm/thread_status.h> defines as ARM_THREAD_STATE (1); there 7 is
#: ARM_EXCEPTION_STATE64.  On 32-bit ARM flavor 1 is the plain arm_thread_state.
_UNIFIED_FLAVORS = frozenset({(_CPU_X86, 7), (_CPU_X86_64, 7), (_CPU_ARM64, 1), (_CPU_ARM64_32, 1)})
_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_LC_SEGMENT = 0x1
_LC_SEGMENT_64 = 0x19
_LC_UNIXTHREAD = 0x5
_LC_MAIN = 0x80000028
_MACHO_TYPES = MappingProxyType({2: "exe", 6: "shared", 8: "shared", 0xB: "driver"})
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3


class _Notes:
    """Bounded list of non-fatal problems found while parsing, without repeats.

    Past :data:`MAX_NOTES` the further notes are counted, and the last slot
    says how many were omitted.
    """

    def __init__(self) -> None:
        self.items: List[str] = []
        self.omitted: Set[str] = set()

    def add(self, text: str) -> None:
        text = text[:200]
        if text in self.items or text in self.omitted:
            return
        if len(self.items) < MAX_NOTES:
            self.items.append(text)
        else:
            self.omitted.add(text)

    def tuple(self) -> Tuple[str, ...]:
        if not self.omitted:
            return tuple(self.items)
        omitted = len(self.omitted) + len(self.items) - (MAX_NOTES - 1)
        return tuple(self.items[:MAX_NOTES - 1]) + (f"{omitted} further note(s) omitted",)


def detect_format(data: bytes) -> str:
    """``pe``, ``elf``, ``macho`` or ``unknown`` from the magic bytes alone."""
    if not isinstance(data, (bytes, bytearray, memoryview, PagedSource)):
        return "unknown"
    try:
        head = bytes(data[:4])
    except ParseError:
        return "unknown"
    if head[:2] == b"MZ":
        return "pe"
    if head == b"\x7fELF":
        return "elf"
    if len(head) == 4 and int.from_bytes(head, "little") in (_MH_MAGIC, _MH_CIGAM, _MH_MAGIC_64, _MH_CIGAM_64):
        return "macho"
    return "unknown"


def parse_header(data: object, *, layout: str = LAYOUT_FILE) -> BinaryInfo:
    """Decode the executable header of ``data`` (strict).

    ``layout`` tells how PE RVAs map onto ``data``: :data:`LAYOUT_FILE` (the
    file on disk, mapped through the section table) or :data:`LAYOUT_IMAGE`
    (the image as loaded, where an RVA is an offset).  ``data`` may also be
    a :class:`~.reader.PagedSource`, so that a large file is read only where
    the headers point.  Raises :class:`ParseError` for unknown formats and
    broken mandatory headers.
    """
    if layout not in (LAYOUT_FILE, LAYOUT_IMAGE):
        raise ParseError(f"unknown layout {layout!r}")
    reader = ByteReader(data)  # type: ignore[arg-type]
    if reader.size >= 8 and reader.u32(0, little=False) == _FAT_MAGIC and 0 < reader.u32(4, little=False) < 45:
        raise ParseError("universal (fat) Mach-O file: parse one architecture slice")
    kind = detect_format(reader.read(0, min(4, reader.size)))
    try:
        if kind == "pe":
            return _parse_pe(reader, layout)
        if kind == "elf":
            return _parse_elf(reader, layout)
        if kind == "macho":
            return _parse_macho(reader)
    except ParseError:
        raise
    except EntryFinderError as exc:  # a model constraint (for example an oversized field) violated
        raise ParseError(str(exc)) from None
    raise ParseError("not a PE, ELF or Mach-O header")


def sniff(data: object, *, layout: str = LAYOUT_FILE) -> BinaryInfo:
    """Like :func:`parse_header` but never raises: unknown or broken input yields ``BinaryInfo()``."""
    try:
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        if not isinstance(data, (bytes, PagedSource)):
            raise ParseError(f"expected bytes, got {type(data).__name__}")
        return parse_header(data, layout=layout)
    except ParseError as exc:
        return BinaryInfo(notes=(f"header not recognized: {exc}"[:200],))


# --------------------------------------------------------------------------- PE


def _pe_sections(reader: ByteReader, offset: int, count: int, notes: _Notes) -> List[Tuple[int, int, int, int]]:
    """(virtual address, virtual size, raw offset, raw size) of each readable section header."""
    sections = []
    if count > MAX_PE_SECTIONS:
        notes.add(f"{count} sections; only the first {MAX_PE_SECTIONS} are used")
        count = MAX_PE_SECTIONS
    for index in range(count):
        entry = offset + 40 * index
        if not reader.contains(entry, 40):
            notes.add(f"section table truncated after {index} entries")
            break
        sections.append((reader.u32(entry + 12), reader.u32(entry + 8), reader.u32(entry + 20),
                         reader.u32(entry + 16)))
    return sections


def _rva_to_offset(rva: int, sections: List[Tuple[int, int, int, int]], layout: str) -> int:
    if layout == LAYOUT_IMAGE:
        return rva
    for virtual_address, virtual_size, raw_offset, raw_size in sections:
        span = max(virtual_size, raw_size)
        if virtual_address <= rva < virtual_address + span:
            delta = rva - virtual_address
            if delta >= raw_size:
                raise ParseError(f"RVA {rva:#x} lies in the uninitialized part of a section")
            return raw_offset + delta
    lowest = min((s[0] for s in sections), default=None)
    if lowest is None or rva < lowest:
        return rva  # inside the headers, which are mapped at offset 0
    raise ParseError(f"RVA {rva:#x} is not inside any section")


def _note_ignored_descriptors(reader: ByteReader, following: int, size: int, index: int, what: str,
                              notes: _Notes) -> None:
    """Note that non-empty descriptors follow a nameless one, which ends the table, so they are not counted."""
    if reader.contains(following, size) and reader.read(following, size) != bytes(size):
        notes.add(f"{what} descriptor {index} has no DLL name, which ends the table; "
                  "the descriptors after it are ignored")


def _pe_imports(reader: ByteReader, layout: str, rva: int, sections: List[Tuple[int, int, int, int]],
                notes: _Notes) -> Tuple[str, ...]:
    names: List[str] = []
    skipped, first = 0, ""
    if rva == 0:
        return ()
    try:
        table = _rva_to_offset(rva, sections, layout)
        for index in range(MAX_IMPORT_DESCRIPTORS + 1):
            if index == MAX_IMPORT_DESCRIPTORS:
                notes.add(f"more than {MAX_IMPORT_DESCRIPTORS} import descriptors; the rest are ignored")
                break
            descriptor = table + 20 * index
            raw = reader.read(descriptor, 20)
            if raw == bytes(20):
                break
            name_rva = reader.u32(descriptor + 12)
            if name_rva == 0:  # the loader stops its walk here: later descriptors are never loaded
                _note_ignored_descriptors(reader, descriptor + 20, 20, index, "import", notes)
                break
            try:
                text = reader.cstring(_rva_to_offset(name_rva, sections, layout), MAX_LIBRARY_NAME)
            except ParseError as exc:
                skipped += 1
                first = first or f"descriptor {index}: {exc}"
                continue
            try:
                name = text.decode("ascii").strip().lower()
            except UnicodeDecodeError:
                notes.add("an imported library name is not ASCII")
                continue
            if name and name not in names:
                names.append(name)
                if len(names) >= MAX_LIBRARIES:
                    notes.add(f"more than {MAX_LIBRARIES} imported libraries; the rest are ignored")
                    break
    except ParseError as exc:
        notes.add(f"import directory unreadable: {exc}")
    if skipped:
        notes.add(f"import directory unreadable in part: {skipped} library name(s) could not be read "
                  f"(first: {first})")
    return tuple(names)


def _pe_delay_imports(reader: ByteReader, layout: str, rva: int, sections: List[Tuple[int, int, int, int]],
                      image_base: int, notes: _Notes) -> Tuple[str, ...]:
    """DLL names of the delay-load import descriptors (``ImgDelayDescr``, 32 bytes each)."""
    names: List[str] = []
    skipped, first = 0, ""
    if rva == 0:
        return ()
    try:
        table = _rva_to_offset(rva, sections, layout)
        for index in range(MAX_IMPORT_DESCRIPTORS + 1):
            if index == MAX_IMPORT_DESCRIPTORS:
                notes.add(f"more than {MAX_IMPORT_DESCRIPTORS} delay-load import descriptors; the rest are ignored")
                break
            descriptor = table + 32 * index
            if reader.read(descriptor, 32) == bytes(32):
                break
            attributes, name_rva = reader.u32(descriptor), reader.u32(descriptor + 4)
            if name_rva and not attributes & 1:  # Visual C++ 6 descriptors hold virtual addresses
                name_rva = (name_rva - image_base) & 0xFFFFFFFF
            if name_rva == 0:  # no DLL name: the conventional end of the table
                _note_ignored_descriptors(reader, descriptor + 32, 32, index, "delay-load import", notes)
                break
            try:
                text = reader.cstring(_rva_to_offset(name_rva, sections, layout), MAX_LIBRARY_NAME)
            except ParseError as exc:
                skipped += 1
                first = first or f"descriptor {index}: {exc}"
                continue
            name = text.decode("ascii", "replace").strip().lower()
            if name and name not in names:
                names.append(name)
                if len(names) >= MAX_LIBRARIES:
                    notes.add(f"more than {MAX_LIBRARIES} delay-loaded libraries; the rest are ignored")
                    break
    except ParseError as exc:
        notes.add(f"delay-load import directory unreadable: {exc}")
    if skipped:
        notes.add(f"delay-load import directory unreadable in part: {skipped} library name(s) could not be read "
                  f"(first: {first})")
    return tuple(names)


def _in_mapped_section(rva: int, sections: List[Tuple[int, int, int, int]], alignment: int) -> bool:
    """Does ``rva`` lie in a section as mapped (its size rounded up to ``SectionAlignment``)?"""
    if not alignment or alignment & (alignment - 1):
        alignment = 1  # not a power of two: use the sizes as written
    for virtual_address, virtual_size, _raw_offset, raw_size in sections:
        span = -(-max(virtual_size, raw_size) // alignment) * alignment
        if virtual_address <= rva < virtual_address + span:
            return True
    return False


def _pe_clr(reader: ByteReader, layout: str, rva: int, sections: List[Tuple[int, int, int, int]],
            notes: _Notes, section_alignment: int = 1,
            sections_complete: bool = True) -> Tuple[bool, Optional[int], Optional[int]]:
    """(is a .NET image, managed entry-point token, native entry-point RVA) from the CLR header.

    The header (``IMAGE_COR20_HEADER``) holds either a managed entry-point
    token or, with ``COMIMAGE_FLAGS_NATIVE_ENTRYPOINT`` (mixed-mode C++/CLI
    images), the RVA of native code; a native RVA outside every section is
    noted and dropped. When the section table was not read in full
    (truncated or capped), the RVA may lie in a section that was not read,
    so it is kept unchecked.
    """
    if rva == 0:
        return False, None, None
    try:
        header = _rva_to_offset(rva, sections, layout)
        flags, token = reader.u32(header + 16), reader.u32(header + 20)
    except ParseError as exc:
        notes.add(f"CLR header unreadable: {exc}")
        return True, None, None
    if flags & _COMIMAGE_FLAGS_NATIVE_ENTRYPOINT:
        if token and sections and sections_complete and not _in_mapped_section(token, sections, section_alignment):
            notes.add(f"CLR native entry RVA {token:#x} is not inside any section")
            return True, None, None
        return True, None, token or None
    if token == 0:
        return True, None, None
    return True, token, None


def _directory(reader: ByteReader, directories: int, count: int, optional: int, optional_size: int,
               index: int) -> int:
    """The RVA of data directory ``index``, or 0 when the header does not have it."""
    at = directories + 8 * index
    if count <= index or optional_size < (at - optional) + 8 or not reader.contains(at, 8):
        return 0
    return reader.u32(at)


def _parse_pe(reader: ByteReader, layout: str) -> BinaryInfo:
    notes = _Notes()
    pe_offset = reader.u32(0x3C)
    if pe_offset > MAX_PE_HEADER_OFFSET:
        raise ParseError(f"e_lfanew {pe_offset:#x} is implausibly large")
    if reader.read(pe_offset, 4) != b"PE\x00\x00":
        raise ParseError("missing PE signature")
    coff = pe_offset + 4
    machine = reader.u16(coff)
    section_count = reader.u16(coff + 2)
    optional_size = reader.u16(coff + 16)
    characteristics = reader.u16(coff + 18)
    optional = coff + 20
    magic = reader.u16(optional)
    if magic == 0x10B:
        bits, image_base, directories = 32, reader.u32(optional + 28), optional + 96
        rva_count = reader.u32(optional + 92)
    elif magic == 0x20B:
        bits, image_base, directories = 64, reader.u64(optional + 24), optional + 112
        rva_count = reader.u32(optional + 108)
    else:
        raise ParseError(f"unknown optional header magic {magic:#x}")
    entry_rva = reader.u32(optional + 16)
    subsystem_value = reader.u16(optional + 68)
    import_rva = _directory(reader, directories, rva_count, optional, optional_size, 1)
    sections = _pe_sections(reader, optional + optional_size, section_count, notes)
    libraries = _pe_imports(reader, layout, import_rva, sections, notes)
    delay_rva = _directory(reader, directories, rva_count, optional, optional_size, _DIRECTORY_DELAY_IMPORT)
    delayed = _pe_delay_imports(reader, layout, delay_rva, sections, image_base & 0xFFFFFFFF, notes)
    merged = libraries + tuple(name for name in delayed if name not in libraries)
    if len(merged) > MAX_LIBRARIES:
        notes.add(f"at least {len(merged)} imported and delay-loaded libraries; only the first {MAX_LIBRARIES} "
                  "are used")
    libraries = merged[:MAX_LIBRARIES]
    clr_rva = _directory(reader, directories, rva_count, optional, optional_size, _DIRECTORY_CLR)
    clr, clr_entry, clr_native_rva = _pe_clr(reader, layout, clr_rva, sections, notes, reader.u32(optional + 32),
                                             sections_complete=len(sections) == section_count)
    if machine in _PE_ARM_MACHINES:
        entry_rva &= ~1  # the Thumb bit
    subsystem = PE_SUBSYSTEMS.get(subsystem_value, f"subsystem-{subsystem_value}")
    if any(name in KERNEL_LIBRARIES for name in libraries):
        image_type = "driver"
    elif subsystem == "native" and not characteristics & _IMAGE_FILE_DLL and "ntdll.dll" not in libraries:
        image_type = "driver"
    elif characteristics & _IMAGE_FILE_DLL:
        image_type = "dll"
    else:
        image_type = "exe"
    return BinaryInfo(
        format="pe", bits=bits, machine=PE_MACHINES.get(machine, f"pe-{machine:#06x}"), endian="little",
        image_type=image_type, subsystem=subsystem, image_base=image_base & MAX_ADDRESS,
        entry=(image_base + entry_rva) & MAX_ADDRESS if entry_rva else None,
        libraries=libraries, notes=notes.tuple(), clr=clr, clr_entry=clr_entry,
        clr_native_entry=(image_base + clr_native_rva) & MAX_ADDRESS if clr_native_rva else None)


# --------------------------------------------------------------------------- ELF


def _parse_elf(reader: ByteReader, layout: str) -> BinaryInfo:
    notes = _Notes()
    elf_class, data_encoding = reader.u8(4), reader.u8(5)
    if elf_class not in (1, 2):
        raise ParseError(f"invalid ELF class {elf_class}")
    if data_encoding not in (1, 2):
        raise ParseError(f"invalid ELF data encoding {data_encoding}")
    little = data_encoding == 1
    reader = reader.with_byte_order(little)
    bits = 32 if elf_class == 1 else 64
    elf_type, machine = reader.u16(16), reader.u16(18)
    if bits == 64:
        entry, phoff, phentsize, phnum = reader.u64(24), reader.u64(32), reader.u16(54), reader.u16(56)
        minimum_entry_size = 56
    else:
        entry, phoff, phentsize, phnum = reader.u32(24), reader.u32(28), reader.u16(42), reader.u16(44)
        minimum_entry_size = 32
    if machine in _ELF_MODE_BIT_MACHINES:
        entry &= ~1  # Thumb / microMIPS entry points have the mode bit set
    loads: List[int] = []
    interp_location: Optional[Tuple[int, int, int]] = None  # (offset, vaddr, size)
    has_dynamic = False
    if phnum and phentsize < minimum_entry_size:
        notes.add(f"program header entries are {phentsize} bytes; ignored")
        phnum = 0
    if phnum > MAX_PROGRAM_HEADERS:
        notes.add(f"{phnum} program headers; only the first {MAX_PROGRAM_HEADERS} are used")
        phnum = MAX_PROGRAM_HEADERS
    for index in range(phnum):
        header = phoff + phentsize * index
        if not reader.contains(header, minimum_entry_size):
            notes.add(f"program header table truncated after {index} entries")
            break
        kind = reader.u32(header)
        if bits == 64:
            offset, vaddr, filesz = reader.u64(header + 8), reader.u64(header + 16), reader.u64(header + 32)
        else:
            offset, vaddr, filesz = reader.u32(header + 4), reader.u32(header + 8), reader.u32(header + 16)
        if kind == _PT_LOAD:
            loads.append(vaddr)
        elif kind == _PT_INTERP and interp_location is None:
            interp_location = (offset, vaddr, filesz)
        elif kind == _PT_DYNAMIC:
            has_dynamic = True
    image_base = min(loads) if loads else 0
    interpreter = ""
    if interp_location is not None:
        offset, vaddr, size = interp_location
        start = offset if layout == LAYOUT_FILE else vaddr - image_base
        try:
            raw = reader.cstring(start, min(size, MAX_INTERPRETER)) if size else b""
            interpreter = raw.decode("utf-8", "replace")
        except ParseError as exc:
            notes.add(f"PT_INTERP unreadable: {exc}")
        if not interpreter:
            interpreter = "?"  # an interpreter is requested even if its path cannot be read
    if elf_type == 2:
        image_type = "exe"
    elif elf_type == 3:
        if interp_location is not None:
            image_type = "exe"      # position-independent executable
        elif entry == 0:
            image_type = "shared"
        else:
            image_type = "unknown"  # static-pie or a library with an entry point
            if has_dynamic:
                notes.add("ET_DYN without PT_INTERP: static-pie executable or shared library")
    else:
        image_type = "unknown"
    return BinaryInfo(
        format="elf", bits=bits, machine=ELF_MACHINES.get(machine, f"elf-{machine}"),
        endian="little" if little else "big", image_type=image_type, image_base=image_base & MAX_ADDRESS,
        entry=entry or None, interpreter=interpreter, notes=notes.tuple())


# --------------------------------------------------------------------------- Mach-O


def _parse_macho(reader: ByteReader) -> BinaryInfo:
    notes = _Notes()
    magic = reader.u32(0, little=True)
    little = magic in (_MH_MAGIC, _MH_MAGIC_64)
    bits = 64 if magic in (_MH_MAGIC_64, _MH_CIGAM_64) else 32
    reader = reader.with_byte_order(little)
    cputype, filetype = reader.u32(4), reader.u32(12)
    ncmds, sizeofcmds = reader.u32(16), reader.u32(20)
    if ncmds > MAX_LOAD_COMMANDS:
        raise ParseError(f"{ncmds} load commands is implausibly many")
    offset = 32 if bits == 64 else 28
    reader.check(0, offset)
    end = offset + sizeofcmds
    if end > reader.size:
        notes.add("load commands truncated")
        end = reader.size
    segments: List[Tuple[str, int, int, int]] = []  # (name, vmaddr, fileoff, filesize)
    entry_offset: Optional[int] = None
    thread_pc: Optional[int] = None
    for index in range(ncmds):
        if offset + 8 > end:
            notes.add(f"load commands end after {index} of {ncmds}")
            break
        command, size = reader.u32(offset), reader.u32(offset + 4)
        if size < 8 or offset + size > end:
            notes.add(f"load command {index} has an invalid size {size}")
            break
        if command == _LC_SEGMENT_64 and size >= 72:
            name = reader.fixed_string(offset + 8, 16).decode("ascii", "replace")
            segments.append((name, reader.u64(offset + 24), reader.u64(offset + 40), reader.u64(offset + 48)))
        elif command == _LC_SEGMENT and size >= 56:
            name = reader.fixed_string(offset + 8, 16).decode("ascii", "replace")
            segments.append((name, reader.u32(offset + 24), reader.u32(offset + 32), reader.u32(offset + 36)))
        elif command == _LC_MAIN and size >= 24 and entry_offset is None:
            entry_offset = reader.u64(offset + 8)
        elif command == _LC_UNIXTHREAD and thread_pc is None:
            thread_pc = _thread_pc(reader, cputype, offset + 8, offset + size, notes)
        offset += size
    text = next((s for s in segments if s[0] == "__TEXT"), None)
    mapped = [s for s in segments if s[3] > 0]
    image_base = text[1] if text else (min(s[1] for s in mapped) if mapped else 0)
    main: Optional[int] = None
    if entry_offset is not None and cputype == _CPU_ARM:
        entry_offset &= ~1
    if entry_offset is not None:
        holder = next((s for s in segments if s[2] <= entry_offset < s[2] + s[3]), None)
        if holder is not None:
            main = (holder[1] + entry_offset - holder[2]) & MAX_ADDRESS
        elif text is not None:
            main = (text[1] + entry_offset) & MAX_ADDRESS
        else:
            notes.add(f"LC_MAIN entry offset {entry_offset:#x} is outside every segment")
    entry = main if main is not None else thread_pc
    return BinaryInfo(
        format="macho", bits=bits, machine=MACHO_CPUS.get(cputype, f"macho-{cputype:#x}"),
        endian="little" if little else "big", image_type=_MACHO_TYPES.get(filetype, "unknown"),
        image_base=image_base & MAX_ADDRESS, entry=entry, main=main, notes=notes.tuple())


def _thread_pc(reader: ByteReader, cputype: int, start: int, end: int, notes: _Notes) -> Optional[int]:
    """The initial program counter of an ``LC_UNIXTHREAD`` command (a list of ``flavor, count, state``)."""
    offset = start
    for _index in range(MAX_THREAD_STATES):
        if offset + 8 > end:
            break
        flavor, count = reader.u32(offset), reader.u32(offset + 4)
        state, state_end = offset + 8, offset + 8 + 4 * count
        if state_end > end:
            notes.add("LC_UNIXTHREAD thread state is truncated")
            return None
        if (cputype, flavor) in _UNIFIED_FLAVORS and state + 8 <= state_end:
            flavor, state = reader.u32(state), state + 8
        place = _THREAD_PC.get((cputype, flavor))
        if place is not None and state + place[0] + place[1] <= state_end:
            pc = reader.uint(state + place[0], place[1])
            return (pc & ~1 if cputype == _CPU_ARM else pc) or None
        offset = state_end
    notes.add("LC_UNIXTHREAD has no thread state with a known program counter")
    return None
