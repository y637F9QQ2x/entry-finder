"""Fake Binary Ninja views of real start-up code shapes (MLIL as Binary Ninja shows it)."""

from __future__ import annotations

import binaryninja as bn
from binaryninja import (MediumLevelILInstruction, MediumLevelILOperation, Segment, SegmentFlag, Symbol, SymbolType,
                         Variable, fake_auto_symbol, mlil_address_of, mlil_call, mlil_const, mlil_const_ptr,
                         mlil_import, mlil_load, mlil_set_var, mlil_sx, mlil_var)
from headers import build_elf, build_macho, build_pe

CODE = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable
DATA = SegmentFlag.SegmentReadable | SegmentFlag.SegmentWritable

ELF_BASE = 0x400000
ELF_START = 0x401040
ELF_MAIN = 0x401136
ELF_PLT_LIBC_START_MAIN = 0x401030


def raw_view(data: bytes) -> bn.BinaryView:
    return bn.BinaryView(data, start=0, view_type="Raw", arch=None, segments=[])


def elf_glibc_view(*, named_main: bool = False, user_named_main: bool = False) -> bn.BinaryView:
    """x86-64 PIE: _start passes main to __libc_start_main through the PLT."""
    raw = raw_view(build_elf(e_type=3, entry=ELF_START, loads=(ELF_BASE,)))
    bv = bn.BinaryView(bytes(0x3000), start=ELF_BASE, view_type="ELF", parent_view=raw, entry_point=ELF_START,
                       filename="/srv/samples/hello",
                       segments=[Segment(ELF_BASE, ELF_BASE + 0x1000, DATA),
                                 Segment(ELF_BASE + 0x1000, ELF_BASE + 0x2000, CODE),
                                 Segment(ELF_BASE + 0x2000, ELF_BASE + 0x3000, DATA)])
    bv.add_fake_function(ELF_PLT_LIBC_START_MAIN, name="__libc_start_main",
                         symbol_type=SymbolType.ImportedFunctionSymbol,
                         raw_name="__libc_start_main@GLIBC_2.34")
    rdx = Variable("arg3")
    start_calls = [mlil_call(0x401061, mlil_const_ptr(ELF_PLT_LIBC_START_MAIN),
                             [mlil_const_ptr(ELF_MAIN), mlil_var(Variable("argc")), mlil_var(Variable("argv")),
                              mlil_const(0), mlil_const(0), mlil_var(rdx), mlil_var(Variable("stack_end"))])]
    bv.add_fake_function(ELF_START, name="_start", params=[Variable("arg1"), Variable("arg2"), rdx],
                         instructions=start_calls)
    if named_main or user_named_main:
        bv.add_fake_function(ELF_MAIN, name="main", user_name=user_named_main, instructions=[])
    else:
        bv.add_fake_function(ELF_MAIN, instructions=[])
    return bv


PE_BASE = 0x140000000
PE_ENTRY = 0x140001400
PE_MAIN = 0x140001000
PE_SEH = 0x140001200
PE_COOKIE = 0x140001A00
PE_MANAGED = 0x1400017C0
PE_IAT = 0x140003000
PE_IMPORTS = ("_initterm_e", "_initterm", "_get_initial_narrow_environment", "__p___argv", "__p___argc", "exit",
              "_cexit")


def pe_msvc_view(*, rebase: int = 0) -> bn.BinaryView:
    """Stripped Visual C++ console program; ``rebase`` moves the view away from the header's image base."""
    base = PE_BASE + rebase
    raw = raw_view(build_pe(entry_rva=PE_ENTRY - PE_BASE, imports=("api-ms-win-crt-runtime-l1-1-0.dll",
                                                                    "KERNEL32.dll")))
    bv = bn.BinaryView(bytes(0x4000), start=base, view_type="PE", parent_view=raw, entry_point=PE_ENTRY + rebase,
                       filename="C:\\samples\\console.exe",
                       segments=[Segment(base, base + 0x1000, DATA), Segment(base + 0x1000, base + 0x3000, CODE),
                                 Segment(base + 0x3000, base + 0x4000, DATA)])
    iat = {name: PE_IAT + rebase + 8 * index for index, name in enumerate(PE_IMPORTS)}
    for name, address in iat.items():
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, address, name))

    def imp(address: int, name: str, params=()):
        return mlil_call(address, mlil_import(iat[name]), list(params))

    r = rebase
    seh = [
        imp(0x140001210 + r, "_initterm_e", [mlil_const_ptr(0x140002000 + r), mlil_const_ptr(0x140002010 + r)]),
        imp(0x140001220 + r, "_initterm", [mlil_const_ptr(0x140002020 + r), mlil_const_ptr(0x140002030 + r)]),
        imp(0x140001230 + r, "_get_initial_narrow_environment"),
        imp(0x140001238 + r, "__p___argv"),
        imp(0x140001240 + r, "__p___argc"),
        mlil_call(0x140001250 + r, mlil_const_ptr(PE_MAIN + r),
                  [mlil_var(Variable("argc")), mlil_var(Variable("argv")), mlil_var(Variable("envp"))]),
        mlil_call(0x140001258 + r, mlil_const_ptr(PE_MANAGED + r)),
        imp(0x140001260 + r, "exit", [mlil_var(Variable("result"))]),
        imp(0x140001268 + r, "_cexit"),
    ]
    entry = [mlil_call(0x140001404 + r, mlil_const_ptr(PE_COOKIE + r)),
             mlil_call(0x140001410 + r, mlil_const_ptr(PE_SEH + r), tail=True)]
    bv.add_fake_function(PE_ENTRY + r, name="_start", instructions=entry)
    bv.add_fake_function(PE_SEH + r, instructions=seh)
    bv.add_fake_function(PE_COOKIE + r, instructions=[])
    bv.add_fake_function(PE_MANAGED + r, instructions=[])
    bv.add_fake_function(PE_MAIN + r, instructions=[mlil_call(0x140001010 + r, mlil_const_ptr(0x140001900 + r))])
    return bv


RUST_C_MAIN = 0x408BE0
RUST_USER_MAIN = 0x408A30
RUST_LANG_START_INTERNAL = 0x42D3F0


def rust_release_view() -> bn.BinaryView:
    """glibc start code, then rustc's C main calling lang_start_internal(&closure, vtable, argc, argv, 0)."""
    raw = raw_view(build_elf(e_type=3, entry=ELF_START, loads=(ELF_BASE,)))
    bv = bn.BinaryView(bytes(0x30000), start=ELF_BASE, view_type="ELF", parent_view=raw, entry_point=ELF_START,
                       segments=[Segment(ELF_BASE, ELF_BASE + 0x30000, CODE)])
    bv.add_fake_function(ELF_PLT_LIBC_START_MAIN, name="__libc_start_main",
                         symbol_type=SymbolType.ImportedFunctionSymbol)
    bv.add_fake_function(ELF_START, name="_start", instructions=[
        mlil_call(0x401061, mlil_const_ptr(ELF_PLT_LIBC_START_MAIN), [mlil_const_ptr(RUST_C_MAIN)])])
    argc, argv, closure = Variable("arg1"), Variable("arg2"), Variable("var_8")
    bv.add_fake_function(RUST_C_MAIN, name="main", params=[argc, argv], instructions=[
        mlil_set_var(0x408BE4, closure, mlil_const_ptr(RUST_USER_MAIN)),
        mlil_call(0x408BF8, mlil_const_ptr(RUST_LANG_START_INTERNAL),
                  [mlil_address_of(closure), mlil_const_ptr(0x44B6A8), mlil_sx(mlil_var(argc)), mlil_var(argv),
                   mlil_const(0)]),
    ])
    bv.add_fake_function(RUST_LANG_START_INTERNAL, name="std::rt::lang_start_internal",
                         raw_name="_ZN3std2rt19lang_start_internal17h8f1e2d3c4b5a6978E", user_name=True,
                         instructions=[])
    bv.add_fake_function(RUST_USER_MAIN, name="hello::main", raw_name="_ZN5hello4main17h5d6f3a2b1c0e9f87E",
                         user_name=True, instructions=[])
    return bv


GO_MAIN_MAIN = 0x4A1B20
GO_FUNCVAL = 0x4C0000


def go_view() -> bn.BinaryView:
    """runtime.main calls main.main through the main_main function value (a pointer in read-only data)."""
    data = bytearray(0x100000)
    offset = GO_FUNCVAL - ELF_BASE
    data[offset:offset + 8] = GO_MAIN_MAIN.to_bytes(8, "little")
    raw = raw_view(build_elf(e_type=2, entry=0x463F00, interp=None, loads=(ELF_BASE,)))
    bv = bn.BinaryView(bytes(data), start=ELF_BASE, view_type="ELF", parent_view=raw, entry_point=0x463F00,
                       segments=[Segment(ELF_BASE, ELF_BASE + 0x100000, CODE)])
    bv.add_fake_function(0x463F00, name="_rt0_amd64_linux", instructions=[
        mlil_call(0x463F05, mlil_const_ptr(0x464000), tail=True)])
    bv.add_fake_function(0x464000, name="_rt0_amd64", instructions=[])
    bv.add_fake_function(0x43A500, name="runtime.unlockOSThread", instructions=[])
    bv.add_fake_function(0x43A700, name="runtime.exit", instructions=[])
    bv.add_fake_function(0x436000, name="runtime.main", user_name=True, instructions=[
        mlil_call(0x436100, mlil_const_ptr(0x43A500)),
        mlil_call(0x436180, mlil_load(mlil_const_ptr(GO_FUNCVAL))),
        mlil_call(0x436200, mlil_const_ptr(0x43A700), [mlil_const(0)]),
    ])
    bv.add_fake_function(GO_MAIN_MAIN, name="main.main", user_name=True, instructions=[])
    return bv


MACHO_MAIN = 0x100003F50


def macho_view() -> bn.BinaryView:
    raw = raw_view(build_macho())
    bv = bn.BinaryView(bytes(0x4000), start=0x100000000, view_type="Mach-O", parent_view=raw,
                       entry_point=MACHO_MAIN, segments=[Segment(0x100000000, 0x100004000, CODE)])
    bv.add_fake_function(MACHO_MAIN, name="_main", instructions=[])
    return bv


def unknown_operation(address: int = 0) -> MediumLevelILInstruction:
    return MediumLevelILInstruction(MediumLevelILOperation.MLIL_NOP, address)


__all__ = ["Symbol", "elf_glibc_view", "go_view", "macho_view", "pe_msvc_view", "raw_view", "rust_release_view",
           "unknown_operation"]
