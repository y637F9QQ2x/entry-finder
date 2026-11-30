"""Fake views of real binaries built with more toolchains, from Binary Ninja 6.0's own MLIL.

The start-up functions are the MLIL listings Binary Ninja 6.0.10905 printed for
the real files, copied verbatim (see mlil_text.py: blocks, order and operands
come from the listing).  Segments, entry points, import thunks and IAT slots,
and the names Binary Ninja gave (its own `main` naming in ELF files and its
signature names) are as Binary Ninja showed them.  The binaries are not part of
the repository; they were built from tests' ``hello.c``
(``int main(int argc, char **argv) { puts("hello"); return argc > 1; }``),
``hello.rs`` and a cgo ``hello.go``:

====================  ===================================================================================
armhf PIE             arm-linux-gnueabihf-gcc 15.2 -O2 -s (Ubuntu 26.04, glibc 2.43): Thumb-2, main via
                      a GOT load whose value has the Thumb bit
armhf static          the same with -static: an unnamed __libc_start_main, main's literal-pool address odd
i386 PIE              i686-linux-gnu-gcc 15.2 -O2 -s -fPIE -pie: push main@GOT(%ebx)
MIPS PIE              clang 21 --target=mipsel-linux-gnu -O2, linked by ld.lld against Debian 12's glibc 2.36
                      (Scrt1.o): lw $a0, %got(main)($gp)
uClibc-ng             the Bootlin x86-64 uClibc toolchain (gcc 15.3) -O2 -s, PIE and static
FreeBSD 15.0          clang 21 against FreeBSD 15.0's base.txz, ld.lld, -O2 -s, dynamic and static:
                      __libc_start1(argc, argv, env, cleanup, main) and a breakpoint after it
Android (bionic)      NDK r27c aarch64-linux-android30-clang (clang 18) -O2 -s, PIE and static:
                      _start -> _start_main -> __libc_init(raw_args, NULL, main, structors)
musl static           musl-gcc (musl 1.2.5) -O2 -s -static: _start -> _start_c -> unnamed
                      __libc_start_main(main, argc, argv), a no-return tail call
MinGW msvcrt          x86_64-w64-mingw32-gcc 13-win32 -O2 -s (default CRT: msvcrt.dll, not UCRT):
                      main(argc) called before the exit/_cexit choice in __tmainCRTStartup
Rust (Linux)          rustc 1.93.1 -C opt-level=2 / 0 -C strip=symbols: stripped release and debug mains
Go cgo                go1.26.8 -linkmode=external (see real_go_cgo.py)
MSVC x86 /MD          cl 19.51 (Visual Studio 18) /O2 /MD: main and WinMain (/SUBSYSTEM:WINDOWS)
clang-cl              Ubuntu's clang-cl 21 /O2 /MD and lld-link against the Visual Studio 18 libraries
MSVC x64 Debug        cl /Od /ZI /MDd, link /INCREMENTAL: every call goes through an ILT jump thunk
Mach-O (LC_MAIN)      clang 21 --target=x86_64-apple-macos11 -O2, ld64.lld (see real_macho.py): dyld calls
                      _main itself, the entry point
MSVC ARM64            extidgen.exe of the Windows SDK 10.0.26100 (UCRT through the OneCore _o_ exports; Binary
                      Ninja named it from Microsoft's public symbols, and a stripped copy is modelled too)
msvcr80.dll (x86)     aspnet_wp.exe of the .NET Framework (WinSxS): Visual C++ 2005's __tmainCRTStartup and
                      wmain, named from Microsoft's public symbols, and a stripped copy
msvcrt.dll (x86)      uuidgen.exe of the Windows SDK 10.0.26100 (Microsoft's own build against msvcrt.dll)
====================  ===================================================================================
"""

from __future__ import annotations

import zlib
from base64 import b64decode

import binaryninja as bn
from binaryninja import Section, Segment, SymbolType, fake_auto_symbol, mlil_call, mlil_load, mlil_const_ptr

import mlil_text
import real_go_cgo
import real_macho
from headers import build_elf, build_pe
from views import CODE, DATA, raw_view

READONLY = bn.SegmentFlag.SegmentReadable


def _view(data_size, *, start, view_type, raw, entry, segments, arch="x86_64", address_size=8, filename):
    return bn.BinaryView(bytes(data_size), start=start, view_type=view_type, parent_view=raw, entry_point=entry,
                         arch=arch, address_size=address_size, filename=filename,
                         segments=[Segment(s, e, flags) for s, e, flags in segments])


def _import_thunks(bv, thunks):
    """Linker import thunks ``jmp [slot]``: (thunk address, IAT slot, import name)."""
    for address, slot, name in thunks:
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slot, name))
        func = bv.add_fake_function(address, name=name, symbol_type=SymbolType.ImportedFunctionSymbol,
                                    instructions=[mlil_call(address, mlil_load(mlil_const_ptr(slot)), tail=True)])
        func._symbol.auto = True


def _iat(bv, slots):
    for name, slot in slots.items():
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slot, name))
    return dict(slots)


def _empty(bv, addresses, names=None):
    names = names or {}
    for address in addresses:
        if bv.get_function_at(address) is None:
            bv.add_fake_function(address, name=names.get(address), instructions=[])


# --------------------------------------------------------------------------- armhf (Thumb-2) PIE

ARMHF_MAIN = 0x10408

ARMHF_START = """
00010424        r11 = 0
00010428        lr = 0
0001042c        r1 = arg2
0001042e        r2 = &arg_4
00010430        arg2 = &arg_4
00010432        var_4 = arg1
00010448        0x103cc(0x10409, r1, r2, nullptr, nullptr, var_4, arg2)
00010448        noreturn
"""


def armhf_pie():
    raw = raw_view(build_elf(bits=32, machine=40, e_type=3, entry=0x425, interp=b"/lib/ld-linux-armhf.so.3",
                             loads=(0, 0x1FECC)))
    bv = _view(0x20048, start=0x10000, view_type="ELF", raw=raw, entry=0x10425, arch="thumb2", address_size=4,
               filename="hello_armhf_pie", segments=[(0x10000, 0x10680, CODE), (0x2FECC, 0x3000C, DATA)])
    bv.add_fake_function(0x103CC, name="__libc_start_main", symbol_type=SymbolType.ImportedFunctionSymbol,
                         instructions=[])
    bv.add_fake_function(ARMHF_MAIN, name="main", instructions=[])  # Binary Ninja names main itself
    mlil_text.function(bv, 0x10424, ARMHF_START, name="_start", params=("arg1", "arg2"),
                       stack=("arg2", "arg_4", "var_4"))
    return bv


ARMHF_STATIC_MAIN = 0x10238

ARMHF_STATIC_START = """
00010270        r11 = 0
00010274        lr = 0
00010278        r1 = arg2
0001027a        r2 = &arg_4
0001027c        arg2 = &arg_4
0001027e        var_4 = arg1
00010294        0x10458(0x10239, r1, r2, 0, var_4, arg2)
00010294        noreturn
"""


def armhf_static():
    """Stripped static glibc on Thumb-2: an unnamed __libc_start_main and an odd main pointer."""
    raw = raw_view(build_elf(bits=32, machine=40, e_type=2, entry=0x10271, interp=None, loads=(0x10000, 0x6E0B0),
                             dynamic=False))
    bv = _view(0x63A08, start=0x10000, view_type="ELF", raw=raw, entry=0x10271, arch="thumb2", address_size=4,
               filename="hello_armhf_static", segments=[(0x10000, 0x5FCA4, CODE), (0x6E0B0, 0x739F0, DATA)])
    bv.add_fake_function(0x10458, instructions=[])
    bv.add_fake_function(ARMHF_STATIC_MAIN, instructions=[])
    mlil_text.function(bv, 0x10270, ARMHF_STATIC_START, name="_start", params=("arg1", "arg2"),
                       stack=("arg2", "arg_4", "var_4"))
    return bv


# --------------------------------------------------------------------------- i386 PIE

I386_MAIN = 0x11060

I386_START = """
000110b0        ebp = 0
000110b2        esi = __return_addr
000110b8        stack_end = arg1
000110b9        var_8 = &stack_end
000110ba        var_c = arg2
000110bb        0x110d8()
000110ca        var_18 = &ubp_av
000110cb        var_1c = esi
000110d2        0x11030(0x11060, var_1c, var_18, nullptr, nullptr, var_c, var_8)
000110d2        noreturn
"""


def i386_pie():
    raw = raw_view(build_elf(bits=32, machine=3, e_type=3, entry=0x10B0, interp=b"/lib/ld-linux.so.2",
                             loads=(0, 0x1000, 0x2000, 0x3ED8)))
    bv = _view(0x4048, start=0x10000, view_type="ELF", raw=raw, entry=0x110B0, arch="x86", address_size=4,
               filename="hello_i386_pie",
               segments=[(0x10000, 0x103D4, READONLY), (0x11000, 0x111F4, CODE), (0x12000, 0x12118, READONLY),
                         (0x13ED8, 0x1400C, DATA)])
    bv.add_fake_function(0x11030, name="__libc_start_main", symbol_type=SymbolType.ImportedFunctionSymbol,
                         instructions=[])
    bv.add_fake_function(0x110D8, instructions=[])  # __x86.get_pc_thunk.bx
    bv.add_fake_function(I386_MAIN, name="main", instructions=[])
    mlil_text.function(bv, 0x110B0, I386_START, name="_start", params=("arg1", "arg2"),
                       stack=("__return_addr", "stack_end", "ubp_av", "var_8", "var_c", "var_18", "var_1c"))
    return bv


# --------------------------------------------------------------------------- MIPS (o32, little endian) PIE

MIPS_MAIN = 0x20660

MIPS_START = """
00020508        $ra = 0
00020510        $a1 = arg2
00020514        $a2 = &ubp_av
00020528        var_10 = nullptr
0002052c        var_c = arg1
00020530        var_8 = &stack_end
00020538        __libc_start_main(0x20660, $a1, $a2, nullptr, var_10, var_c, var_8)
00020538        noreturn
"""


def mips_pie():
    """lw $a0, %got(main)($gp): Binary Ninja folds the GOT load of main into a constant."""
    raw = raw_view(build_elf(bits=32, machine=8, e_type=3, entry=0x104F0, interp=b"/lib/ld.so.1",
                             loads=(0, 0x104F0, 0x20710, 0x30720)))
    bv = _view(0x307D8, start=0x10000, view_type="ELF", raw=raw, entry=0x204F0, arch="mipsel32", address_size=4,
               filename="hello_mipsel_pie",
               segments=[(0x10000, 0x104E4, READONLY), (0x204F0, 0x20710, CODE), (0x30710, 0x31000, DATA),
                         (0x40720, 0x407A0, DATA)])
    got = _iat(bv, {"__libc_start_main": 0x40770})
    bv.add_fake_function(MIPS_MAIN, name="main", instructions=[])
    mlil_text.function(bv, 0x204F0, MIPS_START, name="_start", imports=got, params=("arg1", "arg2"),
                       stack=("arg2", "ubp_av", "stack_end", "var_8", "var_c", "var_10"))
    return bv


# --------------------------------------------------------------------------- musl, static and stripped

MUSL_MAIN = 0x401050

MUSL_START = """
0040106d        rbp = 0
00401070        rdi = &__return_addr
00401073        rsi = 0
0040107e        0x401090(rdi)
0040107e        noreturn
"""

MUSL_START_C = """
00401094        rsi = [arg1].d
00401096        rdx = arg1 + 8
0040109a        r8 = 0x402372
004010a1        r9 = 0
004010a4        rcx = 0x401000
004010b2        noreturn 0x401460(0x401050, rsi, rdx) __tailcall
"""


def musl_static():
    raw = raw_view(build_elf(e_type=2, entry=0x40106D, interp=None, loads=(0x400000, 0x401000, 0x403000, 0x404FC0),
                             dynamic=False))
    bv = _view(0x57F0, start=0x400000, view_type="ELF", raw=raw, entry=0x40106D, filename="hello_musl_static",
               segments=[(0x400000, 0x400190, READONLY), (0x401000, 0x402375, CODE), (0x403000, 0x403048, READONLY),
                         (0x404FC0, 0x4057B8, DATA)])
    mlil_text.function(bv, 0x40106D, MUSL_START, name="_start", stack=("__return_addr",))
    mlil_text.function(bv, 0x401090, MUSL_START_C, params=("arg1",))
    bv.add_fake_function(0x401460, instructions=[], can_return=False)
    bv.add_fake_function(MUSL_MAIN, instructions=[])
    return bv


# --------------------------------------------------------------------------- MinGW-w64 with msvcrt.dll

MINGW_MAIN = 0x1400027C0

MINGW_START = """
14000142f        [0x140007090].d = 0
140001435        rax = 0x140001010()
140001441        return rax
"""

MINGW_TMAIN = """
14000102a        rax = gsbase->NtTib.Self
14000102f        StackBase = rax->NtTib.StackBase
140001041        goto 3 @ 0x140001058
140001058        rax_1 = 0
14000105a        if (0 == [0x140007040].q) then 5 else 8
14000105a        [0x140007040].q = StackBase
14000105a        z_1 = true
14000105a        goto 11 @ 0x14000105f
14000105a        rax_1 = [0x140007040].q
14000105a        z_1 = false
14000105a        goto 11 @ 0x14000105f
14000105f        if (not(z_1)) then 12 @ 0x14000104b else 13 @ 0x140001061
14000104b        if (StackBase == rax_1) then 15 @ 0x140001108 else 17 @ 0x140001056
140001061        r15 = 0
140001061        goto 19 @ 0x14000106b
140001108        r15 = 1
14000110e        goto 19 @ 0x14000106b
140001056        Sleep(0x3e8)
140001056        goto 3 @ 0x140001058
14000106b        rax_2 = [0x140007048].d
140001070        if (rax_2 == 1) then 21 @ 0x1400013dd else 23 @ 0x14000107d
1400013dd        _Except = 0x1400026e8(0x1f)
1400013dd        goto 25 @ 0x1400013e2
14000107d        rax_3 = [0x140007048].d
140001081        if (rax_3 == 0) then 28 @ 0x14000111f else 39 @ 0x140001087
1400013e2        rcx_10 = _Except
1400013e4        0x140002718(rcx_10)
1400013e4        noreturn
14000111f        [0x140007048].d = 1
140001125        0x140001910()
140001131        rax_5 = SetUnhandledExceptionFilter(0x140001cf0)
140001145        [0x1400070d0].q = rax_5
140001148        0x140002660(0x140001000)
14000114d        0x140002180()
140001159        rcx_3 = 0
14000115b        [0x140007078].d = 1
140001168        [0x140007074].d = 1
140001175        [0x140007070].d = 1
140001187        if (false) then 41 @ 0x1400011d7 else 44 @ 0x140001196
140001087        [0x140007004].d = 1
140001087        goto 45 @ 0x140001094
1400011d7        [0x140007008].d = rcx_3
1400011dd        r8_2 = [0x140007090].d
1400011e3        if (r8_2 != 0) then 46 @ 0x140001345 else 48 @ 0x1400011ee
140001196        if (false) then 41 @ 0x1400011d7 else 50 @ 0x1400011a1
140001094        if (r15 == 0) then 51 @ 0x140001332 else 55 @ 0x1400010a7
140001345        0x1400026d8(_crt_gui_app)
14000134a        goto 56 @ 0x1400011f3
1400011ee        0x1400026d8(_crt_console_app)
1400011ee        goto 56 @ 0x1400011f3
1400011a1        if (false) then 64 @ 0x1400013be else 65 @ 0x1400011ac
140001332        temp0_1 = [0x140007040].q
140001332        [0x140007040].q = 0
140001332        rax_14 = temp0_1
140001335        goto 55 @ 0x1400010a7
1400010a7        if (false) then 66 @ 0x1400010b5 else 74 @ 0x1400010b3
1400011f3        rax_6 = 0x140002620()
1400011ff        rdx_3 = [0x1400070c0].d
140001201        [rax_6].d = rdx_3
140001203        rax_7 = 0x140002630()
14000120f        rdx_4 = [0x140007080].d
140001211        [rax_7].d = rdx_4
140001213        0x140001580()
14000121a        if (false) then 76 @ 0x14000130e else 78 @ 0x14000122a
1400013be        if (true) then 41 @ 0x1400011d7 else 79 @ 0x1400013cb
1400011ac        if (false) then 41 @ 0x1400011d7 else 82 @ 0x1400011b5
1400010b5        rax_4 = 0x140002640()
1400010ba        r8_1 = [0x140007010].q
1400010c1        rcx_1 = [0x140007020].d
1400010c7        [rax_4].q = r8_1
1400010ca        rdx_1 = [0x140007018].q
1400010d1        _Except = 0x1400027c0(rcx_1)
1400010d6        rcx_2 = [0x140007008].d
1400010de        if (rcx_2 == 0) then 25 @ 0x1400013e2 else 83 @ 0x1400010e4
1400010b3        0x1400015b0(0, 2)
1400010b3        goto 66 @ 0x1400010b5
14000130e        _Except = 0x1400026e8(8)
140001313        goto 85 @ 0x140001318
14000122a        if ([0x140003040].d == 1) then 89 @ 0x1400013b0 else 91 @ 0x14000123a
1400013cb        rcx_3 = 0
1400013d0        rcx_3.cl = true
1400013d3        goto 41 @ 0x1400011d7
1400011b5        if (false) then 41 @ 0x1400011d7 else 92 @ 0x1400011be
1400010e4        rdx_2 = [0x140007004].d
1400010ec        if (rdx_2 == 0) then 85 @ 0x140001318 else 95 @ 0x140001102
140001318        var_5c_1 = _Except
14000131b        0x1400026f0()
140001320        _Except = var_5c_1
140001323        goto 95 @ 0x140001102
1400013b0        0x140001ce0(0x140001640)
1400013b5        goto 91 @ 0x14000123a
14000123a        if ([0x140003020].d == 0xffffffff) then 96 @ 0x14000139f else 98 @ 0x14000124e
1400011be        rcx_3 = 0
1400011c3        rcx_3.cl = false
1400011c6        goto 41 @ 0x1400011d7
140001102        return _Except
14000139f        0x140002670(0xffffffff)
1400013a4        goto 98 @ 0x14000124e
14000124e        rax_8 = 0x1400025d0(0x140004968, 0x140004970)
140001255        if (rax_8 != 0) then 100 @ 0x140001390 else 102 @ 0x140001277
140001390        _Except = 0xff
140001395        goto 95 @ 0x140001102
140001277        rax_9 = [0x140007060].d
140001279        var_4c = rax_9
140001283        r9_1 = [0x140007050].d
14000128a        var_78_1 = &var_4c
14000128f        rax_10 = 0x1400026c8(0x140007020, 0x140007018, 0x140007010, r9_1, var_78_1)
140001296        if (rax_10 s< 0) then 76 @ 0x14000130e else 108 @ 0x140001298
140001298        r13_1 = sx.q([0x140007020].d)
14000129f        rcx_4 = (r13_1 + 1).d
1400012a3        rcx_5 = sx.q(rcx_4)
1400012a6        rcx_6 = rcx_5 << 3
1400012aa        rax_11 = 0x140002730(rcx_6)
1400012af        r14_1 = rax_11
1400012b5        if (rax_11 == 0) then 76 @ 0x14000130e else 115 @ 0x1400012ba
1400012ba        if (r13_1.r13d s<= 0) then 116 @ 0x140001353 else 122 @ 0x1400012c0
140001353        [rax_11].q = 0
140001368        [0x140007018].q = r14_1
14000136f        0x1400026f8(0x140004958, 0x140004960)
140001374        0x140001560()
140001380        [0x140007048].d = 2
140001386        goto 45 @ 0x140001094
1400012c0        r12_1 = [0x140007018].q
1400012c7        rsi = 1
1400012cc        goto 125 @ 0x1400012e9
1400012e9        rcx_8 = [r12_1 + (rsi << 3) - 8].q
1400012ee        rax_12 = 0x140002750(rcx_8)
1400012f3        _Size = rax_12 + 1
1400012f7        rcx_9 = _Size
1400012fa        rax_13 = 0x140002730(rcx_9)
1400012ff        [r14_1 + (rsi << 3) - 8].q = rax_13
140001307        if (rax_13 != 0) then 132 @ 0x1400012d0 else 76 @ 0x14000130e
1400012d0        rdx_5 = [r12_1 + (rsi << 3) - 8].q
1400012d5        r8_3 = _Size
1400012d8        rcx_7 = rax_13
1400012db        0x140002738(rcx_7, rdx_5, r8_3)
1400012e3        if (r13_1 == rsi) then 137 @ 0x14000134f else 139 @ 0x1400012e5
14000134f        rax_11 = r14_1 + (r13_1 << 3)
14000134f        goto 116 @ 0x140001353
1400012e5        rsi = rsi + 1
1400012e5        goto 125 @ 0x1400012e9
"""

MINGW_MAIN_BODY = """
1400027c5        rbx = arg1
1400027c7        0x140001560()
1400027d3        0x140002740("hello")
1400027d8        result = 0
1400027dd        result.al = rbx s> 1
1400027e5        return result
"""

#: (thunk, IAT slot, import): the thunks at 0x1400026c0 are jmp [rip+disp] (bytes ff 25 disp32 90 90).
MINGW_THUNKS = (
    (0x1400026C0, 0x1400081B8, "__C_specific_handler"), (0x1400026C8, 0x1400081C0, "__getmainargs"),
    (0x1400026D0, 0x1400081D0, "__iob_func"), (0x1400026D8, 0x1400081D8, "__set_app_type"),
    (0x1400026E0, 0x1400081E0, "__setusermatherr"), (0x1400026E8, 0x1400081E8, "_amsg_exit"),
    (0x1400026F0, 0x1400081F0, "_cexit"), (0x1400026F8, 0x140008208, "_initterm"),
    (0x140002700, 0x140008210, "abort"), (0x140002708, 0x140008218, "atexit"), (0x140002710, 0x140008220, "calloc"),
    (0x140002718, 0x140008228, "exit"), (0x140002720, 0x140008230, "fprintf"), (0x140002728, 0x140008238, "free"),
    (0x140002730, 0x140008240, "malloc"), (0x140002738, 0x140008248, "memcpy"), (0x140002740, 0x140008250, "puts"),
    (0x140002748, 0x140008258, "signal"), (0x140002750, 0x140008260, "strlen"),
)


def mingw_msvcrt():
    raw = raw_view(build_pe(entry_rva=0x1420, image_base=0x140000000, imports=("KERNEL32.dll", "msvcrt.dll")))
    bv = _view(0xB140, start=0x140000000, view_type="PE", raw=raw, entry=0x140001420,
               filename="hello_mingw_msvcrt.exe",
               segments=[(0x140000000, 0x140000400, READONLY), (0x140001000, 0x140003000, CODE),
                         (0x140003000, 0x140004000, DATA), (0x140004000, 0x140007000, READONLY),
                         (0x140007000, 0x140008000, DATA), (0x140008000, 0x140009000, READONLY)])
    _import_thunks(bv, MINGW_THUNKS)
    iat = _iat(bv, {"SetUnhandledExceptionFilter": 0x140008188, "Sleep": 0x140008190})
    mlil_text.function(bv, 0x140001420, MINGW_START, name="_start")
    mlil_text.function(bv, 0x140001010, MINGW_TMAIN, imports=iat, stack=("var_4c", "var_5c_1", "var_78_1"))
    mlil_text.function(bv, MINGW_MAIN, MINGW_MAIN_BODY, params=("arg1",))
    _empty(bv, (0x140001000, 0x140001560, 0x140001580, 0x1400015B0, 0x140001640, 0x140001910, 0x140001CE0,
                0x140001CF0, 0x140002180, 0x1400025D0, 0x140002620, 0x140002630, 0x140002640, 0x140002660,
                0x140002670), {0x1400015B0: "_TLS_Entry_0"})
    return bv


# --------------------------------------------------------------------------- Rust on Linux (stripped)

RUST_MAIN_RELEASE = 0x408F10
RUST_USER_RELEASE = 0x408EF0
RUST_MAIN_DEBUG = 0x408FC0
RUST_USER_DEBUG = 0x408FA0
#: A panic location of the standard library in .rodata (file offset 0x4756c; Ubuntu's rustc does not use /rustc/).
RUST_PANIC_PATH = 0x44756C
RUST_PANIC_TEXT = b"library/std/src/rt.rs\x00library/std/src/sys/thread_local/destructors/lis"

#: The dyn Fn vtable main passes to lang_start_internal, in .data.rel.ro.  CONSTRUCTED, not copied from the
#: sample: rustc's layout {drop_in_place (0: the closure has no drop glue), size 8, align 8, call_once (the
#: vtable shim), call_mut, call} (compiler/rustc_middle/src/ty/vtable.rs); the code addresses are stand-ins.
RUST_VTABLE = 0x457818
RUST_VTABLE_WORDS = (0, 8, 8, 0x408E60, 0x408E90, 0x408E90)

RUST_START = """
00408dd4        rbp = 0
00408dd6        r9 = arg3
00408dd9        rsi = __return_addr:0.d
00408dda        rdx = &ubp_av
00408de1        stack_end = stack_end_1
00408de2        var_10 = &stack_end
00408def        __libc_start_main(0x408f10, rsi, rdx, nullptr, nullptr, r9, var_10)
00408def        noreturn
"""

RUST_MAIN_RELEASE_BODY = """
00408f10        var_8 = rax
00408f11        rcx = argv
00408f14        rdx = sx.q(argc)
00408f1e        var_8 = 0x408ef0
00408f29        rdi = &var_8
00408f2f        rax_1 = 0x40c7e0(rdi, 0x457818, rdx, rcx, 0)
00408f35        rcx_1 = var_8
00408f36        return rax_1
"""

#: lang_start::<()>(main, argc, argv, sigpipe) of the debug build.  CONSTRUCTED from library/std/src/rt.rs,
#: not copied from the sample: it stores main in its closure and calls lang_start_internal(&closure, &vtable,
#: argc, argv, sigpipe).
RUST_LANG_START_DEBUG_BODY = """
00408ec4        var_10 = arg1
00408ed6        rax = 0x40c7e0(&var_10, 0x457818, arg2, arg3, arg4)
00408edf        return rax
"""

RUST_MAIN_DEBUG_BODY = """
00408fc0        var_8 = rax
00408fc1        rdx = argv
00408fc4        rsi = sx.q(argc)
00408fd0        rax_1 = 0x408ec0(0x408fa0, rsi, rdx, 0)
00408fd5        rcx = var_8
00408fd6        return rax_1
"""


def rust_linux(*, debug=False, evidence=True, vtable=RUST_VTABLE_WORDS):
    raw = raw_view(build_elf(e_type=3, entry=0x8DD0, loads=(0, 0x5000, 0x47000, 0x577E0)))
    bv = _view(0x5ACD0, start=0x400000, view_type="ELF", raw=raw, entry=0x408DD0,
               filename="hello_rust_debug" if debug else "hello_rust_release",
               segments=[(0x400000, 0x404F08, READONLY), (0x405000, 0x446E39, CODE), (0x447000, 0x456C78, READONLY),
                         (0x4577E0, 0x45AA80, DATA)])
    if evidence:
        bv.write(RUST_PANIC_PATH, RUST_PANIC_TEXT)
    bv.write(RUST_VTABLE, b"".join(word.to_bytes(8, "little") for word in vtable))
    got = _iat(bv, {"__libc_start_main": 0x459F20})
    start = RUST_START.replace("0x408f10", "0x408fc0") if debug else RUST_START  # the debug build's main
    mlil_text.function(bv, 0x408DD0, start, name="_start", imports=got, params=("arg1", "arg2", "arg3"),
                       stack=("__return_addr", "ubp_av", "stack_end", "stack_end_1", "var_10"))
    if debug:
        mlil_text.function(bv, RUST_MAIN_DEBUG, RUST_MAIN_DEBUG_BODY, name="main", params=("argc", "argv"),
                           stack=("var_8",))
        mlil_text.function(bv, 0x408EC0, RUST_LANG_START_DEBUG_BODY, params=("arg1", "arg2", "arg3", "arg4"),
                           stack=("var_10",))
        _empty(bv, (0x40C7E0, RUST_USER_DEBUG))
    else:
        mlil_text.function(bv, RUST_MAIN_RELEASE, RUST_MAIN_RELEASE_BODY, name="main", params=("argc", "argv"),
                           stack=("var_8",))
        _empty(bv, (0x40C7E0, RUST_USER_RELEASE))
    return bv


# --------------------------------------------------------------------------- Go, externally linked (cgo)

GO_CGO_MAIN_MAIN = 0x4A0160
GO_CGO_RUNTIME_MAIN = 0x44AAE0
GO_CGO_C_MAIN = 0x47F160

GO_CGO_START = """
00402314        rbp = 0
00402316        r9 = arg3
00402319        rsi = __return_addr:0.d
0040231a        rdx = &ubp_av
00402321        stack_end = stack_end_1
00402322        var_10 = &stack_end
0040232f        __libc_start_main(0x47f160, rsi, rdx, nullptr, nullptr, r9, var_10)
0040232f        noreturn
"""

GO_CGO_C_MAIN_BODY = """
0047f160        noreturn 0x47f180(argc, argv, envp, arg4) __tailcall
"""


def go_cgo(*, with_moduledata=True):
    raw = raw_view(build_elf(e_type=2, entry=0x402310, loads=(0x400000, 0x402000, 0x4A1000, 0x57DDF0)))
    bv = _view(0x1BE870, start=0x400000, view_type="ELF", raw=raw, entry=0x402310, filename="hello_go_cgo",
               segments=[(0x400000, 0x401118, READONLY), (0x402000, 0x4A0DD5, CODE), (0x4A1000, 0x57C268, READONLY),
                         (0x57DDF0, 0x5BE6C0, DATA)])
    for address, parts in real_go_cgo.GO_CGO_CHUNKS:
        if not with_moduledata and address == 0x583CA0:
            continue
        bv.write(address, zlib.decompress(b64decode("".join(parts) if isinstance(parts, tuple) else parts)))
    for name, (start, length) in real_go_cgo.GO_CGO_SECTIONS.items():
        bv.add_fake_section(Section(name, int(start, 16), int(length, 16)))
    got = _iat(bv, {"__libc_start_main": 0x57DFD0})
    mlil_text.function(bv, 0x402310, GO_CGO_START, name="_start", imports=got, params=("arg1", "arg2", "arg3"),
                       stack=("__return_addr", "ubp_av", "stack_end", "stack_end_1", "var_10"))
    mlil_text.function(bv, GO_CGO_C_MAIN, GO_CGO_C_MAIN_BODY, name="main", params=("argc", "argv", "envp", "arg4"))
    _empty(bv, (0x47F180, GO_CGO_MAIN_MAIN, GO_CGO_RUNTIME_MAIN))
    bv.add_fake_function(0x4A0000, size=0x160, instructions=[])   # sub_4a0000 holds the shifted 0x4a0060
    bv.add_fake_function(0x44A9DF, size=0x101, instructions=[])   # sub_44a9df holds the shifted 0x44a9e0
    return bv


# --------------------------------------------------------------------------- MSVC x86 /MD: main and WinMain

MSVC86_MAIN = 0x401000

MSVC86_START = """
004012f0        0x401600()
004012f5        return 0x401100() __tailcall
"""

MSVC86_SEH = """
00401103        var_8 = 0xfffffffe
00401105        var_c = 0x4024b8
0040110a        var_10 = 0x4018f0
0040110f        eax = fsbase->NtTib.ExceptionList
00401115        ExceptionList = eax
0040111c        __security_cookie_1 = [0x403040].d
00401121        var_c_1 = var_c ^ __security_cookie_1
00401124        eax_1 = __security_cookie_1 ^ &__saved_ebp
00401126        var_38 = eax_1
0040112a        fsbase->NtTib.ExceptionList = &ExceptionList
00401130        var_1c = &var_38
00401135        eax_2 = 0x401390(1)
0040113f        if (eax_2 == 0) then 13 @ 0x4012cd else 15 @ 0x401145
004012cd        0x4017b0(7)
004012cd        noreturn
00401145        ebx = 0
00401147        var_1d = 0
0040114a        var_8_1 = 0
00401151        eax_3 = 0x401350()
00401156        var_28 = eax_3
00401159        eax_4 = [0x4030a0].d
00401161        if (eax_4 == 1) then 22 @ 0x4012d4 else 24 @ 0x401169
004012d4        0x4017b0(7)
004012d4        noreturn
00401169        if (eax_4 != 0) then 25 @ 0x4011c7 else 28 @ 0x40116b
004011c7        ebx = 1
004011c9        var_1d_1 = 1
004011c9        goto 31 @ 0x4011cc
0040116b        [0x4030a0].d = 1
0040117f        eax_5 = 0x401cb4(0x4020c0, 0x4020cc)
00401189        if (eax_5 == 0) then 35 @ 0x4011b3 else 38 @ 0x40118b
004011cc        var_3c = var_28:0.b
004011cf        0x401560(var_3c)
004011d7        0x401790()
004011e1        if ([0x4030f4].d == 0) then 44 @ 0x401202 else 46 @ 0x4011e4
004011b3        0x401cae(0x4020b4, 0x4020bc)
004011bb        [0x4030a0].d = 2
004011c5        goto 31 @ 0x4011cc
0040118b        var_8_2 = 0xfffffffe
00401192        eax_6 = 0xff
00401197        ecx_1 = ExceptionList
0040119a        fsbase->NtTib.ExceptionList = ecx_1
004011a1        ecx_2 = var_38
004011a8        return 0xff
00401202        0x4017a0()
0040120c        if ([0x4030f0].d == 0) then 48 @ 0x401225 else 60 @ 0x40120f
004011e4        eax_7 = 0x401480(0x4030f4)
004011ee        if (eax_7 == 0) then 44 @ 0x401202 else 62 @ 0x4011f0
00401225        eax_9 = 0x401ca8()
0040122a        edi = eax_9
0040122c        eax_10 = 0x401cd2()
00401231        esi_2 = [eax_10].d
00401233        eax_11 = 0x401ccc()
00401238        var_3c_2 = edi
00401239        var_40 = esi_2
0040123a        var_44 = [eax_11].d
0040123c        _Except = 0x401000(var_44)
00401244        esi_3 = _Except
00401246        eax_12 = 0x4017d0()
0040124d        if (eax_12 == 0) then 67 @ 0x4012d9 else 70 @ 0x401255
0040120f        eax_8 = 0x401480(0x4030f0)
00401219        if (eax_8 == 0) then 48 @ 0x401225 else 71 @ 0x40121b
004011f0        esi_1 = [0x4030f4].d
004011f8        ecx_3 = esi_1
004011fa        0x401730()
00401200        esi_1(0, 2, 0)
00401200        goto 44 @ 0x401202
004012d9        var_3c_3 = esi_3
004012da        0x401cba(var_3c_3)
004012da        noreturn
00401255        if (ebx != 0) then 74 @ 0x401260 else 81 @ 0x401257
0040121b        var_3c_1 = [0x4030f0].d
0040121d        0x401ce4(var_3c_1)
00401222        goto 48 @ 0x401225
00401260        0x401580(1, 0)
00401268        var_8_3 = 0xfffffffe
0040126f        eax_13 = esi_3
00401271        ecx_4 = ExceptionList
00401274        fsbase->NtTib.ExceptionList = ecx_4
0040127b        ecx_5 = var_38
00401282        return eax_13
00401257        0x401cd8()
00401257        goto 74 @ 0x401260
"""

MSVC86_THUNKS = (
    (0x401C78, 0x402024, "__current_exception"), (0x401C7E, 0x402028, "__current_exception_context"),
    (0x401C84, 0x40202C, "_except_handler4_common"), (0x401C8A, 0x402054, "_seh_filter_exe"),
    (0x401C90, 0x402078, "_set_app_type"), (0x401C96, 0x402044, "__setusermatherr"),
    (0x401C9C, 0x402060, "_configure_narrow_argv"), (0x401CA2, 0x40205C, "_initialize_narrow_environment"),
    (0x401CA8, 0x40204C, "_get_initial_narrow_environment"), (0x401CAE, 0x402050, "_initterm"),
    (0x401CB4, 0x402094, "_initterm_e"), (0x401CBA, 0x402058, "exit"), (0x401CC0, 0x40207C, "_exit"),
    (0x401CC6, 0x4020A0, "_set_fmode"), (0x401CCC, 0x402064, "__p___argc"), (0x401CD2, 0x402068, "__p___argv"),
    (0x401CD8, 0x40206C, "_cexit"), (0x401CDE, 0x402070, "_c_exit"),
    (0x401CE4, 0x402074, "_register_thread_local_exe_atexit_callback"),
)

MSVC86_WINMAIN_SEH = """
00401103        var_8 = 0xfffffffe
00401105        var_c = 0x4024b8
0040110a        var_10 = 0x401930
0040110f        eax = fsbase->NtTib.ExceptionList
00401115        ExceptionList = eax
0040111c        __security_cookie_1 = [0x403040].d
00401121        var_c_1 = var_c ^ __security_cookie_1
00401124        eax_1 = __security_cookie_1 ^ &__saved_ebp
00401126        var_38 = eax_1
0040112a        fsbase->NtTib.ExceptionList = &ExceptionList
00401130        var_1c = &var_38
00401135        eax_2 = 0x401390(1)
0040113f        if (eax_2 == 0) then 13 @ 0x4012c9 else 15 @ 0x401145
004012c9        0x4017b0(7)
004012c9        noreturn
00401145        ebx = 0
00401147        var_1d = 0
0040114a        var_8_1 = 0
00401151        eax_3 = 0x401350()
00401156        var_28 = eax_3
00401159        eax_4 = [0x4030a0].d
00401161        if (eax_4 == 1) then 22 @ 0x4012d0 else 24 @ 0x401169
004012d0        0x4017b0(7)
004012d0        noreturn
00401169        if (eax_4 != 0) then 25 @ 0x4011c7 else 28 @ 0x40116b
004011c7        ebx = 1
004011c9        var_1d_1 = 1
004011c9        goto 31 @ 0x4011cc
0040116b        [0x4030a0].d = 1
0040117f        eax_5 = 0x401cfa(0x4020c4, 0x4020d0)
00401189        if (eax_5 == 0) then 35 @ 0x4011b3 else 38 @ 0x40118b
004011cc        var_3c = var_28:0.b
004011cf        0x401560(var_3c)
004011d7        0x401790()
004011e1        if ([0x4030f4].d == 0) then 44 @ 0x401202 else 46 @ 0x4011e4
004011b3        0x401cf4(0x4020b8, 0x4020c0)
004011bb        [0x4030a0].d = 2
004011c5        goto 31 @ 0x4011cc
0040118b        var_8_2 = 0xfffffffe
00401192        eax_6 = 0xff
00401197        ecx_1 = ExceptionList
0040119a        fsbase->NtTib.ExceptionList = ecx_1
004011a1        ecx_2 = var_38
004011a8        return 0xff
00401202        0x4017a0()
0040120c        if ([0x4030f0].d == 0) then 48 @ 0x401225 else 59 @ 0x40120f
004011e4        eax_7 = 0x401480(0x4030f4)
004011ee        if (eax_7 == 0) then 44 @ 0x401202 else 61 @ 0x4011f0
00401225        eax_9 = 0x4017c0()
0040122a        esi_2 = zx.d(eax_9)
0040122d        eax_10 = 0x401cee()
00401232        var_3c_2 = esi_2
00401233        var_40 = eax_10
00401234        var_44 = 0
00401236        var_48 = 0x400000
0040123b        _Except = 0x401000(var_40, var_3c_2)
00401240        esi_3 = _Except
00401242        eax_11 = 0x401810()
00401249        if (eax_11 == 0) then 66 @ 0x4012d5 else 69 @ 0x401251
0040120f        eax_8 = 0x401480(0x4030f0)
00401219        if (eax_8 == 0) then 48 @ 0x401225 else 70 @ 0x40121b
004011f0        esi_1 = [0x4030f4].d
004011f8        ecx_3 = esi_1
004011fa        0x401730()
00401200        esi_1(0, 2, 0)
00401200        goto 44 @ 0x401202
004012d5        var_3c_3 = esi_3
004012d6        0x401d00(var_3c_3)
004012d6        noreturn
00401251        if (ebx != 0) then 73 @ 0x40125c else 80 @ 0x401253
0040121b        var_3c_1 = [0x4030f0].d
0040121d        0x401d1e(var_3c_1)
00401222        goto 48 @ 0x401225
0040125c        0x401580(1, 0)
00401264        var_8_3 = 0xfffffffe
0040126b        eax_12 = esi_3
0040126d        ecx_4 = ExceptionList
00401270        fsbase->NtTib.ExceptionList = ecx_4
00401277        ecx_5 = var_38
0040127e        return eax_12
00401253        0x401d12()
00401253        goto 73 @ 0x40125c
"""

MSVC86_WINMAIN_THUNKS = (
    (0x401CB8, 0x402030, "__current_exception"), (0x401CBE, 0x402034, "__current_exception_context"),
    (0x401CC4, 0x402038, "memset"), (0x401CCA, 0x40203C, "_except_handler4_common"),
    (0x401CD0, 0x402080, "_seh_filter_exe"), (0x401CD6, 0x40205C, "_set_app_type"),
    (0x401CDC, 0x402054, "__setusermatherr"), (0x401CE2, 0x40207C, "_configure_narrow_argv"),
    (0x401CE8, 0x40206C, "_initialize_narrow_environment"), (0x401CEE, 0x40209C, "_get_narrow_winmain_command_line"),
    (0x401CF4, 0x402084, "_initterm"), (0x401CFA, 0x402060, "_initterm_e"), (0x401D00, 0x402064, "exit"),
    (0x401D06, 0x402068, "_exit"), (0x401D0C, 0x4020A4, "_set_fmode"), (0x401D12, 0x402070, "_cexit"),
    (0x401D18, 0x402074, "_c_exit"), (0x401D1E, 0x402078, "_register_thread_local_exe_atexit_callback"),
)

_MSVC86_IMPORTS = ("USER32.dll", "VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                   "api-ms-win-crt-stdio-l1-1-0.dll", "KERNEL32.dll")


def msvc_x86(*, winmain=False):
    raw = raw_view(build_pe(bits=32, machine=0x14C, entry_rva=0x12F0, image_base=0x400000,
                            imports=_MSVC86_IMPORTS if winmain else _MSVC86_IMPORTS[1:], subsystem=2 if winmain else 3))
    bv = _view(0x5000, start=0x400000, view_type="PE", raw=raw, entry=0x4012F0, arch="x86", address_size=4,
               filename="hello_msvc_x86_winmain.exe" if winmain else "hello_msvc_x86.exe",
               segments=[(0x400000, 0x401000, READONLY), (0x401000, 0x402000, CODE), (0x402000, 0x403000, READONLY),
                         (0x403000, 0x404000, DATA), (0x404000, 0x405000, READONLY)])
    _import_thunks(bv, MSVC86_WINMAIN_THUNKS if winmain else MSVC86_THUNKS)
    mlil_text.function(bv, 0x4012F0, MSVC86_START, name="_start")
    mlil_text.function(bv, 0x401100, MSVC86_WINMAIN_SEH if winmain else MSVC86_SEH,
                       stack=("var_8", "var_c", "var_10", "var_1c", "var_1d", "var_28", "var_38", "var_3c",
                              "var_3c_1", "var_3c_2", "var_3c_3", "var_40", "var_44", "var_48", "__saved_ebp"))
    _empty(bv, (MSVC86_MAIN, 0x401350, 0x401390, 0x401480, 0x401560, 0x401580, 0x401600, 0x401730, 0x401790,
                0x4017A0, 0x4017B0, 0x4017C0, 0x4017D0, 0x401810), {0x401560: "___scrt_release_startup_lock"})
    return bv


# --------------------------------------------------------------------------- MSVC x64 Debug: ILT thunks

DEBUG_MAIN = 0x140011570
DEBUG_J_MAIN = 0x1400111E0

DEBUG_START = """
140011037        return 0x140011a30() __tailcall
"""

DEBUG_MAINCRTSTARTUP = """
140011a30        arg_8 = rcx
140011a39        rax = 0x140011700()
140011a42        return rax
"""

DEBUG_COMMON_MAIN = """
140011704        0x140011177()
140011709        rax = 0x140011720()
140011712        return rax
"""

DEBUG_SEH = """
140011729        rax = 0x14001117c(1)
14001172e        rax_1 = zx.d(rax)
140011733        if (rax_1 != 0) then 3 @ 0x140011740 else 7 @ 0x14001173a
140011740        var_48 = 0
140011745        rax_2 = 0x14001111d()
14001174a        var_47 = rax_2
140011755        if ([0x1400191f0].d != 1) then 9 @ 0x14001176b else 10 @ 0x14001175c
14001173a        0x140011131(7)
14001173a        noreturn
14001176b        if ([0x1400191f0].d != 0) then 12 @ 0x1400117b7 else 14 @ 0x14001176d
14001175c        0x140011131(7)
14001175c        noreturn
1400117b7        var_48 = 1
1400117b7        goto 17 @ 0x1400117bc
14001176d        [0x1400191f0].d = 1
140011785        rax_3 = 0x1400110ff(0x140017330, 0x140017660)
14001178c        if (rax_3 == 0) then 21 @ 0x1400117a6 else 24 @ 0x14001178e
1400117bc        rcx = var_47
1400117c1        0x14001123a(rcx)
1400117c6        0x1400111cc()
1400117d9        if ([0x1400192b8].q == 0) then 26 @ 0x140011819 else 28 @ 0x1400117e0
1400117a6        0x140011172(0x140017000, 0x140017220)
1400117ab        [0x1400191f0].d = 2
1400117b5        goto 17 @ 0x1400117bc
14001178e        rax_4 = 0xff
140011793        return 0x1400118c1() __tailcall
140011819        0x140011005()
14001182c        if ([0x1400192a0].q == 0) then 31 @ 0x14001184d else 36 @ 0x140011833
1400117e0        rax_5 = 0x1400110dc(0x1400192b8)
1400117e5        rax_6 = zx.d(rax_5)
1400117ea        if (rax_6 == 0) then 26 @ 0x140011819 else 39 @ 0x1400117f1
14001184d        return_code = 0x140011970()
140011852        var_40 = return_code
140011856        rax_12 = 0x140011104()
14001185b        rax_13 = zx.d(rax_12)
140011860        if (rax_13 != 0) then 46 @ 0x14001186c else 48 @ 0x140011862
140011833        rax_10 = 0x1400110dc(0x1400192a0)
140011838        rax_11 = zx.d(rax_10)
14001183d        if (rax_11 == 0) then 31 @ 0x14001184d else 51 @ 0x140011844
1400117f1        rax_7 = [0x1400192b8].q
1400117f4        var_20_1 = rax_7
1400117f9        rax_8 = var_20_1
1400117fe        var_18_1 = rax_8
14001180d        rax_9 = var_18_1
140011812        rax_9(0, 2, 0)
140011818        goto 26 @ 0x140011819
14001186c        rax_14 = zx.d(var_48)
140011873        if (rax_14 != 0) then 54 @ 0x14001187d else 59 @ 0x140011875
140011862        rcx_3 = var_40
140011866        0x14001109b(rcx_3)
14001186b        goto 46 @ 0x14001186c
140011844        rcx_1 = [0x1400192a0].q
140011847        0x140011203(rcx_1)
14001184c        goto 31 @ 0x14001184d
14001187d        FORCE_VER(rcx_4 = rcx_2, PartialAccessAnalysis)
14001187d        rcx_4 = 1
14001187f        0x14001112c(rcx_4, 0)
140011884        rax_15 = zx.q(var_40)
140011888        return 0x1400118c1() __tailcall
140011875        0x140011267()
14001187a        goto 54 @ 0x14001187d
"""

DEBUG_INVOKE_MAIN = """
140011974        rax = 0x1400111f4()
140011979        var_20 = rax
14001197e        rax_1 = 0x1400111a9()
140011983        rax_2 = [rax_1].q
140011986        var_18 = rax_2
14001198b        rax_3 = 0x140011285()
140011990        rax_4 = [rax_3].d
140011992        var_28 = rax_4
140011996        r8 = var_20
14001199b        rdx = var_18
1400119a0        rcx = var_28
1400119a4        rax_5 = 0x1400111e0(rcx)
1400119ad        return rax_5
"""

DEBUG_MAIN_BODY = """
140011570        arg_10 = rdx
140011575        arg_8 = arg1
14001158a        puts("hello")
140011595        if (arg_8 s<= 1) then 4 @ 0x1400115a0 else 6 @ 0x140011597
1400115a0        var_18 = 0
1400115a0        goto 8 @ 0x1400115a7
140011597        var_18 = 1
14001159e        goto 8 @ 0x1400115a7
1400115a7        rax = zx.q(var_18)
1400115af        return rax
"""

#: Import thunks (jmp [rip+disp]) at 0x140013adb, 6 bytes apart, as (thunk, IAT slot, import).
DEBUG_IMPORT_THUNKS = (
    (0x140013ADB, 0x14001C000, "QueryPerformanceCounter"), (0x140013B23, 0x14001C158, "puts"),
    (0x140013B47, 0x14001C148, "_get_initial_narrow_environment"), (0x140013B4D, 0x14001C1F8, "_initterm"),
    (0x140013B53, 0x14001C160, "_initterm_e"), (0x140013B59, 0x14001C168, "exit"), (0x140013B5F, 0x14001C170, "_exit"),
    (0x140013B6B, 0x14001C180, "__p___argc"), (0x140013B71, 0x14001C188, "__p___argv"),
    (0x140013B77, 0x14001C190, "_cexit"), (0x140013B7D, 0x14001C198, "_c_exit"),
    (0x140013B83, 0x14001C1A0, "_register_thread_local_exe_atexit_callback"),
)
#: Incremental-linking jump thunks (jmp target) with Binary Ninja's names, as (thunk, target, target name).
DEBUG_ILT = (
    (0x1400111F4, 0x140013B47, ""), (0x1400111A9, 0x140013B71, ""), (0x140011285, 0x140013B6B, ""),
    (0x14001109B, 0x140013B59, ""), (0x140011267, 0x140013B77, ""), (0x140011172, 0x140013B4D, ""),
    (0x1400110FF, 0x140013B53, ""), (0x140011203, 0x140013B83, ""), (DEBUG_J_MAIN, DEBUG_MAIN, "main"),
    (0x140011177, 0x140012360, "__security_init_cookie"), (0x14001117C, 0x140011E40, "__scrt_initialize_crt"),
    (0x14001111D, 0x140011C10, "__scrt_acquire_startup_lock"),
    (0x14001123A, 0x1400120A0, "__scrt_release_startup_lock"),
    (0x1400110DC, 0x140011FF0, "__scrt_is_nonwritable_in_current_image"),
    (0x14001112C, 0x1400120E0, "__scrt_uninitialize_crt"), (0x140011104, 0x140012670, ""),
    (0x140011131, 0x1400125C0, ""), (0x1400111CC, 0x140012580, ""), (0x140011005, 0x140012590, ""),
)


def msvc_x64_debug():
    raw = raw_view(build_pe(entry_rva=0x11037, image_base=0x140000000,
                            imports=("VCRUNTIME140D.dll", "ucrtbased.dll", "KERNEL32.dll")))
    bv = _view(0x1D000, start=0x140000000, view_type="PE", raw=raw, entry=0x140011037,
               filename="hello_msvc_x64_debug.exe",
               segments=[(0x140000000, 0x140001000, READONLY), (0x140011000, 0x140016000, CODE),
                         (0x140016000, 0x140019000, READONLY), (0x140019000, 0x14001A000, DATA),
                         (0x14001C000, 0x14001D000, READONLY)])
    _import_thunks(bv, DEBUG_IMPORT_THUNKS)
    mlil_text.function(bv, DEBUG_MAIN, DEBUG_MAIN_BODY, name="main", params=("arg1",),
                       imports={"puts": 0x14001C158}, stack=("arg_8", "arg_10", "var_18"))
    for thunk, target, target_name in DEBUG_ILT:
        if bv.get_function_at(target) is None:
            bv.add_fake_function(target, name=target_name or None, instructions=[])
        argument = bn.Variable("arg1")  # j_main passes main's parameter (the others pass none that matters here)
        params = [argument] if target == DEBUG_MAIN else []
        bv.add_fake_function(thunk, name=f"j_{bv.get_function_at(target).name}", params=params, instructions=[
            mlil_call(thunk, mlil_const_ptr(target), [bn.mlil_var(argument)] if params else [], tail=True)])
    mlil_text.function(bv, 0x140011037, DEBUG_START, name="_start")
    mlil_text.function(bv, 0x140011A30, DEBUG_MAINCRTSTARTUP, stack=("arg_8",))
    mlil_text.function(bv, 0x140011700, DEBUG_COMMON_MAIN)
    mlil_text.function(bv, 0x140011720, DEBUG_SEH, stack=("var_18_1", "var_20_1", "var_40", "var_47", "var_48"))
    mlil_text.function(bv, 0x140011970, DEBUG_INVOKE_MAIN, name="?invoke_main@@YAHXZ",
                       stack=("var_18", "var_20", "var_28"))
    bv.get_function_at(0x140011970)._symbol.short_name = "invoke_main"
    _empty(bv, (0x1400118C1,))
    return bv


# --------------------------------------------------------------------------- msvcrt.dll, x86 (Windows SDK uuidgen.exe)

UUIDGEN_MAIN = 0x401980

UUIDGEN_START = """
00402320        0x4025f9()
00402325        return 0x4020f9() __tailcall
"""

UUIDGEN_TMAIN = """
004020f9        __saved_ebp_1 = 0xc
004020fb        var_8 = 0x4028d0
00402100        goto 3
00402100        goto 4 @ 0x4026bc
004026bc        var_10 = 0x402720
004026c1        ExceptionList = fsbase->NtTib.ExceptionList
004026d9        __security_cookie_1 = [0x403040].d
004026de        var_8_4 = 0x4028d0 ^ __security_cookie_1
004026e1        eax_5 = __security_cookie_1 ^ &__saved_ebp
004026e3        var_30 = eax_5
004026e4        var_1c = &var_30
004026e7        var_34_2 = 0x402105
004026ea        eax_6 = var_8_4
004026ed        var_8_5 = 0xfffffffe
004026f4        var_c = eax_6
004026fa        fsbase->NtTib.ExceptionList = &ExceptionList
00402100        goto 17 @ 0x402107
00402107        var_8_1 = 0
0040210a        eax = fsbase->NtTib.Self
00402110        StackBase = eax->NtTib.StackBase
00402113        edi = nullptr
00402113        goto 22 @ 0x40211a
0040211a        ecx_1 = StackBase
0040211c        eax_1 = 0
0040211e        if (0 == [0x4033f4].d) then 25 else 27
0040211e        [0x4033f4].d = ecx_1
0040211e        goto 29 @ 0x402124
0040211e        eax_1 = [0x4033f4].d
0040211e        goto 29 @ 0x402124
00402124        if (eax_1 == 0) then 30 @ 0x402140 else 31 @ 0x402128
00402140        goto 32 @ 0x402147
00402128        if (eax_1 != StackBase) then 33 @ 0x402136 else 35 @ 0x40212d
00402147        if ([0x4033f8].d != 1) then 37 @ 0x402159 else 38 @ 0x40214b
00402136        Sleep(0x3e8)
0040213c        goto 22 @ 0x40211a
0040212d        edi = 1
0040212f        goto 32 @ 0x402147
00402159        if ([0x4033f8].d != 0) then 41 @ 0x402187 else 43 @ 0x40215b
0040214b        0x402476(0x1f)
00402150        ecx_2 = 0x1f
00402151        goto 47 @ 0x402193
00402187        [0x4030a4].d = 1
00402187        goto 47 @ 0x402193
0040215b        [0x4033f8].d = 1
0040216b        eax_2 = 0x402278(edi, 0x4010d8, 0x4010e4)
00402171        ecx_3 = 0x4010e4
00402174        if (eax_2 == 0) then 47 @ 0x402193 else 48 @ 0x402176
00402193        if ([0x4033f8].d != 1) then 51 @ 0x4021b2 else 52 @ 0x40219f
00402176        var_8_2 = 0xfffffffe
0040217d        result = 0xff
00402182        goto 56 @ 0x402262
004021b2        if (edi != 0) then 60 @ 0x4021c4 else 61 @ 0x4021bb
0040219f        0x4026b0(0x4010cc, 0x4010d4)
004021a5        ecx_4 = 0x4010d4
004021a6        [0x4033f8].d = 2
004021a6        goto 51 @ 0x4021b2
00402262        ecx_7 = ExceptionList
00402265        fsbase->NtTib.ExceptionList = ecx_7
0040226c        ecx_8 = var_30
00402271        return result
004021c4        if ([0x4033fc].d == 0) then 65 @ 0x4021e9 else 71 @ 0x4021cb
004021bb        temp0_1 = [0x4033f4].d
004021bb        [0x4033f4].d = 0
004021bb        eax_3 = temp0_1
004021bb        goto 60 @ 0x4021c4
004021e9        var_34_1 = [0x4030b0].d
004021ef        var_38_2 = [0x4030ac].d
004021f5        var_3c_1 = [0x4030a8].d
004021fb        result = 0x401980(var_3c_1, var_38_2)
00402203        [0x4030a0].d = 0
0040220f        if ([0x4030b8].d != 0) then 74 @ 0x40224e else 75 @ 0x402212
004021cb        eax_4 = 0x4024f0(0x4033fc)
004021d0        ecx_5 = 0x4033fc
004021d3        if (eax_4 == 0) then 65 @ 0x4021e9 else 77 @ 0x4021d5
0040224e        if ([0x4030a4].d != 0) then 84 @ 0x40225b else 86 @ 0x402250
00402212        exit(0)
00402212        noreturn
004021d5        var_34 = 0
004021d6        var_38_1 = 2
004021d9        esi = [0x4033fc].d
004021df        ecx_6 = esi
004021e1        0x4028a0(nullptr)
004021e7        esi()
004021e7        goto 65 @ 0x4021e9
0040225b        var_8_3 = 0xfffffffe
0040225b        goto 56 @ 0x402262
00402250        _cexit()
00402256        result = [0x4030a0].d
00402256        goto 84 @ 0x40225b
"""


def uuidgen_x86():
    raw = raw_view(build_pe(bits=32, machine=0x14C, entry_rva=0x2320, image_base=0x400000,
                            imports=("msvcrt.dll", "KERNEL32.dll", "RPCRT4.dll", "api-ms-win-core-synch-l1-2-0.dll")))
    bv = _view(0x5000, start=0x400000, view_type="PE", raw=raw, entry=0x402320, arch="x86", address_size=4,
               filename="uuidgen.exe",
               segments=[(0x400000, 0x401000, READONLY), (0x401000, 0x403000, CODE), (0x403000, 0x404000, DATA),
                         (0x404000, 0x405000, READONLY)])
    _import_thunks(bv, ((0x4026B0, 0x404050, "_initterm"), (0x402476, 0x404090, "_amsg_exit")))
    iat = _iat(bv, {"Sleep": 0x404028, "_cexit": 0x404064, "exit": 0x40408C})
    mlil_text.function(bv, 0x402320, UUIDGEN_START, name="_start")
    mlil_text.function(bv, 0x4020F9, UUIDGEN_TMAIN, imports=iat,
                       stack=("var_8", "var_c", "var_10", "var_1c", "var_30", "var_34", "var_34_1", "var_34_2",
                              "var_38_1", "var_38_2", "var_3c_1", "__saved_ebp", "__saved_ebp_1"))
    _empty(bv, (UUIDGEN_MAIN, 0x402278, 0x4024F0, 0x4025F9, 0x4028A0), {0x4028A0: "_guard_check_icall"})
    return bv




# --------------------------------------------------------------------------- MSVC ARM64 (Windows SDK extidgen.exe)

ARM64_MAIN = 0x140001220

ARM64_START = """
1400016fc        0x140001a98()
140001700        x0 = 0x140001548()
14000170c        return x0
"""

ARM64_SEH = """
140001560        x0 = 0x1400017b0(1)
140001564        x8 = zx.d(x0)
140001568        if (x8 == 0) then 3 @ 0x1400016c8 else 6 @ 0x14000156c
1400016c8        x0_14 = 7
1400016cc        0x140001c40()
1400016cc        noreturn
14000156c        x21 = 0
140001570        var_30 = 0
140001574        x0_1 = 0x140001750(x18)
140001578        x20 = x0_1
140001580        __scrt_current_native_startup_state_1 = [0x1400050a0].d
140001588        if (__scrt_current_native_startup_state_1 == 1) then 12 @ 0x1400016d0 else 15 @ 0x14000158c
1400016d0        x0_15 = 7
1400016d4        0x140001c40()
1400016d4        noreturn
14000158c        if (__scrt_current_native_startup_state_1 != 0) then 16 @ 0x1400015d8 else 19 @ 0x140001594
1400015d8        x21 = 1
1400015dc        var_30_1 = 1
1400015dc        goto 22 @ 0x1400015e0
140001594        [0x1400050a0].d = 1
1400015a8        x0_2 = 0x140001e88(0x140004180, 0x1400041a8)
1400015ac        if (x0_2 == 0) then 27 @ 0x1400015c8 else 30 @ 0x1400015b0
1400015e0        x0_4 = x20
1400015e4        0x140001990(x0_4)
1400015e8        0x140001c20()
1400015f0        x8_1 = [0x140005538].q
1400015f4        if (x8_1 == 0) then 32 @ 0x140001620 else 35 @ 0x1400015f8
1400015c8        0x140001e7c(0x140004168, 0x140004178)
1400015d0        [0x1400050a0].d = 2
1400015d4        goto 22 @ 0x1400015e0
1400015b0        x0_3 = 0xff
1400015b4        goto 38 @ 0x1400016c4
140001620        0x140001c30()
140001628        x8_4 = [0x140005530].q
14000162c        if (x8_4 == 0) then 39 @ 0x140001644 else 52 @ 0x140001630
1400015f8        x0_5 = 0x1400018b8(0x140005538)
1400015fc        x8_2 = zx.d(x0_5)
140001600        if (x8_2 == 0) then 32 @ 0x140001620 else 55 @ 0x140001604
1400016c4        return x0_3
140001644        x0_8 = 0x140001f24()
140001648        x20_1 = x0_8
14000164c        x0_9 = 0x140001ec4()
140001650        x19_1 = [x0_9].q
140001654        x0_10 = 0x140001eb8()
140001658        x0_11 = zx.q([x0_10].d)
14000165c        x2_1 = x20_1
140001660        x1_1 = x19_1
140001664        x0_12 = 0x140001220()
140001668        x19_2 = x0_12
14000166c        x0_13 = 0x140001c60()
140001670        x8_6 = zx.d(x0_13)
140001674        if (x8_6 == 0) then 60 @ 0x1400016d8 else 65 @ 0x140001678
140001630        x0_6 = 0x1400018b8(0x140005530)
140001634        x8_5 = zx.d(x0_6)
140001638        if (x8_5 == 0) then 39 @ 0x140001644 else 66 @ 0x14000163c
140001604        x8_3 = [0x140005538].q
140001614        x15_1 = x8_3
140001618        x15_2 = 0x140003010(0, 2, 0)
14000161c        x15_2()
14000161c        goto 32 @ 0x140001620
1400016d8        x0_16 = zx.q(x19_2)
1400016dc        0x140001f84(x0_16)
1400016e0        x0_17 = zx.q(x19_2)
1400016e4        0x140001f18(x0_17)
1400016e8        trap(0xf000)
140001678        if (x21 != 0) then 69 @ 0x140001688 else 72 @ 0x14000167c
14000163c        x0_7 = [0x140005530].q
140001640        0x140001ea0(x0_7)
140001640        goto 39 @ 0x140001644
140001688        0x1400019d0(1, 0)
14000168c        x0_3 = zx.q(x19_2)
140001690        goto 38 @ 0x1400016c4
14000167c        0x140001ee8()
14000167c        goto 69 @ 0x140001688
"""

#: The functions the start-up code calls, with the names Binary Ninja showed (from Microsoft's public symbols;
#: the import stubs are adrp/ldr/br sequences named after their imports).
ARM64_NAMES = {
    0x140001220: "main", 0x140001548: "__scrt_common_main_seh", 0x140001750: "__scrt_acquire_startup_lock",
    0x1400017B0: "__scrt_initialize_crt", 0x1400018B8: "__scrt_is_nonwritable_in_current_image",
    0x140001990: "__scrt_release_startup_lock", 0x1400019D0: "__scrt_uninitialize_crt",
    0x140001A98: "__security_init_cookie", 0x140001C20: "__scrt_get_dyn_tls_init_callback",
    0x140001C30: "__scrt_get_dyn_tls_dtor_callback", 0x140001C40: "__scrt_fastfail",
    0x140001C60: "__scrt_is_managed_app", 0x140003010: "_guard_check_icall$thunk$15021643654165956172",
}
ARM64_STUBS = {
    0x140001E7C: "_initterm", 0x140001E88: "_initterm_e", 0x140001EA0: "_register_thread_local_exe_atexit_callback",
    0x140001EB8: "__p___argc", 0x140001EC4: "__p___argv", 0x140001EE8: "_cexit", 0x140001F18: "_exit",
    0x140001F24: "_get_initial_narrow_environment", 0x140001F84: "_o_exit",
}


def msvc_arm64(*, stripped=False):
    raw = raw_view(build_pe(machine=0xAA64, entry_rva=0x16F0, image_base=0x140000000,
                            imports=("api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-private-l1-1-0.dll",
                                     "KERNEL32.dll", "RPCRT4.dll")))
    bv = _view(0x9160, start=0x140000000, view_type="PE", raw=raw, entry=0x1400016F0, arch="aarch64",
               filename="extidgen.exe",
               segments=[(0x140000000, 0x140000400, READONLY), (0x140001000, 0x140004000, CODE),
                         (0x140004000, 0x140005000, READONLY), (0x140005000, 0x140006000, DATA),
                         (0x140006000, 0x140009000, READONLY)])
    names = {} if stripped else ARM64_NAMES  # stripped: Binary Ninja names only the import stubs
    mlil_text.function(bv, 0x1400016F0, ARM64_START, name=None if stripped else "mainCRTStartup")
    mlil_text.function(bv, 0x140001548, ARM64_SEH, name=names.get(0x140001548), stack=("var_30", "var_30_1"))
    _empty(bv, [a for a in ARM64_NAMES if a != 0x140001548], names)
    _empty(bv, ARM64_STUBS, ARM64_STUBS)
    return bv


# --------------------------------------------------------------------------- Mach-O with LC_MAIN

MACHO_MAIN = 0x100000590


def macho_header(arch="x86_64"):
    parts = real_macho.MACHO_X86_64_HEADER if arch == "x86_64" else real_macho.MACHO_ARM64_HEADER
    return zlib.decompress(b64decode("".join(parts) if isinstance(parts, tuple) else parts))


MACHO_MAIN_BODY = """
10000059d        _puts("hello")
1000005b3        return zx.q(arg1 s> 1)
"""


def macho_x86_64():
    bv = _view(0x4150, start=0x100000000, view_type="Mach-O", raw=raw_view(macho_header()), entry=MACHO_MAIN,
               filename="hello_macho_x86_64",
               segments=[(0x100000000, 0x100002000, CODE), (0x100002000, 0x100004000, DATA),
                         (0x100004000, 0x100004110, READONLY)])
    bv.add_fake_function(0x1000005B4, name="_puts", symbol_type=SymbolType.ImportedFunctionSymbol, instructions=[])
    mlil_text.function(bv, MACHO_MAIN, MACHO_MAIN_BODY, name="_main", params=("arg1",))
    return bv


# --------------------------------------------------------------------------- clang-cl /MD (lld-link)

CLANGCL_MAIN = 0x140001000

CLANGCL_START = """
1400012a4        0x140001530()
1400012ad        return 0x140001120() __tailcall
"""

CLANGCL_SEH = """
140001134        rax = 0x140001420(1)
14000113b        if (rax == 0) then 2 @ 0x14000127f else 4 @ 0x140001141
14000127f        0x140001740(7)
14000127f        noreturn
140001141        rsi = 0
140001144        var_18 = 0
140001149        rax_1 = 0x1400013a0()
14000114e        rbx = rax_1
140001151        rcx = [0x1400030b8].d
14000115a        if (rcx == 1) then 10 @ 0x14000128a else 12 @ 0x140001162
14000128a        0x140001740(7)
14000128a        noreturn
140001162        if (rcx != 0) then 13 @ 0x1400011ae else 16 @ 0x140001164
1400011ae        rsi = 1
1400011b1        var_18_1 = 1
1400011b1        goto 19 @ 0x1400011b6
140001164        [0x1400030b8].d = 1
14000117c        rax_2 = 0x140001ca0(0x1400021a8, 0x1400021c0)
140001183        if (rax_2 == 0) then 23 @ 0x14000119d else 26 @ 0x140001185
1400011b6        rcx_1 = rbx
1400011b9        0x1400013f0(rcx_1)
1400011be        0x1400016a0()
1400011ca        if ([0x140003128].q == 0) then 28 @ 0x1400011eb else 30 @ 0x1400011cf
14000119d        0x140001c90(0x140002190, 0x1400021a0)
1400011a2        [0x1400030b8].d = 2
1400011ac        goto 19 @ 0x1400011b6
140001185        rax_3 = 0xff
14000118a        goto 32 @ 0x140001279
1400011eb        0x1400016b0()
1400011f7        if ([0x140003130].q == 0) then 33 @ 0x14000120d else 45 @ 0x1400011fc
1400011cf        rax_4 = 0x140001300(0x140003128)
1400011d6        if (rax_4 == 0) then 28 @ 0x1400011eb else 47 @ 0x1400011e2
140001279        return rax_3
14000120d        rax_7 = 0x140001c60()
140001212        rdi_1 = rax_7
140001215        rax_8 = 0x140001bd0()
14000121a        rbx_1 = [rax_8].q
14000121d        rax_9 = 0x140001bc0()
140001222        r8_1 = rdi_1
140001225        rdx_1 = rbx_1
140001228        rcx_3 = [rax_9].d
14000122a        _Except = 0x140001000(rcx_3)
14000122f        rbx_2 = _Except
140001231        rax_10 = 0x1400016c0()
140001238        if (rax_10 == 0) then 50 @ 0x14000128f else 53 @ 0x14000123d
1400011fc        rax_6 = 0x140001300(0x140003130)
140001203        if (rax_6 == 0) then 33 @ 0x14000120d else 54 @ 0x140001205
1400011e2        rax_5 = [0x140003128].q
1400011e5        rax_5(0, 2, 0)
1400011e5        goto 28 @ 0x1400011eb
14000128f        rcx_6 = rbx_2
140001291        0x140001d10(rcx_6)
140001291        noreturn
14000123d        if (rsi != 0) then 57 @ 0x140001246 else 62 @ 0x14000123f
140001205        rcx_2 = [0x140003130].q
140001208        0x140001cc0(rcx_2)
140001208        goto 33 @ 0x14000120d
140001246        FORCE_VER(rcx_5 = rcx_4, PartialAccessAnalysis)
140001246        rcx_5 = 1
140001248        0x140001460(rcx_5, 0)
14000124d        rax_3 = zx.q(rbx_2)
14000124f        goto 32 @ 0x140001279
14000123f        0x140001c10()
14000123f        goto 57 @ 0x140001246
"""

#: lld-link's import thunks: jmp [rip+disp] padded with int3 to 16 bytes, as (thunk, IAT slot, import).
CLANGCL_THUNKS = (
    (0x140001BC0, 0x140002460, "__p___argc"), (0x140001BD0, 0x140002468, "__p___argv"),
    (0x140001C00, 0x140002470, "_c_exit"), (0x140001C10, 0x140002478, "_cexit"), (0x140001C50, 0x140002490, "_exit"),
    (0x140001C60, 0x140002498, "_get_initial_narrow_environment"), (0x140001C90, 0x1400024B0, "_initterm"),
    (0x140001CA0, 0x1400024B8, "_initterm_e"),
    (0x140001CC0, 0x1400024C8, "_register_thread_local_exe_atexit_callback"),
    (0x140001D10, 0x1400024E0, "exit"),
)


def clang_cl():
    raw = raw_view(build_pe(entry_rva=0x12A0, image_base=0x140000000,
                            imports=("VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                                     "api-ms-win-crt-stdio-l1-1-0.dll", "KERNEL32.dll")))
    bv = _view(0x6150, start=0x140000000, view_type="PE", raw=raw, entry=0x1400012A0, filename="hello_clangcl.exe",
               segments=[(0x140000000, 0x140000400, READONLY), (0x140001000, 0x140002000, CODE),
                         (0x140002000, 0x140003000, READONLY), (0x140003000, 0x140004000, DATA),
                         (0x140004000, 0x140006000, READONLY)])
    _import_thunks(bv, CLANGCL_THUNKS)
    mlil_text.function(bv, 0x1400012A0, CLANGCL_START, name="_start")
    mlil_text.function(bv, 0x140001120, CLANGCL_SEH, stack=("var_18", "var_18_1"))
    _empty(bv, (CLANGCL_MAIN, 0x140001300, 0x1400013A0, 0x1400013F0, 0x140001420, 0x140001460, 0x140001530,
                0x1400016A0, 0x1400016B0, 0x1400016C0, 0x140001740))
    return bv


# --------------------------------------------------------------------------- uClibc-ng and FreeBSD

UCLIBC_MAIN = 0x401070
UCLIBC_STATIC_MAIN = 0x4010B0
FREEBSD_MAIN = 0x2015F0
FREEBSD_STATIC_MAIN = 0x225650

UCLIBC_START = """
00401089        rbp = 0
0040108b        r9 = arg3
0040108e        rsi = __return_addr:0.d
0040108f        rdx = &argv
00401096        stack_end = stack_end_1
00401097        var_10 = &stack_end
004010ad        0x401040(0x401070, rsi, rdx, 0x401000, 0x401271, r9, var_10)
004010ad        noreturn
"""

UCLIBC_STATIC_START = """
004010c7        rbp = 0
004010c9        r9 = arg3
004010cc        rsi = __return_addr:0.d
004010cd        rdx = &arg_8
004010d4        var_8 = rax
004010d5        var_10 = &var_8
004010eb        0x4018d5(0x4010b0, rsi, rdx, 0x401000, 0x40bef1, r9, var_10)
004010eb        noreturn
"""

FREEBSD_START = """
00201574        rcx = arg2
00201577        rax = sx.q([arg1].d)
0020157a        rsi = arg1 + 8
0020157e        rdx = arg1 + (rax << 3) + 0x10
00201583        rdi = zx.q(rax.eax)
0020158f        0x2016a0(rdi, rsi, rdx, rcx, 0x2015f0)
00201594        breakpoint
"""

FREEBSD_STATIC_START = """
002255d4        rcx = arg2
002255d7        rax = sx.q([arg1].d)
002255da        rsi = arg1 + 8
002255de        rdx = arg1 + (rax << 3) + 0x10
002255e3        rdi = rax.eax
002255ef        0x225680(rdi, rsi, rdx, rcx, 0x225650, arg3, arg4)
002255f4        breakpoint
"""


def uclibc(*, static=False):
    """uClibc-ng 1.0 from the Bootlin x86-64 toolchain (gcc 15.3), -O2 -s, dynamic (PIE) and static."""
    if static:
        raw = raw_view(build_elf(e_type=2, entry=0x4010C7, interp=None, loads=(0x400000, 0x401000, 0x40C000, 0x418F60),
                                 dynamic=False))
        bv = _view(0x1D8D0, start=0x400000, view_type="ELF", raw=raw, entry=0x4010C7, filename="hello_uclibc_static",
                   segments=[(0x400000, 0x400268, READONLY), (0x401000, 0x40BEFF, CODE), (0x40C000, 0x417404, READONLY),
                             (0x418F60, 0x41D898, DATA)])
        mlil_text.function(bv, 0x4010C7, UCLIBC_STATIC_START, name="_start", params=("arg1", "arg2", "arg3"),
                           stack=("__return_addr", "arg_8", "var_8", "var_10"))
        bv.add_fake_function(0x4018D5, instructions=[], can_return=False)
        _empty(bv, (UCLIBC_STATIC_MAIN, 0x401000, 0x40BEF1))
        return bv
    raw = raw_view(build_elf(e_type=3, entry=0x1089, interp=b"/lib/ld64-uClibc.so.0",
                             loads=(0, 0x1000, 0x2000, 0x3E00)))
    bv = _view(0x40E0, start=0x400000, view_type="ELF", raw=raw, entry=0x401089, filename="hello_uclibc",
               segments=[(0x400000, 0x4005A0, READONLY), (0x401000, 0x40127F, CODE), (0x402000, 0x4020A8, READONLY),
                         (0x403E00, 0x404070, DATA)])
    bv.add_fake_function(0x401040, name="__uClibc_main", symbol_type=SymbolType.ImportedFunctionSymbol,
                         instructions=[])
    bv.add_fake_function(UCLIBC_MAIN, name="main", instructions=[])
    mlil_text.function(bv, 0x401089, UCLIBC_START, name="_start", params=("arg1", "arg2", "arg3"),
                       stack=("__return_addr", "argv", "stack_end", "stack_end_1", "var_10"))
    _empty(bv, (0x401000, 0x401271), {0x401000: "_init", 0x401271: "_fini"})
    return bv


def freebsd(*, static=False):
    """FreeBSD 15.0 (base.txz as the sysroot), clang 21 --target=x86_64-unknown-freebsd14 -fuse-ld=lld -O2 -s."""
    if static:
        raw = raw_view(build_elf(e_type=2, entry=0x2255D0, interp=None, loads=(0x200000, 0x2255D0, 0x2A92C0, 0x2AAD50),
                                 dynamic=False))
        bv = _view(0x1BC220, start=0x200000, view_type="ELF", raw=raw, entry=0x2255D0, filename="hello_freebsd_static",
                   segments=[(0x200000, 0x2245CC, READONLY), (0x2255D0, 0x2A82C0, CODE), (0x2A92C0, 0x2AA000, DATA),
                             (0x2AAD50, 0x3BC1EC, DATA)])
        mlil_text.function(bv, 0x2255D0, FREEBSD_STATIC_START, name="_start", params=("arg1", "arg2", "arg3", "arg4"))
        bv.add_fake_function(0x225680, instructions=[], can_return=False)
        _empty(bv, (FREEBSD_STATIC_MAIN,))
        return bv
    raw = raw_view(build_elf(e_type=2, entry=0x201570, interp=b"/libexec/ld-elf.so.1",
                             loads=(0x200000, 0x201570, 0x2026C0, 0x203800)))
    bv = _view(0x3880, start=0x200000, view_type="ELF", raw=raw, entry=0x201570, filename="hello_freebsd",
               segments=[(0x200000, 0x20056C, READONLY), (0x201570, 0x2016C0, CODE), (0x2026C0, 0x203000, DATA),
                         (0x203800, 0x203840, DATA)])
    bv.add_fake_function(0x2016A0, name="__libc_start1", symbol_type=SymbolType.ImportedFunctionSymbol,
                         instructions=[])
    mlil_text.function(bv, 0x201570, FREEBSD_START, name="_start", params=("arg1", "arg2"))
    _empty(bv, (FREEBSD_MAIN,))
    return bv


# --------------------------------------------------------------------------- Android (bionic), AArch64

ANDROID_MAIN = 0x401778
ANDROID_STATIC_MAIN = 0x21988C

ANDROID_START = """
00401678        SystemHintOp_BTI()
0040167c        fp = 0
00401680        lr = 0
00401684        x0 = &arg_0
00401688        noreturn 0x40168c(x0) __tailcall
"""

ANDROID_START_MAIN = """
004016bc        0x403a38(&structors, 0, 0x30)
004016c0        if (true) then 2 @ 0x4016d4 else 5 @ 0x4016cc
004016d4        x3 = &structors
004016e0        0x4017d0(arg1, nullptr, 0x401778, x3)
004016e0        noreturn
004016cc        var_30:0.q = 0x4039f0
004016cc        goto 2 @ 0x4016d4
"""

ANDROID_STATIC_START = """
002197c0        SystemHintOp_BTI()
002197c4        fp = 0
002197c8        lr = 0
002197cc        x0 = &arg_0
002197d0        return 0x2197d4(x0) __tailcall
"""

ANDROID_STATIC_START_MAIN = """
0021981c        var_40 = 0x2197c0
0021981c        var_38 = 0x267848
00219828        x3 = &var_40
00219834        var_30 = 0x2197c0
00219834        var_28 = 0
00219840        var_20 = 4
00219840        var_18 = 0
00219848        0x219e70(arg1, 0, 0x21988c, x3)
00219848        noreturn
"""


def android(*, static=False):
    """NDK r27c (clang 18) aarch64-linux-android30-clang -O2 -s: _start -> _start_main -> __libc_init."""
    if static:
        raw = raw_view(build_elf(machine=183, e_type=2, entry=0x2197C0, interp=None,
                                 loads=(0x200000, 0x2197C0, 0x267840, 0x269600), dynamic=False))
        bv = _view(0x85B00, start=0x200000, view_type="ELF", raw=raw, entry=0x2197C0, arch="aarch64",
                   filename="hello_android_static",
                   segments=[(0x200000, 0x21878C, READONLY), (0x2197C0, 0x266808, CODE), (0x267840, 0x269000, DATA),
                             (0x269600, 0x285AD0, DATA)])
        mlil_text.function(bv, 0x2197C0, ANDROID_STATIC_START, name="_start", stack=("arg_0",))
        mlil_text.function(bv, 0x2197D4, ANDROID_STATIC_START_MAIN, params=("arg1",),
                           stack=("var_18", "var_20", "var_28", "var_30", "var_38", "var_40"))
        bv.add_fake_function(0x219E70, instructions=[], can_return=False)
        _empty(bv, (ANDROID_STATIC_MAIN,))
        return bv
    raw = raw_view(build_elf(machine=183, e_type=3, entry=0x1678, interp=b"/system/bin/linker64",
                             loads=(0, 0x1678, 0x2840, 0x39F0)))
    bv = _view(0x3A60, start=0x400000, view_type="ELF", raw=raw, entry=0x401678, arch="aarch64",
               filename="hello_android",
               segments=[(0x400000, 0x400678, READONLY), (0x401678, 0x401810, CODE), (0x402840, 0x403000, DATA),
                         (0x4039F0, 0x403A10, DATA)])
    bv.add_fake_function(0x4017D0, name="__libc_init", symbol_type=SymbolType.ImportedFunctionSymbol,
                         instructions=[])
    bv.add_fake_function(ANDROID_MAIN, name="main", instructions=[])
    mlil_text.function(bv, 0x401678, ANDROID_START, name="_start", stack=("arg_0",))
    mlil_text.function(bv, 0x40168C, ANDROID_START_MAIN, params=("arg1",), stack=("structors", "var_30"))
    bv.add_fake_function(0x403A38, name="__builtin_memset", instructions=[])
    bv.get_function_at(0x40168C).can_return = False
    return bv


# --------------------------------------------------------------------------- Visual C++ 2005 (msvcr80.dll), x86

ASPNET_WMAIN = 0x1000302C

ASPNET_START = """
10004385        0x10003f82()
1000438a        return 0x10004131() __tailcall
"""

ASPNET_TMAIN = """
10004131        __saved_ebp_2 = 0x10
10004133        var_8 = 0x100051d8
10004138        goto 3
10004138        goto 4 @ 0x100046f8
100046f8        var_10 = 0x10004751
100046fd        ExceptionList = fsbase->NtTib.ExceptionList
10004715        ___security_cookie_1 = [0x1000700c].d
1000471a        var_8_4 = 0x100051d8 ^ ___security_cookie_1
1000471d        eax_10 = ___security_cookie_1 ^ &__saved_ebp
1000471f        var_34 = eax_10
10004720        var_1c = &var_34
10004723        var_38_2 = 0x1000413d
10004726        eax_11 = var_8_4
10004729        var_8_5 = 0xfffffffe
10004730        var_c = eax_11
10004736        fsbase->NtTib.ExceptionList = &ExceptionList
10004138        goto 17 @ 0x1000413f
1000413f        var_8_1 = 0
10004142        eax = fsbase->NtTib.Self
10004148        StackBase = eax->NtTib.StackBase
1000414b        var_20 = 0
1000414e        goto 22 @ 0x10004154
10004154        var_3c_1 = StackBase
10004156        eax_1 = _InterlockedCompareExchange@12(0x10007c78, var_3c_1, 0)
1000415e        if (eax_1 == 0) then 25 @ 0x1000417b else 26 @ 0x10004162
1000417b        goto 27 @ 0x1000417c
10004162        if (eax_1 != StackBase) then 29 @ 0x10004171 else 31 @ 0x10004167
1000417c        eax_2 = [0x10007c74].d
10004183        if (eax_2 != 1) then 33 @ 0x1000418f else 35 @ 0x10004187
10004171        _Sleep@4(0x3e8)
10004177        goto 22 @ 0x10004154
10004167        var_20 = 1
1000416a        goto 27 @ 0x1000417c
1000418f        eax_3 = [0x10007c74].d
10004196        if (eax_3 != 0) then 38 @ 0x100041c4 else 40 @ 0x10004198
10004187        0x1000449c(0x1f)
1000418c        ecx_1 = 0x1f
1000418d        goto 44 @ 0x100041ca
100041c4        [0x100073f0].d = 1
100041c4        goto 44 @ 0x100041ca
10004198        [0x10007c74].d = 1
100041a8        eax_4 = 0x100046f2(0x100011e8, 0x100011f8)
100041ae        ecx_2 = 0x100011f8
100041b1        if (eax_4 == 0) then 44 @ 0x100041ca else 46 @ 0x100041b3
100041ca        eax_6 = [0x10007c74].d
100041d1        if (eax_6 != 1) then 49 @ 0x100041f1 else 50 @ 0x100041dd
100041b3        var_8_2 = 0xfffffffe
100041ba        eax_5 = 0xff
100041bf        goto 54 @ 0x100042a1
100041f1        if (var_20 != 0) then 55 @ 0x10004201 else 56 @ 0x100041f5
100041dd        0x100046ec(0x100011cc, 0x100011e4)
100041e3        ecx_3 = 0x100011e4
100041e4        [0x10007c74].d = 2
100041e4        goto 49 @ 0x100041f1
100042a1        goto 58
10004201        if ([0x10007c84].d == 0) then 59 @ 0x1000421c else 68 @ 0x10004208
100041f5        _InterlockedExchange@8(0x10007c78, 0)
100041f5        goto 55 @ 0x10004201
100042a1        goto 71 @ 0x1000473d
1000421c        eax_8 = [0x100073d8].d
10004227        [___winitenv].d = eax_8
10004229        var_38 = [0x100073d8].d
1000422f        var_3c_2 = [0x100073dc].d
10004235        var_40_1 = [0x100073d4].d
1000423b        st0_1, status = 0x1000302c(var_40_1, var_3c_2)
1000423b        x87_r0 = st0_1
10004243        [0x100073ec].d = status
1000424e        if ([0x100073e0].d != 0) then 75 @ 0x1000428d else 76 @ 0x10004250
10004208        eax_7 = 0x10004630(0x10007c84)
1000420d        ecx_4 = 0x10007c84
10004210        if (eax_7 == 0) then 59 @ 0x1000421c else 79 @ 0x10004216
1000473d        ecx_5 = ExceptionList
10004740        fsbase->NtTib.ExceptionList = ecx_5
1000474f        __saved_ebp_1 = 0x100042a6
100042a1        goto 81 @ 0x100042a6
1000428d        if ([0x100073f0].d != 0) then 82 @ 0x10004295 else 85 @ 0x1000428f
10004250        var_38_1 = status
10004251        _exit(var_38_1)
10004251        noreturn
10004216        [0x10007c84].d(0, 2, 0)
10004216        goto 59 @ 0x1000421c
100042a6        return
10004295        var_8_3 = 0xfffffffe
1000429c        eax_9 = [0x100073ec].d
1000429c        goto 54 @ 0x100042a1
1000428f        __cexit()
1000428f        goto 82 @ 0x10004295
"""

#: The IAT slots called directly: Binary Ninja's names (from Microsoft's public symbols) and the imports' own names.
ASPNET_IAT = {
    "_InterlockedCompareExchange@12": (0x10001094, "InterlockedCompareExchange"),
    "_Sleep@4": (0x10001030, "Sleep"), "_InterlockedExchange@8": (0x100010C0, "InterlockedExchange"),
    "_exit": (0x10001128, "_exit"), "__cexit": (0x1000111C, "_cexit"),
}
#: (Binary Ninja's name, the name in a stripped copy: only the msvcr80.dll thunks keep theirs).
ASPNET_FUNCTIONS = {
    0x10003F82: ("___security_init_cookie", None), 0x10004131: ("__tmainCRTStartup", None),
    0x1000302C: ("_wmain", None), 0x1000449C: ("__amsg_exit", "_amsg_exit"),
    0x10004630: ("__IsNonwritableInCurrentImage", None), 0x100046EC: ("__initterm", "_initterm"),
    0x100046F2: ("__initterm_e", "_initterm_e"),
}


def aspnet_wp_x86(*, stripped=False):
    """aspnet_wp.exe of the .NET Framework (x86, from WinSxS): a native program built with Visual C++ 2005."""
    raw = raw_view(build_pe(bits=32, machine=0x14C, entry_rva=0x4385, image_base=0x10000000,
                            imports=("MSVCR80.dll", "KERNEL32.dll", "ADVAPI32.dll", "webengine.dll")))
    bv = _view(0x91E8, start=0x10000000, view_type="PE", raw=raw, entry=0x10004385, arch="x86", address_size=4,
               filename="aspnet_wp.exe",
               segments=[(0x10000000, 0x10000400, READONLY), (0x10001000, 0x10007000, CODE),
                         (0x10007000, 0x10008000, DATA), (0x10008000, 0x10009000, READONLY)])
    for text, (slot, import_name) in ASPNET_IAT.items():
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slot, import_name if stripped else text))
    mlil_text.function(bv, 0x10004385, ASPNET_START, name=None if stripped else "_wmainCRTStartup")
    mlil_text.function(bv, 0x10004131, ASPNET_TMAIN, name=None if stripped else "__tmainCRTStartup",
                       imports={text: slot for text, (slot, _name) in ASPNET_IAT.items()},
                       stack=("var_8", "var_c", "var_10", "var_1c", "var_20", "var_34", "var_38", "var_38_1",
                              "var_38_2", "var_3c_1", "var_3c_2", "var_40_1", "__saved_ebp", "__saved_ebp_1",
                              "__saved_ebp_2"))
    for address, (name, stripped_name) in ASPNET_FUNCTIONS.items():
        if bv.get_function_at(address) is None:
            bv.add_fake_function(address, name=stripped_name if stripped else name, instructions=[])
    return bv


__all__ = ["android", "armhf_pie", "armhf_static", "aspnet_wp_x86", "clang_cl", "freebsd", "go_cgo", "i386_pie",
           "macho_header", "macho_x86_64", "mingw_msvcrt", "mips_pie", "msvc_arm64", "msvc_x64_debug", "msvc_x86",
           "musl_static", "rust_linux", "uclibc", "uuidgen_x86"]
