"""Fake views transcribed from Binary Ninja 6.0 analyses of real binaries.

Each builder reproduces, instruction for instruction where it matters, the
MLIL that Binary Ninja 6.0.10905 shows for the start-up path of a real
binary: the same addresses, variable copies, hidden parameters, import
thunks and function names (Binary Ninja's signature names included).  The
binaries themselves are not part of the repository:

==============  ==========================================================================
python.exe      CPython 3.14 for Windows x64: MSVC /MD, wmain is an import thunk (jmp Py_Main)
beep.sys        Windows 11 kernel driver: GsDriverEntry; RegistryPath is unused (hidden)
vulkan-1.dll    Khronos Vulkan loader: MSVC /MT DLL (static CRT, no CRT imports)
rg.exe          ripgrep (Rust, x86_64-pc-windows-msvc, +crt-static): MSVC /MT + Rust release main
ls.exe          GNU coreutils from MSYS2 (Git for Windows): cygwin_crt0(main) -> _dll_crt0
odt2txt.exe     MinGW-w64 UCRT64 (Git for Windows): __tmainCRTStartup with import thunks
hello (ELF)     gcc 13 -O2 -s on Ubuntu 24.04: x86-64 static, aarch64 static, aarch64 PIE
==============  ==========================================================================
"""

from __future__ import annotations

import binaryninja as bn
from binaryninja import (Segment, SymbolType, Variable, VariableSourceType, fake_auto_symbol, mlil_address_of,
                         mlil_call, mlil_const, mlil_const_ptr, mlil_import, mlil_load, mlil_noret, mlil_ret,
                         mlil_set_var, mlil_set_var_field, mlil_sx, mlil_var, mlil_var_field, mlil_zx)
from headers import build_pe
from views import CODE, DATA, raw_view


def _pe_view(*, base: int, size: int, entry: int, filename: str, imports, subsystem: int = 3, dll: bool = False,
             code_end: int) -> bn.BinaryView:
    raw = raw_view(build_pe(entry_rva=entry - base, image_base=base, imports=imports, subsystem=subsystem, dll=dll))
    return bn.BinaryView(bytes(size), start=base, view_type="PE", parent_view=raw, entry_point=entry,
                         filename=filename, segments=[Segment(base, base + 0x1000, DATA),
                                                      Segment(base + 0x1000, code_end, CODE),
                                                      Segment(code_end, base + size, DATA)])


def _import_thunks(bv: bn.BinaryView, iat_base: int, thunks) -> None:
    """Linker import thunks: ``jmp [__imp_name]`` functions that Binary Ninja names after the import."""
    for index, (address, name) in enumerate(thunks):
        slot = iat_base + 8 * index
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slot, name))
        func = bv.add_fake_function(address, name=name, symbol_type=SymbolType.ImportedFunctionSymbol,
                                    instructions=[mlil_call(address, mlil_load(mlil_const_ptr(slot)), tail=True)])
        func._symbol.auto = True


def _imports(bv: bn.BinaryView, iat_base: int, names):
    slots = {}
    for index, name in enumerate(names):
        slots[name] = iat_base + 8 * index
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slots[name], name))
    return slots


def _v(name: str) -> Variable:
    return Variable(name)


# --------------------------------------------------------------------------- python.exe (MSVC /MD)

PY_BASE = 0x140000000
PY_ENTRY = 0x1400012A0
PY_SEH = 0x140001124
PY_COOKIE = 0x140001670
PY_WMAIN = 0x140001000


def python_exe() -> bn.BinaryView:
    bv = _pe_view(base=PY_BASE, size=0x20000, entry=PY_ENTRY, filename="C:\\Python314\\python.exe",
                  imports=("python314.dll", "KERNEL32.dll", "VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll"),
                  code_end=PY_BASE + 0x2000)
    _import_thunks(bv, 0x140003000, [
        (0x140001D36, "_get_initial_wide_environment"), (0x140001D3C, "_initterm"), (0x140001D42, "_initterm_e"),
        (0x140001D48, "exit"), (0x140001D5A, "__p___argc"), (0x140001D60, "__p___wargv"), (0x140001D66, "_cexit"),
        (0x140001D72, "_register_thread_local_exe_atexit_callback"), (PY_WMAIN, "Py_Main"),
    ])
    iat = _imports(bv, 0x140003100, ("GetSystemTimeAsFileTime", "GetCurrentThreadId", "GetCurrentProcessId",
                                     "QueryPerformanceCounter"))
    bv.add_fake_function(PY_ENTRY, name="_start", instructions=[
        mlil_call(0x1400012A4, mlil_const_ptr(PY_COOKIE)),
        mlil_call(0x1400012AD, mlil_const_ptr(PY_SEH), [mlil_var(_v("rbx"))], tail=True),
    ])
    bv.add_fake_function(PY_COOKIE, instructions=[
        mlil_call(0x14000169F, mlil_import(iat["GetSystemTimeAsFileTime"]), [mlil_var(_v("rcx"))]),
        mlil_call(0x1400016AD, mlil_import(iat["GetCurrentThreadId"])),
        mlil_call(0x1400016B9, mlil_import(iat["GetCurrentProcessId"])),
        mlil_call(0x1400016C9, mlil_import(iat["QueryPerformanceCounter"]), [mlil_var(_v("rcx_1"))]),
    ])
    for address, name in ((0x14000146C, "__scrt_initialize_crt"), (0x140001430, "__scrt_acquire_startup_lock"),
                          (0x1400015CC, "__scrt_release_startup_lock"), (0x1400015F0, "__scrt_uninitialize_crt")):
        bv.add_fake_function(address, name=name, instructions=[])
    for address in (0x1400017B0, 0x140001794, 0x14000179C, 0x140001534, 0x140001908):
        bv.add_fake_function(address, instructions=[])
    arg1, arg_8 = _v("arg1"), Variable("arg_8", VariableSourceType.StackVariableSourceType, 8)
    rax_7, rax_8, rax_9, rax_10 = _v("rax_7"), _v("rax_8"), _v("rax_9"), _v("rax_10")
    rdi_1, rbx, r8_1, rdx_1, rcx_4, rcx_7 = _v("rdi_1"), _v("rbx"), _v("r8_1"), _v("rdx_1"), _v("rcx_4"), _v("rcx_7")
    rax_5 = _v("rax_5")
    seh = [  # Binary Ninja's MLIL order (blocks in creation order, not by address)
        mlil_set_var(0x140001124, arg_8, mlil_var(arg1)),
        mlil_call(0x140001138, mlil_const_ptr(0x14000146C), [mlil_const(1)], output=[_v("rax")]),
        mlil_call(0x140001280, mlil_const_ptr(0x1400017B0), [mlil_const(7)]),
        mlil_set_var(0x140001145, _v("rsi_1"), mlil_const(0)),
        mlil_call(0x14000114D, mlil_const_ptr(0x140001430), output=[_v("rax_1")]),
        mlil_set_var_field(0x140001152, arg1, 0, mlil_var(_v("rax_1"))),
        mlil_call(0x14000128B, mlil_const_ptr(0x1400017B0), [mlil_const(7)]),
        mlil_set_var(0x140001290, rcx_7, mlil_var_field(arg1, 0)),
        mlil_call(0x140001292, mlil_const_ptr(0x140001D48), [mlil_var(rcx_7)]),
        mlil_noret(0x140001292),
        mlil_call(0x14000117F, mlil_const_ptr(0x140001D42), [mlil_const_ptr(0x1400021F0), mlil_const_ptr(0x140002208)],
                  output=[_v("rax_2")]),
        mlil_set_var(0x1400011B9, _v("rcx_2"), mlil_var_field(arg1, 0)),
        mlil_call(0x1400011BB, mlil_const_ptr(0x1400015CC), [mlil_var(_v("rcx_2"))]),
        mlil_call(0x1400011C0, mlil_const_ptr(0x140001794)),
        mlil_call(0x1400011A0, mlil_const_ptr(0x140001D3C), [mlil_const_ptr(0x1400021D8), mlil_const_ptr(0x1400021E8)]),
        mlil_call(0x1400011EC, mlil_const_ptr(0x14000179C)),
        mlil_call(0x1400011D1, mlil_const_ptr(0x140001534), [mlil_const_ptr(0x140003678)], output=[_v("rax_4")]),
        mlil_set_var(0x14000126B, _v("rbx_1"), mlil_var(arg_8)),
        mlil_ret(0x14000127A, [mlil_var(_v("rax_3"))]),
        mlil_call(0x14000120E, mlil_const_ptr(0x140001D36), output=[rax_7]),
        mlil_set_var(0x140001213, rdi_1, mlil_var(rax_7)),
        mlil_call(0x140001216, mlil_const_ptr(0x140001D60), output=[rax_8]),
        mlil_set_var(0x14000121B, rbx, mlil_load(mlil_var(rax_8))),
        mlil_call(0x14000121E, mlil_const_ptr(0x140001D5A), output=[rax_9]),
        mlil_set_var(0x140001223, r8_1, mlil_var(rdi_1)),
        mlil_set_var(0x140001226, rdx_1, mlil_var(rbx)),
        mlil_set_var(0x140001229, rcx_4, mlil_zx(mlil_load(mlil_var(rax_9)))),
        mlil_call(0x14000122B, mlil_const_ptr(PY_WMAIN), [mlil_var(rcx_4), mlil_var(rdx_1), mlil_var(r8_1)],
                  output=[rax_10]),
        mlil_set_var(0x140001230, arg1, mlil_zx(mlil_var(rax_10))),
        mlil_call(0x140001232, mlil_const_ptr(0x140001908), output=[_v("rax_11")]),
        mlil_call(0x1400011FD, mlil_const_ptr(0x140001534), [mlil_const_ptr(0x140003670)], output=[_v("rax_6")]),
        mlil_set_var(0x1400011E3, rax_5, mlil_load(mlil_const_ptr(0x140003678))),
        mlil_call(0x1400011E6, mlil_var(rax_5), [mlil_const(0), mlil_const(2), mlil_const(0)]),
        mlil_call(0x140001209, mlil_const_ptr(0x140001D72), [mlil_var(_v("rcx_3"))]),
        mlil_call(0x140001249, mlil_const_ptr(0x1400015F0), [mlil_var(_v("rcx_6")), mlil_const(0)]),
        mlil_call(0x140001240, mlil_const_ptr(0x140001D66)),
    ]
    bv.add_fake_function(PY_SEH, params=[arg1], instructions=seh)
    return bv


# --------------------------------------------------------------------------- beep.sys (WDK GsDriverEntry)

BEEP_BASE = 0x1C0000000
BEEP_ENTRY = 0x1C0006010
BEEP_DRIVER_ENTRY = 0x1C000175C


def beep_sys() -> bn.BinaryView:
    bv = _pe_view(base=BEEP_BASE, size=0x8000, entry=BEEP_ENTRY, filename="C:\\Windows\\System32\\drivers\\beep.sys",
                  imports=("ntoskrnl.exe", "HAL.dll"), subsystem=1, code_end=BEEP_BASE + 0x7000)
    iat = _imports(bv, 0x1C0002000, ("RtlInitUnicodeString", "IoCreateDevice", "KeInitializeEvent",
                                     "KeInitializeSpinLock", "IoCsqInitialize"))
    driver_object, registry_path, rdi, rcx = _v("DriverObject"), _v("RegistryPath"), _v("rdi"), _v("rcx")
    bv.add_fake_function(BEEP_ENTRY, name="GsDriverEntry", params=[driver_object, registry_path], instructions=[
        mlil_set_var(0x1C000601D, rdi, mlil_var(driver_object)),
        mlil_call(0x1C0006020, mlil_const_ptr(0x1C0006044)),
        mlil_set_var(0x1C0006028, rcx, mlil_var(rdi)),
        mlil_call(0x1C000602B, mlil_const_ptr(BEEP_DRIVER_ENTRY), [mlil_var(rcx)], output=[_v("rax")]),
        mlil_ret(0x1C000603A, [mlil_var(_v("rax"))]),
    ])
    bv.add_fake_function(0x1C0006044, instructions=[  # __security_init_cookie: a leaf
        mlil_set_var(0x1C0006044, _v("__security_cookie_1"), mlil_load(mlil_const_ptr(0x1C0003000))),
        mlil_ret(0x1C0006069, [mlil_var(_v("result"))]),
    ])
    arg1, rdi_1, rcx_1 = _v("arg1"), _v("rdi"), _v("rcx_1")
    bv.add_fake_function(BEEP_DRIVER_ENTRY, params=[arg1], instructions=[
        mlil_set_var(0x1C0001774, rdi_1, mlil_var(arg1)),
        mlil_call(0x1C0001782, mlil_import(iat["RtlInitUnicodeString"]), [mlil_var(_v("rcx")),
                                                                          mlil_const_ptr(0x1C0003100)]),
        mlil_set_var(0x1C00017AD, rcx_1, mlil_var(rdi_1)),
        mlil_call(0x1C00017B8, mlil_import(iat["IoCreateDevice"]), [mlil_var(rcx_1), mlil_const(0xA0)],
                  output=[_v("result")]),
        mlil_call(0x1C00017F8, mlil_import(iat["KeInitializeEvent"]), [mlil_var(_v("rcx_2"))]),
        mlil_ret(0x1C00018DD, [mlil_var(_v("result"))]),
    ])
    return bv


# --------------------------------------------------------------------------- vulkan-1.dll (MSVC /MT DLL)

VK_BASE = 0x180000000
VK_ENTRY = 0x18004F830
VK_DISPATCH = 0x18004F700
VK_CRT_DISPATCH = 0x18004F6B0
VK_DLLMAIN = 0x180042C40


def vulkan_dll() -> bn.BinaryView:
    bv = _pe_view(base=VK_BASE, size=0x60000, entry=VK_ENTRY, filename="vulkan-1.dll", dll=True, subsystem=2,
                  imports=("KERNEL32.dll", "ADVAPI32.dll", "CFGMGR32.dll"), code_end=VK_BASE + 0x58000)
    iat = _imports(bv, 0x180058000, ("InitializeCriticalSection", "GetSystemTimeAsFileTime",
                                     "QueryPerformanceCounter"))
    a1, a2, a3 = _v("arg1"), _v("arg2"), _v("arg3")
    rdi, rbx, rsi, r8, rdx, rcx = _v("rdi"), _v("rbx"), _v("rsi"), _v("r8"), _v("rdx"), _v("rcx")
    bv.add_fake_function(VK_ENTRY, name="_start", params=[a1, a2, a3], instructions=[
        mlil_set_var(0x18004F83F, rdi, mlil_var(a3)),
        mlil_set_var(0x18004F842, rbx, mlil_var(a2)),
        mlil_set_var(0x18004F844, rsi, mlil_var(a1)),
        mlil_call(0x18004F84C, mlil_const_ptr(0x18004F870)),
        mlil_set_var(0x18004F851, r8, mlil_var(rdi)),
        mlil_set_var(0x18004F854, rdx, mlil_zx(mlil_var(rbx))),
        mlil_set_var(0x18004F856, rcx, mlil_var(rsi)),
        mlil_call(0x18004F868, mlil_const_ptr(VK_DISPATCH), [mlil_var(rcx), mlil_var(rdx), mlil_var(r8)], tail=True),
    ])
    bv.add_fake_function(0x18004F870, instructions=[  # __security_init_cookie (gs_support.c, /MT)
        mlil_call(0x18004F890, mlil_import(iat["GetSystemTimeAsFileTime"]), [mlil_var(_v("rcx"))]),
        mlil_call(0x18004F8B0, mlil_import(iat["QueryPerformanceCounter"]), [mlil_var(_v("rcx_1"))]),
    ])
    rsi, rdi, r14 = _v("rsi"), _v("rdi"), _v("r14")
    body = [
        mlil_set_var(0x18004F707, Variable("arg_18", VariableSourceType.StackVariableSourceType, 0x18), mlil_var(a3)),
        mlil_set_var(0x18004F71A, rsi, mlil_var(a3)),
        mlil_set_var(0x18004F71D, rdi, mlil_var(a2)),
        mlil_set_var(0x18004F71F, r14, mlil_var(a1)),
        mlil_call(0x18004F74E, mlil_const_ptr(0), output=[_v("rax_2")]),  # _pRawDllMain (null)
    ]
    for site, target, retried in ((0x18004F76A, VK_CRT_DISPATCH, False), (0x18004F785, VK_DLLMAIN, False),
                                  (0x18004F7A1, VK_DLLMAIN, True), (0x18004F7C5, 0, True),
                                  (0x18004F7DC, VK_CRT_DISPATCH, False), (0x18004F804, 0, False)):
        n = f"{site:x}"
        r8_n, rdx_n, rcx_n = _v(f"r8_{n}"), _v(f"rdx_{n}"), _v(f"rcx_{n}")
        body += [mlil_set_var(site - 8, r8_n, mlil_var(rsi)), mlil_set_var(site - 6, rcx_n, mlil_var(r14))]
        if not retried:
            body.append(mlil_set_var(site - 4, rdx_n, mlil_zx(mlil_var(rdi))))
        second = mlil_const(0) if retried else mlil_var(rdx_n)
        body.append(mlil_call(site, mlil_const_ptr(target), [mlil_var(rcx_n), second, mlil_var(r8_n)],
                              output=[_v(f"rax_{n}")]))
        if site == 0x18004F7A1:  # the inlined dllmain_crt_dispatch(instance, DLL_PROCESS_DETACH, reserved)
            body.append(mlil_call(0x18004F7AC, mlil_const_ptr(0x18004F620), [mlil_var(_v("rcx_3"))]))
    bv.add_fake_function(VK_DISPATCH, params=[a1, a2, a3], instructions=body)
    bv.add_fake_function(VK_CRT_DISPATCH, params=[a1, a2, a3], instructions=[
        mlil_call(0x18004F6FB, mlil_const_ptr(0x18004F620), [mlil_var(_v("rcx_1"))], tail=True),
        mlil_call(0x18004F6EC, mlil_const_ptr(0x18004F508), [mlil_var(a1)], tail=True),
        mlil_call(0x18004F6D8, mlil_const_ptr(0x18004EF30), output=[_v("rax_1")]),
        mlil_call(0x18004F6D1, mlil_const_ptr(0x18004EF58), output=[_v("rax_1")]),
    ])
    for address in (0x18004F620, 0x18004F508, 0x18004EF30, 0x18004EF58, 0x18002B050, 0x1800375F0):
        bv.add_fake_function(address, instructions=[])
    bv.add_fake_function(VK_DLLMAIN, params=[a1, a2, a3], instructions=[
        mlil_call(0x180042C7C, mlil_const_ptr(0x18002B050)),
        mlil_call(0x180042C5C, mlil_import(iat["InitializeCriticalSection"]), [mlil_const_ptr(0x1800DECE8)]),
        mlil_call(0x180042C65, mlil_import(iat["InitializeCriticalSection"]), [mlil_const_ptr(0x1800DED18)]),
        mlil_call(0x180042C67, mlil_const_ptr(0x1800375F0)),
        mlil_ret(0x180042C76, [mlil_const(1)]),
    ])
    return bv


# --------------------------------------------------------------------------- rg.exe (Rust, MSVC /MT)

RG_BASE = 0x140000000
RG_ENTRY = 0x140342970
RG_SEH = 0x1403427EC
RG_COOKIE = 0x140342EF8
RG_C_MAIN = 0x1400BCFD0
RG_LANG_START_INTERNAL = 0x1402B3D70
RG_USER_MAIN = 0x1400B5BE0
RG_EXIT = 0x1403469D4
RG_PANIC_PATH = 0x140486F4E
RG_PANIC_TEXT = rb"/rustc/6a6eaca656978778f7c1c750ee0c3db87f8bffb2\library\alloc\src\collections\btree"
#: main's dyn Fn vtable in .rdata.  CONSTRUCTED, not copied from rg.exe: rustc's layout {drop_in_place, size 8,
#: align 8, call_once, call_mut, call}; the code addresses (here with a drop_in_place function) are stand-ins.
RG_VTABLE = 0x140385E70
RG_VTABLE_WORDS = (0x1400BCF80, 8, 8, 0x1400BCF90, 0x1400BCFB0, 0x1400BCFB0)


def rg_exe() -> bn.BinaryView:
    bv = _pe_view(base=RG_BASE, size=0x530000, entry=RG_ENTRY, filename="rg.exe", code_end=RG_BASE + 0x361000,
                  imports=("KERNEL32.dll", "ntdll.dll", "bcryptprimitives.dll", "api-ms-win-core-synch-l1-2-0.dll"))
    bv.write(RG_PANIC_PATH, RG_PANIC_TEXT)  # a panic location of the standard library in .rdata
    bv.write(RG_VTABLE, b"".join(word.to_bytes(8, "little") for word in RG_VTABLE_WORDS))
    iat = _imports(bv, 0x140361000, ("GetSystemTimeAsFileTime", "GetCurrentThreadId", "GetCurrentProcessId",
                                     "QueryPerformanceCounter", "GetModuleHandleW", "GetCurrentProcess",
                                     "TerminateProcess", "ExitProcess"))
    bv.add_fake_function(RG_ENTRY, name="_start", instructions=[
        mlil_call(0x140342974, mlil_const_ptr(RG_COOKIE)),
        mlil_call(0x14034297D, mlil_const_ptr(RG_SEH), [mlil_var(_v("rbx"))], tail=True),
    ])
    bv.add_fake_function(RG_COOKIE, instructions=[
        mlil_call(0x140342F27, mlil_import(iat["GetSystemTimeAsFileTime"]), [mlil_var(_v("rcx"))]),
        mlil_call(0x140342F35, mlil_import(iat["GetCurrentThreadId"])),
        mlil_call(0x140342F41, mlil_import(iat["GetCurrentProcessId"])),
        mlil_call(0x140342F51, mlil_import(iat["QueryPerformanceCounter"]), [mlil_var(_v("rcx_1"))]),
    ])
    # exit -> common_exit -> exit_or_terminate_process -> ExitProcess (all static in /MT)
    bv.add_fake_function(RG_EXIT, instructions=[mlil_call(0x1403469D9, mlil_const_ptr(0x1403467EC),
                                                          [mlil_var(_v("rcx")), mlil_const(0), mlil_const(0)])])
    bv.add_fake_function(0x1403467EC, instructions=[
        mlil_call(0x140346813, mlil_import(iat["GetModuleHandleW"]), [mlil_const_ptr(0x14036F0A0)]),
        mlil_call(0x1403468C9, mlil_const_ptr(0x1403468D0), [mlil_var(_v("rcx"))]),
    ])
    bv.add_fake_function(0x1403468D0, instructions=[
        mlil_call(0x1403468DC, mlil_import(iat["GetCurrentProcess"])),
        mlil_call(0x1403468E7, mlil_import(iat["TerminateProcess"]), [mlil_var(_v("rax")), mlil_var(_v("rbx"))]),
        mlil_call(0x1403468F6, mlil_import(iat["ExitProcess"]), [mlil_var(_v("rbx"))]),
    ])
    names = {0x140342CF4: "__scrt_initialize_crt", 0x140342CB8: "__scrt_acquire_startup_lock",
             0x140342E54: "__scrt_release_startup_lock", 0x140346628: "_get_initial_narrow_environment",
             0x140342E78: "__scrt_uninitialize_crt"}
    for address in (0x140342CF4, 0x140342CB8, 0x1403466B8, 0x140346680, 0x140342E54, 0x14034300C, 0x140342DBC,
                    0x140343014, 0x140346998, 0x140346628, 0x140346A50, 0x140346A48, 0x14034317C, 0x14034697C,
                    0x140342E78, 0x140343028, 0x14034698C):
        bv.add_fake_function(address, name=names.get(address), user_name=False, instructions=[])
    arg1, arg_8 = _v("arg1"), Variable("arg_8", VariableSourceType.StackVariableSourceType, 8)
    rax_7, rdi_1, rbx, r8_1, rdx_1, rcx_4, rax_8, rcx_7 = (_v(n) for n in ("rax_7", "rdi_1", "rbx", "r8_1", "rdx_1",
                                                                           "rcx_4", "rax_8", "rcx_7"))
    seh = [
        mlil_set_var(0x1403427EC, arg_8, mlil_var(arg1)),
        mlil_call(0x140342800, mlil_const_ptr(0x140342CF4), [mlil_const(1)], output=[_v("rax")]),
        mlil_call(0x140342948, mlil_const_ptr(0x140343028), [mlil_const(7)]),
        mlil_call(0x140342815, mlil_const_ptr(0x140342CB8), output=[_v("rax_1")]),
        mlil_set_var_field(0x14034281A, arg1, 0, mlil_var(_v("rax_1"))),
        mlil_call(0x140342953, mlil_const_ptr(0x140343028), [mlil_const(7)]),
        mlil_set_var(0x140342958, rcx_7, mlil_var_field(arg1, 0)),
        mlil_call(0x14034295A, mlil_const_ptr(RG_EXIT), [mlil_var(rcx_7)]),
        mlil_set_var(0x140342960, _v("rcx_8"), mlil_var_field(arg1, 0)),
        mlil_call(0x140342962, mlil_const_ptr(0x14034698C), [mlil_var(_v("rcx_8"))]),
        mlil_call(0x140342847, mlil_const_ptr(0x1403466B8), [mlil_const_ptr(0x140361488), mlil_const_ptr(0x1403614C0)],
                  output=[_v("rax_2")]),
        mlil_call(0x140342883, mlil_const_ptr(0x140342E54), [mlil_var(_v("rcx_2"))]),
        mlil_call(0x140342888, mlil_const_ptr(0x14034300C)),
        mlil_call(0x140342868, mlil_const_ptr(0x140346680), [mlil_const_ptr(0x140361470), mlil_const_ptr(0x140361480)]),
        mlil_call(0x1403428B4, mlil_const_ptr(0x140343014)),
        mlil_call(0x140342899, mlil_const_ptr(0x140342DBC), [mlil_const_ptr(0x140506248)], output=[_v("rax_4")]),
        mlil_ret(0x140342942, [mlil_var(_v("rax_3"))]),
        mlil_call(0x1403428D6, mlil_const_ptr(0x140346628), output=[rax_7]),
        mlil_set_var(0x1403428DB, rdi_1, mlil_var(rax_7)),
        mlil_call(0x1403428DE, mlil_const_ptr(0x140346A50)),
        mlil_set_var(0x1403428E3, rbx, mlil_load(mlil_const_ptr(0x140505A00))),
        mlil_call(0x1403428E6, mlil_const_ptr(0x140346A48)),
        mlil_set_var(0x1403428EB, r8_1, mlil_var(rdi_1)),
        mlil_set_var(0x1403428EE, rdx_1, mlil_var(rbx)),
        mlil_set_var(0x1403428F1, rcx_4, mlil_load(mlil_const_ptr(0x1405059F8))),
        mlil_call(0x1403428F3, mlil_const_ptr(RG_C_MAIN), [mlil_var(rcx_4)], output=[rax_8]),  # main's type: (argc)
        mlil_set_var(0x1403428F8, arg1, mlil_zx(mlil_var(rax_8))),
        mlil_call(0x1403428FA, mlil_const_ptr(0x14034317C), output=[_v("rax_9")]),
        mlil_call(0x1403428C5, mlil_const_ptr(0x140342DBC), [mlil_const_ptr(0x140506240)], output=[_v("rax_6")]),
        mlil_call(0x1403428D1, mlil_const_ptr(0x140346998), [mlil_var(_v("rcx_3"))]),
        mlil_call(0x140342911, mlil_const_ptr(0x140342E78), [mlil_var(_v("rcx_6")), mlil_const(0)]),
        mlil_call(0x140342908, mlil_const_ptr(0x14034697C)),
    ]
    bv.add_fake_function(RG_SEH, params=[arg1], instructions=seh)
    c_arg1, rdx, r9, r8, var_8, rcx, rax = (_v(n) for n in ("arg1", "rdx", "r9", "r8", "var_8", "rcx", "rax"))
    var_8 = Variable("var_8", VariableSourceType.StackVariableSourceType, -8)
    bv.add_fake_function(RG_C_MAIN, name="main", params=[c_arg1], instructions=[
        mlil_set_var(0x1400BCFD4, r9, mlil_var(rdx)),
        mlil_set_var(0x1400BCFD7, r8, mlil_sx(mlil_var(c_arg1))),
        mlil_set_var(0x1400BCFE1, var_8, mlil_const_ptr(RG_USER_MAIN)),
        mlil_set_var(0x1400BCFE6, Variable("var_18", VariableSourceType.StackVariableSourceType, -0x18),
                     mlil_const(0)),
        mlil_set_var(0x1400BCFF2, rcx, mlil_address_of(var_8)),
        mlil_call(0x1400BCFF7, mlil_const_ptr(RG_LANG_START_INTERNAL), [mlil_var(rcx), mlil_const_ptr(RG_VTABLE)],
                  output=[rax]),
        mlil_ret(0x1400BD001, [mlil_var(rax)]),
    ])
    bv.add_fake_function(RG_LANG_START_INTERNAL, instructions=[])
    bv.add_fake_function(RG_USER_MAIN, instructions=[])
    return bv


# --------------------------------------------------------------------------- ls.exe (MSYS2)

LS_BASE = 0x100400000
LS_ENTRY = 0x100401000
LS_CRT0 = 0x100416DB0
LS_MAIN = 0x100417370


def msys_ls_exe() -> bn.BinaryView:
    bv = _pe_view(base=LS_BASE, size=0x30000, entry=LS_ENTRY, filename="ls.exe", code_end=LS_BASE + 0x20000,
                  imports=("msys-intl-8.dll", "msys-2.0.dll", "KERNEL32.dll"))
    iat = _imports(bv, 0x100427500, ("_dll_crt0", "cygwin_internal"))
    bv.add_fake_function(LS_ENTRY, name="_start", instructions=[
        mlil_call(0x10040100B, mlil_const_ptr(LS_CRT0), [mlil_const_ptr(LS_MAIN)]),
        mlil_call(0x100401017, mlil_const_ptr(0x100416DD0)),
        mlil_call(0x100401023, mlil_const_ptr(0x100416DE0)),
        mlil_call(0x10040102F, mlil_const_ptr(0x100416DF0)),
        mlil_call(0x10040103F, mlil_const_ptr(0x100416E00), tail=True),
    ])
    bv.add_fake_function(LS_CRT0, params=[_v("arg1")], instructions=[
        mlil_call(0x100416DB6, mlil_const_ptr(0x100416E20), [mlil_var(_v("arg1")), mlil_const_ptr(0)]),
        mlil_call(0x100416DBB, mlil_import(iat["_dll_crt0"])),
        mlil_call(0x100416DCF, mlil_const_ptr(0x100416DD0), tail=True),
    ])
    for address in (0x100416DD0, 0x100416DE0, 0x100416DF0, 0x100416E00, 0x100416E20):
        bv.add_fake_function(address, instructions=[])
    bv.add_fake_function(LS_MAIN, params=[_v("arg1"), _v("arg2")], instructions=[
        mlil_call(0x100417393, mlil_const_ptr(0x100416680)),
    ])
    bv.add_fake_function(0x100416680, instructions=[])
    return bv


# --------------------------------------------------------------------------- odt2txt.exe (MinGW-w64 UCRT64)

MW_BASE = 0x140000000
MW_ENTRY = 0x140001410
MW_TMAIN = 0x1400011B0
MW_MAIN = 0x140003F10


def mingw_odt2txt_exe() -> bn.BinaryView:
    bv = _pe_view(base=MW_BASE, size=0x10000, entry=MW_ENTRY, filename="odt2txt.exe", code_end=MW_BASE + 0x8000,
                  imports=("KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-heap-l1-1-0.dll",
                           "api-ms-win-crt-string-l1-1-0.dll"))
    _import_thunks(bv, 0x14000B400, [
        (0x140003DA0, "_cexit"), (0x140003DD0, "_initterm"), (0x140003DD8, "_initterm_e"),
        (0x140003DE8, "_set_invalid_parameter_handler"), (0x140003DF8, "exit"), (0x140003E18, "memcpy"),
        (0x140003E68, "malloc"), (0x140003CD0, "strlen"),
    ])
    iat = _imports(bv, 0x14000B460, ("SetUnhandledExceptionFilter", "Sleep"))
    bv.add_fake_function(MW_ENTRY, name="_start", instructions=[
        mlil_call(0x140001421, mlil_const_ptr(MW_TMAIN), output=[_v("rax")]),
        mlil_ret(0x14000142C, [mlil_var(_v("rax"))]),
    ])
    for address in (0x140002B40, 0x140002EC0, 0x140002CD0, 0x140002AF0, 0x140003C20, 0x140003C30, MW_MAIN):
        bv.add_fake_function(address, name="_TLS_Entry_0" if address == 0x140002B40 else None, instructions=[])
    result, rcx_5, rdx_2 = _v("result"), _v("rcx_5"), _v("rdx_2")
    tmain = [
        mlil_call(0x1400011EE, mlil_import(iat["Sleep"]), [mlil_const(0x3E8)]),
        mlil_call(0x1400013E4, mlil_const_ptr(0x140003C30), [mlil_const(0x1F)]),
        mlil_noret(0x1400013E4),
        mlil_call(0x14000136C, mlil_const_ptr(0x140003DD8), [mlil_const_ptr(0x140007A10), mlil_const_ptr(0x140007A20)],
                  output=[_v("rax_10")]),
        mlil_call(0x1400013BE, mlil_const_ptr(0x140003DD0), [mlil_const_ptr(0x1400079F8), mlil_const_ptr(0x140007A08)]),
        mlil_call(0x14000124F, mlil_const_ptr(0x140002EC0)),
        mlil_call(0x14000125B, mlil_import(iat["SetUnhandledExceptionFilter"]), [mlil_const_ptr(0x140003280)],
                  output=[_v("rax_5")]),
        mlil_call(0x140001272, mlil_const_ptr(0x140003DE8), [mlil_const_ptr(0x140001000)]),
        mlil_call(0x140001277, mlil_const_ptr(0x140002CD0)),
        mlil_call(0x14000128F, mlil_const_ptr(0x140003E68), [mlil_var(_v("rcx_1"))], output=[_v("rax_6")]),
        mlil_call(0x14000124D, mlil_const_ptr(0x140002B40), [mlil_const(0), mlil_const(2)]),
        mlil_ret(0x140001341, [mlil_var(result)]),
        mlil_call(0x1400012F3, mlil_const_ptr(0x140002AF0)),
        mlil_call(0x1400012F8, mlil_const_ptr(0x140003C20), output=[_v("rax_9")]),
        mlil_set_var(0x140001304, rcx_5, mlil_zx(mlil_load(mlil_const_ptr(0x14000A020)))),
        mlil_set_var(0x14000130D, rdx_2, mlil_load(mlil_const_ptr(0x14000A018))),
        mlil_call(0x140001314, mlil_const_ptr(MW_MAIN), [mlil_var(rcx_5), mlil_var(rdx_2)], output=[result]),
        mlil_call(0x1400012B4, mlil_const_ptr(0x140003CD0), [mlil_var(_v("rcx_2"))], output=[_v("rax_7")]),
        mlil_call(0x1400012C0, mlil_const_ptr(0x140003E68), [mlil_var(_v("rcx_3"))], output=[_v("rax_8")]),
        mlil_call(0x1400012D8, mlil_const_ptr(0x140003E18), [mlil_var(_v("rcx_4")), mlil_var(_v("rdx_1")),
                                                            mlil_var(_v("r8_1"))]),
        mlil_call(0x1400013DA, mlil_const_ptr(0x140003DF8), [mlil_const(0)]),
        mlil_noret(0x1400013DA),
        mlil_call(0x140001390, mlil_const_ptr(0x140003DA0)),
        mlil_ret(0x1400013A5, [mlil_var(_v("rax_12"))]),
    ]
    bv.add_fake_function(MW_TMAIN, instructions=tmain)
    return bv


# --------------------------------------------------------------------------- hello (gcc -O2 -s), ELF


def _elf_view(*, base: int, size: int, entry: int, machine: int, arch: str, filename: str,
              interp=b"/lib64/ld-linux-x86-64.so.2", e_type: int = 2) -> bn.BinaryView:
    from headers import build_elf

    raw = raw_view(build_elf(e_type=e_type, machine=machine, entry=entry, interp=interp, loads=(base,)))
    return bn.BinaryView(bytes(size), start=base, view_type="ELF", parent_view=raw, entry_point=entry, arch=arch,
                         filename=filename, segments=[Segment(base, base + size // 2, CODE),
                                                      Segment(base + size // 2, base + size, DATA)])


X64_STATIC_MAIN = 0x4016E0
A64_STATIC_MAIN = 0x400634
A64_PIE_MAIN = 0x400680


def _stack(name: str, offset: int) -> Variable:
    return Variable(name, VariableSourceType.StackVariableSourceType, offset)


def hello_x64_static() -> bn.BinaryView:
    """Stripped static glibc: _start calls an unnamed __libc_start_main that Binary Ninja knows does not return."""
    bv = _elf_view(base=0x400000, size=0x100000, entry=0x401760, machine=62, arch="x86_64", interp=None,
                   filename="hello_x64_static")
    arg3, ret, arg_8 = _v("arg3"), _stack("__return_addr", 0), _stack("arg_8", 8)
    var_8, var_10 = _stack("var_8", -8), _stack("var_10", -0x10)
    rsi, rdx, r9 = _v("rsi"), _v("rdx"), _v("r9")
    bv.add_fake_function(0x401760, name="_start", params=[_v("arg1"), _v("arg2"), arg3], instructions=[
        mlil_set_var(0x401764, _v("rbp"), mlil_const(0)),
        mlil_set_var(0x401766, r9, mlil_var(arg3)),
        mlil_set_var(0x401769, rsi, mlil_var_field(ret, 0)),
        mlil_set_var(0x40176A, rdx, mlil_address_of(arg_8)),
        mlil_set_var(0x401771, var_8, mlil_var(_v("rax"))),
        mlil_set_var(0x401772, var_10, mlil_address_of(var_8)),
        mlil_call(0x40177F, mlil_const_ptr(0x404200), [mlil_const_ptr(X64_STATIC_MAIN), mlil_var(rsi), mlil_var(rdx),
                                                       mlil_const(0), mlil_const(0), mlil_var(r9), mlil_var(var_10)]),
        mlil_noret(0x40177F),
    ])
    bv.add_fake_function(0x404200, instructions=[], can_return=False)
    bv.add_fake_function(X64_STATIC_MAIN, instructions=[])
    return bv


def _a64_start(bv: bn.BinaryView, start: int, libc_start_main: int, main: int, null) -> None:
    arg1, arg2, arg_8 = _v("arg1"), _stack("arg2", 0), _stack("arg_8", 8)
    x5, x1, x2, x6 = _v("x5"), _v("x1"), _v("x2"), _v("x6")
    bv.add_fake_function(start, name="_start", params=[arg1], instructions=[
        mlil_set_var(start + 0xC, x5, mlil_var(arg1)),
        mlil_set_var(start + 0x10, x1, mlil_var_field(arg2, 0)),
        mlil_set_var(start + 0x14, x2, mlil_address_of(arg_8)),
        mlil_set_var(start + 0x18, x6, mlil_address_of(arg2)),
        mlil_call(start + 0x2C, mlil_const_ptr(libc_start_main), [mlil_const_ptr(main), mlil_var(x1), mlil_var(x2),
                                                                  null(0), null(0), mlil_var(x5), mlil_var(x6)]),
        mlil_noret(start + 0x2C),
    ])


def hello_a64_static() -> bn.BinaryView:
    bv = _elf_view(base=0x400000, size=0x100000, entry=0x400600, machine=183, arch="aarch64", interp=None,
                   filename="hello_a64_static")
    _a64_start(bv, 0x400600, 0x400BA4, A64_STATIC_MAIN, mlil_const)
    bv.add_fake_function(0x400BA4, instructions=[], can_return=False)
    bv.add_fake_function(A64_STATIC_MAIN, instructions=[])
    return bv


def hello_a64_pie() -> bn.BinaryView:
    """Binary Ninja's data flow resolves the GOT load of main (adrp x0, :got:main; ldr x0, [x0, ...])."""
    bv = _elf_view(base=0x400000, size=0x40000, entry=0x4006C0, machine=183, arch="aarch64", e_type=3,
                   interp=b"/lib/ld-linux-aarch64.so.1", filename="hello_a64_pie")
    bv.add_fake_function(0x400620, name="__libc_start_main", symbol_type=SymbolType.ImportedFunctionSymbol,
                         instructions=[])
    _a64_start(bv, 0x4006C0, 0x400620, A64_PIE_MAIN, mlil_const_ptr)
    bv.add_fake_function(A64_PIE_MAIN, instructions=[])
    return bv


__all__ = ["beep_sys", "hello_a64_pie", "hello_a64_static", "hello_x64_static", "mingw_odt2txt_exe", "msys_ls_exe",
           "python_exe", "rg_exe", "vulkan_dll"]
