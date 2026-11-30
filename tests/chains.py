"""Synthetic start-up call chains that mirror the real C runtime sources.

Each builder returns a :class:`Chain`: the calls made by the entry function
(in address order, as the adapter extracts them from MLIL), the entry
function itself, the expected entry point and kind, header information and,
where a function is reached through an argument rather than a call, a
resolver mapping.  The call sequences follow:

* glibc ``sysdeps/x86_64/start.S`` + ``csu/libc-start.c`` (2.34+ passes NULL init/fini)
* musl ``crt/crt1.c`` (``_start`` -> ``_start_c`` -> ``__libc_start_main``)
* bionic ``libc/arch-common/bionic/crtbegin.c`` (``_start_main`` -> ``__libc_init``)
* MSVC ``vcruntime/exe_common.inl`` (``__scrt_common_main_seh``, ``invoke_main``) and
  ``vcruntime/dll_dllmain.cpp`` (``dllmain_dispatch``)
* MSVC 2010 ``crt0.c``/``crtexe.c`` (``__tmainCRTStartup``)
* mingw-w64 ``crt/crtexe.c``, ``crt/crtexewin.c``, ``crt/crtdll.c``
* WDK ``GsDriverEntry`` and the KMDF stub (``FxDriverEntry``, ``FxDriverEntryWorker``)
* Rust ``library/std/src/rt.rs`` (``lang_start`` / ``lang_start_internal``)
* Go ``src/runtime/proc.go`` (``runtime.main``)
"""

from __future__ import annotations

from typing import Any, Dict, List, NamedTuple, Optional

from entry_finder.core.models import (KIND_DLLMAIN, KIND_DRIVERENTRY, KIND_GO_MAIN, KIND_MAIN, KIND_RUST_MAIN,
                                      KIND_WINMAIN, KIND_WMAIN, KIND_WWINMAIN, BinaryInfo, Call, Ref, param)


class Chain(NamedTuple):
    calls: List[Any]
    entry: Ref
    main: int
    kind: str
    info: Optional[BinaryInfo] = None
    resolve: Optional[Dict[Any, Any]] = None


def imp(name: str) -> Ref:
    return Ref(name=name, imported=True)


def fn(addr: int, name: str = "", named: bool = True) -> Ref:
    """An internal function; its name is dropped when ``named`` is False (stripped binary)."""
    return Ref(name=name if named else "", addr=addr)


def code(addr: int, name: str = "") -> Ref:
    """A code pointer passed as an argument."""
    return Ref(name=name, addr=addr, code=True)


def fn_vtable(addr: int, *, drop: int = 0, size: int = 8, align: int = 8,
              methods: tuple = (0x408C00, 0x408C40, 0x408C40)) -> Ref:
    """A pointer to rustc's ``dyn Fn() -> i32`` vtable {drop_in_place, size, align, call_once, call_mut, call}.

    ``drop`` 0 is a closure without drop glue; a method 0 stands for a data word that is not code.
    """
    words = (code(drop) if drop else Ref(addr=0), Ref(addr=size), Ref(addr=align))
    return Ref(addr=addr, fields=words + tuple(code(m) if m else Ref(addr=0) for m in methods))


UNKNOWN = Ref()
ELF_EXE = BinaryInfo(format="elf", bits=64, machine="x86_64", endian="little", image_type="exe",
                     image_base=0x400000, entry=0x401040, interpreter="/lib64/ld-linux-x86-64.so.2")
PE_EXE = BinaryInfo(format="pe", bits=64, machine="x86_64", endian="little", image_type="exe", subsystem="console",
                    image_base=0x140000000, entry=0x140001400, libraries=("api-ms-win-crt-runtime-l1-1-0.dll",
                                                                           "kernel32.dll"))
PE_GUI = BinaryInfo(format="pe", bits=64, machine="x86_64", endian="little", image_type="exe", subsystem="gui",
                    image_base=0x140000000, entry=0x140001400)
PE_DLL = BinaryInfo(format="pe", bits=64, machine="x86_64", endian="little", image_type="dll", subsystem="gui",
                    image_base=0x180000000, entry=0x180001400)
PE_EXE32 = BinaryInfo(format="pe", bits=32, machine="x86", endian="little", image_type="exe", subsystem="console",
                      image_base=0x400000, entry=0x401400, libraries=("msvcr120.dll", "kernel32.dll"))
PE_GUI32 = BinaryInfo(format="pe", bits=32, machine="x86", endian="little", image_type="exe", subsystem="gui",
                      image_base=0x400000, entry=0x401400, libraries=("msvcr120.dll", "kernel32.dll"))
PE_DRIVER = BinaryInfo(format="pe", bits=64, machine="x86_64", endian="little", image_type="driver",
                       subsystem="native", image_base=0x140000000, entry=0x140005000,
                       libraries=("ntoskrnl.exe", "hal.dll"))


# --------------------------------------------------------------------------- ELF


def glibc(main: int = 0x401136, *, named_main: bool = False, legacy_csu: bool = False) -> Chain:
    """``_start``: __libc_start_main(main, argc, argv, init, fini, rtld_fini, stack_end); hlt."""
    init = code(0x4011D0, "__libc_csu_init") if legacy_csu else Ref(addr=0)
    fini = code(0x401240, "__libc_csu_fini") if legacy_csu else Ref(addr=0)
    calls = [(Ref(name="__libc_start_main", addr=0x403FF0, imported=True),
              [code(main, "main" if named_main else ""), UNKNOWN, UNKNOWN, init, fini, param(2), UNKNOWN])]
    return Chain(calls, fn(0x401040, "_start"), main, KIND_MAIN, ELF_EXE)


def musl_static(main: int = 0x401200, *, named: bool = True) -> Chain:
    """``_start`` -> ``_start_c(sp)`` -> __libc_start_main(main, argc, argv, _init, _fini, 0)."""
    start_c = [(fn(0x401500, "__libc_start_main", named), [code(main), UNKNOWN, UNKNOWN, code(0x401000, "_init"),
                                                         code(0x401600, "_fini"), Ref(addr=0)])]
    calls = [(fn(0x4010C0, "_start_c", named), [UNKNOWN], start_c)]
    return Chain(calls, fn(0x4010A0, "_start", named), main, KIND_MAIN,
                 BinaryInfo(format="elf", bits=64, machine="x86_64", image_type="exe"))


def bionic(main: int = 0x1800) -> Chain:
    """``_start`` -> ``_start_main(raw_args)`` -> __libc_init(raw_args, NULL, &main, &structors)."""
    start_main = [(imp("__libc_init"), [param(0), Ref(addr=0), code(main), Ref(addr=0x3D00)])]
    calls = [(fn(0x1700, ""), [UNKNOWN], start_main)]
    return Chain(calls, fn(0x16E0, "_start"), main, KIND_MAIN,
                 BinaryInfo(format="elf", bits=64, machine="aarch64", image_type="exe",
                            interpreter="/system/bin/linker64"))


def uclibc(main: int = 0x10400) -> Chain:
    calls = [(imp("__uClibc_main"), [code(main), UNKNOWN, UNKNOWN, code(0x10300), code(0x10500), param(0),
                                     UNKNOWN])]
    return Chain(calls, fn(0x10200, "_start"), main, KIND_MAIN)


def freebsd(main: int = 0x201A00) -> Chain:
    """FreeBSD 14+: __libc_start1(argc, argv, env, cleanup, main)."""
    calls = [(imp("__libc_start1"), [UNKNOWN, UNKNOWN, UNKNOWN, param(0), code(main)])]
    return Chain(calls, fn(0x201900, "_start"), main, KIND_MAIN)


def static_stripped(main: int = 0x401D35) -> Chain:
    """Stripped static glibc: __libc_start_main is an unnamed internal function."""
    calls = [(fn(0x402500), [code(main), UNKNOWN, UNKNOWN, Ref(addr=0), Ref(addr=0), param(2), UNKNOWN])]
    return Chain(calls, fn(0x401C20), main, KIND_MAIN,
                 BinaryInfo(format="elf", bits=64, machine="x86_64", image_type="exe"))


# --------------------------------------------------------------------------- MSVC (UCRT)

_INVOKE_MAIN = {
    KIND_MAIN: (("_get_initial_narrow_environment", "__p___argv", "__p___argc"), "main", 3),
    KIND_WMAIN: (("_get_initial_wide_environment", "__p___wargv", "__p___argc"), "wmain", 3),
    KIND_WINMAIN: (("GetStartupInfoW", "_get_narrow_winmain_command_line"), "WinMain", 4),
    KIND_WWINMAIN: (("GetStartupInfoW", "_get_wide_winmain_command_line"), "wWinMain", 4),
}
_ENTRY_NAMES = {KIND_MAIN: "mainCRTStartup", KIND_WMAIN: "wmainCRTStartup", KIND_WINMAIN: "WinMainCRTStartup",
                KIND_WWINMAIN: "wWinMainCRTStartup"}


def msvc_exe(kind: str = KIND_MAIN, main: int = 0x140001000, *, named: bool = False, inline_invoke: bool = True,
             common_main: bool = False) -> Chain:
    """mainCRTStartup -> [__scrt_common_main] -> __scrt_common_main_seh -> [invoke_main] -> main."""
    anchors, user_name, argc = _INVOKE_MAIN[kind]
    invoke = [(imp(a), []) for a in anchors]
    if kind in (KIND_WINMAIN, KIND_WWINMAIN):
        invoke.append((fn(main, user_name, named), [Ref(addr=0x140000000), Ref(addr=0), UNKNOWN, UNKNOWN]))
    else:
        invoke.append((fn(main, user_name, named), [UNKNOWN] * argc))
    seh: List[Any] = [
        (fn(0x140001600, "__scrt_initialize_crt", named), [Ref(addr=1)]),
        (fn(0x140001680, "__scrt_acquire_startup_lock", named), []),
        (imp("_initterm_e"), [Ref(addr=0x140002000), Ref(addr=0x140002010)]),
        (imp("_initterm"), [Ref(addr=0x140002020), Ref(addr=0x140002030)]),
        (fn(0x140001700, "__scrt_release_startup_lock", named), [UNKNOWN]),
        (fn(0x140001740, "__scrt_get_dyn_tls_init_callback", named), []),
        (fn(0x140001780, "__scrt_is_nonwritable_in_current_image", named), [UNKNOWN]),
        (fn(0x140001740, "__scrt_get_dyn_tls_init_callback", named), []),
        (fn(0x140001780, "__scrt_is_nonwritable_in_current_image", named), [UNKNOWN]),
        (imp("_register_thread_local_exe_atexit_callback"), [UNKNOWN]),
    ]
    if inline_invoke:
        seh += invoke
    else:
        seh.append((fn(0x140001900, "invoke_main", named), [], invoke))
    seh += [
        (fn(0x1400017C0, "__scrt_is_managed_app", named), []),
        (imp("exit"), [UNKNOWN]),
        (imp("_cexit"), []),
        (fn(0x140001800, "__scrt_uninitialize_crt", named), [Ref(addr=1), Ref(addr=0)]),
        # the __except block of __scrt_common_main_seh
        (fn(0x1400017C0, "__scrt_is_managed_app", named), []),
        (imp("_exit"), [UNKNOWN]),
        (imp("_c_exit"), []),
    ]
    seh_call = (fn(0x140001200, "__scrt_common_main_seh", named), [], seh)
    if common_main:
        calls = [(fn(0x140001300, "__scrt_common_main", named), [],
                  [(fn(0x140001A00, "__security_init_cookie", named), []), seh_call])]
    else:
        calls = [(fn(0x140001A00, "__security_init_cookie", named), []), seh_call]
    info = PE_GUI if kind in (KIND_WINMAIN, KIND_WWINMAIN) else PE_EXE
    return Chain(calls, fn(0x140001400, _ENTRY_NAMES[kind], named), main, kind, info)


def msvc_legacy(kind: str = KIND_MAIN, main: int = 0x401000, *, named: bool = False) -> Chain:
    """VS2005-2013 dynamic CRT: __tmainCRTStartup calls main between _initterm and exit."""
    tmain: List[Any] = []
    if kind == KIND_WINMAIN:
        tmain.append((imp("GetStartupInfoW"), [UNKNOWN]))
    tmain += [
        (imp("_initterm_e"), [Ref(addr=0x402000), Ref(addr=0x402008)]),
        (imp("_initterm"), [Ref(addr=0x402010), Ref(addr=0x402018)]),
        (fn(0x401800, "_IsNonwritableInCurrentImage", named), [UNKNOWN]),
    ]
    if kind == KIND_WINMAIN:
        tmain.append((fn(main, "WinMain", named), [Ref(addr=0x400000), Ref(addr=0), UNKNOWN, UNKNOWN]))
    else:
        tmain.append((fn(main, "main", named), [UNKNOWN, UNKNOWN, UNKNOWN]))
    tmain += [(imp("exit"), [UNKNOWN]), (imp("_cexit"), []), (imp("_XcptFilter"), [UNKNOWN, UNKNOWN])]
    entry_name = "WinMainCRTStartup" if kind == KIND_WINMAIN else "mainCRTStartup"
    calls = [(fn(0x401A00, "__security_init_cookie", named), []),
             (fn(0x401600, "__tmainCRTStartup", named), [], tmain)]
    return Chain(calls, fn(0x401400, entry_name, named), main, kind, PE_GUI32 if kind == KIND_WINMAIN else PE_EXE32)


# --------------------------------------------------------------------------- MinGW-w64


def mingw_exe(main: int = 0x140001450, *, named: bool = False, gui: bool = False, winmain: int = 0x140001550,
              wide: bool = False) -> Chain:
    """mainCRTStartup -> __tmainCRTStartup -> __main(); main(argc, argv, envp); exit()."""
    tmain = [
        (imp("Sleep"), [Ref(addr=1000)]),
        (imp("_initterm"), [Ref(addr=0x140007000), Ref(addr=0x140007008)]),
        (imp("_initterm"), [Ref(addr=0x140007010), Ref(addr=0x140007018)]),
        (fn(0x140001A10, "_pei386_runtime_relocator", named), []),
        (imp("SetUnhandledExceptionFilter"), [code(0x140001B00)]),
        (fn(0x140001C00, "__mingw_init_ehandler", named), []),
        (imp("_set_invalid_parameter_handler"), [code(0x140001C80)]),
        (imp("_fpreset"), []),
        (imp("malloc"), [UNKNOWN]),
        (imp("wcslen" if wide else "strlen"), [UNKNOWN]),  # duplicate_ppstrings: _tcslen
        (imp("malloc"), [UNKNOWN]),
        (imp("memcpy"), [UNKNOWN, UNKNOWN, UNKNOWN]),
        (fn(0x140001D00, "__main", named), []),
    ]
    main_name = "wmain" if wide else "main"
    main_calls = None
    if gui:
        startup = "GetStartupInfoW" if wide else "GetStartupInfoA"
        win_name = "wWinMain" if wide else "WinMain"
        main_calls = [(imp("memset"), [UNKNOWN, Ref(addr=0), Ref(addr=0x68)]), (imp(startup), [UNKNOWN]),
                      (fn(winmain, win_name, named), [Ref(addr=0x140000000), Ref(addr=0), UNKNOWN, UNKNOWN])]
    tmain.append((fn(main, main_name, named), [UNKNOWN, UNKNOWN, UNKNOWN], main_calls))
    tmain += [(imp("exit"), [UNKNOWN]), (imp("_cexit"), [])]
    calls = [(fn(0x140001010, "__tmainCRTStartup", named), [], tmain)]
    kind = KIND_WMAIN if wide else KIND_MAIN
    return Chain(calls, fn(0x140001000, "WinMainCRTStartup" if gui else "mainCRTStartup", named), main, kind,
                 PE_GUI if gui else PE_EXE)


# --------------------------------------------------------------------------- DLLs


def msvc_dll(dllmain: int = 0x180001000, *, named: bool = False, resolvable: bool = True) -> Chain:
    """_DllMainCRTStartup -> dllmain_dispatch -> dllmain_crt_dispatch / DllMain."""
    process_attach = [
        (fn(0x180001900, "__scrt_initialize_crt", named), [Ref(addr=1)]),
        (fn(0x180001940, "__scrt_acquire_startup_lock", named), []),
        (imp("_initialize_onexit_table"), [UNKNOWN]),
        (imp("_initterm_e"), [UNKNOWN, UNKNOWN]),
        (imp("_initterm"), [UNKNOWN, UNKNOWN]),
    ]
    crt_dispatch_calls = [(fn(0x180001700, "dllmain_crt_process_attach", named), [param(0), param(2)],
                           process_attach if resolvable else None),
                          (fn(0x180001780, "dllmain_crt_process_detach", named), [UNKNOWN])]
    crt = fn(0x180001600, "dllmain_crt_dispatch", named)
    user = fn(dllmain, "DllMain", named)
    user_calls = [(imp("DisableThreadLibraryCalls"), [param(0)]), (imp("CreateThread"), [UNKNOWN] * 6)]
    dispatch = [
        (crt, [param(0), param(1), param(2)], crt_dispatch_calls),
        (user, [param(0), param(1), param(2)], user_calls),
        (user, [param(0), Ref(addr=0), param(2)], user_calls),
        (crt, [param(0), Ref(addr=0), param(2)], crt_dispatch_calls),
        (crt, [param(0), param(1), param(2)], crt_dispatch_calls),
    ]
    calls = [(fn(0x180001A00, "__security_init_cookie", named), []),
             (fn(0x180001500, "dllmain_dispatch", named), [param(0), param(1), param(2)], dispatch)]
    return Chain(calls, fn(0x180001400, "_DllMainCRTStartup", named), dllmain, KIND_DLLMAIN, PE_DLL)


def mingw_dll(dllmain: int = 0x6FB01000, *, named: bool = False) -> Chain:
    """DllMainCRTStartup -> __DllMainCRTStartup -> _CRT_INIT / DllMain."""
    crt_init_calls = [(imp("_initterm"), [UNKNOWN, UNKNOWN]), (imp("malloc"), [UNKNOWN])]
    crt = fn(0x6FB01300, "_CRT_INIT", named)
    user = fn(dllmain, "DllMain", named)
    inner = [
        (fn(0x6FB01600, "_pei386_runtime_relocator", named), []),
        (crt, [param(0), param(1), param(2)], crt_init_calls),
        (user, [param(0), param(1), param(2)], []),
        (user, [param(0), Ref(addr=0), param(2)], []),
        (crt, [param(0), Ref(addr=0), param(2)], crt_init_calls),
        (crt, [param(0), param(1), param(2)], crt_init_calls),
    ]
    calls = [(fn(0x6FB01200, "__DllMainCRTStartup", named), [param(0), param(1), param(2)], inner)]
    return Chain(calls, fn(0x6FB01100, "DllMainCRTStartup", named), dllmain, KIND_DLLMAIN, PE_DLL)


# --------------------------------------------------------------------------- drivers


def wdk_gs(driver_entry: int = 0x140006000, *, named: bool = False) -> Chain:
    """GsDriverEntry: __security_init_cookie(); return DriverEntry(DriverObject, RegistryPath)."""
    user_calls = [(imp("RtlInitUnicodeString"), [UNKNOWN, UNKNOWN]), (imp("IoCreateDevice"), [param(0)] + [UNKNOWN] * 6)]
    calls = [(fn(0x140005100, "__security_init_cookie", named), []),
             (fn(driver_entry, "DriverEntry", named), [param(0), param(1)], user_calls)]
    return Chain(calls, fn(0x140005000, "GsDriverEntry", named), driver_entry, KIND_DRIVERENTRY, PE_DRIVER)


def kmdf(driver_entry: int = 0x140007000, *, named: bool = False) -> Chain:
    """FxDriverEntry -> FxDriverEntryWorker: WdfVersionBind(...); ... DriverEntry(DriverObject, RegistryPath)."""
    worker = [
        (imp("WdfVersionBind"), [param(0), UNKNOWN, UNKNOWN, UNKNOWN]),
        (fn(0x140005400, "FxStubBindClasses", named), [UNKNOWN]),
        (fn(0x140005500, "FxStubUnbindClasses", named), [UNKNOWN]),
        (imp("WdfVersionUnbind"), [UNKNOWN, UNKNOWN, UNKNOWN]),
        (fn(0x140005600, "FxStubInitTypes", named), [UNKNOWN]),
        (fn(driver_entry, "DriverEntry", named), [param(0), param(1)], [(imp("IoCreateDevice"), [param(0)])]),
        (fn(0x140005500, "FxStubUnbindClasses", named), [UNKNOWN]),
        (imp("WdfVersionUnbind"), [UNKNOWN, UNKNOWN, UNKNOWN]),
    ]
    calls = [(fn(0x140005100, "__security_init_cookie", named), []),
             (fn(0x140005200, "FxDriverEntryWorker", named), [param(0), param(1)], worker)]
    return Chain(calls, fn(0x140005000, "FxDriverEntry", named), driver_entry, KIND_DRIVERENTRY, PE_DRIVER)


# --------------------------------------------------------------------------- language runtimes


def rust_linux(user_main: int = 0x408A30, c_main: int = 0x408BE0, *, release: bool = False,
               mangled: bool = False) -> Chain:
    """glibc start -> C main -> std::rt::lang_start(main, argc, argv, sigpipe)."""
    if release:
        name = "_ZN3std2rt19lang_start_internal17h8f1e2d3c4b5a6978E" if mangled else "std::rt::lang_start_internal"
        c_main_calls = [(Ref(name=name, addr=0x42D3F0), [code(user_main), fn_vtable(0x44B6A8), param(0), param(1),
                                                         Ref(addr=0)])]
    else:
        name = "_ZN3std2rt10lang_start17h0123456789abcdefE" if mangled else "std::rt::lang_start<()>"
        c_main_calls = [(Ref(name=name, addr=0x408B50), [code(user_main, "hello::main"), param(0), param(1),
                                                         Ref(addr=0)])]
    start = glibc(c_main)
    return Chain(start.calls, start.entry, user_main, KIND_RUST_MAIN, ELF_EXE, {c_main: c_main_calls})


def go_runtime(main_main: int = 0x4A1B20, *, named: bool = True) -> Chain:
    """runtime.main: doInit; gcenable; doInit1; close(main_init_done); unlockOSThread; fn := main_main; fn()."""
    runtime_main = [
        (fn(0x43A000, "runtime.lockOSThread"), []),
        (fn(0x43A100, "runtime.doInit"), [UNKNOWN]),
        (fn(0x43A200, "runtime.gcenable"), []),
        (fn(0x43A300, "runtime.doInit1"), [UNKNOWN]),
        (fn(0x43A400, "runtime.closechan"), [UNKNOWN]),
        (fn(0x43A500, "runtime.unlockOSThread"), []),
        (fn(main_main, "main.main", named), []),
        (fn(0x43A600, "runtime.runExitHooks"), [Ref(addr=0)]),
        (fn(0x43A700, "runtime.exit"), [Ref(addr=0)]),
    ]
    calls = [(fn(0x464000, "_rt0_amd64"), [])]
    return Chain(calls, fn(0x463F00, "_rt0_amd64_linux"), main_main, KIND_GO_MAIN, ELF_EXE,
                 {"runtime.main": runtime_main})


def as_calls(chain_calls: List[Any]) -> List[Call]:
    """Re-express a chain with Call objects (as the adapter produces them), tail flags on the last call."""
    from entry_finder.core.models import parse_calls

    return list(parse_calls(chain_calls))
