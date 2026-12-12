"""Synthetic PE views shaped like the start-up code of each Windows toolchain, written for these tests.

See ``toolchain_views.py``: the builders model the call structure of each runtime's start-up code; the
addresses, names, imports and layouts are invented, and nothing is taken from a real binary.
"""

from __future__ import annotations

import binaryninja as bn
from binaryninja import SymbolType, fake_auto_symbol, mlil_call, mlil_const_ptr

import mlil_text
from headers import build_pe
from toolchain_views import READONLY, _empty, _h, _iat, _import_thunks, _thunk_table, _view, flow
from views import CODE, DATA, raw_view


# =========================================================================== PE: Visual C++ 2015+ (vcruntime)
#
# mainCRTStartup -> __scrt_common_main_seh: initialize the CRT, take the start-up lock, run the initializers
# (_initterm_e, _initterm), release the lock, run the TLS callback, register the TLS destructor, read the
# arguments, call main (or wmain, WinMain, wWinMain), and pass its result to exit unless the program is managed.

_SEH = """
    rax = {init}(1)
    if (rax == 0) then @fail1 else @locked
    fail1:
    {fastfail}(7)
    noreturn
    locked:
    rbx = {acquire}()
    if ([{state}].d == 1) then @fail2 else @check
    fail2:
    {fastfail}(7)
    noreturn
    check:
    if ([{state}].d != 0) then @nested else @first
    nested:
    rsi = 1
    goto @after
    first:
    [{state}].d = 1
    rax_1 = {initterm_e}({xi_a}, {xi_z})
    if (rax_1 != 0) then @failed else @terms
    failed:
    return 0xff
    terms:
    {initterm}({xc_a}, {xc_z})
    [{state}].d = 2
    goto @after
    after:
    {release}(rbx)
    rax_2 = {tls_init}()
    if ([rax_2].q == 0) then @dtors else @tls
    tls:
    rax_3 = {nonwritable}(rax_2)
    if (rax_3 == 0) then @dtors else @tls_call
    tls_call:
    rax_4 = [rax_2].q
    rax_4(0, 2, 0)
    goto @dtors
    dtors:
    rax_5 = {tls_dtor}()
    if ([rax_5].q == 0) then @program else @dtor
    dtor:
    rax_6 = {nonwritable}(rax_5)
    if (rax_6 == 0) then @program else @register
    register:
    {register_dtor}([rax_5].q)
    goto @program
    program:
{main_call}
    rax_10 = {managed}()
    if (rax_10 == 0) then @exit else @keep
    exit:
    {exit}(result)
    noreturn
    keep:
    if (rsi != 0) then @done else @cexit
    cexit:
    {cexit}()
    goto @done
    done:
    {uninit}(1, 0)
    return result
"""

#: Calls between reading the arguments and main, per entry kind ({env}, {argv}, {argc} and {main} are targets).
MAIN_CALLS = {
    "narrow": """
    rdi = {env}()
    rax_7 = {argv}()
    rbx_1 = [rax_7].q
    rax_8 = {argc}()
    rcx = zx.d([rax_8].d)
    result = {main}(rcx{more})
""",
    "winmain": """
    eax_9 = {show}()
    esi_2 = zx.d(eax_9)
    eax_10 = {cmdline}()
    var_44 = 0
    var_48 = {image_base}
    result = {main}(eax_10, esi_2)
""",
}


def msvc_seh(start, targets, main_call):
    """The listing of __scrt_common_main_seh at ``start`` (``targets`` maps placeholder names to call targets)."""
    return flow(start, _SEH.format(main_call=main_call, **targets))


def _seh_targets(helpers, imports, *, state, xi, xc):
    """Placeholders of :data:`_SEH`: helper functions (``init``, ``fastfail``, ...) and imported or thunked ones."""
    targets = {name: _h(address) for name, address in {**helpers, **imports}.items()}
    targets.update(state=_h(state), xi_a=_h(xi), xi_z=_h(xi + 0x10), xc_a=_h(xc), xc_z=_h(xc + 0x10))
    return targets


_HELPERS = ("init", "fastfail", "acquire", "release", "tls_init", "tls_dtor", "nonwritable", "managed", "uninit")
#: The names Binary Ninja's signatures (or public symbols) give the helpers.
_HELPER_NAMES = {"init": "__scrt_initialize_crt", "fastfail": "__scrt_fastfail",
                 "acquire": "__scrt_acquire_startup_lock", "release": "__scrt_release_startup_lock",
                 "tls_init": "__scrt_get_dyn_tls_init_callback", "tls_dtor": "__scrt_get_dyn_tls_dtor_callback",
                 "nonwritable": "__scrt_is_nonwritable_in_current_image", "managed": "__scrt_is_managed_app",
                 "uninit": "__scrt_uninitialize_crt"}


def _helpers(first, step=0x40):
    return {name: first + step * index for index, name in enumerate(_HELPERS)}


def _imported(thunks, keys):
    """Placeholder -> thunk address for :func:`_import_thunks` triples, in the order of ``keys``."""
    return {key: thunk for key, (thunk, _slot, _name) in zip(keys, thunks)}


_UCRT_NARROW = (("initterm_e", "_initterm_e"), ("initterm", "_initterm"),
                ("register_dtor", "_register_thread_local_exe_atexit_callback"),
                ("env", "_get_initial_narrow_environment"), ("argv", "__p___argv"), ("argc", "__p___argc"),
                ("exit", "exit"), ("cexit", "_cexit"))
_UCRT_WIDE = tuple(("env", "_get_initial_wide_environment") if key == "env" else
                   ("argv", "__p___wargv") if key == "argv" else (key, name) for key, name in _UCRT_NARROW)
_UCRT_WINMAIN = tuple((key, name) for key, name in _UCRT_NARROW if key not in ("env", "argv", "argc")) + (
    ("cmdline", "_get_narrow_winmain_command_line"),)


# --------------------------------------------------------------------------- x64 /MD: wmain is an import thunk

WMAIN_IMPORT_ENTRY = 0x140001500
WMAIN_IMPORT_SEH = 0x140001300
WMAIN_IMPORT_MAIN = 0x140001100
WMAIN_IMPORT_NAME = "AppMain"


def msvc_wmain_import_thunk():
    """x64 /MD console program whose wmain is ``return AppMain(argc, argv)`` compiled to ``jmp [__imp_AppMain]``,
    so that Binary Ninja shows wmain as an import thunk named after the import."""
    raw = raw_view(build_pe(entry_rva=WMAIN_IMPORT_ENTRY - 0x140000000, image_base=0x140000000,
                            imports=("app.dll", "KERNEL32.dll", "VCRUNTIME140.dll",
                                     "api-ms-win-crt-runtime-l1-1-0.dll")))
    bv = _view(0x5000, start=0x140000000, view_type="PE", raw=raw, entry=WMAIN_IMPORT_ENTRY,
               filename="app_launcher.exe",
               segments=[(0x140000000, 0x140001000, READONLY), (0x140001000, 0x140003000, CODE),
                         (0x140003000, 0x140005000, DATA)])
    thunks = _thunk_table(0x140001E00, 0x140004000, [name for _key, name in _UCRT_WIDE], step=6)
    _import_thunks(bv, thunks + ((WMAIN_IMPORT_MAIN, 0x140004100, WMAIN_IMPORT_NAME),))
    helpers = _helpers(0x140001A00)
    _empty(bv, helpers.values(), {helpers[key]: _HELPER_NAMES[key] for key in ("init", "acquire", "release",
                                                                               "uninit")})
    targets = _seh_targets(helpers, _imported(thunks, [key for key, _name in _UCRT_WIDE]), state=0x140003040,
                           xi=0x140002200, xc=0x140002240)
    main_call = MAIN_CALLS["narrow"].format(env=targets["env"], argv=targets["argv"], argc=targets["argc"],
                                            main=_h(WMAIN_IMPORT_MAIN), more=", rbx_1, rdi")
    mlil_text.function(bv, WMAIN_IMPORT_SEH, msvc_seh(WMAIN_IMPORT_SEH, targets, main_call), params=("arg1",))
    cookie = 0x140001800
    iat = _iat(bv, {"GetSystemTimeAsFileTime": 0x140004200, "QueryPerformanceCounter": 0x140004208})
    mlil_text.function(bv, cookie, flow(cookie, """
        GetSystemTimeAsFileTime(&var_10)
        QueryPerformanceCounter(&var_18)
    """), imports=iat, stack=("var_10", "var_18"))
    mlil_text.function(bv, WMAIN_IMPORT_ENTRY, flow(WMAIN_IMPORT_ENTRY + 4, f"""
        {_h(cookie)}()
        return {_h(WMAIN_IMPORT_SEH)}() __tailcall
    """), name="_start")
    return bv


# --------------------------------------------------------------------------- x86 /MD: main and WinMain

MSVC86_MAIN = 0x401000
MSVC86_SEH = 0x401100


def msvc_x86(*, winmain=False):
    """x86 /MD program: Binary Ninja shows the arguments main uses (argc) and WinMain's lpCmdLine and nShowCmd;
    hInstance (the image base) and hPrevInstance (NULL) are pushed as constants."""
    imports = ("VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-stdio-l1-1-0.dll",
               "KERNEL32.dll")
    raw = raw_view(build_pe(bits=32, machine=0x14C, entry_rva=0x1300, image_base=0x400000,
                            imports=(("USER32.dll",) + imports) if winmain else imports,
                            subsystem=2 if winmain else 3))
    bv = _view(0x5000, start=0x400000, view_type="PE", raw=raw, entry=0x401300, arch="x86", address_size=4,
               filename="hello_x86_winmain.exe" if winmain else "hello_x86.exe",
               segments=[(0x400000, 0x401000, READONLY), (0x401000, 0x402000, CODE), (0x402000, 0x403000, READONLY),
                         (0x403000, 0x404000, DATA), (0x404000, 0x405000, READONLY)])
    keys = _UCRT_WINMAIN if winmain else _UCRT_NARROW
    thunks = _thunk_table(0x401C80, 0x402030, [name for _key, name in keys], step=6)
    _import_thunks(bv, thunks)
    helpers = _helpers(0x401400)
    _empty(bv, list(helpers.values()) + [MSVC86_MAIN, 0x401380, 0x401800],
           {helpers["release"]: "___scrt_release_startup_lock"})
    targets = _seh_targets(helpers, _imported(thunks, [key for key, _name in keys]), state=0x4030A0, xi=0x4020C0,
                           xc=0x4020E0)
    if winmain:
        main_call = MAIN_CALLS["winmain"].format(show="0x401800", cmdline=targets["cmdline"],
                                                 image_base="0x400000", main=_h(MSVC86_MAIN))
    else:
        main_call = MAIN_CALLS["narrow"].format(env=targets["env"], argv=targets["argv"], argc=targets["argc"],
                                                main=_h(MSVC86_MAIN), more="")
    mlil_text.function(bv, MSVC86_SEH, msvc_seh(MSVC86_SEH, targets, main_call), stack=("var_44", "var_48"))
    mlil_text.function(bv, 0x401300, flow(0x401300, f"""
        0x401380()
        return {_h(MSVC86_SEH)}() __tailcall
    """), name="_start")
    return bv


# --------------------------------------------------------------------------- clang-cl /MD (lld-link)

CLANGCL_MAIN = 0x140001000


def clang_cl():
    """clang-cl and lld-link with Visual C++'s libraries: lld's import thunks are 16 bytes apart."""
    raw = raw_view(build_pe(entry_rva=0x12A0, image_base=0x140000000,
                            imports=("VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                                     "api-ms-win-crt-stdio-l1-1-0.dll", "KERNEL32.dll")))
    bv = _view(0x6000, start=0x140000000, view_type="PE", raw=raw, entry=0x1400012A0, filename="hello_clangcl.exe",
               segments=[(0x140000000, 0x140000400, READONLY), (0x140001000, 0x140002000, CODE),
                         (0x140002000, 0x140003000, READONLY), (0x140003000, 0x140004000, DATA),
                         (0x140004000, 0x140006000, READONLY)])
    thunks = _thunk_table(0x140001C00, 0x140002460, [name for _key, name in _UCRT_NARROW], step=0x10)
    _import_thunks(bv, thunks)
    helpers = _helpers(0x140001400, step=0x30)
    _empty(bv, list(helpers.values()) + [CLANGCL_MAIN, 0x140001300])
    targets = _seh_targets(helpers, _imported(thunks, [key for key, _name in _UCRT_NARROW]), state=0x1400030B8,
                           xi=0x1400021A8, xc=0x140002190)
    main_call = MAIN_CALLS["narrow"].format(env=targets["env"], argv=targets["argv"], argc=targets["argc"],
                                            main=_h(CLANGCL_MAIN), more="")
    mlil_text.function(bv, 0x140001120, msvc_seh(0x140001120, targets, main_call))
    mlil_text.function(bv, 0x1400012A0, flow(0x1400012A4, """
        0x140001300()
        return 0x140001120() __tailcall
    """), name="_start")
    return bv


# --------------------------------------------------------------------------- ARM64, UCRT through OneCore's _o_ exports

ARM64_MAIN = 0x140001220
ARM64_SEH = 0x140001548


def msvc_arm64(*, stripped=False):
    """ARM64 /MD program linked against the OneCore umbrella library: exit is ``_o_exit``.  With public symbols
    Binary Ninja names the start-up functions; stripped, only the import stubs keep their names."""
    raw = raw_view(build_pe(machine=0xAA64, entry_rva=0x16F0, image_base=0x140000000,
                            imports=("api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-private-l1-1-0.dll",
                                     "KERNEL32.dll")))
    bv = _view(0x9000, start=0x140000000, view_type="PE", raw=raw, entry=0x1400016F0, arch="aarch64",
               filename="tool_arm64.exe",
               segments=[(0x140000000, 0x140000400, READONLY), (0x140001000, 0x140004000, CODE),
                         (0x140004000, 0x140005000, READONLY), (0x140005000, 0x140006000, DATA),
                         (0x140006000, 0x140009000, READONLY)])
    stubs = {"initterm": (0x140001E7C, "_initterm"), "initterm_e": (0x140001E88, "_initterm_e"),
             "register_dtor": (0x140001EA0, "_register_thread_local_exe_atexit_callback"),
             "argc": (0x140001EB8, "__p___argc"), "argv": (0x140001EC4, "__p___argv"),
             "cexit": (0x140001EE8, "_cexit"), "env": (0x140001F24, "_get_initial_narrow_environment"),
             "exit": (0x140001F84, "_o_exit")}
    _empty(bv, [address for address, _name in stubs.values()], {a: n for a, n in stubs.values()})
    helpers = _helpers(0x140001750, step=0x60)
    names = {} if stripped else {**{helpers[k]: v for k, v in _HELPER_NAMES.items()},
                                 ARM64_MAIN: "main", ARM64_SEH: "__scrt_common_main_seh",
                                 0x140001A98: "__security_init_cookie"}
    _empty(bv, list(helpers.values()) + [ARM64_MAIN, 0x140001A98], names)
    targets = _seh_targets(helpers, {key: address for key, (address, _name) in stubs.items()}, state=0x1400050A0,
                           xi=0x140004180, xc=0x140004168)
    main_call = """
    x20 = {env}()
    x0_1 = {argv}()
    x19 = [x0_1].q
    x0_2 = {argc}()
    x0_3 = zx.q([x0_2].d)
    result = {main}()
""".format(env=targets["env"], argv=targets["argv"], argc=targets["argc"], main=_h(ARM64_MAIN))
    mlil_text.function(bv, ARM64_SEH, msvc_seh(ARM64_SEH + 0x18, targets, main_call), name=names.get(ARM64_SEH))
    mlil_text.function(bv, 0x1400016F0, flow(0x1400016FC, f"""
        0x140001a98()
        x0 = {_h(ARM64_SEH)}()
        return x0
    """), name=None if stripped else "mainCRTStartup")
    return bv


# --------------------------------------------------------------------------- x64 Debug build: ILT jump thunks

DEBUG_MAIN = 0x140011570
DEBUG_J_MAIN = 0x1400111E0
DEBUG_MAINCRTSTARTUP = 0x140011A30
DEBUG_ENTRY = 0x140011037


def msvc_x64_debug():
    """/Od /MDd linked with /INCREMENTAL: the entry point and every call go through incremental-linking
    jump thunks (``j_<name>``); invoke_main reads the arguments and calls j_main."""
    raw = raw_view(build_pe(entry_rva=DEBUG_ENTRY - 0x140000000, image_base=0x140000000,
                            imports=("VCRUNTIME140D.dll", "ucrtbased.dll", "KERNEL32.dll")))
    bv = _view(0x1D000, start=0x140000000, view_type="PE", raw=raw, entry=DEBUG_ENTRY,
               filename="hello_debug.exe",
               segments=[(0x140000000, 0x140001000, READONLY), (0x140011000, 0x140016000, CODE),
                         (0x140016000, 0x140019000, READONLY), (0x140019000, 0x14001A000, DATA),
                         (0x14001C000, 0x14001D000, READONLY)])
    imports = ("puts", "_get_initial_narrow_environment", "_initterm", "_initterm_e", "exit", "__p___argc",
               "__p___argv", "_cexit", "_register_thread_local_exe_atexit_callback")
    thunks = _thunk_table(0x140013B20, 0x14001C100, imports, step=6)
    _import_thunks(bv, thunks)
    thunk_of = {name: thunk for thunk, _slot, name in thunks}
    mlil_text.function(bv, DEBUG_MAIN, flow(DEBUG_MAIN, """
        arg_8 = arg1
        puts("hello")
        if (arg_8 s<= 1) then @zero else @one
        zero:
        var_18 = 0
        goto @done
        one:
        var_18 = 1
        goto @done
        done:
        return zx.q(var_18)
    """), name="main", params=("arg1",), imports={"puts": 0x14001C100}, stack=("arg_8", "var_18"))
    helpers = _helpers(0x140011C00, step=0x80)
    _empty(bv, list(helpers.values()) + [0x140012360], {**{helpers[k]: v for k, v in _HELPER_NAMES.items()
                                                           if k in ("init", "acquire", "release", "nonwritable",
                                                                    "uninit")},
                                                        0x140012360: "__security_init_cookie"})
    # The ILT: one jump thunk per function (thunk, target).
    ilt = {}
    address = 0x140011100
    for target in list(helpers.values()) + [0x140012360] + [thunk_of[n] for n in imports[1:]]:
        ilt[target] = address
        address += 5
    ilt[DEBUG_MAIN] = DEBUG_J_MAIN
    for target, thunk in ilt.items():
        argument = bn.Variable("arg1")  # j_main passes main's parameter on
        params = [argument] if target == DEBUG_MAIN else []
        bv.add_fake_function(thunk, name=f"j_{bv.get_function_at(target).name}", params=params, instructions=[
            mlil_call(thunk, mlil_const_ptr(target), [bn.mlil_var(argument)] if params else [], tail=True)])
    via = {key: _h(ilt[address]) for key, address in helpers.items()}
    for key, name in _UCRT_NARROW:
        via[key] = _h(ilt[thunk_of[name]])
    targets = {**via, "state": "0x1400191f0", "xi_a": "0x140017330", "xi_z": "0x140017660", "xc_a": "0x140017000",
               "xc_z": "0x140017220"}
    invoke_main = 0x140011970
    mlil_text.function(bv, 0x140011720, msvc_seh(0x140011729, targets, f"""
    result = {_h(invoke_main)}()
"""))
    mlil_text.function(bv, invoke_main, flow(invoke_main + 4, MAIN_CALLS["narrow"].format(
        env=via["env"], argv=via["argv"], argc=via["argc"], main=_h(DEBUG_J_MAIN), more="") + """
    return result
"""), name="?invoke_main@@YAHXZ")
    bv.get_function_at(invoke_main)._symbol.short_name = "invoke_main"
    mlil_text.function(bv, 0x140011700, flow(0x140011704, f"""
        {_h(ilt[0x140012360])}()
        rax = 0x140011720()
        return rax
    """))
    mlil_text.function(bv, DEBUG_MAINCRTSTARTUP, flow(DEBUG_MAINCRTSTARTUP, """
        arg_8 = rcx
        rax = 0x140011700()
        return rax
    """), stack=("arg_8",))
    mlil_text.function(bv, DEBUG_ENTRY, flow(DEBUG_ENTRY, f"""
        return {_h(DEBUG_MAINCRTSTARTUP)}() __tailcall
    """), name="_start")
    return bv


# =========================================================================== PE: Visual C++ /MT (static CRT)
#
# No CRT DLL is imported.  __security_init_cookie (found by the imports of its entropy code) runs first, and
# exit is static code that ends in ExitProcess.

STATIC_ENTRY = 0x140342970
STATIC_SEH = 0x1403427EC
STATIC_COOKIE = 0x140342EF8
STATIC_C_MAIN = 0x1400BD000
STATIC_LANG_START_INTERNAL = 0x1402B4000
STATIC_USER_MAIN = 0x1400B5C00
STATIC_EXIT = 0x140346A00
#: A panic location of the standard library in .rdata (Windows paths after /rustc/<commit>/).
STATIC_PANIC_PATH = 0x140487000
STATIC_PANIC_TEXT = rb"/rustc/0123456789abcdef0123456789abcdef01234567\library\std\src\rt.rs"
#: main's dyn Fn vtable in .rdata (rustc's layout, see RUST_VTABLE), here with a drop_in_place function.
STATIC_VTABLE = 0x140386000
STATIC_VTABLE_WORDS = (0x1400BCF80, 8, 8, 0x1400BCF90, 0x1400BCFB0, 0x1400BCFB0)


def msvc_static_rust():
    """A Rust program for x86_64-pc-windows-msvc with +crt-static: the /MT start-up code calls rustc's C main,
    which Binary Ninja types as main(argc); the C main calls lang_start_internal(&closure, &vtable)."""
    raw = raw_view(build_pe(entry_rva=STATIC_ENTRY - 0x140000000, image_base=0x140000000,
                            imports=("KERNEL32.dll", "ntdll.dll", "bcryptprimitives.dll")))
    bv = _view(0x530000, start=0x140000000, view_type="PE", raw=raw, entry=STATIC_ENTRY, filename="tool.exe",
               segments=[(0x140000000, 0x140001000, READONLY), (0x140001000, 0x140361000, CODE),
                         (0x140361000, 0x140530000, DATA)])
    bv.write(STATIC_PANIC_PATH, STATIC_PANIC_TEXT)
    bv.write(STATIC_VTABLE, b"".join(word.to_bytes(8, "little") for word in STATIC_VTABLE_WORDS))
    iat = _iat(bv, {"GetSystemTimeAsFileTime": 0x140361000, "GetCurrentThreadId": 0x140361008,
                    "GetCurrentProcessId": 0x140361010, "QueryPerformanceCounter": 0x140361018,
                    "GetModuleHandleW": 0x140361020, "GetCurrentProcess": 0x140361028,
                    "TerminateProcess": 0x140361030, "ExitProcess": 0x140361038})
    mlil_text.function(bv, STATIC_COOKIE, flow(STATIC_COOKIE + 0x2F, """
        GetSystemTimeAsFileTime(&var_10)
        GetCurrentThreadId()
        GetCurrentProcessId()
        QueryPerformanceCounter(&var_18)
    """), imports=iat, stack=("var_10", "var_18"))
    # exit -> common_exit -> exit_or_terminate_process -> ExitProcess, all static
    mlil_text.function(bv, STATIC_EXIT, flow(STATIC_EXIT + 4, """
        0x140346800(rcx, 0, 0)
    """))
    mlil_text.function(bv, 0x140346800, flow(0x140346820, """
        GetModuleHandleW(0x14036f0a0)
        0x1403468d0(rcx)
    """), imports=iat)
    mlil_text.function(bv, 0x1403468D0, flow(0x1403468DC, """
        rax = GetCurrentProcess()
        TerminateProcess(rax, rbx)
        ExitProcess(rbx)
    """), imports=iat)
    helpers = _helpers(0x140342C00, step=0x40)
    statics = {"initterm_e": 0x1403466B8, "initterm": 0x140346680, "register_dtor": 0x140346998,
               "env": 0x140346628, "argv": 0x140346A50, "argc": 0x140346A48, "exit": STATIC_EXIT,
               "cexit": 0x14034697C}
    names = {helpers["init"]: "__scrt_initialize_crt", helpers["acquire"]: "__scrt_acquire_startup_lock",
             helpers["release"]: "__scrt_release_startup_lock", helpers["uninit"]: "__scrt_uninitialize_crt",
             statics["env"]: "_get_initial_narrow_environment"}
    for address in list(helpers.values()) + [a for k, a in statics.items() if k != "exit"]:
        bv.add_fake_function(address, name=names.get(address), user_name=False, instructions=[])
    targets = _seh_targets(helpers, statics, state=0x140505000, xi=0x140361488, xc=0x140361470)
    main_call = f"""
    rdi = {targets['env']}()
    rax_7 = {targets['argv']}()
    rbx_1 = [rax_7].q
    rax_8 = {targets['argc']}()
    rcx = [0x1405059f8].d
    result = {_h(STATIC_C_MAIN)}(rcx)
"""
    mlil_text.function(bv, STATIC_SEH, msvc_seh(STATIC_SEH, targets, main_call), params=("arg1",))
    mlil_text.function(bv, STATIC_ENTRY, flow(STATIC_ENTRY + 4, f"""
        {_h(STATIC_COOKIE)}()
        return {_h(STATIC_SEH)}(rbx) __tailcall
    """), name="_start")
    mlil_text.function(bv, STATIC_C_MAIN, flow(STATIC_C_MAIN + 4, f"""
        r9 = rdx
        r8 = sx.q(arg1)
        var_8 = {_h(STATIC_USER_MAIN)}
        var_18 = 0
        rcx = &var_8
        rax = {_h(STATIC_LANG_START_INTERNAL)}(rcx, {_h(STATIC_VTABLE)})
        return rax
    """), name="main", params=("arg1",), stack=("var_8", "var_18"))
    _empty(bv, (STATIC_LANG_START_INTERNAL, STATIC_USER_MAIN, 0x1400BCF80, 0x1400BCF90, 0x1400BCFB0))
    return bv


# --------------------------------------------------------------------------- /MT DLL: dllmain_dispatch

DLL_ENTRY = 0x18004F830
DLL_DISPATCH = 0x18004F700
DLL_CRT_DISPATCH = 0x18004F6B0
DLL_MAIN = 0x180042C40


def msvc_static_dll():
    """A /MT DLL: _DllMainCRTStartup passes (instance, reason, reserved) to dllmain_dispatch, which calls the CRT's
    own dispatch and DllMain, and calls DllMain again with DLL_PROCESS_DETACH when the attach fails."""
    raw = raw_view(build_pe(entry_rva=DLL_ENTRY - 0x180000000, image_base=0x180000000, dll=True, subsystem=2,
                            imports=("KERNEL32.dll", "ADVAPI32.dll")))
    bv = _view(0x60000, start=0x180000000, view_type="PE", raw=raw, entry=DLL_ENTRY, filename="library.dll",
               segments=[(0x180000000, 0x180001000, DATA), (0x180001000, 0x180058000, CODE),
                         (0x180058000, 0x180060000, DATA)])
    iat = _iat(bv, {"InitializeCriticalSection": 0x180058000, "GetSystemTimeAsFileTime": 0x180058008,
                    "QueryPerformanceCounter": 0x180058010})
    mlil_text.function(bv, DLL_ENTRY, flow(DLL_ENTRY + 0xF, f"""
        rdi = arg3
        rbx = arg2
        rsi = arg1
        0x18004f870()
        r8 = rdi
        rdx = zx.q(rbx)
        rcx = rsi
        return {_h(DLL_DISPATCH)}(rcx, rdx, r8) __tailcall
    """), name="_start", params=("arg1", "arg2", "arg3"))
    mlil_text.function(bv, 0x18004F870, flow(0x18004F890, """
        GetSystemTimeAsFileTime(&var_10)
        QueryPerformanceCounter(&var_18)
    """), imports=iat, stack=("var_10", "var_18"))
    body = """
        rsi = arg3
        rdi = arg2
        r14 = arg1
        rax = 0x0()
    """
    for index, (target, retried) in enumerate(((DLL_CRT_DISPATCH, False), (DLL_MAIN, False), (DLL_MAIN, True),
                                               (0, True), (DLL_CRT_DISPATCH, False), (0, False))):
        reason = "0" if retried else f"rdx_{index}"
        if not retried:
            body += f"rdx_{index} = zx.q(rdi)\n"
        body += f"rax_{index} = {_h(target)}(r14, {reason}, rsi)\n"
        if index == 2:  # the CRT's own detach after a failed attach
            body += "0x18004f620(r14)\n"
    mlil_text.function(bv, DLL_DISPATCH, flow(DLL_DISPATCH + 7, body), params=("arg1", "arg2", "arg3"))
    mlil_text.function(bv, DLL_CRT_DISPATCH, flow(DLL_CRT_DISPATCH + 0x20, """
        rax_1 = 0x18004ef58()
        rax_2 = 0x18004ef30()
        return 0x18004f508(arg1) __tailcall
    """), params=("arg1", "arg2", "arg3"))
    _empty(bv, (0x18004F620, 0x18004F508, 0x18004EF30, 0x18004EF58, 0x18002B050, 0x1800375F0))
    mlil_text.function(bv, DLL_MAIN, flow(DLL_MAIN + 0x1C, """
        InitializeCriticalSection(0x1800dece8)
        InitializeCriticalSection(0x1800ded18)
        0x1800375f0()
        0x18002b050()
        return 1
    """), imports=iat, params=("arg1", "arg2", "arg3"))
    return bv


# --------------------------------------------------------------------------- WDK: GsDriverEntry

DRIVER_ENTRY_STUB = 0x1C0006010
DRIVER_ENTRY = 0x1C000175C


def wdk_driver():
    """A WDK kernel driver: GsDriverEntry initializes the security cookie (a leaf) and returns
    DriverEntry(DriverObject, RegistryPath); this DriverEntry never uses RegistryPath, so Binary Ninja hides it,
    and DriverObject reaches it through two register copies."""
    raw = raw_view(build_pe(entry_rva=DRIVER_ENTRY_STUB - 0x1C0000000, image_base=0x1C0000000,
                            imports=("ntoskrnl.exe", "HAL.dll"), subsystem=1))
    bv = _view(0x8000, start=0x1C0000000, view_type="PE", raw=raw, entry=DRIVER_ENTRY_STUB, filename="sample.sys",
               segments=[(0x1C0000000, 0x1C0001000, DATA), (0x1C0001000, 0x1C0007000, CODE),
                         (0x1C0007000, 0x1C0008000, DATA)])
    iat = _iat(bv, {"RtlInitUnicodeString": 0x1C0002000, "IoCreateDevice": 0x1C0002008,
                    "KeInitializeEvent": 0x1C0002010})
    mlil_text.function(bv, DRIVER_ENTRY_STUB, flow(DRIVER_ENTRY_STUB + 0xD, f"""
        rdi = DriverObject
        0x1c0006044()
        rcx = rdi
        rax = {_h(DRIVER_ENTRY)}(rcx)
        return rax
    """), name="GsDriverEntry", params=("DriverObject", "RegistryPath"))
    mlil_text.function(bv, 0x1C0006044, flow(0x1C0006044, """
        __security_cookie_1 = [0x1c0003000].q
        return result
    """))
    mlil_text.function(bv, DRIVER_ENTRY, flow(DRIVER_ENTRY + 0x18, """
        rdi = arg1
        RtlInitUnicodeString(rcx, 0x1c0003100)
        rcx_1 = rdi
        result = IoCreateDevice(rcx_1, 0xa0)
        KeInitializeEvent(rcx_2)
        return result
    """), imports=iat, params=("arg1",))
    return bv


# =========================================================================== PE: MinGW-w64, Cygwin and MSYS2

MSYS_MAIN = 0x100417400


def msys2_exe():
    """MSYS2 (and Cygwin): mainCRTStartup passes main to cygwin_crt0, which calls _dll_crt0 in msys-2.0.dll."""
    raw = raw_view(build_pe(entry_rva=0x1000, image_base=0x100400000,
                            imports=("msys-intl-8.dll", "msys-2.0.dll", "KERNEL32.dll")))
    bv = _view(0x30000, start=0x100400000, view_type="PE", raw=raw, entry=0x100401000, filename="tool.exe",
               segments=[(0x100400000, 0x100401000, DATA), (0x100401000, 0x100420000, CODE),
                         (0x100420000, 0x100430000, DATA)])
    iat = _iat(bv, {"_dll_crt0": 0x100427500, "cygwin_internal": 0x100427508})
    mlil_text.function(bv, 0x100401000, flow(0x10040100B, f"""
        0x100416e00({_h(MSYS_MAIN)})
        0x100416e20()
        0x100416e30()
        return 0x100416e40() __tailcall
    """), name="_start")
    mlil_text.function(bv, 0x100416E00, flow(0x100416E06, """
        0x100416e60(arg1, nullptr)
        _dll_crt0()
        return 0x100416e20() __tailcall
    """), imports=iat, params=("arg1",))
    _empty(bv, (0x100416E20, 0x100416E30, 0x100416E40, 0x100416E60, 0x100416700))
    mlil_text.function(bv, MSYS_MAIN, flow(MSYS_MAIN + 0x23, """
        0x100416700()
    """), params=("arg1", "arg2"))
    return bv


# --------------------------------------------------------------------------- MinGW-w64 __tmainCRTStartup
#
# mingw-w64-crt's crtexe.c: wait for the start-up lock (Sleep), run the initializers (_initterm), install the
# exception filter, copy argv (malloc, strlen, memcpy), call __main, run the TLS callback
# __dyn_tls_init_callback(NULL, DLL_THREAD_ATTACH, NULL), call main(argc, argv, envp), then exit (or _cexit).

MINGW_UCRT_MAIN = 0x140003F00


def mingw_ucrt():
    """MinGW-w64 with UCRT: the CRT calls through linker import thunks, and the blocks come in layout order."""
    raw = raw_view(build_pe(entry_rva=0x1410, image_base=0x140000000,
                            imports=("KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                                     "api-ms-win-crt-heap-l1-1-0.dll", "api-ms-win-crt-string-l1-1-0.dll")))
    bv = _view(0x10000, start=0x140000000, view_type="PE", raw=raw, entry=0x140001410, filename="tool_ucrt.exe",
               segments=[(0x140000000, 0x140001000, DATA), (0x140001000, 0x140008000, CODE),
                         (0x140008000, 0x140010000, DATA)])
    names = ("_cexit", "_initterm", "_initterm_e", "_set_invalid_parameter_handler", "exit", "memcpy", "malloc",
             "strlen")
    thunks = _thunk_table(0x140003D00, 0x14000B400, names)
    _import_thunks(bv, thunks)
    t = {name: _h(thunk) for thunk, _slot, name in thunks}
    iat = _iat(bv, {"SetUnhandledExceptionFilter": 0x14000B460, "Sleep": 0x14000B468})
    mlil_text.function(bv, 0x140001410, flow(0x140001421, """
        rax = 0x1400011b0()
        return rax
    """), name="_start")
    _empty(bv, (0x140002B40, 0x140002EC0, 0x140002CD0, 0x140002AF0, 0x140003C20, 0x140003C30, MINGW_UCRT_MAIN),
           {0x140002B40: "_TLS_Entry_0"})
    # One block per straight run, in address order: the extractor orders the calls of a block by address.
    mlil_text.function(bv, 0x1400011B0, flow(0x1400011EE, f"""
        Sleep(0x3e8)
        0x140003c30(0x1f)
        noreturn
        rax_10 = {t['_initterm_e']}(0x140007a10, 0x140007a20)
        {t['_initterm']}(0x1400079f8, 0x140007a08)
        0x140002ec0()
        rax_5 = SetUnhandledExceptionFilter(0x140003280)
        {t['_set_invalid_parameter_handler']}(0x140001000)
        0x140002cd0()
        rax_6 = {t['malloc']}(rcx_1)
        rax_7 = {t['strlen']}(rcx_2)
        rax_8 = {t['malloc']}(rcx_3)
        {t['memcpy']}(rcx_4, rdx_1, r8_1)
        0x140002af0()
        0x140002b40(0, 2)
        rax_9 = 0x140003c20()
        rcx_5 = zx.q([0x14000a020].d)
        rdx_2 = [0x14000a018].q
        result = {_h(MINGW_UCRT_MAIN)}(rcx_5, rdx_2)
        {t['exit']}(result)
        noreturn
        {t['_cexit']}()
        return result
    """), imports=iat)
    return bv


MINGW_MSVCRT_MAIN = 0x1400027C0
MINGW_MSVCRT_TLS = 0x1400015B0


def mingw_msvcrt():
    """MinGW-w64 against msvcrt.dll (its default CRT): main(argc) and the TLS callback in their own blocks."""
    raw = raw_view(build_pe(entry_rva=0x1420, image_base=0x140000000, imports=("KERNEL32.dll", "msvcrt.dll")))
    bv = _view(0xB000, start=0x140000000, view_type="PE", raw=raw, entry=0x140001420, filename="hello_mingw.exe",
               segments=[(0x140000000, 0x140000400, READONLY), (0x140001000, 0x140003000, CODE),
                         (0x140003000, 0x140004000, DATA), (0x140004000, 0x140007000, READONLY),
                         (0x140007000, 0x140008000, DATA), (0x140008000, 0x140009000, READONLY)])
    names = ("__getmainargs", "__set_app_type", "_amsg_exit", "_cexit", "_initterm", "exit", "malloc", "memcpy",
             "puts", "strlen")
    thunks = _thunk_table(0x1400026C0, 0x1400081B8, names)
    _import_thunks(bv, thunks)
    t = {name: _h(thunk) for thunk, _slot, name in thunks}
    iat = _iat(bv, {"SetUnhandledExceptionFilter": 0x140008188, "Sleep": 0x140008190})
    mlil_text.function(bv, 0x140001420, flow(0x14000142F, """
        [0x140007090].d = 0
        rax = 0x140001010()
        return rax
    """), name="_start")
    mlil_text.function(bv, 0x140001010, flow(0x14000102A, f"""
        rax = 0
        goto @lock
        lock:
        if (0 == [0x140007040].q) then @locked else @wait
        wait:
        Sleep(0x3e8)
        goto @lock
        locked:
        if ([0x140007048].d == 1) then @busy else @state
        busy:
        _Except = {t['_amsg_exit']}(0x1f)
        goto @leave
        state:
        if ([0x140007048].d == 0) then @init else @started
        init:
        [0x140007048].d = 1
        0x140001910()
        rax_5 = SetUnhandledExceptionFilter(0x140001cf0)
        0x140002660(0x140001000)
        0x140002180()
        {t['__set_app_type']}(1)
        rax_6 = 0x140002620()
        rax_7 = 0x140002630()
        0x140001580()
        rax_10 = {t['__getmainargs']}(0x140007020, 0x140007018, 0x140007010, r9_1, &var_4c)
        if (rax_10 s< 0) then @fail else @copy
        copy:
        rax_11 = {t['malloc']}(rcx_6)
        if (rax_11 == 0) then @fail else @loop
        loop:
        rax_12 = {t['strlen']}(rcx_8)
        rax_13 = {t['malloc']}(rcx_9)
        if (rax_13 == 0) then @fail else @copy_one
        copy_one:
        {t['memcpy']}(rax_13, rdx_5, r8_3)
        if (r13_1 == rsi) then @copied else @loop
        copied:
        {t['_initterm']}(0x140004958, 0x140004960)
        0x140001560()
        [0x140007048].d = 2
        goto @started
        fail:
        _Except = {t['_amsg_exit']}(8)
        goto @leave
        started:
        if (r15 == 0) then @tls else @run
        tls:
        {_h(MINGW_MSVCRT_TLS)}(0, 2)
        goto @run
        run:
        rax_4 = 0x140002640()
        rcx_1 = [0x140007020].d
        _Except = {_h(MINGW_MSVCRT_MAIN)}(rcx_1)
        if ([0x140007008].d == 0) then @leave else @cleanup
        leave:
        {t['exit']}(_Except)
        noreturn
        cleanup:
        if ([0x140007004].d == 0) then @cexit else @done
        cexit:
        {t['_cexit']}()
        goto @done
        done:
        return _Except
    """), imports=iat, stack=("var_4c",))
    mlil_text.function(bv, MINGW_MSVCRT_MAIN, flow(0x1400027C5, f"""
        rbx = arg1
        0x140001560()
        {t['puts']}("hello")
        result = 0
        return result
    """), params=("arg1",))
    _empty(bv, (0x140001000, 0x140001560, 0x140001580, MINGW_MSVCRT_TLS, 0x140001640, 0x140001910, 0x140001CE0,
                0x140001CF0, 0x140002180, 0x140002620, 0x140002630, 0x140002640, 0x140002660),
           {MINGW_MSVCRT_TLS: "_TLS_Entry_0"})
    return bv


# =========================================================================== PE: legacy Visual C++ (msvcrXX.dll)
#
# Visual C++ 2005-2013 and Windows' own msvcrt.dll builds: __tmainCRTStartup waits for the start-up lock, runs
# _initterm_e and _initterm, runs the TLS callback, calls main(argc, argv, envp) (wmain, WinMain), and passes
# the result to exit unless the program is managed.

LEGACY_WMAIN = 0x1000302C


def msvc_legacy_x86(*, stripped=False):
    """x86 Visual C++ 2005 program (msvcr80.dll) with wmain.  With public symbols Binary Ninja names the start-up
    functions and the IAT slots (``_Sleep@4``); stripped, only the msvcr80.dll import names remain."""
    raw = raw_view(build_pe(bits=32, machine=0x14C, entry_rva=0x4385, image_base=0x10000000,
                            imports=("MSVCR80.dll", "KERNEL32.dll", "ADVAPI32.dll")))
    bv = _view(0x9200, start=0x10000000, view_type="PE", raw=raw, entry=0x10004385, arch="x86", address_size=4,
               filename="service_host.exe",
               segments=[(0x10000000, 0x10000400, READONLY), (0x10001000, 0x10007000, CODE),
                         (0x10007000, 0x10008000, DATA), (0x10008000, 0x10009000, READONLY)])
    slots = {"_InterlockedCompareExchange@12": (0x10001094, "InterlockedCompareExchange"),
             "_Sleep@4": (0x10001030, "Sleep"), "_InterlockedExchange@8": (0x100010C0, "InterlockedExchange"),
             "_exit": (0x10001128, "exit"), "__cexit": (0x1000111C, "_cexit")}
    for text, (slot, import_name) in slots.items():
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slot, import_name if stripped else text))
    functions = {0x10003F82: ("___security_init_cookie", None), 0x10004131: ("__tmainCRTStartup", None),
                 LEGACY_WMAIN: ("_wmain", None), 0x1000449C: ("__amsg_exit", "_amsg_exit"),
                 0x10004630: ("__IsNonwritableInCurrentImage", None), 0x100046EC: ("__initterm", "_initterm"),
                 0x100046F2: ("__initterm_e", "_initterm_e")}
    mlil_text.function(bv, 0x10004385, flow(0x10004385, """
        0x10003f82()
        return 0x10004131() __tailcall
    """), name=None if stripped else "_wmainCRTStartup")
    mlil_text.function(bv, 0x10004131, flow(0x1000413F, f"""
        var_20 = 0
        goto @lock
        lock:
        eax_1 = _InterlockedCompareExchange@12(0x10007c78, StackBase, 0)
        if (eax_1 == 0) then @locked else @owner
        owner:
        if (eax_1 != StackBase) then @wait else @nested
        wait:
        _Sleep@4(0x3e8)
        goto @lock
        nested:
        var_20 = 1
        goto @locked
        locked:
        if ([0x10007c74].d != 1) then @state else @busy
        busy:
        0x1000449c(0x1f)
        goto @initialized
        state:
        if ([0x10007c74].d != 0) then @started else @init
        started:
        [0x100073f0].d = 1
        goto @initialized
        init:
        [0x10007c74].d = 1
        eax_4 = 0x100046f2(0x100011e8, 0x100011f8)
        if (eax_4 == 0) then @initialized else @failed
        failed:
        return 0xff
        initialized:
        if ([0x10007c74].d != 1) then @unlock else @terms
        terms:
        0x100046ec(0x100011cc, 0x100011e4)
        [0x10007c74].d = 2
        goto @unlock
        unlock:
        if (var_20 != 0) then @tls else @release
        release:
        _InterlockedExchange@8(0x10007c78, 0)
        goto @tls
        tls:
        if ([0x10007c84].d == 0) then @run else @tls_check
        tls_check:
        eax_7 = 0x10004630(0x10007c84)
        if (eax_7 == 0) then @run else @tls_call
        tls_call:
        [0x10007c84].d(0, 2, 0)
        goto @run
        run:
        var_38 = [0x100073d8].d
        var_3c = [0x100073dc].d
        var_40 = [0x100073d4].d
        status = {_h(LEGACY_WMAIN)}(var_40, var_3c)
        [0x100073ec].d = status
        if ([0x100073e0].d != 0) then @managed else @exit
        exit:
        _exit(status)
        noreturn
        managed:
        if ([0x100073f0].d != 0) then @done else @cexit
        cexit:
        __cexit()
        goto @done
        done:
        return status
    """), name=None if stripped else "__tmainCRTStartup",
        imports={text: slot for text, (slot, _name) in slots.items()},
        stack=("var_20", "var_38", "var_3c", "var_40"))
    for address, (name, stripped_name) in functions.items():
        if bv.get_function_at(address) is None:
            bv.add_fake_function(address, name=stripped_name if stripped else name, instructions=[])
    return bv


MSVCRT_MAIN = 0x401980


def msvcrt_x86():
    """An x86 program built against Windows' own msvcrt.dll: the legacy __tmainCRTStartup, main(argc, argv) and
    exit(0) for a managed check that never succeeds."""
    raw = raw_view(build_pe(bits=32, machine=0x14C, entry_rva=0x2320, image_base=0x400000,
                            imports=("msvcrt.dll", "KERNEL32.dll", "RPCRT4.dll")))
    bv = _view(0x5000, start=0x400000, view_type="PE", raw=raw, entry=0x402320, arch="x86", address_size=4,
               filename="tool_msvcrt.exe",
               segments=[(0x400000, 0x401000, READONLY), (0x401000, 0x403000, CODE), (0x403000, 0x404000, DATA),
                         (0x404000, 0x405000, READONLY)])
    _import_thunks(bv, ((0x4026B0, 0x404050, "_initterm"), (0x402476, 0x404090, "_amsg_exit")))
    iat = _iat(bv, {"Sleep": 0x404028, "_cexit": 0x404064, "exit": 0x40408C})
    mlil_text.function(bv, 0x402320, flow(0x402320, """
        0x4025f9()
        return 0x4020f9() __tailcall
    """), name="_start")
    mlil_text.function(bv, 0x4020F9, flow(0x402107, f"""
        edi = nullptr
        goto @lock
        lock:
        if (0 == [0x4033f4].d) then @locked else @owner
        owner:
        if ([0x4033f4].d != StackBase) then @wait else @nested
        wait:
        Sleep(0x3e8)
        goto @lock
        nested:
        edi = 1
        goto @locked
        locked:
        if ([0x4033f8].d != 1) then @state else @busy
        busy:
        0x402476(0x1f)
        goto @initialized
        state:
        if ([0x4033f8].d != 0) then @started else @init
        started:
        [0x4030a4].d = 1
        goto @initialized
        init:
        [0x4033f8].d = 1
        eax_2 = 0x402278(edi, 0x4010d8, 0x4010e4)
        if (eax_2 == 0) then @initialized else @failed
        failed:
        return 0xff
        initialized:
        if ([0x4033f8].d != 1) then @unlock else @terms
        terms:
        0x4026b0(0x4010cc, 0x4010d4)
        [0x4033f8].d = 2
        goto @unlock
        unlock:
        if (edi != 0) then @tls else @release
        release:
        [0x4033f4].d = 0
        goto @tls
        tls:
        if ([0x4033fc].d == 0) then @run else @tls_check
        tls_check:
        eax_4 = 0x4024f0(0x4033fc)
        if (eax_4 == 0) then @run else @tls_call
        tls_call:
        esi = [0x4033fc].d
        0x4028a0(nullptr)
        esi()
        goto @run
        run:
        var_34 = [0x4030b0].d
        var_38 = [0x4030ac].d
        var_3c = [0x4030a8].d
        result = {_h(MSVCRT_MAIN)}(var_3c, var_38)
        [0x4030a0].d = 0
        if ([0x4030b8].d != 0) then @managed else @exit
        exit:
        exit(0)
        noreturn
        managed:
        if ([0x4030a4].d != 0) then @done else @cexit
        cexit:
        _cexit()
        result = [0x4030a0].d
        goto @done
        done:
        return result
    """), imports=iat, stack=("var_34", "var_38", "var_3c"))
    _empty(bv, (MSVCRT_MAIN, 0x402278, 0x4024F0, 0x4025F9, 0x4028A0), {0x4028A0: "_guard_check_icall"})
    return bv


__all__ = ["clang_cl", "mingw_msvcrt", "mingw_ucrt", "msvc_arm64", "msvc_legacy_x86", "msvc_seh",
           "msvc_static_dll", "msvc_static_rust", "msvc_wmain_import_thunk", "msvc_x64_debug", "msvc_x86",
           "msvcrt_x86", "msys2_exe", "wdk_driver"]
