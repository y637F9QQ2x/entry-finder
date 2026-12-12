"""Recognizers added for static CRTs, more libcs, Cygwin, Rust/D/Nim, UMDF/UEFI and stub-less images."""

import pytest

import chains
from chains import UNKNOWN, code, fn, fn_vtable, imp
from entry_finder.core.crt_patterns import IMAGE_BASE, PATTERNS_BY_ID, Hop, Pattern, is_fn_vtable
from entry_finder.core.errors import ModelError, ParseError
from entry_finder.core.matcher import analyze
from entry_finder.core.models import (KIND_D_MAIN, KIND_DLLMAIN, KIND_DRIVERENTRY, KIND_EFI_MAIN, KIND_GO_MAIN,
                                      KIND_MAIN, KIND_NIM_MAIN, KIND_RUST_MAIN, KIND_WINMAIN, BinaryInfo, Call, Ref,
                                      param)
from entry_finder.core.prototypes import MAIN_APPLE, MAIN_NO_ENVP, PROTOTYPES

PE_DLL_STATIC = BinaryInfo(format="pe", bits=64, machine="x86_64", image_type="dll", subsystem="gui",
                           image_base=0x180000000, libraries=("kernel32.dll",))
PE_EXE_STATIC = BinaryInfo(format="pe", bits=64, machine="x86_64", image_type="exe", subsystem="console",
                           image_base=0x140000000, libraries=("kernel32.dll",))
PE_GUI_STATIC = BinaryInfo(format="pe", bits=64, machine="x86_64", image_type="exe", subsystem="gui",
                           image_base=0x140000000, libraries=("kernel32.dll", "user32.dll"))
ELF_STATIC = BinaryInfo(format="elf", bits=64, machine="x86_64", image_type="exe")


def result(value, site):
    """An argument that is the return value of the call at ``site``."""
    return Ref(result_of=site)


def call(target, args=(), site=None, calls=None, noreturn=False, returned=False, tail=False):
    from entry_finder.core.models import parse_calls

    nested = None if calls is None else parse_calls(calls)
    return Call(target=target, args=tuple(args), site=site, calls=nested, noreturn=noreturn, returned=returned,
                tail=tail)


# --------------------------------------------------------------------------- /MT (static CRT) DLLs: the critical case


def static_dll(user_calls=None, crt_tree=None):
    """_DllMainCRTStartup -> dllmain_dispatch (all static, unnamed) -> dllmain_crt_dispatch / DllMain."""
    crt_tree = crt_tree if crt_tree is not None else [(fn(0x180001700), [param(0), param(2)],
                                                       [(fn(0x180001900), [Ref(addr=1)], []),
                                                        (fn(0x180001940), [], [])])]
    crt = fn(0x180001600)
    user = fn(0x180001000)
    dispatch = [
        (Ref(addr=0), []),  # _pRawDllMain (null)
        (crt, [param(0), param(1), param(2)], crt_tree),
        (user, [param(0), param(1), param(2)], user_calls if user_calls is not None else []),
        (user, [param(0), Ref(addr=0), param(2)], user_calls if user_calls is not None else []),
        (fn(0x180001680), [UNKNOWN]),  # dllmain_crt_process_detach, inlined crt dispatch
        (crt, [param(0), param(1), param(2)], crt_tree),
    ]
    return [(fn(0x180001A00), [], []), (fn(0x180001500), [param(0), param(1), param(2)], dispatch)]


def test_static_crt_dll_main_is_found_behind_dllmain_dispatch():
    # before the fix, the unnamed dllmain_dispatch passed (0, 1, 2) through and was reported as DllMain
    best = analyze(static_dll(), info=PE_DLL_STATIC, entry=("_DllMainCRTStartup", 0x180001400)).best
    assert (best.addr, best.kind) == (0x180001000, KIND_DLLMAIN)
    assert best.addr not in (0x180001500, 0x180001600)
    assert best.confidence == pytest.approx(0.75 + 0.03)
    assert any("called again with argument 1 = 0" in line for line in best.evidence)


def test_trivial_static_dll_main_is_still_preferred_over_the_crt_dispatcher():
    best = analyze(static_dll(user_calls=[]), info=PE_DLL_STATIC).best
    assert best.addr == 0x180001000


def test_dispatcher_without_a_retry_falls_back_to_import_evidence():
    crt_tree = [(fn(0x180001700), [param(0), param(2)], [(fn(0x180001900), [], [])])]  # static, no import
    dispatch = [(fn(0x180001600), [param(0), param(1), param(2)], crt_tree),
                (fn(0x180001000), [param(0), param(1), param(2)], [(imp("DisableThreadLibraryCalls"), [param(0)])])]
    calls = [(fn(0x180001500), [param(0), param(1), param(2)], dispatch)]
    best = analyze(calls, [PATTERNS_BY_ID["dllmain"]]).best
    # the static CRT dispatcher calls no import at all: it is uncertain, the user's DllMain (an import) is
    # certain and wins; the uncertain competitor still costs the window and uncertainty penalties
    assert best.addr == 0x180001000 and best.confidence == pytest.approx(0.75 - 0.05 - 0.1)
    assert 0x180001600 in best.alternatives


def test_retry_rule_respects_the_exclusion_list():
    named_crt = [(imp("_initterm"), [])]
    dispatch = [(fn(0x180001600), [param(0), param(1), param(2)], named_crt),
                (fn(0x180001600), [param(0), Ref(addr=0), param(2)], named_crt),
                (fn(0x180001000), [param(0), param(1), param(2)], [])]
    best = analyze(dispatch, [PATTERNS_BY_ID["dllmain"]]).best
    assert best.addr == 0x180001000  # the retried function reaches _initterm: not the user's DllMain


# --------------------------------------------------------------------------- /MT executables


def static_exe(kind=KIND_MAIN, *, inline_invoke=True, exit_reaches=True, main_args=3):
    cookie = [(imp("GetSystemTimeAsFileTime"), [UNKNOWN]), (imp("GetCurrentThreadId"), []),
              (imp("QueryPerformanceCounter"), [UNKNOWN])]
    exit_tree = [(fn(0x140009000), [param(0), Ref(addr=0), Ref(addr=0)],
                  [(fn(0x140009100), [UNKNOWN], [(imp("ExitProcess") if exit_reaches else imp("Sleep"), [UNKNOWN])])])]
    if kind == KIND_WINMAIN:
        main_call = call(fn(0x140001000), [Ref(addr=0x140000000), Ref(addr=0), UNKNOWN, UNKNOWN], site=0x140001300)
        helpers = [(fn(0x140002010), []), (fn(0x140002020), [])]
    else:
        main_call = call(fn(0x140001000), [UNKNOWN] * main_args, site=0x140001300)
        helpers = [(fn(0x140002010), []), (fn(0x140002020), []), (fn(0x140002030), [])]
    from entry_finder.core.models import parse_calls

    invoke = list(parse_calls(helpers)) + [main_call]
    seh = list(parse_calls([(fn(0x140002100), [Ref(addr=1)], []), (fn(0x140002110), [], []),
                            (fn(0x140002120), [UNKNOWN, UNKNOWN], []), (fn(0x140002130), [UNKNOWN, UNKNOWN], [])]))
    if inline_invoke:
        seh += invoke
        produced = 0x140001300
    else:
        invoke[-1] = Call(main_call.target, main_call.args, site=main_call.site, returned=True)
        seh.append(call(fn(0x140003000), [], site=0x140001400))
        produced = 0x140001400
        inline = {0x140003000: invoke}
    seh += list(parse_calls([(fn(0x1400017C0), [], [])]))
    seh.append(call(fn(0x140008000), [result(None, produced)], site=0x140001500, calls=exit_tree))
    seh += list(parse_calls([(fn(0x140008100), [UNKNOWN], [])]))
    root = [(fn(0x140004000), [], cookie), call(fn(0x140005000), [], site=0x140001010, calls=None, tail=True)]
    resolve = {0x140005000: seh}
    if not inline_invoke:
        resolve.update(inline)
    info = PE_GUI_STATIC if kind == KIND_WINMAIN else PE_EXE_STATIC
    return root, resolve, info


@pytest.mark.parametrize("kind", [KIND_MAIN, KIND_WINMAIN])
def test_static_crt_executables(kind):
    root, resolve, info = static_exe(kind)
    entry = "WinMainCRTStartup" if kind == KIND_WINMAIN else "mainCRTStartup"
    best = analyze(root, resolve=resolve, info=info, entry=(entry, 0x140001400)).best
    assert (best.addr, best.kind, best.pattern) == (0x140001000, kind, f"msvc-static-{kind.lower()}")
    assert best.confidence == pytest.approx(0.78)
    assert any("its result goes to" in line for line in best.evidence)


def test_static_crt_debug_build_with_invoke_main():
    root, resolve, info = static_exe(inline_invoke=False)
    best = analyze(root, resolve=resolve, info=info).best
    assert best.addr == 0x140001000 and any("only forwards" in line for line in best.evidence)


def test_static_crt_needs_exit_to_reach_exit_process():
    root, resolve, info = static_exe(exit_reaches=False)
    assert analyze(root, resolve=resolve, info=info).entries == ()


def test_static_crt_rules_are_off_for_dynamic_crt_images():
    root, resolve, _info = static_exe()
    dynamic = BinaryInfo(format="pe", image_type="exe", subsystem="console", image_base=0x140000000,
                         libraries=("vcruntime140.dll", "kernel32.dll"))
    assert not PATTERNS_BY_ID["msvc-static-main"].applies_to(dynamic)
    assert analyze(root, resolve=resolve, info=dynamic).entries == ()


# --------------------------------------------------------------------------- WinMain/main argument constraints


def test_winmain_prefers_the_image_base_argument_over_a_show_window_helper():
    invoke = [(imp("_get_narrow_winmain_command_line"), []), (fn(0x140001800), []),  # __scrt_get_show_window_mode
              (fn(0x140001000), [Ref(addr=0x140000000), Ref(addr=0), UNKNOWN, UNKNOWN]),
              (imp("exit"), [UNKNOWN])]
    info = BinaryInfo(format="pe", image_type="exe", subsystem="gui", image_base=0x140000000)
    best = analyze([(fn(0x140002000), [], invoke)], info=info).best
    assert (best.addr, best.kind) == (0x140001000, KIND_WINMAIN)
    assert best.alternatives == (0x140001800,)


def test_winmain_with_a_wrong_instance_constant_is_rejected():
    hop = Hop((), arg_equals=((0, (IMAGE_BASE,)), (1, (0,))), min_args=4)
    pattern = Pattern(id="w", kind=KIND_WINMAIN, hops=(hop,))
    info = BinaryInfo(format="pe", image_base=0x400000)
    wrong = [(fn(0x401000), [Ref(addr=0x10000000), Ref(addr=0)])]
    assert analyze(wrong, [pattern], info=info).entries == ()
    hidden = [(fn(0x401000), [])]  # parameters Binary Ninja hides are neutral
    assert analyze(hidden, [pattern], info=info).best.addr == 0x401000
    computed = [(fn(0x401000), [Ref(result_of=0x10), Ref(addr=0)])]  # GetModuleHandle(NULL)
    assert analyze(computed, [pattern], info=info).best.addr == 0x401000
    unknown_base = [(fn(0x401000), [Ref(addr=0x10000000), Ref(addr=0)])]
    assert analyze(unknown_base, [pattern], info=None).best.addr == 0x401000


def test_main_prefers_candidates_with_arguments():
    hop = Hop((), min_args=2, pick="last")
    pattern = Pattern(id="m", kind=KIND_MAIN, hops=(hop,))
    best = analyze([(fn(0x10), [UNKNOWN, UNKNOWN]), (fn(0x20), [])], [pattern]).best
    assert best.addr == 0x10 and best.alternatives == (0x20,)


# --------------------------------------------------------------------------- ELF: stripped static start code


def start_call(main_index=0, *, noreturn=True, stack=True, count=7):
    args = [UNKNOWN] * count
    args[main_index] = code(0x401D35)
    if stack and main_index == 0:
        args[1], args[2] = Ref(stack=True), Ref(stack=True)
    return [call(fn(0x402500), args, site=0x401C30, noreturn=noreturn)]


def test_stripped_static_start_with_evidence_reaches_the_threshold():
    best = analyze(start_call(), info=ELF_STATIC).best
    assert (best.addr, best.pattern, best.confidence) == (0x401D35, "elf-start", 0.75)
    assert any("does not return" in line for line in best.evidence)
    assert analyze(start_call(noreturn=False), info=ELF_STATIC).best.confidence == 0.45
    assert analyze(start_call(stack=False), info=ELF_STATIC).best.confidence == 0.45


def test_stripped_static_bionic_and_freebsd():
    bionic = [call(fn(0x1700), [param(0), Ref(addr=0), code(0x1800), Ref(addr=0x3D00)], noreturn=True)]
    best = analyze(bionic, info=ELF_STATIC).best
    assert (best.addr, best.pattern, best.confidence) == (0x1800, "elf-start-bionic", 0.7)
    without_evidence = [call(fn(0x1700), [param(0), Ref(addr=0), code(0x1800), Ref(addr=0x3D00)])]
    assert analyze(without_evidence, info=ELF_STATIC).entries == ()
    freebsd = [call(fn(0x201000), [Ref(stack=True), Ref(stack=True), UNKNOWN, param(0), code(0x201A00)],
                    noreturn=True)]
    assert analyze(freebsd, info=ELF_STATIC).best.pattern == "elf-start-freebsd"


def test_crt1_exit_main_variants():
    named = [call(fn(0x400100, "handle_static_init"), [UNKNOWN] * 3, site=0x10),
             call(fn(0x400200, "main"), [UNKNOWN] * 3, site=0x20),
             call(imp("exit"), [Ref(result_of=0x20)], site=0x30)]
    best = analyze(named, info=ELF_STATIC, entry=("_start", 0x400000)).best
    assert (best.addr, best.pattern) == (0x400200, "crt1-exit")
    stripped = [call(fn(0x400100), [UNKNOWN] * 3, site=0x10), call(fn(0x400200), [UNKNOWN] * 3, site=0x20),
                call(imp("exit"), [Ref(result_of=0x20)], site=0x30)]
    best = analyze(stripped, info=ELF_STATIC).best
    assert (best.addr, best.pattern, best.confidence) == (0x400200, "crt1-exit", 0.8)
    static = [call(fn(0x400100), [UNKNOWN] * 3, site=0x10), call(fn(0x400200), [UNKNOWN] * 3, site=0x20),
              call(fn(0x400300), [Ref(result_of=0x20)], site=0x30, noreturn=True)]
    best = analyze(static, info=ELF_STATIC).best
    assert (best.addr, best.pattern, best.confidence) == (0x400200, "crt1-noreturn", 0.6)
    newlib = [call(imp("atexit"), [UNKNOWN]), call(fn(0x400050, "__libc_init_array"), []),
              call(fn(0x400200, "main"), [UNKNOWN] * 3), call(fn(0x400300, "exit"), [UNKNOWN])]
    assert analyze(newlib, info=ELF_STATIC).best.addr == 0x400200


def test_crt1_rules_do_not_run_when_libc_start_main_matched():
    chain = chains.glibc()
    assert [e.pattern for e in analyze(chain.calls, info=chain.info, entry=chain.entry).entries] == ["glibc"]


def test_glibc_on_powerpc_reads_main_from_the_startup_info_block():
    stinfo = Ref(addr=0x10020000, fields=(Ref(addr=0x10030000), code(0x10000500), code(0x10000600)))
    calls = [call(imp("__libc_start_main"), [UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, stinfo, UNKNOWN])]
    info = BinaryInfo(format="elf", bits=64, machine="ppc64", image_type="exe")
    best = analyze(calls, info=info, entry=("_start", 0x10000100)).best
    assert (best.addr, best.pattern) == (0x10000500, "glibc-ppc")
    assert "word 1 of the block in argument 5" in best.evidence[-1]
    assert not PATTERNS_BY_ID["glibc-ppc"].applies_to(BinaryInfo(format="elf", machine="x86_64"))
    short = Ref(addr=0x10020000, fields=(Ref(addr=1),))
    assert analyze([call(imp("__libc_start_main"), [UNKNOWN] * 5 + [short])], info=info).entries == ()


def test_macho_crt1_without_lc_main():
    calls = [call(fn(0x100001000, "_start"), [UNKNOWN], calls=[
        (fn(0x100002000), [UNKNOWN] * 4), (imp("exit"), [UNKNOWN])])]
    tree = [call(fn(0x100002000), [UNKNOWN] * 4, site=0x100001010),
            call(imp("exit"), [Ref(result_of=0x100001010)], site=0x100001020)]
    calls = [call(fn(0x100001000, "_start"), [UNKNOWN], site=0x100000F10, calls=None)]
    info = BinaryInfo(format="macho", bits=64, machine="x86_64", image_type="exe", entry=0x100000F00)
    best = analyze(calls, resolve={0x100001000: tree}, info=info, entry=("start", 0x100000F00)).best
    assert (best.addr, best.pattern, best.prototype) == (0x100002000, "macho-crt1", MAIN_APPLE)


def test_lc_main_uses_the_apple_prototype():
    best = analyze([], info=BinaryInfo(format="macho", main=0x100003F50, entry=0x100003F50)).best
    assert best.prototype == MAIN_APPLE


# --------------------------------------------------------------------------- Cygwin / MSYS2


def test_cygwin_named_and_stripped():
    named = [(fn(0x100416DB0, "cygwin_crt0"), [code(0x100417370)])]
    info = BinaryInfo(format="pe", image_type="exe", subsystem="console", libraries=("cygwin1.dll",))
    assert analyze(named, info=info).best.pattern == "cygwin"
    stripped = [(fn(0x100416DB0), [code(0x100417370)], [(fn(0x100416E20), [param(0), Ref(addr=0)]),
                                                       (imp("_dll_crt0"), [])])]
    best = analyze(stripped, info=info).best
    assert (best.addr, best.pattern) == (0x100417370, "cygwin-stripped")
    no_dll_crt0 = [(fn(0x100416DB0), [code(0x100417370)], [(imp("malloc"), [])])]
    assert analyze(no_dll_crt0, info=info).entries == ()
    assert not PATTERNS_BY_ID["cygwin-stripped"].applies_to(
        BinaryInfo(format="pe", image_type="exe", libraries=("kernel32.dll",)))


def test_cygwin_gui_winmain():
    main_calls = [(imp("GetStartupInfoA"), [UNKNOWN]), (fn(0x100401500), [Ref(result_of=0x1), Ref(addr=0), UNKNOWN,
                                                                         UNKNOWN])]
    calls = [(fn(0x100416DB0, "cygwin_crt0"), [code(0x100401400)])]
    info = BinaryInfo(format="pe", image_type="exe", subsystem="gui", libraries=("cygwin1.dll",))
    report = analyze(calls, resolve={0x100401400: main_calls}, info=info)
    assert report.best.kind == KIND_WINMAIN and report.best.addr == 0x100401500


# --------------------------------------------------------------------------- Rust (stripped), D, Nim


def rust_root(main_calls):
    return chains.glibc(0x408BE0).calls, {0x408BE0: main_calls}


RUST = ("rust",)  # the binary shows Rust evidence (panic-location strings, runtime symbols)
VTABLE = fn_vtable(0x44B6A8)
RELEASE_MAIN = [(fn(0x42D3F0), [code(0x408A30), VTABLE, param(0), param(1), Ref(addr=0)])]
#: The body of a non-inlined lang_start<()>(main, argc, argv, sigpipe) in a debug build.
LANG_START = [(fn(0x42D3F0), [Ref(stack=True), VTABLE, param(1), param(2), param(3)])]


def test_stripped_rust_release_main():
    calls, resolve = rust_root(RELEASE_MAIN)
    report = analyze(calls, resolve=resolve, info=chains.ELF_EXE, entry=("_start", 0x401040), runtimes=RUST)
    rust = report.best
    assert (rust.kind, rust.addr, rust.pattern, rust.prototype) == (KIND_RUST_MAIN, 0x408A30, "rust-stripped", "")
    assert any("argument 1 points to a dyn Fn vtable" in line for line in rust.evidence)
    c_main = next(e for e in report.entries if e.kind == KIND_MAIN)
    assert c_main.prototype == MAIN_NO_ENVP  # rustc's main(argc, argv)
    assert rust.confidence == pytest.approx(0.8 * c_main.confidence, abs=0.01)


def test_stripped_rust_debug_main():
    calls, resolve = rust_root([(fn(0x408B50), [code(0x408A30), param(0), param(1), Ref(addr=0)], LANG_START)])
    debug = analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=RUST).best
    assert debug.pattern == "rust-stripped-debug"
    assert any("passes a dyn Fn vtable as argument 1" in line for line in debug.evidence)
    computed = rust_root([(fn(0x408B50), [code(0x408A30), param(0), param(1), UNKNOWN], LANG_START)])
    assert {e.kind for e in analyze(computed[0], resolve=computed[1], info=chains.ELF_EXE,
                                    runtimes=RUST).entries} == {KIND_MAIN}  # ELF: the sigpipe constant is needed
    c_main = Pattern(id="c", kind=KIND_MAIN, hops=(Hop(min_args=2, unnamed=True),))
    pe_calls = [(fn(0x140001200), [UNKNOWN, UNKNOWN],
                 [(fn(0x140001300), [code(0x140001400), param(0), param(1), UNKNOWN], LANG_START)])]
    pe = analyze(pe_calls, [PATTERNS_BY_ID["rust-stripped-debug-pe"], c_main], info=PE_EXE_STATIC, runtimes=RUST)
    assert (pe.best.kind, pe.best.addr) == (KIND_RUST_MAIN, 0x140001400)  # PE: Binary Ninja may hide it


def test_the_stripped_rust_rules_need_rust_evidence():
    # the reviewer's probe: a stripped C main whose only call is return run(handler, &config)
    probe = rust_root([(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8)])])
    report = analyze(probe[0], resolve=probe[1], info=chains.ELF_EXE)
    assert [e.kind for e in report.entries] == [KIND_MAIN]
    assert report.entries[0].prototype == PROTOTYPES[KIND_MAIN]  # envp is kept: it is not rustc's main
    # ... still C on ELF when the binary does contain Rust code: argc, argv and sigpipe are missing
    with_rust = analyze(probe[0], resolve=probe[1], info=chains.ELF_EXE, runtimes=RUST)
    assert [e.kind for e in with_rust.entries] == [KIND_MAIN]
    # rustc's exact shape without any Rust evidence: not reported, and the report says why
    calls, resolve = rust_root(RELEASE_MAIN)
    plain = analyze(calls, resolve=resolve, info=chains.ELF_EXE)
    assert [e.kind for e in plain.entries] == [KIND_MAIN] and plain.entries[0].prototype == PROTOTYPES[KIND_MAIN]
    assert any("no rust evidence" in n for n in plain.notes)


@pytest.mark.parametrize("main_calls", [
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8), param(0), param(1)])],  # run(cb, &cfg, argc, argv)
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8), param(0), param(1), UNKNOWN])],  # computed 5th
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8), param(0), UNKNOWN, Ref(addr=0)])],  # argv not passed
])
def test_elf_rust_shape_is_strict_even_with_rust_evidence(main_calls):
    calls, resolve = rust_root(main_calls)
    entries = analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=RUST).entries
    assert {e.kind for e in entries} == {KIND_MAIN}


def test_pe_keeps_the_lenient_rust_shape_only_with_evidence():
    # A /MT Rust program: a C main typed main(argc) whose only call hides argc, argv and sigpipe
    calls = [(fn(0x140001100), [UNKNOWN, UNKNOWN], [(fn(0x140002000), [code(0x140003000),
                                                                      fn_vtable(0x140385E70, drop=0x140002100)])])]
    patterns = [PATTERNS_BY_ID["rust-stripped-pe"], Pattern(id="c", kind=KIND_MAIN, hops=(Hop(min_args=2,
                                                                                               unnamed=True),))]
    found = analyze(calls, patterns, info=PE_EXE_STATIC, runtimes=RUST).best
    assert (found.kind, found.addr, found.pattern) == (KIND_RUST_MAIN, 0x140003000, "rust-stripped-pe")
    assert analyze(calls, patterns, info=PE_EXE_STATIC).best.kind == KIND_MAIN
    assert not PATTERNS_BY_ID["rust-stripped-pe"].applies_to(chains.ELF_EXE)
    assert not PATTERNS_BY_ID["rust-stripped"].applies_to(PE_EXE_STATIC)
    assert not PATTERNS_BY_ID["rust-stripped-pe"].applies_to(BinaryInfo())  # needs a known PE subsystem


def test_runtime_evidence_is_asked_for_lazily_and_once():
    asked = []

    def evidence():
        asked.append(1)
        return ["Rust"]

    calls, resolve = rust_root(RELEASE_MAIN)
    assert analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=evidence).best.kind == KIND_RUST_MAIN
    assert len(asked) == 1  # several gated patterns, one question
    assert analyze(chains.glibc().calls, info=chains.ELF_EXE, runtimes=evidence).best.kind == KIND_MAIN
    assert len(asked) == 1  # nothing gated matched: never asked

    def broken():
        raise OSError("view closed")

    report = analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=broken)
    assert report.best.kind == KIND_MAIN and any("could not look for runtime evidence" in n for n in report.notes)
    odd = analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=lambda: "rust")
    assert odd.best.kind == KIND_MAIN and any("ignored the runtime evidence" in n for n in odd.notes)


@pytest.mark.parametrize("runtimes", ["rust", b"rust", 5, [""], [5], ["x" * 65], ["r" + chr(0)],
                                      [f"r{i}" for i in range(17)]])
def test_invalid_runtimes(runtimes):
    with pytest.raises(ParseError):
        analyze([], runtimes=runtimes)


def test_runtime_field_is_validated():
    for bad in ("Rust!", 5):
        with pytest.raises(ModelError):
            Pattern(id="p", kind=KIND_MAIN, hops=(Hop(("main",)),), runtime=bad)
    assert Pattern(id="p", kind=KIND_MAIN, hops=(Hop(("main",)),), runtime="rust").runtime == "rust"


@pytest.mark.parametrize("main_calls", [
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8), param(0), param(1), Ref(addr=9)])],  # sigpipe 9
    [(fn(0x42D3F0), [code(0x408A30), code(0x44B6A8), param(0), param(1)])],  # vtable is code
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8), param(1), param(0)])],  # wrong parameters
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8)]), (fn(0x42D400), [])],  # more than one call
    [(fn(0x42D3F0, "run_app"), [code(0x408A30), Ref(addr=0x44B6A8)])],  # a named C function
    [(fn(0x42D3F0), [code(0x408A30), param(0), param(1)])],  # C: return run(callback, argc, argv)
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8)])],  # C: return run(handler, &config)
    [(fn(0x42D3F0), [code(0x408A30), Ref(addr=0x44B6A8), param(0), param(1)])],  # run(handler, &config, argc, argv)
])
@pytest.mark.parametrize("runtimes", [None, ("rust",)])
def test_ordinary_c_mains_are_not_rust(main_calls, runtimes):
    calls, resolve = rust_root(main_calls)
    kinds = {e.kind for e in analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=runtimes).entries}
    assert kinds == {KIND_MAIN}


@pytest.mark.parametrize("data", [
    Ref(addr=0x44B6A8),  # the words could not be read
    fn_vtable(0x44B6A8, methods=(0x408C00, 0x408C40)),  # too few words
    fn_vtable(0x44B6A8, methods=(0x408C00, 0x408C40, 0)),  # a method that is not code
    fn_vtable(0x44B6A8, size=12, align=8),  # align does not divide the size
    fn_vtable(0x44B6A8, size=6, align=6),  # align is not a power of two
    fn_vtable(0x44B6A8, size=0, align=0),  # no align
    fn_vtable(0x44B6A8, size=1 << 21, align=8),  # an implausible closure size
    fn_vtable(0x44B6A8, align=1 << 13, size=1 << 13),  # an implausible align
    Ref(addr=0x44B6A8, fields=tuple(code(0x408C00 + 0x10 * i) for i in range(6))),  # a C table of callbacks
    Ref(addr=0x44B6A8, fields=(Ref(addr=0x10), Ref(addr=8), Ref(addr=8), code(1), code(2), code(3))),  # drop 0x10
    Ref(addr=0x44B6A8, fields=(imp("free"), Ref(addr=8), Ref(addr=8), code(1), code(2), code(3))),  # drop imported
    Ref(addr=0x44B6A8, fields=(Ref(addr=0), Ref(addr=8), Ref(addr=8), code(1), code(2), imp("f"))),  # an import
])
def test_rustcs_exact_shape_with_data_that_is_no_fn_vtable_is_c(data):
    """A C main ``return run(cb, &config, argc, argv, 0)`` in a binary that links Rust code: still C."""
    assert not is_fn_vtable(data)
    calls, resolve = rust_root([(fn(0x42D3F0), [code(0x408A30), data, param(0), param(1), Ref(addr=0)])])
    entries = analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=RUST).entries
    assert {e.kind for e in entries} == {KIND_MAIN}


@pytest.mark.parametrize("callee", [
    None,  # the callee could not be read
    [],  # it makes no call
    [(fn(0x42D3F0), [Ref(stack=True), Ref(addr=0x44B6A8), param(1), param(2), param(3)])],  # no vtable
    [(fn(0x42D3F0), [VTABLE, Ref(stack=True), param(1), param(2), param(3)])],  # the vtable in the wrong place
])
def test_rustcs_debug_shape_needs_lang_start_internal_behind_it(callee):
    """A C main ``return run(cb, argc, argv, 0)``: only Rust when the callee passes a dyn Fn vtable on."""
    target = (fn(0x408B50), [code(0x408A30), param(0), param(1), Ref(addr=0)])
    calls, resolve = rust_root([target if callee is None else target + (callee,)])
    entries = analyze(calls, resolve=resolve, info=chains.ELF_EXE, runtimes=RUST).entries
    assert {e.kind for e in entries} == {KIND_MAIN}


def test_fn_vtable_shapes():
    assert is_fn_vtable(VTABLE) and is_fn_vtable(fn_vtable(0x1000, drop=0x408B00))
    assert is_fn_vtable(fn_vtable(0x1000, size=4, align=4)) and is_fn_vtable(fn_vtable(0x1000, size=0, align=1))
    assert is_fn_vtable(Ref(addr=0x1000, fields=VTABLE.fields + (Ref(addr=7), Ref(addr=9))))  # more words read
    for not_a_table in (None, Ref(), param(1), code(0x44B6A8), Ref(addr=0x44B6A8, imported=True),
                        Ref(fields=VTABLE.fields), Ref(addr=0x44B6A8, param=2, fields=VTABLE.fields),
                        Ref(addr=0x1000, fields=(Ref(addr=0), Ref(), Ref(addr=8)) + VTABLE.fields[3:]),
                        Ref(addr=0x1000, fields=(Ref(addr=0), code(8), Ref(addr=8)) + VTABLE.fields[3:])):
        assert not is_fn_vtable(not_a_table)


@pytest.mark.parametrize("field", ["vtable_arg", "callee_vtable_arg"])
def test_vtable_hop_fields(field):
    for bad in (-1, 64, "1", True):
        with pytest.raises(ModelError):
            Hop(**{field: bad})
    hop = Hop(arg=0, **{field: 1})
    assert getattr(hop, field) == 1 and hop.structural and Hop(("x",), **{field: 1}).structural
    assert not Hop(("x",)).structural


def test_named_rust_sets_the_c_main_prototype():
    report = analyze(*chains.rust_linux(release=True)[:1], resolve=chains.rust_linux(release=True).resolve,
                     info=chains.ELF_EXE)
    c_main = next(e for e in report.entries if e.kind == KIND_MAIN)
    assert c_main.prototype == MAIN_NO_ENVP and report.best.prototype == ""


def test_d_and_nim():
    d_calls, d_resolve = rust_root([(imp("_d_run_main"), [param(0), param(1), code(0x409000, "_Dmain")])])
    d = analyze(d_calls, resolve=d_resolve, info=chains.ELF_EXE).best
    assert (d.kind, d.addr, d.name, d.prototype) == (KIND_D_MAIN, 0x409000, "_Dmain", "")
    nim_calls, nim_resolve = rust_root([(fn(0x409100, "NimMain"), [], [
        (fn(0x409200, "PreMain"), []), (fn(0x409300, "NimMainInner"), [], [(fn(0x409400, "NimMainModule"), [])])])])
    nim = analyze(nim_calls, resolve=nim_resolve, info=chains.ELF_EXE).best
    assert (nim.kind, nim.addr, nim.name) == (KIND_NIM_MAIN, 0x409400, "NimMainModule")
    assert nim.prototype == PROTOTYPES[KIND_NIM_MAIN]


# --------------------------------------------------------------------------- Go pclntab symbols


def test_go_main_from_pclntab_symbols():
    report = analyze([(fn(0x464000), [])], entry=("sub_463f00", 0x463F00),
                     symbols={"main.main": 0x4A1B20, "runtime.main": 0x436000})
    best = report.best
    assert (best.kind, best.addr, best.pattern, best.confidence) == (KIND_GO_MAIN, 0x4A1B20, "go-pclntab", 0.95)


def test_go_pattern_starts_at_runtime_main_from_pclntab():
    runtime_main = [(fn(0x43A500, "runtime.unlockOSThread"), []), (fn(0x4A1B20), []), (fn(0x43A700, "runtime.exit"),
                                                                                        [Ref(addr=0)])]
    report = analyze(None, resolve={0x436000: runtime_main}, symbols={"runtime.main": 0x436000})
    assert (report.best.kind, report.best.addr, report.best.pattern) == (KIND_GO_MAIN, 0x4A1B20, "go")


def test_go_pclntab_agrees_with_runtime_main():
    runtime_main = [(fn(0x43A500, "runtime.unlockOSThread"), []), (fn(0x4A1B20), []), (fn(0x43A700, "runtime.exit"),
                                                                                        [Ref(addr=0)])]
    best = analyze(None, resolve={0x436000: runtime_main},
                   symbols={"runtime.main": 0x436000, "main.main": 0x4A1B20}).best
    assert best.pattern == "go-pclntab" and any("also matched by go" in line for line in best.evidence)


@pytest.mark.parametrize("symbols", [["main.main"], {"": 1}, {"x" * 300: 1}, {"main.main": -1},
                                     {"main.main": "0x10"}, {f"f{i}": i for i in range(65)}, {5: 1}])
def test_invalid_symbols(symbols):
    with pytest.raises(ParseError):
        analyze([], symbols=symbols)


# --------------------------------------------------------------------------- drivers, UMDF, UEFI, no stub


def test_gs_driver_entry_with_a_hidden_registry_path():
    calls = [(fn(0x1C0006044), [], []), (fn(0x1C000175C), [param(0)], [(imp("IoCreateDevice"), [param(0)])])]
    best = analyze(calls, info=chains.PE_DRIVER, entry=("GsDriverEntry", 0x1C0006010)).best
    assert (best.addr, best.pattern) == (0x1C000175C, "wdk-gs")


def test_gs_rule_is_tight():
    # a raw DriverEntry (no stub) that delegates to an internal Init(DriverObject, RegistryPath)
    raw = [(fn(0x140001100), [UNKNOWN], []), (fn(0x140001200), [param(0), param(1)], [])]
    assert analyze(raw, [PATTERNS_BY_ID["wdk-gs"]]).entries == ()  # the call before it takes an argument
    three = [(fn(0x140001050), [], []), (fn(0x140001100), [], []), (fn(0x140001200), [param(0), param(1)], [])]
    assert analyze(three, [PATTERNS_BY_ID["wdk-gs"]]).entries == ()  # more than two calls
    first = [(fn(0x140001200), [param(0), param(1)], [])]
    assert analyze(first, [PATTERNS_BY_ID["wdk-gs"]]).entries == ()  # no cookie call before it
    importing_cookie = [(fn(0x140001100), [], [(imp("KeQueryTimeIncrement"), [])]),
                        (fn(0x140001200), [param(0), param(1)], [])]
    assert analyze(importing_cookie, [PATTERNS_BY_ID["wdk-gs"]]).entries == ()


@pytest.mark.parametrize("image_type, kind", [("driver", KIND_DRIVERENTRY), ("dll", KIND_DLLMAIN)])
def test_entry_functions_without_a_crt_stub(image_type, kind):
    info = BinaryInfo(format="pe", image_type=image_type, subsystem="native" if image_type == "driver" else "gui")
    calls = [(imp("IoCreateDevice" if kind == KIND_DRIVERENTRY else "DisableThreadLibraryCalls"), [param(0)]),
             (fn(0x10002000), [UNKNOWN])]
    best = analyze(calls, info=info, entry=("sub_10001000", 0x10001000)).best
    assert (best.addr, best.kind, best.pattern) == (0x10001000, kind, "entry-itself")
    assert best.confidence == pytest.approx(0.65)
    no_param = [(imp("Sleep"), [UNKNOWN])]
    assert analyze(no_param, info=info, entry=("sub_10001000", 0x10001000)).best.confidence == 0.55


def test_no_stub_rule_needs_imports_and_no_runtime_signs():
    info = BinaryInfo(format="pe", image_type="dll")
    assert analyze([(fn(0x10002000), [])], info=info, entry=("x", 0x10001000)).entries == ()
    with_crt = [(imp("_initterm"), []), (imp("Sleep"), [])]
    assert analyze(with_crt, info=info, entry=("x", 0x10001000)).entries == ()
    assert analyze([(imp("Sleep"), [])], info=BinaryInfo(format="pe", image_type="exe"),
                   entry=("x", 0x10001000)).entries == ()
    assert analyze([(imp("Sleep"), [])], info=info, entry="x").entries == ()
    assert analyze([(imp("Sleep"), [])], info=None, entry=("x", 0x10001000)).entries == ()


def test_umdf_driver_entry():
    info = BinaryInfo(format="pe", image_type="dll", subsystem="gui")
    stub = [(imp("WdfVersionBind"), [UNKNOWN]), (fn(0x180002000), [param(2), param(3)])]
    best = analyze(None, resolve={"FxDriverEntryUm": stub}, info=info).best
    assert (best.kind, best.addr, best.pattern) == (KIND_DRIVERENTRY, 0x180002000, "umdf")


EFI = BinaryInfo(format="pe", bits=64, image_type="exe", subsystem="efi-application")


def test_edk2_module_entry_point():
    entry_list = [(fn(0x2000), [param(0), param(1)])]
    calls = [call(fn(0x1100), [param(0), param(1)], calls=[(fn(0x1110), [param(0), param(1)])]),
             call(fn(0x1200), [param(0), param(1)], site=0x1010, returned=True, calls=None),
             call(fn(0x1300), [param(0), param(1)], calls=[])]
    best = analyze(calls, resolve={0x1200: [call(fn(0x2000), [param(0), param(1)], tail=True)]}, info=EFI,
                   entry=("_ModuleEntryPoint", 0x1000)).best
    assert (best.kind, best.addr, best.pattern, best.name) == (KIND_EFI_MAIN, 0x2000, "uefi", "UefiMain")
    assert any("only forwards" in line for line in best.evidence)
    assert entry_list


def test_edk2_with_the_entry_list_inlined_and_gnu_efi():
    calls = [call(fn(0x1100), [param(0), param(1)], calls=[]),
             call(fn(0x2000), [param(0), param(1)], returned=True, calls=[(imp("x"), [])])]
    best = analyze(calls, info=EFI).best
    assert best.addr == 0x2000
    gnu = [call(fn(0x1500), [UNKNOWN, UNKNOWN, param(0), param(1)]),
           call(fn(0x2000), [param(0), param(1)], tail=True, calls=[])]
    assert analyze(gnu, info=EFI).best.addr == 0x2000
    assert analyze(gnu, info=BinaryInfo(format="pe", image_type="exe", subsystem="console")).entries == ()


# --------------------------------------------------------------------------- new hop fields: validation


@pytest.mark.parametrize("kwargs", [
    {"field": 0}, {"arg": 0, "field": 8}, {"pass_map": ((0, 1), (0, 2))}, {"pass_map": ((1, 0), (0, 1))},
    {"pass_map": ((0,),)}, {"pass_map": "x"}, {"min_passthrough": 9}, {"min_args": 65},
    {"arg_equals": ((0, ()),)}, {"arg_equals": ((0, ("x",)),)}, {"arg_equals": ((1, (0,)), (0, (0,)))},
    {"arg_equals": ((0, (-1,)),)}, {"arg_equals": "x"}, {"data_args": (1, 0)}, {"after_reach": ("",)},
    {"reach_depth": 0}, {"reach_depth": 5}, {"feeds_reach": 5}, {"max_calls": 0}, {"retry": (1,)},
    {"retry": (1, -1)}, {"retry": (1, 0)}, {"retry": (1, 0), "passthrough": (0, 1, 2), "arg": 0},
    {"evidence_required": True}, {"evidence_stack": (2, 1)}, {"returned": "yes"}, {"strict_args": True},
    {"strict_args": 1, "min_args": 2},
    {"optional": True, "names": ("a",), "feeds": ("exit",)},
])
def test_new_hop_fields_are_validated(kwargs):
    with pytest.raises(ModelError):
        Hop(**kwargs)


@pytest.mark.parametrize("kwargs", [
    {"strong": 1.5}, {"machines": ("",)}, {"libraries": [""]}, {"without_libraries": ("",)}, {"prototype": 5},
    {"prototype": "x" * 1025}, {"parent_prototype": "int main(void)"},
])
def test_new_pattern_fields_are_validated(kwargs):
    with pytest.raises(ModelError):
        Pattern(id="p", kind=KIND_MAIN, hops=(Hop(("main",)),), **kwargs)


def test_hop_mapping_combines_passthrough_and_pass_map():
    hop = Hop(passthrough=(0, 1), pass_map=((1, 3), (2, 2)))
    assert hop.mapping == ((0, 0), (1, 3), (2, 2)) and hop.structural
    assert Hop(("main",), min_args=2).structural is False


def test_pattern_restrictions_by_machine_and_libraries():
    pattern = Pattern(id="p", kind=KIND_MAIN, hops=(Hop(("main",)),), machines=("ppc",), libraries=("a.dll",),
                      without_libraries=("vcruntime",))
    assert pattern.applies_to(BinaryInfo(format="pe"))  # unknown machine and libraries never exclude
    assert not pattern.applies_to(BinaryInfo(machine="x86"))
    assert not pattern.applies_to(BinaryInfo(machine="ppc", libraries=("b.dll",)))
    assert pattern.applies_to(BinaryInfo(machine="ppc", libraries=("a.dll",)))
    assert not pattern.applies_to(BinaryInfo(machine="ppc", libraries=("a.dll", "vcruntime140.dll")))


def test_shape_constraints_do_not_apply_to_names():
    calls = [(fn(0x1100, "__security_init_cookie"), []), (fn(0x1150), []),
             (fn(0x1200, "DriverEntry"), [param(0), param(1)])]
    assert analyze(calls, [PATTERNS_BY_ID["wdk-gs"]]).best.addr == 0x1200


def test_a_null_raw_dllmain_retry_is_never_the_result():
    dispatch = [(Ref(addr=0), [param(0), param(1), param(2)]), (Ref(addr=0), [param(0), Ref(addr=0), param(2)]),
                (fn(0x1000), [param(0), param(1), param(2)], []), (fn(0x1000), [param(0), Ref(addr=0), param(2)], [])]
    assert analyze(dispatch, [PATTERNS_BY_ID["dllmain"]]).best.addr == 0x1000


def test_a_main_with_one_helper_call_is_not_taken_for_invoke_main():
    root, resolve, info = static_exe()
    seh = resolve[0x140005000]
    wrapper = [call(fn(0x140002010), [], site=0x140001200),
               call(fn(0x140006000), [UNKNOWN, UNKNOWN], site=0x140001210, returned=True)]
    resolve = {**resolve, 0x140001000: wrapper}
    best = analyze(root, resolve=resolve, info=info).best
    assert best.addr == 0x140001000 and seh
