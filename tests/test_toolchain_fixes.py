"""Toolchain-specific fixes on small inputs: ILT entry thunks, entry-named forwarders, Go under a cgo C main,
MinGW's TLS callback and the constant-free main rule (the larger views are in test_toolchain_views.py)."""

import binaryninja as bn
import pytest
from binaryninja import SymbolType, Variable, mlil_call, mlil_const_ptr, mlil_load, mlil_var

import chains
import views
from chains import UNKNOWN, fn, imp
from entry_finder import bn_adapter as adapter
from entry_finder.core.crt_patterns import PATTERNS_BY_ID, Hop, is_crt_helper
from entry_finder.core.errors import ModelError
from entry_finder.core.matcher import analyze
from entry_finder.core.models import KIND_GO_MAIN, Ref


def ilt_view(*, to_import=False):
    """A PE whose entry function only jumps to mainCRTStartup (incremental linking)."""
    bv = views.pe_msvc_view()
    real_entry = bv.get_function_at(views.PE_ENTRY)
    thunk = 0x140001020
    if to_import:
        bv.add_fake_symbol(bn.fake_auto_symbol(SymbolType.ImportAddressSymbol, 0x140003F00, "ExitProcess"))
        body = [mlil_call(thunk, mlil_load(mlil_const_ptr(0x140003F00)), tail=True)]
    else:
        body = [mlil_call(thunk, mlil_const_ptr(real_entry.start), tail=True)]
    bv.add_fake_function(thunk, name="_start", instructions=body)
    real_entry._symbol = bn.Symbol(SymbolType.FunctionSymbol, real_entry.start, "sub_140001400")
    real_entry._symbol.auto = True
    bv._entry = thunk
    return bv


def test_the_search_starts_behind_an_ilt_entry_thunk():
    bv = ilt_view()
    analysis = adapter.analyze_view(bv)
    assert analysis.root.addr == views.PE_ENTRY and analysis.report.best.addr == views.PE_MAIN
    assert analysis.notes[0].startswith("the entry function 0x140001020 only jumps to 0x140001400")
    chosen = adapter.analyze_view(bv, root_function=bv.get_function_at(0x140001020))
    assert chosen.root.addr == 0x140001020  # a function the user picked is taken as it is


def test_an_entry_that_jumps_to_an_import_is_kept():
    analysis = adapter.analyze_view(ilt_view(to_import=True))
    assert analysis.root.addr == 0x140001020 and not any("only jumps" in n for n in analysis.notes)


def test_entry_thunk_edge_cases(monkeypatch):
    bv = ilt_view()
    extractor = adapter.CallExtractor(bv)

    class NoStart:
        start = None

    func = NoStart()
    assert adapter._past_entry_thunk(bv, extractor, func, []) is func
    monkeypatch.setattr(adapter.CallExtractor, "code_ref",
                        lambda self, address, pointer=False: Ref(addr=0x140002F00, via=address, code=True))
    thunk = bv.get_function_at(0x140001020)
    notes = []
    assert adapter._past_entry_thunk(bv, extractor, thunk, notes) is thunk and notes == []  # no function there


def test_a_function_named_main_is_not_followed_into_what_it_forwards_to():
    bv = views.elf_glibc_view(named_main=True)
    argc, argv = Variable("argc"), Variable("argv")
    main = bv.get_function_at(views.ELF_MAIN)
    main.parameter_vars = [argc, argv]
    main._instructions = [mlil_call(0x401140, mlil_const_ptr(0x401800), [mlil_var(argc), mlil_var(argv)],
                                    tail=True)]
    bv.add_fake_function(0x401800, instructions=[])
    best = adapter.analyze_view(bv).report.best
    assert best.addr == views.ELF_MAIN and best.current_name == "main"
    unnamed = views.elf_glibc_view()
    stub = unnamed.get_function_at(views.ELF_MAIN)
    stub.parameter_vars = [argc, argv]
    stub._instructions = main._instructions
    unnamed.add_fake_function(0x401800, instructions=[])
    assert adapter.analyze_view(unnamed).report.best.addr == 0x401800  # an unnamed forwarder is a jump thunk
    assert adapter._entry_named(Ref(name="_WinMain")) and not adapter._entry_named(Ref(name="j_main"))


# --------------------------------------------------------------------------- Go under a cgo C main


def test_go_main_is_the_child_of_a_cgo_c_main():
    symbols = {"main.main": 0x4A0160, "runtime.main": 0x44AAE0}
    report = analyze(chains.glibc(0x47F160).calls, info=chains.ELF_EXE, symbols=symbols)
    go = next(e for e in report.entries if e.kind == KIND_GO_MAIN)
    assert go.parent == 0x47F160 and report.best == go
    assert any("Go runtime's start-up code" in line for line in go.evidence)
    alone = analyze([(fn(0x464000), [])], symbols=symbols).best
    assert alone.kind == KIND_GO_MAIN and alone.parent is None
    same = analyze(chains.glibc(0x4A0160).calls, info=chains.ELF_EXE, symbols=symbols)
    assert all(e.parent is None for e in same.entries)  # main.main found as the C main too: no loop


# --------------------------------------------------------------------------- MinGW-w64: TLS callback vs main


def mingw_tail(main_args):
    tls = [UNKNOWN, Ref(addr=2)]
    tmain = [
        (imp("SetUnhandledExceptionFilter"), [UNKNOWN]),
        (imp("_initterm"), [Ref(addr=0x140004958), Ref(addr=0x140004960)]),
        (fn(0x140001560), []),                       # __main
        (fn(0x1400015B0, "_TLS_Entry_0"), tls),       # __dyn_tls_init_callback(NULL, DLL_THREAD_ATTACH, NULL)
        (fn(0x140002640), []),
        (fn(0x1400027C0), main_args),                # main(argc): Binary Ninja hides unused parameters
        (imp("exit"), [UNKNOWN]),
    ]
    return [(fn(0x140001010), [], tmain)]


def test_mingw_main_is_not_the_tls_callback():
    best = analyze(mingw_tail([UNKNOWN]), info=chains.PE_EXE).best
    assert (best.addr, best.pattern) == (0x1400027C0, "mingw-main")
    unnamed_tls = mingw_tail([UNKNOWN])
    unnamed_tls[0][2][3] = (fn(0x1400015B0), [Ref(addr=0), Ref(addr=2)])  # no name: the constants decide
    assert analyze(unnamed_tls, info=chains.PE_EXE).best.addr == 0x1400027C0
    assert is_crt_helper("_TLS_Entry_0") and is_crt_helper("_TLS_Entry_12")


def test_const_free_hops():
    hop = PATTERNS_BY_ID["mingw-main"].hops[-1]
    assert hop.const_free and hop.structural and Hop(("x",), const_free=True).structural
    with pytest.raises(ModelError):
        Hop(const_free="yes")
    constants = mingw_tail([Ref(addr=1), UNKNOWN])  # a "main" with a constant argument is not main
    best = analyze(constants, info=chains.PE_EXE).best
    assert best is None or best.addr != 0x1400027C0



def test_a_self_named_macho_main_gets_the_apple_prototype():
    from entry_finder.core.models import BinaryInfo
    from entry_finder.core.prototypes import MAIN_APPLE, PROTOTYPES

    macho = analyze([], info=BinaryInfo(format="macho"), entry=("_main", 0x100000590)).best
    assert macho.pattern == "self" and macho.prototype == MAIN_APPLE
    elf = analyze([], info=BinaryInfo(format="elf"), entry=("main", 0x401136)).best
    assert elf.prototype == PROTOTYPES["MAIN"]
    winmain = analyze([], info=BinaryInfo(format="macho"), entry=("WinMain", 0x1000)).best
    assert winmain.prototype == PROTOTYPES["WINMAIN"]


def legacy_tmain(name):
    tmain = [(imp("_initterm_e"), [Ref(addr=0x402000), Ref(addr=0x402008)]),
             (imp("_initterm"), [Ref(addr=0x402010), Ref(addr=0x402018)]),
             (fn(0x401800, "_IsNonwritableInCurrentImage"), [Ref(addr=0x403000)]),
             (fn(0x401000, name), [UNKNOWN, UNKNOWN]), (imp("exit"), [UNKNOWN])]
    return [(fn(0x401A00, "__security_init_cookie"), []), (fn(0x401600, "__tmainCRTStartup"), [], tmain)]


def test_legacy_msvc_wmain_by_name_and_main_without_names():
    named = analyze(legacy_tmain("wmain"), info=chains.PE_EXE32, entry=("wmainCRTStartup", 0x401400))
    assert [(e.kind, e.addr, e.pattern) for e in named.entries] == [("WMAIN", 0x401000, "msvc-legacy-wmain")]
    unnamed = analyze(legacy_tmain(""), info=chains.PE_EXE32).best
    assert (unnamed.kind, unnamed.pattern) == ("MAIN", "msvc-legacy-main")
    ucrt = legacy_tmain("wmain")
    ucrt[1][2].insert(0, (imp("_get_initial_wide_environment"), []))
    assert all(e.pattern != "msvc-legacy-wmain" for e in analyze(ucrt, info=chains.PE_EXE32).entries)
