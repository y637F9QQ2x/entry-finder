"""End to end on the synthetic toolchain views (see toolchain_views.py and toolchain_views_pe.py).

Each case covers a shape that once defeated a recognizer: a wmain that is an
import thunk, a driver that hides RegistryPath and copies DriverObject through
two registers, a /MT DLL whose dispatcher reaches no CRT import, a /MT
executable with a stripped Rust main, MinGW's TLS callback right before main,
a Debug build's incremental-linking entry thunk, and a cgo binary whose
pclntab entries are relative to runtime.text rather than to the text section.
"""

import os
from pathlib import Path

import binaryninja as bn
import pytest

import toolchain_views as tv
import toolchain_views_pe as pe
from entry_finder import bn_adapter as adapter
from entry_finder.core import binfmt, gopclntab


def best_of(bv):
    analysis = adapter.analyze_view(bv)
    return analysis, analysis.report.best


def test_flow_resolves_labels_and_addresses():
    text = tv.flow(0x1000, """
        a = 0
        goto @end
        f(1)
        noreturn
        end:
        return a
    """)
    assert text.splitlines() == ["00001000        a = 0", "00001004        goto 4", "00001008        f(1)",
                                 "00001008        noreturn", "0000100c        return a"]


# --------------------------------------------------------------------------- ELF


@pytest.mark.parametrize("builder, main, pattern, confidence", [
    (tv.armhf_pie, tv.ARMHF_MAIN, "glibc", 0.98),      # Thumb: the GOT value has the mode bit
    (tv.i386_pie, tv.I386_MAIN, "glibc", 0.98),        # push main@GOT(%ebx), folded by Binary Ninja
    (tv.mips_pie, tv.MIPS_MAIN, "glibc", 0.98),        # lw $a0, %got(main)($gp), folded too
    (tv.armhf_static, tv.ARMHF_STATIC_MAIN, "elf-start", 0.75),  # unnamed __libc_start_main, Thumb pointer
    (tv.musl_static, tv.MUSL_MAIN, "elf-start", 0.75),  # _start_c's no-return tail call, argc/argv from the stack
])
def test_elf_start_code(builder, main, pattern, confidence):
    analysis, best = best_of(builder())
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", main, pattern, confidence)
    assert analysis.info.format == "elf"


def test_armhf_thumb_pointer_and_entry():
    analysis = adapter.analyze_view(tv.armhf_pie())
    assert analysis.root.addr == tv.ARMHF_START and tv.ARMHF_MAIN in analysis.thumb
    assert analysis.info.machine == "arm" and analysis.info.entry == tv.ARMHF_START + 1


@pytest.mark.parametrize("builder, main", [(tv.glibc_x64_static, tv.X64_STATIC_MAIN),
                                           (tv.glibc_a64_static, tv.A64_STATIC_MAIN)])
def test_stripped_static_glibc_reaches_the_threshold(builder, main):
    # The no-return call and argc/argv from the initial stack lift the 0.45 fallback above the default threshold.
    best = adapter.analyze_view(builder()).report.best
    assert (best.addr, best.pattern, best.confidence) == (main, "elf-start", 0.75)


def test_aarch64_pie():
    analysis = adapter.analyze_view(tv.glibc_a64_pie())
    best = analysis.report.best
    assert (best.addr, best.pattern) == (tv.A64_PIE_MAIN, "glibc") and analysis.info.machine == "aarch64"


@pytest.mark.parametrize("builder, main, pattern, confidence", [
    (tv.uclibc, tv.UCLIBC_MAIN, "uclibc", 0.95),
    (lambda: tv.uclibc(static=True), tv.UCLIBC_STATIC_MAIN, "elf-start", 0.75),
    (tv.freebsd, tv.FREEBSD_MAIN, "freebsd", 0.93),
    # Binary Ninja shows 7 arguments for the stripped __libc_start1(argc, argv, env, cleanup, main)
    (lambda: tv.freebsd(static=True), tv.FREEBSD_STATIC_MAIN, "elf-start-freebsd", 0.7),
    (tv.android, tv.ANDROID_MAIN, "bionic", 0.93),
    (lambda: tv.android(static=True), tv.ANDROID_STATIC_MAIN, "elf-start-bionic", 0.7),
])
def test_more_libcs(builder, main, pattern, confidence):
    _analysis, best = best_of(builder())
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", main, pattern, confidence)


# --------------------------------------------------------------------------- Rust on Linux


@pytest.mark.parametrize("debug, user_main, pattern", [(False, tv.RUST_USER_RELEASE, "rust-stripped"),
                                                       (True, tv.RUST_USER_DEBUG, "rust-stripped-debug")])
def test_stripped_rust_on_linux(debug, user_main, pattern):
    bv = tv.rust_linux(debug=debug)
    assert adapter.runtime_evidence(bv) == ("rust",)  # library/std/src/... in .rodata
    report = adapter.analyze_view(bv).report
    best = report.best
    assert (best.kind, best.addr, best.pattern) == ("RUST_MAIN", user_main, pattern)
    c_main = next(e for e in report.entries if e.kind == "MAIN")
    assert c_main.prototype == "int main(int argc, char** argv)" and best.parent == c_main.addr


@pytest.mark.parametrize("debug", [False, True])
def test_stripped_rust_shape_without_a_dyn_fn_vtable_is_c(debug):
    """The same mains with C data where the vtable is (a C program linking Rust code): the C main only."""
    bv = tv.rust_linux(debug=debug, vtable=(1, 3, 0x40, 0x1000, 0x2000, 0))
    assert adapter.runtime_evidence(bv) == ("rust",)
    report = adapter.analyze_view(bv).report
    c_main = tv.RUST_MAIN_DEBUG if debug else tv.RUST_MAIN_RELEASE
    assert [(e.kind, e.addr) for e in report.entries] == [("MAIN", c_main)]


def test_stripped_rust_without_evidence_is_reported_as_c():
    report = adapter.analyze_view(tv.rust_linux(evidence=False)).report
    assert [e.kind for e in report.entries] == ["MAIN"]
    assert any("no rust evidence" in n for n in report.notes)


# --------------------------------------------------------------------------- Go with cgo


def test_go_cgo_uses_the_runtimes_text_base():
    notes = []
    bv = tv.go_cgo()
    found = adapter.go_symbols(bv, adapter.binary_info(bv), notes)
    assert found == {"main.main": tv.GO_MAIN_MAIN, "runtime.main": tv.GO_RUNTIME_MAIN}
    assert notes == [f"Go: the pclntab at {tv.GO_PCLNTAB:#x} was decoded with moduledata.text "
                     f"({tv.GO_RUNTIME_TEXT:#x})"]
    analysis, best = best_of(tv.go_cgo())
    assert (best.kind, best.addr, best.pattern) == ("GO_MAIN", tv.GO_MAIN_MAIN, "go-pclntab")
    c_main = next(e for e in analysis.report.entries if e.kind == "MAIN")
    assert c_main.addr == tv.GO_C_MAIN and best.parent == tv.GO_C_MAIN  # the runtime's C main, kept
    assert c_main.current_name == "main"  # not followed into the function it forwards to


def test_go_cgo_without_moduledata_drops_the_shifted_result():
    notes = []
    bv = tv.go_cgo(with_moduledata=False)
    assert adapter.go_symbols(bv, adapter.binary_info(bv), notes) == {}
    shifted, holder = tv.GO_MAIN_MAIN - 0x100, tv.GO_MAIN_MAIN - 0x160
    assert f"main.main decodes to {shifted:#x}, inside the function at {holder:#x}" in notes[0]
    assert [e.kind for e in adapter.analyze_view(bv).report.entries] == ["MAIN"]


def test_go_cgo_header_text_start_is_zero():
    bv = tv.go_cgo()
    table = adapter._source(bv, tv.GO_PCLNTAB, len(tv.go_pclntab()))
    assert gopclntab.header_text_start(table) == 0  # so the section start alone would shift every entry
    shifted = gopclntab.lookup(table, base=tv.GO_TEXT_SECTION)  # .text starts with the C start files
    assert shifted["main.main"] == tv.GO_MAIN_MAIN - 0x100


# --------------------------------------------------------------------------- Mach-O


@pytest.mark.parametrize("arch, machine, main", [("x86_64", "x86_64", 0x100000590), ("arm64", "aarch64", 0x100000598)])
def test_macho_headers_name_main(arch, machine, main):
    info = binfmt.sniff(tv.macho_header(arch), layout=binfmt.LAYOUT_FILE)
    assert (info.format, info.machine, info.image_type, info.main, info.entry) == ("macho", machine, "exe", main, main)


def test_macho_lc_main_view():
    analysis, best = best_of(tv.macho_x86_64())
    assert (best.kind, best.addr) == ("MAIN", tv.MACHO_MAIN) and best.confidence >= 0.97
    assert best.prototype == "int main(int argc, char** argv, char** envp, char** apple)"
    assert best.pattern == "self" and "also matched by macho-lc-main" in best.evidence
    assert analysis.info.main == tv.MACHO_MAIN  # read from the header's LC_MAIN


# --------------------------------------------------------------------------- Visual C++ 2015+


def test_wmain_that_is_an_import_thunk():
    bv = pe.msvc_wmain_import_thunk()
    best = adapter.analyze_view(bv).report.best
    assert (best.addr, best.kind, best.pattern) == (pe.WMAIN_IMPORT_MAIN, "WMAIN", "msvc-wmain")
    assert best.current_name == pe.WMAIN_IMPORT_NAME and best.confidence == pytest.approx(0.8)
    summary = adapter.apply_entry_points(bv, [best])
    assert summary.renamed == 1 and bv.get_function_at(pe.WMAIN_IMPORT_MAIN).name == "wmain"


def test_result_of_wmain_reaches_exit():
    bv = pe.msvc_wmain_import_thunk()
    calls = adapter.CallExtractor(bv).calls(bv.get_function_at(pe.WMAIN_IMPORT_SEH))
    wmain = next(c for c in calls if c.target.addr == pe.WMAIN_IMPORT_MAIN)
    exit_call = next(c for c in calls if c.target.name == "exit")
    assert exit_call.args[0].result_of == wmain.site and exit_call.noreturn
    assert exit_call.target.imported and exit_call.target.stub
    assert [a.param for a in wmain.args] == [None, None, None]


@pytest.mark.parametrize("winmain, kind, pattern", [(False, "MAIN", "msvc-main"), (True, "WINMAIN", "msvc-winmain")])
def test_msvc_x86(winmain, kind, pattern):
    analysis, best = best_of(pe.msvc_x86(winmain=winmain))
    assert (best.kind, best.addr, best.pattern) == (kind, pe.MSVC86_MAIN, pattern)
    assert best.confidence == pytest.approx(0.8)
    assert analysis.info.machine == "x86" and analysis.info.subsystem == ("gui" if winmain else "console")


def test_annotating_an_x86_main():
    bv = pe.msvc_x86()
    best = adapter.analyze_view(bv).report.best
    summary = adapter.apply_entry_points(bv, [best])
    assert summary.renamed == 1 and bv.get_function_at(pe.MSVC86_MAIN).name == "main"
    assert "__stdcall" not in bv.get_function_at(pe.MSVC86_MAIN).user_type.text  # main is cdecl on x86


def test_clang_cl():
    _analysis, best = best_of(pe.clang_cl())
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", pe.CLANGCL_MAIN, "msvc-main", 0.8)


@pytest.mark.parametrize("stripped, confidence", [(False, 0.99), (True, 0.8)])
def test_msvc_arm64_with_onecore_exit(stripped, confidence):
    analysis, best = best_of(pe.msvc_arm64(stripped=stripped))
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", pe.ARM64_MAIN, "msvc-main", confidence)
    assert analysis.info.machine == "aarch64"


def test_msvc_debug_build_behind_ilt_thunks():
    analysis, best = best_of(pe.msvc_x64_debug())
    assert (best.kind, best.addr, best.pattern) == ("MAIN", pe.DEBUG_MAIN, "msvc-main")
    assert best.confidence == 0.99 and analysis.root.addr == pe.DEBUG_MAINCRTSTARTUP
    assert any("incremental-linking thunk" in n for n in analysis.notes)
    assert any(f"through the thunk at {pe.DEBUG_J_MAIN:#x}" in line for line in best.evidence)


# --------------------------------------------------------------------------- Visual C++ /MT, DLLs, drivers


def test_static_crt_and_stripped_rust_main():
    report = adapter.analyze_view(pe.msvc_static_rust()).report
    kinds = {e.kind: e for e in report.entries}
    c_main = kinds["MAIN"]
    assert c_main.addr == pe.STATIC_C_MAIN and c_main.prototype == "int main(int argc, char** argv)"
    assert "msvc-static-main" in " ".join(c_main.evidence) or c_main.pattern == "msvc-static-main"
    rust = report.best
    assert (rust.kind, rust.addr, rust.pattern) == ("RUST_MAIN", pe.STATIC_USER_MAIN, "rust-stripped-pe")
    assert rust.parent == pe.STATIC_C_MAIN and rust.prototype == ""


def test_static_crt_without_names():
    bv = pe.msvc_static_rust()
    for func in bv.functions:  # as stripped as possible: no signature names either
        if func.start != pe.STATIC_ENTRY:
            func._symbol = bn.Symbol(bn.SymbolType.FunctionSymbol, func.start, f"sub_{func.start:x}")
            func._symbol.auto = True
    report = adapter.analyze_view(bv).report
    c_main = next(e for e in report.entries if e.kind == "MAIN")
    assert (c_main.addr, c_main.pattern) == (pe.STATIC_C_MAIN, "msvc-static-main")
    assert c_main.confidence == pytest.approx(0.75)
    assert report.best.addr == pe.STATIC_USER_MAIN


def test_static_crt_dll_main():
    best = adapter.analyze_view(pe.msvc_static_dll()).report.best
    assert (best.addr, best.kind, best.pattern) == (pe.DLL_MAIN, "DLLMAIN", "dllmain")
    assert best.addr not in (pe.DLL_DISPATCH, pe.DLL_CRT_DISPATCH)
    assert best.confidence >= 0.75 and any("argument 1 = 0" in line for line in best.evidence)


def test_driver_entry_through_register_copies():
    bv = pe.wdk_driver()
    analysis = adapter.analyze_view(bv)
    assert analysis.info.image_type == "driver"
    best = analysis.report.best
    assert (best.addr, best.kind, best.pattern) == (pe.DRIVER_ENTRY, "DRIVERENTRY", "wdk-gs")
    assert best.confidence == pytest.approx(0.73)
    call = adapter.CallExtractor(bv).calls(bv.get_function_at(pe.DRIVER_ENTRY_STUB))[1]
    assert call.args[0].param == 0 and call.returned


# --------------------------------------------------------------------------- MinGW-w64, MSYS2


def test_msys2():
    analysis, best = best_of(pe.msys2_exe())
    assert (best.addr, best.kind, best.pattern) == (pe.MSYS_MAIN, "MAIN", "cygwin-stripped")
    assert best.confidence == pytest.approx(0.85)
    assert "msys-2.0.dll" in analysis.info.libraries


def test_mingw_ucrt_main_behind_import_thunks():
    best = adapter.analyze_view(pe.mingw_ucrt()).report.best
    assert (best.addr, best.kind, best.pattern) == (pe.MINGW_UCRT_MAIN, "MAIN", "mingw-main")
    assert best.confidence >= 0.6


def test_mingw_msvcrt_main_is_not_the_tls_callback():
    analysis, best = best_of(pe.mingw_msvcrt())
    assert (best.kind, best.addr, best.pattern) == ("MAIN", pe.MINGW_MSVCRT_MAIN, "mingw-main")
    assert best.confidence == pytest.approx(0.6)
    assert pe.MINGW_MSVCRT_TLS not in best.alternatives  # _TLS_Entry_0(NULL, DLL_THREAD_ATTACH): a TLS callback
    assert "msvcrt.dll" in analysis.info.libraries


# --------------------------------------------------------------------------- legacy Visual C++


@pytest.mark.parametrize("stripped, kind, pattern, confidence", [
    (False, "WMAIN", "msvc-legacy-wmain", 0.99),  # wmain by its public-symbol name
    (True, "MAIN", "msvc-legacy-main", 0.6),       # without names: the legacy rules cannot tell wmain from main
])
def test_visual_cpp_2005_with_msvcr80(stripped, kind, pattern, confidence):
    analysis, best = best_of(pe.msvc_legacy_x86(stripped=stripped))
    assert (best.kind, best.addr, best.pattern, best.confidence) == (kind, pe.LEGACY_WMAIN, pattern, confidence)
    assert "msvcr80.dll" in analysis.info.libraries and len(analysis.report.entries) == 1


def test_program_built_against_msvcrt_dll():
    _analysis, best = best_of(pe.msvcrt_x86())
    assert (best.kind, best.addr, best.pattern) == ("MAIN", pe.MSVCRT_MAIN, "msvc-legacy-main")
    assert best.confidence == pytest.approx(0.6)


# --------------------------------------------------------------------------- opt-in: a real Go binary on disk

SAMPLES = os.environ.get("MAIN_FINDER_SAMPLES", "")
GH = Path(SAMPLES) / "gh.exe" if SAMPLES else None


@pytest.mark.skipif(GH is None or not GH.is_file(), reason="set MAIN_FINDER_SAMPLES to a folder with gh.exe")
def test_real_go_binary_pclntab():  # pragma: no cover - needs the GitHub CLI binary
    data = GH.read_bytes()
    found = gopclntab.find_functions(data, text_start=0x140001000)
    assert found["main.main"] > found["runtime.main"] > 0x140001000
