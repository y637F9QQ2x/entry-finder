"""End to end on views transcribed from Binary Ninja analyses of real binaries (see real_views.py).

Every case here failed before the corresponding fix: python.exe's wmain is an
import thunk, beep.sys hides RegistryPath and copies DriverObject through two
registers, vulkan-1.dll is a /MT DLL whose dllmain_dispatch reaches no CRT
import, rg.exe is a /MT executable with a stripped Rust main, ls.exe is MSYS2.
"""

import os
from pathlib import Path

import binaryninja as bn
import pytest

import real_views
from entry_finder import bn_adapter as adapter
from entry_finder.core import gopclntab


def test_python_exe_wmain_is_an_import_thunk():
    bv = real_views.python_exe()
    analysis = adapter.analyze_view(bv)
    best = analysis.report.best
    assert (best.addr, best.kind, best.pattern) == (real_views.PY_WMAIN, "WMAIN", "msvc-wmain")
    assert best.current_name == "Py_Main" and best.confidence == pytest.approx(0.8)
    summary = adapter.apply_entry_points(bv, [best])
    assert summary.renamed == 1 and bv.get_function_at(real_views.PY_WMAIN).name == "wmain"


def test_python_exe_result_of_wmain_reaches_exit():
    bv = real_views.python_exe()
    extractor = adapter.CallExtractor(bv)
    calls = extractor.calls(bv.get_function_at(real_views.PY_SEH))
    wmain = next(c for c in calls if c.target.addr == real_views.PY_WMAIN)
    exit_call = next(c for c in calls if c.target.name == "exit")
    assert exit_call.args[0].result_of == wmain.site and exit_call.noreturn
    assert exit_call.target.imported and exit_call.target.stub
    assert [a.param for a in wmain.args] == [None, None, None]


def test_beep_sys_driver_entry_through_register_copies():
    bv = real_views.beep_sys()
    analysis = adapter.analyze_view(bv)
    assert analysis.info.image_type == "driver"
    best = analysis.report.best
    assert (best.addr, best.kind, best.pattern) == (real_views.BEEP_DRIVER_ENTRY, "DRIVERENTRY", "wdk-gs")
    assert best.confidence == pytest.approx(0.73)
    call = adapter.CallExtractor(bv).calls(bv.get_function_at(real_views.BEEP_ENTRY))[1]
    assert call.args[0].param == 0 and call.returned


def test_vulkan_static_crt_dll_main():
    bv = real_views.vulkan_dll()
    best = adapter.analyze_view(bv).report.best
    assert (best.addr, best.kind, best.pattern) == (real_views.VK_DLLMAIN, "DLLMAIN", "dllmain")
    assert best.addr != real_views.VK_DISPATCH and best.addr != real_views.VK_CRT_DISPATCH
    assert best.confidence >= 0.75 and any("argument 1 = 0" in line for line in best.evidence)


def test_rg_exe_static_crt_and_stripped_rust_main():
    bv = real_views.rg_exe()
    report = adapter.analyze_view(bv).report
    kinds = {e.kind: e for e in report.entries}
    c_main = kinds["MAIN"]
    assert c_main.addr == real_views.RG_C_MAIN and c_main.prototype == "int main(int argc, char** argv)"
    assert "msvc-static-main" in " ".join(c_main.evidence) or c_main.pattern == "msvc-static-main"
    rust = report.best
    assert (rust.kind, rust.addr, rust.pattern) == ("RUST_MAIN", real_views.RG_USER_MAIN, "rust-stripped-pe")
    assert rust.parent == real_views.RG_C_MAIN and rust.prototype == ""


def test_rg_exe_without_names_is_found_by_the_static_crt_rules():
    bv = real_views.rg_exe()
    for func in bv.functions:  # as stripped as possible: no signature names either
        if func.start != real_views.RG_ENTRY:
            func._symbol = bn.Symbol(bn.SymbolType.FunctionSymbol, func.start, f"sub_{func.start:x}")
            func._symbol.auto = True
    report = adapter.analyze_view(bv).report
    c_main = next(e for e in report.entries if e.kind == "MAIN")
    assert (c_main.addr, c_main.pattern) == (real_views.RG_C_MAIN, "msvc-static-main")
    assert c_main.confidence == pytest.approx(0.75)
    assert report.best.addr == real_views.RG_USER_MAIN


def test_msys2_ls_exe():
    bv = real_views.msys_ls_exe()
    analysis = adapter.analyze_view(bv)
    best = analysis.report.best
    assert (best.addr, best.kind, best.pattern) == (real_views.LS_MAIN, "MAIN", "cygwin-stripped")
    assert best.confidence == pytest.approx(0.85)
    assert "msys-2.0.dll" in analysis.info.libraries


def test_mingw_ucrt64_main_behind_import_thunks():
    bv = real_views.mingw_odt2txt_exe()
    best = adapter.analyze_view(bv).report.best
    assert (best.addr, best.kind, best.pattern) == (real_views.MW_MAIN, "MAIN", "mingw-main")
    assert best.confidence >= 0.6


@pytest.mark.parametrize("builder, main", [(real_views.hello_x64_static, real_views.X64_STATIC_MAIN),
                                           (real_views.hello_a64_static, real_views.A64_STATIC_MAIN)])
def test_stripped_static_glibc_reaches_the_threshold(builder, main):
    # before: 0.45, below the default threshold, so stripped static ELF binaries were never annotated
    best = adapter.analyze_view(builder()).report.best
    assert (best.addr, best.pattern, best.confidence) == (main, "elf-start", 0.75)


def test_aarch64_pie():
    analysis = adapter.analyze_view(real_views.hello_a64_pie())
    best = analysis.report.best
    assert (best.addr, best.pattern) == (real_views.A64_PIE_MAIN, "glibc") and analysis.info.machine == "aarch64"


SAMPLES = os.environ.get("MAIN_FINDER_SAMPLES", "")
GH = Path(SAMPLES) / "gh.exe" if SAMPLES else None


@pytest.mark.skipif(GH is None or not GH.is_file(), reason="set MAIN_FINDER_SAMPLES to a folder with gh.exe")
def test_real_go_binary_pclntab():  # pragma: no cover - needs the GitHub CLI binary
    data = GH.read_bytes()
    found = gopclntab.find_functions(data, text_start=0x140001000)
    assert found["main.main"] > found["runtime.main"] > 0x140001000
