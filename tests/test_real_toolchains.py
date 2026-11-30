"""End to end on views of real binaries from more toolchains (see real_toolchains.py and real_go_cgo.py).

Each test failed, or would have failed, before the change named in it: the
MinGW msvcrt main lost to the TLS callback, the Debug build's ILT entry thunk
hid one start-up level, the cgo binary decoded every pclntab entry 0x100 bytes
too early and reported the runtime's C main as the program's entry point.
"""

import pytest

import real_toolchains as rt
from entry_finder import bn_adapter as adapter
from entry_finder.core import binfmt, gopclntab


def best_of(bv):
    analysis = adapter.analyze_view(bv)
    return analysis, analysis.report.best


@pytest.mark.parametrize("builder, main, pattern, confidence", [
    (rt.armhf_pie, rt.ARMHF_MAIN, "glibc", 0.98),      # Thumb: the GOT value 0x10409 has the mode bit
    (rt.i386_pie, rt.I386_MAIN, "glibc", 0.98),        # push main@GOT(%ebx), folded by Binary Ninja
    (rt.mips_pie, rt.MIPS_MAIN, "glibc", 0.98),        # lw $a0, %got(main)($gp), folded too
    (rt.armhf_static, rt.ARMHF_STATIC_MAIN, "elf-start", 0.75),  # unnamed __libc_start_main, Thumb pointer
    (rt.musl_static, rt.MUSL_MAIN, "elf-start", 0.75),  # _start_c's no-return tail call, argc/argv from the stack
])
def test_elf_start_code(builder, main, pattern, confidence):
    analysis, best = best_of(builder())
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", main, pattern, confidence)
    assert analysis.info.format == "elf"


def test_armhf_thumb_pointer_and_entry():
    bv = rt.armhf_pie()
    analysis = adapter.analyze_view(bv)
    assert analysis.root.addr == 0x10424 and rt.ARMHF_MAIN in analysis.thumb
    assert analysis.info.machine == "arm" and analysis.info.entry == 0x10425


def test_mingw_msvcrt_main_is_not_the_tls_callback():
    analysis, best = best_of(rt.mingw_msvcrt())
    assert (best.kind, best.addr, best.pattern) == ("MAIN", rt.MINGW_MAIN, "mingw-main")
    assert best.confidence == pytest.approx(0.6)
    assert 0x1400015B0 not in best.alternatives  # _TLS_Entry_0(NULL, DLL_THREAD_ATTACH): constants, a TLS callback
    assert "msvcrt.dll" in analysis.info.libraries


@pytest.mark.parametrize("debug, user_main, pattern", [(False, rt.RUST_USER_RELEASE, "rust-stripped"),
                                                       (True, rt.RUST_USER_DEBUG, "rust-stripped-debug")])
def test_stripped_rust_on_linux(debug, user_main, pattern):
    bv = rt.rust_linux(debug=debug)
    assert adapter.runtime_evidence(bv) == ("rust",)  # library/std/src/... in .rodata
    report = adapter.analyze_view(bv).report
    best = report.best
    assert (best.kind, best.addr, best.pattern) == ("RUST_MAIN", user_main, pattern)
    c_main = next(e for e in report.entries if e.kind == "MAIN")
    assert c_main.prototype == "int main(int argc, char** argv)" and best.parent == c_main.addr


@pytest.mark.parametrize("debug", [False, True])
def test_stripped_rust_shape_without_a_dyn_fn_vtable_is_c(debug):
    """The same mains with C data where the vtable is (a C program linking Rust code): the C main only."""
    bv = rt.rust_linux(debug=debug, vtable=(1, 3, 0x40, 0x1000, 0x2000, 0))
    assert adapter.runtime_evidence(bv) == ("rust",)
    report = adapter.analyze_view(bv).report
    c_main = rt.RUST_MAIN_DEBUG if debug else rt.RUST_MAIN_RELEASE
    assert [(e.kind, e.addr) for e in report.entries] == [("MAIN", c_main)]


def test_stripped_rust_without_evidence_is_reported_as_c():
    report = adapter.analyze_view(rt.rust_linux(evidence=False)).report
    assert [e.kind for e in report.entries] == ["MAIN"]
    assert any("no rust evidence" in n for n in report.notes)


def test_go_cgo_uses_the_runtimes_text_base():
    notes = []
    bv = rt.go_cgo()
    found = adapter.go_symbols(bv, adapter.binary_info(bv), notes)
    assert found == {"main.main": rt.GO_CGO_MAIN_MAIN, "runtime.main": rt.GO_CGO_RUNTIME_MAIN}
    assert notes == ["Go: the pclntab at 0x4d7968 was decoded with moduledata.text (0x402400)"]
    analysis, best = best_of(rt.go_cgo())
    assert (best.kind, best.addr, best.pattern) == ("GO_MAIN", rt.GO_CGO_MAIN_MAIN, "go-pclntab")
    c_main = next(e for e in analysis.report.entries if e.kind == "MAIN")
    assert c_main.addr == rt.GO_CGO_C_MAIN and best.parent == rt.GO_CGO_C_MAIN  # the runtime's C main, kept
    assert c_main.current_name == "main"  # not followed into the function it forwards to


def test_go_cgo_without_moduledata_drops_the_shifted_result():
    notes = []
    bv = rt.go_cgo(with_moduledata=False)
    assert adapter.go_symbols(bv, adapter.binary_info(bv), notes) == {}
    assert "main.main decodes to 0x4a0060, inside the function at 0x4a0000" in notes[0]
    assert [e.kind for e in adapter.analyze_view(bv).report.entries] == ["MAIN"]


def test_go_cgo_header_text_start_is_zero_in_go_1_26():
    bv = rt.go_cgo()
    table = adapter._source(bv, 0x4D7968, 0xA394F)
    assert gopclntab.header_text_start(table) == 0  # so the section start alone would shift every entry
    shifted = gopclntab.lookup(table, base=0x402300)  # .text starts with crt1.o
    assert shifted["main.main"] == rt.GO_CGO_MAIN_MAIN - 0x100


@pytest.mark.parametrize("winmain, kind, pattern", [(False, "MAIN", "msvc-main"), (True, "WINMAIN", "msvc-winmain")])
def test_msvc_x86(winmain, kind, pattern):
    analysis, best = best_of(rt.msvc_x86(winmain=winmain))
    assert (best.kind, best.addr, best.pattern) == (kind, rt.MSVC86_MAIN, pattern)
    assert best.confidence == pytest.approx(0.8)
    assert analysis.info.machine == "x86" and analysis.info.subsystem == ("gui" if winmain else "console")


def test_msvc_debug_build_behind_ilt_thunks():
    analysis, best = best_of(rt.msvc_x64_debug())
    assert (best.kind, best.addr, best.pattern) == ("MAIN", rt.DEBUG_MAIN, "msvc-main")
    assert best.confidence == 0.99 and analysis.root.addr == 0x140011A30
    assert any("incremental-linking thunk" in n for n in analysis.notes)
    assert any("through the thunk at 0x1400111e0" in line for line in best.evidence)


@pytest.mark.parametrize("stripped, kind, pattern, confidence", [
    (False, "WMAIN", "msvc-legacy-wmain", 0.99),  # wmain by its public-symbol name
    (True, "MAIN", "msvc-legacy-main", 0.6),       # without names: the legacy rules cannot tell wmain from main
])
def test_visual_cpp_2005_with_msvcr80(stripped, kind, pattern, confidence):
    analysis, best = best_of(rt.aspnet_wp_x86(stripped=stripped))
    assert (best.kind, best.addr, best.pattern, best.confidence) == (kind, rt.ASPNET_WMAIN, pattern, confidence)
    assert "msvcr80.dll" in analysis.info.libraries and len(analysis.report.entries) == 1


def test_windows_sdk_tool_built_against_msvcrt_dll():
    _analysis, best = best_of(rt.uuidgen_x86())
    assert (best.kind, best.addr, best.pattern) == ("MAIN", rt.UUIDGEN_MAIN, "msvc-legacy-main")
    assert best.confidence == pytest.approx(0.6)


def test_annotating_the_real_views():
    bv = rt.msvc_x86()
    best = adapter.analyze_view(bv).report.best
    summary = adapter.apply_entry_points(bv, [best])
    assert summary.renamed == 1 and bv.get_function_at(rt.MSVC86_MAIN).name == "main"
    assert "__stdcall" not in bv.get_function_at(rt.MSVC86_MAIN).user_type.text  # main is cdecl on x86


@pytest.mark.parametrize("stripped, confidence", [(False, 0.99), (True, 0.8)])
def test_msvc_arm64_with_onecore_exit(stripped, confidence):
    analysis, best = best_of(rt.msvc_arm64(stripped=stripped))
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", rt.ARM64_MAIN, "msvc-main", confidence)
    assert analysis.info.machine == "aarch64"


@pytest.mark.parametrize("arch, machine, main", [("x86_64", "x86_64", 0x100000590), ("arm64", "aarch64", 0x100000598)])
def test_real_macho_headers_name_main(arch, machine, main):
    info = binfmt.sniff(rt.macho_header(arch), layout=binfmt.LAYOUT_FILE)
    assert (info.format, info.machine, info.image_type, info.main, info.entry) == ("macho", machine, "exe", main, main)


def test_macho_lc_main_view():
    analysis, best = best_of(rt.macho_x86_64())
    assert (best.kind, best.addr) == ("MAIN", rt.MACHO_MAIN) and best.confidence >= 0.97
    assert best.prototype == "int main(int argc, char** argv, char** envp, char** apple)"
    assert best.pattern == "self" and "also matched by macho-lc-main" in best.evidence
    assert analysis.info.main == rt.MACHO_MAIN  # read from the real header's LC_MAIN


def test_clang_cl():
    _analysis, best = best_of(rt.clang_cl())
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", rt.CLANGCL_MAIN, "msvc-main", 0.8)


@pytest.mark.parametrize("builder, main, pattern, confidence", [
    (rt.uclibc, rt.UCLIBC_MAIN, "uclibc", 0.95),
    (lambda: rt.uclibc(static=True), rt.UCLIBC_STATIC_MAIN, "elf-start", 0.75),
    (rt.freebsd, rt.FREEBSD_MAIN, "freebsd", 0.93),
    # Binary Ninja shows 7 arguments for the stripped __libc_start1(argc, argv, env, cleanup, main)
    (lambda: rt.freebsd(static=True), rt.FREEBSD_STATIC_MAIN, "elf-start-freebsd", 0.7),
    (rt.android, rt.ANDROID_MAIN, "bionic", 0.93),
    (lambda: rt.android(static=True), rt.ANDROID_STATIC_MAIN, "elf-start-bionic", 0.7),
])
def test_more_libcs(builder, main, pattern, confidence):
    _analysis, best = best_of(builder())
    assert (best.kind, best.addr, best.pattern, best.confidence) == ("MAIN", main, pattern, confidence)
