"""Delphi (SysInit._InitExe / _InitLib) and C++Builder (__startup with the MODULE_DATA table) recognizers."""

import pytest

from chains import UNKNOWN, fn, imp
from entry_finder.core.crt_patterns import PATTERNS_BY_ID, Hop, Pattern, is_crt_helper
from entry_finder.core.errors import ModelError
from entry_finder.core.matcher import analyze
from entry_finder.core.models import (KIND_DELPHI_MAIN, KIND_DLLMAIN, KIND_MAIN, KIND_WINMAIN, KIND_WMAIN,
                                      KIND_WWINMAIN, BinaryInfo, Ref)
from entry_finder.core.names import name_matches, normalize
from entry_finder.core.prototypes import canonical_name, prototype
from entry_finder.core.report import kind_label

EXE32 = BinaryInfo(format="pe", bits=32, machine="x86", image_type="exe", subsystem="gui", image_base=0x400000)
CON32 = BinaryInfo(format="pe", bits=32, machine="x86", image_type="exe", subsystem="console", image_base=0x400000)
DLL32 = BinaryInfo(format="pe", bits=32, machine="x86", image_type="dll", subsystem="gui", image_base=0x400000)


# --------------------------------------------------------------------------- names


@pytest.mark.parametrize("name, canonical", [
    ("@Sysinit@@InitExe$qqrpv", "sysinit.@initexe"),           # runtime packages: the import from rtlNNN.bpl
    ("__imp_@Sysinit@@InitExe$qqrpv", "sysinit.@initexe"),
    ("SysInit.@InitExe", "sysinit.@initexe"),                  # Delphi tools, map files
    ("@System@@Halt0$qqrv", "system.@halt0"),
    ("@System@Sysutils@Format$qqrx20System@UnicodeStringpx14System@TVarRecxi", "system.sysutils.format"),
    ("@TForm1@FormCreate$qqrp14System@TObject", "tform1.formcreate"),
    ("@InitExe", "InitExe"),                                   # no unit: the plain name
])
def test_borland_and_delphi_spellings(name, canonical):
    assert normalize(name) == canonical


def test_borland_names_are_not_confused_with_other_decorations():
    assert normalize("@f@8") == "f"                     # fastcall
    assert normalize("exit@plt") == "exit"
    assert normalize("main.main") == "main.main"        # Go names keep their case
    assert normalize("runtime.unlockOSThread") == "runtime.unlockOSThread"
    assert name_matches("@Sysinit@@InitExe$qqrpv", "SysInit.@InitExe")
    assert not name_matches("@Sysinit@@InitLib$qqrv", "SysInit.@InitExe")
    assert name_matches("___startup", "__startup") and name_matches("__startup", "_startup")


def test_borland_start_routines_are_runtime_helpers():
    for name in ("@Sysinit@@InitExe$qqrpv", "SysInit.@InitLib", "@System@@Halt0$qqrv", "__startup", "___startup",
                 "__wstartup", "__startupd", "__acrtused", "@InitExe"):
        assert is_crt_helper(name), name


# --------------------------------------------------------------------------- Delphi


@pytest.mark.parametrize("target", ["@Sysinit@@InitExe$qqrpv", "SysInit.@InitExe", "@InitExe"])
def test_delphi_program_block_is_the_entry_function(target):
    calls = [(Ref(name=target, addr=0x405000, imported=target.startswith("@Sysinit")), [Ref(addr=0x4A0000)]),
             (fn(0x406000, "Application.Initialize"), []), (fn(0x407000), [UNKNOWN])]
    best = analyze(calls, info=EXE32, entry=("_start", 0x4B1234)).best
    assert (best.kind, best.addr, best.pattern, best.prototype) == (KIND_DELPHI_MAIN, 0x4B1234, "delphi", "")
    assert best.confidence == 0.95 and best.crt == "delphi" and best.current_name == "_start"
    assert any("_start (0x4b1234) itself is the result" in line for line in best.evidence)


def test_delphi_libraries_and_restrictions():
    calls = [(imp("@Sysinit@@InitLib$qqrv"), [Ref(addr=0x4A0000)])]
    best = analyze(calls, info=DLL32, entry=("sub_4b1234", 0x4B1234)).best
    assert (best.kind, best.pattern, best.addr) == (KIND_DELPHI_MAIN, "delphi-library", 0x4B1234)
    # the library block calls imports itself, but it is not a DllMain without a CRT stub
    assert [e.kind for e in analyze(calls, info=DLL32, entry=("x", 0x4B1234)).entries] == [KIND_DELPHI_MAIN]
    assert analyze(calls, info=EXE32, entry=("x", 0x4B1234)).entries == ()  # _InitLib is not an executable's
    exe_calls = [(imp("@Sysinit@@InitExe$qqrpv"), [Ref(addr=0x4A0000)])]
    assert analyze(exe_calls, info=BinaryInfo(format="elf"), entry=("x", 0x1000)).entries == ()
    nowhere = analyze(exe_calls, info=EXE32)  # no address for the entry function
    assert nowhere.entries == () and any("has no address" in n for n in nowhere.notes)


def test_delphi_names_only_count_in_the_entry_function():
    deeper = [(fn(0x405000), [], [(imp("@Sysinit@@InitExe$qqrpv"), [Ref(addr=0x4A0000)])])]
    assert analyze(deeper, info=EXE32, entry=("x", 0x4B1234)).entries == ()


def test_delphi_kind():
    assert canonical_name(KIND_DELPHI_MAIN) == "delphi_main" and kind_label(KIND_DELPHI_MAIN) == "Delphi program block"
    assert prototype(KIND_DELPHI_MAIN) == "void delphi_main(void)"


def test_owner_hops_are_validated():
    with pytest.raises(ModelError):
        Hop(owner=True)  # structural
    with pytest.raises(ModelError):
        Hop(("x",), arg=0, owner=True)
    with pytest.raises(ModelError):
        Hop(("x",), owner=True, optional=True)
    with pytest.raises(ModelError):
        Hop(("x",), owner=True, forward=True)
    with pytest.raises(ModelError):
        Hop(("x",), owner="yes")
    with pytest.raises(ModelError):
        Pattern(id="p", kind=KIND_MAIN, hops=(Hop(("x",), owner=True), Hop(("y",))))
    assert Pattern(id="p", kind=KIND_MAIN, hops=(Hop(("y",)), Hop(("x",), owner=True))).hops[-1].owner


# --------------------------------------------------------------------------- C++Builder


def module_table(main, *, wide=False):
    """The entry code passes its module table (and 0) to __startup (c0nt.asm); word 6 of the table is main."""
    words = (Ref(addr=0x410000), Ref(addr=0x410010), Ref(addr=0x410020), Ref(addr=0x410030), Ref(addr=1), Ref(addr=0),
             Ref(name="", addr=main, code=True), Ref(addr=0))
    return Ref(addr=0x40C000, fields=words)


@pytest.mark.parametrize("info, name, kind, pattern", [
    (CON32, "__startup", KIND_MAIN, "cbuilder-main"),
    (CON32, "___startup", KIND_MAIN, "cbuilder-main"),
    (CON32, "__wstartup", KIND_WMAIN, "cbuilder-wmain"),
    (EXE32, "__startup", KIND_WINMAIN, "cbuilder-winmain"),
    (EXE32, "__wstartup", KIND_WWINMAIN, "cbuilder-wwinmain"),
    (DLL32, "__startupd", KIND_DLLMAIN, "cbuilder-dll"),
    (DLL32, "__wstartupd", KIND_DLLMAIN, "cbuilder-dll"),
])
def test_cbuilder_module_table(info, name, kind, pattern):
    calls = [(imp("GetModuleHandleA"), [Ref(addr=0)]), (imp("__ExceptInit"), [Ref(addr=0)]),
             (imp(name), [module_table(0x401234)])]
    best = analyze(calls, info=info, entry=("__acrtused", 0x401000)).best
    assert (best.kind, best.addr, best.pattern, best.crt) == (kind, 0x401234, pattern, "c++builder")
    assert any("word 6 of the block in argument 0" in line for line in best.evidence)


def test_cbuilder_needs_the_table_and_a_32_bit_pe():
    no_fields = [(imp("__startup"), [Ref(addr=0x40C000)])]
    assert analyze(no_fields, info=CON32).entries == ()  # the table could not be read
    calls = [(imp("__startup"), [module_table(0x401234)])]
    x64 = BinaryInfo(format="pe", bits=64, machine="x86_64", image_type="exe", subsystem="console")
    assert analyze(calls, info=x64).entries == ()  # the 64-bit MODULE_DATA layout is not the same
    assert PATTERNS_BY_ID["cbuilder-main"].applies_to(BinaryInfo(format="pe", image_type="exe", subsystem="console"))


# --------------------------------------------------------------------------- through a view (32-bit x86)


def cbuilder_view(*, arch="x86"):
    import binaryninja as bn
    from binaryninja import Segment, SymbolType, fake_auto_symbol, mlil_call, mlil_const, mlil_const_ptr, mlil_import

    import views
    from headers import build_pe

    raw = views.raw_view(build_pe(entry_rva=0x1000, image_base=0x400000, imports=("CC3260MT.DLL", "KERNEL32.dll"),
                                  subsystem=3, bits=32, machine=0x14C))
    bv = bn.BinaryView(bytes(0x10000), start=0x400000, view_type="PE", parent_view=raw, entry_point=0x401000,
                       arch=arch, address_size=4, filename="bcc.exe",
                       segments=[Segment(0x400000, 0x401000, views.DATA), Segment(0x401000, 0x408000, views.CODE),
                                 Segment(0x408000, 0x410000, views.DATA)])
    table = [0x40A000, 0x40A010, 0x40A020, 0x40A030, 0, 0, 0x401234, 0x401300]
    bv.write(0x40C000, b"".join(w.to_bytes(4, "little") for w in table))
    for slot, name in ((0x409000, "GetModuleHandleA"), (0x409004, "__startup")):
        bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, slot, name))
    bv.add_fake_function(0x401000, name="_start", instructions=[
        mlil_call(0x401010, mlil_import(0x409000), [mlil_const(0)]),
        mlil_call(0x401020, mlil_import(0x409004), [mlil_const_ptr(0x40C000)], tail=True)])
    bv.add_fake_function(0x401234, instructions=[])
    return bv


def test_cbuilder_through_a_view():
    from entry_finder import bn_adapter as adapter

    analysis = adapter.analyze_view(cbuilder_view())
    assert analysis.info.machine == "x86" and analysis.info.subsystem == "console"
    best = analysis.report.best
    assert (best.kind, best.addr, best.pattern) == (KIND_MAIN, 0x401234, "cbuilder-main")
    call = adapter.CallExtractor(cbuilder_view()).calls(cbuilder_view().get_function_at(0x401000))
    assert call[0].args[0].fields == ()  # 0 is no table
    assert [f.addr for f in call[1].args[0].fields][:7] == [0x40A000, 0x40A010, 0x40A020, 0x40A030, 0, 0, 0x401234]


def test_module_tables_are_read_only_on_32_bit_x86():
    """Other architectures read only the six words of a Rust vtable: MODULE_DATA's word 6 stays unknown."""
    from entry_finder import bn_adapter as adapter

    bv = cbuilder_view(arch="x86_64")
    calls = adapter.CallExtractor(bv).calls(bv.get_function_at(0x401000))
    fields = calls[1].args[0].fields
    assert len(fields) == adapter.MAX_VTABLE_FIELDS == 6 and 0x401234 not in [f.addr for f in fields]
    report = adapter.analyze_view(cbuilder_view(arch="x86_64")).report
    assert all(e.pattern != "cbuilder-main" for e in report.entries)
