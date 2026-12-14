"""bn_adapter against the fake Binary Ninja API: header, call extraction, annotation, metadata."""

from dataclasses import replace

import binaryninja as bn
from binaryninja import (MediumLevelILInstruction, MediumLevelILOperation, Segment, Symbol, SymbolType, Variable,
                         fake_auto_symbol, mlil_address_of, mlil_call, mlil_const, mlil_const_ptr, mlil_extern_ptr,
                         mlil_import, mlil_load, mlil_set_var, mlil_sx, mlil_var, mlil_var_field, mlil_zx)

import views
from entry_finder import bn_adapter as adapter
from entry_finder.core.models import EntryPoint, Limits, Ref
from entry_finder.core.report import COMMENT_TAG
from entry_finder.core.serialize import SearchRecord, dumps_record, dumps_results
from headers import build_elf, build_pe


def entry(addr=views.ELF_MAIN, kind="MAIN", name="main", confidence=0.9):
    from entry_finder.core.prototypes import PROTOTYPES

    return EntryPoint(addr=addr, kind=kind, name=name, prototype=PROTOTYPES[kind], confidence=confidence,
                      crt="glibc", pattern="glibc", evidence=("start: entry function",))


# --------------------------------------------------------------------------- logging and UI


def test_log_levels_and_ui_helpers():
    for level in ("debug", "info", "warn", "error"):
        adapter.log(level, f"{level} text")
    assert [entry[0] for entry in bn.LOG] == ["debug", "info", "warn", "error"]
    assert all(e[2] == adapter.LOGGER_NAME for e in bn.LOG)
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    adapter.show_message("t", "x", error=True)
    adapter.show_message("t", "y")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.InformationIcon]
    view = bn.BinaryView(b"")
    adapter.show_report(view, "title", "# md", "plain")
    adapter.show_report(None, "title", "# md", "plain")
    assert bn.REPORTS == [(view, "title", "# md", "plain"), (None, "title", "# md", "plain")]


def test_ui_probe_never_raises(monkeypatch):
    def broken():
        raise RuntimeError("no core")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert adapter.ui_enabled() is False
    monkeypatch.delattr(bn, "core_ui_enabled")
    assert adapter.ui_enabled() is False


# --------------------------------------------------------------------------- header information


def test_binary_info_from_the_raw_parent():
    info = adapter.binary_info(views.elf_glibc_view())
    assert (info.format, info.image_type, info.entry) == ("elf", "exe", views.ELF_START)
    pe = adapter.binary_info(views.pe_msvc_view())
    assert pe.format == "pe" and pe.libraries == ("api-ms-win-crt-runtime-l1-1-0.dll", "kernel32.dll")
    assert pe.entry == views.PE_ENTRY
    macho = adapter.binary_info(views.macho_view())
    assert macho.main == views.MACHO_MAIN


def test_binary_info_follows_a_rebased_view():
    info = adapter.binary_info(views.pe_msvc_view(rebase=0x10000))
    assert info.entry == views.PE_ENTRY + 0x10000 and info.image_base == views.PE_BASE + 0x10000


def test_binary_info_falls_back_to_the_mapped_header():
    raw = views.raw_view(build_elf())  # the parent is not the PE the view claims to be
    bv = bn.BinaryView(build_pe(layout="image"), start=0x140000000, view_type="PE", parent_view=raw,
                       entry_point=0x140001400)
    info = adapter.binary_info(bv)
    assert info.format == "pe" and info.libraries == ("kernel32.dll",)


def test_binary_info_without_a_readable_header():
    bv = bn.BinaryView(bytes(64), view_type="ELF")
    info = adapter.binary_info(bv)
    assert info.format == "elf" and info.notes == ("the executable header could not be read",)
    assert adapter.binary_info(bn.BinaryView(bytes(64), view_type="Raw")).format == "unknown"


def test_binary_info_with_an_odd_view():
    class Odd:
        view_type = None
        parent_view = None
        start = None
        entry_point = "nope"

    assert adapter.binary_info(Odd()).format == "unknown"


# --------------------------------------------------------------------------- call extraction


def test_calls_of_the_elf_start_function():
    bv = views.elf_glibc_view()
    extractor = adapter.CallExtractor(bv)
    [call] = extractor.calls(bv.get_function_at(views.ELF_START))
    assert call.site == 0x401061 and not call.tail
    assert call.target.name == "__libc_start_main" and call.target.imported and not call.target.code
    assert "__libc_start_main@GLIBC_2.34" in call.target.aliases
    main = call.args[0]
    assert (main.addr, main.code, main.name, main.imported) == (views.ELF_MAIN, True, "sub_401136", False)
    assert call.args[3] == Ref(name="", addr=0, code=False) and call.args[5] == Ref(param=2)
    assert call.args[1] == Ref() and len(call.args) == 7


def test_import_targets_and_slots():
    bv = views.pe_msvc_view()
    extractor = adapter.CallExtractor(bv)
    seh = extractor.calls(bv.get_function_at(views.PE_SEH))
    assert [c.target.name for c in seh][:5] == ["_initterm_e", "_initterm", "_get_initial_narrow_environment",
                                                "__p___argv", "__p___argc"]
    assert all(c.target.imported for c in seh[:5]) and seh[5].target == Ref(name="sub_140001000",
                                                                              addr=views.PE_MAIN, code=True)
    entry_calls = extractor.calls(bv.get_function_at(views.PE_ENTRY))
    assert entry_calls[1].tail and entry_calls[1].target.addr == views.PE_SEH


def test_indirect_targets():
    bv = views.go_view()
    extractor = adapter.CallExtractor(bv)
    calls = extractor.calls(bv.get_function_at(0x436000))
    assert calls[1].target.name == "main.main" and calls[1].target.addr == views.GO_MAIN_MAIN
    # an IAT slot reached through a load
    bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, 0x4C0100, "exit"))
    unknown = Variable("rax")
    func = bv.add_fake_function(0x450000, instructions=[
        mlil_call(0x450004, mlil_load(mlil_const_ptr(0x4C0100))),
        mlil_call(0x450008, mlil_load(mlil_const_ptr(0x4C0200))),   # pointer to nothing
        mlil_call(0x45000C, mlil_load(mlil_const_ptr(0x9000000))),  # unreadable pointer
        mlil_call(0x450010, mlil_var(unknown)),                    # register call
        mlil_call(0x450014, mlil_load(mlil_var(unknown))),
        mlil_call(0x450018, mlil_extern_ptr(0x436000, 0)),
        mlil_call(0x45001C, mlil_const(-1)),
        mlil_call(0x450020, MediumLevelILInstruction(MediumLevelILOperation.MLIL_CONST_PTR, constant="x")),
    ])
    targets = [c.target for c in extractor.calls(func)]
    assert targets[0] == Ref(name="exit", addr=0x4C0100, imported=True)
    assert targets[1:5] == [Ref()] * 4
    assert targets[5].name == "runtime.main"
    assert targets[6].addr == 2 ** 64 - 1 and targets[7] == Ref()


def test_argument_forms():
    bv = views.elf_glibc_view()
    a1, a2, a3, local, other = (Variable(n) for n in ("arg1", "arg2", "arg3", "var_10", "var_18"))
    func = bv.add_fake_function(0x401800, params=[a1, a2, a3], instructions=[
        mlil_set_var(0x401800, local, mlil_const_ptr(views.ELF_MAIN)),
        mlil_set_var(0x401804, other, mlil_const_ptr(0x9999)),
        mlil_set_var(0x401806, other, mlil_var(a1)),  # overwritten with a non-constant
        mlil_call(0x401810, mlil_const_ptr(0x401900), [
            mlil_var(a1), mlil_zx(mlil_var(a2)), mlil_sx(mlil_sx(mlil_var(a3))), mlil_var_field(a1, 0),
            mlil_var_field(a1, 4), mlil_var(local), mlil_address_of(local), mlil_address_of(other), mlil_var(other),
            mlil_extern_ptr(0x402000, 8), mlil_import(0x403000), views.unknown_operation(),
        ]),
    ])
    [call] = adapter.CallExtractor(bv).calls(func)
    args = call.args
    assert [a.param for a in args[:4]] == [0, 1, 2, 0]
    assert args[4] == Ref()
    assert args[5].addr == views.ELF_MAIN and args[5].code
    assert args[6].addr == views.ELF_MAIN and args[6].code  # &closure holding main
    assert args[7] == Ref() and args[8] == Ref()
    assert replace(args[9], fields=()) == Ref(addr=0x402008)  # extern pointer plus offset, in a data segment
    assert [f.addr for f in args[9].fields] == [0] * adapter.MAX_VTABLE_FIELDS  # the words it points to
    assert args[10] == Ref(addr=0x403000)
    assert args[11] == Ref()


def test_closure_that_does_not_point_at_code():
    bv = views.elf_glibc_view()
    closure = Variable("var_8")
    func = bv.add_fake_function(0x401800, instructions=[
        mlil_set_var(0x401800, closure, mlil_const(0x5)),
        mlil_call(0x401804, mlil_const_ptr(0x401900), [mlil_address_of(closure)]),
    ])
    [call] = adapter.CallExtractor(bv).calls(func)
    assert call.args == (Ref(),)


def test_calls_are_sorted_by_address_and_capped():
    bv = views.elf_glibc_view()
    func = bv.add_fake_function(0x401800, instructions=[
        mlil_call(0x401820, mlil_const_ptr(0x401900)),
        mlil_call(0x401810, mlil_const_ptr(0x401910)),
        MediumLevelILInstruction(MediumLevelILOperation.MLIL_CALL, None, dest=mlil_const_ptr(0x401920), params=None),
        mlil_call(0x401810, mlil_const_ptr(0x401930)),
    ])
    calls = adapter.CallExtractor(bv).calls(func)
    assert [c.target.addr for c in calls] == [0x401910, 0x401930, 0x401900, 0x401920]
    assert calls[-1].site is None
    capped = adapter.CallExtractor(bv, limits=Limits(max_calls=2)).calls(func)
    assert len(capped) == 2
    few = adapter.CallExtractor(bv, max_instructions=1).calls(func)
    assert [c.target.addr for c in few] == [0x401900]


def test_call_site_fallback_when_mlil_is_unavailable():
    bv = views.elf_glibc_view()
    broken = bv.add_fake_function(0x401800, mlil_error=RuntimeError("no IL"), call_sites=[0x401820, 0x401810])
    bv.callees_at = {0x401810: [views.ELF_PLT_LIBC_START_MAIN, views.ELF_MAIN]}
    calls = adapter.CallExtractor(bv).calls(broken)
    assert [(c.site, c.target.addr) for c in calls] == [(0x401810, views.ELF_PLT_LIBC_START_MAIN),
                                                        (0x401810, views.ELF_MAIN), (0x401820, None)]
    assert any("unavailable" in e[1] for e in bn.LOG if e[0] == "debug")
    no_il = bv.add_fake_function(0x401900, call_sites=[0x401904])
    assert adapter.CallExtractor(bv).calls(no_il) == (adapter.Call(Ref(), site=0x401904),)


def test_extraction_is_cached_and_resolves_by_address_and_name():
    bv = views.elf_glibc_view()
    extractor = adapter.CallExtractor(bv)
    start = bv.get_function_at(views.ELF_START)
    assert extractor.calls(start) is extractor.calls(start) and extractor.functions_read == 1
    assert extractor.resolve(Ref(addr=views.ELF_START)) is extractor.calls(start)
    assert extractor.resolve(Ref(name="_start")) is extractor.calls(start)
    assert extractor.resolve(Ref(name="missing", addr=0x5)) is None
    assert extractor.resolve(Ref()) is None
    assert extractor.ref_for_function(start).name == "_start"
    assert extractor.ref_for_function(object()) == Ref()
    duplicate = bv.add_fake_function(0x401000, name="_start")
    assert extractor.function_for(Ref(name="_start")) is duplicate  # lowest address wins


def test_cancellation_stops_resolution():
    bv = views.elf_glibc_view()
    extractor = adapter.CallExtractor(bv, cancelled=lambda: True)
    assert extractor.resolve(Ref(addr=views.ELF_START)) is None


def test_symbol_names_and_aliases():
    bv = views.rust_release_view()
    extractor = adapter.CallExtractor(bv)
    ref = extractor.ref_at(views.RUST_LANG_START_INTERNAL)
    assert ref.name == "std::rt::lang_start_internal"
    assert ref.aliases == ("_ZN3std2rt19lang_start_internal17h8f1e2d3c4b5a6978E",)
    assert extractor.ref_at(views.RUST_LANG_START_INTERNAL) is ref  # cached
    data = extractor.ref_at(0x420000)
    assert data == Ref(addr=0x420000, code=True)  # executable segment, no function, no symbol
    assert extractor.ref_at(0x420000, slot=True).imported


# --------------------------------------------------------------------------- end to end


def test_analyze_view_glibc():
    analysis = adapter.analyze_view(views.elf_glibc_view())
    best = analysis.report.best
    assert (best.addr, best.kind, best.pattern) == (views.ELF_MAIN, "MAIN", "glibc")
    assert analysis.root.name == "_start" and analysis.info.format == "elf"
    assert analysis.functions_read == 2  # _start, and main for the Rust refinement


def test_analyze_view_msvc_stripped():
    best = adapter.analyze_view(views.pe_msvc_view()).report.best
    assert (best.addr, best.kind, best.pattern) == (views.PE_MAIN, "MAIN", "msvc-main")
    rebased = adapter.analyze_view(views.pe_msvc_view(rebase=0x20000)).report.best
    assert rebased.addr == views.PE_MAIN + 0x20000


def test_analyze_view_rust_release():
    report = adapter.analyze_view(views.rust_release_view()).report
    assert (report.best.kind, report.best.addr) == ("RUST_MAIN", views.RUST_USER_MAIN)
    assert report.best.current_name == "hello::main"


def test_analyze_view_go():
    best = adapter.analyze_view(views.go_view()).report.best
    assert (best.kind, best.addr, best.name) == ("GO_MAIN", views.GO_MAIN_MAIN, "main.main")


def test_analyze_view_macho():
    best = adapter.analyze_view(views.macho_view()).report.best
    assert (best.addr, best.kind) == (views.MACHO_MAIN, "MAIN")


def test_analyze_view_from_a_chosen_function():
    bv = views.pe_msvc_view()
    seh = bv.get_function_at(views.PE_SEH)
    analysis = adapter.analyze_view(bv, root_function=seh)
    assert analysis.root.addr == views.PE_SEH and analysis.report.best.addr == views.PE_MAIN


def test_analyze_view_without_entry_function():
    bv = bn.BinaryView(bytes(16), view_type="Raw", entry_point=0x99)
    analysis = adapter.analyze_view(bv)
    assert analysis.root is None and analysis.report.entries == ()


def test_entry_function_errors_fall_back_to_the_entry_point(monkeypatch):
    bv = views.elf_glibc_view()

    def boom(self):
        raise RuntimeError("analysis not ready")

    monkeypatch.setattr(bn.BinaryView, "entry_function", property(boom))
    assert adapter.analyze_view(bv).root.addr == views.ELF_START


# --------------------------------------------------------------------------- annotation


def test_apply_renames_types_and_comments():
    bv = views.elf_glibc_view()
    func = bv.get_function_at(views.ELF_MAIN)
    func.comment = "user note"
    summary = adapter.apply_entry_points(bv, [entry()])
    assert (summary.renamed, summary.typed, summary.commented, summary.errors) == (1, 1, 1, 0)
    assert func.name == "main" and bv.user_symbols[views.ELF_MAIN].type == SymbolType.FunctionSymbol
    assert func.user_type.text == "int main(int argc, char** argv, char** envp)"
    assert func.comment.startswith("user note\n" + COMMENT_TAG)
    assert bv.undo_groups == 1 and bv.open_undo is None
    again = adapter.apply_entry_points(bv, [entry()])
    assert (again.renamed, again.typed) == (0, 0) and func.comment.count(COMMENT_TAG + " main:") == 1


def test_apply_keeps_meaningful_names():
    bv = views.elf_glibc_view(user_named_main=True)
    bv.get_function_at(views.ELF_MAIN).name = "my_entry"
    summary = adapter.apply_entry_points(bv, [entry()], prototypes=False, comments=False)
    assert summary.renamed == 0 and summary.kept_names == 1 and "kept the existing name my_entry" in summary.changes[0]
    auto_named = views.elf_glibc_view(named_main=True)  # an analysis-provided "main" is already right
    assert adapter.apply_entry_points(auto_named, [entry()], prototypes=False, comments=False).changes == []
    macho = views.macho_view()
    summary = adapter.apply_entry_points(macho, [entry(addr=views.MACHO_MAIN)], prototypes=False, comments=False)
    assert summary.renamed == summary.kept_names == 0  # _main is main on Mach-O


def test_apply_does_not_steal_a_used_name():
    bv = views.elf_glibc_view()
    bv.add_fake_function(0x401500, name="main", user_name=True)
    summary = adapter.apply_entry_points(bv, [entry()], prototypes=False, comments=False)
    assert summary.name_conflicts == 1 and bv.get_function_at(views.ELF_MAIN).name == "sub_401136"


def test_apply_creates_missing_functions_in_code_only():
    bv = views.elf_glibc_view()
    summary = adapter.apply_entry_points(bv, [entry(addr=0x401700)])
    assert summary.created == 1 and bv.get_function_at(0x401700).name == "main"
    data_only = adapter.apply_entry_points(bv, [entry(addr=0x402100, kind="WMAIN", name="wmain")])
    assert data_only.created == 0 and bv.get_function_at(0x402100) is None
    assert bv.user_symbols[0x402100].name == "wmain" and COMMENT_TAG in bv.comments[0x402100]


def test_prototype_spellings_are_tried_in_order():
    bv = views.pe_msvc_view()
    bv.type_names = set()  # no Windows type libraries: builtin spellings must be used
    summary = adapter.apply_entry_points(bv, [entry(addr=views.PE_MAIN, kind="WINMAIN", name="WinMain")],
                                         rename=False, comments=False)
    func = bv.get_function_at(views.PE_MAIN)
    assert summary.typed == 1
    assert func.user_type.text == "int WinMain(void* hInstance, void* hPrevInstance, char* lpCmdLine, int nShowCmd)"
    assert bv.parsed_types[0].startswith("int WinMain(HINSTANCE")


def test_x86_keeps_the_calling_convention_and_falls_back_without_it():
    bv = views.pe_msvc_view()
    bv.arch = bn.Architecture("x86", 4)
    adapter.apply_entry_points(bv, [entry(addr=views.PE_MAIN, kind="DLLMAIN", name="DllMain")], rename=False,
                               comments=False)
    assert "__stdcall" in bv.get_function_at(views.PE_MAIN).user_type.text
    strict = views.pe_msvc_view()
    strict.arch = bn.Architecture("x86", 4)
    strict.reject_calling_conventions = True
    strict.type_names = {"wchar_t"}
    summary = adapter.apply_entry_points(strict, [entry(addr=views.PE_MAIN, kind="WWINMAIN", name="wWinMain")],
                                         rename=False, comments=False)
    assert summary.typed == 1
    assert strict.get_function_at(views.PE_MAIN).user_type.text ==         "int wWinMain(void* hInstance, void* hPrevInstance, wchar_t* lpCmdLine, int nShowCmd)"


def test_no_parseable_prototype(monkeypatch):
    bv = views.pe_msvc_view()

    def refuse(text, import_dependencies=True):
        raise SyntaxError("unknown type")

    monkeypatch.setattr(bv, "parse_type_string", refuse)
    summary = adapter.apply_entry_points(bv, [entry(addr=views.PE_MAIN, kind="DRIVERENTRY", name="DriverEntry")],
                                         rename=False, comments=False)
    assert summary.untyped == 1 and summary.typed == 0 and "no spelling" in summary.changes[-1]


def test_existing_user_types_are_kept():
    bv = views.elf_glibc_view()
    func = bv.get_function_at(views.ELF_MAIN)
    func.set_user_type(bn.Type("int custom(void)"))
    summary = adapter.apply_entry_points(bv, [entry()], rename=False, comments=False)
    assert summary.typed == 0 and func.user_type.text == "int custom(void)"


def test_prototype_parser_returning_odd_values(monkeypatch):
    bv = views.elf_glibc_view()
    results = iter([(None, None), bn.Type("int WinMain(void)")])
    monkeypatch.setattr(bv, "parse_type_string", lambda text, import_dependencies=True: next(results))
    summary = adapter.apply_entry_points(bv, [entry(kind="WINMAIN", name="WinMain")], rename=False,
                                         comments=False)
    assert summary.typed == 1 and bv.get_function_at(views.ELF_MAIN).user_type.text == "int WinMain(void)"


def test_one_failing_entry_does_not_stop_the_batch(monkeypatch):
    bv = views.elf_glibc_view()
    original = bv.define_user_symbol

    def picky(symbol):
        if symbol.address == 0x401700:
            raise RuntimeError("database locked")
        original(symbol)

    monkeypatch.setattr(bv, "define_user_symbol", picky)
    summary = adapter.apply_entry_points(bv, [entry(addr=0x401700), entry()], prototypes=False, comments=False)
    assert summary.errors == 1 and summary.renamed == 1
    assert any("could not annotate 0x401700" in e[1] for e in bn.LOG)


def test_undo_actions_without_transactions(monkeypatch):
    bv = views.elf_glibc_view()
    monkeypatch.setattr(bn.BinaryView, "undoable_transaction", None)
    adapter.apply_entry_points(bv, [entry()])
    assert bv.undo_groups == 1
    assert adapter.apply_entry_points(bv, []).renamed == 0 and bv.undo_groups == 1


# --------------------------------------------------------------------------- metadata


def test_results_round_trip_through_metadata():
    bv = views.elf_glibc_view()
    assert adapter.load_results(bv) is None
    assert adapter.store_results(bv, [entry()]) is True
    assert adapter.load_results(bv) == (entry(),)
    bv.metadata[adapter.METADATA_KEY] = "{broken"
    assert adapter.load_results(bv) is None and any("unreadable stored results" in e[1] for e in bn.LOG)
    bv.metadata[adapter.METADATA_KEY] = dumps_results([])
    assert adapter.load_results(bv) == ()


def test_metadata_errors_are_logged(monkeypatch):
    bv = views.elf_glibc_view()
    bv.metadata_error = RuntimeError("read-only database")
    assert adapter.store_results(bv, [entry()]) is False
    monkeypatch.setattr(bv, "query_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("closed")))
    assert adapter.load_results(bv) is None
    warnings = [e[1] for e in bn.LOG if e[0] == "warn"]
    assert any("could not store" in w for w in warnings) and any("could not read" in w for w in warnings)


def test_metadata_key_follows_the_package_rule():
    assert adapter.METADATA_KEY == "entry_finder.state"
    assert adapter.LEGACY_METADATA_KEYS == ("entry_finder.results",)


def test_results_stored_by_an_earlier_version_are_read_and_carried_over():
    bv = views.elf_glibc_view()
    old = SearchRecord(entries=(entry(),), mode="annotate", threshold=0.5, root="_start", view="hello")
    bv.metadata["entry_finder.results"] = dumps_record(old)  # the key earlier versions used
    assert adapter.load_record(bv) == old and adapter.load_results(bv) == (entry(),)
    assert adapter.METADATA_KEY not in bv.metadata  # reading changes nothing
    new = SearchRecord(entries=(), mode="annotate", threshold=0.6, root="_start", view="hello")
    assert adapter.store_record(bv, new) is True
    assert set(bv.metadata) == {"entry_finder.state"} and adapter.load_record(bv) == new


def test_the_new_key_wins_and_a_damaged_one_does_not_fall_back():
    bv = views.elf_glibc_view()
    bv.metadata["entry_finder.results"] = dumps_results([entry()])
    bv.metadata[adapter.METADATA_KEY] = dumps_results([])
    assert adapter.load_results(bv) == ()
    bv.metadata[adapter.METADATA_KEY] = '{"format": "entry-finder/99", "entries": []}'  # a newer version's
    assert adapter.load_record(bv) is None
    assert any("entry_finder.state" in e[1] and "unsupported document format" in e[1] for e in bn.LOG)


def test_an_old_key_that_cannot_be_removed_is_left_behind(monkeypatch):
    bv = views.elf_glibc_view()
    bv.metadata["entry_finder.results"] = dumps_results([entry()])
    monkeypatch.setattr(bv, "remove_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("read-only")))
    assert adapter.store_results(bv, []) is True
    assert adapter.load_results(bv) == ()  # the new key shadows the old one
    assert any("could not remove the old results" in e[1] for e in bn.LOG)


def test_a_document_that_cannot_be_written_is_not_stored():
    bv = views.elf_glibc_view()
    assert adapter.store_results(bv, [entry()] * 65) is False  # more entries than a document holds
    assert bv.metadata == {} and any("could not store" in e[1] for e in bn.LOG)


def test_view_helpers_handle_missing_attributes():
    assert adapter._read(None, 0, 4) == b"" and adapter._read(object(), 0, 4) == b""
    assert adapter._view_length(object()) == 0
    assert adapter._text(b"na\x00me") == "name" and adapter._text(None) == ""

    class Span:
        start, end = 10, 30

    assert adapter._view_length(Span()) == 20
    assert adapter._param_index([Variable("a")], None) is None

    class Angry:
        def __eq__(self, other):
            raise RuntimeError("cannot compare")

    assert adapter._param_index([Angry()], Variable("a")) is None
    assert adapter._lookup({}, [1]) is None
    assert adapter._constant(mlil_const(True)) is None
    symbol = Symbol(SymbolType.FunctionSymbol, 0, "short", full_name="full", raw_name="raw")
    assert adapter._symbol_names(symbol) == ("full", ("raw", "short"))
    assert Segment(0, 1).executable


def test_cancellation_stops_reading_a_large_function():
    # A function with thousands of call sites is not read to the end after a cancel.
    bv = views.elf_glibc_view()
    func = bv.add_fake_function(0x460000, instructions=[
        mlil_call(0x460000 + 4 * i, mlil_const_ptr(views.ELF_MAIN)) for i in range(2000)])
    polls = [0]

    def cancelled():
        polls[0] += 1
        return polls[0] > 1

    calls = adapter.CallExtractor(bv, cancelled=cancelled).calls(func)
    assert len(calls) < 2000 and polls[0] <= 4
    assert len(adapter.CallExtractor(bv).calls(func)) == 2000


def test_a_cancel_during_the_matcher_ends_the_view_analysis(monkeypatch):
    # every function is read already: only the matcher itself can notice the cancel
    bv = views.pe_msvc_view()
    assert adapter.analyze_view(bv).report.entries
    state = {"cancelled": False}
    real = adapter.analyze

    def cancel_then_match(*args, **kwargs):
        state["cancelled"] = True
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, "analyze", cancel_then_match)
    analysis = adapter.analyze_view(bv, cancelled=lambda: state["cancelled"])
    assert analysis.report.entries == () and "the search was cancelled" in analysis.report.notes
