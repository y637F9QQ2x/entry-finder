"""One undo step per annotating search (functions the walk creates included) and Rust evidence in views."""

import binaryninja as bn
import pytest
from binaryninja import Section, Segment, Symbol, SymbolType, Variable, mlil_address_of, mlil_call, mlil_const, \
    mlil_const_ptr, mlil_set_var, mlil_sx, mlil_var

import views
from entry_finder import bn_adapter as adapter
from entry_finder import plugin
from entry_finder.core import runtimes
from entry_finder.core.errors import ParseError


@pytest.fixture(autouse=True)
def _fresh_plugin_state(monkeypatch):
    plugin._SESSION.clear()
    plugin._RUNNING.clear()
    monkeypatch.setattr(plugin, "ANALYSIS_POLL", 0)
    yield
    plugin._SESSION.clear()
    plugin._RUNNING.clear()


def pointer_view():
    """__libc_start_main(main) where Binary Ninja has no function at main yet."""
    bv = views.elf_glibc_view()
    bv.functions = [f for f in bv.functions if f.start != views.ELF_MAIN]
    return bv


# --------------------------------------------------------------------------- undo_group


def test_undo_group_commits_reverts_and_discards():
    bv = views.elf_glibc_view()
    with adapter.undo_group(bv) as group:
        bv.create_user_function(0x401700)
    assert not group.discarded and bv.undo_groups == 1 and bv.get_function_at(0x401700) is not None
    with adapter.undo_group(bv) as group:
        bv.create_user_function(0x401800)
        group.discard()
    assert group.reverted and bv.reverted_undo == 1 and bv.get_function_at(0x401800) is None
    with pytest.raises(RuntimeError):
        with adapter.undo_group(bv):
            bv.create_user_function(0x401900)
            raise RuntimeError("boom")
    assert bv.reverted_undo == 2 and bv.get_function_at(0x401900) is None


def test_undo_group_without_revert_or_begin(monkeypatch):
    bv = views.elf_glibc_view()
    monkeypatch.setattr(bn.BinaryView, "revert_undo_actions", None)
    with adapter.undo_group(bv) as group:
        group.discard()
    assert group.discarded and not group.reverted and bv.undo_groups == 1  # committed: nothing can revert
    with pytest.raises(ValueError):
        with adapter.undo_group(bv):
            raise ValueError("x")
    assert bv.undo_groups == 2
    monkeypatch.setattr(bn.BinaryView, "begin_undo_actions", None)
    with adapter.undo_group(bv) as group:  # undoable_transaction
        assert bv.open_undo == "transaction"
    assert bv.undo_groups == 3 and not group.reverted

    class Bare:
        pass

    with adapter.undo_group(Bare()) as group:
        group.discard()
    assert not group.reverted


def test_apply_inside_a_callers_group_opens_none():
    bv = views.elf_glibc_view()
    entry = adapter.EntryPoint(addr=views.ELF_MAIN, kind="MAIN", name="main", prototype="", confidence=0.9)
    with adapter.undo_group(bv):
        adapter.apply_entry_points(bv, [entry], undo=False)
        assert bv.undo_groups == 0
    assert bv.undo_groups == 1 and bv.get_function_at(views.ELF_MAIN).name == "main"


# --------------------------------------------------------------------------- annotating searches


def test_functions_the_walk_creates_are_user_functions_in_the_annotation_undo_step():
    bv = pointer_view()
    task = plugin.FindTask(bv, options=plugin.Options())
    task.start()
    func = bv.get_function_at(views.ELF_MAIN)
    assert task.completed and func is not None and func.name == "main"
    assert func.created_in_undo is not None  # created while the search's undo group was open
    assert ("function", views.ELF_MAIN) in bv.mutations and ("auto_function", views.ELF_MAIN) not in bv.mutations
    assert bv.undo_groups == 1 and bv.reverted_undo == 0  # one undo step for the creation and the annotation
    assert task.record.changes[0] == f"created a user function at {views.ELF_MAIN:#x} to follow the start-up code"


def test_nothing_above_the_threshold_reverts_the_created_functions():
    bv = pointer_view()
    task = plugin.FindTask(bv, options=plugin.Options(min_confidence=0.99))
    task.start()
    assert task.completed and task.accepted == [] and task.below
    assert bv.get_function_at(views.ELF_MAIN) is None and bv.reverted_undo == 1
    assert [m for m in bv.mutations if m[0] != "metadata"] == []
    assert task.record.changes == ("Nothing was annotated: no result reached the confidence threshold.",)
    assert any("removed again" in n and f"{views.ELF_MAIN:#x}" in n for n in task.record.notes)


def test_cancelling_reverts_the_created_functions(monkeypatch):
    bv = pointer_view()
    bn.STATE["ui"] = True
    task = plugin.FindTask(bv, options=plugin.Options())
    real = adapter.analyze_view

    def analyze_then_cancel(*args, **kwargs):
        result = real(*args, **kwargs)
        task.cancel()
        return result

    monkeypatch.setattr(adapter, "analyze_view", analyze_then_cancel)
    task.start()
    assert not task.completed and bv.get_function_at(views.ELF_MAIN) is None and bv.mutations == []
    assert bn.MESSAGES[-1][1] == "The search was cancelled; nothing was changed."


def test_views_that_cannot_revert_keep_and_report_the_created_functions(monkeypatch):
    monkeypatch.setattr(bn.BinaryView, "revert_undo_actions", None)
    bv = pointer_view()
    task = plugin.FindTask(bv, options=plugin.Options(min_confidence=0.99))
    task.start()
    assert bv.get_function_at(views.ELF_MAIN) is not None
    assert task.record.changes == (f"created a user function at {views.ELF_MAIN:#x} to follow the start-up code "
                                   "(it could not be undone: this view cannot revert undo actions)",)
    cancelled_view = pointer_view()
    bn.STATE["ui"] = True
    cancelled = plugin.FindTask(cancelled_view, options=plugin.Options())
    real = adapter.analyze_view

    def analyze_then_cancel(*args, **kwargs):
        result = real(*args, **kwargs)
        cancelled.cancel()
        return result

    monkeypatch.setattr(adapter, "analyze_view", analyze_then_cancel)
    cancelled.start()
    assert "1 function(s) created to follow the start-up code were kept" in bn.MESSAGES[-1][1]


def test_report_only_searches_create_nothing():
    bv = pointer_view()
    task = plugin.FindTask(bv, annotate=False, options=plugin.Options())
    task.start()
    assert task.completed and bv.get_function_at(views.ELF_MAIN) is None and bv.mutations == []


# --------------------------------------------------------------------------- Rust evidence


#: rustc's dyn Fn vtable {drop_in_place (none), size, align, call_once, call_mut, call} in .data.rel.ro.
RUST_VTABLE = (0, 8, 8, 0x408C00, 0x408C40, 0x408C40)
#: The same words in a C program: struct config {int verbose, level, flags; ...} (no code pointers).
C_CONFIG = (1, 3, 0x40, 0x1000, 0x2000, 0)


def stripped_rust_elf(marker=None, *, symbol=None, in_text=False, section=None, table=RUST_VTABLE):
    """glibc start, then a stripped rustc main: lang_start_internal(&closure, &vtable, argc, argv, 0)."""
    raw = views.raw_view(views.build_elf(e_type=3, entry=views.ELF_START, loads=(views.ELF_BASE,)))
    bv = bn.BinaryView(bytes(0x30000), start=views.ELF_BASE, view_type="ELF", parent_view=raw,
                       entry_point=views.ELF_START,
                       segments=[Segment(views.ELF_BASE, views.ELF_BASE + 0x20000, views.CODE),
                                 Segment(views.ELF_BASE + 0x20000, views.ELF_BASE + 0x30000, views.DATA)])
    bv.add_fake_function(views.ELF_PLT_LIBC_START_MAIN, name="__libc_start_main",
                         symbol_type=SymbolType.ImportedFunctionSymbol)
    bv.add_fake_function(views.ELF_START, name="_start", instructions=[
        mlil_call(0x401061, mlil_const_ptr(views.ELF_PLT_LIBC_START_MAIN), [mlil_const_ptr(0x408BE0)])])
    argc, argv, closure = Variable("arg1"), Variable("arg2"), Variable("var_8")
    bv.add_fake_function(0x408BE0, params=[argc, argv], instructions=[
        mlil_set_var(0x408BE4, closure, mlil_const_ptr(0x408A30)),
        mlil_call(0x408BF8, mlil_const_ptr(0x42D3F0), [mlil_address_of(closure), mlil_const_ptr(0x42B6A8),
                                                       mlil_sx(mlil_var(argc)), mlil_var(argv), mlil_const(0)]),
    ])
    bv.write(0x42B6A8, b"".join(word.to_bytes(8, "little") for word in table))
    bv.add_fake_function(0x42D3F0, instructions=[])
    bv.add_fake_function(0x408A30, instructions=[])
    if marker is not None:  # old ELF layouts keep .rodata in the text segment
        bv.write(views.ELF_BASE + (0x1FFF0 if in_text else 0x2FFF0) - len(marker), marker)
    if symbol is not None:
        bv.add_fake_symbol(Symbol(SymbolType.FunctionSymbol, 0x410000, symbol))
    if section is not None:
        bv.add_fake_section(Section(section, views.ELF_BASE + 0x28000, 0x100))
    return bv


@pytest.mark.parametrize("kwargs", [{"marker": b"/rustc/01f6ddf75/library/core/src/fmt/mod.rs"},
                                    {"marker": b"/build/rustc-1.93/library/std/src/rt.rs"},
                                    {"marker": b"src/libcore/result.rs", "in_text": True},
                                    {"symbol": "rust_begin_unwind"}, {"symbol": "___rust_alloc"[1:]},
                                    {"section": ".rustc"}])
def test_runtime_evidence_finds_rust(kwargs):
    bv = stripped_rust_elf(**kwargs)
    assert adapter.runtime_evidence(bv) == ("rust",)
    best = adapter.analyze_view(bv).report.best
    assert (best.kind, best.addr, best.pattern) == ("RUST_MAIN", 0x408A30, "rust-stripped")


def test_a_c_binary_with_rustcs_main_shape_is_not_rust():
    bv = stripped_rust_elf()
    assert adapter.runtime_evidence(bv) == ()
    analysis = adapter.analyze_view(bv)
    assert [e.kind for e in analysis.report.entries] == ["MAIN"]
    assert analysis.report.entries[0].prototype == "int main(int argc, char** argv, char** envp)"
    assert any("no rust evidence" in n for n in analysis.report.notes)


@pytest.mark.parametrize("table", [C_CONFIG, (0, 8, 8, 0x408C00, 0x408C40, 0x428000),  # a method in data
                                   (0x401000, 8, 8, 0x408C00, 0x408C40, 0x408C40)[:3] + (0, 0, 0)])
def test_rustcs_shape_in_a_c_binary_that_links_rust_is_c(table):
    """C main: return run(callback, &config, argc, argv, 0), with Rust code (and its panic paths) linked in."""
    bv = stripped_rust_elf(b"/rustc/01f6ddf75/library/core/src/fmt/mod.rs", table=table)
    assert adapter.runtime_evidence(bv) == ("rust",)
    report = adapter.analyze_view(bv).report
    assert [(e.kind, e.addr) for e in report.entries] == [("MAIN", 0x408BE0)]


def test_the_vtable_is_read_through_the_view():
    bv = stripped_rust_elf(b"/rustc/01f6ddf75/library/core/src/fmt/mod.rs")
    [call] = adapter.CallExtractor(bv).calls(bv.get_function_at(0x408BE0))
    assert [(f.addr, f.code) for f in call.args[1].fields] == [(0, False), (8, False), (8, False), (0x408C00, True),
                                                               (0x408C40, True), (0x408C40, True)]
    assert call.args[0].fields == () and call.args[4].fields == ()  # &closure (code) and the constant 0


def test_runtime_evidence_skips_unreadable_segments_and_respects_the_budget(monkeypatch):
    bv = stripped_rust_elf(b"/rustc/abc/library/std/src/rt.rs")
    bv.segments.insert(0, Segment(0x10000000, 0x10001000, views.DATA))  # not backed by bytes: unreadable
    assert adapter.runtime_evidence(bv) == ("rust",)
    monkeypatch.setattr(adapter, "MAX_MARKER_SCAN", 0x1000)
    assert adapter.runtime_evidence(bv) == ()


def test_find_markers():
    assert runtimes.find_markers(b"xx/rustc/yy")
    assert not runtimes.find_markers(b"xx/rust/yy") and not runtimes.find_markers(b"")
    assert not runtimes.find_markers(b"xx/rustc/yy", limit=4)
    with pytest.raises(ParseError):
        runtimes.find_markers(b"x", ())
    with pytest.raises(ParseError):
        runtimes.find_markers(b"x", (b"",))
    with pytest.raises(ParseError):
        runtimes.find_markers(b"x", limit=-1)
    with pytest.raises(ParseError):
        runtimes.find_markers("text")


def test_find_markers_across_chunks(monkeypatch):
    monkeypatch.setattr(runtimes, "SCAN_CHUNK", 16)
    data = bytes(13) + b"/rustc/" + bytes(40)
    assert runtimes.find_markers(data)
    assert runtimes.find_markers(bytes(40) + b"library/std/src/")
