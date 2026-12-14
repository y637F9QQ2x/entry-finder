"""plugin.py: settings, the background task, the commands and their safety wrappers."""

import dataclasses
import json
import types

import binaryninja as bn
import pytest

import views
from entry_finder import bn_adapter as adapter
from entry_finder import plugin
from entry_finder.core.errors import ParseError
from entry_finder.core.report import COMMENT_TAG, NOTHING_FOUND
from entry_finder.core.serialize import MAX_LINE, loads_record
from headers import build_elf

FIND = "Find main/WinMain/DllMain and Annotate"
REPORT = "Find main/WinMain/DllMain (Report Only)"
FROM_FUNCTION = "Find and Annotate From Current Function"
FROM_FUNCTION_REPORT = "Find From Current Function (Report Only)"
ANNOTATE_AS = "Annotate Current Function As..."
SHOW = "Show Last Results"
EXPORT = "Export Last Results as JSON..."


@pytest.fixture(autouse=True)
def _fresh_plugin_state(monkeypatch):
    plugin._SESSION.clear()
    plugin._RUNNING.clear()
    monkeypatch.setattr(plugin, "ANALYSIS_POLL", 0)
    yield
    plugin._SESSION.clear()
    plugin._RUNNING.clear()


@pytest.fixture
def registered_settings():
    plugin._register_settings()
    return bn.Settings()


def test_settings_schema(registered_settings):
    keys = registered_settings.keys()
    assert keys == sorted(f"entry_finder.{name}" for name, _props in plugin.SETTINGS)
    for name, props in plugin.SETTINGS:
        assert {"title", "type", "default", "description"} <= set(props)
        assert json.loads(json.dumps(props)) == props


def test_options_defaults_without_registration():
    options = plugin.Options.from_settings()
    assert options == plugin.Options(min_confidence=0.5, rename=True, prototypes=True, comments=True,
                                     show_report=True, tags=True, navigate=True)


def test_options_from_settings(registered_settings):
    settings = registered_settings
    settings.set_double("entry_finder.minConfidence", 0.75)
    for name in ("renameFunctions", "applyPrototypes", "addComments", "showReport", "addTags", "navigateToResult"):
        settings.set_bool(f"entry_finder.{name}", False)
    assert plugin.Options.from_settings() == plugin.Options(0.75, False, False, False, False, False, False)


@pytest.mark.parametrize("value, expected", [(7, 1.0), (-3, 0.0), (float("nan"), 0.5), ("junk", 0.5)])
def test_options_clamp_odd_confidences(registered_settings, value, expected):
    registered_settings._values[("entry_finder.minConfidence", None)] = value
    assert plugin.Options.from_settings().min_confidence == expected


def test_options_survive_settings_errors(monkeypatch, registered_settings):
    def broken(self, key, resource=None):
        raise RuntimeError("settings backend gone")

    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    assert plugin.Options.from_settings().rename is True


def test_register_settings_warns_when_rejected(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert any("could not be registered" in e[1] for e in bn.LOG if e[0] == "warn")


# --------------------------------------------------------------------------- the task


def test_find_and_annotate(registered_settings):
    bv = views.elf_glibc_view()
    task = plugin.find_and_annotate(bv)
    assert task.completed and task.finished and task.annotate
    assert [e.addr for e in task.accepted] == [views.ELF_MAIN] and task.below == []
    func = bv.get_function_at(views.ELF_MAIN)
    assert func.name == "main" and func.has_user_type and func.comment.startswith(COMMENT_TAG)
    assert task.summary.renamed == 1 and task.summary.tagged == 1
    assert [t.data for t in func.tags] == ["main: console main (glibc, 0.98)"]
    stored = adapter.load_record(bv)
    assert stored.entries[0].addr == views.ELF_MAIN and stored.mode == "annotate" and stored.threshold == 0.5
    assert stored.root == "_start (0x401040), the entry function" and stored.view == "hello"
    [(view, title, markdown, plaintext)] = bn.REPORTS
    assert view is bv and title == "Main Finder: hello"
    assert "renamed sub\\_401136 at 0x401136 to main" in markdown and "## Changes" in markdown
    assert "added the Main Finder comment of main at 0x401136" in markdown  # comments are changes too
    assert "Binary: ELF" in markdown and "Mode: find and annotate" in markdown
    assert "Search started at \\_start \\(0x401040\\), the entry function" in markdown
    assert "[0x401136](binaryninja://?expr=0x401136)" in markdown
    assert plaintext.startswith("Main Finder: hello")
    assert any("1 entry point(s)" in e[1] for e in bn.LOG if e[0] == "info")
    assert bv.navigations == []  # no UI: nothing to navigate


def test_find_navigates_to_the_result_in_the_ui(registered_settings):
    bn.STATE["ui"] = True
    bv = views.elf_glibc_view()
    plugin.find_and_annotate(bv)
    assert bv.navigations == [("Linear:ELF", views.ELF_MAIN)] and bn.MAIN_THREAD
    registered_settings.set_bool("entry_finder.navigateToResult", False)
    other = views.elf_glibc_view()
    plugin.find_and_annotate(other)
    assert other.navigations == []


def test_find_report_only_changes_nothing(registered_settings):
    bv = views.pe_msvc_view()
    task = plugin.find_report_only(bv)
    assert task.completed and task.summary is None
    assert bv.get_function_at(views.PE_MAIN).name == "sub_140001000"
    assert bv.mutations == [] and adapter.load_record(bv) is None  # not even the metadata
    markdown = bn.REPORTS[0][2]
    assert NOTHING_FOUND not in markdown and "Mode: report only \\(nothing in the view was changed\\)" in markdown
    assert "## Changes" not in markdown


def test_results_below_the_threshold_are_reported_not_applied(registered_settings):
    registered_settings.set_double("entry_finder.minConfidence", 0.9)
    bv = views.pe_msvc_view()
    task = plugin.find_and_annotate(bv)
    assert task.accepted == [] and [e.addr for e in task.below] == [views.PE_MAIN]
    assert task.summary is None and bv.get_function_at(views.PE_MAIN).name == "sub_140001000"
    markdown = bn.REPORTS[0][2]
    assert "## Below the confidence threshold \\(0.90\\)" in markdown
    assert "Nothing was annotated: no result reached the confidence threshold." in markdown
    assert any("no entry point above the threshold" in e[1] for e in bn.LOG)


def test_a_repeated_search_reports_that_nothing_changed(registered_settings):
    bv = views.elf_glibc_view()
    plugin.find_and_annotate(bv)
    second = plugin.find_and_annotate(bv)
    # the evidence now names the function main instead of sub_401136, so the comment is refreshed once
    assert second.summary.changes == ["updated the Main Finder comment of main at 0x401136"]
    third = plugin.find_and_annotate(bv)
    assert third.summary.changes == [] and "No changes were needed." in bn.REPORTS[-1][2]


def test_no_report_when_disabled(registered_settings):
    registered_settings.set_bool("entry_finder.showReport", False)
    plugin.find_and_annotate(views.elf_glibc_view())
    assert bn.REPORTS == []


def test_find_from_function_annotates_and_stores_with_its_root(registered_settings):
    bv = views.pe_msvc_view()
    seh = bv.get_function_at(views.PE_SEH)
    task = plugin.find_from_function(bv, seh)
    assert task.completed and task.root_function is seh and task.annotate
    assert [e.addr for e in task.accepted] == [views.PE_MAIN]
    record = adapter.load_record(bv)
    assert record.root == "sub_140001200 (0x140001200), the current function"
    assert "Search started at sub\\_140001200 \\(0x140001200\\), the current function" in bn.REPORTS[0][2]


def test_find_from_function_report_only(registered_settings):
    bv = views.pe_msvc_view()
    task = plugin.find_from_function_report_only(bv, bv.get_function_at(views.PE_SEH))
    assert task.completed and not task.annotate and bv.mutations == []
    assert [e.addr for e in task.accepted] == [views.PE_MAIN]


def test_nothing_found_explains_what_to_try(registered_settings):
    bv = bn.BinaryView(bytes(16), view_type="Raw", entry_point=0x99)
    task = plugin.find_report_only(bv)
    markdown = bn.REPORTS[0][2]
    assert task.completed and task.accepted == []
    assert NOTHING_FOUND in markdown and "What to try:" in markdown
    assert "the view has no entry function at the entry point 0x99" in markdown


def test_waits_for_the_initial_analysis(registered_settings):
    bv = views.elf_glibc_view()
    bv.analysis_states = [bn.AnalysisState.DiscoveryState, bn.AnalysisState.AnalyzeState]
    task = plugin.find_report_only(bv)
    assert task.completed and bv.analysis_states == [] and task.accepted


def test_notes_when_the_analysis_has_not_run(registered_settings):
    bv = views.elf_glibc_view()
    bv.analysis_states = [bn.AnalysisState.HoldState]
    plugin.find_report_only(bv)
    assert "analysis has not run \\(HoldState\\)" in bn.REPORTS[0][2]


def test_cancel_while_waiting_for_analysis(monkeypatch):
    bv = views.elf_glibc_view()
    bv.analysis_states = [bn.AnalysisState.AnalyzeState] * 3
    task = plugin.FindTask(bv, options=plugin.Options())
    monkeypatch.setattr(plugin.time, "sleep", lambda seconds: task.cancel())
    bn.STATE["ui"] = True
    task.start()
    assert not task.completed and bv.mutations == [] and bn.REPORTS == []
    assert bn.MESSAGES[-1][1] == "The search was cancelled; nothing was changed."


def test_cancelled_task_changes_nothing():
    bv = views.elf_glibc_view()
    task = plugin.FindTask(bv, options=plugin.Options())
    task.cancel()
    task.start()
    assert not task.completed and bv.mutations == [] and bn.REPORTS == []
    assert any("cancelled" in e[1] for e in bn.LOG if e[0] == "warn")
    assert bn.MESSAGES == []  # no UI: no message box


def test_cancel_during_the_search(monkeypatch):
    bv = views.elf_glibc_view()
    task = plugin.FindTask(bv, options=plugin.Options())
    real = adapter.analyze_view

    def analyze_then_cancel(*args, **kwargs):
        result = real(*args, **kwargs)
        task.cancel()
        return result

    monkeypatch.setattr(adapter, "analyze_view", analyze_then_cancel)
    task.start()
    assert not task.completed and bv.mutations == []


def test_task_failure_is_logged_and_shown(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("analysis crashed")

    monkeypatch.setattr(adapter, "analyze_view", explode)
    task = plugin.FindTask(views.elf_glibc_view(), options=plugin.Options())
    task.start()
    assert not task.completed and task.finished
    assert any("search failed" in e[1] and "analysis crashed" in e[1] for e in bn.LOG if e[0] == "error")
    assert bn.MESSAGES == []
    bn.STATE["ui"] = True
    plugin.FindTask(views.elf_glibc_view(), options=plugin.Options()).start()
    assert "The search failed: analysis crashed" in bn.MESSAGES[-1][1]
    assert bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon


def test_a_second_search_of_the_same_view_is_refused(registered_settings):
    bv = views.elf_glibc_view()
    assert plugin._claim(bv)
    bn.STATE["ui"] = True
    assert plugin.find_and_annotate(bv) is None
    assert "already running" in bn.MESSAGES[-1][1] and bv.mutations == []
    plugin._release(bv)
    assert plugin.find_and_annotate(bv).completed
    assert plugin._claim(bv)  # the finished task released the view


def test_a_task_that_cannot_start_releases_the_view(monkeypatch):
    bv = views.elf_glibc_view()

    def refuse(self):
        raise RuntimeError("no threads")

    monkeypatch.setattr(plugin.FindTask, "start", refuse)
    with pytest.raises(RuntimeError):
        plugin.find_and_annotate(bv)
    assert plugin._claim(bv)


def test_view_name():
    assert plugin._view_name(views.pe_msvc_view()) == "console.exe"
    assert plugin._view_name(bn.BinaryView(b"", filename="")) == "view"
    assert plugin._view_name(object()) == "view"


def test_view_keys_for_unhashable_views():
    class Unhashable:
        __hash__ = None

    view = Unhashable()
    assert plugin._view_key(view) == ("id", id(view))
    assert plugin._claim(view) and not plugin._claim(view)


def test_session_results_are_not_served_to_a_later_view_with_the_same_hash(monkeypatch):
    # The real BinaryView hashes by its core handle's address, which a view opened later can reuse.
    monkeypatch.setattr(bn.BinaryView, "__hash__", lambda self: 0x5EED)
    first, second = views.elf_glibc_view(), views.elf_glibc_view()
    second.file.filename = "/srv/samples/other"
    assert hash(first) == hash(second) and first.file.session_id != second.file.session_id
    plugin.FindTask(first, annotate=False, options=plugin.Options(show_report=False)).start()
    bn.STATE["ui"] = True
    assert plugin.show_last_results(second) is None and "No stored results" in bn.MESSAGES[-1][1]
    assert plugin.show_last_results(first).startswith("# Main Finder: last results for hello")
    # without session ids (equal keys), the record's file name still keeps the views apart
    for bv in (first, second):
        bv.file = types.SimpleNamespace(filename=bv.file.filename)
    plugin._SESSION.clear()
    plugin.FindTask(first, annotate=False, options=plugin.Options(show_report=False)).start()
    assert plugin._view_key(first) == plugin._view_key(second) == ("view", 0x5EED, None)
    assert plugin.show_last_results(second) is None and "No stored results" in bn.MESSAGES[-1][1]
    assert plugin.show_last_results(first).startswith("# Main Finder: last results for hello")


# --------------------------------------------------------------------------- search records and long lines


def renamed_root(name):
    """The MSVC view whose start-up function (the one Find From Current Function starts at) is called ``name``."""
    bv = views.pe_msvc_view()
    seh = bv.get_function_at(views.PE_SEH)
    seh._symbol = bn.fake_auto_symbol(bn.SymbolType.FunctionSymbol, views.PE_SEH, name)
    return bv, seh


@pytest.mark.parametrize("annotate", [True, False])
def test_an_over_long_root_label_is_clipped_in_the_record(registered_settings, annotate):
    bv, seh = renamed_root("x" * 1100)  # a long C++ template name, say
    command = plugin.find_from_function if annotate else plugin.find_from_function_report_only
    task = command(bv, seh)
    assert task.completed and [e.addr for e in task.accepted] == [views.PE_MAIN]
    assert len(task.record.root) == MAX_LINE and task.record.root.endswith("...")
    assert task.record.root.startswith("x" * 1000)
    assert len(bn.REPORTS) == 1  # the report was shown
    if annotate:
        assert task.summary.renamed == 1
        assert adapter.load_record(bv) == task.record  # stored, and the stored document reads back
    else:
        assert task.summary is None and adapter.load_record(bv) is None
    assert plugin.show_last_results(bv) is not None


def test_an_over_long_interpreter_is_clipped_in_the_record(registered_settings):
    bv = views.elf_glibc_view()
    bv.parent_view = views.raw_view(build_elf(e_type=3, entry=views.ELF_START, loads=(views.ELF_BASE,),
                                              interp=b"/" + b"l" * 2999))
    assert len(adapter.binary_info(bv).interpreter) == 3000  # allowed in BinaryInfo, too long for a record line
    task = plugin.find_and_annotate(bv)
    assert task.completed and task.summary.renamed == 1
    assert len(task.record.binary) == MAX_LINE and task.record.binary.endswith("...")
    assert adapter.load_record(bv) == task.record


def test_an_over_long_note_is_clipped_in_the_record(monkeypatch, registered_settings):
    registered_settings.set_double("entry_finder.minConfidence", 0.99)  # nothing is annotated
    created = tuple(0x140010000 + 0x10 * index for index in range(100))
    real = adapter.analyze_view

    def analyze_and_create(*args, **kwargs):
        return dataclasses.replace(real(*args, **kwargs), created=created)

    monkeypatch.setattr(adapter, "analyze_view", analyze_and_create)
    bv = views.elf_glibc_view()
    task = plugin.find_and_annotate(bv)
    assert task.completed and task.accepted == []
    [note] = [n for n in task.record.notes if "removed again" in n]
    assert len(note) == MAX_LINE and note.endswith("...")
    assert all(len(line) <= MAX_LINE for line in task.record.notes + task.record.changes)
    assert "0x140010630" in bn.REPORTS[0][3]  # the report keeps the whole note
    assert adapter.load_record(bv) == task.record


def test_a_record_that_cannot_be_built_does_not_hide_the_annotation(monkeypatch, registered_settings):
    def refuse(**fields):
        raise ParseError("an odd record")

    monkeypatch.setattr(plugin, "SearchRecord", refuse)
    bn.STATE["ui"] = True
    bv = views.elf_glibc_view()
    task = plugin.find_and_annotate(bv)
    assert task.completed and task.record is None and task.summary.renamed == 1
    assert bv.get_function_at(views.ELF_MAIN).name == "main"
    assert len(bn.REPORTS) == 1 and bv.navigations == [("Linear:ELF", views.ELF_MAIN)]
    assert adapter.load_record(bv) is None and plugin._SESSION == {}
    assert any("could not be recorded" in e[1] and "an odd record" in e[1] for e in bn.LOG if e[0] == "warn")
    assert not any("The search failed" in m[1] for m in bn.MESSAGES)


# --------------------------------------------------------------------------- show last results and export


def test_show_last_results():
    bv = views.elf_glibc_view()
    assert plugin.show_last_results(bv) is None and bn.MESSAGES == []
    bn.STATE["ui"] = True
    assert plugin.show_last_results(bv) is None and "No stored results" in bn.MESSAGES[0][1]
    plugin.FindTask(bv, annotate=False, options=plugin.Options(show_report=False)).start()
    markdown = plugin.show_last_results(bv)
    assert markdown.startswith("# Main Finder: last results for hello")
    assert "[0x401136](binaryninja://?expr=0x401136)" in markdown
    assert "kept for this session only \\(report-only searches are not saved\\)" in markdown
    assert "Mode: report only" in markdown and "Binary: ELF" in markdown
    assert bn.REPORTS[-1][1] == "Main Finder: last results for hello"


def test_show_last_results_keeps_the_threshold_split_and_changes(registered_settings):
    registered_settings.set_double("entry_finder.minConfidence", 0.99)
    bv = views.elf_glibc_view()
    plugin.find_and_annotate(bv)
    plugin._SESSION.clear()  # a new session: read from the database
    markdown = plugin.show_last_results(bv)
    assert "saved in the database" in markdown
    assert "## Below the confidence threshold \\(0.99\\)" in markdown
    assert "Nothing was annotated" in markdown and "Mode: find and annotate" in markdown


def test_show_last_results_reads_version_1_documents():
    bv = views.elf_glibc_view()
    adapter.store_results(bv, [views_entry()])
    markdown = plugin.show_last_results(bv)
    assert "## main at" in markdown and "Mode:" not in markdown


def test_a_database_saved_by_an_earlier_version_keeps_its_results(registered_settings):
    from entry_finder.core.serialize import SearchRecord, dumps_record

    bv = views.elf_glibc_view()
    old = SearchRecord(entries=(views_entry(),), mode="annotate", threshold=0.5, root="_start", view="hello")
    bv.metadata["entry_finder.results"] = dumps_record(old)  # the key earlier versions used
    markdown = plugin.show_last_results(bv)
    assert "saved in the database" in markdown and "## main at" in markdown
    plugin.find_and_annotate(bv)  # the next annotating search moves the state to the new key
    assert set(bv.metadata) == {"entry_finder.state"} and adapter.load_record(bv).mode == "annotate"


def views_entry():
    from entry_finder.core.models import EntryPoint

    return EntryPoint(addr=views.ELF_MAIN, kind="MAIN", name="main", prototype="int main(void)", confidence=0.9)


def test_export_results(tmp_path):
    bv = views.elf_glibc_view()
    bn.STATE["ui"] = True
    assert plugin.export_results(bv) is None and "no results to export" in bn.MESSAGES[-1][1]
    plugin.FindTask(bv, annotate=False, options=plugin.Options(show_report=False)).start()
    bn.queue_response("get_save_filename_input", None)  # cancelled dialog
    assert plugin.export_results(bv) is None
    target = tmp_path / "out.json"
    bn.queue_response("get_save_filename_input", str(target).encode())
    assert plugin.export_results(bv) == str(target)
    record = loads_record(target.read_text(encoding="utf-8"))
    assert record.entries[0].addr == views.ELF_MAIN and record.mode == "report"
    assert "Exported 1 result(s)" in bn.MESSAGES[-1][1]


# --------------------------------------------------------------------------- annotate as


def test_annotate_current_function_as(registered_settings):
    bv = views.pe_msvc_view()
    func = bv.get_function_at(views.PE_MAIN)
    bn.queue_response("get_choice_input", None)
    assert plugin.annotate_current_function(bv, func) is None and bv.mutations == []
    bn.queue_response("get_choice_input", plugin.MANUAL_KINDS.index("WINMAIN"))
    summary = plugin.annotate_current_function(bv, func)
    assert summary.renamed == summary.typed == summary.commented == summary.tagged == 1
    assert func.name == "WinMain" and func.user_type.text.startswith("int WinMain(")
    assert "chosen by the user" in func.comment
    assert any("Annotated 0x140001000 as WinMain" in e[1] for e in bn.LOG)


def test_annotate_as_rust_main_keeps_the_type(registered_settings):
    bv = views.pe_msvc_view()
    func = bv.get_function_at(views.PE_MAIN)
    bn.queue_response("get_choice_input", plugin.MANUAL_KINDS.index("RUST_MAIN"))
    summary = plugin.annotate_current_function(bv, func)
    assert summary.typed == 0 and not func.has_user_type and func.name == "rust_main"


def test_annotate_as_needs_a_function_start():
    with pytest.raises(ValueError):
        plugin.annotate_current_function(views.pe_msvc_view(), object())
    bn.queue_response("get_choice_input", 999)
    assert plugin.annotate_current_function(views.pe_msvc_view(), views.pe_msvc_view().functions[0]) is None


def test_annotate_as_waits_for_a_running_search(monkeypatch, registered_settings):
    bv = views.pe_msvc_view()
    func = bv.get_function_at(views.PE_MAIN)
    bn.STATE["ui"] = True
    assert plugin._claim(bv)  # a search of this view is running
    bn.queue_response("get_choice_input", plugin.MANUAL_KINDS.index("MAIN"))
    assert plugin.annotate_current_function(bv, func) is None
    assert bv.user_symbols == {} and bv.mutations == []
    assert "A Main Finder search is running for this view" in bn.MESSAGES[-1][1]
    plugin._release(bv)
    bn.queue_response("get_choice_input", plugin.MANUAL_KINDS.index("MAIN"))
    assert plugin.annotate_current_function(bv, func).renamed == 1 and func.name == "main"
    assert plugin._claim(bv)  # released after annotating
    plugin._release(bv)

    def explode(*args, **kwargs):
        raise RuntimeError("view closed")

    monkeypatch.setattr(adapter, "apply_entry_points", explode)
    bn.queue_response("get_choice_input", plugin.MANUAL_KINDS.index("MAIN"))
    with pytest.raises(RuntimeError, match="view closed"):
        plugin.annotate_current_function(bv, func)
    assert plugin._claim(bv)  # released when annotating fails


@pytest.mark.parametrize("name, symbol_type", [("a" * 5000, bn.SymbolType.ImportedFunctionSymbol),
                                               ("sub_\x00140002000", bn.SymbolType.FunctionSymbol)])
def test_annotate_as_accepts_any_current_name(registered_settings, name, symbol_type):
    """Names longer than a model allows, or with a NUL, are clipped like every other name the adapter reads."""
    bv = views.pe_msvc_view()
    func = bv.add_fake_function(0x140002000, name=name, symbol_type=symbol_type, instructions=[])
    bn.queue_response("get_choice_input", plugin.MANUAL_KINDS.index("MAIN"))
    summary = plugin.annotate_current_function(bv, func)
    assert summary is not None and summary.renamed == 1 and summary.commented == 1
    assert func.name == "main" and "chosen by the user" in func.comment


# --------------------------------------------------------------------------- wrappers and registration


def test_safe_wrapper_logs_and_shows_errors():
    def failing(bv):
        raise ValueError("bad view")

    wrapped = plugin._safe(failing)
    assert wrapped.__name__ == "failing"
    assert wrapped(None) is None and bn.MESSAGES == []
    bn.STATE["ui"] = True
    wrapped(None)
    assert bn.MESSAGES[-1][1] == "bad view" and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    assert any("failing failed: bad view" in e[1] for e in bn.LOG if e[0] == "error")


def test_safe_check():
    assert plugin._safe_check(lambda bv: 1 / 0)(None) is False
    assert plugin._safe_check(plugin._has_view)(object()) is True
    assert plugin._safe_check(plugin._has_view)(None) is False
    assert plugin._safe_check(plugin._has_function)(object(), None) is False
    assert plugin._safe_check(plugin._has_function)(object(), object()) is True


def test_register_is_idempotent(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    names = [c["name"] for c in bn.PluginCommand.registered]
    assert names == [f"Main Finder\\{c[1]}" for c in plugin.COMMANDS]
    assert [c["kind"] for c in bn.PluginCommand.registered] == ["view", "view", "function", "function",
                                                                "function", "view", "view"]
    plugin.register()
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
    assert bn.Settings().contains("entry_finder.minConfidence")


def test_command_labels_say_what_they_change():
    names = [c[1] for c in plugin.COMMANDS]
    assert names == [FIND, REPORT, FROM_FUNCTION, FROM_FUNCTION_REPORT, ANNOTATE_AS, SHOW, EXPORT]
    for name in names:  # a command that changes the view says so; the others say they do not
        if "Report Only" not in name and name not in (SHOW, EXPORT):
            assert "Annotate" in name
    assert all("Entry Points" not in name for name in names)  # no clash with Binary Ninja's entry point


def test_registered_commands_run(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    commands = {c["name"].split("\\")[1]: c for c in bn.PluginCommand.registered}
    bv = views.elf_glibc_view()
    assert commands[REPORT]["is_valid"](bv)
    task = commands[REPORT]["action"](bv)
    assert task.completed and not task.annotate
    assert bv.get_function_at(views.ELF_MAIN).name == "sub_401136"  # report only: unchanged
    func = bv.get_function_at(views.ELF_START)
    assert commands[FROM_FUNCTION_REPORT]["action"](bv, func).completed
    assert bv.get_function_at(views.ELF_MAIN).name == "sub_401136"
    assert commands[FROM_FUNCTION]["is_valid"](bv, func)
    assert commands[FROM_FUNCTION]["action"](bv, func).summary.renamed == 1
    assert bv.get_function_at(views.ELF_MAIN).name == "main"
    assert commands[SHOW]["action"](bv).startswith("# Main Finder")
    again = commands[FIND]["action"](bv)
    assert again.summary.renamed == 0 and again.summary.commented == 1  # already named; comment refreshed
    assert commands[FIND]["is_valid"](None) is False
    assert commands[EXPORT]["action"](bv) is None  # no file chosen
    assert commands[ANNOTATE_AS]["action"](bv, func) is None  # no kind chosen


def test_session_records_are_evicted_least_recently_searched_first():
    views_ = [types.SimpleNamespace(file=types.SimpleNamespace(session_id=f"s{i}", filename=f"v{i}"))
              for i in range(plugin.MAX_SESSION_RECORDS + 1)]
    record = object()
    for view in views_[:plugin.MAX_SESSION_RECORDS]:
        plugin._remember(view, record, "session")
    full = set(plugin._SESSION)
    plugin._remember(views_[1], record, "session")  # a re-search needs no new slot
    assert set(plugin._SESSION) == full and len(plugin._SESSION) == plugin.MAX_SESSION_RECORDS
    plugin._remember(views_[-1], record, "session")  # the oldest (views_[0]) goes, not the re-searched one
    assert plugin._view_key(views_[0]) not in plugin._SESSION
    assert plugin._view_key(views_[1]) in plugin._SESSION
    assert list(plugin._SESSION)[-2:] == [plugin._view_key(views_[1]), plugin._view_key(views_[-1])]
