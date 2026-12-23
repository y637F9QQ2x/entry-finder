"""Caps that drop work are reported: matcher caps, call-reader caps, the stored record's line cap."""

import dataclasses
import json
import types
from pathlib import Path

import binaryninja as bn
import pytest
from binaryninja import mlil_call, mlil_const, mlil_const_ptr

import views
from chains import code, fn, imp
from entry_finder import bn_adapter as adapter
from entry_finder import plugin
from entry_finder.core.crt_patterns import Hop, Pattern
from entry_finder.core.matcher import MAX_NOTES, analyze
from entry_finder.core.models import KIND_MAIN, CappedNotes, Limits, cap_note
from entry_finder.core.serialize import MAX_LINES

ROOT = Path(__file__).resolve().parent.parent


def _found(report):
    """Every address the search arrived at: the entries and the competing candidates merged into them."""
    return sorted({addr for e in report.entries for addr in (e.addr,) + tuple(e.alternatives)})


def _pattern(*hops):
    return Pattern(id="t", kind=KIND_MAIN, hops=tuple(hops), base=0.8)


# --------------------------------------------------------------------------- matcher caps


def test_named_candidates_past_the_cap_are_noted():
    calls = [(imp("start"), [code(0x10)]), (imp("start"), [code(0x20)]), (imp("start"), [code(0x30)])]
    report = analyze(calls, [_pattern(Hop(("start",), arg=0))], limits=Limits(max_candidates=2, max_branches=8))
    assert _found(report) == [0x10, 0x20]
    assert "t (step 1 of 1): 3 named candidates, only the first 2 were followed" in report.notes


def test_matches_past_the_branch_cap_are_noted():
    calls = [(imp("start"), [code(0x10)]), (imp("start"), [code(0x20)]), (imp("start"), [code(0x30)])]
    report = analyze(calls, [_pattern(Hop(("start",), arg=0))], limits=Limits(max_branches=2))
    assert _found(report) == [0x10, 0x20]
    assert "t (step 1 of 1): 3 matches, only the first 2 were followed" in report.notes


def test_partial_matches_past_the_branch_cap_are_noted():
    resolve = {0x10: [(imp("next"), [code(0x11)]), (imp("next"), [code(0x12)])],
               0x20: [(imp("next"), [code(0x21)]), (imp("next"), [code(0x22)])]}
    for addr in (0x11, 0x12, 0x21, 0x22):
        resolve[addr] = [(imp("last"), [code(addr + 0x100)])]
    calls = [(imp("start"), [code(0x10)]), (imp("start"), [code(0x20)])]
    pattern = _pattern(Hop(("start",), arg=0), Hop(("next",), arg=0), Hop(("last",), arg=0))
    report = analyze(calls, [pattern], resolve=resolve, limits=Limits(max_branches=2))
    assert "t (step 2 of 3): 4 partial matches, only the first 2 were followed" in report.notes
    assert _found(report) == [0x111, 0x112]
    full = analyze(calls, [pattern], resolve=resolve)
    assert _found(full) == [0x111, 0x112, 0x121, 0x122]
    assert not any("only the first" in n for n in full.notes)


def test_structural_candidates_past_the_cap_are_noted():
    hop = Hop(("main",), after=("anchor",))
    calls = [(imp("anchor"), [])] + [(fn(addr), []) for addr in (1, 2, 3, 4)]
    report = analyze(calls, [_pattern(hop)], limits=Limits(max_candidates=2))
    assert report.best.addr == 1
    assert any(n.startswith("t (step 1 of 1): at least 2 candidates in ") and
               n.endswith("only the first 2 were compared") for n in report.notes)
    exact = analyze(calls[:3], [_pattern(hop)], limits=Limits(max_candidates=2))
    assert not any("only the first" in n for n in exact.notes)  # nothing after the cap: nothing was dropped


def test_structural_cap_note_needs_a_further_distinct_candidate():
    hop = Hop(("main",), after=("anchor",))
    repeats = [(imp("anchor"), [])] + [(fn(addr), []) for addr in (1, 2, 2, 1, 2)]
    report = analyze(repeats, [_pattern(hop)], limits=Limits(max_candidates=2))
    assert report.best.addr == 1
    assert not any("only the first" in n for n in report.notes)  # only repeats after the cap: nothing dropped
    more = analyze(repeats + [(fn(3), [])], [_pattern(hop)], limits=Limits(max_candidates=2))
    assert any(n.startswith("t (step 1 of 1): at least 2 candidates in ") for n in more.notes)


def test_all_kept_notes_are_counted():
    calls = [(imp("start"), [code(0x10)]), (imp("start"), [code(0x20)])]
    patterns = [Pattern(id=f"p{index:02d}", kind=KIND_MAIN, hops=(Hop(("start",), arg=0),), base=0.8)
                for index in range(MAX_NOTES + 8)]
    report = analyze(calls, patterns, resolve=lambda ref: None, limits=Limits(max_branches=1))
    cap_notes = [n for n in report.notes if "only the first 1 were followed" in n]
    assert len(report.notes) == MAX_NOTES and report.notes[-1].endswith("further note(s) omitted")
    omitted = int(report.notes[-1].split()[0])
    assert len(cap_notes) + omitted == MAX_NOTES + 8  # every kept cap note is shown or counted


def test_cap_notes_survive_a_full_note_list():
    calls = [(imp("start"), [code(0x10 * (index + 1))]) for index in range(40)]
    pattern = _pattern(Hop(("start",), arg=0))
    report = analyze(calls, [pattern], resolve=lambda ref: None, limits=Limits(max_candidates=4, max_branches=2))
    assert "t (step 1 of 1): 40 named candidates, only the first 4 were followed" in report.notes
    assert "t (step 1 of 1): 4 matches, only the first 2 were followed" in report.notes


# --------------------------------------------------------------------------- call reader caps


def _warned(text):
    return any(entry[0] == "warn" and text in entry[1] for entry in bn.LOG)


def test_instruction_cap_is_noted_and_logged_at_warn_level():
    bv = views.elf_glibc_view()
    func = bv.add_fake_function(0x401800, instructions=[mlil_call(0x401800, mlil_const_ptr(0x401900)),
                                                        mlil_call(0x401810, mlil_const_ptr(0x401910))])
    extractor = adapter.CallExtractor(bv, max_instructions=1)
    assert [c.target.addr for c in extractor.calls(func)] == [0x401900]
    text = "function 0x401800: at least 2 MLIL instructions; only the first 1 were read"
    assert text in extractor.notes and _warned(text)
    assert sum(1 for entry in bn.LOG if entry[1] == text) == 1
    adapter.CallExtractor(bv, max_instructions=1).calls(func)  # a new extractor notes it again
    extractor._calls.clear()
    extractor.calls(func)  # the same extractor neither repeats the note nor the warning
    assert extractor.notes.count(text) == 1 and sum(1 for entry in bn.LOG if entry[1] == text) == 2


def test_call_cap_is_noted_only_when_calls_are_dropped():
    bv = views.elf_glibc_view()
    func = bv.add_fake_function(0x401800, instructions=[mlil_call(0x401800 + 4 * i, mlil_const_ptr(0x401900 + i))
                                                        for i in range(3)])
    capped = adapter.CallExtractor(bv, limits=Limits(max_calls=2))
    assert len(capped.calls(func)) == 2
    assert "function 0x401800: at least 3 calls; only the first 2 were read" in capped.notes
    exact = adapter.CallExtractor(bv, limits=Limits(max_calls=3))
    assert len(exact.calls(func)) == 3 and exact.notes == []


def test_argument_cap_is_noted():
    bv = views.elf_glibc_view()
    func = bv.add_fake_function(0x401800, instructions=[
        mlil_call(0x401804, mlil_const_ptr(0x401900), [mlil_const(1), mlil_const(2), mlil_const(3)])])
    extractor = adapter.CallExtractor(bv, limits=Limits(max_args=2))
    [call] = extractor.calls(func)
    assert len(call.args) == 2
    assert "call 0x401804: at least 3 arguments; only the first 2 were read" in extractor.notes


def test_call_site_fallback_caps_are_noted():
    bv = views.elf_glibc_view()
    many = bv.add_fake_function(0x401800, mlil_error=RuntimeError("no IL"), call_sites=[0x401810, 0x401820, 0x401830])
    bv.callees_at = {0x401810: [0x402000 + 0x10 * i for i in range(adapter.MAX_CALLEES_PER_SITE + 2)]}
    extractor = adapter.CallExtractor(bv, limits=Limits(max_calls=2))
    calls = extractor.calls(many)
    assert len(calls) == 2
    assert "function 0x401800: at least 3 call sites; only the first 2 were read" in extractor.notes
    assert (f"call 0x401810: at least {adapter.MAX_CALLEES_PER_SITE + 2} targets; "
            f"only the first {adapter.MAX_CALLEES_PER_SITE} were read") in extractor.notes
    assert (f"function 0x401800: at least {adapter.MAX_CALLEES_PER_SITE + 1} call targets; "
            "only the first 2 were read") in extractor.notes


def test_notes_name_what_was_cut():
    assert adapter._where(0x401000) == "call 0x401000"
    assert adapter._where(types.SimpleNamespace(start=0x401000)) == "function 0x401000"
    assert adapter._where(types.SimpleNamespace(address=0x401004)) == "call 0x401004"
    assert adapter._where(object()) == "a call"


def test_extractor_counts_notes_past_its_cap():
    extractor = adapter.CallExtractor(views.elf_glibc_view())
    assert extractor.cap_notes.lines() == ()
    for index in range(16 + 3):
        extractor.note(f"note {index}")
    assert not extractor.note("note 0") and not extractor.note("note 16")  # already kept or counted
    assert len(extractor.notes) == 16
    notes = extractor.cap_notes.lines()
    assert notes[:-1] == tuple(extractor.notes)
    assert notes[-1] == "3 further note(s) of the call reader omitted"


def test_analyze_view_reports_the_omitted_extractor_notes(monkeypatch):
    real = adapter.CallExtractor.calls

    def noisy(self, func):
        for index in range(17):
            self.note(f"noise {index}")
        return real(self, func)

    monkeypatch.setattr(adapter.CallExtractor, "calls", noisy)
    analysis = adapter.analyze_view(views.elf_glibc_view())
    assert "1 further note(s) of the call reader omitted" in analysis.notes


def test_capped_notes_and_cap_note():
    assert cap_note("function 0x10", 5, "calls", 4) == "function 0x10: at least 5 calls; only the first 4 were read"
    assert cap_note("x", 9, "items", 8, "followed").endswith("only the first 8 were followed")
    notes = CappedNotes(2)
    assert notes.add("a") and notes.add("b") and notes.add("c") and not notes.add("c") and not notes.add("a")
    assert notes.items == ["a", "b"] and notes.lines() == ("a", "b", "1 further note(s) omitted")
    assert CappedNotes(2).lines() == ()


def test_capped_notes_log_kept_cuts_and_bound_the_counted_ones(monkeypatch):
    notes = CappedNotes(1, " of x")
    assert notes.warning("a") == "a" and notes.warning("a") is None
    assert notes.warning("b") == "further notes of x are counted, not logged"
    assert notes.warning("c") is None and notes.lines() == ("a", "2 further note(s) of x omitted")
    monkeypatch.setattr(CappedNotes, "MAX_OMITTED_TEXTS", 2)
    small = CappedNotes(1)
    for text in ("a", "b", "c", "d", "e"):
        small.add(text)
    assert len(small.omitted) == 2 and small.lines()[-1] == "at least 2 further note(s) omitted"


def test_extractor_warns_once_for_cuts_it_only_counts():
    extractor = adapter.CallExtractor(views.elf_glibc_view())
    for index in range(16 + 5):
        extractor._capped([1, 2], 1, 0x401000 + index, "targets")
    warns = [entry[1] for entry in bn.LOG if entry[0] == "warn"]
    assert len(warns) == 16 + 1 and warns[-1] == "further notes of the call reader are counted, not logged"
    assert extractor.cap_notes.lines()[-1] == "5 further note(s) of the call reader omitted"


# --------------------------------------------------------------------------- stored record


@pytest.fixture
def _plugin_state(monkeypatch):
    plugin._SESSION.clear()
    plugin._RUNNING.clear()
    monkeypatch.setattr(plugin, "ANALYSIS_POLL", 0)
    plugin._register_settings()
    yield
    plugin._SESSION.clear()
    plugin._RUNNING.clear()


def test_the_stored_record_counts_the_notes_it_leaves_out(monkeypatch, _plugin_state):
    real = adapter.analyze_view
    extra = tuple(f"extra note {index}" for index in range(100))

    def many_notes(*args, **kwargs):
        analysis = real(*args, **kwargs)
        return dataclasses.replace(analysis, notes=analysis.notes + extra)

    monkeypatch.setattr(adapter, "analyze_view", many_notes)
    bv = views.elf_glibc_view()
    task = plugin.find_and_annotate(bv)
    assert task.completed and task.record is not None
    notes = task.record.notes
    assert len(notes) == MAX_LINES
    assert notes[-1].endswith("further notes omitted from the stored search")
    omitted = int(notes[-1].split()[0])
    assert omitted >= 100 - (MAX_LINES - 1)
    assert "extra note 99" in bn.REPORTS[0][3] and "extra note 99" not in notes  # the live report keeps all
    assert _warned("the stored search keeps")
    assert adapter.load_record(bv) == task.record


def test_record_lines_below_the_cap_are_unchanged(_plugin_state):
    assert plugin._record_lines(["a", "b"], "notes") == ("a", "b")
    full = [f"line {index}" for index in range(MAX_LINES)]
    assert plugin._record_lines(full, "changes") == tuple(full)
    over = plugin._record_lines(full + ["one more"], "changes")
    assert len(over) == MAX_LINES and over[-1] == "2 further changes omitted from the stored search"


# --------------------------------------------------------------------------- plugin.json format


def test_install_instructions_and_byte_format_are_pinned():
    raw = (ROOT / "plugin.json").read_bytes()
    manifest = json.loads(raw.decode("utf-8"))
    text = "Install via the Extension Manager (Plugins > Manage Extensions)."
    assert manifest["installinstructions"] == {"Darwin": text, "Linux": text, "Windows": text}
    assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw
    assert raw == (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
