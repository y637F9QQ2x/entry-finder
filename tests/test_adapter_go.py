"""bn_adapter.go_symbols: which text base decodes a Go 1.18+ pclntab, and checks of the decoded addresses."""

import binaryninja as bn
import pytest
from binaryninja import Section, Segment

import views
from entry_finder import bn_adapter as adapter
from entry_finder import plugin
from entry_finder.core import gopclntab
from headers import build_moduledata, build_pclntab

BASE = 0x400000
TEXT_SECTION = 0x401000     # .text: crt1.o, crti.o, ... first (external linking, cgo)
RUNTIME_TEXT = 0x401200     # runtime.text: where Go's own code, and every pclntab offset, starts
RUNTIME_MAIN = 0x436000
MAIN_MAIN = 0x4A1B20
PCLNTAB = 0x520000
MODULEDATA = 0x560040
FUNCTIONS = [("runtime.text", RUNTIME_TEXT), ("runtime.main", RUNTIME_MAIN), ("main.main", MAIN_MAIN)]
ELF = adapter.BinaryInfo(format="elf")


def cgo_view(*, header_text=RUNTIME_TEXT, moduledata=False, version="1.20", shifted_function=True,
             gopclntab_section=True):
    """An externally linked Go ELF binary: the text section starts 0x200 bytes before runtime.text."""
    table = build_pclntab(FUNCTIONS, version=version, text_start=RUNTIME_TEXT, header_text=header_text)
    data = bytearray(0x180000)
    data[PCLNTAB - BASE:PCLNTAB - BASE + len(table)] = table
    if moduledata:
        record = build_moduledata(PCLNTAB, table, RUNTIME_TEXT)
        data[MODULEDATA - BASE:MODULEDATA - BASE + len(record)] = record
    bv = bn.BinaryView(bytes(data), start=BASE, view_type="ELF",
                       segments=[Segment(BASE, BASE + 0x100000, views.CODE),
                                 Segment(BASE + 0x100000, BASE + 0x180000, views.DATA)])
    bv.add_fake_section(Section(".text", TEXT_SECTION, 0xFF000))
    if gopclntab_section:
        bv.add_fake_section(Section(".gopclntab", PCLNTAB, len(table)))
    else:
        bv.add_fake_section(Section(".go.buildinfo", 0x540000, 0x100))
    if shifted_function:  # the function that the 0x200-byte shift would put main.main into
        bv.add_fake_function(MAIN_MAIN - 0x300, size=0x200, instructions=[])
    return bv


def test_a_relocated_header_text_start_wins_over_the_text_section():
    notes = []
    found = adapter.go_symbols(cgo_view(), ELF, notes)
    assert found == {"runtime.main": RUNTIME_MAIN, "main.main": MAIN_MAIN}
    assert notes == [f"Go: the pclntab at {PCLNTAB:#x} was decoded with the pclntab header's textStart "
                     f"({RUNTIME_TEXT:#x})"]


def test_moduledata_gives_the_runtimes_own_text_base():
    notes = []
    found = adapter.go_symbols(cgo_view(header_text=0, moduledata=True), ELF, notes)
    assert found["main.main"] == MAIN_MAIN and "moduledata.text" in notes[0]
    # without the pclntab section the table is found by scanning the data segments
    assert adapter.go_symbols(cgo_view(header_text=0, moduledata=True, gopclntab_section=False),
                              ELF)["main.main"] == MAIN_MAIN


def test_a_shifted_result_is_dropped_with_a_note():
    notes = []
    assert adapter.go_symbols(cgo_view(header_text=0), ELF, notes) == {}
    assert len(notes) == 1 and "no text base gives addresses that fit the view" in notes[0]
    assert f"inside the function at {MAIN_MAIN - 0x300:#x}" in notes[0] and "start of the text section" in notes[0]
    bv = cgo_view(header_text=0)
    bv.add_fake_function(0x401010, name="_start", instructions=[])
    bv._entry = 0x401010
    analysis = adapter.analyze_view(bv)  # the note reaches the report, and nothing is reported as main.main
    assert analysis.report.entries == () and any("not used" in n for n in analysis.notes)
    assert not any("were located through the pclntab" in n for n in analysis.notes)


def test_a_header_text_start_outside_the_code_is_not_used():
    notes = []
    bv = cgo_view(header_text=0x7000000)  # not executable: an unrelocated or damaged word
    assert adapter.go_symbols(bv, ELF, notes) == {}  # the section fallback is shifted
    no_trap = cgo_view(header_text=0x7000000, shifted_function=False)
    found = adapter.go_symbols(no_trap, ELF, notes)  # nothing contradicts the fallback: it is used
    assert found["main.main"] == MAIN_MAIN - 0x200


def test_decoded_addresses_must_agree_with_named_functions():
    bv = cgo_view(shifted_function=False)
    bv.add_fake_function(0x436100, name="runtime.main", user_name=True, instructions=[])
    notes = []
    assert adapter.go_symbols(bv, ELF, notes) == {}
    assert "Binary Ninja names the function at 0x436100 runtime.main" in notes[0]
    agreeing = cgo_view(shifted_function=False)
    agreeing.add_fake_function(RUNTIME_MAIN, name="runtime.main", user_name=True, instructions=[])
    assert adapter.go_symbols(agreeing, ELF)["runtime.main"] == RUNTIME_MAIN


def test_decoded_addresses_must_be_executable():
    table = build_pclntab([("main.main", 0x9000000)], text_start=RUNTIME_TEXT)
    bv = cgo_view(shifted_function=False)
    bv.write(PCLNTAB, table)
    bv._sections[".gopclntab"] = Section(".gopclntab", PCLNTAB, len(table))
    notes = []
    assert adapter.go_symbols(bv, ELF, notes) == {} and "which is not executable" in notes[0]


def test_tables_before_go_1_18_hold_absolute_entries():
    bv = cgo_view(version="1.16")
    notes = []
    assert adapter.go_symbols(bv, ELF, notes)["main.main"] == MAIN_MAIN and notes == []


def test_tables_without_main_main_or_with_a_damaged_header():
    bv = cgo_view(shifted_function=False)
    table = build_pclntab([("runtime.main", RUNTIME_MAIN)], text_start=RUNTIME_TEXT, header_text=RUNTIME_TEXT)
    bv.write(PCLNTAB, table)
    bv._sections[".gopclntab"] = Section(".gopclntab", PCLNTAB, len(table))
    assert adapter.go_symbols(bv, ELF) == {}
    broken = cgo_view()
    broken.write(PCLNTAB + 8, (5_000_000).to_bytes(8, "little"))  # absurd function count: not a table
    assert adapter.go_symbols(broken, ELF) == {}


def test_functions_containing_the_address_at_its_own_start_are_fine():
    bv = cgo_view(shifted_function=False)
    bv.add_fake_function(MAIN_MAIN, size=0x80, instructions=[])
    assert adapter._go_problem(bv, {"main.main": MAIN_MAIN}) == ""
    assert adapter._go_problem(bv, {"main.main": MAIN_MAIN + 4}).endswith(f"inside the function at {MAIN_MAIN:#x}")


@pytest.mark.parametrize("budget", [0, 0x10])
def test_scan_budget(monkeypatch, budget):
    monkeypatch.setattr(adapter, "MAX_GO_SCAN", budget)
    bv = cgo_view(header_text=0, moduledata=True, gopclntab_section=False)
    assert adapter.go_symbols(bv, ELF) == {}


def test_a_header_with_4_byte_pointers_above_4_gib_is_skipped():
    """A 64-bit PE whose data holds a 4-byte-pointer pclntab header (at 0x140004010) before the real table."""
    decoy = build_pclntab([("runtime.main", 0x1000)], ptrsize=4, text_start=0x1000)
    table = build_pclntab([("runtime.main", 0x140001A00), ("main.main", 0x140002F00)], header_text=0,
                          text_start=0x140001000)
    data = bytearray(0x8000)
    data[0x4010:0x4010 + len(decoy)] = decoy
    data[0x4200:0x4200 + len(table)] = table
    bv = bn.BinaryView(bytes(data), start=0x140000000, view_type="PE",
                       segments=[Segment(0x140000000, 0x140001000, views.DATA),
                                 Segment(0x140001000, 0x140004000, views.CODE),
                                 Segment(0x140004000, 0x140008000, views.DATA)])
    bv.add_fake_section(Section(".text", 0x140001000, 0x3000))
    bv.add_fake_section(Section(".symtab", 0x140007000, 4))  # the Go linker's mark in PE files
    assert gopclntab.find_tables(adapter._source(bv, 0x140004000, 0x4000)) == (0x10, 0x200)
    # the decoy's moduledata search is a ParseError (its address does not fit 4 bytes), not an OverflowError
    found = adapter.go_symbols(bv, adapter.BinaryInfo(format="pe"))
    assert found == {"runtime.main": 0x140001A00, "main.main": 0x140002F00}


def test_a_cancel_during_the_go_phase_stops_it(monkeypatch):
    state = {"cancel": False}
    real = adapter._go_bases

    def bases_then_cancel(*args, **kwargs):
        state["cancel"] = True  # the user cancels while the moduledata is searched
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, "_go_bases", bases_then_cancel)
    notes = []
    assert adapter.go_symbols(cgo_view(header_text=0, moduledata=True), ELF, notes,
                              cancelled=lambda: state["cancel"]) == {}
    assert notes == []
    state["cancel"] = False
    bv = cgo_view(header_text=0, moduledata=True)
    bv.add_fake_function(0x401010, name="_start", instructions=[])
    bv._entry = 0x401010
    analysis = adapter.analyze_view(bv, cancelled=lambda: state["cancel"])
    assert analysis.report.entries == () and not any("pclntab" in n for n in analysis.notes)
    monkeypatch.setattr(adapter, "_go_bases", real)  # without the cancel the same view gives main.main
    state["cancel"] = False
    found = adapter.go_symbols(cgo_view(header_text=0, moduledata=True), ELF, cancelled=lambda: state["cancel"])
    assert found["main.main"] == MAIN_MAIN
    assert adapter.go_symbols(cgo_view(), ELF, cancelled=lambda: True) == {}  # checked before each table


def test_a_search_cancelled_in_the_go_phase_commits_nothing(monkeypatch):
    bv = cgo_view(header_text=0, moduledata=True)
    bv.add_fake_function(0x401010, name="_start", instructions=[])
    bv._entry = 0x401010
    task = plugin.FindTask(bv, options=plugin.Options())
    real = adapter._go_bases

    def bases_then_cancel(*args, **kwargs):
        task.cancel()
        return real(*args, **kwargs)

    monkeypatch.setattr(adapter, "_go_bases", bases_then_cancel)
    task.start()
    assert task.finished and not task.completed and task.record is None
    assert bv.mutations == [] and adapter.load_record(bv) is None and bn.REPORTS == []
    assert any("The search was cancelled" in e[1] for e in bn.LOG if e[0] == "warn")


def test_a_partly_unreadable_data_segment_is_still_scanned_and_noted(monkeypatch):
    """The pclntab before an unreadable part of a segment is found; the gap is logged at warn and noted."""
    monkeypatch.setattr(gopclntab, "SCAN_CHUNK", 0x10000)
    bv = cgo_view(gopclntab_section=False)
    bv.segments[-1] = Segment(BASE + 0x100000, BASE + 0x1A0000, views.DATA)  # bytes end at BASE + 0x180000
    bv.segments.insert(0, Segment(0x100000, 0x101000, views.DATA))  # no bytes at all (.bss): not noted
    bn.LOG.clear()
    notes = []
    found = adapter.go_symbols(bv, ELF, notes)
    assert found == {"runtime.main": RUNTIME_MAIN, "main.main": MAIN_MAIN}
    gap = [n for n in notes if "could not read" in n]
    assert gap == [f"Go: the pclntab scan could not read 3 of 10 chunk(s) of 65536 bytes at {BASE + 0x100000:#x} "
                   f"(first at {BASE + 0x170000:#x}); tables there were not searched"]
    assert any(level == "warn" and text == gap[0] for level, text, *_rest in bn.LOG)
