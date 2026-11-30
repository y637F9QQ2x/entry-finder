"""Search records (entry-finder/2), the new model fields and prototype spellings."""

import json

import pytest

from entry_finder.core.errors import ModelError, ParseError
from entry_finder.core.models import BinaryInfo, Call, EntryPoint, Ref, calls_to_tuples, parse_calls
from entry_finder.core.prototypes import candidates_for, prototype_candidates
from entry_finder.core.serialize import (FORMAT_ID_V2, SearchRecord, dumps_record, dumps_results, loads_record,
                                         loads_results)

HIGH = EntryPoint(addr=0x401136, kind="MAIN", name="main", prototype="int main(void)", confidence=0.9, crt="glibc",
                  pattern="glibc")
LOW = EntryPoint(addr=0x402000, kind="MAIN", name="main", prototype="", confidence=0.45, pattern="elf-start")


def record(**changes):
    fields = dict(entries=(HIGH, LOW), mode="annotate", threshold=0.5, root="_start (0x401040), the entry function",
                  binary="ELF 64-bit x86_64 exe", notes=("a note",), changes=("renamed sub_401136 to main",),
                  view="hello")
    fields.update(changes)
    return SearchRecord(**fields)


def test_record_round_trip_and_split():
    text = dumps_record(record())
    again = loads_record(text)
    assert again == record() and dumps_record(again) == text
    assert again.accepted == (HIGH,) and again.below == (LOW,)
    assert json.loads(text)["format"] == FORMAT_ID_V2 and text.isascii()
    unknown = record(threshold=None)
    assert unknown.accepted == (HIGH, LOW) and unknown.below == ()
    assert loads_record(dumps_record(unknown)).threshold is None
    assert record(notes=["list"], changes=("x",)).notes == ("list",)


def test_version_1_documents_are_read_as_records():
    old = loads_record(dumps_results([HIGH]))
    assert old.entries == (HIGH,) and old.mode == "" and old.threshold is None and old.accepted == (HIGH,)
    with pytest.raises(ParseError):
        loads_results(dumps_record(record()))  # the version 1 reader stays strict


@pytest.mark.parametrize("changes", [
    {"entries": [HIGH]}, {"entries": ("x",)}, {"entries": (HIGH,) * 65}, {"mode": "write"}, {"threshold": 2},
    {"threshold": "0.5"}, {"threshold": float("nan")}, {"threshold": True}, {"root": 5}, {"binary": "x" * 1025},
    {"view": "a\x00b"}, {"notes": ("n",) * 65}, {"notes": (5,)}, {"changes": "text"},
])
def test_record_validation(changes):
    with pytest.raises(ParseError):
        record(**changes)


@pytest.mark.parametrize("document", [
    {"format": FORMAT_ID_V2, "entries": []},
    {"format": FORMAT_ID_V2, "entries": [], "run": {}, "extra": 1},
    {"format": FORMAT_ID_V2, "entries": [], "run": []},
    {"format": FORMAT_ID_V2, "entries": [], "run": {"unknown": 1}},
    {"format": FORMAT_ID_V2, "entries": [], "run": {"threshold": "high"}},
    {"format": FORMAT_ID_V2, "entries": [], "run": {"mode": 3}},
    {"format": FORMAT_ID_V2, "entries": [], "run": {"notes": "n"}},
    {"format": FORMAT_ID_V2, "entries": [], "run": {"changes": [1]}},
    {"format": FORMAT_ID_V2, "entries": [], "run": {"root": None}},
    {"format": "entry-finder/1", "entries": [], "run": {}},
    {"format": "entry-finder/3", "entries": []},
    {"entries": []},
])
def test_malformed_records(document):
    with pytest.raises(ParseError):
        loads_record(json.dumps(document))


def test_record_reader_inherits_the_strict_json_rules():
    for bad in ("{", "[]", '{"format": "entry-finder/2", "format": "x"}', b"\xff"):
        with pytest.raises(ParseError):
            loads_record(bad)
    with pytest.raises(ParseError):
        dumps_record("not a record")
    minimal = loads_record(json.dumps({"format": FORMAT_ID_V2, "entries": [], "run": {}}))
    assert minimal == SearchRecord()


# --------------------------------------------------------------------------- models


def test_new_ref_fields():
    ref = Ref(name="main", addr=0x401000, via=0x400800)
    assert ref.label() == "main (0x401000, through the thunk at 0x400800)"
    assert Ref(addr=0x401000, via=0x400800).label() == "0x401000 (through the thunk at 0x400800)"
    assert Ref(result_of=0x10).label() == "an unknown target" and not Ref(result_of=0x10).known
    stinfo = Ref(addr=0x1000, fields=(Ref(addr=1), Ref(addr=2, code=True)))
    assert stinfo.fields[1].code
    assert Ref(name="exit", addr=0x10, imported=True, stub=True).stub


@pytest.mark.parametrize("kwargs", [
    {"stub": 1}, {"via": -1}, {"stack": "yes"}, {"result_of": True}, {"fields": [Ref()]}, {"fields": ("x",)},
    {"fields": (Ref(fields=(Ref(),)),)}, {"fields": (Ref(),) * 9},
])
def test_new_ref_fields_are_validated(kwargs):
    with pytest.raises(ModelError):
        Ref(**kwargs)


def test_new_call_fields_and_round_trip():
    call = Call(Ref(name="exit"), (Ref(result_of=0x20),), noreturn=True)
    assert call.noreturn and not call.returned
    with pytest.raises(ModelError):
        Call(Ref(), noreturn=1)
    with pytest.raises(ModelError):
        Call(Ref(), returned="no")
    calls = parse_calls([call, Call(Ref(name="f"), returned=True), Call(Ref(name="g"), (Ref(stack=True),))])
    tuples = calls_to_tuples(calls)
    assert isinstance(tuples[0], Call) and isinstance(tuples[1], Call) and parse_calls(tuples) == calls
    assert isinstance(tuples[2], tuple) and isinstance(tuples[2][1][0], Ref)


def test_binary_info_clr_fields():
    info = BinaryInfo(format="pe", clr=True, clr_entry=0x06000001)
    assert info.clr and info.shifted(0x1000).clr_entry == 0x06000001
    for bad in ({"clr": 1}, {"clr_entry": -1}, {"clr_entry": 1 << 32}, {"clr_entry": True}):
        with pytest.raises(ModelError):
            BinaryInfo(**bad)


def test_prototype_spellings_for_any_text():
    assert candidates_for("") == () and candidates_for("   ") == () and candidates_for(None) == ()
    assert candidates_for("int main(int argc, char** argv)") == ("int main(int argc, char** argv)",)
    assert prototype_candidates("DRIVERENTRY", keep_calling_convention=True)[0].startswith("NTSTATUS __stdcall")
    efi = candidates_for("EFI_STATUS UefiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE* SystemTable)")
    assert efi[1] == "size_t UefiMain(void* ImageHandle, void* SystemTable)"
