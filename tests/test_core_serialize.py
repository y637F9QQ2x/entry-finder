"""Results JSON: canonical writer, strict reader that raises only ParseError."""

import json

import pytest

from entry_finder.core.errors import ParseError
from entry_finder.core.models import EntryPoint
from entry_finder.core.serialize import (FORMAT_ID, MAX_DOCUMENT, MAX_ENTRIES, dumps_results, entry_from_dict,
                                         entry_to_dict, loads_results)

FULL = EntryPoint(addr=0x140001000, kind="WINMAIN", name="WinMain", prototype="int WinMain(void)", confidence=0.8,
                  crt="msvc", evidence=("start: entry function", "unicode é kept"), alternatives=(0x10, 0x20),
                  current_name="sub_140001000", pattern="msvc-winmain", parent=0x140000500)
MINIMAL = EntryPoint(addr=0, kind="MAIN", name="main", prototype="", confidence=0)


def document(*entries):
    return {"format": FORMAT_ID, "entries": [dict(e) for e in entries]}


def test_round_trip():
    text = dumps_results([FULL, MINIMAL])
    assert loads_results(text) == (FULL, MINIMAL)
    assert dumps_results(list(loads_results(text))) == text  # canonical
    assert loads_results(text.encode("utf-8")) == (FULL, MINIMAL)
    assert loads_results(bytearray(text.encode())) == (FULL, MINIMAL)
    assert loads_results(dumps_results(())) == ()
    assert text.isascii() and r"\u00e9" in text  # ensure_ascii escapes non-ASCII evidence


def test_writer_is_canonical_json():
    text = dumps_results([MINIMAL])
    data = json.loads(text)
    assert data == {"format": FORMAT_ID, "entries": [entry_to_dict(MINIMAL)]}
    assert "parent" not in data["entries"][0]
    assert list(data) == sorted(data)


def test_optional_fields_default():
    data = {"addr": 5, "kind": "MAIN", "name": "main", "prototype": "p", "confidence": 1}
    assert entry_from_dict(data) == EntryPoint(addr=5, kind="MAIN", name="main", prototype="p", confidence=1.0)


def test_writer_rejects_bad_input():
    for bad in ("text", None, {"a": 1}, [object()], [MINIMAL] * (MAX_ENTRIES + 1)):
        with pytest.raises(ParseError):
            dumps_results(bad)


BASE = entry_to_dict(MINIMAL)


@pytest.mark.parametrize("text", [
    "", "{", "[]", "null", "42", '"x"', "{}", '{"format": "entry-finder/1"}',
    '{"format": "entry-finder/2", "entries": []}', '{"format": "entry-finder/1", "entries": {}}',
    '{"format": "entry-finder/1", "entries": [], "extra": 1}',
    '{"format": "entry-finder/1", "format": "entry-finder/1", "entries": []}',
    '{"format": "entry-finder/1", "entries": [NaN]}', '{"format": "entry-finder/1", "entries": [Infinity]}',
    '{"format": "entry-finder/1", "entries": [-Infinity]}',
    '{"format": "entry-finder/1", "entries": [' + "1" * 30 + "]}",
    "[" * 100000 + "]" * 100000,
    '{"format": "entry-finder/1", "entries": [1]}',
    '{"format": "entry-finder/1", "entries": [[]]}',
])
def test_malformed_documents(text):
    with pytest.raises(ParseError):
        loads_results(text)


@pytest.mark.parametrize("changes", [
    {"addr": True}, {"addr": "5"}, {"addr": -1}, {"addr": 1.0}, {"kind": "main"}, {"kind": 1}, {"name": ""},
    {"name": None}, {"prototype": []}, {"confidence": True}, {"confidence": "1"}, {"confidence": 2},
    {"confidence": 1e999}, {"crt": 1}, {"evidence": "a"}, {"evidence": [1]}, {"alternatives": [True]},
    {"alternatives": [2, 1]}, {"alternatives": "x"}, {"current_name": 3}, {"pattern": None}, {"parent": "1"},
    {"parent": True}, {"unknown": 1},
])
def test_invalid_entries(changes):
    data = dict(BASE)
    data.update(changes)
    with pytest.raises(ParseError):
        loads_results(json.dumps(document(data)))


@pytest.mark.parametrize("missing", ["addr", "kind", "name", "prototype", "confidence"])
def test_missing_required_fields(missing):
    data = dict(BASE)
    del data[missing]
    with pytest.raises(ParseError, match="lacks"):
        loads_results(json.dumps(document(data)))


def test_size_and_count_limits():
    with pytest.raises(ParseError, match="larger"):
        loads_results(" " * (MAX_DOCUMENT + 1))
    with pytest.raises(ParseError, match="larger"):
        loads_results(b" " * (MAX_DOCUMENT + 1))
    many = json.dumps(document(*([BASE] * (MAX_ENTRIES + 1))))
    with pytest.raises(ParseError, match="more than"):
        loads_results(many)


def test_non_text_input():
    with pytest.raises(ParseError, match="not UTF-8"):
        loads_results(b"\xff\xfe")
    for bad in (None, 5, ["x"]):
        with pytest.raises(ParseError):
            loads_results(bad)
    with pytest.raises(ParseError):
        entry_to_dict("not an entry")
    with pytest.raises(ParseError):
        entry_from_dict([])
