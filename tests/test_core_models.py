"""Models validate on construction; call descriptors parse strictly and round-trip."""

import math

import pytest

from entry_finder.core.errors import ModelError, ParseError
from entry_finder.core.models import (DEFAULT_LIMITS, KINDS, MAX_ADDRESS, SLOT_ORDER, BinaryInfo, Call, EntryPoint,
                                      Limits, Ref, calls_to_tuples, kind_slot, param, parse_calls, to_ref)


def entry(**changes):
    fields = dict(addr=0x401000, kind="MAIN", name="main", prototype="int main(void)", confidence=0.9)
    fields.update(changes)
    return EntryPoint(**fields)


# --------------------------------------------------------------------------- Ref


def test_ref_defaults_and_helpers():
    ref = Ref()
    assert not ref.known and ref.names == () and ref.label() == "an unknown target"
    assert Ref(name="exit").label() == "exit"
    assert Ref(addr=0x10).label() == "0x10"
    assert Ref(name="main", addr=0x10).label() == "main (0x10)"
    assert param(2).label() == "parameter 2" and param(2).param == 2
    assert Ref(name="a", aliases=("b", "c")).names == ("a", "b", "c")
    assert Ref(aliases=("raw",)).names == ("raw",)
    assert Ref(addr=0).known and Ref(name="x").known


@pytest.mark.parametrize("kwargs", [
    {"name": 1}, {"name": "a\x00b"}, {"name": "x" * 4097}, {"addr": -1}, {"addr": MAX_ADDRESS + 1},
    {"addr": True}, {"addr": 1.5}, {"param": -1}, {"param": 256}, {"param": True}, {"imported": 1},
    {"code": None}, {"aliases": ["a"]}, {"aliases": ("a",) * 9}, {"aliases": (1,)},
])
def test_ref_rejects_invalid_fields(kwargs):
    with pytest.raises(ModelError):
        Ref(**kwargs)


def test_ref_accepts_limits():
    assert Ref(addr=MAX_ADDRESS).addr == MAX_ADDRESS
    assert Ref(param=255).param == 255
    assert Ref(name="x" * 4096).name


# --------------------------------------------------------------------------- Call


def test_call_validation():
    call = Call(Ref(name="f"), (Ref(addr=1), param(0)), site=0x10, tail=True, calls=())
    assert call.tail and call.calls == () and call.args[1].param == 0
    with pytest.raises(ModelError):
        Call("f")
    with pytest.raises(ModelError):
        Call(Ref(), [Ref()])
    with pytest.raises(ModelError):
        Call(Ref(), (Ref(),) * 65)
    with pytest.raises(ModelError):
        Call(Ref(), ("x",))
    with pytest.raises(ModelError):
        Call(Ref(), site=-5)
    with pytest.raises(ModelError):
        Call(Ref(), tail="yes")
    with pytest.raises(ModelError):
        Call(Ref(), calls=[Call(Ref())])
    with pytest.raises(ModelError):
        Call(Ref(), calls=("x",))


# --------------------------------------------------------------------------- EntryPoint


def test_entry_point_fields_and_slot():
    e = entry(confidence=1, alternatives=(0x10, 0x20), evidence=("a", "b"), parent=0x500, crt="glibc",
              pattern="glibc", current_name="sub_401000")
    assert isinstance(e.confidence, float) and e.confidence == 1.0
    assert e.slot == "main" and entry(kind="WINMAIN").slot == "winmain"
    assert entry(kind="RUST_MAIN").slot == "rust" and entry(kind="GO_MAIN").slot == "go"
    assert entry(kind="DLLMAIN").slot == "dllmain" and entry(kind="DRIVERENTRY").slot == "driverentry"


@pytest.mark.parametrize("changes", [
    {"addr": -1}, {"addr": "0x10"}, {"kind": "main"}, {"kind": None}, {"name": ""}, {"name": "x" * 257},
    {"prototype": 5}, {"confidence": True}, {"confidence": math.nan}, {"confidence": math.inf},
    {"confidence": -0.01}, {"confidence": 1.01}, {"confidence": "0.5"}, {"crt": "x" * 65},
    {"evidence": ["a"]}, {"evidence": ("a",) * 33}, {"evidence": ("x" * 513,)}, {"alternatives": [1]},
    {"alternatives": (2, 1)}, {"alternatives": (1, 1)}, {"alternatives": (0x401000,)},
    {"alternatives": tuple(range(17))}, {"alternatives": (-1,)}, {"current_name": None}, {"pattern": "p" * 65},
    {"parent": -3},
])
def test_entry_point_rejects_invalid_fields(changes):
    with pytest.raises(ModelError):
        entry(**changes)


def test_kind_slot():
    assert [kind_slot(k) for k in KINDS] == ["main", "main", "winmain", "winmain", "dllmain", "driverentry", "go",
                                             "rust", "d", "nim", "efi", "delphi"]
    assert set(SLOT_ORDER) == {kind_slot(k) for k in KINDS}
    for bad in ("MAINX", None, ["MAIN"]):
        with pytest.raises(ModelError):
            kind_slot(bad)


# --------------------------------------------------------------------------- BinaryInfo


def test_binary_info_validation_and_shift():
    info = BinaryInfo(format="pe", bits=64, machine="x86_64", endian="little", image_type="dll", subsystem="gui",
                      image_base=0x180000000, entry=0x180001000, libraries=("kernel32.dll",), notes=("n",))
    moved = info.shifted(0x1000)
    assert (moved.image_base, moved.entry, moved.main) == (0x180001000, 0x180002000, None)
    assert info.shifted(0) is info
    wrapped = BinaryInfo(image_base=0x10, main=0x20).shifted(-0x30)
    assert wrapped.image_base == MAX_ADDRESS - 0x1F and wrapped.main == MAX_ADDRESS - 0xF
    with pytest.raises(ModelError):
        info.shifted(1.0)
    for bad in ({"format": "coff"}, {"bits": 16}, {"bits": True}, {"machine": "m" * 33}, {"endian": "middle"},
                {"image_type": "app"}, {"subsystem": 3}, {"image_base": -1}, {"entry": "x"}, {"main": -1},
                {"interpreter": "i" * 4097}, {"libraries": ["a"]}, {"libraries": ("a",) * 257},
                {"notes": ("n",) * 33}):
        with pytest.raises(ModelError):
            BinaryInfo(**bad)


# --------------------------------------------------------------------------- Limits


def test_limits_validation():
    assert DEFAULT_LIMITS.max_calls == 4096
    Limits(max_calls=1, max_args=64, max_nesting=64)  # recursion depth stays within the parser cap of 64
    for bad in ({"max_calls": 0}, {"max_args": 65}, {"max_nesting": 65}, {"max_nesting": 128},
                {"max_nesting": 129}, {"max_functions": True},
                {"max_branches": 1.5}, {"max_name": 4097}, {"max_candidates": 0}, {"max_total_calls": -1}):
        with pytest.raises(ModelError):
            Limits(**bad)


# --------------------------------------------------------------------------- descriptors


def test_to_ref_forms():
    assert to_ref(None) == Ref()
    assert to_ref("exit") == Ref(name="exit")
    assert to_ref(0x10) == Ref(addr=0x10)
    assert to_ref(("main", 0x10)) == Ref(name="main", addr=0x10)
    assert to_ref(["main", 0x10]) == Ref(name="main", addr=0x10)
    ref = Ref(name="x", param=1)
    assert to_ref(ref) is ref


@pytest.mark.parametrize("value", [True, 1.5, b"main", ("main",), ("main", "0x10"), (0x10, "main"), {"a": 1}, -1,
                                   MAX_ADDRESS + 1, "a\x00", ("a", True)])
def test_to_ref_rejects(value):
    with pytest.raises(ParseError):
        to_ref(value)


def test_to_ref_name_limit():
    with pytest.raises(ParseError, match="longer than 4"):
        to_ref("abcde", max_name=4)
    with pytest.raises(ParseError):
        to_ref(Ref(name="ok", aliases=("toolong",)), max_name=4)


def test_parse_calls_forms():
    nested = [("inner", [1])]
    calls = parse_calls([("f", [1, "g", None, ("h", 2), param(0)]), ("x", None), (0x30, [], nested),
                         (("y", 0x40), (), None), Call(Ref(name="z"))])
    assert calls[0] == Call(Ref(name="f"), (Ref(addr=1), Ref(name="g"), Ref(), Ref(name="h", addr=2), param(0)))
    assert calls[1].args == () and calls[1].calls is None
    assert calls[2].target == Ref(addr=0x30) and calls[2].calls == (Call(Ref(name="inner"), (Ref(addr=1),)),)
    assert calls[3].target == Ref(name="y", addr=0x40) and calls[3].calls is None
    assert calls[4] == Call(Ref(name="z"))
    assert parse_calls(()) == () and parse_calls([]) == ()


@pytest.mark.parametrize("value", [None, "calls", b"x", {"f": []}, 5, [("f",)], [("f", [], [], 1)], ["f"],
                                   [("f", "args")], [("f", [True])], [("f", [], "nested")], [(1.5, [])],
                                   [None]])
def test_parse_calls_rejects_malformed(value):
    with pytest.raises(ParseError):
        parse_calls(value)


def test_parse_calls_caps():
    limits = Limits(max_calls=2, max_args=2, max_nesting=2, max_total_calls=5, max_name=8)
    with pytest.raises(ParseError, match="more than 2 calls"):
        parse_calls([("a", [])] * 3, limits=limits)
    with pytest.raises(ParseError, match="more than 2 arguments"):
        parse_calls([("a", [1, 2, 3])], limits=limits)
    with pytest.raises(ParseError, match="more than 2 arguments"):
        parse_calls([Call(Ref(name="a"), (Ref(),) * 3)], limits=limits)
    with pytest.raises(ParseError, match="nested more than 2"):
        parse_calls([("a", [], [("b", [], [("c", [], [("d", [])])])])], limits=limits)
    with pytest.raises(ParseError, match="more than 5 calls"):
        parse_calls([("a", [], [("b", []), ("c", [])]), ("d", [], [("e", []), ("f", [])])], limits=limits)
    with pytest.raises(ParseError, match="longer than 8"):
        parse_calls([("abcdefghi", [])], limits=limits)
    with pytest.raises(ParseError, match="longer than 8"):
        parse_calls([Call(Ref(name="abcdefghi"))], limits=limits)
    deep = Call(Ref(name="a"), calls=(Call(Ref(name="b"), calls=(Call(Ref(name="c"), calls=(Call(Ref()),)),)),))
    with pytest.raises(ParseError, match="nested"):
        parse_calls([deep], limits=limits)
    with pytest.raises(ParseError, match="Limits"):
        parse_calls([], limits={"max_calls": 1})


def test_deep_nesting_is_a_parse_error_not_a_recursion_error():
    value = [("leaf", [])]
    for _ in range(5000):
        value = [("f", [], value)]
    with pytest.raises(ParseError, match="nested"):
        parse_calls(value)


def test_calls_round_trip():
    calls = parse_calls([
        ("__libc_start_main", [0x401136, None, ("x", 5), param(2)]),
        (Ref(name="exit", imported=True), [Ref(addr=0, code=True)]),
        (0x500, [], [("inner", [Ref(aliases=("raw",))]), (None, [None], [])]),
        Call(Ref(name="tail"), site=0x10, tail=True, calls=(Call(Ref(name="deep")),)),
    ])
    tuples = calls_to_tuples(calls)
    assert parse_calls(tuples) == calls
    assert tuples[0] == ("__libc_start_main", [0x401136, None, ("x", 5), param(2)])
    assert isinstance(tuples[3], Call)
    with pytest.raises(ParseError):
        calls_to_tuples([("not", "a call")])
    with pytest.raises(ParseError):
        calls_to_tuples(parse_calls([("a", [], [("b", [], [("c", [])])])]), limits=Limits(max_nesting=1))
