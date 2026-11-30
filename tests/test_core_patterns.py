"""Recognizer tables: integrity, the (call_target_name, arg_index_for_main) chains, validation."""

import pytest

from entry_finder.core.crt_patterns import (CRT_HELPERS, DEFAULT_PATTERNS, PATTERNS_BY_ID, PICK_LAST, ROOT_FOUND,
                                            ROOT_NAMED, SELF_NAMES, Hop, Pattern, coerce_patterns, is_crt_helper,
                                            is_runtime_stub, pattern_from_pairs)
from entry_finder.core.errors import ModelError, ParseError
from entry_finder.core.models import KINDS, BinaryInfo


def test_table_integrity():
    ids = [p.id for p in DEFAULT_PATTERNS]
    assert len(ids) == len(set(ids)) and set(PATTERNS_BY_ID) == set(ids)
    assert {p.kind for p in DEFAULT_PATTERNS} == set(KINDS)  # every kind has a recognizer
    for pattern in DEFAULT_PATTERNS:
        assert pattern.description and pattern.crt
        assert 0 < pattern.base <= pattern.named <= 1
    with pytest.raises(TypeError):
        PATTERNS_BY_ID["new"] = DEFAULT_PATTERNS[0]


@pytest.mark.parametrize("pattern_id, pairs", [
    ("glibc", (("__libc_start_main", 0),)),
    ("uclibc", (("__uClibc_main", 0),)),
    ("bionic", (("__libc_init", 2),)),
    ("freebsd", (("__libc_start1", 4),)),
    ("msvc-main", (("__scrt_common_main", None), ("__scrt_common_main_seh", None), ("invoke_main", None),
                   ("main", None))),
    ("msvc-wmain", (("__scrt_common_main", None), ("__scrt_common_main_seh", None), ("invoke_main", None),
                    ("wmain", None))),
    ("msvc-winmain", (("__scrt_common_main", None), ("__scrt_common_main_seh", None), ("invoke_main", None),
                      ("WinMain", None))),
    ("msvc-wwinmain", (("__scrt_common_main", None), ("__scrt_common_main_seh", None), ("invoke_main", None),
                       ("wWinMain", None))),
    ("mingw-main", (("__tmainCRTStartup", None), ("main", None))),
    ("rust", (("std::rt::lang_start", 0),)),
    ("go", (("main.main", None),)),
    ("dllmain", (("dllmain_dispatch", None), ("DllMain", None))),
    ("wdk-gs", (("DriverEntry", None),)),
    ("wdk-kmdf", (("FxDriverEntryWorker", None), ("DriverEntry", None))),
    ("elf-start", (("*", 0),)),
])
def test_chains_match_the_runtime_sources(pattern_id, pairs):
    assert PATTERNS_BY_ID[pattern_id].pairs == pairs


def test_roots_and_restrictions():
    go = PATTERNS_BY_ID["go"]
    assert go.root == ROOT_NAMED and go.root_names[0] == "runtime.main"
    rust = PATTERNS_BY_ID["rust"]
    assert rust.root == ROOT_FOUND and rust.root_kinds == ("MAIN",) and rust.root_names == ("main",)
    assert PATTERNS_BY_ID["glibc"].formats == ("elf",)
    assert PATTERNS_BY_ID["dllmain"].image_types == ("dll",)
    assert PATTERNS_BY_ID["mingw-winmain"].subsystems == ("gui",)
    assert PATTERNS_BY_ID["elf-start"].fallback and PATTERNS_BY_ID["elf-start"].hops[0].structural
    assert not PATTERNS_BY_ID["glibc"].hops[0].structural
    assert PATTERNS_BY_ID["msvc-main"].hops[0].optional and not PATTERNS_BY_ID["msvc-main"].hops[-1].optional


@pytest.mark.parametrize("pattern_id, info, applies", [
    ("glibc", None, True),
    ("glibc", BinaryInfo(format="elf"), True),
    ("glibc", BinaryInfo(format="pe"), False),
    ("glibc", BinaryInfo(), True),  # unknown format never excludes
    ("dllmain", BinaryInfo(format="pe", image_type="dll"), True),
    ("dllmain", BinaryInfo(format="pe", image_type="exe"), False),
    ("dllmain", BinaryInfo(format="pe"), True),
    ("mingw-winmain", None, False),  # needs a known subsystem
    ("mingw-winmain", BinaryInfo(format="pe", image_type="exe", subsystem="gui"), True),
    ("mingw-winmain", BinaryInfo(format="pe", image_type="exe", subsystem="console"), False),
    ("go", BinaryInfo(format="macho", image_type="shared"), True),
])
def test_applies_to(pattern_id, info, applies):
    assert PATTERNS_BY_ID[pattern_id].applies_to(info) is applies


@pytest.mark.parametrize("kwargs", [
    {"names": ["a"]}, {"names": ("",)}, {"names": ("a\x00",)}, {"names": ("x" * 257,)}, {"names": ("a",) * 65},
    {"arg": -1}, {"arg": 64}, {"arg": True}, {"depth": 0}, {"depth": 9}, {"exclude_depth": 5}, {"optional": 1},
    {"pick": "middle"}, {"passthrough": (1, 0)}, {"passthrough": (0, 0)}, {"passthrough": [0]},
    {"passthrough": (64,)}, {"passthrough": tuple(range(9))}, {"max_args": 65}, {"max_args": -1},
    {"code_arg": True}, {"optional": True, "names": ()}, {"optional": True, "names": ("a",), "after": ("b",)},
    {"optional": True, "names": ("a",), "arg": 0}, {"after": "exit"}, {"unnamed": "yes"},
])
def test_hop_validation(kwargs):
    with pytest.raises(ModelError):
        Hop(**kwargs)


def test_hop_structural_and_pair():
    assert Hop(("main",)).pair == ("main", None) and not Hop(("main",)).structural
    assert Hop((), arg=1).pair == ("*", 1) and Hop((), arg=1).structural
    for flag in ({"after": ("a",)}, {"before": ("b",)}, {"require": ("c",)}, {"passthrough": (0,)},
                 {"unnamed": True}, {"arg": 0, "code_arg": True}):
        assert Hop(("main",), **flag).structural


@pytest.mark.parametrize("kwargs", [
    {"id": "Bad Id"}, {"id": ""}, {"id": "x" * 65}, {"kind": "MAINX"}, {"hops": ()}, {"hops": [Hop(("a",))]},
    {"hops": ("a",)}, {"hops": (Hop(("a",)),) * 9}, {"hops": (Hop(("a",), optional=True),)}, {"crt": "c" * 65},
    {"crt": None}, {"base": 1.5}, {"base": True}, {"named": float("nan")}, {"root": "anywhere"},
    {"root": ROOT_NAMED}, {"root": ROOT_FOUND}, {"root_kinds": ("NOPE",)}, {"formats": ("coff",)},
    {"formats": ("unknown",)}, {"image_types": ("app",)}, {"fallback": "no"}, {"description": "d" * 513},
    {"entry_names": ["a"]}, {"subsystems": ("",)},
])
def test_pattern_validation(kwargs):
    fields = {"id": "custom", "kind": "MAIN", "hops": (Hop(("main",)),)}
    fields.update(kwargs)
    with pytest.raises(ModelError):
        Pattern(**fields)


def test_pattern_from_pairs():
    pattern = pattern_from_pairs([("__libc_start_main", 0)])
    assert pattern.pairs == (("__libc_start_main", 0),) and pattern.kind == "MAIN" and pattern.id == "custom"
    pattern = pattern_from_pairs((("a", None), (("b", "b2"), None), ("c", 3)), kind="WINMAIN", pattern_id="mine",
                                 crt="mine", base=0.5, depth=2)
    assert pattern.hops[1].names == ("b", "b2") and pattern.hops[2].arg == 3 and pattern.hops[0].depth == 2
    assert pattern.kind == "WINMAIN" and pattern.base == 0.5


@pytest.mark.parametrize("pairs", [None, "x", 5, [], [("a",)], [("a", 0, 1)], [(5, 0)], [((), 0)], [("a", -1)],
                                   [("a", "0")], [("", 0)], [["a", True]], [("a", 0)] * 9])
def test_pattern_from_pairs_rejects(pairs):
    with pytest.raises(ParseError):
        pattern_from_pairs(pairs)


def test_pattern_from_pairs_rejects_bad_options():
    with pytest.raises(ParseError):
        pattern_from_pairs([("a", 0)], kind="NOPE")
    with pytest.raises(ParseError):
        pattern_from_pairs([("a", 0)], depth=0)


def test_coerce_patterns():
    glibc = PATTERNS_BY_ID["glibc"]
    assert coerce_patterns(glibc) == (glibc,)
    assert coerce_patterns([glibc]) == (glibc,)
    mixed = coerce_patterns([glibc, [("x", 0)], (("y", None),)])
    assert [p.id for p in mixed] == ["glibc", "custom-1", "custom-2"]
    with pytest.raises(ParseError, match="unique"):
        coerce_patterns([glibc, glibc])
    with pytest.raises(ParseError):
        coerce_patterns("glibc")
    with pytest.raises(ParseError):
        coerce_patterns([42])
    with pytest.raises(ParseError, match="more than"):
        coerce_patterns([glibc] * 257)


@pytest.mark.parametrize("name, expected", [
    ("__scrt_common_main_seh", True), ("___scrt_common_main_seh", True), ("invoke_main", True),
    ("__libc_start_main@plt", True), ("_start", True), ("start", True), ("__main", True),
    ("runtime.main", True), ("runtime_main", True), ("_rt0_amd64_linux", True), ("std::rt::lang_start<()>", True),
    ("_ZN3std2rt10lang_start17h0123456789abcdefE", True), ("GsDriverEntry", True), ("FxDriverEntryWorker", True),
    ("dllmain_dispatch", True), ("_CRT_INIT", True), ("__imp_exit", True), ("__security_init_cookie", True),
    ("main", False), ("_main", False), ("wmain", False), ("WinMain", False), ("DllMain", False),
    ("DriverEntry", False), ("main.main", False), ("hello::main", False), ("sub_401000", False), ("", False),
    (None, False), ("_", False),
])
def test_is_crt_helper(name, expected):
    assert is_crt_helper(name) is expected


def test_user_entry_names_are_never_helpers():
    for name, _kind in SELF_NAMES:
        assert not is_crt_helper(name)
        assert name not in CRT_HELPERS


def test_is_runtime_stub():
    assert is_runtime_stub("_rt0_amd64_darwin") and is_runtime_stub("_rt0_amd64_linux")
    assert is_runtime_stub("rt0_go") and not is_runtime_stub("runtime.rt0_go")
    assert not is_runtime_stub("main") and not is_runtime_stub(None) and not is_runtime_stub("")


def test_pick_constants():
    assert PICK_LAST == "last" and Hop(("a",), pick=PICK_LAST).pick == "last"
