"""The matcher on synthetic start-up chains of every supported runtime, scoring, ambiguity and limits."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import chains
from chains import UNKNOWN, Chain, code, fn, imp
from entry_finder.core.crt_patterns import DEFAULT_PATTERNS, PATTERNS_BY_ID, PICK_LAST, Hop, Pattern
from entry_finder.core.errors import ParseError
from entry_finder.core.matcher import (AGREEMENT_BONUS, AMBIGUOUS_PENALTY, CONFLICT_PENALTY, MatchReport, analyze,
                                       find_entry_points, match_crt)
from entry_finder.core.models import (KIND_DLLMAIN, KIND_DRIVERENTRY, KIND_GO_MAIN, KIND_MAIN, KIND_RUST_MAIN,
                                      KIND_WINMAIN, KIND_WMAIN, KIND_WWINMAIN, BinaryInfo, Call, EntryPoint, Limits,
                                      Ref, param)
from entry_finder.core.prototypes import PROTOTYPES

ROOT = Path(__file__).resolve().parent.parent


def run(chain: Chain, **kwargs):
    kwargs.setdefault("resolve", chain.resolve)
    kwargs.setdefault("info", chain.info)
    kwargs.setdefault("entry", chain.entry)
    return analyze(chain.calls, None, **kwargs)


def found(chain: Chain, **kwargs) -> EntryPoint:
    best = run(chain, **kwargs).best
    assert best is not None, "nothing found"
    return best


# --------------------------------------------------------------------------- the specification's API


def test_spec_signature_with_pair_patterns():
    calls = [("__libc_start_main", [0x401136, None, None, 0, 0, None, None])]
    result = match_crt(calls, [[("__libc_start_main", 0)]])
    assert isinstance(result, EntryPoint)
    assert (result.addr, result.kind, result.name) == (0x401136, KIND_MAIN, "main")
    assert result.prototype == PROTOTYPES[KIND_MAIN] and result.confidence == 0.8
    assert match_crt(calls, [PATTERNS_BY_ID["glibc"]]).confidence == 0.95


def test_spec_signature_with_default_patterns():
    calls = [("__libc_start_main", [0x401136, None, None, 0, 0, None, None])]
    assert match_crt(calls, None).addr == 0x401136
    assert match_crt(calls).addr == 0x401136


def test_unknown_runtime_returns_none():
    assert match_crt([("puts", ["hello"]), ("exit", [0])]) is None
    assert match_crt([]) is None
    assert match_crt(None) is None
    assert match_crt([("printf", [0x402000]), (0x401500, [1, 2]), (None, [])], resolve={}) is None
    assert find_entry_points([("foo", [])]) == ()
    report = analyze([("foo", [])])
    assert report.entries == () and report.best is None and report.notes == ()


# --------------------------------------------------------------------------- every runtime, named and stripped


ELF_CHAINS = [
    ("glibc", chains.glibc(), 0.98),
    ("glibc named main", chains.glibc(named_main=True), 0.98),
    ("glibc < 2.34 csu", chains.glibc(legacy_csu=True), 0.98),
    ("musl static", chains.musl_static(), 0.98),
    ("bionic", chains.bionic(), 0.93),
    ("uclibc", chains.uclibc(), 0.95),
    ("freebsd", chains.freebsd(), 0.93),
]


@pytest.mark.parametrize("label, chain, confidence", ELF_CHAINS, ids=[c[0] for c in ELF_CHAINS])
def test_elf_libc_start_routines(label, chain, confidence):
    best = found(chain)
    assert (best.addr, best.kind, best.confidence) == (chain.main, KIND_MAIN, confidence)
    assert "argument" in best.evidence[-1]


def test_glibc_takes_argument_zero_not_init_or_fini():
    best = found(chains.glibc(legacy_csu=True))
    assert best.addr == 0x401136 and best.alternatives == ()


@pytest.mark.parametrize("chain", [chains.static_stripped(), chains.musl_static(named=False)],
                         ids=["static glibc", "static musl"])
def test_stripped_static_binaries_use_the_low_confidence_fallback(chain):
    best = found(chain)
    assert (best.addr, best.kind, best.pattern, best.confidence) == (chain.main, KIND_MAIN, "elf-start", 0.45)
    assert run(chain, min_confidence=0.5).best is None


@pytest.mark.parametrize("kind", [KIND_MAIN, KIND_WMAIN, KIND_WINMAIN, KIND_WWINMAIN])
@pytest.mark.parametrize("inline_invoke", [True, False])
@pytest.mark.parametrize("common_main", [False, True])
def test_msvc_ucrt_executables(kind, inline_invoke, common_main):
    stripped = found(chains.msvc_exe(kind, inline_invoke=inline_invoke, common_main=common_main))
    named = found(chains.msvc_exe(kind, named=True, inline_invoke=inline_invoke, common_main=common_main))
    for best in (stripped, named):
        assert (best.addr, best.kind, best.crt) == (0x140001000, kind, "msvc")
    # stripped: two candidates after the anchors (main and __scrt_is_managed_app), or an open window
    assert stripped.confidence == (0.8 if inline_invoke else 0.75)
    assert named.confidence == 0.99 and named.current_name
    assert stripped.prototype == PROTOTYPES[kind]


def test_msvc_stripped_lists_the_other_candidate():
    best = found(chains.msvc_exe())
    assert best.alternatives == (0x1400017C0,)
    assert any("other candidates" in line for line in best.evidence)


@pytest.mark.parametrize("kind", [KIND_MAIN, KIND_WINMAIN])
def test_msvc_legacy_runtime(kind):
    stripped = found(chains.msvc_legacy(kind))
    named = found(chains.msvc_legacy(kind, named=True))
    assert (stripped.addr, stripped.kind, stripped.crt) == (0x401000, kind, "msvc (legacy)")
    assert stripped.confidence == (0.55 if kind == KIND_MAIN else 0.5)
    assert (named.addr, named.kind, named.confidence) == (0x401000, kind, 0.99)


@pytest.mark.parametrize("named", [False, True])
def test_mingw_console(named):
    best = found(chains.mingw_exe(named=named))
    assert (best.addr, best.kind, best.crt) == (0x140001450, KIND_MAIN, "mingw")
    assert best.confidence == (0.99 if named else 0.65)


@pytest.mark.parametrize("named", [False, True])
def test_mingw_unicode(named):
    best = found(chains.mingw_exe(named=named, wide=True))
    assert (best.addr, best.kind) == (0x140001450, KIND_WMAIN)


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("named", [False, True])
def test_mingw_gui_reports_main_and_winmain(named, wide):
    report = run(chains.mingw_exe(named=named, gui=True, wide=wide))
    kinds = {e.kind: e for e in report.entries}
    c_main, win = (KIND_WMAIN, KIND_WWINMAIN) if wide else (KIND_MAIN, KIND_WINMAIN)
    assert kinds[c_main].addr == 0x140001450 and kinds[win].addr == 0x140001550
    assert kinds[win].parent == 0x140001450
    assert report.best.kind == win  # the user's WinMain, not the runtime's own main


def test_mingw_gui_needs_the_subsystem():
    chain = chains.mingw_exe(gui=True)
    assert {e.kind for e in run(chain, info=None).entries} == {KIND_MAIN}


@pytest.mark.parametrize("builder", [chains.msvc_dll, chains.mingw_dll], ids=["msvc", "mingw"])
@pytest.mark.parametrize("named", [False, True])
def test_dllmain(builder, named):
    chain = builder(named=named)
    best = found(chain)
    assert (best.addr, best.kind) == (chain.main, KIND_DLLMAIN)
    assert best.confidence == (0.99 if named else 0.75)


def test_dllmain_when_crt_code_cannot_be_read():
    best = found(chains.msvc_dll(resolvable=False))
    # dllmain_crt_dispatch cannot be read, but the DLL_PROCESS_DETACH retry of dllmain_dispatch singles
    # out DllMain: the first function called again with argument 1 = 0 is the user's DllMain
    assert (best.addr, best.kind, best.confidence) == (0x180001000, KIND_DLLMAIN, 0.75)
    assert any("called again with argument 1 = 0" in line for line in best.evidence)


def test_dllmain_without_a_retry_call_is_uncertain_when_crt_code_cannot_be_read():
    crt = fn(0x180001600)
    user = fn(0x180001000)
    dispatch = [(crt, [param(0), param(1), param(2)]),
                (user, [param(0), param(1), param(2)], [(imp("DisableThreadLibraryCalls"), [param(0)])])]
    calls = [(fn(0x180001A00), [], []), (fn(0x180001500), [param(0), param(1), param(2)], dispatch)]
    best = analyze(calls, [PATTERNS_BY_ID["dllmain"]], resolve=lambda ref: None).best
    # dllmain_crt_dispatch could not be ruled out: the result is right but marked uncertain
    assert (best.addr, best.kind, best.confidence) == (0x180001000, KIND_DLLMAIN, 0.6)
    assert 0x180001600 in best.alternatives


@pytest.mark.parametrize("builder, pattern", [(chains.wdk_gs, "wdk-gs"), (chains.kmdf, "wdk-kmdf")],
                         ids=["gs", "kmdf"])
@pytest.mark.parametrize("named", [False, True])
def test_driver_entry(builder, pattern, named):
    chain = builder(named=named)
    report = run(chain)
    assert [(e.addr, e.kind) for e in report.entries] == [(chain.main, KIND_DRIVERENTRY)]
    assert report.best.pattern == pattern


def test_kmdf_worker_is_not_taken_for_driver_entry():
    # GsDriverEntry's shape matches FxDriverEntry too; the worker reaches WdfVersionBind and is excluded
    chain = chains.kmdf()
    gs_only = analyze(chain.calls, [PATTERNS_BY_ID["wdk-gs"]], entry=chain.entry)
    assert gs_only.entries == ()


def test_driver_entry_that_calls_imports_is_not_a_gs_stub():
    calls = [(imp("IoCreateDevice"), [param(0)]), (fn(0x140006000), [param(0), param(1)])]
    assert analyze(calls, [PATTERNS_BY_ID["wdk-gs"]]).entries == ()


@pytest.mark.parametrize("release", [False, True])
@pytest.mark.parametrize("mangled", [False, True])
def test_rust_main_behind_the_c_main(release, mangled):
    report = run(chains.rust_linux(release=release, mangled=mangled))
    by_kind = {e.kind: e for e in report.entries}
    assert by_kind[KIND_MAIN].addr == 0x408BE0
    rust = by_kind[KIND_RUST_MAIN]
    assert (rust.addr, rust.parent, rust.name) == (0x408A30, 0x408BE0, "rust_main")
    assert rust.confidence == pytest.approx(0.95 * 0.98, abs=0.001)
    assert report.best == rust
    plain = chains.rust_linux()
    without_entry = match_crt(plain.calls, resolve=plain.resolve)  # no entry name: no bonus for the C main
    assert without_entry.kind == KIND_RUST_MAIN and without_entry.confidence < rust.confidence


def test_rust_main_from_a_named_main_without_a_runtime_match():
    resolve = {"main": [(Ref(name="std::rt::lang_start"), [code(0x5000), param(0), param(1), Ref(addr=0)])]}
    best = analyze(None, resolve=resolve).best
    assert (best.addr, best.kind, best.parent) == (0x5000, KIND_RUST_MAIN, None)
    assert best.confidence == pytest.approx(0.95 * 0.97, abs=0.001)


@pytest.mark.parametrize("named", [True, False])
def test_go_main(named):
    best = found(chains.go_runtime(named=named))
    assert (best.addr, best.kind, best.name) == (0x4A1B20, KIND_GO_MAIN, "main.main")
    assert best.confidence == (0.97 if named else 0.7)


def test_go_needs_runtime_main():
    chain = chains.go_runtime()
    assert run(chain, resolve={}).entries == ()
    assert run(chain, resolve={"runtime.main": None}).entries == ()


# --------------------------------------------------------------------------- self, header and refinement rules


@pytest.mark.parametrize("name, kind", [("main", KIND_MAIN), ("_main", KIND_MAIN), ("wmain", KIND_WMAIN),
                                        ("_WinMain@16", KIND_WINMAIN), ("wWinMain", KIND_WWINMAIN),
                                        ("DllMain", KIND_DLLMAIN), ("DriverEntry", KIND_DRIVERENTRY),
                                        ("main.main", KIND_GO_MAIN)])
def test_entry_function_that_is_already_named(name, kind):
    best = match_crt([], entry=(name, 0x1000))
    assert (best.addr, best.kind, best.pattern, best.confidence) == (0x1000, kind, "self", 0.97)
    assert best.current_name == name


def test_self_rule_needs_an_address():
    assert match_crt([], entry="main") is None


def test_macho_lc_main():
    info = BinaryInfo(format="macho", bits=64, image_type="exe", image_base=0x100000000, entry=0x100003F50,
                      main=0x100003F50)
    best = analyze([], info=info).best
    assert (best.addr, best.kind, best.pattern, best.confidence) == (0x100003F50, KIND_MAIN, "macho-lc-main", 0.9)
    both = analyze([], info=info, entry=("_main", 0x100003F50)).best
    assert both.pattern == "self" and both.confidence == pytest.approx(0.97 + AGREEMENT_BONUS)
    assert any("macho-lc-main" in line for line in both.evidence)


def test_macho_lc_main_pointing_at_a_go_stub_is_ignored():
    info = BinaryInfo(format="macho", main=0x1060000, entry=0x1060000)
    report = analyze([], info=info, entry=("_rt0_amd64_darwin", 0x1060000))
    assert report.entries == () and any("runtime start stub" in n for n in report.notes)


def test_rust_refinement_from_macho_main():
    info = BinaryInfo(format="macho", main=0x100001000, entry=0x100001000)
    calls = [(Ref(name="__ZN3std2rt10lang_start17h0123456789abcdefE"), [code(0x100000F00), param(0), param(1),
                                                                       Ref(addr=0)])]
    report = analyze(calls, info=info, entry=("_main", 0x100001000))
    assert report.best.kind == KIND_RUST_MAIN and report.best.addr == 0x100000F00
    assert report.best.parent == 0x100001000


# --------------------------------------------------------------------------- format filters and fallbacks


def test_patterns_are_restricted_by_the_header():
    chain = chains.glibc()
    assert run(chain, info=BinaryInfo(format="pe", image_type="exe")).entries == ()
    dll = chains.msvc_dll()
    assert run(dll, info=BinaryInfo(format="pe", image_type="exe")).entries == ()
    assert found(dll, info=None).kind == KIND_DLLMAIN  # unknown header: every pattern applies


def test_fallback_only_runs_when_the_slot_is_empty():
    chain = chains.glibc()
    assert [e.pattern for e in run(chain).entries] == ["glibc"]


# --------------------------------------------------------------------------- scoring


def test_entry_name_and_path_bonuses():
    chain = chains.glibc()
    assert found(chain).confidence == 0.98
    assert found(chain, entry=None).confidence == 0.95
    assert found(chain, entry=("sub_401040", 0x401040)).confidence == 0.95


def test_confidence_is_capped():
    assert found(chains.msvc_exe(named=True)).confidence == 0.99


def test_agreeing_patterns_add_confidence():
    calls = [("start_a", [0x5000])]
    first = pattern_from([("start_a", 0)], "a")
    second = pattern_from([("start_a", 0)], "b")
    best = match_crt(calls, [first, second])
    assert best.confidence == pytest.approx(0.8 + AGREEMENT_BONUS)
    assert any("also matched by b" in line for line in best.evidence)


def pattern_from(pairs, pattern_id, base=0.8, kind=KIND_MAIN):
    from entry_finder.core.crt_patterns import pattern_from_pairs

    return pattern_from_pairs(pairs, pattern_id=pattern_id, base=base, kind=kind)


def test_close_competitors_make_a_result_ambiguous():
    calls = [("start_a", [0x5000]), ("start_b", [0x6000])]
    best = match_crt(calls, [pattern_from([("start_a", 0)], "a"), pattern_from([("start_b", 0)], "b")])
    assert best.addr == 0x5000 and best.alternatives == (0x6000,)
    assert best.confidence == pytest.approx(0.8 - AMBIGUOUS_PENALTY)
    assert any("competing candidates" in line for line in best.evidence)


def test_distant_competitors_cost_little():
    calls = [("start_a", [0x5000]), ("start_b", [0x6000])]
    best = match_crt(calls, [pattern_from([("start_a", 0)], "a"), pattern_from([("start_b", 0)], "b", base=0.5)])
    assert best.addr == 0x5000 and best.confidence == pytest.approx(0.8 - CONFLICT_PENALTY)


def test_two_start_calls_with_different_mains_are_ambiguous():
    calls = [(imp("__libc_start_main"), [code(0x401136)]), (imp("__libc_start_main"), [code(0x401200)])]
    best = match_crt(calls, entry=("_start", 0x401040))
    assert best.addr == 0x401136 and best.alternatives == (0x401200,)
    assert best.confidence == pytest.approx(0.98 - AMBIGUOUS_PENALTY)


def test_disagreeing_kinds_for_one_address():
    narrow = ("_get_initial_narrow_environment", "__p___argv")
    wide = ("_get_initial_wide_environment", "__p___wargv")
    seh = [(imp(n), []) for n in narrow + wide] + [(imp("__p___argc"), []), (fn(0x1000), [UNKNOWN] * 3),
                                                  (imp("exit"), [UNKNOWN])]
    best = match_crt([(fn(0x2000), [], seh)])
    assert (best.addr, best.kind) == (0x1000, KIND_MAIN)
    assert best.confidence == pytest.approx(0.85 - CONFLICT_PENALTY)
    assert any("read it as wide console main (wmain)" in line for line in best.evidence)


def test_min_confidence_filters():
    chain = chains.msvc_exe()
    assert run(chain, min_confidence=0.8).best.confidence == 0.8
    assert run(chain, min_confidence=0.81).best is None


# --------------------------------------------------------------------------- structural hop semantics


def structural(hop, calls, **kwargs):
    pattern = Pattern(id="t", kind=KIND_MAIN, hops=(hop,), base=0.8, **kwargs)
    return analyze(calls, [pattern])


def test_window_between_anchor_and_terminator():
    hop = Hop(("main",), after=("anchor",), before=("stop",), pick=PICK_LAST)
    calls = [(fn(1), []), (imp("anchor"), []), (fn(2), []), (fn(3), []), (imp("stop"), []), (fn(4), [])]
    best = structural(hop, calls).best
    assert best.addr == 3 and best.alternatives == (2,) and best.confidence == 0.75


def test_empty_window_moves_on_to_the_next_anchor():
    hop = Hop(("main",), after=("anchor",), before=("stop",))
    calls = [(imp("anchor"), []), (imp("stop"), []), (fn(9), []), (imp("anchor"), []), (fn(7), []), (imp("stop"), [])]
    assert structural(hop, calls).best.addr == 7


def test_terminators_only_and_open_windows():
    before_only = Hop(("main",), before=("stop",))
    assert structural(before_only, [(fn(5), []), (imp("stop"), [])]).best.addr == 5
    open_window = Hop(("main",), after=("anchor",), before=("stop",))
    best = structural(open_window, [(imp("anchor"), []), (fn(6), [])]).best
    assert best.addr == 6 and best.confidence == pytest.approx(0.7)  # open-ended window


def test_require_forbid_and_no_imports():
    calls = [(imp("anchor"), []), (fn(5), [])]
    assert structural(Hop(("main",), require=("needed",)), calls).best is None
    assert structural(Hop(("main",), require=("anchor",)), calls).best.addr == 5
    assert structural(Hop(("main",), after=("anchor",), forbid=("anchor",)), calls).best is None
    assert structural(Hop(("main",), unnamed=True, no_imports=True), calls).best is None
    assert structural(Hop(("main",), unnamed=True, no_imports=True), [(fn(5), [])]).best.addr == 5


def test_candidates_exclude_imports_helpers_anchors_and_named_functions():
    hop = Hop(("main",), after=("anchor",), unnamed=True, skip=("skipme",))
    calls = [(imp("anchor"), []), (imp("puts"), []), (fn(1, "__security_init_cookie"), []), (fn(2, "skipme"), []),
             (fn(3, "anchor"), []), (fn(4, "my_function"), []), (Ref(), []), (fn(5, "sub_405000"), [])]
    best = structural(hop, calls).best
    assert best.addr == 5 and best.alternatives == ()


def test_passthrough_is_lenient_about_hidden_trailing_parameters():
    hop = Hop(("DllMain",), passthrough=(0, 1, 2), max_args=3)
    assert structural(hop, [(fn(1), [param(0), param(1)])]).best.addr == 1
    assert structural(hop, [(fn(1), [param(0)])]).best is None
    assert structural(hop, [(fn(1), [param(0), param(2), param(1)])]).best is None
    assert structural(hop, [(fn(1), [param(0), param(1), param(2), UNKNOWN])]).best is None  # max_args
    assert structural(Hop(("x",), passthrough=(0,)), [(fn(1), [param(0)])]).best.addr == 1


def test_argument_hops():
    hop = Hop((), arg=1, code_arg=True)
    assert structural(hop, [(fn(9), [UNKNOWN, code(0x50)])]).best.addr == 0x50
    assert structural(hop, [(fn(9), [UNKNOWN, Ref(addr=0x50)])]).best is None  # not known to be code
    assert structural(hop, [(fn(9), [UNKNOWN])]).best is None
    assert structural(hop, [(fn(9), [UNKNOWN, Ref(addr=0x50, code=True, imported=True)])]).best is None
    assert structural(hop, [(fn(9), [UNKNOWN, code(0x50, "__libc_csu_init")])]).best is None
    unnamed = Hop((), arg=0, unnamed=True)
    assert structural(unnamed, [(fn(9, "named_thing"), [Ref(addr=0x60)])]).best is None
    assert structural(unnamed, [(imp("anything"), [Ref(addr=0x60)])]).best is None


def test_named_hits_must_fit_the_runtime():
    hop = Hop(("main",), require=("needed",))
    assert structural(hop, [(fn(1, "main"), [])]).best is None
    assert structural(hop, [(imp("needed"), []), (fn(1, "main"), [])]).best.confidence == 0.97


def test_named_argument_hop_skips_unusable_arguments():
    pattern = pattern_from([("start", 3)], "s")
    assert match_crt([("start", [1, 2])], [pattern]) is None  # argument missing
    assert match_crt([("start", [1, 2, 3, Ref(name="only_a_name")])], [pattern]) is None  # no address
    assert match_crt([("start", [1, 2, 3, Ref(addr=4, imported=True)])], [pattern]) is None


def test_names_without_addresses_produce_a_note():
    pattern = pattern_from([("wrapper", None), ("main", None)], "w")
    report = analyze([("wrapper", [], [("main", [])])], [pattern])
    assert report.entries == () and any("has no address" in n for n in report.notes)


# --------------------------------------------------------------------------- walking, resolution and limits


def test_depth_is_limited():
    deep = [(fn(0x10), [], [(fn(0x20), [], [(imp("__libc_start_main"), [code(0x401136)])])])]
    assert match_crt(deep) is None
    shallow = [(fn(0x10), [], [(imp("__libc_start_main"), [code(0x401136)])])]
    assert match_crt(shallow).addr == 0x401136


def test_resolver_is_lazy_and_cached():
    asked = []

    def resolve(ref):
        asked.append(ref)
        return {0x140001200: chains.msvc_exe().calls[1][2]}.get(ref.addr)

    calls = [(fn(0x140001A00), []), (fn(0x140001200), [])]
    report = analyze(calls, [PATTERNS_BY_ID["msvc-main"]], resolve=resolve)
    assert report.best.addr == 0x140001000
    assert len(asked) == len({r.addr for r in asked})  # every function asked for once


def test_resolver_mapping_by_address_name_and_canonical_name():
    calls = [(fn(0x10, "stage_one"), []), ("__imp_stage_two", [])]
    lib = [(imp("__libc_start_main"), [code(0x99)])]
    for mapping in ({0x10: lib}, {"stage_one": lib}, {"stage_two": lib}):
        assert match_crt(calls, resolve=mapping).addr == 0x99


def test_resolver_failures_become_notes():
    def broken(ref):
        raise RuntimeError("boom")

    report = analyze([(fn(0x10), [])], resolve=broken)
    assert report.entries == () and any("RuntimeError: boom" in n for n in report.notes)
    report = analyze([(fn(0x10), [])], resolve=lambda ref: "garbage")
    assert report.entries == () and any("ignored the calls" in n for n in report.notes)
    report = analyze([(fn(0x10), [])], resolve=lambda ref: None)
    assert report.entries == () and report.notes == ()


def test_function_budget_is_enforced():
    def endless(ref):
        return [(fn(ref.addr + 1), []), (fn(ref.addr + 2), [])]

    report = analyze([(fn(1), [])], resolve=endless, limits=Limits(max_functions=5))
    assert report.entries == () and any("stopped reading functions after 5" in n for n in report.notes)


def test_cycles_terminate():
    def loop(ref):
        return [(fn(0x10), []), (fn(0x20), [])]

    assert analyze([(fn(0x10), []), (fn(0x20), [])], resolve=loop).entries == ()


def test_inline_trees_are_indexed_for_later_lookups():
    chain = chains.mingw_exe(gui=True)
    report = run(chain, resolve=None)
    assert {e.kind for e in report.entries} == {KIND_MAIN, KIND_WINMAIN}


def test_root_function_reached_again_uses_its_calls():
    calls = [(imp("__libc_start_main"), [code(0x401040)])]
    report = analyze(calls, entry=("_start", 0x401040))
    assert report.best.addr == 0x401040  # main at the entry address itself


# --------------------------------------------------------------------------- determinism


def test_results_are_deterministic_and_order_independent():
    chain = chains.mingw_exe(gui=True)
    first = run(chain)
    assert run(chain) == first
    reversed_patterns = analyze(chain.calls, list(reversed(DEFAULT_PATTERNS)), info=chain.info, entry=chain.entry)
    assert reversed_patterns.entries == first.entries


def test_results_do_not_depend_on_hash_randomization():
    script = (
        "import json, sys\n"
        "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
        "import chains\n"
        "from entry_finder.core.matcher import analyze\n"
        "out = []\n"
        "for chain in (chains.msvc_exe(), chains.mingw_exe(gui=True), chains.msvc_dll(resolvable=False),\n"
        "              chains.rust_linux(release=True), chains.kmdf()):\n"
        "    report = analyze(chain.calls, None, resolve=chain.resolve, info=chain.info, entry=chain.entry)\n"
        "    out.append([[e.addr, e.kind, e.confidence, list(e.evidence), list(e.alternatives)] for e in report.entries])\n"
        "print(json.dumps(out))\n"
    )
    outputs = set()
    for seed in ("0", "1", "12345"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        result = subprocess.run([sys.executable, "-c", script, str(ROOT), str(ROOT / "tests")], env=env,
                                capture_output=True, text=True, timeout=120, check=True)
        outputs.add(result.stdout)
    assert len(outputs) == 1 and json.loads(outputs.pop())


# --------------------------------------------------------------------------- argument errors


@pytest.mark.parametrize("kwargs", [
    {"limits": {"max_calls": 1}}, {"info": "pe"}, {"min_confidence": True}, {"min_confidence": float("nan")},
    {"min_confidence": 1.5}, {"min_confidence": "0.5"}, {"entry": True}, {"entry": 1.5}, {"resolve": 5},
])
def test_invalid_arguments(kwargs):
    with pytest.raises(ParseError):
        analyze([], **kwargs)


def test_invalid_patterns_and_calls():
    with pytest.raises(ParseError):
        match_crt([], "glibc")
    with pytest.raises(ParseError):
        match_crt([], [object()])
    with pytest.raises(ParseError):
        match_crt("not a list")
    with pytest.raises(ParseError):
        match_crt([("f", "args")])


def test_report_best_follows_refinements():
    parent = EntryPoint(addr=1, kind=KIND_MAIN, name="main", prototype="", confidence=0.9)
    child = EntryPoint(addr=2, kind=KIND_RUST_MAIN, name="rust_main", prototype="", confidence=0.8, parent=1)
    other = EntryPoint(addr=3, kind=KIND_DLLMAIN, name="DllMain", prototype="", confidence=0.5)
    assert MatchReport((parent, child, other)).best == child
    assert MatchReport((parent, other)).best == parent
    loop = EntryPoint(addr=1, kind=KIND_RUST_MAIN, name="rust_main", prototype="", confidence=0.1, parent=2)
    assert MatchReport((parent, child, loop)).best == child
    assert MatchReport(()).best is None


def test_find_entry_points_orders_by_confidence():
    entries = find_entry_points(*chains.rust_linux()[:1], resolve=chains.rust_linux().resolve,
                                entry=chains.rust_linux().entry)
    assert [e.kind for e in entries] == [KIND_MAIN, KIND_RUST_MAIN]
    assert entries[0].confidence >= entries[1].confidence


def test_call_objects_are_accepted_as_input():
    chain = chains.msvc_exe()
    as_objects = chains.as_calls(chain.calls)
    assert all(isinstance(c, Call) for c in as_objects)
    assert match_crt(as_objects).addr == 0x140001000


# --------------------------------------------------------------------------- exclusion checks on large user code


USER_CODE = range(0x300000, 0x10000000)


def big_user_tree(ref):
    """User code (addresses in USER_CODE): every function calls 40 further user functions, and one helper
    that takes the same three arguments."""
    if ref.addr not in USER_CODE:
        return [] if ref.addr is not None else None
    base = 0x300000 + (ref.addr * 64) % 0x8000000
    calls = [(fn(base + 0x10 * i), [UNKNOWN]) for i in range(40)]
    calls.append((fn(base + 0x900), [param(0), param(1), param(2)]))
    return calls


def test_large_user_dllmain_is_not_mistaken_for_crt_code():
    chain = chains.msvc_dll()
    user = 0x300000
    process_attach = [(imp("_initterm_e"), []), (imp("_initterm"), [])]
    dispatch = [(fn(0x180001600), [param(0), param(1), param(2)], [(fn(0x180001700), [], process_attach)]),
                (fn(user), [param(0), param(1), param(2)]),
                (fn(user), [param(0), Ref(addr=0), param(2)])]
    calls = [(fn(0x180001A00), []), (fn(0x180001500), [param(0), param(1), param(2)], dispatch)]
    report = analyze(calls, [PATTERNS_BY_ID["dllmain"]], resolve=big_user_tree)
    assert (report.best.addr, report.best.confidence) == (user, 0.75)  # certain, no uncertainty penalty
    assert report.best.alternatives == ()
    assert chain.kind == KIND_DLLMAIN


def test_exclusion_budget_does_not_exhaust_the_analysis():
    user = 0x300000
    calls = [(fn(0x180001600), [param(0), param(1), param(2)], [(imp("_initterm"), [])]),
             (fn(user), [param(0), param(1), param(2)])]
    report = analyze(calls, [PATTERNS_BY_ID["dllmain"]], resolve=big_user_tree, limits=Limits(max_functions=40))
    assert report.best.addr == user and report.best.confidence == 0.75 and not report.notes


def test_dispatcher_is_excluded_even_when_dllmain_comes_first():
    # DllMain (large user code) laid out before dllmain_crt_dispatch: the small dispatcher's helpers are
    # still read before the user's tree can use up the exclusion budget
    user = 0x300000
    crt_tree = [(fn(0x180001700), [], [(imp("_initterm_e"), []), (imp("_initterm"), [])])]
    dispatch = [(fn(user), [param(0), param(1), param(2)]),
                (fn(0x180001600), [param(0), param(1), param(2)], crt_tree)]
    calls = [(fn(0x180001A00), []), (fn(0x180001500), [param(0), param(1), param(2)], dispatch)]
    best = analyze(calls, [PATTERNS_BY_ID["dllmain"]], resolve=big_user_tree).best
    assert (best.addr, best.confidence) == (user, 0.75)


# --------------------------------------------------------------------------- wide pass-through graphs


def _pass_through_graph(width: int):
    """A DLL whose entry function and every callee make ``width`` calls passing (p0, p1, p2) through."""
    calls = tuple(Call(Ref(addr=0x1000 + i, code=True), args=(param(0), param(1), param(2)))
                  for i in range(width))
    info = BinaryInfo(format="pe", image_type="dll", subsystem="gui", bits=64, image_base=0x180000000)
    return calls, info


def test_dispatcher_checks_are_not_repeated_for_every_caller(monkeypatch):
    # Each target is a dispatcher candidate in every function that calls it: deciding that once per
    # (target, hop) keeps a wide pass-through graph quadratic instead of cubic in its width.
    from entry_finder.core import matcher
    width = 128
    calls, info = _pass_through_graph(width)
    count = [0]
    real = matcher._maps

    def counting(*args, **kwargs):
        count[0] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(matcher, "_maps", counting)
    report = analyze(calls, resolve=lambda ref: calls, info=info, entry=Ref(addr=0x10, code=True))
    assert report.entries == ()
    assert count[0] < 8 * width * width  # about 3 * width**2; it was 2.1 million (width**3) before


def test_analyze_polls_the_cancellation_callback():
    from entry_finder.core.errors import Cancelled
    calls, info = _pass_through_graph(64)
    polls = [0]

    def cancel_after_a_few_polls():
        polls[0] += 1
        return polls[0] > 3

    with pytest.raises(Cancelled):
        analyze(calls, resolve=lambda ref: calls, info=info, entry=Ref(addr=0x10, code=True),
                cancelled=cancel_after_a_few_polls)
    assert polls[0] == 4
    never = analyze(calls, resolve=lambda ref: calls, info=info, entry=Ref(addr=0x10, code=True),
                    cancelled=lambda: False)
    assert never == analyze(calls, resolve=lambda ref: calls, info=info, entry=Ref(addr=0x10, code=True))
    with pytest.raises(ParseError):
        analyze(calls, info=info, cancelled="yes")


def test_a_function_budget_note_survives_a_full_note_list():
    """Resolver failures fill the note list; the budget note is still reported, with a count of the rest."""
    def resolve(ref):
        if ref.addr == 1:
            return [(fn(0x1000 + index), []) for index in range(60)]
        raise RuntimeError(f"boom {ref.addr:#x}")

    from entry_finder.core.matcher import MAX_NOTES

    report = analyze([(fn(1), [])], resolve=resolve, limits=Limits(max_functions=50))
    assert len(report.notes) == MAX_NOTES
    assert "stopped reading functions after 50" in report.notes
    assert report.notes[-1] == "19 further note(s) omitted"  # 49 failures, 30 of them listed
    assert len(set(report.notes)) == len(report.notes)
