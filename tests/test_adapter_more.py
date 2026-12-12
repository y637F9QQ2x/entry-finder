"""bn_adapter: value recovery, thunks, mode bits, no-return calls, block order, Go metadata, annotation details."""

import binaryninja as bn
import pytest
from binaryninja import (MediumLevelILBasicBlock, RegisterValueType, Section, Segment, SymbolType, Variable,
                         VariableSourceType, fake_auto_symbol, mlil_add, mlil_address_of, mlil_call, mlil_const,
                         mlil_const_ptr, mlil_jump, mlil_load, mlil_noret, mlil_ret, mlil_set_var,
                         mlil_valued, mlil_var)

import views
from entry_finder import bn_adapter as adapter
from entry_finder.core.models import EntryPoint, Ref
from entry_finder.core.prototypes import PROTOTYPES
from entry_finder.core.report import COMMENT_TAG
from entry_finder.core.serialize import SearchRecord
from headers import build_elf, build_pclntab, build_pe

STACK = VariableSourceType.StackVariableSourceType


def entry(addr=views.ELF_MAIN, kind="MAIN", name="main", confidence=0.9, prototype=None):
    return EntryPoint(addr=addr, kind=kind, name=name, prototype=PROTOTYPES[kind] if prototype is None else prototype,
                      confidence=confidence, crt="glibc", pattern="glibc", evidence=("start: entry function",))


def calls_of(bv, address, **kwargs):
    return adapter.CallExtractor(bv, **kwargs).calls(bv.get_function_at(address))


# --------------------------------------------------------------------------- argument values


def test_register_copies_lead_back_to_parameters():
    bv = views.elf_glibc_view()
    a1, a2, saved, copy = Variable("arg1"), Variable("arg2"), Variable("rbx"), Variable("rcx")
    bv.add_fake_function(0x401800, params=[a1, a2], instructions=[
        mlil_set_var(0x401800, saved, mlil_var(a1)),
        mlil_call(0x401804, mlil_const_ptr(0x401900)),  # __security_init_cookie in between
        mlil_set_var(0x401808, copy, mlil_var(saved)),
        mlil_call(0x40180C, mlil_const_ptr(0x401A00), [mlil_var(copy), mlil_var(a2)]),
    ])
    call = calls_of(bv, 0x401800)[1]
    assert [a.param for a in call.args] == [0, 1]


def test_a_reassigned_parameter_is_not_passed_through():
    bv = views.elf_glibc_view()
    a1 = Variable("arg1")
    bv.add_fake_function(0x401800, params=[a1], instructions=[
        mlil_call(0x401804, mlil_const_ptr(0x401900), output=[Variable("rax")]),
        mlil_set_var(0x401808, a1, mlil_var(Variable("rax"))),
        mlil_call(0x40180C, mlil_const_ptr(0x401A00), [mlil_var(a1)]),
    ])
    call = calls_of(bv, 0x401800)[1]
    assert call.args[0].param is None and call.args[0].result_of == 0x401804


def test_dataflow_constants_and_got_loads():
    bv = views.elf_glibc_view()
    got = views.ELF_BASE + 0x2800
    bv.write(got, views.ELF_MAIN.to_bytes(8, "little"))
    bv.write(got + 8, (views.ELF_BASE + 0x2900).to_bytes(8, "little"))  # points at data
    unknown = Variable("x0")
    bv.add_fake_symbol(fake_auto_symbol(SymbolType.ImportAddressSymbol, got + 16, "exit"))
    bv.add_fake_function(0x401800, instructions=[
        mlil_call(0x401804, mlil_const_ptr(views.ELF_PLT_LIBC_START_MAIN), [
            mlil_load(mlil_const_ptr(got)),                            # aarch64 PIE: ldr x0, [x0, :got_lo12:main]
            mlil_valued(mlil_var(unknown), views.ELF_MAIN),             # a value only data flow knows
            mlil_load(mlil_valued(mlil_add(mlil_var(Variable("gp")), mlil_const(8)), got)),  # MIPS: lw a0, %got(main)
            mlil_load(mlil_const_ptr(got + 8)),                        # a pointer to data: not code
            mlil_load(mlil_const_ptr(got + 16)),                       # an import slot
            mlil_load(mlil_const_ptr(0x9000000)),                      # unreadable
            mlil_valued(mlil_var(unknown), 7, RegisterValueType.ConstantValue),
            mlil_valued(mlil_var(unknown), 7, RegisterValueType.EntryValue),
        ]),
    ])
    args = calls_of(bv, 0x401800)[0].args
    assert [a.addr for a in args[:3]] == [views.ELF_MAIN] * 3 and all(a.code for a in args[:3])
    assert args[3] == Ref() and args[4].imported and args[4].name == "exit" and args[5] == Ref()
    assert args[6] == Ref(addr=7) and args[7] == Ref()


def test_dataflow_external_pointer_values():
    bv = views.elf_glibc_view()
    expr = mlil_valued(mlil_var(Variable("r0")), 0x402000, RegisterValueType.ExternalPointerValue)
    expr.value.offset = 8
    bv.add_fake_function(0x401800, instructions=[mlil_call(0x401804, mlil_const_ptr(0x401900), [expr])])
    assert calls_of(bv, 0x401800)[0].args[0].addr == 0x402008


def test_values_derived_from_the_start_up_stack():
    bv = views.elf_glibc_view()
    p = Variable("arg1")
    argc_slot = Variable("__return_addr", STACK, 0)
    argv_slot = Variable("arg_8", STACK, 8)
    pointer = Variable("rsi")
    bv.add_fake_function(0x401800, params=[p], instructions=[
        mlil_set_var(0x401800, pointer, mlil_add(mlil_var(p), mlil_const(8))),
        mlil_call(0x401804, mlil_const_ptr(0x401900), [
            mlil_const_ptr(views.ELF_MAIN), mlil_var(argc_slot), mlil_address_of(argv_slot),
            mlil_load(mlil_var(p)), mlil_var(pointer), mlil_add(mlil_const(1), mlil_const(2)),
            mlil_address_of(Variable("var_8")),
        ], output=[Variable("rax")]),
    ])
    args = calls_of(bv, 0x401800)[0].args
    assert [a.stack for a in args] == [False, True, True, True, True, False, False]


def test_function_pointer_from_a_closure_on_the_stack():
    bv = views.rust_release_view()
    call = calls_of(bv, views.RUST_C_MAIN)[0]
    assert call.args[0].addr == views.RUST_USER_MAIN and call.args[0].code


# --------------------------------------------------------------------------- no-return and returned calls


def test_calls_that_do_not_return_and_returned_results():
    bv = views.elf_glibc_view()
    bv.add_fake_function(0x401900, can_return=False, instructions=[])
    result = Variable("rax")
    bv.add_fake_function(0x401800, instructions=[
        mlil_call(0x401804, mlil_const_ptr(0x401A00), output=[result]),
        mlil_call(0x401808, mlil_const_ptr(0x401900)),             # can_return is False
        mlil_call(0x40180C, mlil_const_ptr(views.ELF_PLT_LIBC_START_MAIN)),
        mlil_noret(0x40180C),                                      # Binary Ninja: noreturn after the call
        mlil_ret(0x401810, [mlil_var(result)]),
    ])
    calls = calls_of(bv, 0x401800)
    assert [c.noreturn for c in calls] == [False, True, True]
    assert [c.returned for c in calls] == [True, False, False]


def test_odd_can_return_values():
    class Broken:
        def __bool__(self):
            raise RuntimeError("no")

    bv = views.elf_glibc_view()
    bv.add_fake_function(0x401900, instructions=[]).can_return = Broken()
    bv.add_fake_function(0x401800, instructions=[mlil_call(0x401804, mlil_const_ptr(0x401900))])
    assert not calls_of(bv, 0x401800)[0].noreturn


# --------------------------------------------------------------------------- call order


def test_calls_follow_the_block_order_not_the_addresses():
    bv = views.elf_glibc_view()
    entry_block, cold, hot, tail = (MediumLevelILBasicBlock(0, 1), MediumLevelILBasicBlock(1, 2),
                                    MediumLevelILBasicBlock(2, 3), MediumLevelILBasicBlock(3, 4))
    entry_block.add_fake_successor(hot)
    hot.add_fake_successor(cold)
    cold.add_fake_successor(tail)
    unreachable = MediumLevelILBasicBlock(4, 5)
    instructions = [
        mlil_call(0x401800, mlil_const_ptr(0x401A00)),  # entry
        mlil_call(0x401F00, mlil_const_ptr(0x401A10)),  # main.cold, placed at a high address, runs second
        mlil_call(0x401810, mlil_const_ptr(0x401A20)),  # runs first after the entry
        mlil_call(0x401820, mlil_const_ptr(0x401A30)),
        mlil_call(0x401830, mlil_const_ptr(0x401A40)),  # unreachable: last
    ]
    bv.add_fake_function(0x401800, instructions=instructions, blocks=[entry_block, cold, hot, tail, unreachable])
    targets = [c.target.addr for c in calls_of(bv, 0x401800)]
    assert targets == [0x401A00, 0x401A20, 0x401A10, 0x401A30, 0x401A40]


def test_block_order_falls_back_to_addresses():
    bv = views.elf_glibc_view()
    odd = MediumLevelILBasicBlock(0, 2)
    odd.start = "x"
    instructions = [mlil_call(0x401820, mlil_const_ptr(0x401A00)), mlil_call(0x401810, mlil_const_ptr(0x401A10))]
    bv.add_fake_function(0x401800, instructions=instructions, blocks=[odd])
    assert [c.target.addr for c in calls_of(bv, 0x401800)] == [0x401A10, 0x401A00]
    bv.add_fake_function(0x401900, instructions=instructions, blocks=[])
    assert [c.target.addr for c in calls_of(bv, 0x401900)] == [0x401A10, 0x401A00]
    assert adapter._block_order(object(), 3)(1) == 0


# --------------------------------------------------------------------------- thunks and import stubs


def test_incremental_linking_thunks_are_followed():
    bv = views.pe_msvc_view()
    bv.add_fake_function(0x140001005, instructions=[mlil_jump(0x140001005, mlil_const_ptr(views.PE_MAIN))])
    bv.add_fake_function(0x14000100A, instructions=[mlil_call(0x14000100A, mlil_const_ptr(0x140001005), tail=True)])
    bv.add_fake_function(0x140001800, instructions=[
        mlil_call(0x140001804, mlil_const_ptr(0x14000100A), [mlil_const_ptr(0x14000100A)]),
    ])
    call = calls_of(bv, 0x140001800)[0]
    assert call.target.addr == views.PE_MAIN and call.target.via == 0x14000100A
    assert call.args[0].addr == views.PE_MAIN and "through the thunk at 0x14000100a" in call.target.label()


def test_what_is_not_a_thunk():
    bv = views.pe_msvc_view()
    a1 = Variable("arg1")
    bv.add_fake_function(0x140001020, params=[a1], instructions=[  # passes a constant: a wrapper, not a thunk
        mlil_call(0x140001020, mlil_const_ptr(views.PE_MAIN), [mlil_const(1)], tail=True)])
    bv.add_fake_function(0x140001030, instructions=[mlil_call(0x140001030, mlil_const_ptr(0x140001030), tail=True)])
    bv.add_fake_function(0x140001040, instructions=[mlil_call(0x140001040, mlil_const_ptr(0x140009999), tail=True)])
    bv.add_fake_function(0x140001050, instructions=[mlil_call(0x140001050, mlil_var(a1), tail=True)])
    bv.add_fake_function(0x140001060, mlil_error=RuntimeError("no IL"))
    loop_a = bv.add_fake_function(0x140001070, instructions=[])
    bv.add_fake_function(0x140001080, instructions=[mlil_jump(0x140001080, mlil_const_ptr(0x140001070))])
    loop_a._instructions = [mlil_jump(0x140001070, mlil_const_ptr(0x140001080))]
    extractor = adapter.CallExtractor(bv)
    for address in (0x140001020, 0x140001030, 0x140001040, 0x140001050, 0x140001060):
        assert extractor.code_ref(address).addr == address and extractor.code_ref(address).via is None
    looped = extractor.code_ref(0x140001070)
    assert looped.addr in (0x140001070, 0x140001080)


def test_import_thunks_without_import_symbols_become_stubs():
    bv = views.pe_msvc_view()
    slot = views.PE_IAT + 8 * views.PE_IMPORTS.index("exit")
    bv.add_fake_function(0x140001090, instructions=[mlil_call(0x140001090, mlil_load(mlil_const_ptr(slot)),
                                                              tail=True)])
    ref = adapter.CallExtractor(bv).code_ref(0x140001090)
    assert (ref.name, ref.addr, ref.imported, ref.stub) == ("exit", 0x140001090, True, True)
    bv.add_fake_function(0x1400010A0, instructions=[mlil_call(0x1400010A0, mlil_load(mlil_const_ptr(0x140003F00)),
                                                              tail=True)])
    assert adapter.CallExtractor(bv).code_ref(0x1400010A0).via is None


# --------------------------------------------------------------------------- ARM Thumb


def thumb_view():
    raw = views.raw_view(build_elf(bits=32, machine=40, e_type=2, entry=0x10301, loads=(0x10000,)))
    bv = bn.BinaryView(bytes(0x3000), start=0x10000, view_type="ELF", parent_view=raw, entry_point=0x10300,
                       arch="armv7", address_size=4, filename="armhf", segments=[Segment(0x10000, 0x13000)])
    bv.add_fake_function(0x10100, name="__libc_start_main", symbol_type=SymbolType.ImportedFunctionSymbol)
    bv.add_fake_function(0x10300, name="_start", instructions=[
        mlil_call(0x10310, mlil_const_ptr(0x10100), [mlil_const_ptr(0x10501), mlil_var(Variable("r1"))])])
    return bv


def test_thumb_function_pointers_lose_the_mode_bit():
    bv = thumb_view()
    assert adapter.binary_info(bv).entry == 0x10300  # no shift of every address by -1
    analysis = adapter.analyze_view(bv)
    best = analysis.report.best
    assert (best.addr, best.pattern) == (0x10500, "glibc") and 0x10500 in analysis.thumb
    summary = adapter.apply_entry_points(bv, [best], thumb=analysis.thumb)
    created = bv.get_function_at(0x10500)
    assert summary.created == 1 and created.platform.arch.name == "thumb2" and created.name == "main"


def test_odd_values_that_are_not_code_are_kept():
    bv = thumb_view()
    extractor = adapter.CallExtractor(bv)
    assert extractor.code_ref(0x3).addr == 0x3 and not extractor.thumb
    assert not adapter._mode_bit_arch("aarch64") and adapter._mode_bit_arch("thumb2")
    assert adapter._mode_bit_arch("mipsel32") and not adapter._mode_bit_arch("x86_64")


# --------------------------------------------------------------------------- PowerPC start-up info block


def test_powerpc_startup_info_words():
    bv = bn.BinaryView(bytes(0x3000), start=0x10000000, view_type="ELF", arch="ppc64", address_size=8,
                       segments=[Segment(0x10000000, 0x10001000), Segment(0x10001000, 0x10003000, views.DATA)])
    stinfo = 0x10002000
    bv.write(stinfo, (0x10002800).to_bytes(8, "little") + (0x10002100).to_bytes(8, "little"))
    bv.write(0x10002100, (0x10000500).to_bytes(8, "little"))  # an ELFv1 function descriptor of main
    bv.add_fake_function(0x10000500, instructions=[])
    bv.add_fake_function(0x10000100, instructions=[
        mlil_call(0x10000110, mlil_const_ptr(0x10000900), [mlil_var(Variable("r3"))] * 5 + [mlil_const_ptr(stinfo)])])
    arg = calls_of(bv, 0x10000100)[0].args[5]
    assert arg.addr == stinfo and arg.fields[1].addr == 0x10000500 and arg.fields[1].code
    assert len(arg.fields) == 4 and not arg.fields[0].code


# --------------------------------------------------------------------------- creating functions the walk needs


def pointer_view():
    """__libc_start_main(main) where Binary Ninja has no function at main yet."""
    bv = views.elf_glibc_view()
    bv.functions = [f for f in bv.functions if f.start != views.ELF_MAIN]
    return bv


def test_missing_functions_are_created_only_when_annotating():
    bv = pointer_view()
    report_only = adapter.analyze_view(bv)
    assert report_only.report.best.addr == views.ELF_MAIN and bv.get_function_at(views.ELF_MAIN) is None
    assert any("code without a function" in n for n in report_only.notes)
    annotate = adapter.analyze_view(bv, create_functions=True)
    assert annotate.created == (views.ELF_MAIN,) and bv.get_function_at(views.ELF_MAIN) is not None
    assert bv.analysis_waits == 1 and any("created a user function" in n for n in annotate.notes)
    assert ("function", views.ELF_MAIN) in bv.mutations  # a user function (create_user_function), not an auto one
    assert ("auto_function", views.ELF_MAIN) not in bv.mutations


def test_function_creation_failures_become_notes(monkeypatch):
    bv = pointer_view()
    monkeypatch.setattr(bv, "create_user_function", lambda addr, plat=None: None)
    analysis = adapter.analyze_view(bv, create_functions=True)
    assert analysis.created == () and any("no function could be created" in n for n in analysis.notes)


def test_missing_entry_function_note():
    analysis = adapter.analyze_view(bn.BinaryView(bytes(16), view_type="Raw", entry_point=0x99))
    assert analysis.notes[0].startswith("the view has no entry function at the entry point 0x99")

    class NoEntry:
        entry_point = None
        entry_function = None

    assert "no entry function;" in adapter.analyze_view(NoEntry()).notes[0]


# --------------------------------------------------------------------------- Go pclntab through the view


def go_pe_view(*, section=False):
    table = build_pclntab([("runtime.main", 0x140001A00), ("main.main", 0x140002F00)], header_text=0,
                          text_start=0x140001000)
    data = bytearray(0x8000)
    data[0x4010:0x4010 + len(table)] = table
    bv = bn.BinaryView(bytes(data), start=0x140000000, view_type="PE",
                       segments=[Segment(0x140000000, 0x140001000, views.DATA),
                                 Segment(0x140001000, 0x140004000, views.CODE),
                                 Segment(0x140004000, 0x140008000, views.DATA)])
    bv.add_fake_section(Section(".text", 0x140001000, 0x3000))
    if section:
        bv.add_fake_section(Section(".gopclntab", 0x140004010, len(table)))
    else:
        bv.add_fake_section(Section(".symtab", 0x140007000, 4))
    return bv


@pytest.mark.parametrize("section", [False, True])
def test_go_symbols_from_the_view(section):
    found = adapter.go_symbols(go_pe_view(section=section), adapter.BinaryInfo(format="pe"))
    assert found == {"runtime.main": 0x140001A00, "main.main": 0x140002F00}


def test_go_symbols_only_for_go_binaries():
    assert adapter.go_symbols(views.pe_msvc_view(), adapter.BinaryInfo(format="pe")) == {}
    bv = go_pe_view()
    assert adapter.go_symbols(bv, adapter.BinaryInfo(format="elf")) == {}  # .symtab marks Go only in PE files
    empty = go_pe_view(section=True)
    empty.add_fake_section(Section(".gopclntab", 0x140004010, 0))
    assert adapter.go_symbols(empty, adapter.BinaryInfo(format="pe"))["main.main"] == 0x140002F00

    class Odd:
        @property
        def sections(self):
            raise RuntimeError("no sections")

    assert adapter.go_symbols(Odd()) == {}


def test_analyze_view_reports_go_main_from_the_pclntab(monkeypatch):
    bv = go_pe_view()
    bv.add_fake_function(0x140001000, name="_start", instructions=[])
    bv._entry = 0x140001000
    analysis = adapter.analyze_view(bv)
    assert (analysis.report.best.kind, analysis.report.best.addr) == ("GO_MAIN", 0x140002F00)
    assert any("pclntab" in n for n in analysis.notes)

    def broken(bv, info=None, notes=None, cancelled=None):
        raise RuntimeError("bad table")

    monkeypatch.setattr(adapter, "go_symbols", broken)
    assert adapter.analyze_view(bv).report.entries == ()


def test_text_start_from_segments():
    bv = bn.BinaryView(bytes(0x100), start=0x1000, segments=[Segment(0x1000, 0x1100, views.DATA)])
    assert adapter._text_start(bv, {}) is None
    bv.segments.append(Segment(0x2000, 0x2100, views.CODE))
    assert adapter._text_start(bv, {}) == 0x2000


# --------------------------------------------------------------------------- headers read lazily


def test_header_is_read_lazily_from_a_large_file():
    pe = build_pe(imports=("ntoskrnl.exe",), subsystem=1)
    data = pe + bytes(40 * 1024 * 1024)
    raw = views.raw_view(data)
    reads = []
    original = raw.read

    def counting(addr, length):
        reads.append(length)
        return original(addr, length)

    raw.read = counting
    bv = bn.BinaryView(b"", start=0x140000000, view_type="PE", parent_view=raw, entry_point=0x140001400)
    info = adapter.binary_info(bv)
    assert info.image_type == "driver" and sum(reads) <= 0x4000


# --------------------------------------------------------------------------- annotation details


def test_change_messages_name_the_conflict_and_new_names():
    bv = views.elf_glibc_view()
    bv.add_fake_function(0x401500, name="main", user_name=True)
    summary = adapter.apply_entry_points(bv, [entry()], prototypes=False, comments=False)
    assert summary.changes == ["main is already the name of the symbol at 0x401500; 0x401136 was not renamed"]
    data = adapter.apply_entry_points(views.elf_glibc_view(), [entry(addr=0x402100, kind="WMAIN", name="wmain")],
                                      prototypes=False, comments=False)
    assert data.changes == ["named the address 0x402100 wmain"]
    created = adapter.apply_entry_points(views.elf_glibc_view(), [entry(addr=0x401700)], prototypes=False,
                                         comments=False)
    assert created.changes == ["created a function at 0x401700", "renamed sub_401700 at 0x401700 to main"]


def test_conflicts_with_symbols_without_an_address(monkeypatch):
    bv = views.elf_glibc_view()

    class Nowhere:
        address = None

    monkeypatch.setattr(bv, "get_symbols_by_name", lambda name, namespace=None, ordered_filter=None: [Nowhere()])
    summary = adapter.apply_entry_points(bv, [entry()], prototypes=False, comments=False)
    assert summary.changes == ["main is already the name of the symbol elsewhere; 0x401136 was not renamed"]


def test_comments_and_errors_are_listed_as_changes(monkeypatch):
    bv = views.elf_glibc_view()
    summary = adapter.apply_entry_points(bv, [entry()], rename=False, prototypes=False)
    assert summary.changes == ["added the Main Finder comment of main at 0x401136"]
    again = adapter.apply_entry_points(bv, [entry()], rename=False, prototypes=False)
    assert again.changes == [] and again.commented == 0
    newer = adapter.apply_entry_points(bv, [entry(confidence=0.8)], rename=False, prototypes=False)
    assert newer.changes == ["updated the Main Finder comment of main at 0x401136"]
    data = adapter.apply_entry_points(bv, [entry(addr=0x402100)], rename=False, prototypes=False)
    assert data.changes == ["added the Main Finder comment of main at 0x402100"]
    assert adapter.apply_entry_points(bv, [entry(addr=0x402100)], rename=False, prototypes=False).changes == []

    def locked(symbol):
        raise RuntimeError("database locked")

    monkeypatch.setattr(bv, "define_user_symbol", locked)
    failed = adapter.apply_entry_points(bv, [entry(addr=0x401700)], prototypes=False, comments=False)
    assert failed.errors == 1 and "could not annotate 0x401700: database locked" in failed.changes


def test_tags_are_added_once_and_replaced_when_they_change():
    bv = views.elf_glibc_view()
    func = bv.get_function_at(views.ELF_MAIN)
    first = adapter.apply_entry_points(bv, [entry()], rename=False, prototypes=False, comments=False, tags=True)
    assert first.tagged == 1 and bv.get_tag_type(adapter.TAG_TYPE).icon == adapter.TAG_ICON
    assert [t.data for t in func.tags] == ["main: console main (glibc, 0.90)"]
    assert first.changes == ["tagged main at 0x401136 (Tags: Main Finder)"]
    same = adapter.apply_entry_points(bv, [entry()], rename=False, prototypes=False, comments=False, tags=True)
    assert same.tagged == 0 and len(func.tags) == 1
    changed = adapter.apply_entry_points(bv, [entry(confidence=0.7)], rename=False, prototypes=False,
                                         comments=False, tags=True)
    assert changed.tagged == 1 and [t.data for t in func.tags] == ["main: console main (glibc, 0.70)"]
    no_function = adapter.apply_entry_points(bv, [entry(addr=0x402100)], rename=False, prototypes=False,
                                             comments=False, tags=True)
    assert no_function.tagged == 0


def test_import_stub_entry_points_are_renamed():
    bv = views.pe_msvc_view()
    stub = bv.add_fake_function(0x140001090, name="AppMain", symbol_type=SymbolType.ImportedFunctionSymbol,
                                instructions=[])
    summary = adapter.apply_entry_points(bv, [entry(addr=0x140001090, kind="WMAIN", name="wmain")],
                                         prototypes=False, comments=False)
    assert summary.renamed == 1 and stub.name == "wmain"
    assert summary.changes == ["renamed AppMain at 0x140001090 to wmain"]


def test_empty_prototypes_are_not_applied():
    bv = views.elf_glibc_view()
    summary = adapter.apply_entry_points(bv, [entry(kind="RUST_MAIN", name="rust_main", prototype="")],
                                         rename=False, comments=False)
    assert summary.typed == summary.untyped == 0 and summary.changes == []


# --------------------------------------------------------------------------- UI helpers and records


def test_navigate(monkeypatch):
    bv = views.elf_glibc_view()
    assert adapter.navigate(bv, 0x401136) and bv.navigations == [("Linear:ELF", 0x401136)]
    bv.current_view = ""
    adapter.navigate(bv, 0x401200)
    assert bv.navigations[-1] == ("Linear:ELF", 0x401200)
    monkeypatch.delattr(bn, "execute_on_main_thread")
    adapter.navigate(bv, 0x401300)
    assert bv.navigations[-1][1] == 0x401300

    def refuse(view, offset):
        raise RuntimeError("no UI")

    monkeypatch.setattr(bv, "navigate", refuse)
    assert adapter.navigate(bv, 0x401400) and any("could not navigate" in e[1] for e in bn.LOG)
    assert adapter.navigate(object(), 0x1) is False


def test_analysis_state():
    bv = views.elf_glibc_view()
    assert adapter.analysis_state(bv) == "IdleState"
    bv.analysis_states = [bn.AnalysisState.AnalyzeState]
    state = adapter.analysis_state(bv)
    assert state == "AnalyzeState" and adapter.analysis_busy(state) and not adapter.analysis_busy("IdleState")
    assert adapter.analysis_state(object()) == ""

    class Broken:
        @property
        def analysis_progress(self):
            raise RuntimeError("closed")

    assert adapter.analysis_state(Broken()) == ""


def test_records_round_trip_through_metadata(monkeypatch):
    bv = views.elf_glibc_view()
    assert adapter.load_record(bv) is None
    record = SearchRecord(entries=(entry(),), mode="annotate", threshold=0.5, root="_start", view="hello")
    assert adapter.store_record(bv, record) and adapter.load_record(bv) == record
    assert adapter.load_results(bv) == (entry(),)
    bv.metadata_error = RuntimeError("read-only")
    assert adapter.store_record(bv, record) is False


def test_stack_variables_are_recognized():
    assert adapter._is_stack(Variable("arg_8", STACK, 8)) and not adapter._is_stack(Variable("rax"))
    assert adapter._is_stack(None) is False
    assert COMMENT_TAG  # the comment tag stays importable for the adapter tests


def test_self_referencing_definitions_terminate():
    bv = views.elf_glibc_view()
    x, y = Variable("x"), Variable("y")
    bv.add_fake_function(0x401800, instructions=[
        mlil_set_var(0x401800, x, mlil_load(mlil_var(y))),
        mlil_set_var(0x401804, y, mlil_load(mlil_var(x))),
        mlil_call(0x401808, mlil_const_ptr(0x401900), [mlil_var(x), mlil_load(mlil_var(x))]),
        mlil_call(0x40180C, mlil_load(mlil_var(x))),
    ])
    calls = calls_of(bv, 0x401800)
    assert calls[0].args == (Ref(), Ref()) and calls[1].target == Ref()


def test_unreadable_operands_are_skipped():
    class Exploding(bn.MediumLevelILInstruction):
        @property
        def params(self):
            raise AssertionError("bad type for 'params'")

    bv = views.elf_glibc_view()
    odd = Exploding(bn.MediumLevelILOperation.MLIL_CALL, 0x401804, dest=mlil_const_ptr(0x401900), output=[])
    bv.add_fake_function(0x401800, instructions=[odd])
    assert calls_of(bv, 0x401800)[0].args == ()
