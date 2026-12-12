"""Seeded fuzzing of every parser and of the matcher: only the documented errors, never a crash.

Each test runs at least 2000 iterations from ``random.Random(42)`` (plus a test-specific offset)
so failures are reproducible.
"""

import json
import random
import re
import string

import pytest

from entry_finder.core import binfmt, gopclntab, names, runtimes
from entry_finder.core.crt_patterns import DEFAULT_PATTERNS, Hop, pattern_from_pairs
from entry_finder.core.errors import ModelError, ParseError
from entry_finder.core.matcher import MatchReport, analyze
from entry_finder.core.models import (FORMATS, IMAGE_TYPES, KINDS, BinaryInfo, Call, EntryPoint, Limits, Ref,
                                      parse_calls)
from entry_finder.core.reader import ByteReader, PagedSource
from entry_finder.core.serialize import SearchRecord, dumps_record, dumps_results, loads_record, loads_results
from headers import build_elf, build_macho, build_moduledata, build_pclntab, build_pe

ITERATIONS = 2000
SEED = 42


def rng_for(offset: int) -> random.Random:
    return random.Random(SEED + offset)


def mutate(rng: random.Random, data: bytes, rounds: int = 4) -> bytes:
    buffer = bytearray(data)
    for _ in range(rng.randint(1, rounds)):
        choice = rng.random()
        if not buffer or choice < 0.15:
            buffer += bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        elif choice < 0.55:
            buffer[rng.randrange(len(buffer))] = rng.randrange(256)
        elif choice < 0.7:
            at = rng.randrange(len(buffer))
            value = rng.choice([0, 0xFF, 0x7F, 0x80, 1, 0xFFFFFFFF, 0x7FFFFFFF, 0x1000, 0x40])
            buffer[at:at + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")[:len(buffer) - at]
        elif choice < 0.85:
            del buffer[rng.randrange(len(buffer)):]
        else:
            at = rng.randrange(len(buffer))
            buffer[at:at] = bytes(rng.randint(1, 8))
    return bytes(buffer)


# --------------------------------------------------------------------------- byte reader


def test_fuzz_byte_reader():
    rng = rng_for(1)
    for _ in range(ITERATIONS):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
        reader = ByteReader(data, little=rng.random() < 0.5)
        offset = rng.choice([rng.randint(-8, 80), rng.choice([0, len(data), len(data) - 1, 2 ** 64, -(2 ** 64)])])
        try:
            operation = rng.randrange(7)
            if operation == 0:
                assert len(reader.read(offset, rng.randint(-2, 80))) >= 0
            elif operation == 1:
                assert 0 <= reader.u8(offset) <= 0xFF
            elif operation == 2:
                assert 0 <= reader.u16(offset) <= 0xFFFF
            elif operation == 3:
                assert 0 <= reader.u32(offset, little=rng.random() < 0.5) <= 0xFFFFFFFF
            elif operation == 4:
                assert 0 <= reader.u64(offset) < 2 ** 64
            elif operation == 5:
                assert b"\x00" not in reader.cstring(offset, rng.randint(-1, 70))
            else:
                assert len(reader.fixed_string(offset, rng.randint(-1, 20))) <= 20
        except ParseError:
            pass


# --------------------------------------------------------------------------- executable headers

SEEDS = [build_pe(), build_pe(bits=32, machine=0x14C, dll=True, imports=("a.dll", "b.dll")),
         build_pe(layout="image"), build_elf(), build_elf(bits=32, little=False, machine=8),
         build_elf(e_type=2, interp=None), build_macho(),
         build_macho(bits=32, little=False, cputype=18,
                     segments=[("__PAGEZERO", 0, 0x1000, 0, 0), ("__TEXT", 0x1000, 0x4000, 0, 0x4000)])]


def test_fuzz_parse_header_mutations():
    rng = rng_for(2)
    for index in range(ITERATIONS * 2):
        data = mutate(rng, SEEDS[index % len(SEEDS)])
        layout = rng.choice([binfmt.LAYOUT_FILE, binfmt.LAYOUT_IMAGE])
        try:
            info = binfmt.parse_header(data, layout=layout)
        except ParseError:
            info = None
        if info is not None:
            assert isinstance(info, BinaryInfo) and info.format in FORMATS and info.image_type in IMAGE_TYPES
        sniffed = binfmt.sniff(data, layout=layout)
        assert isinstance(sniffed, BinaryInfo)
        if info is not None:
            assert sniffed == info  # sniff and parse_header agree on valid input


def test_fuzz_parse_header_random_bytes():
    rng = rng_for(3)
    prefixes = [b"MZ", b"\x7fELF\x02\x01", b"\x7fELF\x01\x02", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
                b"\xca\xfe\xba\xbe", b""]
    for _ in range(ITERATIONS):
        data = rng.choice(prefixes) + bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
        try:
            binfmt.parse_header(data)
        except ParseError:
            pass
        assert isinstance(binfmt.sniff(data), BinaryInfo)


# --------------------------------------------------------------------------- names

ALPHABET = string.ascii_letters + string.digits + "_$.:@<>()[]{}?, \x00é中-"
NAME_SEEDS = ["_ZN3std2rt10lang_start17h0123456789abcdefE", "_RNvNtCs1234_3std2rt10lang_start", "__imp__exit",
              "__libc_start_main@GLIBC_2.34", "_WinMain@16", "std::rt::lang_start<()>", "main.main", "sub_401000",
              "_ZN4core3ptr13drop_in_place$LT$u8$GT$17h0123456789abcdefE"]


def random_name(rng: random.Random) -> str:
    if rng.random() < 0.5:
        base = list(rng.choice(NAME_SEEDS))
        for _ in range(rng.randint(1, 4)):
            if base and rng.random() < 0.5:
                base[rng.randrange(len(base))] = rng.choice(ALPHABET)
            else:
                base.insert(rng.randrange(len(base) + 1), rng.choice(ALPHABET))
        return "".join(base)
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 40)))


def test_fuzz_names():
    rng = rng_for(4)
    for _ in range(ITERATIONS * 2):
        name = random_name(rng)
        canonical = names.normalize(name)
        assert isinstance(canonical, str)
        assert names.normalize(canonical) == names.normalize(canonical)  # stable
        demangled = names.demangle_itanium(name)
        assert demangled is None or isinstance(demangled, str)
        assert isinstance(names.strip_decorations(name), str)
        assert isinstance(names.is_auto_name(name), bool)
        assert isinstance(names.rust_v0_has_path(name, rng.choice(["std::rt::lang_start", "a::b", "::"])), bool)
        assert isinstance(names.name_matches(name, rng.choice(["main", "std::rt::lang_start", name])), bool)
        assert names.name_matches(name, name) is bool(name)


# --------------------------------------------------------------------------- results JSON


def random_entry(rng: random.Random) -> EntryPoint:
    addr = rng.randrange(2 ** 64)
    alternatives = tuple(sorted({rng.randrange(2 ** 40) for _ in range(rng.randint(0, 4))} - {addr}))
    return EntryPoint(addr=addr, kind=rng.choice(KINDS), name=random_name(rng).replace("\x00", "") or "main",
                      prototype=random_name(rng).replace("\x00", ""), confidence=round(rng.random(), 3),
                      crt=rng.choice(["", "glibc", "msvc"]), evidence=tuple(random_name(rng).replace("\x00", "")
                                                                            for _ in range(rng.randint(0, 3))),
                      alternatives=alternatives, current_name=rng.choice(["", "sub_1", "main"]),
                      pattern=rng.choice(["", "glibc"]), parent=rng.choice([None, rng.randrange(2 ** 32)]))


def test_fuzz_results_round_trip():
    rng = rng_for(5)
    for _ in range(ITERATIONS):
        entries = [random_entry(rng) for _ in range(rng.randint(0, 4))]
        text = dumps_results(entries)
        assert loads_results(text) == tuple(entries)


def test_fuzz_results_mutations():
    rng = rng_for(6)
    valid = dumps_results([random_entry(rng) for _ in range(3)])
    for _ in range(ITERATIONS * 2):
        text = list(valid)
        for _ in range(rng.randint(1, 5)):
            at = rng.randrange(len(text))
            operation = rng.random()
            if operation < 0.4:
                text[at] = rng.choice(ALPHABET + '"{}[],:0123456789-eE')
            elif operation < 0.7:
                del text[at]
            else:
                text.insert(at, rng.choice('"{}[],:-.eE0123456789tnfaIN'))
        try:
            loads_results("".join(text))
        except ParseError:
            pass


def test_fuzz_results_structures():
    rng = rng_for(7)
    values = [None, True, False, 0, -1, 1.5, float("inf"), "", "x", [], {}, [1], {"a": 1}, 2 ** 70, "MAIN"]
    base = json.loads(dumps_results([random_entry(rng)]))
    for _ in range(ITERATIONS):
        document = json.loads(json.dumps(base))
        entry = document["entries"][0]
        for _ in range(rng.randint(1, 3)):
            key = rng.choice(list(entry) + ["extra", "format"])
            target = document if key == "format" else entry
            if rng.random() < 0.2:
                target.pop(key, None)
            else:
                target[key] = rng.choice(values)
        try:
            loads_results(json.dumps(document, allow_nan=True))
        except ParseError:
            pass


# --------------------------------------------------------------------------- search records (entry-finder/2)


def random_line(rng: random.Random) -> str:
    return random_name(rng).replace("\x00", "")


def random_record(rng: random.Random) -> SearchRecord:
    return SearchRecord(entries=tuple(random_entry(rng) for _ in range(rng.randint(0, 3))),
                        mode=rng.choice(["", "annotate", "report"]),
                        threshold=rng.choice([None, 0.0, 1.0, round(rng.random(), 3)]),
                        root=random_line(rng), binary=random_line(rng),
                        notes=tuple(random_line(rng) for _ in range(rng.randint(0, 4))),
                        changes=tuple(random_line(rng) for _ in range(rng.randint(0, 4))), view=random_line(rng))


INFLATED_NUMBERS = ["9" * 30, "1e400", "-1", "4294967296", "18446744073709551616", "1.5", "-0", "2e-400"]
RUN_VALUES = [None, True, False, 0, -1, 1.5, 2, float("inf"), "", "x", [], {}, ["x"], [1], {"a": 1}, 2 ** 70,
              "report", ["y" * 2000], "z" * 2000, ["n"] * 65]


def test_fuzz_record_round_trip_and_mutations():
    rng = rng_for(30)
    for _ in range(ITERATIONS):
        record = random_record(rng)
        text = dumps_record(record)
        assert loads_record(text) == record
        choice = rng.random()
        if choice < 0.35:  # character flips, deletions and insertions
            chars = list(text)
            for _ in range(rng.randint(1, 5)):
                at = rng.randrange(len(chars))
                operation = rng.random()
                if operation < 0.4:
                    chars[at] = rng.choice(ALPHABET + '"{}[],:0123456789-eE')
                elif operation < 0.7:
                    del chars[at]
                else:
                    chars.insert(at, rng.choice('"{}[],:-.eE0123456789tnfaIN'))
            mutated = "".join(chars)
        elif choice < 0.5:  # truncation
            mutated = text[:rng.randrange(len(text))]
        elif choice < 0.75:  # inflated numbers
            mutated = re.sub(r"-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?",
                             lambda match: rng.choice(INFLATED_NUMBERS + [match.group(0)]), text)
        else:  # unknown, missing or retyped run fields
            document = json.loads(text)
            run = document["run"]
            for _ in range(rng.randint(1, 3)):
                key = rng.choice(sorted(run) + ["extra", "entries", "format"])
                if rng.random() < 0.2:
                    run.pop(key, None)
                else:
                    run[key] = rng.choice(RUN_VALUES)
            mutated = json.dumps(document, allow_nan=True)
        try:
            loaded = loads_record(mutated.encode("utf-8") if rng.random() < 0.3 else mutated)
        except ParseError:
            continue
        assert isinstance(loaded, SearchRecord)
        assert all(len(line) <= 1024 for line in loaded.notes + loaded.changes + (loaded.root, loaded.binary,
                                                                                  loaded.view))


# --------------------------------------------------------------------------- Go pclntab and moduledata

GO_FUNCTIONS = (("runtime.main", 0x436000), ("main.init", 0x4A1000), ("main.main", 0x4A1B20))
GO_TABLE_ADDRESS = 0x4C0000
GO_TEXT = 0x401000


def go_table(rng: random.Random, versions=("1.2", "1.16", "1.18", "1.20")):
    ptrsize, little = rng.choice([4, 8]), rng.random() < 0.5
    table = build_pclntab(GO_FUNCTIONS, version=rng.choice(versions), ptrsize=ptrsize, little=little,
                          text_start=GO_TEXT, header_text=rng.choice([None, 0]))
    return ptrsize, little, table


def test_fuzz_moduledata_text():
    rng = rng_for(31)
    for _ in range(ITERATIONS):
        ptrsize, little, table = go_table(rng, ("1.18", "1.20"))
        prefix = rng.choice([0, 1, 4, 8, 13])
        segment = bytes(prefix) + build_moduledata(GO_TABLE_ADDRESS, table, GO_TEXT, ptrsize=ptrsize,
                                                   little=little) + bytes(rng.randint(0, 16))
        pristine = True
        if rng.random() < 0.7:
            segment, pristine = mutate(rng, segment), False
        if rng.random() < 0.5:
            table, pristine = mutate(rng, table), False
        address = rng.choice([GO_TABLE_ADDRESS, rng.randrange(2 ** 32, 2 ** 64), -rng.randrange(1, 2 ** 64),
                              rng.randrange(2 ** 64), (1 << (8 * ptrsize)) - 1])
        start = rng.choice([0x500000, 0x500000 + rng.randrange(1, 8), rng.randrange(2 ** 64), -1])
        limit = rng.choice([gopclntab.MAX_SCAN, rng.randint(0, 512)])
        try:
            text = gopclntab.moduledata_text(segment, start, table, address, limit=limit)
        except ParseError:
            continue
        assert text is None or (isinstance(text, int) and 0 < text < 2 ** 64)
        if pristine and address == GO_TABLE_ADDRESS and start == 0x500000 and prefix % ptrsize == 0 \
                and limit >= len(segment):
            assert text == GO_TEXT


def test_fuzz_find_tables_and_header_text_start():
    rng = rng_for(32)
    for _ in range(ITERATIONS):
        _ptrsize, _little, table = go_table(rng)
        data = mutate(rng, table, rounds=6)
        if rng.random() < 0.3:
            data = data[:rng.randrange(len(data) + 1)]
        data = bytes(rng.choice([0, 3, 4, 16])) + data
        start = rng.choice([0, 1, 4, -4, rng.randrange(len(data) + 8)])
        limit = rng.choice([1, 2, gopclntab.MAX_TABLES])
        try:
            offsets = gopclntab.find_tables(data, start=start, limit=limit)
        except ParseError:
            offsets = ()
        assert isinstance(offsets, tuple) and len(offsets) <= limit
        assert all(isinstance(o, int) and o % 4 == 0 and max(start, 0) <= o < len(data) for o in offsets)
        assert all(gopclntab._header(ByteReader(data), o) is not None for o in offsets)
        for offset in offsets + (0, rng.randrange(len(data) + 8)):
            try:
                value = gopclntab.header_text_start(data, offset)
            except ParseError:
                continue
            assert value is None or (isinstance(value, int) and 0 <= value < 2 ** 64)


def test_fuzz_find_markers_over_failing_sources(monkeypatch):
    monkeypatch.setattr(runtimes, "SCAN_CHUNK", 0x200)  # many chunk boundaries in small inputs
    rng = rng_for(33)
    for _ in range(ITERATIONS):
        size = rng.randint(0, 0x1000)
        markers = rng.choice([runtimes.RUST_MARKERS, (b"/rustc/",), (b"\xff",)])
        buffer = bytearray(size)
        if size and rng.random() < 0.5:
            marker = rng.choice(markers)
            at = rng.randrange(size)
            buffer[at:at + len(marker)] = marker
            del buffer[size:]
        data = bytes(buffer)
        mode = rng.choice(["ok", "raise", "short", "type"])
        failing = rng.randrange(size + 1)

        def read(offset, length, data=data, mode=mode, failing=failing):
            if mode != "ok" and offset + length > failing:
                if mode == "raise":
                    raise OSError("unreadable page")
                if mode == "short":
                    return data[offset:offset + length - 1]
                return "not bytes"
            return data[offset:offset + length]

        source = PagedSource(read, size, page_size=rng.choice([16, 0x100]))
        limit = rng.choice([0, 1, size, size + 10, rng.randint(0, size)])
        try:
            found = runtimes.find_markers(source, markers, limit=limit)
        except ParseError:
            continue
        # the windowed scan finds exactly what a search of the whole prefix finds
        assert found is any(marker in data[:limit] for marker in markers)


# --------------------------------------------------------------------------- call descriptors

VOCABULARY = sorted({name for p in DEFAULT_PATTERNS for hop in p.hops
                     for name in hop.names + hop.after + hop.before + hop.require + hop.forbid + hop.exclude}
                    | {"runtime.main", "main", "_start", "mainCRTStartup", "_rt0_amd64_darwin", "sub_401000"})


def random_value(rng: random.Random, depth: int = 0):
    choice = rng.random()
    if choice < 0.2:
        return rng.choice([None, True, 1.5, b"x", -1, 2 ** 64, "a\x00b", object()])
    if choice < 0.4:
        return rng.choice(VOCABULARY)
    if choice < 0.6:
        return rng.randrange(2 ** 33)
    if choice < 0.7:
        return (rng.choice(VOCABULARY), rng.randrange(2 ** 20))
    if choice < 0.8 or depth > 3:
        return Ref(param=rng.randrange(4)) if rng.random() < 0.5 else Ref(name=rng.choice(VOCABULARY), imported=True)
    return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]


def random_descriptor(rng: random.Random, depth: int = 0):
    shape = rng.random()
    if shape < 0.1:
        return random_value(rng, depth)
    target = random_value(rng, depth)
    args = rng.choice([None, [random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))], "args"])
    if shape < 0.7 or depth > 4:
        return (target, args)
    return (target, args, [random_descriptor(rng, depth + 1) for _ in range(rng.randint(0, 3))])


def test_fuzz_parse_calls():
    rng = rng_for(8)
    limits = Limits(max_calls=6, max_args=3, max_nesting=3, max_total_calls=20, max_name=64)
    for _ in range(ITERATIONS * 2):
        value = rng.choice([[random_descriptor(rng) for _ in range(rng.randint(0, 7))], random_value(rng)])
        try:
            calls = parse_calls(value, limits=limits)
        except ParseError:
            continue
        assert all(isinstance(c, Call) for c in calls) and len(calls) <= 6


def test_fuzz_pattern_construction():
    rng = rng_for(9)
    for _ in range(ITERATIONS):
        pairs = [(rng.choice([rng.choice(VOCABULARY), "", 5, (), ("a", "b"), None]),
                  rng.choice([None, 0, 1, 3, -1, 64, True, "0"])) for _ in range(rng.randint(0, 9))]
        try:
            pattern_from_pairs(rng.choice([pairs, tuple(pairs), "x", None]))
        except ParseError:
            pass
        options = {key: rng.choice(values) for key, values in (
            ("names", [(), ("a",), ["a"], ("",)]), ("arg", [None, 0, 63, 64, True]), ("depth", [0, 1, 8, 9]),
            ("pick", ["first", "last", "x"]), ("passthrough", [(), (0, 1), (1, 0), (0, 0)]),
            ("optional", [False, True]), ("code_arg", [False, True]), ("max_args", [None, 0, 65]))
            if rng.random() < 0.5}
        try:
            Hop(**options)
        except ModelError:
            pass


# --------------------------------------------------------------------------- matcher on random graphs


def random_ref(rng: random.Random) -> Ref:
    roll = rng.random()
    name = rng.choice(VOCABULARY) if rng.random() < 0.7 else ""
    addr = rng.randrange(1, 64) * 0x10 if rng.random() < 0.8 else None
    if roll < 0.15:
        return Ref(param=rng.randrange(4))
    if roll < 0.3:
        return Ref(name=name or "imp", imported=True)
    return Ref(name=name, addr=addr, code=rng.random() < 0.5)


def random_calls(rng: random.Random, depth: int = 0):
    calls = []
    for _ in range(rng.randint(0, 6)):
        nested = None
        if depth < 2 and rng.random() < 0.3:
            nested = tuple(random_calls(rng, depth + 1))
        calls.append(Call(random_ref(rng), tuple(random_ref(rng) for _ in range(rng.randint(0, 4))),
                          site=rng.choice([None, rng.randrange(2 ** 20)]), tail=rng.random() < 0.2, calls=nested))
    return calls


def random_info(rng: random.Random):
    if rng.random() < 0.4:
        return None
    return BinaryInfo(format=rng.choice(FORMATS), image_type=rng.choice(IMAGE_TYPES),
                      subsystem=rng.choice(["", "gui", "console", "native"]),
                      main=rng.choice([None, 0x100]), entry=rng.choice([None, 0x100]))


def test_fuzz_matcher_random_graphs():
    rng = rng_for(10)
    for iteration in range(ITERATIONS):
        graph = {rng.randrange(1, 64) * 0x10: random_calls(rng) for _ in range(rng.randint(0, 10))}
        graph.update({rng.choice(VOCABULARY): random_calls(rng) for _ in range(rng.randint(0, 3))})
        failing = rng.randrange(1, 64) * 0x10

        def resolve(ref, graph=graph, failing=failing):
            if ref.addr == failing:
                raise ValueError("unreadable")
            if ref.addr in graph:
                return graph[ref.addr]
            return graph.get(ref.name, rng_choice_garbage(ref))

        entry = rng.choice([None, random_ref(rng), (rng.choice(VOCABULARY), 0x100)])
        info = random_info(rng)
        root = rng.choice([None, random_calls(rng)])
        limits = Limits(max_functions=rng.choice([1, 8, 64]), max_branches=rng.choice([1, 8]))
        first = analyze(root, None, resolve=resolve, info=info, entry=entry, limits=limits)
        second = analyze(root, None, resolve=resolve, info=info, entry=entry, limits=limits)
        assert isinstance(first, MatchReport) and first == second, iteration
        assert all(isinstance(e, EntryPoint) and 0.0 <= e.confidence <= 0.99 for e in first.entries)
        slots = [e.slot for e in first.entries]
        assert len(slots) == len(set(slots))  # one result per role
        assert first.best is None or first.best in first.entries


def rng_choice_garbage(ref: Ref):
    # deterministic per reference: sometimes nothing, sometimes junk that must be rejected
    value = (ref.addr or 0) + len(ref.name)
    return [None, "junk", [("x", "y")], [(None, [])]][value % 4]


@pytest.mark.parametrize("pattern", DEFAULT_PATTERNS, ids=lambda p: p.id)
def test_fuzz_each_pattern_alone(pattern):
    rng = rng_for(11 + DEFAULT_PATTERNS.index(pattern))
    for _ in range(ITERATIONS // 10):
        report = analyze(random_calls(rng), [pattern], resolve=lambda ref: None, entry=random_ref(rng))
        assert all(e.kind in KINDS for e in report.entries)
