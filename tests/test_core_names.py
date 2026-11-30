"""Name normalization: known spellings of the same function compare equal."""

import pytest

from entry_finder.core.names import (demangle_itanium, is_auto_name, name_matches, normalize, rust_v0_has_path,
                                     strip_decorations)


def legacy(*parts):
    """A legacy Rust symbol (Itanium nested name plus the 17h<16 hex> hash component)."""
    return "_ZN" + "".join(f"{len(p)}{p}" for p in parts) + "17h0123456789abcdefE"


@pytest.mark.parametrize("raw, expected", [
    # ELF: PLT stubs and symbol versions (glibc, bionic "LIBC" version, FreeBSD)
    ("__libc_start_main@plt", "__libc_start_main"),
    ("__libc_start_main@GLIBC_2.34", "__libc_start_main"),
    ("__libc_start_main@@GLIBC_2.2.5", "__libc_start_main"),
    ("__libc_init@LIBC", "__libc_init"),
    ("__libc_start1@FBSD_1.7", "__libc_start1"),
    # PE: import thunks and x86 decorations
    ("__imp_exit", "exit"),
    ("__imp__get_initial_narrow_environment", "_get_initial_narrow_environment"),
    ("_WinMain@16", "_WinMain"),
    ("_DllMain@12", "_DllMain"),
    ("@fastcall_function@8", "fastcall_function"),
    ("j_main", "main"),
    ("j_j___libc_start_main", "__libc_start_main"),
    # PPC64 ELFv1 function descriptors
    (".main", "main"),
    (".__libc_start_main", "__libc_start_main"),
    # Itanium C++ / legacy Rust mangling (the Rust hash component is dropped)
    ("_ZN3std2rt10lang_start17h0123456789abcdefE", "std::rt::lang_start"),
    ("__ZN3std2rt10lang_start17h0123456789abcdefE", "std::rt::lang_start"),
    ("_ZN5hello4main17h5d6f3a2b1c0e9f87E", "hello::main"),
    ("_ZN3foo3barEv", "foo::bar"),
    # demangled spellings
    ("std::rt::lang_start<()>", "std::rt::lang_start"),
    ("std::rt::lang_start::<()>", "std::rt::lang_start"),
    ("std::rt::lang_start::h0123456789abcdef", "std::rt::lang_start"),
    ("std::rt::lang_start_internal::h0123456789abcdef", "std::rt::lang_start_internal"),
    ("foo::bar(int, char**)", "foo::bar"),
    ("ns::f<int>(std::vector<int>)", "ns::f"),
    # Go and plain names are unchanged
    ("main.main", "main.main"),
    ("runtime.main", "runtime.main"),
    ("  main  ", "main"),
    ("_start", "_start"),
    ("operator()", "operator()"),
    ("?main@@YAHXZ", "?main@@YAHXZ"),
])
def test_normalize_known_spellings(raw, expected):
    assert normalize(raw) == expected


def test_normalize_is_total():
    assert normalize(None) == "" and normalize(5) == ""
    assert normalize("") == "" and normalize("   ") == ""
    long_name = "x" * 5000
    assert normalize(long_name) == long_name
    assert normalize("@") == "@"
    assert normalize("lang_start>") == "lang_start>"  # unbalanced: unchanged
    assert normalize("f()") == "f" and normalize("()") == "()"
    assert isinstance(normalize("@" * 100), str)


def test_strip_decorations_edge_cases():
    assert strip_decorations("") == "" and strip_decorations(None) == ""
    assert strip_decorations("j_") == "j_"
    assert strip_decorations("__imp_") == "__imp_"
    assert strip_decorations("?f@@YAXXZ") == "?f@@YAXXZ"
    assert strip_decorations("." ) == "."
    assert strip_decorations(".1") == ".1"
    assert strip_decorations("j_" * 20 + "main").startswith("j_")  # bounded number of rounds


@pytest.mark.parametrize("symbol, expected", [
    # examples in the style of the Itanium C++ ABI (2.4 mangling)
    ("_ZN1N1fEi", "N::f"),
    ("_Z1fv", "f"),
    ("_ZNK3foo3barEv", "foo::bar"),
    ("_ZNVK1a1bEv", "a::b"),
    ("_ZN3foo3barE", "foo::bar"),
    # legacy Rust with escapes
    (legacy("core", "ptr", "drop_in_place$LT$std..rt..lang_start$LT$$LP$$RP$$GT$..$u7b$$u7b$closure$u7d$$u7d$$GT$"),
     "core::ptr::drop_in_place<std::rt::lang_start<()>::{{closure}}>"),
    (legacy("test", "$u20$"), "test:: "),
    (legacy("test", "$SP$$BP$$RF$$LP$$RP$$C$"), "test::@*&(),"),
    (legacy("test", "_$LT$a$GT$"), "test::<a>"),
    (legacy("test", "$u110000$xyz"), "test::$u110000$xyz"),
    (legacy("test", "$ud800$"), "test::$ud800$"),
    # unsupported constructs give None
    ("_ZN3fooIiE3barEv", None),
    ("_ZNSt6vectorIiE9push_backEOi", None),
    ("_ZN3fooC1Ev", None),
    ("_Z", None),
    ("_ZN", None),
    ("_ZN3foo", None),
    ("_ZN99999aE", None),
    ("_ZN0E", None),
    ("_ZNE", None),
    ("_ZN17h0123456789abcdefE", None),
    ("_Zx", None),
    ("main", None),
    ("_ZN3féoE", None),
])
def test_demangle_itanium(symbol, expected):
    assert demangle_itanium(symbol) == expected


def test_demangle_itanium_caps():
    assert demangle_itanium(None) is None
    assert demangle_itanium("_ZN" + "1a" * 3000 + "E") is None  # longer than MAX_INPUT
    assert demangle_itanium("_ZN" + "1a" * 65 + "E") is None    # more than MAX_COMPONENTS
    assert demangle_itanium("_ZN" + "1a" * 64 + "E") == "::".join(["a"] * 64)


@pytest.mark.parametrize("symbol, path, expected", [
    ("_RNvNtCs1234_3std2rt10lang_start", "std::rt::lang_start", True),
    ("_RINvNtCs8f5Ezxt9T7Z_3std2rt10lang_startuEB2_", "std::rt::lang_start", True),
    ("__RNvNtCs1234_3std2rt10lang_start", "std::rt::lang_start", True),
    ("_RNvNtCs1234_3std2rt19lang_start_internal", "std::rt::lang_start_internal", True),
    ("_RNvNtCs1234_3std2rt19lang_start_internal", "std::rt::lang_start", False),
    ("_RNvNvNtCs1234_3std2rt10lang_start5inner", "std::rt::lang_start", False),
    ("_RNvNtCs12_13std2rt10lang_start", "std::rt::lang_start", False),
    ("_ZN3std2rt10lang_start17h0123456789abcdefE", "std::rt::lang_start", False),
    ("_RNvNtCs1234_3std2rt10lang_start", "std::::lang_start", False),
    ("_RNvNtCs1234_3std2rt10lang_start", "std::rt::lang_stärt", False),
    (None, "std::rt::lang_start", False),
    ("_RNvNtCs1234_3std2rt10lang_start", None, False),
    ("_R" + "x" * 5000, "a::b", False),
])
def test_rust_v0_has_path(symbol, path, expected):
    assert rust_v0_has_path(symbol, path) is expected


@pytest.mark.parametrize("name, wanted, expected", [
    ("main", "main", True),
    ("_main", "main", True),        # Mach-O and x86 cdecl
    ("__main", "main", False),      # MinGW's constructor runner is not main
    ("wmain", "main", False),
    ("_WinMain@16", "WinMain", True),
    ("__imp___p___argc", "__p___argc", True),
    ("___scrt_common_main_seh", "__scrt_common_main_seh", True),
    ("__libc_start_main@GLIBC_2.34", "__libc_start_main", True),
    ("_libc_start_main", "__libc_start_main", False),
    ("_ZN3std2rt10lang_start17h0123456789abcdefE", "std::rt::lang_start", True),
    ("_RNvNtCs1234_3std2rt10lang_start", "std::rt::lang_start", True),
    ("std::rt::lang_start<()>", "std::rt::lang_start", True),
    ("std::rt::lang_start_internal", "std::rt::lang_start", False),
    ("main.main", "main.main", True),
    ("main_main", "main.main", False),
    ("", "main", False),
    ("main", "", False),
    (None, "main", False),
    ("main", None, False),
])
def test_name_matches(name, wanted, expected):
    assert name_matches(name, wanted) is expected


@pytest.mark.parametrize("name, expected", [
    ("sub_401000", True), ("sub_140001000", True), ("j_sub_401000", True), ("FUN_00401000", True),
    ("fcn.00401000", True), ("fcn_00401000", True), ("nullsub_1", True), ("", True), ("   ", True),
    ("main", False), ("sub_", False), ("sub_xyz", False), ("sub_401000_1", False), (None, False), (42, False),
    ("sub_" + "1" * 17, False),
])
def test_is_auto_name(name, expected):
    assert is_auto_name(name) is expected
