"""Prototypes: complete, documented parameter names, and parser-friendly spellings."""

import pytest

from entry_finder.core.errors import ModelError
from entry_finder.core.models import KINDS
from entry_finder.core.prototypes import (CANONICAL_NAMES, PROTOTYPES, canonical_name, portable_prototype, prototype,
                                          prototype_candidates, split_prototype, strip_calling_convention)

#: Parameter names as documented by Microsoft (WinMain, wWinMain, DllMain, DriverEntry) and the C standard.
DOCUMENTED = {
    "MAIN": ("int", "main", ("int argc", "char** argv", "char** envp")),
    "WMAIN": ("int", "wmain", ("int argc", "wchar_t** argv", "wchar_t** envp")),
    "WINMAIN": ("int", "WinMain", ("HINSTANCE hInstance", "HINSTANCE hPrevInstance", "LPSTR lpCmdLine",
                                   "int nShowCmd")),
    "WWINMAIN": ("int", "wWinMain", ("HINSTANCE hInstance", "HINSTANCE hPrevInstance", "LPWSTR lpCmdLine",
                                     "int nShowCmd")),
    "DLLMAIN": ("BOOL", "DllMain", ("HINSTANCE hinstDLL", "DWORD fdwReason", "LPVOID lpvReserved")),
    "DRIVERENTRY": ("NTSTATUS", "DriverEntry", ("PDRIVER_OBJECT DriverObject", "PUNICODE_STRING RegistryPath")),
    "GO_MAIN": ("void", "main_main", ()),
    "RUST_MAIN": ("void", "rust_main", ()),
    "D_MAIN": ("int", "_Dmain", ("size_t args_length", "void* args_ptr")),
    "NIM_MAIN": ("void", "NimMainModule", ()),
    "EFI_MAIN": ("EFI_STATUS", "UefiMain", ("EFI_HANDLE ImageHandle", "EFI_SYSTEM_TABLE* SystemTable")),
}


def test_every_kind_has_a_prototype_and_a_name():
    assert set(PROTOTYPES) == set(KINDS) == set(CANONICAL_NAMES)
    assert canonical_name("GO_MAIN") == "main.main" and canonical_name("RUST_MAIN") == "rust_main"
    with pytest.raises(TypeError):
        PROTOTYPES["MAIN"] = "void main(void)"


@pytest.mark.parametrize("kind", sorted(DOCUMENTED))
def test_documented_prototypes(kind):
    ret, cc, name, params = split_prototype(prototype(kind))
    assert (ret, name, params) == DOCUMENTED[kind]
    # WDK drivers are built with /Gz: DriverEntry is __stdcall as well (_DriverEntry@8 on x86)
    assert cc == ("__stdcall" if kind in ("WINMAIN", "WWINMAIN", "DLLMAIN", "DRIVERENTRY") else "")


def test_unknown_kinds():
    for bad in ("MAINX", None, 1):
        with pytest.raises(ModelError):
            prototype(bad)
        with pytest.raises(ModelError):
            canonical_name(bad)


def test_strip_calling_convention():
    assert strip_calling_convention("int __stdcall WinMain(int a)") == "int WinMain(int a)"
    assert strip_calling_convention("void __cdecl  f(void)") == "void f(void)"
    assert strip_calling_convention("int main(void)") == "int main(void)"


def test_portable_prototype():
    text = portable_prototype(prototype("DLLMAIN"))
    assert text == "int32_t __stdcall DllMain(void* hinstDLL, uint32_t fdwReason, void* lpvReserved)"
    assert portable_prototype(prototype("DRIVERENTRY")) == \
        "int32_t __stdcall DriverEntry(void* DriverObject, void* RegistryPath)"
    assert portable_prototype(prototype("EFI_MAIN")) == "size_t UefiMain(void* ImageHandle, void* SystemTable)"
    assert portable_prototype("int f(wchar_t* a)", wide="wchar16") == "int f(wchar16* a)"
    assert portable_prototype("int f(LPWSTR a)") == "int f(wchar_t* a)"
    assert portable_prototype("int f(MYBOOL a)") == "int f(MYBOOL a)"  # whole words only


def test_prototype_candidates():
    plain = prototype_candidates("WWINMAIN")
    assert plain[0] == "int wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nShowCmd)"
    assert plain[1] == "int wWinMain(void* hInstance, void* hPrevInstance, wchar_t* lpCmdLine, int nShowCmd)"
    assert plain[2:] == ("int wWinMain(void* hInstance, void* hPrevInstance, wchar16* lpCmdLine, int nShowCmd)",
                         "int wWinMain(void* hInstance, void* hPrevInstance, uint16_t* lpCmdLine, int nShowCmd)")
    x86 = prototype_candidates("DLLMAIN", keep_calling_convention=True)
    assert x86 == ("BOOL __stdcall DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)",
                   "int32_t __stdcall DllMain(void* hinstDLL, uint32_t fdwReason, void* lpvReserved)",
                   "BOOL DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)",
                   "int32_t DllMain(void* hinstDLL, uint32_t fdwReason, void* lpvReserved)")
    assert prototype_candidates("MAIN", keep_calling_convention=True) == prototype_candidates("MAIN")
    assert prototype_candidates("MAIN") == ("int main(int argc, char** argv, char** envp)",)
    assert prototype_candidates("GO_MAIN") == ("void main_main(void)",)
    for kind in KINDS:
        candidates = prototype_candidates(kind)
        assert len(candidates) == len(set(candidates)) >= 1
        assert all("__stdcall" not in text for text in candidates)


@pytest.mark.parametrize("text", ["", "main", "int (*f)(void)", "int f(int a", None, "int f(int (*cb)(void))"])
def test_split_prototype_rejects(text):
    with pytest.raises(ModelError):
        split_prototype(text)
