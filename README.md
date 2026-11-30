# Main Finder

A Binary Ninja helper that follows the C runtime's start-up code from a binary's entry point to the
program's own entry point: `main`, `wmain`, `WinMain`, `wWinMain`, `DllMain`, `DriverEntry`, Go's
`main.main`, a Rust program's `main`, D's `_Dmain`, Nim's main module, a Delphi program block or a UEFI image's
entry point. It can
rename what it found, set the documented prototype, add a comment with the evidence and a tag, and take you
there.

Binary Ninja's entry point is usually the runtime's start code (`_start`, `mainCRTStartup`,
`_DllMainCRTStartup`, `GsDriverEntry`, ...). In a stripped binary the function you want is several calls
away and has a `sub_` name. Main Finder recognizes the call chain each runtime uses and points at the
function at its end.

## Quick start

1. Open a binary and let the initial analysis finish (a search started earlier waits for it).
2. Run **Plugins > Main Finder > Find main/WinMain/DllMain (Report Only)** to see what would be found, or
   **Find main/WinMain/DllMain and Annotate** to also rename, type, comment and tag it.
3. Click an address in the report to go there. Annotated functions are also listed under the
   **Main Finder** tag in the Tags view.

## What it recognizes

| Runtime | How the program's entry point is found | Confidence |
|---|---|---|
| glibc, musl (dynamic, or static with symbols) | argument 0 of `__libc_start_main` (from `_start`, or from musl's `_start_c`) | 0.95 |
| glibc on PowerPC | word 1 (`main`) of the start-up info block passed as argument 5 of `__libc_start_main` | 0.93 |
| uClibc | argument 0 of `__uClibc_main` | 0.92 |
| Android bionic | argument 2 of `__libc_init` (from `_start_main`) | 0.90 |
| FreeBSD 14+ | argument 4 of `__libc_start1` | 0.90 |
| FreeBSD 13 and older, NetBSD, OpenBSD, DragonFly, illumos, dietlibc, newlib | the call whose result is passed to `exit` (`exit(main(argc, argv, env))`); newlib/Cortex-M: the call after `__libc_init_array` | 0.70-0.80 |
| Stripped static ELF (unnamed libc) | the code pointer passed by the start code as argument 0 (2 for bionic, 4 for FreeBSD) of an unnamed function; 0.75 when that call does not return and `argc`/`argv` come from the initial stack, otherwise 0.45. Also: an unnamed call whose result goes to a function that does not return (0.60) | 0.45-0.75 |
| Mach-O with `LC_MAIN` | the load command names `main` directly | 0.90 |
| Mach-O with `LC_UNIXTHREAD` (macOS before 10.8, static) | the thread state's program counter is the entry; `main` is the call whose result goes to `exit` | 0.80 |
| MSVC 2015+ (UCRT, `/MD`): `main`, `wmain`, `WinMain`, `wWinMain` | the call after `_get_initial_narrow_environment` / `__p___argv` / `__p___argc` (or the wide and WinMain command-line equivalents) and before `exit`; candidates with arguments, and for `WinMain` with `hInstance` = the image base and `hPrevInstance` = `NULL`, win | 0.75-0.85 stripped, 0.97+ with CRT names |
| MSVC `/MT` (static CRT): `main`, `WinMain` | after `__security_init_cookie` (recognized by the imports of its entropy code), the call in `__scrt_common_main_seh` whose result is passed to `exit`, which reaches `ExitProcess`; console subsystem: `main`, GUI: `WinMain` | 0.75 stripped |
| MSVC 2005-2013 (msvcrXX.dll), and programs built against Windows' own msvcrt.dll | the last call between `_initterm` and `exit` in `__tmainCRTStartup` that takes no constant argument; `WinMain` when `GetStartupInfoA/W` is called; `wmain` by name only | 0.50-0.60 stripped |
| MinGW-w64 (UCRT and msvcrt.dll): `main`, `wmain` | the last call before `exit` after `__main` / `SetUnhandledExceptionFilter` / `_fpreset` / the argv copy in `__tmainCRTStartup` that takes no constant argument (the TLS callback `__dyn_tls_init_callback(NULL, DLL_THREAD_ATTACH, NULL)` comes right before `main`); `wmain` when the argv copy uses `wcslen` | 0.60-0.65 stripped |
| MinGW-w64 and Cygwin GUI: `WinMain`, `wWinMain` | the runtime's own `main` calls `WinMain` after `GetStartupInfoA` (`wWinMain` after `GetStartupInfoW`); needs a GUI-subsystem PE | parent x 0.8 |
| Cygwin, MSYS2 | argument 0 of `cygwin_crt0`; stripped: the code pointer passed to an unnamed function that calls `_dll_crt0` in `cygwin1.dll` / `msys-2.0.dll` | 0.95 / 0.85 |
| DLLs (MSVC `/MD` and `/MT`, MinGW-w64): `DllMain` | in `dllmain_dispatch` / `__DllMainCRTStartup`, the first function called again with `DLL_PROCESS_DETACH` after a failed attach; otherwise the call that passes `(hinstDLL, fdwReason, lpvReserved)` through and does not reach CRT initialization. A candidate that itself dispatches to two functions is the dispatcher, not `DllMain` | 0.75 stripped |
| WDK: `DriverEntry` | the second and last call of `GsDriverEntry`, after an argument-less cookie initializer, passing `DriverObject` (and `RegistryPath`) through, when the stub calls no imports | 0.70 stripped |
| KMDF: `DriverEntry` | the call after `WdfVersionBind` in `FxDriverEntryWorker` that passes `(DriverObject, RegistryPath)` through | 0.85 stripped |
| UMDF 2: `DriverEntry` | the exported `FxDriverEntryUm` passes its parameters 2 and 3 to `DriverEntry` | 0.80 |
| DLLs and drivers without a CRT stub | the entry function calls imports itself and no start-up helper: it is `DllMain` / `DriverEntry` | 0.55-0.65 |
| UEFI (EDK2, gnu-efi) | the call whose result `_ModuleEntryPoint` returns and that passes `(ImageHandle, SystemTable)` through; `ProcessModuleEntryPointList` is followed to the module's entry point | 0.75 |
| Rust | argument 0 of `std::rt::lang_start` (debug builds) or the `main` held by the closure passed to `std::rt::lang_start_internal` (release builds), starting from the C `main` found above; stripped: the only call of rustc's C `main`, with `&closure`, a `dyn Fn` vtable (the words {`drop_in_place` or 0, size, a power-of-two align dividing it, `call_once`, `call_mut`, `call`}), `argc`, `argv` and the `sigpipe` constant, or, in debug builds, `lang_start(main, argc, argv, sigpipe)` whose own calls pass such a vtable on to `lang_start_internal`. The stripped rules only report a result when the binary shows Rust evidence (the standard library's panic locations, `library/std/src/...` or `/rustc/<commit>/...`, or runtime symbols such as `rust_begin_unwind`); in ELF and Mach-O files `argc`, `argv` and `sigpipe` must be passed, in PE files Binary Ninja often hides them | parent x 0.95 / x 0.8 |
| D, Nim | argument 2 of `_d_run_main` / the chain `NimMain` > `NimMainInner` > `NimMainModule`, from the C `main` | parent x 0.95 |
| Delphi | the entry function is the program block (the `begin...end` of the `.dpr`) when it calls `SysInit.@InitExe` (`@InitLib` / `@InitPkg` for libraries and packages); by name: Delphi tools' `SysInit.@InitExe`, the runtime-package import `@Sysinit@@InitExe$qqrpv` or a map file's `@InitExe` | 0.95 |
| C++Builder (32-bit) | word 6 of the `MODULE_DATA` table that the entry code passes to `__startup` / `__wstartup` (`__startupd` / `__wstartupd` in DLLs): `main` / `wmain` in console programs, `WinMain` / `wWinMain` in GUI programs, `DllEntryPoint` in DLLs (`c0nt.asm`); by name | 0.90 |
| Go | `main.main` from the Go runtime's function table (pclntab), which every Go binary has, stripped or not; also the call to `main.main` in `runtime.main`. Since Go 1.18 the table holds offsets from `runtime.text`: the runtime's own `moduledata.text` is used when it is found, then the table's textStart, then the text section, and a result whose `main.main` or `runtime.main` is not executable, lies inside another function or disagrees with a function Binary Ninja already names so is dropped (with a note). With cgo (a C `main` from the Go runtime), `main.main` is reported as the program's entry point below that `main` | 0.95 / 0.97 by name |

If the entry function itself is already named `main`, `WinMain`, `DllMain`, `DriverEntry` and so on, it is
reported as such (0.97). When the entry function only jumps to the start-up code (the incremental-linking thunk
of a Debug build), the search starts at its target.

Names are compared after removing import and thunk prefixes (`__imp_`, `j_`), PLT and symbol-version
suffixes (`@plt`, `@GLIBC_2.34`), x86 decorations (`_WinMain@16`, one extra leading underscore) and Rust
hashes; Borland/Embarcadero names (`@Sysinit@@InitExe$qqrpv`) are compared as Delphi spells them
(`SysInit.@InitExe`), ignoring case. When the C runtime's own functions are named (debug symbols, signature libraries), every matching
step by name raises the confidence; when they are not, the structural rules above apply.

How a confidence is computed: the recognizer's base value, plus a little for each runtime function seen by
name and for an entry function with the expected name, minus a little for each further candidate between
the anchors, for a window that no terminator closed, and for candidates that could not be fully checked.
When different recognizers point at different functions for the same role, the winner loses 0.2 (0.05 when
the runner-up is far behind) and the others are listed as alternatives. Results are capped at 0.99.

The binary's header (PE, ELF or Mach-O, read lazily from the file behind the view) restricts which
recognizers apply: for example the DLL rules only run for DLLs and the glibc rules only for ELF files. PE
imports and delay-load imports decide whether a native-subsystem image is a driver; .NET assemblies are
detected and the report explains that their real entry point is a managed method.

How the start-up code is read: calls come from Binary Ninja's MLIL, in execution (block) order. Argument
values are recovered from constants, Binary Ninja's data flow, copies of parameters and saved registers, a
call's return value, loads from GOT, literal-pool and IAT slots, and stack addresses. Jump thunks (MSVC
incremental linking, `j_` stubs) are followed and noted in the evidence; import thunks (`jmp [__imp_x]`)
keep their address, so a `main` that only jumps to an imported function is still found; a function that is
itself called `main` (`WinMain`, ...) is not followed into the function it forwards to. ARM Thumb and MIPS
mode bits are removed from code pointers, and a missing function is created with the Thumb platform where
needed. On 32-bit x86 the words of a data table passed to a call are read too (C++Builder's `MODULE_DATA`).

## Commands

All commands are in the plugin menu under **Main Finder**. The two "From Current Function" commands and
**Annotate Current Function As...** work on the current function and are also offered in the right-click
menu inside a function.

- **Find main/WinMain/DllMain and Annotate**: searches from the entry point and annotates the results whose
  confidence reaches the threshold (see the settings): name, prototype, comment and tag, as one undo step.
- **Find main/WinMain/DllMain (Report Only)**: the same search; nothing in the view or its database changes.
- **Find and Annotate From Current Function**: treats the current function as the start-up code (for
  example when Binary Ninja's entry point is not the start code) and annotates like the first command.
- **Find From Current Function (Report Only)**: the same, without changes, to check a guess first.
- **Annotate Current Function As...**: asks for a kind (`main`, `WinMain`, `DllMain`, `DriverEntry`, ...)
  and applies its name, prototype, comment and tag to the current function. Use it for a result listed
  below the threshold or among the other candidates.
- **Show Last Results**: shows the newest search of this view again, with the same layout as its report:
  mode, where it started, the threshold split, notes and changes. Annotating searches are saved in the
  database; report-only searches are kept for the current session only.
- **Export Last Results as JSON...**: saves that search as an `entry-finder/2` JSON document.

A search runs as a cancellable background task. When Binary Ninja's initial analysis is still running it
waits for it first. Only one search runs per view at a time. The Markdown report lists every result with
clickable addresses, its evidence and the alternatives, the results below the threshold, every change made
(or that none was needed) and any notes. When nothing is recognized, the report says what to try next.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `entry_finder.minConfidence` | 0.5 | Results below this confidence are reported but not annotated. |
| `entry_finder.renameFunctions` | on | Rename found functions (`main`, `WinMain`, `DllMain`, `DriverEntry`, `main.main`, `rust_main`, ...). |
| `entry_finder.applyPrototypes` | on | Set the documented prototype. |
| `entry_finder.addComments` | on | Add a function comment with the evidence. |
| `entry_finder.addTags` | on | Add a `Main Finder` function tag (listed in the Tags view). |
| `entry_finder.navigateToResult` | on | Go to the program entry point after a search. |
| `entry_finder.showReport` | on | Show the report after a search. |

## What it changes

Annotating commands change the view in a single undo step: the functions the search creates to follow the
start-up code and the annotation itself. When nothing reaches the threshold, or the search is cancelled, that
step is reverted, so the view is left as it was (the report says which functions were removed again).
Report-only commands change nothing.

- **Names**: only functions with an analysis-generated name (`sub_401000`, or the name Binary Ninja gives an
  import thunk) are renamed. User, export and debug-information names are kept, and a name that another
  address already uses is not taken (the report says where it is used).
- **Prototypes**: only functions without a user type get one. The documented prototype (for example
  `BOOL __stdcall DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)`) is tried first; when the
  view's type parser does not know the Windows types, builtin spellings (`void*`, `uint32_t`, ...) are used.
  Calling conventions are kept only for 32-bit x86 (`WinMain`, `DllMain` and `DriverEntry` are `__stdcall`).
  Runtime-specific prototypes are used where they differ: rustc's C `main(argc, argv)` and Mach-O's
  `main(argc, argv, envp, apple)` (also when the entry function is `_main` itself). Rust and D entry points
  keep their type, since their signatures vary, and so does a Delphi program block (the image entry point).
- **Comments**: the function comment gets lines starting with `[Main Finder]`; earlier Main Finder lines
  are replaced, other comment text is kept.
- **Tags**: a `Main Finder` function tag with the kind, runtime and confidence.
- **Functions**: when no function exists at a found address in executable memory, a user function is created;
  an annotating search also creates a user function where a code pointer it must follow has none (inside the
  same undo step, see above). Report-only searches note such places instead.
- **Metadata**: annotating searches store their results in the view (`entry_finder.results`, an
  `entry-finder/2` JSON document) for **Show Last Results**.

## Scripting

The adapter doubles as a small API for the Python console and headless scripts:

```python
import sys

bn_adapter = next(m for n, m in sys.modules.items() if n.endswith("entry_finder.bn_adapter"))
analysis = bn_adapter.analyze_view(bv)              # or root_function=...
for entry in analysis.report.entries:
    print(hex(entry.addr), entry.kind, entry.confidence, entry.evidence)
best = analysis.report.best                          # the user's entry point (Rust's main over the C main)
summary = bn_adapter.apply_entry_points(bv, [best], tags=True, thumb=analysis.thumb)
print(summary.changes)

# one undo step for the functions the walk creates and the annotation, reverted when nothing is found
with bn_adapter.undo_group(bv) as group:
    analysis = bn_adapter.analyze_view(bv, create_functions=True)
    if analysis.report.best is None:
        group.discard()
    else:
        bn_adapter.apply_entry_points(bv, [analysis.report.best], undo=False)
```

The extension's package is loaded under its installation folder's name, hence the lookup in `sys.modules`.
`entry_finder.core` (no Binary Ninja imports) has the matcher itself: `matcher.analyze(calls, resolve=...,
info=..., runtimes=("rust",))` works on plain call lists (`runtimes` names the language runtimes the binary
shows evidence of; `bn_adapter.runtime_evidence(bv)` finds them), and `serialize.loads_record` reads exported
JSON.

## Limitations

- Stripped `/MT` executables are recognized through `__security_init_cookie`'s imports and `exit`'s path to
  `ExitProcess`; when Binary Ninja does not show the result of `main` being passed to `exit` (an unusual
  optimization), they are not recognized. The static rules cannot tell `wmain` from `main` or `wWinMain`
  from `WinMain`, and neither can the legacy MSVC rules without names.
- MinGW-w64 `wmain` is recognized without names only when the argv copy (with `wcslen`) is part of
  `__tmainCRTStartup`.
- Stripped static ELF binaries without the no-return and stack evidence only get the 0.45 fallback, which is
  below the default threshold.
- Delphi and C++Builder start-up code is recognized by name only (runtime-package and RTL DLL imports, map
  files, Delphi tools); a stripped program with a statically linked RTL is not. The C++Builder rules read the
  32-bit `MODULE_DATA` layout of `c0nt.asm` and need Binary Ninja to show the table as the argument of
  `__startup` (the entry code reaches it with `push offset module_data; jmp __startup`); 64-bit C++Builder is
  not covered.
- A C binary that statically links Rust code (and so contains its panic locations) and whose `main` makes a
  single call shaped exactly like rustc's would be read as Rust only if the data it passes also has the layout of
  a `dyn Fn` vtable: `f(&closure, &table, argc, argv, 0..3)` where `table` holds {0 or code, size, align, three
  code pointers}, or `f(callback, argc, argv, 0..3)` where `f` itself passes such a table as argument 1 of a call.
  A Rust binary whose vtable Binary Ninja cannot read (relocations it does not apply) is reported as C.
- The Go text base comes from `moduledata`; without it (a damaged or unusual layout) the textStart word is
  used, which is 0 in the files of Go 1.26 and in Windows executables, and then the text section, which is
  wrong for externally linked binaries; such results fail the address checks and are dropped.
- Values Binary Ninja's MLIL does not express (computed function pointers, values stored in memory and read
  back) are unknown to the matcher.
- The recognizers were written from the runtime sources listed in `entry_finder/core/crt_patterns.py` and are
  tested against synthetic call chains and against views transcribed from Binary Ninja 6.0's analyses of real
  binaries (`tests/real_views.py`, and `tests/real_toolchains.py`, whose start-up functions are Binary Ninja's
  MLIL listings copied verbatim):
  - Visual C++: CPython `python.exe` (x64 `/MD`), the `beep.sys` driver (WDK), the Vulkan loader
    `vulkan-1.dll` (`/MT` DLL), ripgrep `rg.exe` (`/MT` with Rust), x86 `/MD` `main` and `WinMain`, an x64 Debug
    build linked with `/INCREMENTAL` (ILT thunks), the Windows SDK's ARM64 `extidgen.exe` and its x86
    `uuidgen.exe` (built against `msvcrt.dll`), the .NET Framework's x86 `aspnet_wp.exe` (Visual C++ 2005,
    `msvcr80.dll`), and a clang-cl build;
  - MinGW-w64 with UCRT (`odt2txt.exe`) and with msvcrt.dll, MSYS2 `ls.exe`;
  - glibc from gcc and clang builds: x86-64 static, AArch64 static and PIE, ARMv7 Thumb-2 PIE and static, i386
    PIE and MIPS (o32) PIE; musl static; uClibc-ng PIE and static; Android (bionic, NDK r27c) PIE and static;
    FreeBSD 15.0 (`__libc_start1`) dynamic and static; stripped Rust release and debug builds on Linux;
  - Mach-O headers (`LC_MAIN`, x86-64 and arm64) from clang and ld64.lld;
  - Go: the pclntab and `moduledata` bytes of an externally linked (cgo) Go 1.26 binary, in every test run;
    with `MAIN_FINDER_SAMPLES` also the whole GitHub CLI `gh.exe`.

  Not validated against real binaries: Mach-O with `LC_UNIXTHREAD` (crt1, macOS before 10.8; ld64.lld cannot
  produce it), Delphi and C++Builder, D and Nim, the KMDF and UMDF stubs, and UEFI images; their rules follow
  the runtime sources and synthetic tests only. The `dyn Fn` vtable the stripped Rust rules check follows rustc's
  vtable layout (`compiler/rustc_middle/src/ty/vtable.rs`); the vtable words in the Linux Rust and `rg.exe` views
  and the debug build's `lang_start` body were constructed from it, not copied from those binaries.

## Development

The core (`entry_finder/core`) is plain Python 3.10+ without Binary Ninja imports; `bn_adapter.py` and
`plugin.py` connect it to Binary Ninja. The tests run without Binary Ninja against a fake API in
`tests/fake_binaryninja` (whose signatures are compared with the real API sources when an installation is
found):

```
python -m pytest tests/
```

The views of real binaries (see Limitations) are part of every test run; the binaries themselves are not in
the repository. Set `MAIN_FINDER_SAMPLES` to a folder that contains `gh.exe` (the GitHub CLI) to also check the
pclntab reader on that whole file.

## License

MIT, Copyright (c) 2026 Kazuma Matsumoto. See [LICENSE](LICENSE).
