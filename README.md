# Main Finder

A Binary Ninja helper that follows the C runtime's start-up code from a binary's entry point to the
program's own entry point: `main`, `wmain`, `WinMain`, `wWinMain`, `DllMain`, `DriverEntry`, Go's
`main.main`, a Rust program's `main`, D's `_Dmain`, Nim's main module, a Delphi program block or a UEFI image's
entry point. It can
rename what it found, set the documented prototype, add a comment with the evidence and a tag, and take you
there.

Binary Ninja's entry point is usually the runtime's start code (`_start`, `mainCRTStartup`,
`_DllMainCRTStartup`, `GsDriverEntry`, ...). In a stripped binary the function you want is often several
calls away and may only have a `sub_` name. Binary Ninja can detect `main` itself and open a binary there
(see Prior art); Main Finder recognizes the call chain each runtime uses and points at the function at its
end.

## Installation

- **Extension Manager:** `Plugins > Manage Extensions`, search for `Main Finder` and install it (once it is
  listed there).
- **Manually:** clone this repository into the Binary Ninja user plugin folder (`Plugins > Open Plugin
  Folder...`) and restart Binary Ninja:

  ```
  git clone https://github.com/y637F9QQ2x/entry-finder
  ```

Requires Binary Ninja build 10601 or newer with Python 3. There are no Python dependencies outside the
standard library.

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
imports and delay-load imports decide whether a native-subsystem image is a driver (like the Windows loader,
the import table ends at the first descriptor without a DLL name, and descriptors after it are noted and not
counted); .NET assemblies are detected and the report explains that their real entry point is a managed
method, or, for a mixed-mode (C++/CLI) image whose CLR header names native code, gives that native entry point.

How the start-up code is read: calls come from Binary Ninja's MLIL, in execution (block) order. Argument
values are recovered from constants, Binary Ninja's data flow, copies of parameters and saved registers, a
call's return value, loads from GOT, literal-pool and IAT slots, and stack addresses. Jump thunks (MSVC
incremental linking, `j_` stubs) are followed and noted in the evidence; import thunks (`jmp [__imp_x]`)
keep their address, so a `main` that only jumps to an imported function is still found; a function that is
itself called `main` (`WinMain`, ...) is not followed into the function it forwards to. ARM Thumb and MIPS
mode bits are removed from code pointers, and a missing function is created with the Thumb platform where
needed. On 32-bit x86 the words of a data table passed to a call are read too (C++Builder's `MODULE_DATA`).

## Usage

All commands are in the plugin menu under **Main Finder**. The two "From Current Function" commands and
**Annotate Current Function As...** work on the current function and are also offered in the right-click
menu inside a function.

- **Plugins > Main Finder > Find main/WinMain/DllMain and Annotate**: searches from the entry point and
  annotates the results whose confidence reaches the threshold (see the settings): name, prototype, comment and
  tag, as one undo step.
- **Plugins > Main Finder > Find main/WinMain/DllMain (Report Only)**: the same search; nothing in the view or
  its database changes.
- **Plugins > Main Finder > Find and Annotate From Current Function**: treats the current function as the
  start-up code (for example when Binary Ninja's entry point is not the start code) and annotates like the
  first command.
- **Plugins > Main Finder > Find From Current Function (Report Only)**: the same, without changes, to check a
  guess first.
- **Plugins > Main Finder > Annotate Current Function As...**: asks for a kind (`main`, `WinMain`, `DllMain`,
  `DriverEntry`, ...) and applies its name, prototype, comment and tag to the current function. Use it for a
  result listed below the threshold or among the other candidates.
- **Plugins > Main Finder > Show Last Results**: shows the newest search of this view again, with the same
  layout as its report: mode, where it started, the threshold split, notes and changes. Annotating searches are
  saved in the database; report-only searches are kept for the current session only.
- **Plugins > Main Finder > Export Last Results as JSON...**: saves that search as an `entry-finder/2` JSON
  document.

A search runs as a cancellable background task. When Binary Ninja's initial analysis is still running it
waits for it first. Only one search runs per view at a time. The Markdown report lists every result with
clickable addresses, its evidence and the alternatives, the results below the threshold, every change made
(or that none was needed) and any notes. When nothing is recognized, the report says what to try next.

## Settings

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `entry_finder.minConfidence` | Minimum confidence | 0.5 | Results below this confidence are reported but not annotated. |
| `entry_finder.renameFunctions` | Rename functions | on | Rename found functions (`main`, `WinMain`, `DllMain`, `DriverEntry`, `main.main`, `rust_main`, ...). |
| `entry_finder.applyPrototypes` | Apply prototypes | on | Set the documented prototype. |
| `entry_finder.addComments` | Add comments | on | Add a function comment with the evidence. |
| `entry_finder.addTags` | Add tags | on | Add a `Main Finder` function tag (listed in the Tags view). |
| `entry_finder.navigateToResult` | Go to the result | on | Go to the program entry point after a search. |
| `entry_finder.showReport` | Show report | on | Show the report after a search. |

## What it changes

Annotating commands change the view in a single undo step: the functions the search creates to follow the
start-up code and the annotation itself. When nothing reaches the threshold, or the search is cancelled, that
step is reverted: the functions the search created are removed again (the report says which) and nothing is
annotated. A search that finishes still saves its record in the database for **Show Last Results** (see
Metadata below), also when it annotated nothing; a cancelled search saves nothing. Report-only commands change
nothing.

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
- **Metadata**: annotating searches store their results in the view (`entry_finder.state`, an
  `entry-finder/2` JSON document) for **Show Last Results**. Results that earlier versions stored under
  `entry_finder.results` are still shown, and the next annotating search moves them to the new key.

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
  `__startup` (the entry code pushes the table's address and jumps to `__startup`); 64-bit C++Builder is not
  covered.
- A C binary that statically links Rust code (and so contains its panic locations) and whose `main` makes a
  single call shaped exactly like rustc's would be read as Rust only if the data it passes also has the layout of
  a `dyn Fn` vtable: `f(&closure, &table, argc, argv, 0..3)` where `table` holds {0 or code, size, align, three
  code pointers}, or `f(callback, argc, argv, 0..3)` where `f` itself passes such a table as argument 1 of a call.
  A Rust binary whose vtable Binary Ninja cannot read (relocations it does not apply) is reported as C.
- The Go text base comes from `moduledata`; without it (a damaged or unusual layout) the textStart word is
  used, which is 0 in the files of Go 1.26 and in Windows executables, and then the text section, which is
  wrong for externally linked binaries; such results fail the address checks and are dropped.
- The search is bounded: at most 128 functions are read per search, 4096 calls per function (200,000 MLIL
  instructions), 32 arguments per call and, where MLIL is unavailable, 4 targets per call site; each step of a recognizer
  follows at most 32 candidates and 8 partial matches. When a cap drops work, the report's notes say so (and
  the log has a warning for the call-reader caps). The stored record behind **Show Last Results** and the JSON
  export keeps at most 64 notes and 64 changes; when there are more, its last line says how many were left out.
- For a mixed-mode .NET image the native entry point named by the CLR header is only reported; the
  recognizers still start at the PE entry point.
- Values Binary Ninja's MLIL does not express (computed function pointers, values stored in memory and read
  back) are unknown to the matcher.
- The recognizers follow the runtime sources listed in `entry_finder/core/crt_patterns.py`. The tests check
  them on synthetic call chains and on synthetic views that model, in the form Binary Ninja's MLIL takes, the
  start-up code of each toolchain (`tests/toolchain_views.py`, `tests/toolchain_views_pe.py`):
  - Visual C++ (x86, x64 and ARM64): `/MD` programs with `main`, `wmain` and `WinMain`, a `/MT` program with a
    stripped Rust `main`, a `/MT` DLL, a WDK driver, a Debug build linked with `/INCREMENTAL` (ILT thunks), a
    Visual C++ 2005 program (`msvcr80.dll`), a program built against `msvcrt.dll`, and a clang-cl build;
  - MinGW-w64 with UCRT and with `msvcrt.dll`, and MSYS2;
  - glibc (x86-64 and AArch64, static and PIE; ARMv7 Thumb-2, i386 and MIPS PIE), musl, uClibc-ng, Android
    (bionic) and FreeBSD 14+, dynamic and static; stripped Rust release and debug builds on Linux;
  - Go with cgo (a generated pclntab and `moduledata` whose text base differs from the text section), and
    Mach-O `LC_MAIN` headers.

  The addresses, names and data in these views are invented for the tests; the repository contains no binary
  and nothing taken from one. During development the recognizers were also checked against Binary Ninja 6.0's
  analyses of programs built with these toolchains; those analyses are not part of the repository.

  Not checked against real binaries: Mach-O with `LC_UNIXTHREAD` (crt1, macOS before 10.8), Delphi and
  C++Builder, D and Nim, the KMDF and UMDF stubs, and UEFI images; their rules follow the runtime sources and
  synthetic tests only. The `dyn Fn` vtable the stripped Rust rules check follows rustc's vtable layout
  (`compiler/rustc_middle/src/ty/vtable.rs`).

## Prior art

Finding a program's own entry point behind the runtime's start-up code, and Go's `main.main` through the
function table of the Go runtime, are well-established techniques, and the projects and features below overlap
with what Main Finder does. With sincere thanks to their authors:

- IDA Pro by Hex-Rays (commercial) identifies the compiler with startup signatures applied to the entry point
  and recognizes `main()` with a per-compiler algorithm stored in its signature files, as described in
  [IDA F.L.I.R.T. Technology: Beginnings and In-Depth](https://docs.hex-rays.com/user-guide/signatures/flirt/ida-f.l.i.r.t.-technology-in-depth).
- [radare2](https://github.com/radareorg/radare2) (radareorg, LGPL-3.0) shows a program's `main` with its `iM`
  command. In ELF and PE files it recognizes the start-up code at the entry point by its byte patterns, and it
  also uses symbols and, in Mach-O files, the `LC_MAIN` load command. [Rizin](https://github.com/rizinorg/rizin)
  (rizinorg, LGPL-3.0) has this detection as well.
- [Windows Driver Analyzer](https://github.com/shareef12/driveranalyzer) by shareef12 (MIT), a Binary Ninja
  extension, takes `DriverEntry` from the compiler's start-up code at the entry point, names it, and labels the
  driver's IRP dispatch routines and the handlers of the IOCTLs it detects.
- [bn-uefi-helper](https://github.com/zznop/bn-uefi-helper) by Brandon Miller (zznop), a Binary Ninja extension
  for UEFI firmware (MIT), applies the UEFI entry point prototype to a module's entry point function and passes
  the types of `ImageHandle` and `SystemTable` on to the functions the entry point calls with them.
- Binary Ninja itself (Vector 35) detects a program's `main` when a binary is opened and navigates there instead
  of the entry point (the setting "Navigate to Programmer's Main", `ui.files.navigation.preferMain`, on by
  default, with the symbol lists `analysis.mainFunctionDetection.mainSymbols` and
  `analysis.mainFunctionDetection.exitSymbols`). Its built-in EFI Resolver names a UEFI module's entry function
  `_ModuleEntry` and applies the entry point prototype, and its bundled WARP signature libraries for C runtimes
  (such as `msvcrt.warp` and `libc6.warp`) can name start-up functions such as `__scrt_common_main_seh` and
  `__libc_start_main`. Main Finder uses those names wherever they exist.
- [GoReSym](https://github.com/mandiant/GoReSym) by Mandiant (MIT License) recovers function names and
  addresses, types, source file paths and the compiler version from Go binaries, stripped or not.
- [redress](https://github.com/goretk/redress) by the goretk project (AGPL-3.0) reconstructs symbols, types and
  packages from stripped Go binaries.
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) by the National Security Agency (Apache-2.0)
  recovers function symbols and type information from Go binaries with its Golang Symbols analyzer.
- Binary Ninja extensions restore Go function names, `main.main` among them, from the pclntab:
  [Golang Symbol Restore](https://github.com/d-we/binja-golang-symbol-restore) by Daniel Weber (MIT),
  [Golang Symbol Restore 1.18+](https://github.com/scmerrill/golang_1_18_restore_names) by Spencer Merrill
  (MIT), [GoLang binary parser](https://github.com/dipusone/golang_pclntab_parser) by Jacopo Ferrigno (MIT),
  which also recovers Go types, and [GO Loader Assist](https://github.com/f0rki/bn-goloader) by Michael Rodler
  (MIT). [Add GoReSym Info](https://github.com/xusheng6/binja-GoReSym) by Xusheng (MIT) applies GoReSym's
  results to a Binary Ninja view.
- [Go Metadata Recovery](https://github.com/y637F9QQ2x/go-recover) (MIT), another extension of this suite,
  recovers Go function names, struct types and build information in Binary Ninja. Main Finder reads only
  `main.main` and `runtime.main` from the pclntab.

Main Finder is a modest, independent helper that covers only a small part of what these tools do. In Binary
Ninja it follows the start-up call chain of the runtimes listed under "What it recognizes" from the entry point
to the program's own entry point, reports the evidence and a confidence for each result, and can name, type,
comment and tag what it finds.

No code from these projects is used; this implementation follows the public documentation and sources of the
runtimes and file formats involved: the runtime sources listed in `entry_finder/core/crt_patterns.py`, the
pclntab layout described in Go's `src/debug/gosym/pclntab.go` and `src/runtime/symtab.go` (BSD-3-Clause), the
Itanium C++ ABI and Rust symbol-mangling rules, the Microsoft PE/COFF specification, the System V ELF ABI and
`<mach-o/loader.h>`. Main Finder is not affiliated with or endorsed by Hex-Rays, the radare2 or Rizin projects,
Mandiant, the goretk project, the National Security Agency, Vector 35 or the authors of the third-party
extensions named above.

## Development

The core (`entry_finder/core`) is plain Python 3.10+ without Binary Ninja imports; `bn_adapter.py` and
`plugin.py` connect it to Binary Ninja. The tests run without Binary Ninja against a fake API in
`tests/fake_binaryninja` (whose signatures are compared with the real API sources when an installation is
found). CI runs them on Linux and Windows with Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The last command fails when the line and branch coverage of the core drops below 90%. All test data is
synthetic and generated by the tests: `tests/headers.py` writes the executable headers and Go tables, and
`tests/toolchain_views.py` and `tests/toolchain_views_pe.py` build the toolchain views (see Limitations). The
repository contains no binaries.

Opt-in environment variables:

| Variable | Effect |
|---|---|
| `MAIN_FINDER_SAMPLES` | A folder that contains `gh.exe` (the GitHub CLI): also check the pclntab reader on that whole file. |
| `BN_PYTHON_API` | The directory that contains a Binary Ninja installation's `binaryninja/` package, for the comparison of the fake API with the real one (otherwise the usual installation folders are tried; the test is skipped when none is found). |

## License

Apart from its release workflow, Main Finder bundles no third-party code or data:
`.github/workflows/release.yml` is Vector 35's, copied unchanged from
[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT License), with that license's permission
notice at the top of the file.

MIT, see [LICENSE](LICENSE).
