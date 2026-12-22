"""Human-readable output: Markdown and plain-text reports and function comments."""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple

from .models import (KIND_D_MAIN, KIND_DELPHI_MAIN, KIND_DLLMAIN, KIND_DRIVERENTRY, KIND_EFI_MAIN, KIND_GO_MAIN,
                     KIND_MAIN,
                     KIND_NIM_MAIN, KIND_RUST_MAIN, KIND_WINMAIN, KIND_WMAIN, KIND_WWINMAIN, BinaryInfo, EntryPoint)

__all__ = [
    "COMMENT_TAG",
    "KIND_LABELS",
    "MODE_ANNOTATE",
    "MODE_REPORT",
    "NOTHING_FOUND",
    "RunContext",
    "address_link",
    "best_entry",
    "comment_text",
    "describe_info",
    "kind_label",
    "markdown_report",
    "merge_comment",
    "plaintext_report",
    "strip_comment",
    "summary_line",
]

COMMENT_TAG = "[Main Finder]"
MAX_COMMENT_EVIDENCE = 6
MODE_ANNOTATE = "annotate"
MODE_REPORT = "report"
NOTHING_FOUND = "No program entry point (main, WinMain, DllMain, ...) was recognized."
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~])")

#: What each entry kind is, in words.
KIND_LABELS: Mapping[str, str] = MappingProxyType({
    KIND_MAIN: "console main",
    KIND_WMAIN: "wide console main (wmain)",
    KIND_WINMAIN: "GUI WinMain",
    KIND_WWINMAIN: "wide GUI WinMain (wWinMain)",
    KIND_DLLMAIN: "DLL entry (DllMain)",
    KIND_DRIVERENTRY: "driver entry (DriverEntry)",
    KIND_GO_MAIN: "Go main.main",
    KIND_RUST_MAIN: "Rust fn main",
    KIND_D_MAIN: "D main (_Dmain)",
    KIND_NIM_MAIN: "Nim main module",
    KIND_EFI_MAIN: "UEFI image entry",
    KIND_DELPHI_MAIN: "Delphi program block",
})

_HINTS = (
    "If Binary Ninja's entry point is not the start-up code, open the start-up function and use "
    "Main Finder > Find From Current Function (Report Only).",
    "If the search ran while the initial analysis was still running, run it again when the analysis is done.",
    "Stripped binaries with a statically linked C runtime are only partly recognized; see Limitations in the "
    "README.",
)


@dataclass(frozen=True)
class RunContext:
    """How a search ran, for the report header.

    ``mode`` is :data:`MODE_ANNOTATE` or :data:`MODE_REPORT` ("" when unknown),
    ``threshold`` the minimum confidence for annotation, ``root`` where the
    search started, ``stored`` a line about stored results (Show Last Results)
    and ``binary`` the header line when no :class:`BinaryInfo` is at hand.
    """

    mode: str = ""
    threshold: Optional[float] = None
    root: str = ""
    stored: str = ""
    binary: str = ""
    links: bool = True
    hints: Tuple[str, ...] = _HINTS


def _one_line(text: str) -> str:
    return " ".join(str(text).split())


def _md(text: str) -> str:
    """Escape Markdown syntax in ``text`` and fold it onto one line."""
    return _MARKDOWN_SPECIAL.sub(r"\\\1", _one_line(text))


def _code(text: str) -> str:
    """Text for an inline code span (backticks cannot be escaped there)."""
    return _one_line(text).replace("`", "'")


def kind_label(kind: str) -> str:
    """The readable name of an entry kind (``console main``, ``GUI WinMain`` ...)."""
    return KIND_LABELS.get(kind, kind)


def address_link(address: int, links: bool = True) -> str:
    """An address as a Binary Ninja report link (clicking it navigates there) or a code span."""
    if not links:
        return f"`{address:#x}`"
    return f"[{address:#x}](binaryninja://?expr={address:#x})"


def best_entry(entries: Sequence[EntryPoint]) -> Optional[EntryPoint]:
    """The program's own entry point among ``entries`` (best first): the language-level entry derived from the top one."""
    if not entries:
        return None
    current = entries[0]
    seen = {current.addr}
    while True:
        child = next((e for e in entries if e.parent == current.addr and e.addr not in seen), None)
        if child is None:
            return current
        seen.add(child.addr)
        current = child


def describe_info(info: BinaryInfo) -> str:
    """One line describing the executable header."""
    if info.format == "unknown":
        return "unknown format"
    parts = [info.format.upper() if info.format != "macho" else "Mach-O"]
    if info.bits:
        parts.append(f"{info.bits}-bit")
    if info.machine:
        parts.append(info.machine)
    if info.image_type != "unknown":
        parts.append(info.image_type)
    if info.clr:
        parts.append("(.NET, mixed-mode)" if info.clr_native_entry is not None else "(.NET)")
    text = " ".join(parts)
    details = []
    if info.subsystem:
        details.append(f"subsystem {info.subsystem}")
    if info.interpreter:
        details.append(f"interpreter {info.interpreter}")
    if info.entry is not None:
        details.append(f"header entry {info.entry:#x}")
    if info.main is not None:
        details.append(f"LC_MAIN {info.main:#x}")
    return text + (" (" + ", ".join(details) + ")" if details else "")


def summary_line(entry: EntryPoint) -> str:
    return (f"{entry.name} ({kind_label(entry.kind)}) at {entry.addr:#x}, confidence {entry.confidence:.2f}, "
            f"{entry.pattern}")


def comment_text(entry: EntryPoint) -> str:
    """The comment written at a found entry point; every line starts with :data:`COMMENT_TAG`."""
    runtime = entry.crt or "unknown runtime"
    recognizer = entry.pattern or "unknown recognizer"
    lines = [f"{COMMENT_TAG} {entry.name}: the {kind_label(entry.kind)}, found by the {recognizer} recognizer "
             f"({runtime}), confidence {entry.confidence:.2f}"]
    for line in entry.evidence[:MAX_COMMENT_EVIDENCE]:
        lines.append(f"{COMMENT_TAG}   {_one_line(line)}")
    if entry.alternatives:
        lines.append(f"{COMMENT_TAG}   other candidates: " + ", ".join(f"{a:#x}" for a in entry.alternatives))
    return "\n".join(lines)


def strip_comment(existing: object) -> str:
    """``existing`` without the lines this plugin wrote."""
    if not isinstance(existing, str):
        return ""
    kept = [line for line in existing.splitlines() if not line.startswith(COMMENT_TAG)]
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept)


def merge_comment(existing: object, text: str) -> str:
    """Replace this plugin's earlier lines in ``existing`` by ``text``; other text is kept."""
    kept = strip_comment(existing)
    return f"{kept}\n{text}" if kept else text


def _prototype_text(entry: EntryPoint) -> str:
    if entry.prototype:
        return entry.prototype
    return ""


def _entry_rows(entries: Sequence[EntryPoint], links: bool) -> List[str]:
    rows = ["| Name | Kind | Address | Confidence | Runtime | Name before |", "|---|---|---|---|---|---|"]
    for entry in entries:
        before = _md(entry.current_name) if entry.current_name else "-"
        rows.append(f"| {_md(entry.name)} | {_md(kind_label(entry.kind))} | {address_link(entry.addr, links)} | "
                    f"{entry.confidence:.2f} | {_md(entry.crt) or '-'} | {before} |")
    return rows


def _context_lines(context: Optional[RunContext]) -> List[str]:
    if context is None:
        return []
    lines = []
    if context.stored:
        lines.append(context.stored)
    if context.binary:
        lines.append(f"Binary: {context.binary}")
    threshold = f"{context.threshold:.2f}" if context.threshold is not None else ""
    if context.mode == MODE_ANNOTATE:
        lines.append(f"Mode: find and annotate (results with a confidence of at least {threshold} are annotated)"
                     if threshold else "Mode: find and annotate")
    elif context.mode == MODE_REPORT:
        lines.append("Mode: report only (nothing in the view was changed)")
    if context.root:
        lines.append(f"Search started at {context.root}")
    return lines


def _below_title(context: Optional[RunContext]) -> str:
    if context is not None and context.threshold is not None:
        return f"Below the confidence threshold ({context.threshold:.2f})"
    return "Below the confidence threshold"


_BELOW_HINT = ("Not annotated. To annotate one of them, go to it and use Main Finder > Annotate Current Function "
               "As..., or lower the entry_finder.minConfidence setting.")


#: The report line for a .NET image whose CLR header names native code as its entry point.
_MIXED_MODE = ("This is a mixed-mode .NET assembly (C++/CLI): its CLR header names native code, not a managed "
               "method, as the entry point (mixed-mode: native entry point at {where}).")


def markdown_report(entries: Sequence[EntryPoint], *, title: str = "Main Finder", below: Sequence[EntryPoint] = (),
                    info: Optional[BinaryInfo] = None, notes: Iterable[str] = (),
                    changes: Iterable[str] = (), context: Optional[RunContext] = None) -> str:
    """Markdown report: how the search ran, a table of results, the evidence of each, and notes."""
    links = context.links if context is not None else False
    lines = [f"# {_md(title)}", ""]
    header = _context_lines(context)
    if info is not None:
        header.insert(0, f"Binary: {describe_info(info)}")
    for line in header:
        lines += [_md(line), ""]
    if entries:
        best = best_entry(entries)
        if len(entries) > 1 and best is not None:
            lines += [f"Program entry point: **{_md(best.name)}** ({_md(kind_label(best.kind))}) at "
                      f"{address_link(best.addr, links)}", ""]
        lines += _entry_rows(entries, links) + [""]
        for entry in entries:
            lines += [f"## {_md(entry.name)} at {address_link(entry.addr, links)}", ""]
            text = _prototype_text(entry)
            lines.append(f"- Prototype: `{_code(text)}`" if text
                         else "- Prototype: not applied (this language allows several signatures)")
            lines.append(f"- Recognizer: {_md(entry.pattern or '-')}")
            lines += [f"- {_md(line)}" for line in entry.evidence]
            if entry.alternatives:
                lines.append("- Other candidates: " + ", ".join(address_link(a, links) for a in entry.alternatives))
            lines.append("")
    else:
        lines += [NOTHING_FOUND, ""]  # plain text without Markdown syntax
        if info is not None and info.clr and info.clr_native_entry is not None:
            head, tail = (_md(part) for part in _MIXED_MODE.split("{where}"))
            lines += [head + " " + address_link(info.clr_native_entry, links) + tail, ""]  # _md drops edge spaces
        elif info is not None and info.clr:
            token = f" (token {info.clr_entry:#010x})" if info.clr_entry is not None else ""
            lines += [_md(f"This is a .NET assembly: its real entry point is a managed method{token}, which a "
                          "managed-code tool (ILSpy, dnSpy) shows; the native entry point is only the "
                          "_CorExeMain/_CorDllMain stub."), ""]
        if context is not None and context.hints:
            lines += ["What to try:", ""] + [f"- {_md(hint)}" for hint in context.hints] + [""]
    if below:
        lines += [f"## {_md(_below_title(context))}", "", _md(_BELOW_HINT), ""] + _entry_rows(below, links) + [""]
    changes = list(changes)
    if changes:
        lines += ["## Changes", ""] + [f"- {_md(line)}" for line in changes] + [""]
    notes = list(notes)
    if notes:
        lines += ["## Notes", ""] + [f"- {_md(line)}" for line in notes] + [""]
    return "\n".join(lines).rstrip() + "\n"


def plaintext_report(entries: Sequence[EntryPoint], *, title: str = "Main Finder",
                     below: Sequence[EntryPoint] = (), info: Optional[BinaryInfo] = None,
                     notes: Iterable[str] = (), changes: Iterable[str] = (),
                     context: Optional[RunContext] = None) -> str:
    """The same content as :func:`markdown_report` without markup."""
    lines = [_one_line(title), "=" * len(_one_line(title))]
    if info is not None:
        lines.append(f"Binary: {describe_info(info)}")
    lines += _context_lines(context)
    if entries:
        best = best_entry(entries)
        if len(entries) > 1 and best is not None:
            lines.append(f"Program entry point: {best.name} ({kind_label(best.kind)}) at {best.addr:#x}")
        for entry in entries:
            text = _prototype_text(entry) or "not applied (this language allows several signatures)"
            lines += ["", summary_line(entry), f"  prototype: {_one_line(text)}"]
            lines += [f"  - {_one_line(line)}" for line in entry.evidence]
            if entry.alternatives:
                lines.append("  other candidates: " + ", ".join(f"{a:#x}" for a in entry.alternatives))
    else:
        lines += ["", NOTHING_FOUND]
        if info is not None and info.clr and info.clr_native_entry is not None:
            lines.append(_MIXED_MODE.format(where=f"{info.clr_native_entry:#x}"))
        elif info is not None and info.clr:
            lines.append("This is a .NET assembly: its real entry point is a managed method.")
        if context is not None and context.hints:
            lines += ["What to try:"] + [f"  - {hint}" for hint in context.hints]
    if below:
        lines += ["", _below_title(context) + ":", "  " + _BELOW_HINT] + [f"  {summary_line(e)}" for e in below]
    changes = list(changes)
    if changes:
        lines += ["", "Changes:"] + [f"  - {_one_line(line)}" for line in changes]
    notes = list(notes)
    if notes:
        lines += ["", "Notes:"] + [f"  - {_one_line(line)}" for line in notes]
    return "\n".join(lines).rstrip() + "\n"
