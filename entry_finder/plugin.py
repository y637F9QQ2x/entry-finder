"""Plugin registration (commands and settings) and the command implementations."""

from __future__ import annotations

import functools
import json
import math
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.models import KIND_D_MAIN, KIND_DELPHI_MAIN, KIND_RUST_MAIN, KINDS, EntryPoint
from .core.prototypes import canonical_name, prototype
from .core.report import (MODE_ANNOTATE, MODE_REPORT, RunContext, describe_info, kind_label, markdown_report,
                          plaintext_report, summary_line)
from .core.serialize import MAX_LINE, MAX_LINES, SearchRecord, dumps_record

__all__ = [
    "COMMANDS",
    "MENU",
    "SETTINGS",
    "SETTINGS_GROUP",
    "FindTask",
    "Options",
    "annotate_current_function",
    "export_results",
    "find_and_annotate",
    "find_from_function",
    "find_from_function_report_only",
    "find_report_only",
    "register",
    "show_last_results",
]

MENU = "Main Finder"
SETTINGS_GROUP = "entry_finder"
ANALYSIS_POLL = 0.25   # seconds between checks while Binary Ninja's analysis is still running
MAX_SESSION_RECORDS = 32

_REGISTERED = False
_LOCK = threading.Lock()
_RUNNING: Set[Any] = set()
_SESSION: Dict[Any, Tuple[str, SearchRecord]] = {}

_NOT_PROJECT_OR_RESOURCE = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("minConfidence", {
        "title": "Minimum confidence",
        "type": "number",
        "default": 0.5,
        "minValue": 0,
        "maxValue": 1,
        "precision": 2,
        "description": ("Results with a lower confidence (0-1) are listed in the report, under 'Below the "
                        "confidence threshold', but not annotated."),
    }),
    ("renameFunctions", {
        "title": "Rename functions",
        "type": "boolean",
        "default": True,
        "description": ("Give found functions their canonical name (main, WinMain, DllMain, DriverEntry, "
                        "main.main, rust_main, ...) while they still have an analysis-generated name such as "
                        "sub_401000."),
    }),
    ("applyPrototypes", {
        "title": "Apply prototypes",
        "type": "boolean",
        "default": True,
        "description": "Set the documented C prototype on found functions that have no user type yet.",
    }),
    ("addComments", {
        "title": "Add comments",
        "type": "boolean",
        "default": True,
        "description": ("Write a function comment with the evidence; earlier Main Finder lines are replaced, "
                        "other comment text is kept."),
    }),
    ("addTags", {
        "title": "Add tags",
        "type": "boolean",
        "default": True,
        "description": "Add a 'Main Finder' function tag to found functions, so that they are listed in the Tags view.",
    }),
    ("navigateToResult", {
        "title": "Go to the result",
        "type": "boolean",
        "default": True,
        "description": "After a search, move the view to the program entry point that was found.",
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after each search.",
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    min_confidence: float = 0.5
    rename: bool = True
    prototypes: bool = True
    comments: bool = True
    show_report: bool = True
    tags: bool = True
    navigate: bool = True

    @classmethod
    def from_settings(cls, bv: Any = None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str) -> Any:
            # An unregistered key would make Binary Ninja return a type default (False, 0), not ours.
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:
                return _DEFAULTS[name]

        try:
            confidence = float(read("minConfidence", "get_double"))
        except (TypeError, ValueError):
            confidence = float(_DEFAULTS["minConfidence"])
        if not math.isfinite(confidence):
            confidence = float(_DEFAULTS["minConfidence"])
        confidence = min(1.0, max(0.0, confidence))
        return cls(min_confidence=confidence, rename=bool(read("renameFunctions", "get_bool")),
                   prototypes=bool(read("applyPrototypes", "get_bool")),
                   comments=bool(read("addComments", "get_bool")), show_report=bool(read("showReport", "get_bool")),
                   tags=bool(read("addTags", "get_bool")), navigate=bool(read("navigateToResult", "get_bool")))


# --------------------------------------------------------------------------- per-view state


def _view_key(bv: Any) -> Any:
    # A view hashes by its core handle's address, which a view opened later can reuse; the file session id
    # tells such views apart.
    try:
        session = getattr(getattr(bv, "file", None), "session_id", None)
    except Exception:
        session = None
    session = session if isinstance(session, int) and not isinstance(session, bool) else None
    try:
        return ("view", hash(bv), session)
    except TypeError:
        return ("id", id(bv))


def _claim(bv: Any) -> bool:
    """Mark a search as running for ``bv``; False when one already runs."""
    key = _view_key(bv)
    with _LOCK:
        if key in _RUNNING:
            return False
        _RUNNING.add(key)
        return True


def _release(bv: Any) -> None:
    with _LOCK:
        _RUNNING.discard(_view_key(bv))


def _remember(bv: Any, record: SearchRecord, where: str) -> None:
    key = _view_key(bv)
    with _LOCK:
        _SESSION.pop(key, None)  # re-inserted below: the newest search is the last to be evicted
        if len(_SESSION) >= MAX_SESSION_RECORDS:
            _SESSION.pop(next(iter(_SESSION)))
        _SESSION[key] = (where, record)


def _last_record(bv: Any) -> Tuple[Optional[SearchRecord], str]:
    """The newest search of this view: from this session, else from the database."""
    with _LOCK:
        session = _SESSION.get(_view_key(bv))
    if session is not None and session[1].view in ("", _record_line(_view_name(bv))):
        return session[1], session[0]
    record = adapter.load_record(bv)
    return record, "saved in the database"


def _view_name(bv: Any) -> str:
    filename = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    return filename.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _record_line(text: object) -> str:
    """One line a SearchRecord accepts: NUL removed, at most MAX_LINE characters."""
    line = str(text).replace("\x00", "")
    return line if len(line) <= MAX_LINE else line[:MAX_LINE - 3] + "..."


def _record_lines(lines: List[str], what: str) -> Tuple[str, ...]:
    """At most MAX_LINES record lines; when there are more, the last one says how many were left out."""
    if len(lines) <= MAX_LINES:
        return tuple(_record_line(line) for line in lines)
    omitted = len(lines) - (MAX_LINES - 1)
    adapter.log("warn", f"the stored search keeps {MAX_LINES - 1} of {len(lines)} {what}; the search's own report "
                        "lists all of them")
    return tuple(_record_line(line) for line in lines[:MAX_LINES - 1]) + (
        f"{omitted} further {what} omitted from the stored search",)


def _tell(text: str, *, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=error)


# --------------------------------------------------------------------------- the search task


class FindTask(bn.BackgroundTaskThread):
    """Search the view for program entry points; optionally annotate them; report."""

    def __init__(self, bv: Any, *, root_function: Any = None, annotate: bool = True,
                 options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: searching", True)
        self.bv = bv
        self.root_function = root_function
        self.annotate = annotate
        self.options = options or Options.from_settings(bv)
        self.accepted: List[EntryPoint] = []
        self.below: List[EntryPoint] = []
        self.summary: Optional[adapter.ApplySummary] = None
        self.analysis: Optional[adapter.ViewAnalysis] = None
        self.record: Optional[SearchRecord] = None
        self.completed = False
        self.owns_view = False

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            adapter.log("error", f"search failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"The search failed: {exc}\n\nThe log has the details.", error=True)
        finally:
            if self.owns_view:
                _release(self.bv)

    def _wait_for_analysis(self) -> List[str]:
        state = adapter.analysis_state(self.bv)
        while adapter.analysis_busy(state) and not self.cancelled:
            self.progress = f"{MENU}: waiting for Binary Ninja's analysis to finish"
            time.sleep(ANALYSIS_POLL)
            state = adapter.analysis_state(self.bv)
        self.progress = f"{MENU}: searching"
        if state in ("InitialState", "HoldState"):
            return [f"Binary Ninja's analysis has not run ({state}), so functions may be missing; run the search "
                    "again after the analysis"]
        return []

    def _cancelled_feedback(self, kept: int = 0) -> None:
        text = "The search was cancelled; nothing was changed."
        if kept:
            text = (f"The search was cancelled; {kept} function(s) created to follow the start-up code were kept, "
                    "since this view cannot revert undo actions.")
        adapter.log("warn", text)
        if adapter.ui_enabled():
            adapter.show_message(MENU, text)

    def _split(self, analysis: adapter.ViewAnalysis, threshold: float) -> None:
        self.analysis = analysis
        self.accepted = [e for e in analysis.report.entries if e.confidence >= threshold]
        self.below = [e for e in analysis.report.entries if e.confidence < threshold]

    def _root_label(self, analysis: adapter.ViewAnalysis) -> str:
        if analysis.root is None or not analysis.root.known:
            return ""
        which = "the current function" if self.root_function is not None else "the entry function"
        return f"{analysis.root.label()}, {which}"

    def _run(self) -> None:
        notes = self._wait_for_analysis()
        if self.cancelled:
            self._cancelled_feedback()
            return
        threshold = self.options.min_confidence
        changes: List[str] = []
        if self.annotate:
            # One undo step for everything an annotating search changes: the user functions the walk
            # creates to follow code pointers and the annotation itself.  Without an annotation (cancelled,
            # or nothing reached the threshold) the step is reverted, so the view is left as it was.
            with adapter.undo_group(self.bv) as group:
                analysis = adapter.analyze_view(self.bv, root_function=self.root_function,
                                                cancelled=lambda: self.cancelled, create_functions=True)
                self._split(analysis, threshold)
                cancelled = self.cancelled
                if cancelled or not self.accepted:
                    group.discard()
                else:
                    self.progress = f"{MENU}: annotating {len(self.accepted)} entry point(s)"
                    self.summary = adapter.apply_entry_points(
                        self.bv, self.accepted, rename=self.options.rename, prototypes=self.options.prototypes,
                        comments=self.options.comments, tags=self.options.tags, thumb=analysis.thumb, undo=False)
            created = [f"created a user function at {a:#x} to follow the start-up code" for a in analysis.created]
            if group.discarded and not group.reverted:
                changes += [line + " (it could not be undone: this view cannot revert undo actions)"
                            for line in created]
            elif not group.discarded:
                changes += created
            if cancelled:
                self._cancelled_feedback(kept=len(changes))
                return
            if self.summary is not None:
                changes += self.summary.changes
            if group.reverted and created:
                notes.append("the function(s) created to follow the start-up code were removed again, since "
                             "nothing was annotated: " + ", ".join(f"{a:#x}" for a in analysis.created))
            if not changes:
                changes.append("No changes were needed." if self.accepted
                               else "Nothing was annotated: no result reached the confidence threshold.")
        else:
            analysis = adapter.analyze_view(self.bv, root_function=self.root_function,
                                            cancelled=lambda: self.cancelled)
            if self.cancelled:
                self._cancelled_feedback()
                return
            self._split(analysis, threshold)
        entries = analysis.report.entries
        notes += list(analysis.notes) + list(analysis.report.notes) + list(analysis.info.notes)
        mode = MODE_ANNOTATE if self.annotate else MODE_REPORT
        root = _record_line(self._root_label(analysis))
        try:
            self.record = SearchRecord(entries=tuple(entries), mode=mode, threshold=threshold, root=root,
                                       binary=_record_line(describe_info(analysis.info)),
                                       notes=_record_lines(notes, "notes"),
                                       changes=_record_lines(changes, "changes"),
                                       view=_record_line(_view_name(self.bv)))
        except ParseError as exc:
            # The annotation (if any) is already committed: report it even when the search cannot be recorded.
            adapter.log("warn", f"the search could not be recorded, so Show Last Results will not show it: {exc}")
            self.record = None
        if self.record is not None:
            if self.annotate:
                stored = adapter.store_record(self.bv, self.record)
                _remember(self.bv, self.record, "saved in the database" if stored else "kept for this session only")
            else:
                _remember(self.bv, self.record, "kept for this session only (report-only searches are not saved)")
        found = "; ".join(summary_line(e) for e in self.accepted) or "no entry point above the threshold"
        adapter.log("info", f"{len(entries)} entry point(s), {analysis.functions_read} function(s) read: {found}")
        if self.options.show_report:
            title = f"{MENU}: {_view_name(self.bv)}"
            context = RunContext(mode=mode, threshold=threshold, root=root)
            adapter.show_report(self.bv, title,
                                markdown_report(self.accepted, title=title, below=self.below, info=analysis.info,
                                                notes=notes, changes=changes, context=context),
                                plaintext_report(self.accepted, title=title, below=self.below, info=analysis.info,
                                                 notes=notes, changes=changes, context=context))
        best = analysis.report.best
        if self.options.navigate and best is not None and best in self.accepted and adapter.ui_enabled():
            adapter.navigate(self.bv, best.addr)
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable[..., Any]) -> Callable[..., bool]:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _start(bv: Any, *, root_function: Any = None, annotate: bool) -> Optional[FindTask]:
    if not _claim(bv):
        _tell("A Main Finder search is already running for this view. Wait for it to finish, or cancel it in "
              "the status bar.")
        return None
    try:
        task = FindTask(bv, root_function=root_function, annotate=annotate)
        task.owns_view = True
        task.start()
    except Exception:
        _release(bv)
        raise
    return task


def find_and_annotate(bv: Any) -> Optional[FindTask]:
    """Command: search from the entry point and annotate what was found (see the settings)."""
    return _start(bv, annotate=True)


def find_report_only(bv: Any) -> Optional[FindTask]:
    """Command: search from the entry point and only report; the view and its database are not changed."""
    return _start(bv, annotate=False)


def find_from_function(bv: Any, func: Any) -> Optional[FindTask]:
    """Command: treat the current function as the start-up code and annotate (for example a misdetected entry)."""
    return _start(bv, root_function=func, annotate=True)


def find_from_function_report_only(bv: Any, func: Any) -> Optional[FindTask]:
    """Command: treat the current function as the start-up code and only report."""
    return _start(bv, root_function=func, annotate=False)


#: Kinds offered by Annotate Current Function As..., in menu order.
MANUAL_KINDS: Tuple[str, ...] = KINDS


def _manual_prototype(kind: str) -> str:
    return "" if kind in (KIND_RUST_MAIN, KIND_D_MAIN, KIND_DELPHI_MAIN) else prototype(kind)


def annotate_current_function(bv: Any, func: Any) -> Optional[adapter.ApplySummary]:
    """Command: name, type, comment and tag the current function as a program entry point of a chosen kind."""
    start = getattr(func, "start", None)
    if not isinstance(start, int):
        raise ValueError("the current function has no start address")
    choices = [f"{canonical_name(kind)} - {kind_label(kind)}" for kind in MANUAL_KINDS]
    picked = bn.get_choice_input(f"Annotate the function at {start:#x} as:", MENU, choices)
    if not isinstance(picked, int) or not 0 <= picked < len(MANUAL_KINDS):
        return None
    kind = MANUAL_KINDS[picked]
    entry = EntryPoint(addr=start, kind=kind, name=canonical_name(kind), prototype=_manual_prototype(kind),
                       confidence=1.0, crt="chosen by the user", pattern="manual",
                       current_name=adapter._text(getattr(func, "name", None)),
                       evidence=("chosen with Main Finder > Annotate Current Function As...",))
    if not _claim(bv):
        _tell("A Main Finder search is running for this view. Wait for it to finish, or cancel it, before "
              "annotating.")
        return None
    try:
        options = Options.from_settings(bv)
        summary = adapter.apply_entry_points(bv, [entry], rename=options.rename, prototypes=options.prototypes,
                                             comments=options.comments, tags=options.tags)
    finally:
        _release(bv)
    done = "; ".join(summary.changes) or "nothing needed to change"
    _tell(f"Annotated {start:#x} as {entry.name} ({kind_label(kind)}): {done}.")
    return summary


def _stored_line(record: SearchRecord, where: str) -> str:
    return f"Results of the last search of {record.view or 'this view'} ({where})"


def show_last_results(bv: Any) -> Optional[str]:
    """Command: show the newest search of this view again (this session's, or the one saved in the database)."""
    record, where = _last_record(bv)
    title = f"{MENU}: last results for {_view_name(bv)}"
    if record is None:
        _tell("No stored results for this view yet. Run 'Find main/WinMain/DllMain and Annotate' (saved in the "
              "database) or one of the report-only searches (kept for this session).")
        return None
    context = RunContext(mode=record.mode, threshold=record.threshold, root=record.root,
                         stored=_stored_line(record, where), binary=record.binary)
    markdown = markdown_report(list(record.accepted), title=title, below=list(record.below), notes=record.notes,
                               changes=record.changes, context=context)
    adapter.show_report(bv, title, markdown,
                        plaintext_report(list(record.accepted), title=title, below=list(record.below),
                                         notes=record.notes, changes=record.changes, context=context))
    return markdown


def export_results(bv: Any) -> Optional[str]:
    """Command: write the newest search of this view to a JSON file (an ``entry-finder/2`` document)."""
    record, _where = _last_record(bv)
    if record is None:
        _tell("There are no results to export yet: run a search first.")
        return None
    default = f"{_view_name(bv)}.main-finder.json"
    path = bn.get_save_filename_input("Export Main Finder results", "JSON files (*.json)", default)
    if isinstance(path, bytes):
        path = path.decode("utf-8", "replace")
    if not path:
        return None
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(dumps_record(record))
    _tell(f"Exported {len(record.entries)} result(s) to {path}.")
    return path


def _has_view(bv: Any) -> bool:
    return bv is not None


def _has_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("register", "Find main/WinMain/DllMain and Annotate",
     "Follow the C runtime from the entry point to the program's own entry point (main, WinMain, DllMain, "
     "DriverEntry, Go/Rust main, ...); rename, type, comment and tag it", find_and_annotate, _has_view),
    ("register", "Find main/WinMain/DllMain (Report Only)",
     "Follow the C runtime from the entry point and only report what was found; the view is not changed",
     find_report_only, _has_view),
    ("register_for_function", "Find and Annotate From Current Function",
     "Treat the current function as the start-up code, follow it to the program's entry point and annotate it",
     find_from_function, _has_function),
    ("register_for_function", "Find From Current Function (Report Only)",
     "Treat the current function as the start-up code and only report what was found",
     find_from_function_report_only, _has_function),
    ("register_for_function", "Annotate Current Function As...",
     "Name, type, comment and tag the current function as main, WinMain, DllMain, DriverEntry, ...",
     annotate_current_function, _has_function),
    ("register", "Show Last Results",
     "Show the newest search of this view again (this session's, or the one saved in the database)",
     show_last_results, _has_view),
    ("register", "Export Last Results as JSON...",
     "Save the newest search of this view as a JSON file", export_results, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
