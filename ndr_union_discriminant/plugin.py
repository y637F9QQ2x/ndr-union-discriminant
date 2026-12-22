"""Plugin registration (commands, settings) and the command implementations.

Every command that scans the view runs as a cancellable background task.  The
audit of a view is kept for the session (``bv.session_data``), so a second
command does not scan again; it is dropped when the view's segments or a
setting that affects the scan changes, and when the view's bytes are written,
inserted or removed (a data notification watches for that; a view that cannot
register one is not cached).  Only one task runs per view at a time.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import AnalysisCancelled
from .core.report import (export_json, markdown_report, metadata_summary, metadata_truncation_warning,
                          plaintext_report, union_comment)
from .core.unions import Audit, AuditOptions, scan_space

__all__ = ["MENU", "SETTINGS_GROUP", "AuditTask", "CommentTask", "ExportTask", "Options", "RemoveCommentsTask",
           "register"]

MENU = "NDR Union Discriminant Auditor"
SETTINGS_GROUP = "ndr_union_discriminant"
CACHE_KEY = "ndr_union_discriminant.audit"
WATCH_KEY = "ndr_union_discriminant.watch"
JSON_NAME = "ndr-union-discriminant.json"

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("scanAllSections", {
        "title": "Scan executable sections too",
        "type": "boolean",
        "default": False,
        "description": ("Also scan executable sections for NDR unions. Type format strings live in the data "
                        "sections, so this is off by default; turn it on for images whose format strings were "
                        "placed in a code section."),
    }),
    ("reportScalarUnions", {
        "title": "Report scalar-only unions",
        "type": "boolean",
        "default": False,
        "description": ("Also report unions whose arms are all scalars and that carry no other signal. Off by "
                        "default so the report lists only unions with a pointer, aggregate, mixed, missing-default "
                        "or client-settable-switch signal."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after a command.",
        "ignore": ["SettingsProjectScope", "SettingsResourceScope"],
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
    scan_all_sections: bool = False
    report_scalar_unions: bool = False
    show_report: bool = True

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str) -> bool:
            try:
                if not settings.contains(_key(name)):
                    return bool(_DEFAULTS[name])
                return bool(settings.get_bool(_key(name), bv))
            except Exception:  # API differences: fall back to the default
                return bool(_DEFAULTS[name])

        return cls(scan_all_sections=read("scanAllSections"), report_scalar_unions=read("reportScalarUnions"),
                   show_report=read("showReport"))

    def audit_options(self) -> AuditOptions:
        return AuditOptions(scan_all_sections=self.scan_all_sections,
                            report_scalar_unions=self.report_scalar_unions)


def _leaf(raw: object) -> str:
    return str(raw or "").replace("\\", "/").rsplit("/", 1)[-1]


def _file_name(bv) -> str:
    metadata = getattr(bv, "file", None)
    try:
        shown = _leaf(getattr(metadata, "display_name", ""))  # a core call: it may fail
    except Exception:
        shown = ""
    return shown or _leaf(getattr(metadata, "filename", "")) or "view"


def _title(bv) -> str:
    return f"{MENU}: {_file_name(bv)}"


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


# --------------------------------------------------------------------------- per-view state


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _layout_key(bv, options: Options) -> Tuple:
    segments = tuple((s.start, s.end) for s in (getattr(bv, "segments", None) or []))
    return (getattr(bv, "start", 0), getattr(bv, "end", 0), segments, options.audit_options())


def _session(bv) -> Optional[Dict]:
    data = getattr(bv, "session_data", None)
    return data if isinstance(data, dict) else None


def cached_audit(bv, options: Options) -> Optional[Audit]:
    data = _session(bv)
    entry = data.get(CACHE_KEY) if data is not None else None
    if not entry or entry[0] != _layout_key(bv, options):
        return None
    return entry[1]


_NOTIFICATION_BASE = getattr(bn, "BinaryDataNotification", object)


class _CacheInvalidator(_NOTIFICATION_BASE):  # type: ignore[misc, valid-type]
    """Drops the cached audit of a view when its bytes change (a patch, a write, an insert or a removal)."""

    def __init__(self) -> None:
        updates = getattr(getattr(bn, "NotificationType", None), "BinaryDataUpdates", None)
        if _NOTIFICATION_BASE is not object and updates is not None:
            super().__init__(updates)  # only the byte-change callbacks, not every analysis event
        elif _NOTIFICATION_BASE is not object:
            super().__init__()
        self.generation = 0  # bumped on every byte change, so a scan that raced a write is not cached

    def _drop(self, view) -> None:
        self.generation += 1
        data = _session(view)
        if data is not None:
            data.pop(CACHE_KEY, None)

    def data_written(self, view, offset: int, length: int) -> None:
        self._drop(view)

    def data_inserted(self, view, offset: int, length: int) -> None:
        self._drop(view)

    def data_removed(self, view, offset: int, length: int) -> None:
        self._drop(view)


def _watch(bv) -> Optional[_CacheInvalidator]:
    """The cache invalidator registered on ``bv`` (registered once); ``None`` when the view cannot report byte
    changes, in which case nothing is cached."""
    data = _session(bv)
    if data is None:
        return None
    watcher = data.get(WATCH_KEY)
    if isinstance(watcher, _CacheInvalidator):
        return watcher
    register_notification = getattr(bv, "register_notification", None)
    if _NOTIFICATION_BASE is object or not callable(register_notification):
        return None
    try:
        watcher = _CacheInvalidator()
        register_notification(watcher)
    except Exception as exc:
        adapter.log("debug", f"could not watch the view for byte changes: {exc}")
        return None
    try:
        data[WATCH_KEY] = watcher
    except Exception as exc:  # the session store is an optimization only
        adapter.log("debug", f"could not cache the audit: {exc}")
        unregister = getattr(bv, "unregister_notification", None)
        if callable(unregister):
            try:
                unregister(watcher)
            except Exception:
                pass
        return None
    return watcher


def _cache(bv, options: Options, audit: Audit, watcher: Optional[_CacheInvalidator] = None,
           generation: int = 0) -> None:
    data = _session(bv)
    if data is not None and watcher is not None and watcher.generation == generation:
        try:
            data[CACHE_KEY] = (_layout_key(bv, options), audit)
        except Exception as exc:  # the session store is an optimization only
            adapter.log("debug", f"could not cache the audit: {exc}")


def _launch(bv, task: "_Task") -> Optional["_Task"]:
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _notify(f"{MENU} is already running on {_file_name(bv)}. Wait for it to finish (or cancel it in the status "
                "bar) and try again.", level="warn")
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.guard: Optional[object] = None
        self.completed = False
        self.audit: Optional[Audit] = None

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._run()
        except AnalysisCancelled:
            adapter.log("warn", "cancelled")
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _analyze(self) -> Audit:
        audit = cached_audit(self.bv, self.options)
        if audit is None:
            self._progress("Reading the view")
            watcher = _watch(self.bv)  # before the read, so a write during the scan keeps it out of the cache
            generation = watcher.generation if watcher is not None else 0
            coverage: List[str] = []
            space = adapter.address_space_from_view(self.bv, warnings=coverage, progress=self._progress,
                                                    cancelled=self._cancelled)
            audit = scan_space(space, self.options.audit_options(), section_name=adapter.section_namer(self.bv),
                               progress=self._progress, should_cancel=self._cancelled)
            if coverage:  # a segment was skipped or read short: the scan is partial
                audit.coverage_capped = True
                audit.warnings.extend(coverage)
            _cache(self.bv, self.options, audit, watcher, generation)
        for warning in audit.warnings:
            adapter.log("warn", warning)
        self.audit = audit
        summary = metadata_summary(audit)
        if summary.get("entries_truncated"):
            adapter.log("warn", metadata_truncation_warning(len(audit.findings)))
        adapter.store_summary(self.bv, summary)
        return audit

    def _report(self, audit: Audit) -> None:
        if not self.options.show_report:
            return
        title = _title(self.bv)
        name = _file_name(self.bv)
        adapter.show_report(self.bv, title, markdown_report(audit, title, name), plaintext_report(audit, title, name))


class AuditTask(_Task):
    """Scan the view and report; makes no change to the view."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "auditing NDR unions", options)

    def _run(self) -> None:
        audit = self._analyze()
        text = f"{_file_name(self.bv)}: {len(audit.findings)} NDR union findings ({audit.unions_decoded} decoded)"
        if not audit.findings:
            _notify(f"No NDR unions were flagged in {_file_name(self.bv)} "
                    f"({audit.unions_decoded} unions decoded).", level="warn" if audit.unions_decoded else "info")
        else:
            adapter.log("info", text)
        self._report(audit)
        self.completed = True


class CommentTask(_Task):
    """Scan the view and place a comment on each flagged union, in one undo step."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "commenting flagged unions", options)
        self.commented = 0

    def _run(self) -> None:
        audit = self._analyze()
        if not audit.findings:
            _notify(f"No NDR unions were flagged in {_file_name(self.bv)}; nothing was commented.", level="warn")
            self._report(audit)
            self.completed = True
            return
        self.commented = adapter.comment_findings(self.bv, audit.findings, union_comment,
                                                  progress=self._progress, cancelled=self._cancelled)
        _notify(f"{_file_name(self.bv)}: commented {self.commented} of {len(audit.findings)} flagged NDR unions.")
        self._report(audit)
        self.completed = True


class ExportTask(_Task):
    """Scan the view and write the findings as JSON."""

    def __init__(self, bv, path: str, options: Optional[Options] = None) -> None:
        super().__init__(bv, "exporting", options)
        self.path = path

    def _run(self) -> None:
        audit = self._analyze()
        data = (json.dumps(export_json(audit, _file_name(self.bv)), indent=1, ensure_ascii=False) + "\n").encode("utf-8")
        target = Path(self.path)
        self._progress("Writing the JSON export")
        try:
            target.write_bytes(data)
        except OSError as exc:
            _notify(f"Could not write {target}: {exc}", level="error")
            return
        _notify(f"Exported {len(audit.findings)} NDR union findings of {_file_name(self.bv)} to {target}.")
        self.completed = True


class RemoveCommentsTask(_Task):
    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "removing comments", options)
        self.count = 0

    def _run(self) -> None:
        self.count = adapter.remove_comments(self.bv, progress=self._progress, cancelled=self._cancelled)
        name = _file_name(self.bv)
        if self.count:
            _notify(f"Removed the [ndr-union-discriminant] lines of {self.count} comments in {name}.")
        else:
            _notify(f"No [ndr-union-discriminant] comment lines were found in {name}; nothing was removed.")
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def audit_unions(bv) -> Optional[AuditTask]:
    """Command: scan the view for NDR unions and report, without changing the view."""
    return _launch(bv, AuditTask(bv, _force_report(Options.from_settings(bv))))  # type: ignore[return-value]


def _force_report(options: Options) -> Options:
    return dataclasses.replace(options, show_report=True)


def comment_unions(bv) -> Optional[CommentTask]:
    """Command: comment each flagged NDR union in the view."""
    return _launch(bv, CommentTask(bv))  # type: ignore[return-value]


def export_findings(bv) -> Optional[ExportTask]:
    """Command: write the NDR union findings as JSON."""
    default = f"{_file_name(bv)}.{JSON_NAME}"
    path = bn.get_save_filename_input("Export NDR union findings to", "JSON (*.json)", default)
    if not path:
        return None
    return _launch(bv, ExportTask(bv, str(path)))  # type: ignore[return-value]


def remove_comments_command(bv) -> Optional[RemoveCommentsTask]:
    """Command: remove the plugin's comment lines (asks first in the UI; one undo step)."""
    if adapter.ui_enabled():
        answer = bn.show_message_box(MENU, "Remove every [ndr-union-discriminant] comment line from this view? "
                                     "Other comment text is kept, and Undo restores the lines.",
                                     bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        if answer != bn.MessageBoxButtonResult.YesButton:
            return None
    return _launch(bv, RemoveCommentsTask(bv))  # type: ignore[return-value]


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("Audit NDR Unions", "Scan the view for NDR unions and report their discriminant-safety verdict",
     audit_unions, _has_view),
    ("Comment Flagged Unions", "Place a comment on each flagged NDR union in the view",
     comment_unions, _has_view),
    ("Export Findings...", "Write the NDR union findings as JSON", export_findings, _has_view),
    ("Remove [ndr-union-discriminant] Comments", "Remove the comment lines this plugin added",
     remove_comments_command, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for name, description, action, check in COMMANDS:
        bn.PluginCommand.register(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
