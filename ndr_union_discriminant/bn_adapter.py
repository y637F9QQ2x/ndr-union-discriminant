"""Binary Ninja glue: turn a view into an address space and write findings back as comments."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import binaryninja as bn

from .core.errors import AnalysisCancelled
from .core.pe import AddressSpace, Region
from .core.report import COMMENT_PREFIX, METADATA_FORMAT, METADATA_VERSION, plain, strip_comment
from .core.unions import UnionFinding

__all__ = [
    "LOGGER_NAME", "METADATA_KEY", "address_space_from_view", "comment_findings", "log", "remove_comments",
    "section_namer", "show_message", "show_report", "stored_state", "ui_enabled",
]

LOGGER_NAME = "NDR Union Discriminant Auditor"
#: Where the versioned summary of the last audit is stored (``bv.query_metadata``).
METADATA_KEY = "ndr_union_discriminant.state"
#: Hard cap on the bytes read from a view into the address space.
MAX_IMAGE_BYTES = 1 << 31
#: Bytes read from the view per ``bv.read`` call, so a large segment is read with progress and cancel polls.
READ_CHUNK = 16 << 20
#: Addresses whose comments are written between two cancellation polls.
_FLUSH_POLL = 1024

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view -> core inputs


def _read_segment(bv, start: int, backed: int, done: int, grand_total: int, progress: Progress,
                  cancelled: Cancelled) -> bytes:
    """Read ``backed`` bytes at ``start`` in :data:`READ_CHUNK` pieces, polling ``cancelled`` between pieces.

    Stops at the first short piece (the rest of the segment is unreadable).
    Raises :class:`AnalysisCancelled` when ``cancelled`` returns true.
    """
    parts: List[bytes] = []
    got = 0
    while got < backed:
        if cancelled is not None and cancelled():
            raise AnalysisCancelled("cancelled while reading the view")
        if progress is not None:
            progress(f"Reading the view ({(done + got) >> 20}/{grand_total >> 20} MiB)")
        want = min(READ_CHUNK, backed - got)
        piece = bytes(bv.read(start + got, want) or b"")[:want]
        parts.append(piece)
        got += len(piece)
        if len(piece) < want:
            break
    return b"".join(parts)


def address_space_from_view(bv, max_bytes: int = MAX_IMAGE_BYTES,
                            warnings: Optional[List[str]] = None, *, progress: Progress = None,
                            cancelled: Cancelled = None) -> AddressSpace:
    """Every readable segment of ``bv`` (the whole view when it has none) as an :class:`AddressSpace`.

    Only the file-backed part of a segment is read; a view that reserves far
    more than it backs does not make the scan allocate the gap.  A segment
    skipped by the ``max_bytes`` cap, or read short, is logged at warn level and,
    when ``warnings`` is given, described there too, so the report and export
    can say the scan was partial.  Segments are read in :data:`READ_CHUNK`
    pieces with a ``progress`` update and a ``cancelled`` poll between pieces,
    so a multi-gigabyte view stays cancellable (:class:`AnalysisCancelled`).
    """
    regions: List[Region] = []
    total = 0
    spans = [(s.start, s.end, getattr(s, "data_length", s.end - s.start), bool(getattr(s, "readable", True)),
              bool(getattr(s, "writable", False)), bool(getattr(s, "executable", False)))
             for s in (getattr(bv, "segments", None) or [])]
    if not spans:
        spans = [(bv.start, bv.end, bv.end - bv.start, True, True, False)]
    grand_total = min(max_bytes, sum(max(0, min(end - start, int(data_length)))
                                     for start, end, data_length, readable, _w, _x in spans if readable))
    for start, end, data_length, readable, writable, executable in spans:
        length = end - start
        if length <= 0 or not readable:
            continue
        backed = max(0, min(length, int(data_length)))
        if total + backed > max_bytes:
            message = (f"the view is larger than {max_bytes:#x} bytes; the segment at {start:#x} "
                       f"({backed} bytes) is not scanned")
            log("warn", message)
            if warnings is not None:
                warnings.append(message)
            continue
        data = _read_segment(bv, start, backed, total, grand_total, progress, cancelled) if backed else b""
        if len(data) < backed:
            message = (f"only {len(data)} of {backed} bytes of the segment at {start:#x} could be read; "
                       f"the rest is not scanned")
            log("warn", message)
            if warnings is not None:
                warnings.append(message)
        total += len(data)
        regions.append(Region(start, data, "", readable, writable, executable))
    return AddressSpace(regions)


def section_namer(bv) -> Callable[[int], str]:
    """``address -> containing section name`` built from the view's sections (``""`` when none)."""
    ranges: List[Tuple[int, int, str]] = []
    for name, section in sorted((getattr(bv, "sections", None) or {}).items()):
        try:
            ranges.append((int(section.start), int(section.end), str(name)))
        except Exception:  # a malformed section entry must not break the scan
            continue

    def name_of(address: int) -> str:
        for start, end, name in ranges:
            if start <= address < end:
                return name
        return ""

    return name_of


# --------------------------------------------------------------------------- results -> view


@contextmanager
def _undo_group(bv) -> Iterator[None]:
    """One undo step; an exception inside reverts every change made in it (where the API allows)."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    token = begin() if callable(begin) else None
    try:
        yield
    except Exception:
        revert = getattr(bv, "revert_undo_actions", None)
        if callable(revert):
            revert(token)
        else:
            _commit(bv, token)
        raise
    _commit(bv, token)


def _commit(bv, token) -> None:
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(commit):
        commit(token)


def comment_findings(bv, findings: List[UnionFinding], comment_text: Callable[[UnionFinding], str], *,
                     progress: Progress = None, cancelled: Cancelled = None) -> int:
    """Write one ``[ndr-union-discriminant]`` comment per finding, in one undo step; returns the count written."""
    written = 0
    with _undo_group(bv):
        for index, finding in enumerate(findings):
            if index % _FLUSH_POLL == 0:
                if cancelled is not None and cancelled():
                    raise AnalysisCancelled("cancelled while commenting")
                if progress is not None:
                    progress(f"Commenting unions ({index}/{len(findings)})")
            line = plain(comment_text(finding))
            try:
                existing = bv.get_comment_at(finding.address) or ""
                merged = f"{strip_comment(existing)}\n{line}".strip("\n") if strip_comment(existing) else line
                if merged != existing:
                    bv.set_comment_at(finding.address, merged)
                    written += 1
            except Exception as exc:
                log("warn", f"could not comment {finding.address:#x}: {exc}")
    return written


def remove_comments(bv, *, progress: Progress = None, cancelled: Cancelled = None) -> int:
    """Remove every ``[ndr-union-discriminant]`` comment line in one undo step; returns the count changed."""
    count = 0
    with _undo_group(bv):
        if cancelled is not None and cancelled():
            raise AnalysisCancelled("cancelled while removing comments")
        comments = dict(getattr(bv, "address_comments", None) or {})
        for index, (addr, text) in enumerate(comments.items()):
            if index and index % _FLUSH_POLL == 0:
                if cancelled is not None and cancelled():
                    raise AnalysisCancelled("cancelled while removing comments")
                if progress is not None:
                    progress(f"Removing comments ({index}/{len(comments)} addresses)")
            if COMMENT_PREFIX in (text or ""):
                stripped = strip_comment(text)
                if stripped != text:
                    bv.set_comment_at(addr, stripped)
                    count += 1
    return count


# --------------------------------------------------------------------------- stored summary (view metadata)


def _query_metadata(bv, key: str) -> Any:
    getter = getattr(bv, "query_metadata", None)
    if not callable(getter):
        return None
    try:
        return getter(key)
    except Exception:  # KeyError when absent; any other failure counts as absent too
        return None


def stored_state(bv) -> Optional[Dict[str, Any]]:
    """The summary the last audit stored, or ``None`` (nothing stored, unreadable, or a newer format)."""
    value = _query_metadata(bv, METADATA_KEY)
    if not isinstance(value, dict) or value.get("format") != METADATA_FORMAT:
        return None
    version = value.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= METADATA_VERSION:
        return None
    return value


def store_summary(bv, summary: Dict[str, Any]) -> None:
    """Store an audit summary in the view metadata; failures are logged, never raised.

    The summary is re-derivable, so it is stored persistent but without
    ``MetadataStoreMarksAnalysisChanged``: a read-only audit does not mark the
    view as modified.  APIs without ``MetadataStoreFlag`` get the default flags.
    """
    persistent = getattr(getattr(bn, "MetadataStoreFlag", None), "MetadataStorePersistent", None)
    try:
        if persistent is None:
            bv.store_metadata(METADATA_KEY, summary)
        else:
            bv.store_metadata(METADATA_KEY, summary, flags=persistent)
    except Exception as exc:
        log("debug", f"could not store metadata: {exc}")
