from __future__ import annotations

import binaryninja as bn
import pytest

from ndr_union_discriminant import bn_adapter as adapter
from ndr_union_discriminant.core.errors import AnalysisCancelled
from ndr_union_discriminant.core.report import union_comment
from ndr_union_discriminant.core.unions import AuditOptions, scan_space

from pefixtures import FC_LONG, FC_UP, FormatString, empty, pointer, simple

BASE = 0x180001000


def _view_with_union():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    blob = fs.finish()
    view = bn.BinaryView(blob, start=BASE, sections=[bn.Section(".rdata", BASE, len(blob))])
    return view


def _findings(view):
    space = adapter.address_space_from_view(view)
    return scan_space(space, AuditOptions(), section_name=adapter.section_namer(view)).findings


def test_log_levels():
    adapter.log("info", "hi")
    adapter.log("warn", "careful")
    assert ("info", "hi", adapter.LOGGER_NAME) in bn.LOG and any(lvl == "warn" for lvl, _t, _g in bn.LOG)


def test_ui_enabled_reads_state(monkeypatch):
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False
    monkeypatch.delattr(bn, "core_ui_enabled")
    assert adapter.ui_enabled() is False


def test_show_message_icons():
    adapter.show_message("T", "info")
    adapter.show_message("T", "warn", warning=True)
    adapter.show_message("T", "err", error=True)
    icons = [m[3] for m in bn.MESSAGES]
    assert icons == [bn.MessageBoxIcon.InformationIcon, bn.MessageBoxIcon.WarningIcon, bn.MessageBoxIcon.ErrorIcon]


def test_show_report_uses_the_view_then_the_module():
    view = _view_with_union()
    adapter.show_report(view, "T", "md", "txt")
    assert bn.REPORTS[-1][0] is view
    adapter.show_report(None, "T", "md", "txt")
    assert bn.REPORTS[-1][0] is None


def test_address_space_from_view_and_section_namer():
    view = _view_with_union()
    space = adapter.address_space_from_view(view)
    assert space.size == len(view) and space.region_at(BASE) is not None
    assert 0x2A in space.read(BASE, len(view))
    namer = adapter.section_namer(view)
    assert namer(BASE) == ".rdata" and namer(0) == ""


def test_address_space_from_view_without_segments(monkeypatch):
    view = bn.BinaryView(b"\x00" * 16, start=0x1000)
    monkeypatch.setattr(type(view), "segments", property(lambda self: []))
    space = adapter.address_space_from_view(view)
    assert space.size == 16


def test_address_space_from_view_skips_unreadable_and_oversized(monkeypatch):
    view = _view_with_union()
    space = adapter.address_space_from_view(view, max_bytes=0)
    assert space.size == 0 and any("larger than" in t for _l, t, _g in bn.LOG if _l == "warn")


def test_section_namer_tolerates_bad_section(monkeypatch):
    view = _view_with_union()

    class Bad:
        start = "x"
        end = 5
    monkeypatch.setattr(type(view), "sections", property(lambda self: {"bad": Bad(), ".rdata": bn.Section(".rdata",
                                                                                                          BASE, 8)}))
    namer = adapter.section_namer(view)
    assert namer(BASE) == ".rdata"


def test_comment_findings_writes_and_is_idempotent():
    view = _view_with_union()
    findings = _findings(view)
    assert findings
    count = adapter.comment_findings(view, findings, union_comment)
    assert count == len(findings)
    address = findings[0].address
    assert view.get_comment_at(address).startswith("[ndr-union-discriminant]")
    # a second run with the same text changes nothing
    assert adapter.comment_findings(view, findings, union_comment) == 0


def test_comment_findings_preserves_other_comment_text():
    view = _view_with_union()
    findings = _findings(view)
    view.set_comment_at(findings[0].address, "keep me")
    adapter.comment_findings(view, findings, union_comment)
    assert view.get_comment_at(findings[0].address).startswith("keep me\n[ndr-union-discriminant]")


def test_comment_findings_cancel_raises():
    view = _view_with_union()
    findings = _findings(view)
    with pytest.raises(AnalysisCancelled):
        adapter.comment_findings(view, findings, union_comment, cancelled=lambda: True)


def test_comment_findings_logs_a_failure(monkeypatch):
    view = _view_with_union()
    findings = _findings(view)
    monkeypatch.setattr(type(view), "set_comment_at", lambda self, a, c: 1 / 0)
    assert adapter.comment_findings(view, findings, union_comment) == 0
    assert any("could not comment" in t for _l, t, _g in bn.LOG if _l == "warn")


def test_remove_comments():
    view = _view_with_union()
    findings = _findings(view)
    adapter.comment_findings(view, findings, union_comment)
    removed = adapter.remove_comments(view)
    assert removed == len(findings) and not any(adapter.COMMENT_PREFIX in c for c in view.comments.values())
    assert adapter.remove_comments(view) == 0


def test_remove_comments_cancel_raises():
    view = _view_with_union()
    with pytest.raises(AnalysisCancelled):
        adapter.remove_comments(view, cancelled=lambda: True)


def test_undo_group_without_transaction(monkeypatch):
    view = _view_with_union()
    findings = _findings(view)
    monkeypatch.delattr(type(view), "undoable_transaction")
    assert adapter.comment_findings(view, findings, union_comment) == len(findings)
    assert view.undo_groups >= 1


def test_undo_group_without_transaction_reverts_on_error(monkeypatch):
    view = _view_with_union()
    findings = _findings(view)
    monkeypatch.delattr(type(view), "undoable_transaction")
    monkeypatch.setattr(type(view), "set_comment_at", lambda self, a, c: (_ for _ in ()).throw(RuntimeError("boom")))

    def boom(finding):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        with adapter._undo_group(view):
            raise RuntimeError("boom")
    assert view.reverted >= 1


def test_stored_state_round_trip():
    view = _view_with_union()
    assert adapter.stored_state(view) is None
    adapter.store_summary(view, {"format": adapter.METADATA_FORMAT, "version": adapter.METADATA_VERSION, "findings": 2})
    state = adapter.stored_state(view)
    assert state is not None and state["findings"] == 2


def test_stored_state_rejects_foreign_or_newer(monkeypatch):
    view = _view_with_union()
    view.store_metadata(adapter.METADATA_KEY, {"format": "other"})
    assert adapter.stored_state(view) is None
    view.store_metadata(adapter.METADATA_KEY, {"format": adapter.METADATA_FORMAT, "version": 999})
    assert adapter.stored_state(view) is None


def test_store_summary_tolerates_failure(monkeypatch):
    view = _view_with_union()
    monkeypatch.setattr(type(view), "store_metadata", lambda self, k, v: 1 / 0)
    adapter.store_summary(view, {"format": adapter.METADATA_FORMAT, "version": 1})
    assert any("could not store metadata" in t for _l, t, _g in bn.LOG if _l == "debug")


def test_segment_skipped_by_the_byte_cap_is_reported_not_only_logged():
    view = _view_with_union()
    warnings = []
    space = adapter.address_space_from_view(view, max_bytes=0, warnings=warnings)
    assert space.size == 0 and len(warnings) == 1 and "not scanned" in warnings[0]


def test_short_segment_read_is_reported(monkeypatch):
    view = _view_with_union()
    monkeypatch.setattr(type(view), "read", lambda self, addr, length: b"\x2a\x08")
    warnings = []
    space = adapter.address_space_from_view(view, warnings=warnings)
    assert space.size == 2 and len(warnings) == 1 and f"only 2 of {len(view)} bytes" in warnings[0]
    assert any("could be read" in t for _l, t, _g in bn.LOG if _l == "warn")


def test_full_read_reports_nothing():
    warnings = []
    adapter.address_space_from_view(_view_with_union(), warnings=warnings)
    assert warnings == []


def test_store_summary_persists_without_marking_the_view_modified(monkeypatch):
    view = _view_with_union()
    adapter.store_summary(view, {"format": adapter.METADATA_FORMAT, "version": 1})
    flags = view.metadata_flags[adapter.METADATA_KEY]
    assert flags == bn.MetadataStoreFlag.MetadataStorePersistent
    assert not flags & bn.MetadataStoreFlag.MetadataStoreMarksAnalysisChanged
    monkeypatch.delattr(bn, "MetadataStoreFlag")  # an older API: the default flags are used
    adapter.store_summary(view, {"format": adapter.METADATA_FORMAT, "version": 1, "findings": 3})
    assert adapter.stored_state(view)["findings"] == 3


def test_address_space_from_view_reads_in_chunks_with_progress(monkeypatch):
    monkeypatch.setattr(adapter, "READ_CHUNK", 8)
    view = _view_with_union()
    seen = []
    space = adapter.address_space_from_view(view, progress=seen.append)
    assert space.size == len(view) and space.read(BASE, len(view)) == view.read(BASE, len(view))
    assert len(seen) == -(-len(view) // 8) and all(text.startswith("Reading the view (") for text in seen)


def test_address_space_from_view_cancel_raises():
    with pytest.raises(AnalysisCancelled):
        adapter.address_space_from_view(_view_with_union(), cancelled=lambda: True)


def test_chunked_short_read_stops_and_is_reported(monkeypatch):
    monkeypatch.setattr(adapter, "READ_CHUNK", 8)
    view = _view_with_union()
    original = type(view).read
    monkeypatch.setattr(type(view), "read", lambda self, addr, length: original(self, addr, length)
                        if addr == BASE else original(self, addr, length)[:3])
    warnings = []
    space = adapter.address_space_from_view(view, warnings=warnings)
    assert space.size == 8 + 3 and len(warnings) == 1 and f"only 11 of {len(view)} bytes" in warnings[0]
