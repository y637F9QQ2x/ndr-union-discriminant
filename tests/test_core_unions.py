from __future__ import annotations

import functools

import pytest

from ndr_union_discriminant.core import unions
from ndr_union_discriminant.core.errors import AnalysisCancelled, ParseError, cancel_poll
from ndr_union_discriminant.core.pe import AddressSpace, Region, load_pe
from ndr_union_discriminant.core.unions import (Audit, AuditOptions, audit_image, audit_pe, decode_union_at,
                                                scan_space)

from pefixtures import (DATA_FLAGS, FC_LONG, FC_SHORT, FC_STRUCT, FC_UP, RDATA_FLAGS, TEXT_FLAGS, FormatString,
                        SectionSpec, build_pe, empty, no_default, pe_with_format_string, pointer, simple)


def _space(blob: bytes, base: int = 0x1000) -> AddressSpace:
    return AddressSpace([Region(base, blob, ".rdata")])


def test_type_confusion_precondition_encapsulated():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start, ".rdata")
    assert finding is not None and finding.kind == "encapsulated"
    assert finding.verdict == "type-confusion-precondition" and finding.score == 100
    assert "mixed-pointer-scalar" in finding.flags and "inline-discriminant" in finding.flags
    assert finding.client_settable_switch and finding.switch_name == "FC_LONG"
    counts = finding.category_counts()
    assert counts["pointer"] == 1 and counts["scalar"] == 1


def test_pointer_arm_confusion_non_encapsulated():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    sd = fs.struct_descriptor(FC_STRUCT)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd), pointer(sd)], default=empty())
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding is not None and finding.verdict == "pointer-arm-confusion"
    assert finding.correlation is not None and finding.correlation.client_settable


def test_missing_default_client_settable():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd)], default=no_default())
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding.verdict == "missing-default" and "no-default-arm" in finding.flags


def test_missing_default_constant_switch():
    fs = FormatString()
    start = fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG)], default=no_default(), constant_switch=True)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding.verdict == "missing-default-constant-switch" and finding.score == 45
    assert not finding.client_settable_switch


def test_mixed_arms_constant_switch():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=simple(FC_SHORT),
                                      constant_switch=True)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding.verdict == "mixed-arms-constant-switch" and "mixed-pointer-scalar" in finding.flags


def test_review_verdict_single_pointer_arm_with_default():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd)], default=empty())
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding.verdict == "review" and "empty-default-arm" in finding.flags


def test_scalar_union_verdict():
    fs = FormatString()
    start = fs.encapsulated_union(FC_LONG, [simple(FC_LONG), simple(FC_SHORT)], default=simple(FC_LONG))
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding.verdict == "scalar-union" and finding.score == 10


def test_callback_switch_flag():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd)], default=empty(), corr_op=0x59)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding is not None and "callback-switch" in finding.flags


def test_decode_union_at_rejects_invalid_switch():
    fs = FormatString()
    start = fs.encapsulated_union(0x0A, [simple(FC_LONG)], default=empty())  # FC_FLOAT is not a valid discriminant
    assert decode_union_at(_space(fs.finish()), 0x1000 + start) is None


def test_decode_union_at_rejects_zero_arms():
    fs = FormatString()
    start = fs.encapsulated_union(FC_LONG, [], default=simple(FC_LONG))
    assert decode_union_at(_space(fs.finish()), 0x1000 + start) is None


def test_decode_union_at_rejects_invalid_arm_offset():
    fs = FormatString()
    start = fs.non_encapsulated_union(FC_LONG, [pointer(0x7000)], default=empty())  # points outside the blob
    assert decode_union_at(_space(fs.finish()), 0x1000 + start) is None


def test_decode_union_at_rejects_non_union_byte():
    assert decode_union_at(_space(b"\x08\x08\x08\x08"), 0x1000) is None


def test_decode_union_at_truncated_returns_none():
    assert decode_union_at(_space(b"\x2a"), 0x1000) is None
    assert decode_union_at(_space(b"\x2b"), 0x1000) is None


def _three_union_image(**options_kwargs):
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())       # type-confusion (100)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), simple(FC_SHORT)], default=empty())  # scalar-union (10)
    image, va = pe_with_format_string(fs.finish())
    return load_pe(image)


def test_scan_filters_scalar_unions_by_default():
    audit = audit_image(_three_union_image())
    assert audit.unions_decoded == 2 and len(audit.findings) == 1
    assert audit.findings[0].verdict == "type-confusion-precondition"
    assert audit.findings[0].section == ".rdata"


def test_scan_reports_scalar_unions_when_asked():
    audit = audit_image(_three_union_image(), AuditOptions(report_scalar_unions=True))
    assert len(audit.findings) == 2
    verdicts = [f.verdict for f in audit.findings]
    assert verdicts == ["type-confusion-precondition", "scalar-union"]  # sorted by score


def test_scan_skips_executable_sections_by_default():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    blob = fs.finish()
    data = build_pe([SectionSpec(".text", 0x1000, blob, TEXT_FLAGS)])
    image = load_pe(data)
    assert not audit_image(image).findings
    assert audit_image(image, AuditOptions(scan_all_sections=True)).findings


def test_scan_covers_data_sections():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    data = build_pe([SectionSpec(".data", 0x1000, fs.finish(), DATA_FLAGS)])
    assert audit_image(load_pe(data)).findings


def test_scan_space_findings_cap(monkeypatch):
    image = _three_union_image()
    audit = scan_space(image.space, AuditOptions(report_scalar_unions=True, max_findings=1))
    assert audit.findings_capped and len(audit.findings) == 1
    assert any("at least" in w for w in audit.warnings)


def test_scan_space_candidate_cap():
    image = _three_union_image()
    audit = scan_space(image.space, AuditOptions(report_scalar_unions=True, max_candidates=1))
    assert audit.candidates_capped and audit.candidates_examined == 1
    assert any("scan cap" in w for w in audit.warnings)


def test_scan_space_work_budget_caps_the_total_arms(monkeypatch):
    monkeypatch.setattr(unions, "MAX_TOTAL_ARMS", 1)
    image = _three_union_image()
    audit = scan_space(image.space, AuditOptions(report_scalar_unions=True))
    assert audit.candidates_capped and any("arms decoded" in w for w in audit.warnings)


def test_scan_space_progress_and_cancel(monkeypatch):
    monkeypatch.setattr(unions, "POLL_CANDIDATES", 1)
    image = _three_union_image()
    seen = []
    audit = scan_space(image.space, AuditOptions(report_scalar_unions=True), progress=seen.append)
    assert seen and audit.findings

    monkeypatch.setattr(unions, "cancel_poll", functools.partial(cancel_poll, interval=0))
    with pytest.raises(AnalysisCancelled):
        scan_space(image.space, AuditOptions(), should_cancel=lambda: True)


def test_audit_pe_from_bytes_and_section_name():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    image, _va = pe_with_format_string(fs.finish(), name=".rdata")
    audit = audit_pe(image)
    assert audit.findings and audit.findings[0].section == ".rdata"


def test_audit_pe_rejects_non_pe():
    with pytest.raises(ParseError):
        audit_pe(b"not a pe")


def test_audit_total_at_least_and_verdict_counts():
    audit = audit_image(_three_union_image(), AuditOptions(report_scalar_unions=True))
    assert audit.total_at_least == 2
    counts = audit.verdict_counts()
    assert counts["type-confusion-precondition"] == 1 and counts["scalar-union"] == 1


def test_scan_space_without_section_namer_uses_region_name():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    space = AddressSpace([Region(0x1000, fs.finish(), "custom")])
    audit = scan_space(space)
    assert audit.findings and audit.findings[0].section == "custom"


def test_empty_audit_reports_nothing():
    audit = audit_image(load_pe(build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 64, RDATA_FLAGS)])))
    assert not audit.findings and audit.unions_decoded == 0


def test_findings_cap_keeps_the_most_severe_not_the_first_decoded():
    # A low-severity union at a LOWER address, then a high-severity one at a HIGHER address.
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd)], default=empty())                      # review (30)
    fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=no_default())  # type-confusion (100)
    space = AddressSpace([Region(0x1000, fs.finish(), ".rdata")])
    audit = scan_space(space, AuditOptions(max_findings=1))
    assert audit.unions_decoded == 2 and audit.findings_capped and len(audit.findings) == 1
    # The cap must keep the score-100 union decoded LATER, not the score-30 one decoded first.
    assert audit.findings[0].verdict == "type-confusion-precondition"


def test_candidate_cap_examines_in_address_order_not_by_opcode_class():
    # A real non-encapsulated (0x2b) union at a LOW address, then 0x2a filler at HIGHER addresses.
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=no_default())
    fs.raw(b"\x2a" * 300)
    space = AddressSpace([Region(0x1000, fs.finish(), ".rdata")])
    audit = scan_space(space, AuditOptions(max_candidates=1))
    assert audit.candidates_capped
    # Examining 0x2a before 0x2b by class would starve this union; address order reaches it first.
    assert any(f.verdict == "type-confusion-precondition" for f in audit.findings)


def test_scanned_bytes_excludes_regions_skipped_after_a_cap():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), simple(FC_SHORT)], default=empty())
    blob = fs.finish()
    space = AddressSpace([Region(0x1000, blob, "a"), Region(0x200000, b"\x00" * 4096, "b")])
    audit = scan_space(space, AuditOptions(max_candidates=1))
    assert audit.candidates_capped and audit.scanned_bytes == len(blob)  # region "b" never scanned


def test_pe_coverage_cap_is_reported(monkeypatch):
    from ndr_union_discriminant.core import pe as pe_mod
    monkeypatch.setattr(pe_mod, "MAX_IMAGE_BYTES", 32)
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    blob = fs.finish()
    data = build_pe([SectionSpec(".rdata", 0x1000, blob, RDATA_FLAGS),
                     SectionSpec(".data", 0x4000, blob, DATA_FLAGS)])
    image = pe_mod.load_pe(data)
    assert image.coverage_warnings and image.sections[1].raw_size < len(blob)
    audit = audit_image(image, AuditOptions(report_scalar_unions=True))
    assert audit.coverage_capped and any("not scanned" in w for w in audit.warnings)


def test_marker_free_region_stays_cancellable(monkeypatch):
    monkeypatch.setattr(unions, "SCAN_WINDOW", 16)
    monkeypatch.setattr(unions, "cancel_poll", functools.partial(cancel_poll, interval=0))
    space = AddressSpace([Region(0x1000, b"\x00" * 4096, ".data")])  # no 0x2a/0x2b at all
    with pytest.raises(AnalysisCancelled):
        scan_space(space, should_cancel=lambda: True)
