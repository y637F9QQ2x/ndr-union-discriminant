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


# --------------------------------------------------------------------------- unions past the per-union arm cap


def _capped_audit(kind):
    from ndr_union_discriminant.core import fmt_interp as fi
    fs = FormatString()
    arms = [simple(FC_LONG)] * (fi.MAX_ARMS + 1)
    if kind == "encapsulated":
        start = fs.encapsulated_union(FC_LONG, arms, default=empty())
    else:
        start = fs.non_encapsulated_union(FC_LONG, arms, default=empty())
    audit = scan_space(_space(fs.finish()), AuditOptions(report_scalar_unions=True))
    return audit, 0x1000 + start


@pytest.mark.parametrize("kind", ["encapsulated", "non-encapsulated"])
def test_union_over_the_arm_cap_is_counted_and_warned_not_silently_dropped(kind):
    audit, address = _capped_audit(kind)
    assert audit.arms_capped_unions == 1
    assert all(f.address != address for f in audit.findings)  # not decoded ...
    assert any("more than 512 arms" in w and "not decoded" in w for w in audit.warnings)  # ... but reported


def test_arm_cap_count_ignores_unmapped_and_invalid_arm_blocks():
    import struct
    # Declares 4095 arms but the block is not mapped.
    unmapped = bytes([0x2A, 0x08]) + struct.pack("<HH", 8, 0x0FFF) + b"\x00" * 32
    # Declares 600 arms, the block is mapped, but the arm words are offsets to unmapped memory.
    invalid = bytes([0x2A, 0x08]) + struct.pack("<HH", 8, 600) + (struct.pack("<I", 1) + b"\x00\x70") * 601
    # Declares 600 arms of a repeated filler byte: the case values repeat.
    filler = bytes([0x2A, 0x08]) + b"\x07" * (4 + 6 * 600 + 2)
    for blob in (unmapped, invalid, filler):
        audit = scan_space(_space(blob))
        assert audit.arms_capped_unions == 0 and not any("512 arms" in w for w in audit.warnings)


def test_arm_cap_check_counts_toward_the_arm_budget(monkeypatch):
    from ndr_union_discriminant.core import fmt_interp as fi
    fs = FormatString()
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG)] * (fi.MAX_ARMS + 1), default=empty())
    work = [0]
    capped = [0]
    space = _space(fs.finish())
    assert decode_union_at(space, 0x1000, "", work, capped) is None
    assert capped == [1] and work[0] >= fi.MAX_ARMS + 1


def test_constant_switch_of_0x10000_or_more_is_decoded():
    fs = FormatString()
    start = fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG)], default=no_default(), constant_switch=True,
                                      corr_op=0x01, corr_offset=0x0000)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding is not None and finding.verdict == "missing-default-constant-switch"
    assert finding.correlation.constant == 0x10000


def test_constant_switch_with_high_byte_0x59_is_not_flagged_as_a_callback():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd)], default=empty(), constant_switch=True, corr_op=0x59)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding is not None and "callback-switch" not in finding.flags


# --------------------------------------------------------------------------- per-candidate section lookup


def _pe_with_many_section_headers(blob, small_headers):
    """A PE whose LAST header maps ``blob`` after ``small_headers`` tiny unbacked sections (a crafted table)."""
    import struct
    pe_off, size_optional, base = 0x80, 0xF0, 0x180000000
    count = small_headers + 1
    table = pe_off + 24 + size_optional
    raw_ptr = (table + count * 40 + 0x1FF) & ~0x1FF
    out = bytearray(raw_ptr + ((len(blob) + 0x1FF) & ~0x1FF))
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe_off)
    struct.pack_into("<4sHHIIIHH", out, pe_off, b"PE\x00\x00", 0x8664, count, 0, 0, 0, size_optional, 0x22)
    struct.pack_into("<HxxxxxxxxxxxxxxxxxxxxxxQ", out, pe_off + 24, 0x20B, base)
    for index in range(small_headers):
        struct.pack_into("<8sIIIIIIHHI", out, table + index * 40, b".s", 1, 0x1000 + index, 0, 0, 0, 0, 0, 0,
                         RDATA_FLAGS)
    data_rva = 0x100000
    struct.pack_into("<8sIIIIIIHHI", out, table + small_headers * 40, b".rdata", len(blob), data_rva,
                     (len(blob) + 0x1FF) & ~0x1FF, raw_ptr, 0, 0, 0, 0, RDATA_FLAGS)
    out[raw_ptr:raw_ptr + len(blob)] = blob
    return bytes(out), base + data_rva


def test_audit_image_does_not_scan_every_section_header_per_candidate(monkeypatch):
    from ndr_union_discriminant.core import pe as pe_mod
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    fs.raw(b"\x2a\x2b" * 2000)  # many candidates
    data, va = _pe_with_many_section_headers(fs.finish(), pe_mod.MAX_SECTIONS - 1)
    image = load_pe(data)
    assert len(image.sections) == pe_mod.MAX_SECTIONS
    calls = [0]
    original = pe_mod.PEImage.section_at

    def counting(self, addr):
        calls[0] += 1
        return original(self, addr)

    monkeypatch.setattr(pe_mod.PEImage, "section_at", counting)
    audit = audit_image(image)
    assert audit.candidates_examined >= 4000
    assert calls[0] == 0  # one prebuilt bisection lookup per candidate instead of a 4096-header linear scan
    assert audit.findings and audit.findings[0].address == va + start and audit.findings[0].section == ".rdata"


# --------------------------------------------------------------------------- correlation descriptor forms


@pytest.mark.parametrize("size", [4, 6, 16])
def test_non_encapsulated_union_decodes_with_each_correlation_form(size):
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=no_default(), corr_size=size)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert finding is not None and finding.verdict == "type-confusion-precondition"
    assert finding.correlation.size == size and finding.correlation.robust == (size > 4)


def test_sixteen_byte_form_with_zero_range_bytes_is_not_misread_as_an_arm_offset():
    # The layout seen in real images: 10 zero range bytes sit where the 6-byte form expects the arm offset.
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    for _ in range(3):
        fs.non_encapsulated_union(FC_SHORT, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    audit = scan_space(_space(fs.finish()))
    assert audit.correlation_size == 16 and audit.unions_decoded == 3 and audit.off_form_unions == 0
    assert all(f.correlation.size == 16 and f.confidence == "high" for f in audit.findings)
    assert all(f.correlation.range_flags == 0 and f.correlation.range_min is None for f in audit.findings)


def test_sixteen_byte_form_exposes_the_range():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16,
                                      corr_range=(1, 100000))
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    corr = finding.correlation
    assert corr.range_flags == 1 and corr.range_min == 1 and corr.range_max == 100000


def test_form_is_chosen_per_image_and_off_form_unions_get_medium_confidence():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    robust = [fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(),
                                        corr_size=6) for _ in range(3)]
    odd = fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    audit = scan_space(_space(fs.finish()))
    assert audit.correlation_size == 6 and audit.unions_decoded == 4 and audit.off_form_unions == 1
    by_address = {f.address - 0x1000: f for f in audit.findings}
    assert all(by_address[start].confidence == "high" for start in robust)
    assert by_address[odd].confidence == "medium" and by_address[odd].correlation.size == 16


def test_form_tie_keeps_the_four_byte_form_first():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=4)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=6)
    audit = scan_space(_space(fs.finish()))
    assert audit.correlation_size == 4 and audit.unions_decoded == 2
    # A tie is equal evidence for both forms: neither union is marked off-form or downgraded.
    assert audit.correlation_form_ambiguous and audit.off_form_unions == 0
    assert all(f.confidence == "high" for f in audit.findings)
    assert sorted(f.correlation.size for f in audit.findings) == [4, 6]


def test_form_tie_still_marks_a_union_of_a_losing_form_off_form():
    # Votes {4: 2, 6: 2, 16: 1}: 4 and 6 tie, but the 16-byte form clearly lost.
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    tied = [fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=size)
            for size in (4, 6, 4, 6)]  # interleaved: two adjacent 4-byte unions would also decode as 6-byte
    odd = fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    audit = scan_space(_space(fs.finish()))
    assert audit.correlation_size == 4 and audit.unions_decoded == 5
    assert audit.correlation_form_ambiguous and audit.off_form_unions == 1
    by_address = {f.address - 0x1000: f for f in audit.findings}
    assert all(by_address[start].confidence == "high" for start in tied)
    assert sorted(by_address[start].correlation.size for start in tied) == [4, 4, 6, 6]
    assert by_address[odd].confidence == "medium" and by_address[odd].correlation.size == 16


def test_clear_form_majority_is_not_ambiguous():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    for _ in range(2):
        fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=6)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=4)
    audit = scan_space(_space(fs.finish()))
    assert audit.correlation_size == 6 and not audit.correlation_form_ambiguous and audit.off_form_unions == 1


def test_form_vote_cap_is_reported():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=4)
    for _ in range(3):
        fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    audit = scan_space(_space(fs.finish()), AuditOptions(max_candidates=1))
    assert audit.correlation_form_capped and audit.correlation_size == 4
    assert any("correlation descriptor form was chosen from the first 1 " in w for w in audit.warnings)
    uncapped = scan_space(_space(fs.finish()))
    assert not uncapped.correlation_form_capped and uncapped.correlation_size == 16
    assert not any("correlation descriptor form" in w for w in uncapped.warnings)


def test_form_vote_and_scan_share_the_total_arm_budget(monkeypatch):
    from ndr_union_discriminant.core import fmt_interp as fi
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    for _ in range(20):
        fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    blob = fs.finish()
    total = [0]
    original = fi.decode_arm_block

    def counting(space, arms_base, work=None):
        before = work[0] if work is not None else 0
        try:
            return original(space, arms_base, work)
        finally:
            if work is not None:
                total[0] += work[0] - before

    monkeypatch.setattr(fi, "decode_arm_block", counting)
    unbounded = scan_space(_space(blob))
    assert unbounded.unions_decoded == 20 and not unbounded.correlation_form_capped
    full_work = total[0]
    budget = 30
    assert full_work > 2 * budget  # without a shared counter both passes would each spend up to the budget
    monkeypatch.setattr(unions, "MAX_TOTAL_ARMS", budget)
    total[0] = 0
    audit = scan_space(_space(blob))
    per_candidate = 3 * 3  # at most three forms, each decoding two arms and the default
    assert total[0] <= budget + per_candidate
    assert audit.correlation_form_capped and audit.candidates_capped
    assert any("correlation descriptor form was chosen" in w for w in audit.warnings)


def test_image_without_non_encapsulated_unions_keeps_the_default_form():
    audit = audit_image(_three_union_image())
    assert audit.correlation_size == 4 and audit.off_form_unions == 0


def test_form_choice_pass_stops_at_the_candidate_cap():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=4)
    for _ in range(3):
        fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    audit = scan_space(_space(fs.finish()), AuditOptions(max_candidates=1))
    assert audit.correlation_size == 4 and audit.candidates_capped  # only the first candidate voted


def test_form_choice_pass_is_cancellable(monkeypatch):
    monkeypatch.setattr(unions, "cancel_poll", functools.partial(cancel_poll, interval=0))
    calls = []

    def cancel_on_second_poll():
        calls.append(1)
        return len(calls) > 1

    monkeypatch.setattr(unions, "POLL_CANDIDATES", 1)
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    with pytest.raises(AnalysisCancelled):
        scan_space(_space(fs.finish()), should_cancel=cancel_on_second_poll)
    assert len(calls) == 2  # cancelled inside the form-choice pass, before the decoding pass


def test_decode_union_at_honours_the_form_order():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=6)
    space = _space(fs.finish())
    assert decode_union_at(space, 0x1000 + start, forms=(4,)) is None
    assert decode_union_at(space, 0x1000 + start, forms=(16, 6)).correlation.size == 6


# --------------------------------------------------------------------------- encapsulated memory increment


@pytest.mark.parametrize("increment", [0, 3, 6, 11, 12, 15])
def test_encapsulated_union_with_an_impossible_increment_is_rejected(increment):
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty(), increment=increment)
    assert decode_union_at(_space(fs.finish()), 0x1000 + start) is None


@pytest.mark.parametrize("switch_fc,increment,ok", [
    (FC_LONG, 4, True), (FC_LONG, 8, True), (FC_LONG, 2, False), (FC_LONG, 1, False),
    (FC_SHORT, 2, True), (FC_SHORT, 1, False), (0x01, 1, True), (0x01, 8, True),
])
def test_encapsulated_increment_must_cover_the_switch(switch_fc, increment, ok):
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.encapsulated_union(switch_fc, [simple(FC_LONG), pointer(pd)], default=empty(), increment=increment)
    finding = decode_union_at(_space(fs.finish()), 0x1000 + start)
    assert (finding is not None) == ok
    if ok:
        assert finding.increment == increment
