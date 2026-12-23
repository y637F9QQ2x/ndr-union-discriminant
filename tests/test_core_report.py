from __future__ import annotations

from ndr_union_discriminant.core import report
from ndr_union_discriminant.core.pe import load_pe
from ndr_union_discriminant.core.unions import AuditOptions, audit_image, audit_pe

from pefixtures import (FC_LONG, FC_SHORT, FC_UP, FC_STRUCT, FormatString, empty, no_default, pe_with_format_string,
                        pointer, simple)


def _audit(report_scalar=True):
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    sd = fs.struct_descriptor(FC_STRUCT)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), pointer(sd)], default=no_default())
    image, _va = pe_with_format_string(fs.finish())
    return audit_pe(image, AuditOptions(report_scalar_unions=report_scalar))


def test_md_escape_and_plain():
    assert report.md_escape("a|b`c") == "a\\|b\\`c"
    assert report.md_escape("x\x01y") == "x\\x01y"
    assert report.plain("line\ntwo") == "line\\x0atwo"
    assert report.plain("z" * 2000).endswith("...") and len(report.plain("z" * 2000)) == 1024 + 3


def test_strip_and_merge_comment():
    existing = "user note\n[ndr-union-discriminant] old line"
    assert report.strip_comment(existing) == "user note"
    assert report.strip_comment("") == "" and report.strip_comment(None) == ""
    merged = report.merge_comment(existing, "[ndr-union-discriminant] new line")
    assert merged == "user note\n[ndr-union-discriminant] new line"
    assert report.merge_comment("", "[ndr-union-discriminant] only") == "[ndr-union-discriminant] only"


def test_verdict_label():
    assert "type-confusion" in report.verdict_label("type-confusion-precondition")
    assert report.verdict_label("unknown-verdict") == "unknown-verdict"


def test_union_comment():
    finding = _audit().findings[0]
    line = report.union_comment(finding)
    assert line.startswith("[ndr-union-discriminant]") and finding.verdict in line and "switch" in line


def test_markdown_report_has_tables():
    audit = _audit()
    md = report.markdown_report(audit, "Title", "sample.dll")
    assert md.startswith("# Title") and "| Address | Section |" in md
    assert "## Case values" in md and "## Findings by verdict" in md and "## Scan" in md
    assert "Bytes scanned:" in md


def test_markdown_report_without_findings():
    audit = audit_image(load_pe(pe_with_format_string(b"\x00" * 32)[0]))
    md = report.markdown_report(audit, "Title", "empty.dll")
    assert "No NDR unions were flagged" in md and "| Address |" not in md


def test_markdown_report_notes_a_cap():
    audit = _audit()
    audit.candidates_capped = True
    md = report.markdown_report(audit, "Title", "sample.dll")
    assert "(at least; a cap was reached)" in md


def test_plaintext_report():
    audit = _audit()
    text = report.plaintext_report(audit, "Title", "sample.dll")
    assert "Title" in text and "switch FC_LONG" in text and text.endswith("\n")


def test_plaintext_report_with_warnings():
    audit = _audit()
    audit.warnings.append("a warning line")
    text = report.plaintext_report(audit, "Title", "sample.dll")
    assert "Warnings:" in text and "a warning line" in text


def test_export_json_shape():
    audit = _audit()
    data = report.export_json(audit, "sample.dll")
    assert data["tool"] == "ndr-union-discriminant" and data["source"] == "sample.dll"
    assert data["format"] == 1 and len(data["findings"]) == len(audit.findings)
    first = data["findings"][0]
    assert first["verdict"] and "arms" in first and first["arms"][0]["category"] in ("scalar", "pointer")
    non_encap = next(f for f in data["findings"] if f["kind"] == "non-encapsulated")
    assert "correlation" in non_encap and non_encap["correlation"]["type"].startswith("FC_")
    encap = next(f for f in data["findings"] if f["kind"] == "encapsulated")
    assert "increment" in encap


def test_metadata_summary_is_json_safe():
    audit = _audit()
    summary = report.metadata_summary(audit)
    assert summary["format"] == report.METADATA_FORMAT and summary["version"] == report.METADATA_VERSION
    assert summary["findings"] == len(audit.findings)
    assert all(set(e) == {"address", "kind", "verdict", "switch", "arms", "flags", "section"}
               for e in summary["entries"])


def test_metadata_summary_notes_truncation(monkeypatch):
    monkeypatch.setattr(report, "MAX_METADATA_FINDINGS", 1)
    audit = _audit()
    summary = report.metadata_summary(audit)
    assert summary["findings"] == len(audit.findings) and summary["findings"] > 1
    assert summary["entries_shown"] == 1 and summary["entries_truncated"] is True


def test_export_json_bounds_arm_detail(monkeypatch):
    monkeypatch.setattr(report, "MAX_JSON_ARMS", 1)
    audit = _audit()
    data = report.export_json(audit)
    assert data["arms_capped"] is True
    omitted = [f for f in data["findings"] if f.get("arms_omitted")]
    assert omitted and all(f["arms"] == [] and f["arm_count"] > 0 for f in omitted)
    assert any("omits per-arm detail" in w for w in data["warnings"])


def test_summary_line_notes_a_coverage_cap():
    audit = _audit()
    audit.coverage_capped = True
    md = report.markdown_report(audit, "Title", "x.dll")
    assert "(at least; a cap was reached)" in md


def test_json_export_names_the_constant_of_a_constant_switch():
    fs = FormatString()
    fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG)], default=no_default(), constant_switch=True,
                              corr_op=0x01, corr_offset=0x2345)
    image, _va = pe_with_format_string(fs.finish())
    data = report.export_json(audit_pe(image, AuditOptions(report_scalar_unions=True)), "x")
    corr = data["findings"][0]["correlation"]
    assert corr["constant"] == 0x12345 and corr["type"] == "FC_CONSTANT_CONFORMANCE"


def test_summary_says_at_least_when_a_union_exceeded_the_arm_cap():
    from ndr_union_discriminant.core import fmt_interp as fi
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG)] * (fi.MAX_ARMS + 1), default=empty())
    image, _va = pe_with_format_string(fs.finish())
    audit = audit_pe(image)
    assert audit.arms_capped_unions == 1
    markdown = report.markdown_report(audit, "T", "x")
    assert "(at least; a cap was reached)" in markdown and "more than 512 arms" in markdown
    assert any("more than 512 arms" in w for w in report.export_json(audit, "x")["warnings"])


def _finding_with(**kwargs):
    from ndr_union_discriminant.core import fmt_interp as fi
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    start = fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), **kwargs)
    from ndr_union_discriminant.core.unions import decode_union_at
    from ndr_union_discriminant.core.pe import AddressSpace, Region
    return decode_union_at(AddressSpace([Region(0x1000, fs.finish(), ".rdata")]), 0x1000 + start), fi


def test_switch_source_describes_each_correlation_kind():
    from dataclasses import replace
    finding, _fi = _finding_with(corr_offset=0x20)
    text = report.switch_source(finding)
    assert text == "top-level parameter at stack offset 0x20, value FC_LONG; 4-byte descriptor"
    callback, _fi = _finding_with(corr_op=0x59, corr_offset=3)
    assert report.switch_source(callback).startswith("expression callback 3, value FC_LONG")
    constant, _fi = _finding_with(constant_switch=True, corr_op=0x00, corr_offset=7)
    assert report.switch_source(constant) == "constant 0x7"
    ranged, _fi = _finding_with(corr_size=16, corr_range=(1, 64))
    assert report.switch_source(ranged).endswith("range 1 to 64; 16-byte descriptor")
    corr = finding.correlation
    normal = replace(finding, correlation=replace(corr, flag=0x00, operator=0x54, offset=-8))
    assert report.switch_source(normal) == ("field at offset -8 from the enclosing structure, value FC_LONG, "
                                            "operator FC_DEREFERENCE; 4-byte descriptor")
    via_pointer = replace(finding, correlation=replace(corr, flag=0x10, offset=-8))
    assert report.switch_source(via_pointer).startswith("field at offset -8 from the pointer")
    multid = replace(finding, correlation=replace(corr, flag=0x80, offset=8))
    assert report.switch_source(multid).startswith("top-level multidimensional parameter at stack offset 0x8")
    encap = next(f for f in _audit().findings if f.kind == "encapsulated")
    assert report.switch_source(encap) == "inline discriminant in the union, arm at +4"
    assert report.switch_source(replace(encap, increment=None)) == "inline discriminant in the union"


def test_switch_source_shows_stack_offsets_and_callback_indexes_unsigned():
    from dataclasses import replace
    finding, _fi = _finding_with(corr_offset=0x20)
    corr = finding.correlation
    top = replace(finding, correlation=replace(corr, flag=0x20, offset=-0x7FF0))  # raw 0x8010
    assert report.switch_source(top).startswith("top-level parameter at stack offset 0x8010,")
    multid = replace(finding, correlation=replace(corr, flag=0x80, offset=-1))
    assert report.switch_source(multid).startswith("top-level multidimensional parameter at stack offset 0xffff,")
    callback, _fi = _finding_with(corr_op=0x59, corr_offset=3)
    big = replace(callback, correlation=replace(callback.correlation, offset=-0x8000))  # raw index 0x8000
    assert report.switch_source(big).startswith("expression callback 32768, ")
    field = replace(finding, correlation=replace(corr, flag=0x00, operator=0, offset=-0x7FF0))
    assert report.switch_source(field).startswith("field at offset -32752 from the enclosing structure")


def test_reports_show_an_ambiguous_or_capped_form_vote():
    audit = _audit()
    audit.correlation_form_ambiguous = True
    audit.correlation_form_capped = True
    md = report.markdown_report(audit, "Title", "sample.dll")
    assert "forms tied in the vote, so only unions that decode with none of the tied forms count as off-form" in md
    assert "chosen from a prefix of the image (a cap was reached)" in md
    data = report.export_json(audit, "x")
    assert data["correlation_form_ambiguous"] is True and data["correlation_form_capped"] is True
    plain = report.markdown_report(_audit(), "Title", "sample.dll")
    assert "tied in the vote" not in plain and "prefix of the image" not in plain
    clean = report.export_json(_audit(), "x")
    assert clean["correlation_form_ambiguous"] is False and clean["correlation_form_capped"] is False


def test_reports_list_switch_sources_and_the_form_without_changing_existing_rows():
    audit = _audit()
    md = report.markdown_report(audit, "Title", "sample.dll")
    assert "## Switch sources" in md and "memory size 8" in md and "inline discriminant in the union" in md
    assert "- Correlation descriptor form: 4 bytes (0 unions decoded only with another form" in md
    assert "| Address | Section | Kind | Switch | Arms | Verdict | Flags | Confidence |" in md
    text = report.plaintext_report(audit, "Title", "sample.dll")
    assert "Switch sources:" in text and "top-level parameter at stack offset" in text
    for finding in audit.findings:
        assert f"{finding.address:#x}  [" in text  # the per-finding line is unchanged


def test_export_json_carries_capped_counts_form_and_switch_source():
    from ndr_union_discriminant.core import fmt_interp as fi
    audit = _audit()
    audit.arms_capped_unions = 3
    data = report.export_json(audit, "x")
    assert data["arms_capped_unions"] == 3 and data["max_union_arms"] == fi.MAX_ARMS
    assert data["max_json_arms"] == report.MAX_JSON_ARMS and data["format"] == 1
    assert data["correlation_size"] == 4 and data["off_form_unions"] == 0
    non_encap = next(f for f in data["findings"] if f["kind"] == "non-encapsulated")
    assert non_encap["correlation"]["size"] == 4 and "range_flags" not in non_encap["correlation"]
    assert non_encap["switch_source"].startswith("top-level parameter")


def test_export_json_carries_the_range_of_a_sixteen_byte_descriptor():
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16,
                              corr_range=(0, 10))
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    image, _va = pe_with_format_string(fs.finish())
    data = report.export_json(audit_pe(image), "x")
    corrs = sorted((f["correlation"] for f in data["findings"]), key=lambda c: -c["range_flags"])
    assert data["correlation_size"] == 16
    assert corrs[0]["range_flags"] == 1 and corrs[0]["range_min"] == 0 and corrs[0]["range_max"] == 10
    assert corrs[1]["range_flags"] == 0 and "range_min" not in corrs[1]


def test_reports_warn_when_the_stored_summary_is_truncated(monkeypatch):
    audit = _audit()
    assert "view metadata" not in report.markdown_report(audit, "T", "x")
    monkeypatch.setattr(report, "MAX_METADATA_FINDINGS", 1)
    md = report.markdown_report(audit, "T", "x")
    assert "## Warnings" in md and f"lists only the first 1 of {len(audit.findings)} findings" in md
    assert "lists only the first 1" in report.plaintext_report(audit, "T", "x")
    assert report.metadata_truncation_warning(5).startswith("the summary stored in the view metadata")
