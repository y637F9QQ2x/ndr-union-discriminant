"""Reports (Markdown and plain text), the JSON export and the view-metadata summary."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, List

from .fmt_interp import MAX_ARMS, fc_name
from .unions import Audit, UnionFinding

__all__ = [
    "COMMENT_PREFIX", "METADATA_FORMAT", "METADATA_VERSION", "MAX_SHOWN", "export_json", "markdown_report",
    "md_escape", "merge_comment", "metadata_summary", "metadata_truncation_warning", "plain", "plaintext_report",
    "strip_comment", "switch_source", "union_comment", "verdict_label",
]

COMMENT_PREFIX = "[ndr-union-discriminant]"
METADATA_FORMAT = "ndr-union-discriminant-state"
METADATA_VERSION = 1
#: Longest section name or other string from the binary shown in a report row or comment.
MAX_SHOWN = 256
MAX_METADATA_FINDINGS = 10000
#: Hard cap on the arm records the JSON export serialises in full, so a crafted image whose findings hold
#: millions of arms cannot drive the export past the documented 256 MB output bound.  Per-arm detail past
#: the cap is dropped (the finding and its arm count stay), and a warning records how many arms were omitted.
MAX_JSON_ARMS = 1_000_000
_MD_SPECIAL = "\\`*_[]<>|"

#: Human-readable one-liners for each verdict.
_VERDICT_LABELS = MappingProxyType({
    "type-confusion-precondition": "type-confusion precondition (mixed pointer/scalar arms, client-settable switch)",
    "pointer-arm-confusion": "pointer-arm confusion (multiple pointer or pointer/aggregate arms, client-settable switch)",
    "missing-default": "no default arm (mismatched client discriminant raises an exception)",
    "missing-default-constant-switch": "no default arm (discriminant is a constant)",
    "mixed-arms-constant-switch": "mixed pointer/scalar arms (discriminant is a constant)",
    "review": "client-settable switch over pointer or aggregate arms",
    "scalar-union": "scalar arms only",
})


def verdict_label(verdict: str) -> str:
    return _VERDICT_LABELS.get(verdict, verdict)


def md_escape(text: object) -> str:
    """``text`` (from the binary) as inert Markdown on one line."""
    out = []
    for char in str(text):
        if char in _MD_SPECIAL:
            out.append("\\" + char)
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def _plain(text: object) -> str:
    return "".join(c if ord(c) >= 0x20 and ord(c) != 0x7F else f"\\x{ord(c):02x}" for c in str(text))


def _cut(text: object, limit: int = MAX_SHOWN) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:limit] + "..."


def plain(text: object, limit: int = 1024) -> str:
    """``text`` from the binary on one line (control characters escaped), cut to ``limit`` characters."""
    return _cut(_plain(str(text)[:limit + 1]), limit)


def strip_comment(text) -> str:
    """``text`` without its ``[ndr-union-discriminant]`` lines."""
    if not text:
        return ""
    return "\n".join(line for line in str(text).split("\n") if not line.startswith(COMMENT_PREFIX))


def merge_comment(existing, line: str) -> str:
    """Replace earlier ``[ndr-union-discriminant]`` lines of ``existing`` with ``line``; keep everything else."""
    kept = strip_comment(existing)
    return f"{kept}\n{line}" if kept else line


def _arm_summary(finding: UnionFinding) -> str:
    counts = finding.category_counts()
    parts = [f"{counts[cat]} {cat}" for cat in ("pointer", "scalar", "aggregate", "empty") if counts.get(cat)]
    return ", ".join(parts) or "no arms"


def union_comment(finding: UnionFinding) -> str:
    """The one-line comment placed on a union descriptor in the view."""
    flags = ", ".join(finding.flags) if finding.flags else "none"
    return _plain(f"{COMMENT_PREFIX} {finding.kind} NDR union, switch {finding.switch_name}, "
                  f"{finding.arm_count} arms ({_arm_summary(finding)}); verdict: {finding.verdict}; flags: {flags}")


def _summary_line(audit: Audit, name: str) -> str:
    total = len(audit.findings)
    capped = audit.candidates_capped or audit.findings_capped or audit.coverage_capped or audit.arms_capped_unions > 0
    at_least = " (at least; a cap was reached)" if capped else ""
    if not total:
        return f"No NDR unions were flagged in {name} ({audit.unions_decoded} unions decoded in all)."
    worst = audit.findings[0].verdict
    return (f"{total} NDR union findings in {name}{at_least}; most severe: {verdict_label(worst)} "
            f"({audit.unions_decoded} unions decoded in all).")


def _case_values(finding: UnionFinding, limit: int = 8) -> str:
    values = [arm.case_value for arm in finding.arms if arm.case_value is not None]
    shown = ", ".join(f"{value:#x}" for value in values[:limit])
    if len(values) > limit:
        shown += f", ... ({len(values)} in all)"
    return shown or "-"


def switch_source(finding: UnionFinding) -> str:
    """Where the union's discriminant comes from, in words (from the decoded correlation descriptor)."""
    if finding.kind == "encapsulated" or finding.correlation is None:
        increment = f", arm at +{finding.increment}" if finding.increment is not None else ""
        return f"inline discriminant in the union{increment}"
    corr = finding.correlation
    if corr.is_constant:
        return f"constant {corr.constant if corr.constant is not None else 0:#x}"
    if corr.is_callback:
        source = f"expression callback {corr.offset & 0xFFFF}"  # an unsigned index, not a signed offset
    elif corr.flag == 0x20:
        source = f"top-level parameter at stack offset {corr.offset & 0xFFFF:#x}"
    elif corr.flag == 0x80:
        source = f"top-level multidimensional parameter at stack offset {corr.offset & 0xFFFF:#x}"
    elif corr.flag == 0x10:
        source = f"field at offset {corr.offset} from the pointer"
    else:
        source = f"field at offset {corr.offset} from the enclosing structure"
    source += f", value {fc_name(corr.value_fc)}"
    if not corr.is_callback and corr.operator:
        source += f", operator {corr.operator_name}"
    if corr.range_min is not None and corr.range_max is not None:
        source += f", range {corr.range_min} to {corr.range_max}"
    return source + f"; {corr.size}-byte descriptor"


def _metadata_note(audit: Audit) -> List[str]:
    if len(audit.findings) > MAX_METADATA_FINDINGS:
        return [metadata_truncation_warning(len(audit.findings))]
    return []


def metadata_truncation_warning(findings: int) -> str:
    """The warning for a stored view summary that keeps only the first :data:`MAX_METADATA_FINDINGS` entries."""
    return (f"the summary stored in the view metadata lists only the first {MAX_METADATA_FINDINGS} of {findings} "
            f"findings; the report and the JSON export list them all")


def _form_notes(audit: Audit) -> str:
    notes = ""
    if audit.correlation_form_ambiguous:
        notes += "; forms tied in the vote, so only unions that decode with none of the tied forms count as off-form"
    if audit.correlation_form_capped:
        notes += "; chosen from a prefix of the image (a cap was reached)"
    return notes


def markdown_report(audit: Audit, title: str, name: str) -> str:
    lines = [f"# {md_escape(title)}", "", md_escape(_summary_line(audit, name)), ""]
    if audit.findings:
        lines += ["| Address | Section | Kind | Switch | Arms | Verdict | Flags | Confidence |",
                  "|---|---|---|---|---|---|---|---|"]
        for finding in audit.findings:
            lines.append(
                f"| {finding.address:#x} | {md_escape(_cut(finding.section) or '-')} | {finding.kind} | "
                f"{md_escape(finding.switch_name)} | {finding.arm_count} ({md_escape(_arm_summary(finding))}) | "
                f"{md_escape(finding.verdict)} | {md_escape(', '.join(finding.flags) or 'none')} | "
                f"{finding.confidence} |")
        lines.append("")
        lines += ["## Case values", ""]
        for finding in audit.findings:
            lines.append(f"- {finding.address:#x} ({md_escape(finding.verdict)}): {md_escape(_case_values(finding))}")
        lines.append("")
        lines += ["## Switch sources", ""]
        for finding in audit.findings:
            lines.append(f"- {finding.address:#x}: {md_escape(switch_source(finding))}; "
                         f"memory size {finding.memory_size}")
        lines.append("")
    counts = audit.verdict_counts()
    if counts:
        lines += ["## Findings by verdict", "", "| Verdict | Count |", "|---|---|"]
        lines += [f"| {md_escape(verdict_label(v))} | {counts[v]} |"
                  for v in sorted(counts, key=lambda v: -counts[v])]
        lines.append("")
    lines += ["## Scan", "",
              f"- Bytes scanned: {audit.scanned_bytes}",
              f"- Candidate positions examined: {audit.candidates_examined}",
              f"- Unions decoded: {audit.unions_decoded}",
              f"- Correlation descriptor form: {audit.correlation_size} bytes"
              f" ({audit.off_form_unions} unions decoded only with another form, medium confidence)"
              + _form_notes(audit), ""]
    warnings = list(audit.warnings) + _metadata_note(audit)
    if warnings:
        lines += ["## Warnings", ""] + [f"- {md_escape(w)}" for w in warnings] + [""]
    return "\n".join(lines)


def plaintext_report(audit: Audit, title: str, name: str) -> str:
    lines = [_plain(title), "=" * min(len(title), 80), "", _plain(_summary_line(audit, name)), ""]
    for finding in audit.findings:
        lines.append(f"{finding.address:#x}  [{_plain(_cut(finding.section)) or '-'}]  {finding.kind}  "
                     f"switch {finding.switch_name}  {finding.arm_count} arms ({_arm_summary(finding)})  "
                     f"{finding.verdict}  flags: {', '.join(finding.flags) or 'none'}  ({finding.confidence})")
    lines += ["", f"Bytes scanned: {audit.scanned_bytes}; candidates: {audit.candidates_examined}; "
              f"unions decoded: {audit.unions_decoded}."]
    if audit.findings:
        lines += ["", "Switch sources:"] + [f"  {finding.address:#x}: {_plain(switch_source(finding))}; "
                                            f"memory size {finding.memory_size}" for finding in audit.findings]
    warnings = list(audit.warnings) + _metadata_note(audit)
    if warnings:
        lines += ["", "Warnings:"] + [f"  {_plain(w)}" for w in warnings]
    return "\n".join(lines) + "\n"


def _arm_json(arm) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"kind": arm.kind, "category": arm.category, "word": arm.word}
    if arm.case_value is not None:
        entry["case_value"] = arm.case_value
    if arm.fc is not None:
        entry["fc"] = arm.fc
        entry["fc_name"] = arm.fc_label
    if arm.target is not None:
        entry["target"] = arm.target
    return entry


def _finding_json(finding: UnionFinding, include_arms: bool = True) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "address": finding.address, "section": finding.section, "kind": finding.kind,
        "switch_fc": finding.switch_fc, "switch_name": finding.switch_name, "memory_size": finding.memory_size,
        "arm_count": finding.arm_count,
        "arms": [_arm_json(a) for a in finding.arms] if include_arms else [],
        "default": _arm_json(finding.default), "flags": list(finding.flags), "verdict": finding.verdict,
        "score": finding.score, "confidence": finding.confidence,
        "client_settable_switch": finding.client_settable_switch,
    }
    if not include_arms:
        entry["arms_omitted"] = True
    if finding.increment is not None:
        entry["increment"] = finding.increment
    if finding.correlation is not None:
        corr = finding.correlation
        entry["correlation"] = {"type": corr.type_name, "flag": corr.flag, "value_fc": corr.value_fc,
                                "operator": corr.operator, "operator_name": corr.operator_name,
                                "offset": corr.offset, "robust": corr.robust,
                                "client_settable": corr.client_settable}
        if corr.constant is not None:
            entry["correlation"]["constant"] = corr.constant
        entry["correlation"]["size"] = corr.size
        if corr.range_flags is not None:
            entry["correlation"]["range_flags"] = corr.range_flags
        if corr.range_min is not None and corr.range_max is not None:
            entry["correlation"]["range_min"] = corr.range_min
            entry["correlation"]["range_max"] = corr.range_max
    entry["switch_source"] = switch_source(finding)
    return entry


def export_json(audit: Audit, name: str = "") -> Dict[str, Any]:
    """Everything found, JSON-compatible, with per-arm detail bounded to keep the output under the size cap."""
    findings: List[Dict[str, Any]] = []
    budget = MAX_JSON_ARMS
    omitted_arms = 0
    arms_capped = False
    for finding in audit.findings:
        if not arms_capped and finding.arm_count <= budget:
            findings.append(_finding_json(finding, include_arms=True))
            budget -= finding.arm_count
        else:
            arms_capped = True
            omitted_arms += finding.arm_count
            findings.append(_finding_json(finding, include_arms=False))
    warnings = list(audit.warnings)
    if arms_capped:
        warnings.append(f"the JSON export omits per-arm detail for at least {omitted_arms} arms past the "
                        f"{MAX_JSON_ARMS} arm export cap; arm counts and verdicts are still reported")
    return {
        "tool": "ndr-union-discriminant",
        "format": 1,
        "source": name,
        "unions_decoded": audit.unions_decoded,
        "scanned_bytes": audit.scanned_bytes,
        "candidates_examined": audit.candidates_examined,
        "findings_capped": audit.findings_capped,
        "candidates_capped": audit.candidates_capped,
        "coverage_capped": audit.coverage_capped,
        "arms_capped": arms_capped,
        "arms_capped_unions": audit.arms_capped_unions,
        "max_union_arms": MAX_ARMS,
        "max_json_arms": MAX_JSON_ARMS,
        "correlation_size": audit.correlation_size,
        "off_form_unions": audit.off_form_unions,
        "correlation_form_capped": audit.correlation_form_capped,
        "correlation_form_ambiguous": audit.correlation_form_ambiguous,
        "findings": findings,
        "warnings": warnings,
    }


def metadata_summary(audit: Audit) -> Dict[str, Any]:
    """A compact summary for ``bv.store_metadata`` (strings, integers, lists and dicts only)."""
    entries = []
    for finding in audit.findings[:MAX_METADATA_FINDINGS]:
        entries.append({"address": finding.address, "kind": finding.kind, "verdict": finding.verdict,
                        "switch": finding.switch_name, "arms": finding.arm_count,
                        "flags": list(finding.flags), "section": _cut(finding.section)})
    return {
        "format": METADATA_FORMAT,
        "version": METADATA_VERSION,
        "findings": len(audit.findings),
        "entries_shown": len(entries),
        "entries_truncated": len(audit.findings) > len(entries),
        "unions_decoded": audit.unions_decoded,
        "entries": entries,
    }
