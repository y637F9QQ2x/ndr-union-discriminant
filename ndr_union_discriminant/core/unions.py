"""Find every NDR union in a PE's type format strings and judge its discriminant safety.

This is the plugin's named research artifact: a byte-level NDR union arm and
discriminant integrity verdict.  For each ``FC_ENCAPSULATED_UNION`` and
``FC_NON_ENCAPSULATED_UNION`` the scanner decodes the switch type, every arm
(case value and arm type) and the trailing default arm, then flags the three
union type-confusion preconditions the Akamai union bug class rests on:

* a missing default arm (a mismatched discriminant then raises an exception, a
  denial-of-service and an availability signal; an empty default silently
  drops the value);
* arms that mix a pointer descriptor and a scalar descriptor under one
  discriminant (the same bytes can be read as a pointer or as an integer); and
* for a non-encapsulated union, a ``switch_is`` discriminant that a client can
  set (the correlation descriptor is not a constant), so an attacker chooses
  which arm, and therefore which interpretation, applies.

The core is self-contained: it parses a PE's bytes (or works over an
:class:`~.pe.AddressSpace` a Binary Ninja view supplies), scans only the data
sections by default, caps the candidates it examines and the findings it keeps,
and reports honest "at least N" counts when a cap is reached.  It raises only
:class:`ParseError` for malformed input.
"""

from __future__ import annotations

import dataclasses
import heapq
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import fmt_interp as fi
from .errors import LimitError, ParseError, cancel_poll
from .pe import AddressSpace, PEImage, SectionInfo, load_pe

__all__ = [
    "MAX_CANDIDATES", "MAX_FINDINGS", "POLL_CANDIDATES", "Audit", "AuditOptions", "UnionFinding", "VERDICT_SCORES",
    "audit_image", "audit_pe", "decode_union_at", "scan_space",
]

#: Hard cap on the byte positions the scan examines as union candidates in one run.
MAX_CANDIDATES = 8_000_000
#: Hard cap on the findings one run keeps (reporting "at least N" past it).
MAX_FINDINGS = 100_000
#: Hard cap on the total arms decoded across a scan, both passes together (bounds the work a crafted section
#: can cause).  The correlation-form vote charges the same counter and stops at half of it, so the
#: candidate scan always keeps at least the other half.
MAX_TOTAL_ARMS = 4_000_000
#: Candidate positions between two cancellation polls and progress updates.
POLL_CANDIDATES = 65536
#: Bytes of a region searched between two cancellation polls, so a marker-free span stays cancellable
#: and no single C-level ``bytes.find`` runs over a whole multi-gigabyte region at once.
SCAN_WINDOW = 1 << 18
#: Each verdict and the severity score the report ranks by (higher is more dangerous).
VERDICT_SCORES = MappingProxyType({
    "type-confusion-precondition": 100,
    "pointer-arm-confusion": 80,
    "missing-default": 60,
    "missing-default-constant-switch": 45,
    "mixed-arms-constant-switch": 50,
    "review": 30,
    "scalar-union": 10,
})
#: Findings at or above this score are kept unless scalar unions are asked for too.
_DEFAULT_MIN_SCORE = 30


@dataclass(frozen=True)
class AuditOptions:
    """What the scan looks at and how much it keeps."""

    scan_all_sections: bool = False   # also scan executable sections (type format strings live in data)
    report_scalar_unions: bool = False  # keep unions with only scalar arms and no other signal
    max_findings: int = MAX_FINDINGS
    max_candidates: int = MAX_CANDIDATES

    @property
    def min_score(self) -> int:
        return 0 if self.report_scalar_unions else _DEFAULT_MIN_SCORE


@dataclass(frozen=True)
class UnionFinding:
    """One decoded union and its discriminant-safety verdict."""

    address: int
    kind: str                       # "encapsulated" or "non-encapsulated"
    switch_fc: int
    arms: Tuple[fi.Arm, ...]
    default: fi.Arm
    memory_size: int
    increment: Optional[int] = None            # encapsulated only
    correlation: Optional[fi.Correlation] = None  # non-encapsulated only
    section: str = ""
    flags: Tuple[str, ...] = ()
    verdict: str = "review"
    confidence: str = "high"

    @property
    def switch_name(self) -> str:
        return fi.fc_name(self.switch_fc)

    @property
    def score(self) -> int:
        return VERDICT_SCORES.get(self.verdict, 0)

    @property
    def client_settable_switch(self) -> bool:
        return "client-settable-switch" in self.flags or "inline-discriminant" in self.flags

    @property
    def arm_count(self) -> int:
        return len(self.arms)

    def category_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {"scalar": 0, "pointer": 0, "aggregate": 0, "empty": 0, "unknown": 0}
        for arm in self.arms:
            counts[arm.category] = counts.get(arm.category, 0) + 1
        return counts


@dataclass
class Audit:
    """The result of one scan: the findings and honest bookkeeping about caps."""

    findings: List[UnionFinding] = field(default_factory=list)
    scanned_bytes: int = 0
    candidates_examined: int = 0
    unions_decoded: int = 0
    findings_capped: bool = False
    candidates_capped: bool = False
    coverage_capped: bool = False
    arms_capped_unions: int = 0     # well-formed candidates not decoded because they declare more than MAX_ARMS arms
    warnings: List[str] = field(default_factory=list)
    correlation_size: int = 4       # the correlation descriptor form (4, 6 or 16 bytes) chosen for this image
    off_form_unions: int = 0        # non-encapsulated unions that decode only with another form (medium confidence)
    correlation_form_capped: bool = False     # the form vote stopped at a cap and saw only a prefix of the image
    correlation_form_ambiguous: bool = False  # forms tied in the vote; only unions of a non-tied form are off-form

    @property
    def total_at_least(self) -> int:
        """How many findings were decoded, which is a lower bound once a cap was hit."""
        return self.unions_decoded

    def verdict_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.verdict] = counts.get(finding.verdict, 0) + 1
        return counts


def _typed_arms(arms: Tuple[fi.Arm, ...], default: fi.Arm) -> List[fi.Arm]:
    typed = [arm for arm in arms if arm.kind in ("simple", "offset")]
    if default.kind in ("simple", "offset"):
        typed.append(default)
    return typed


def _judge(kind: str, arms: Tuple[fi.Arm, ...], default: fi.Arm,
           correlation: Optional[fi.Correlation]) -> Tuple[List[str], str]:
    """Compute the flag list and the verdict for a decoded union."""
    flags: List[str] = []
    if kind == "encapsulated":
        client_settable = True
        flags.append("inline-discriminant")
    else:
        client_settable = correlation is not None and correlation.client_settable
        if client_settable:
            flags.append("client-settable-switch")
        if correlation is not None and correlation.is_callback:
            flags.append("callback-switch")

    typed = _typed_arms(arms, default)
    pointer_arms = [a for a in typed if a.category == "pointer"]
    scalar_arms = [a for a in typed if a.category == "scalar"]
    aggregate_arms = [a for a in typed if a.category == "aggregate"]
    mixed = bool(pointer_arms) and bool(scalar_arms)
    if mixed:
        flags.append("mixed-pointer-scalar")
    if len(pointer_arms) >= 2:
        flags.append("multiple-pointer-arms")
    if aggregate_arms and pointer_arms:
        flags.append("pointer-and-aggregate-arms")

    missing_default = default.kind == "no-default"
    if missing_default:
        flags.append("no-default-arm")
    elif default.kind == "empty":
        flags.append("empty-default-arm")

    if client_settable and mixed:
        verdict = "type-confusion-precondition"
    elif client_settable and pointer_arms and (len(pointer_arms) >= 2 or aggregate_arms):
        verdict = "pointer-arm-confusion"
    elif missing_default:
        verdict = "missing-default" if client_settable else "missing-default-constant-switch"
    elif mixed:
        verdict = "mixed-arms-constant-switch"
    elif client_settable and (pointer_arms or aggregate_arms):
        verdict = "review"
    else:
        verdict = "scalar-union"
    return flags, verdict


def _confidence(arms: Tuple[fi.Arm, ...], default: fi.Arm, correlation: Optional[fi.Correlation]) -> str:
    resolved = sum(1 for a in arms if a.kind == "offset") + (1 if default.kind == "offset" else 0)
    if resolved >= 1 or len(arms) >= 2:
        return "high"
    return "medium"


def decode_union_at(space: AddressSpace, address: int, section: str = "",
                    work: Optional[List[int]] = None,
                    capped: Optional[List[int]] = None, *,
                    forms: Sequence[int] = fi.CORRELATION_SIZES) -> Optional[UnionFinding]:
    """Decode and validate a union at ``address``; return a finding, or ``None`` when it is not a valid union.

    A byte that merely happens to be ``0x2a``/``0x2b`` almost never satisfies
    every structural constraint (a valid switch type, a well-formed correlation
    descriptor, an arm block that fits in the section, and arms that each resolve
    to a known descriptor opcode), so a failed decode returns ``None`` rather
    than a finding.  ``work`` accumulates the arms decoded, so a scan can bound
    its total work.  ``capped``, when given, is a one-element list counting the
    well-formed candidates that were not decoded only because they declare more
    than :data:`~.fmt_interp.MAX_ARMS` arms, so a scan can report the cap.
    ``forms`` is the order in which a non-encapsulated union's correlation
    descriptor sizes are tried (the first size that yields a valid union wins).
    """
    opcode = space.byte_at(address)
    if opcode == fi.FC_ENCAPSULATED_UNION:
        return _decode_encapsulated(space, address, section, work, capped)
    if opcode == fi.FC_NON_ENCAPSULATED_UNION:
        return _decode_non_encapsulated(space, address, section, work, capped, forms)
    return None


def _plausible_capped_block(space: AddressSpace, arms_base: int, work: Optional[List[int]]) -> bool:
    """Whether an arm block that declares more than ``MAX_ARMS`` arms would be a valid union but for the cap.

    It must be mapped whole, every arm and the default arm must be valid, the
    arms must not all be empty, and the case values must be distinct (a union's
    case labels are unique), so the arm-cap warning counts candidates that look
    like real unions and not unrelated bytes.  The check stops at the first
    failing arm, and the arms it examines count toward the scan's arm budget.
    """
    try:
        num_arms = space.u16(arms_base + 2) & 0x0FFF
        if not space.contains(arms_base, 4 + 6 * num_arms + 2):
            return False
        cases = set()
        typed = False
        for index in range(num_arms):
            if work is not None:
                work[0] += 1
            record = arms_base + 4 + 6 * index
            case_value = space.u32(record)
            arm = fi.classify_arm(space, record + 4)
            if arm.kind == "invalid" or case_value in cases:
                return False
            cases.add(case_value)
            typed = typed or arm.kind != "empty"
        default = fi.classify_arm(space, arms_base + 4 + 6 * num_arms)
    except ParseError:
        return False
    return typed and default.kind != "invalid"


def _note_capped(space: AddressSpace, arms_base: int, work: Optional[List[int]],
                 capped: Optional[List[int]]) -> None:
    if capped is not None and _plausible_capped_block(space, arms_base, work):
        capped[0] += 1


def _valid_arms(block: fi.ArmBlock) -> bool:
    if not block.arms:
        return False
    if any(arm.kind == "invalid" for arm in block.arms):
        return False
    if block.default.kind == "invalid":
        return False
    return True


def _finalize(address: int, kind: str, switch_fc: int, block: fi.ArmBlock, section: str,
              increment: Optional[int], correlation: Optional[fi.Correlation]) -> UnionFinding:
    flags, verdict = _judge(kind, block.arms, block.default, correlation)
    return UnionFinding(
        address=address, kind=kind, switch_fc=switch_fc, arms=block.arms, default=block.default,
        memory_size=block.memory_size, increment=increment, correlation=correlation, section=section,
        flags=tuple(flags), verdict=verdict, confidence=_confidence(block.arms, block.default, correlation),
    )


def _decode_encapsulated(space: AddressSpace, address: int, section: str,
                         work: Optional[List[int]], capped: Optional[List[int]] = None) -> Optional[UnionFinding]:
    try:
        switch_byte = space.u8(address + 1)
        switch_fc = switch_byte & 0x0F
        increment = (switch_byte & 0xF0) >> 4
        if not fi.is_valid_switch_fc(switch_fc):
            return None
        if not fi.is_valid_encapsulated_increment(increment, switch_fc):
            return None  # MIDL never emits this increment: not a union header (often pointer-table bytes)
        block = fi.decode_arm_block(space, address + 2, work)
    except LimitError:
        _note_capped(space, address + 2, work, capped)
        return None
    except ParseError:
        return None
    if not _valid_arms(block):
        return None
    return _finalize(address, "encapsulated", switch_fc, block, section, increment, None)


def _decode_non_encapsulated(space: AddressSpace, address: int, section: str,
                             work: Optional[List[int]], capped: Optional[List[int]] = None,
                             forms: Sequence[int] = fi.CORRELATION_SIZES) -> Optional[UnionFinding]:
    try:
        switch_fc = space.u8(address + 1)
        if not fi.is_valid_switch_fc(switch_fc):
            return None
    except ParseError:
        return None
    # The 4-byte correlation is the NDR20 default; the robust build appends two flag bytes (6 bytes), and
    # range-on-conformance builds append 10 more bytes of range data (16 bytes).  ``forms`` is the try order.
    capped_bases: List[int] = []
    for size in forms:
        try:
            correlation = fi.read_correlation(space, address + 2, size=size)
            arms_offset_pos = address + 2 + correlation.size
            arms_base = arms_offset_pos + space.s16(arms_offset_pos)
            block = fi.decode_arm_block(space, arms_base, work)
        except LimitError:
            capped_bases.append(arms_base)
            continue
        except ParseError:
            continue
        if _valid_arms(block):
            return _finalize(address, "non-encapsulated", switch_fc, block, section, None, correlation)
    if capped is not None and any(_plausible_capped_block(space, base, work) for base in capped_bases):
        capped[0] += 1
    return None


def _scanned_regions(space: AddressSpace, options: AuditOptions):
    for region in space.regions:
        if not region.readable:
            continue
        if region.executable and not options.scan_all_sections:
            continue
        yield region


def _retain(heap: List[Tuple[Tuple[int, int], UnionFinding]], finding: UnionFinding, limit: int) -> bool:
    """Keep the ``limit`` most dangerous findings in a bounded max-severity heap.

    ``heap`` holds ``((score, -address), finding)`` so its smallest element is
    the one that would sort LAST in the final ``(-score, address)`` order, that
    is the finding to drop first when the cap is reached.  Because every finding
    has a unique address (candidate positions are strictly increasing within a
    needle pass and regions do not overlap), the ``(score, -address)`` key is
    unique and the findings themselves are never compared.  Returns ``True`` when
    a finding was dropped, so the caller can record that the keep set was capped.
    """
    if limit <= 0:
        return True
    key = (finding.score, -finding.address)
    if len(heap) < limit:
        heapq.heappush(heap, (key, finding))
        return False
    if key > heap[0][0]:
        heapq.heapreplace(heap, (key, finding))
    return True


def _choose_correlation_size(space: AddressSpace, options: AuditOptions, tick,
                             progress: Optional[Callable[[str], None]],
                             work: List[int]) -> Tuple[Tuple[int, ...], bool, int]:
    """The correlation descriptor size most non-encapsulated union candidates of ``space`` decode with.

    One MIDL build uses one correlation descriptor form for a whole image, so
    the form is chosen once per image (by which form yields the most valid
    unions), not per candidate: a coincidental decode with another form then
    stands out instead of silently winning.  Ties keep the order of
    :data:`~.fmt_interp.CORRELATION_SIZES` (the 4-byte form first, as before)
    but are reported as ambiguous.  The arms this pass decodes are charged to
    ``work``, the scan's own counter, and the pass stops at half of
    :data:`MAX_TOTAL_ARMS` or at the candidate cap; past a cap it decides on
    what it has seen.  Returns ``(leaders, capped, examined)``: ``leaders`` is
    every form with the top vote count, in that order (more than one means a
    tie), and ``leaders[0]`` is the chosen form.
    """
    votes = {size: 0 for size in fi.CORRELATION_SIZES}
    budget = MAX_TOTAL_ARMS // 2
    examined = 0
    marker = bytes([fi.FC_NON_ENCAPSULATED_UNION])
    for region in _scanned_regions(space, options):
        data = region.data
        length = len(data)
        window = 0
        while window < length:
            if tick is not None:
                tick()
            if progress is not None:
                progress(f"Choosing the correlation descriptor form ({examined} positions)")
            window_end = min(window + SCAN_WINDOW, length)
            found = data.find(marker, window, window_end)
            while found >= 0:
                if examined >= options.max_candidates or work[0] >= budget:
                    return _leading_sizes(votes), True, examined
                examined += 1
                if tick is not None and examined % POLL_CANDIDATES == 0:
                    tick()
                address = region.start + found
                for size in fi.CORRELATION_SIZES:
                    if _decode_non_encapsulated(space, address, "", work, None, (size,)) is not None:
                        votes[size] += 1
                found = data.find(marker, found + 1, window_end)
            window = window_end
    return _leading_sizes(votes), False, examined


def _leading_sizes(votes: Dict[int, int]) -> Tuple[int, ...]:
    """The forms with the top vote count, in :data:`~.fmt_interp.CORRELATION_SIZES` order.

    With no votes at all the 4-byte form alone leads (no evidence, no tie).
    """
    top = max(votes.values())
    if top == 0:
        return (fi.CORRELATION_SIZES[0],)
    return tuple(size for size in fi.CORRELATION_SIZES if votes[size] == top)


def scan_space(space: AddressSpace, options: AuditOptions = AuditOptions(), *,
               section_name: Optional[Callable[[int], str]] = None,
               progress: Optional[Callable[[str], None]] = None,
               should_cancel: Optional[Callable[[], bool]] = None) -> Audit:
    """Scan every selected region of ``space`` for unions and judge each one.

    Candidate positions for both union opcodes are examined in one ascending
    address order (not one whole opcode class before the other), so a candidate
    or work cap trims the two classes evenly instead of starving the
    client-settable non-encapsulated class.  When more than ``max_findings`` pass
    the score filter, the scan keeps the most dangerous ones (not the first ones
    decoded), so the ranked report never omits a higher-severity union in favour
    of a lower-severity one decoded earlier.

    The correlation descriptor form (4, 6 or 16 bytes) is chosen once for the
    whole space by a first bounded pass (:func:`_choose_correlation_size`).  A
    non-encapsulated union is decoded with that form first; one that decodes
    only with another form is still reported, with ``confidence`` lowered to
    ``"medium"`` and counted in :attr:`Audit.off_form_unions`.  When forms tie
    in the vote (:attr:`Audit.correlation_form_ambiguous`), every tied form
    counts as preferred: only a union that decodes with none of them is marked
    off-form.  The vote and the scan share one arm counter,
    so :data:`MAX_TOTAL_ARMS` bounds both passes together.
    """
    audit = Audit()
    tick = cancel_poll(should_cancel)
    work = [0]
    leaders, form_capped, voted = _choose_correlation_size(space, options, tick, progress, work)
    preferred = leaders[0]
    # Tied leaders are tried before the other forms, so a union that decodes with any leader reports that leader.
    forms = leaders + tuple(size for size in fi.CORRELATION_SIZES if size not in leaders)
    audit.correlation_size = preferred
    audit.correlation_form_capped = form_capped
    audit.correlation_form_ambiguous = len(leaders) > 1
    heap: List[Tuple[Tuple[int, int], UnionFinding]] = []
    capped = [0]
    examined = 0
    stop = False
    markers = (bytes([fi.FC_ENCAPSULATED_UNION]), bytes([fi.FC_NON_ENCAPSULATED_UNION]))
    for region in _scanned_regions(space, options):
        if stop:
            break
        data = region.data
        length = len(data)
        window = 0
        while window < length and not stop:
            if tick is not None:
                tick()
            if progress is not None:
                progress(f"Scanning for NDR unions ({examined} positions, {len(heap)} kept)")
            window_end = min(window + SCAN_WINDOW, length)
            audit.scanned_bytes += window_end - window
            positions: List[int] = []
            for marker in markers:
                found = data.find(marker, window, window_end)
                while found >= 0:
                    positions.append(found)
                    found = data.find(marker, found + 1, window_end)
            positions.sort()
            for pos in positions:
                if examined >= options.max_candidates or work[0] >= MAX_TOTAL_ARMS:
                    audit.candidates_capped = True
                    stop = True
                    break
                examined += 1
                if tick is not None and examined % POLL_CANDIDATES == 0:
                    tick()
                address = region.start + pos
                name = section_name(address) if section_name is not None else region.name
                finding = decode_union_at(space, address, name or region.name, work, capped, forms=forms)
                if finding is not None:
                    audit.unions_decoded += 1
                    if (finding.correlation is not None
                            and finding.correlation.size not in leaders):
                        audit.off_form_unions += 1
                        finding = dataclasses.replace(finding, confidence="medium")
                    if finding.score >= options.min_score:
                        if _retain(heap, finding, options.max_findings):
                            audit.findings_capped = True
            window = window_end
    kept = [finding for _key, finding in heap]
    kept.sort(key=lambda f: (-f.score, f.address))
    audit.findings = kept
    audit.candidates_examined = examined
    audit.arms_capped_unions = capped[0]
    if audit.correlation_form_capped:
        audit.warnings.append(f"the correlation descriptor form was chosen from the first {voted} union candidate "
                              f"positions only (a cap was reached: candidates {options.max_candidates}, arms "
                              f"{MAX_TOTAL_ARMS // 2} for this pass)")
    if audit.arms_capped_unions:
        audit.warnings.append(f"at least {audit.arms_capped_unions} union candidates declare more than "
                              f"{fi.MAX_ARMS} arms (the per-union arm cap) and were not decoded; they are not in "
                              f"the findings, so at least {audit.unions_decoded} unions were decoded and more may "
                              f"exist")
    if audit.candidates_capped:
        audit.warnings.append(f"a scan cap was reached (candidates examined {examined} of at most "
                              f"{options.max_candidates}, arms decoded {work[0]} of at most {MAX_TOTAL_ARMS}); "
                              f"at least {audit.unions_decoded} unions exist")
    if audit.findings_capped:
        audit.warnings.append(f"more than {options.max_findings} findings were decoded; at least "
                              f"{audit.unions_decoded} unions exist, only the {options.max_findings} most severe "
                              f"are reported")
    return audit


def audit_image(image: PEImage, options: AuditOptions = AuditOptions(), *,
                progress: Optional[Callable[[str], None]] = None,
                should_cancel: Optional[Callable[[], bool]] = None) -> Audit:
    """Scan a parsed :class:`~.pe.PEImage`, naming each finding's section."""
    lookup = image.section_lookup()  # built once: one bisection per candidate, not a scan of every header

    def name_of(address: int) -> str:
        section = lookup(address)
        return section.name if section is not None else ""

    audit = scan_space(image.space, options, section_name=name_of, progress=progress, should_cancel=should_cancel)
    if image.coverage_warnings:
        audit.coverage_capped = True
        audit.warnings.extend(image.coverage_warnings)
    return audit


def audit_pe(data: bytes, options: AuditOptions = AuditOptions(), *,
             progress: Optional[Callable[[str], None]] = None,
             should_cancel: Optional[Callable[[], bool]] = None) -> Audit:
    """Parse ``data`` as a PE image and audit its unions (the orchestrator ``raw_bytes`` entry point)."""
    image = load_pe(data)
    return audit_image(image, options, progress=progress, should_cancel=should_cancel)
