"""Mutation fuzzing: malformed input only ever raises ParseError, and findings stay bounded."""

from __future__ import annotations

import os
import random
import time

import pytest

from ndr_union_discriminant.core import fmt_interp as fi
from ndr_union_discriminant.core.errors import ParseError
from ndr_union_discriminant.core.pe import AddressSpace, Region, load_pe
from ndr_union_discriminant.core.fmt_interp import MAX_ARMS
from ndr_union_discriminant.core.unions import AuditOptions, audit_pe, decode_union_at, scan_space

from pefixtures import (FC_LONG, FC_STRUCT, FC_UP, FormatString, empty, no_default, pe_with_format_string, pointer,
                        simple)

ITERATIONS = 2500
#: Opt-in clock bounds (``NDR_UNION_DISCRIMINANT_PERF=1``): the work and every functional assertion run either way.
PERF = os.environ.get("NDR_UNION_DISCRIMINANT_PERF") == "1"


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        if not buf:
            buf += bytes([rng.randrange(256)])
        choice = rng.random()
        position = rng.randrange(len(buf))
        if choice < 0.4:
            buf[position] ^= 1 << rng.randrange(8)
        elif choice < 0.6:
            buf[position] = rng.choice((0x00, 0x2A, 0x2B, 0x80, 0xFF, rng.randrange(256)))
        elif choice < 0.75:
            del buf[position:position + rng.randint(1, 8)]
        elif choice < 0.9:
            buf[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            del buf[rng.randrange(len(buf)):]
    return bytes(buf)


def _sample_blob() -> bytes:
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    sd = fs.struct_descriptor(FC_STRUCT)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty())
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), pointer(sd)], default=no_default())
    fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG)], default=no_default(), constant_switch=True)
    return fs.finish()


def _check_findings(audit) -> None:
    assert len(audit.findings) <= audit.unions_decoded
    for finding in audit.findings:
        assert len(finding.arms) <= MAX_ARMS
        assert finding.kind in ("encapsulated", "non-encapsulated")
        assert finding.score >= 0
        for arm in finding.arms:
            assert arm.category in ("scalar", "pointer", "aggregate", "empty", "unknown")


def test_mutated_pe_images_raise_only_parse_errors():
    rng = random.Random(1)
    image, _va = pe_with_format_string(_sample_blob())
    longest = 0.0
    for _ in range(ITERATIONS):
        data = mutate(rng, image)
        start = time.process_time()
        try:
            pe = load_pe(data)
        except ParseError:
            continue
        audit = audit_pe(data, AuditOptions(report_scalar_unions=True))
        longest = max(longest, time.process_time() - start)
        assert pe.ptrsize in (4, 8)
        _check_findings(audit)
    if PERF:
        assert longest < 5


def test_mutated_format_strings_scan_safely():
    rng = random.Random(2)
    blob = _sample_blob()
    kept = 0
    for _ in range(ITERATIONS):
        mutated = mutate(rng, blob)
        space = AddressSpace([Region(0x1000, mutated, ".rdata")])
        audit = scan_space(space, AuditOptions(report_scalar_unions=True))
        _check_findings(audit)
        kept += len(audit.findings)
        # decoding any single position never raises
        for offset in range(0, min(len(mutated), 64)):
            decode_union_at(space, 0x1000 + offset)
    assert kept >= 0  # the loop completed without an unexpected exception


def test_mutated_arm_blocks_and_correlations_raise_only_parse_errors():
    rng = random.Random(3)
    base = bytes(bytearray(rng.randrange(256) for _ in range(64)))
    for _ in range(ITERATIONS):
        data = mutate(rng, base)
        space = AddressSpace([Region(0x1000, data, "")])
        for offset in (0, 2, 4):
            try:
                fi.decode_arm_block(space, 0x1000 + offset)
            except ParseError:
                pass
            try:
                fi.read_correlation(space, 0x1000 + offset, robust=bool(offset % 2))
            except ParseError:
                pass
            try:
                fi.classify_arm(space, 0x1000 + offset)
            except ParseError:
                pass


def test_random_bytes_never_crash_the_scan():
    rng = random.Random(4)
    for _ in range(ITERATIONS // 5):
        length = rng.randint(0, 96)
        data = bytes(rng.randrange(256) for _ in range(length))
        space = AddressSpace([Region(0x2000, data, ".data")]) if data else AddressSpace()
        audit = scan_space(space, AuditOptions(report_scalar_unions=rng.random() < 0.5))
        _check_findings(audit)


def _sixteen_byte_blob() -> bytes:
    fs = FormatString()
    pd = fs.pointer_descriptor(FC_UP)
    sd = fs.struct_descriptor(FC_STRUCT)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), simple(FC_LONG)], default=no_default(), corr_size=16)
    fs.non_encapsulated_union(FC_LONG, [pointer(pd), pointer(sd)], default=empty(), corr_size=16,
                              corr_range=(1, 1000))
    fs.non_encapsulated_union(FC_LONG, [simple(FC_LONG)], default=no_default(), corr_size=6)
    fs.encapsulated_union(FC_LONG, [simple(FC_LONG), pointer(pd)], default=empty(), increment=8)
    return fs.finish()


def test_mutated_sixteen_byte_correlation_forms_scan_safely():
    rng = random.Random(5)
    blob = _sixteen_byte_blob()
    clean = scan_space(AddressSpace([Region(0x1000, blob, ".rdata")]), AuditOptions(report_scalar_unions=True))
    assert clean.correlation_size == 16 and clean.unions_decoded == 4 and clean.off_form_unions == 1
    for _ in range(ITERATIONS):
        mutated = mutate(rng, blob)
        space = AddressSpace([Region(0x1000, mutated, ".rdata")])
        audit = scan_space(space, AuditOptions(report_scalar_unions=True))
        _check_findings(audit)
        assert audit.correlation_size in fi.CORRELATION_SIZES and audit.off_form_unions <= audit.unions_decoded
        for finding in audit.findings:
            if finding.correlation is not None:
                assert finding.correlation.size in fi.CORRELATION_SIZES
            if finding.kind == "encapsulated":
                assert fi.is_valid_encapsulated_increment(finding.increment, finding.switch_fc)
        for offset in range(0, min(len(mutated), 48)):
            for size in fi.CORRELATION_SIZES:
                try:
                    fi.read_correlation(space, 0x1000 + offset, size=size)
                except ParseError:
                    pass
