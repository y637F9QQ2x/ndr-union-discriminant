"""Opt-in: audit real PE files under a directory named by NDR_UNION_DISCRIMINANT_SAMPLES.

Skipped by default (no such directory ships with the repository). Point the
variable at a folder of Windows DLLs, for example a copy of ``system32``, to
confirm the auditor stays bounded and raises nothing on real images.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ndr_union_discriminant.core.errors import ParseError
from ndr_union_discriminant.core.pe import is_pe
from ndr_union_discriminant.core.unions import AuditOptions, audit_pe

SAMPLES = os.environ.get("NDR_UNION_DISCRIMINANT_SAMPLES")
pytestmark = pytest.mark.skipif(not SAMPLES, reason="set NDR_UNION_DISCRIMINANT_SAMPLES to a directory of PE files")


def _pe_files():
    root = Path(SAMPLES)
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in (".dll", ".exe", ".sys"):
            yield path


def test_sample_binaries_audit_without_crashing():
    audited = 0
    for path in _pe_files():
        data = path.read_bytes()
        if not is_pe(data):
            continue
        audited += 1
        try:
            audit = audit_pe(data, AuditOptions(report_scalar_unions=True))
        except ParseError:
            continue
        assert len(audit.findings) <= audit.unions_decoded
        for finding in audit.findings:
            assert finding.kind in ("encapsulated", "non-encapsulated")
    assert audited > 0, "no PE files were found under the samples directory"
