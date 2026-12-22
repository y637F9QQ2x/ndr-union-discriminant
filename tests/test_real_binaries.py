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


#: The NDR20 transfer-syntax GUID 8a885d04-1ceb-11c9-9fe8-08002b104860 as it is stored in an image.
NDR20_GUID = bytes.fromhex("045d888aeb1cc9119fe808002b104860")
#: Per-image bound on the candidates the recall check decodes one by one (keeps the opt-in run bounded).
_RECALL_CANDIDATES = 200_000


def _per_candidate_decodes(data):
    """Unions that decode at any union opcode with any correlation form (no per-image form choice)."""
    from ndr_union_discriminant.core.pe import load_pe
    from ndr_union_discriminant.core.unions import decode_union_at
    image = load_pe(data)
    found = 0
    examined = 0
    for region in image.space.regions:
        if not region.readable or region.executable:
            continue
        for marker in (b"\x2a", b"\x2b"):
            pos = region.data.find(marker)
            while pos >= 0 and examined < _RECALL_CANDIDATES:
                examined += 1
                if decode_union_at(image.space, region.start + pos) is not None:
                    found += 1
                pos = region.data.find(marker, pos + 1)
    return found


def test_recall_images_with_unions_never_report_zero():
    """Recall regression: an NDR20 image whose candidates decode one by one must not audit to zero unions.

    Images that carry the NDR20 GUID but decode no union at all are listed as a
    warning (many RPC interfaces have no unions, so that alone is not a failure).
    """
    import warnings
    zero = []
    for path in _pe_files():
        data = path.read_bytes()
        if not is_pe(data) or NDR20_GUID not in data:
            continue
        try:
            audit = audit_pe(data, AuditOptions(report_scalar_unions=True))
            decodable = _per_candidate_decodes(data)
        except ParseError:
            continue
        if decodable:
            assert audit.unions_decoded > 0, f"{path.name}: {decodable} unions decode one by one, the audit found none"
        elif audit.unions_decoded == 0:
            zero.append(path.name)
    if zero:
        warnings.warn(f"{len(zero)} NDR20 images decode no union: {', '.join(zero[:50])}")
