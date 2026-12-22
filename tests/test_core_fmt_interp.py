from __future__ import annotations

import struct

import pytest

from ndr_union_discriminant.core import fmt_interp as fi
from ndr_union_discriminant.core.errors import LimitError, ParseError
from ndr_union_discriminant.core.pe import AddressSpace, Region


def space(data: bytes, base: int = 0x1000) -> AddressSpace:
    return AddressSpace.from_bytes(data, base=base)


def test_fc_name_known_and_unknown():
    assert fi.fc_name(0x2A) == "FC_ENCAPSULATED_UNION"
    assert fi.fc_name(0x11) == "FC_RP"
    assert fi.fc_name(0x77) == "FC_77"


def test_type_predicates():
    assert fi.is_pointer_fc(0x12) and fi.is_pointer_fc(0x2F) and not fi.is_pointer_fc(0x08)
    assert fi.is_scalar_fc(0x08) and not fi.is_scalar_fc(0x12)
    assert fi.is_valid_switch_fc(0x08) and fi.is_valid_switch_fc(0x0D) and not fi.is_valid_switch_fc(0x0A)


def test_correlation_type_name():
    assert fi.correlation_type_name(0x20) == "FC_TOP_LEVEL_CONFORMANCE"
    assert fi.correlation_type_name(0x30) == "CORRELATION_0x30"


def test_classify_arm_empty_and_no_default():
    sp = space(b"\x00\x00\xff\xff", base=0x1000)
    empty = fi.classify_arm(sp, 0x1000)
    assert empty.kind == "empty" and empty.category == "empty" and empty.fc is None
    nod = fi.classify_arm(sp, 0x1002)
    assert nod.kind == "no-default" and nod.category == "empty"


def test_classify_arm_simple_scalar_pointer_and_unknown():
    sp = space(struct.pack("<HHH", 0x8008, 0x8012, 0x8077), base=0x1000)
    scalar = fi.classify_arm(sp, 0x1000)
    assert scalar.kind == "simple" and scalar.category == "scalar" and scalar.fc == 0x08
    assert scalar.fc_label == "FC_LONG"
    pointer = fi.classify_arm(sp, 0x1002)
    assert pointer.kind == "simple" and pointer.category == "pointer" and pointer.fc == 0x12
    unknown = fi.classify_arm(sp, 0x1004)
    assert unknown.kind == "simple" and unknown.category == "unknown" and unknown.fc == 0x77


def test_classify_arm_offset_resolves_target_opcode():
    # arm field at 0x1000 holds a +4 offset; a pointer descriptor sits at 0x1004.
    data = struct.pack("<h", 4) + b"\x00\x00" + b"\x12\x00"
    sp = space(data, base=0x1000)
    arm = fi.classify_arm(sp, 0x1000)
    assert arm.kind == "offset" and arm.category == "pointer" and arm.fc == 0x12 and arm.target == 0x1004


def test_classify_arm_offset_scalar_and_aggregate():
    data = struct.pack("<h", 2) + b"\x08" + b"\x15"
    sp = space(data, base=0x2000)
    scalar = fi.classify_arm(sp, 0x2000)
    assert scalar.category == "scalar" and scalar.fc == 0x08
    data = struct.pack("<h", 4) + b"\x00\x00" + b"\x15"
    sp = space(data, base=0x2000)
    agg = fi.classify_arm(sp, 0x2000)
    assert agg.category == "aggregate" and agg.fc == 0x15


def test_classify_arm_offset_invalid_when_unmapped_or_unknown_opcode():
    sp = space(struct.pack("<h", 0x4000), base=0x1000)  # points far outside the region
    arm = fi.classify_arm(sp, 0x1000)
    assert arm.kind == "invalid" and arm.fc is None and arm.target == 0x1000 + 0x4000
    data = struct.pack("<h", 3) + b"\x00" + b"\x5c"  # FC_PAD cannot begin a descriptor
    sp = space(data, base=0x1000)
    arm = fi.classify_arm(sp, 0x1000)
    assert arm.kind == "invalid" and arm.fc == 0x5C


def test_classify_arm_raises_when_its_own_word_is_unmapped():
    sp = space(b"\x08", base=0x1000)
    with pytest.raises(ParseError):
        fi.classify_arm(sp, 0x1000)


def test_read_correlation_valid_and_robust():
    data = bytes([fi._CORRELATION_CONSTANT | 0x08, 0x00]) + struct.pack("<h", -8) + b"\xaa\xbb"
    sp = space(data, base=0x1000)
    corr = fi.read_correlation(sp, 0x1000)
    assert corr.value_fc == 0x08 and corr.is_constant and not corr.client_settable and corr.size == 4
    assert corr.type_name == "FC_CONSTANT_CONFORMANCE" and corr.operator_name == "FC_ZERO"
    robust = fi.read_correlation(sp, 0x1000, robust=True)
    assert robust.robust and robust.size == 6


def test_read_correlation_client_settable_and_callback():
    data = bytes([0x20 | 0x08, 0x59]) + struct.pack("<h", 4)
    sp = space(data, base=0x1000)
    corr = fi.read_correlation(sp, 0x1000)
    assert corr.client_settable and corr.is_callback and corr.offset == 4


def test_read_correlation_rejects_bad_flag_and_operator():
    sp = space(bytes([0x30, 0x00, 0x00, 0x00]), base=0x1000)
    with pytest.raises(ParseError, match="correlation type"):
        fi.read_correlation(sp, 0x1000)
    sp = space(bytes([0x20, 0x99, 0x00, 0x00]), base=0x1000)
    with pytest.raises(ParseError, match="correlation operator"):
        fi.read_correlation(sp, 0x1000)


def test_decode_arm_block_reads_arms_and_default():
    body = struct.pack("<HH", 8, 2)
    body += struct.pack("<I", 1) + struct.pack("<H", 0x8008)
    body += struct.pack("<I", 2) + struct.pack("<H", 0x8006)
    body += struct.pack("<H", 0)  # empty default
    sp = space(body, base=0x1000)
    block = fi.decode_arm_block(sp, 0x1000)
    assert block.memory_size == 8 and len(block.arms) == 2
    assert block.arms[0].case_value == 1 and block.arms[0].fc == 0x08
    assert block.has_default and block.default_is_empty and block.end == 0x1000 + len(body)


def test_decode_arm_block_rejects_too_many_arms():
    body = struct.pack("<HH", 0, fi.MAX_ARMS + 1)
    sp = space(body + b"\x00" * 16, base=0x1000)
    with pytest.raises(LimitError, match="too many arms"):
        fi.decode_arm_block(sp, 0x1000)


def test_decode_arm_block_masks_the_count_to_twelve_bits():
    body = struct.pack("<HH", 8, 0xF001) + struct.pack("<I", 1) + struct.pack("<H", 0x8008) + struct.pack("<H", 0)
    sp = space(body, base=0x1000)
    block = fi.decode_arm_block(sp, 0x1000)
    assert len(block.arms) == 1  # the high nibble flags are ignored


def test_read_correlation_constant_of_0x10000_or_more_is_accepted():
    # FC_CONSTANT_CONFORMANCE: the three bytes after the type byte are a 24-bit constant (high byte first, then the
    # low 16 bits), not an operator and an offset, so a high byte outside the operator set must not be rejected.
    data = bytes([fi._CORRELATION_CONSTANT | 0x08, 0x12]) + struct.pack("<H", 0x3456)
    corr = fi.read_correlation(space(data), 0x1000)
    assert corr.is_constant and corr.constant == 0x123456 and not corr.client_settable
    small = fi.read_correlation(space(bytes([fi._CORRELATION_CONSTANT | 0x08, 0x00]) + struct.pack("<H", 7)), 0x1000)
    assert small.constant == 7


def test_constant_correlation_whose_high_byte_is_0x59_is_not_a_callback():
    data = bytes([fi._CORRELATION_CONSTANT | 0x08, 0x59]) + struct.pack("<H", 1)
    corr = fi.read_correlation(space(data), 0x1000)
    assert corr.constant == 0x590001 and not corr.is_callback


def test_non_constant_correlation_has_no_constant():
    corr = fi.read_correlation(space(bytes([0x20 | 0x08, 0x00]) + struct.pack("<h", -4)), 0x1000)
    assert corr.constant is None and corr.offset == -4


def test_read_correlation_sixteen_byte_form():
    head = bytes([0x20 | 0x06, 0x00]) + struct.pack("<h", 0x20) + struct.pack("<H", 1)
    no_range = fi.read_correlation(space(head + b"\x00" * 10), 0x1000, size=16)
    assert no_range.size == 16 and no_range.robust and no_range.range_flags == 0
    assert no_range.range_min is None and no_range.range_max is None and no_range.offset == 0x20
    ranged = fi.read_correlation(space(head + bytes([1, 0]) + struct.pack("<II", 2, 0xFFFFFFFF)), 0x1000, size=16)
    assert ranged.range_flags == 1 and ranged.range_min == 2 and ranged.range_max == 0xFFFFFFFF
    four = fi.read_correlation(space(head + b"\x00" * 10), 0x1000, size=4)
    assert four.size == 4 and not four.robust and four.range_flags is None


def test_read_correlation_rejects_truncated_long_forms_and_bad_sizes():
    head = bytes([0x20 | 0x08, 0x00]) + struct.pack("<h", 0)
    with pytest.raises(ParseError, match="truncated 16-byte"):
        fi.read_correlation(space(head + b"\x00" * 6), 0x1000, size=16)
    with pytest.raises(ParseError, match="truncated 6-byte"):
        fi.read_correlation(space(head + b"\x00"), 0x1000, robust=True)
    with pytest.raises(ValueError):
        fi.read_correlation(space(head), 0x1000, size=8)
    assert fi.CORRELATION_SIZES == (4, 6, 16)


def test_switch_size_and_encapsulated_increment():
    assert fi.switch_size(0x08) == 4 and fi.switch_size(0x06) == 2 and fi.switch_size(0x01) == 1
    assert fi.switch_size(0x0D) == 2 and fi.switch_size(0x0E) == 4 and fi.switch_size(0x0A) is None
    assert fi.is_valid_encapsulated_increment(4, 0x08) and fi.is_valid_encapsulated_increment(8, 0x06)
    assert not fi.is_valid_encapsulated_increment(2, 0x08) and not fi.is_valid_encapsulated_increment(0, 0x01)
    assert not fi.is_valid_encapsulated_increment(15, 0x01) and not fi.is_valid_encapsulated_increment(4, 0x0A)
