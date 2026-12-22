"""A bounded interpreter for the NDR (MIDL) type-format-string bytes that describe a union.

The MIDL compiler encodes every RPC parameter and type as a little stream of
``FC_*`` format-string bytes in the image.  This module holds the public
``FC_*`` opcode table (re-derived from the MIDL ABI, no third-party code), and
the small, strictly bounded readers the auditor needs:

* :func:`classify_arm` turns a 2-byte union arm descriptor into a scalar,
  pointer, aggregate or empty classification, following the single offset it
  may carry (once, never recursively) to read the opcode of the arm's type.
* :func:`read_correlation` reads the 4-byte (or robust 6-byte, or
  range-on-conformance 16-byte) correlation descriptor a non-encapsulated
  union uses to find its ``switch_is`` discriminant, and says whether that
  discriminant is client-settable.
* :func:`decode_arm_block` walks the ``union_arm_selector`` (memory size, arm
  count, each ``(case value, arm type)``, then the trailing default arm).

The byte layout follows the Microsoft "RPC NDR Format Strings" documentation
and [MS-RPCE]; it is the stable MIDL ABI.  This module interprets supplied
bytes only: it reads through an :class:`~.pe.AddressSpace`, never from a file,
keeps no mutable module state, caps the arm count, and raises only
:class:`ParseError` (or :class:`ValueError`/:class:`TypeError` for a misuse of
the API) on anything malformed.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import List, Optional, Tuple

from .errors import LimitError, ParseError
from .pe import AddressSpace

__all__ = [
    "CORRELATION_SIZES", "FC_DEFAULT_NONE", "FC_ENCAPSULATED_UNION", "FC_NON_ENCAPSULATED_UNION", "MAGIC_SIMPLE",
    "MAX_ARMS", "Arm", "ArmBlock", "Correlation", "arm_category", "classify_arm", "correlation_type_name",
    "decode_arm_block", "fc_name", "is_pointer_fc", "is_scalar_fc", "is_valid_encapsulated_increment",
    "is_valid_switch_fc", "read_correlation", "switch_size",
]

# --------------------------------------------------------------------------- FC opcode table (MIDL ABI)

#: Every documented ``FC_*`` format character and its value (the stable MIDL ABI; re-derived, not copied).
_FC_NAMES = MappingProxyType({
    0x00: "FC_ZERO", 0x01: "FC_BYTE", 0x02: "FC_CHAR", 0x03: "FC_SMALL", 0x04: "FC_USMALL", 0x05: "FC_WCHAR",
    0x06: "FC_SHORT", 0x07: "FC_USHORT", 0x08: "FC_LONG", 0x09: "FC_ULONG", 0x0A: "FC_FLOAT", 0x0B: "FC_HYPER",
    0x0C: "FC_DOUBLE", 0x0D: "FC_ENUM16", 0x0E: "FC_ENUM32", 0x0F: "FC_IGNORE", 0x10: "FC_ERROR_STATUS_T",
    0x11: "FC_RP", 0x12: "FC_UP", 0x13: "FC_OP", 0x14: "FC_FP", 0x15: "FC_STRUCT", 0x16: "FC_PSTRUCT",
    0x17: "FC_CSTRUCT", 0x18: "FC_CPSTRUCT", 0x19: "FC_CVSTRUCT", 0x1A: "FC_BOGUS_STRUCT", 0x1B: "FC_CARRAY",
    0x1C: "FC_CVARRAY", 0x1D: "FC_SMFARRAY", 0x1E: "FC_LGFARRAY", 0x1F: "FC_SMVARRAY", 0x20: "FC_LGVARRAY",
    0x21: "FC_BOGUS_ARRAY", 0x22: "FC_C_CSTRING", 0x23: "FC_C_BSTRING", 0x24: "FC_C_SSTRING", 0x25: "FC_C_WSTRING",
    0x26: "FC_CSTRING", 0x27: "FC_BSTRING", 0x28: "FC_SSTRING", 0x29: "FC_WSTRING", 0x2A: "FC_ENCAPSULATED_UNION",
    0x2B: "FC_NON_ENCAPSULATED_UNION", 0x2C: "FC_BYTE_COUNT_POINTER", 0x2D: "FC_TRANSMIT_AS", 0x2E: "FC_REPRESENT_AS",
    0x2F: "FC_IP", 0x30: "FC_BIND_CONTEXT", 0x31: "FC_BIND_GENERIC", 0x32: "FC_BIND_PRIMITIVE", 0x33: "FC_AUTO_HANDLE",
    0x34: "FC_CALLBACK_HANDLE", 0x36: "FC_POINTER", 0x37: "FC_ALIGNM2", 0x38: "FC_ALIGNM4", 0x39: "FC_ALIGNM8",
    0x3D: "FC_STRUCTPAD1", 0x3E: "FC_STRUCTPAD2", 0x3F: "FC_STRUCTPAD3", 0x40: "FC_STRUCTPAD4", 0x41: "FC_STRUCTPAD5",
    0x42: "FC_STRUCTPAD6", 0x43: "FC_STRUCTPAD7", 0x44: "FC_STRING_SIZED", 0x46: "FC_NO_REPEAT",
    0x47: "FC_FIXED_REPEAT", 0x48: "FC_VARIABLE_REPEAT", 0x49: "FC_FIXED_OFFSET", 0x4A: "FC_VARIABLE_OFFSET",
    0x4B: "FC_PP", 0x4C: "FC_EMBEDDED_COMPLEX", 0x4D: "FC_IN_PARAM", 0x4E: "FC_IN_PARAM_BASETYPE",
    0x4F: "FC_IN_PARAM_NO_FREE_INST", 0x50: "FC_IN_OUT_PARAM", 0x51: "FC_OUT_PARAM", 0x52: "FC_RETURN_PARAM",
    0x53: "FC_RETURN_PARAM_BASETYPE", 0x54: "FC_DEREFERENCE", 0x55: "FC_DIV_2", 0x56: "FC_MULT_2", 0x57: "FC_ADD_1",
    0x58: "FC_SUB_1", 0x59: "FC_CALLBACK", 0x5A: "FC_CONSTANT_IID", 0x5B: "FC_END", 0x5C: "FC_PAD",
    0xB1: "FC_HARD_STRUCT", 0xB2: "FC_TRANSMIT_AS_PTR", 0xB3: "FC_REPRESENT_AS_PTR", 0xB4: "FC_USER_MARSHAL",
    0xB5: "FC_PIPE", 0xB7: "FC_RANGE",
})

FC_ENCAPSULATED_UNION = 0x2A
FC_NON_ENCAPSULATED_UNION = 0x2B

#: An arm descriptor word whose high byte is this marks a simple base type in its low byte.
MAGIC_SIMPLE = 0x80
#: The trailing default-arm word that means "no default arm" (a mismatched switch raises an exception).
FC_DEFAULT_NONE = 0xFFFF
#: Hard cap on the arms the auditor decodes from one union (real RPC unions are far smaller).
MAX_ARMS = 512

#: FC opcodes that may begin a pointer descriptor.
_POINTER_FCS = frozenset({0x11, 0x12, 0x13, 0x14, 0x2C, 0x2F, 0x36})
#: FC opcodes that are scalar base types (valid as a simple arm, and the only valid discriminant types).
_SCALAR_FCS = frozenset({0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                         0x10})
#: Discriminant FC types a union switch may use (per the NDR ``unmarshall_discriminant`` dispatch).
_SWITCH_FCS = frozenset({0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0D, 0x0E})
#: Aggregate (non-scalar, non-pointer) descriptor opcodes an arm offset may point at.
_AGGREGATE_FCS = frozenset(range(0x15, 0x2C)) | {FC_ENCAPSULATED_UNION, FC_NON_ENCAPSULATED_UNION, 0x4C, 0xB1, 0xB4,
                                                 0xB5}
#: Opcodes that may legitimately begin a type an arm offset points at (used to validate a candidate union).
_DESCRIPTOR_START_FCS = _POINTER_FCS | _SCALAR_FCS | _AGGREGATE_FCS

#: Correlation-type flag values (the high nibble of a correlation descriptor's first byte).
_CORRELATION_TYPES = MappingProxyType({
    0x00: "FC_NORMAL_CONFORMANCE", 0x10: "FC_POINTER_CONFORMANCE", 0x20: "FC_TOP_LEVEL_CONFORMANCE",
    0x40: "FC_CONSTANT_CONFORMANCE", 0x80: "FC_TOP_LEVEL_MULTID_CONFORMANCE",
})
#: The constant correlation: the discriminant is embedded in the descriptor, not taken from the wire.
_CORRELATION_CONSTANT = 0x40
#: Correlation operator bytes the NDR engine recognises (``FC_ZERO`` means a direct variable).
_CORRELATION_OPS = frozenset({0x00, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59})
#: The operator that computes the discriminant through a user callback.
_CORRELATION_CALLBACK = 0x59
#: The correlation descriptor forms: the NDR20 default (4 bytes), the robust form (6 bytes: two flag bytes
#: appended) and the range-on-conformance form (16 bytes: the robust form plus 10 bytes of range data).
#: One image uses one form; the scan picks it per image (see :func:`~.unions.scan_space`).
CORRELATION_SIZES = (4, 6, 16)

#: Bytes the discriminant occupies on the wire for each valid switch type.
_SWITCH_SIZES = MappingProxyType({
    0x01: 1, 0x02: 1, 0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 2, 0x08: 4, 0x09: 4, 0x0D: 2, 0x0E: 4,
})
#: Memory increments an encapsulated union may declare: the arm offset after the discriminant, which MIDL
#: aligns to the union's alignment (1, 2, 4 or 8 bytes).
_ENCAPSULATED_INCREMENTS = frozenset({1, 2, 4, 8})


def fc_name(opcode: int) -> str:
    """The symbolic name of an FC opcode (``FC_<hex>`` when it is not a documented one)."""
    return _FC_NAMES.get(opcode & 0xFF, f"FC_{opcode & 0xFF:02x}")


def is_pointer_fc(opcode: int) -> bool:
    return (opcode & 0xFF) in _POINTER_FCS


def is_scalar_fc(opcode: int) -> bool:
    return (opcode & 0xFF) in _SCALAR_FCS


def is_valid_switch_fc(opcode: int) -> bool:
    return (opcode & 0xFF) in _SWITCH_FCS


def switch_size(opcode: int) -> Optional[int]:
    """Bytes the discriminant of switch type ``opcode`` occupies, or ``None`` for an invalid switch type."""
    return _SWITCH_SIZES.get(opcode & 0xFF)


def is_valid_encapsulated_increment(increment: int, switch_fc: int) -> bool:
    """Whether an encapsulated union's memory increment is one MIDL can emit for ``switch_fc``.

    The increment is the offset of the arm after the discriminant: an alignment
    of 1, 2, 4 or 8 bytes and never less than the discriminant itself.
    """
    size = switch_size(switch_fc)
    return size is not None and increment in _ENCAPSULATED_INCREMENTS and increment >= size


def correlation_type_name(flag: int) -> str:
    return _CORRELATION_TYPES.get(flag & 0xF0, f"CORRELATION_{flag & 0xF0:#04x}")


# --------------------------------------------------------------------------- arm classification


@dataclass(frozen=True)
class Arm:
    """One decoded union arm (or the trailing default arm)."""

    position: int            # address of the 2-byte arm-type word
    word: int                # the raw 2-byte descriptor
    kind: str                # "empty", "simple", "offset", "no-default", or "invalid"
    category: str            # "scalar", "pointer", "aggregate", "empty", or "unknown"
    fc: Optional[int]        # the resolved FC opcode (simple or pointed-at), when known
    target: Optional[int]    # the address the offset resolves to, for an "offset" arm
    case_value: Optional[int] = None  # the switch case this arm handles (None for the default arm)

    @property
    def fc_label(self) -> str:
        return fc_name(self.fc) if self.fc is not None else "-"


def arm_category(space: AddressSpace, word: int, position: int) -> Tuple[str, str, Optional[int], Optional[int]]:
    """Classify a 2-byte arm word into ``(kind, category, fc, target)`` without raising.

    ``word == 0`` is an empty arm; ``word == 0xffff`` is the "no default" marker
    (only meaningful for the trailing arm); a high byte of :data:`MAGIC_SIMPLE`
    is a simple base type in the low byte; anything else is a signed offset from
    ``position`` to a type descriptor, whose opcode decides scalar vs pointer vs
    aggregate.  An offset that lands outside mapped memory, or on an opcode that
    cannot begin a descriptor, is reported as ``kind="invalid"``.
    """
    if word == 0:
        return "empty", "empty", None, None
    if word == FC_DEFAULT_NONE:
        return "no-default", "empty", None, None
    if (word & 0xFF00) == (MAGIC_SIMPLE << 8):
        fc = word & 0xFF
        if fc in _SCALAR_FCS:
            return "simple", "scalar", fc, None
        if fc in _POINTER_FCS:
            return "simple", "pointer", fc, None
        return "simple", "unknown", fc, None
    delta = word - 0x10000 if word & 0x8000 else word
    target = position + delta
    opcode = space.byte_at(target)
    if opcode is None or opcode not in _DESCRIPTOR_START_FCS:
        return "invalid", "unknown", None if opcode is None else opcode, target
    if opcode in _POINTER_FCS:
        category = "pointer"
    elif opcode in _SCALAR_FCS:
        category = "scalar"
    else:
        category = "aggregate"
    return "offset", category, opcode, target


def classify_arm(space: AddressSpace, position: int, case_value: Optional[int] = None) -> Arm:
    """Read the 2-byte arm word at ``position`` and classify it; raises :class:`ParseError` when unmapped."""
    word = space.u16(position)
    kind, category, fc, target = arm_category(space, word, position)
    return Arm(position, word, kind, category, fc, target, case_value)


# --------------------------------------------------------------------------- correlation (switch_is)


@dataclass(frozen=True)
class Correlation:
    """The ``switch_is`` correlation descriptor of a non-encapsulated union."""

    value_fc: int            # the FC type of the discriminant value (low nibble of byte 0)
    flag: int                # the correlation-type flag (high nibble of byte 0)
    operator: int            # the correlation operator byte (the constant's high byte for a constant)
    offset: int              # signed offset to the describing field (the constant's low 16 bits for a constant)
    robust: bool             # whether the robust form (6 or 16 bytes) was read
    size: int                # bytes consumed (4, 6 or 16)
    constant: Optional[int] = None  # the 24-bit discriminant constant, for FC_CONSTANT_CONFORMANCE only
    range_flags: Optional[int] = None  # 16-byte form only: the range-on-conformance flag byte (0: no range applied)
    range_min: Optional[int] = None    # 16-byte form with a range: the raw 32-bit minimum
    range_max: Optional[int] = None    # 16-byte form with a range: the raw 32-bit maximum

    @property
    def type_name(self) -> str:
        return correlation_type_name(self.flag)

    @property
    def operator_name(self) -> str:
        return fc_name(self.operator)

    @property
    def is_constant(self) -> bool:
        """The discriminant is a constant embedded in the descriptor, not taken from the wire."""
        return (self.flag & 0xF0) == _CORRELATION_CONSTANT

    @property
    def is_callback(self) -> bool:
        return not self.is_constant and self.operator == _CORRELATION_CALLBACK

    @property
    def client_settable(self) -> bool:
        """Whether the discriminant is derived from client-supplied data (not a fixed constant)."""
        return not self.is_constant


def read_correlation(space: AddressSpace, position: int, robust: bool = False,
                     size: Optional[int] = None) -> Correlation:
    """Read a 4-byte, robust 6-byte or range-on-conformance 16-byte correlation descriptor at ``position``.

    ``size`` selects the form (one of :data:`CORRELATION_SIZES`); when it is
    omitted, ``robust`` picks 6 bytes and otherwise 4.  The 16-byte form is the
    robust 6-byte descriptor followed by 10 bytes of range data (a flag byte, a
    second byte, then a 32-bit minimum and a 32-bit maximum); the range is
    reported only when its flag byte is non-zero.  Raises :class:`ParseError`
    when the bytes are unmapped, or when the
    correlation-type flag or operator is not a documented value (which also lets
    a scan reject a byte run that is not really a correlation descriptor).  For
    ``FC_CONSTANT_CONFORMANCE`` the three bytes after the first hold a 24-bit
    constant (high byte first, then the low 16 bits), not an operator and an
    offset, so no operator check applies and the value is returned as ``constant``.
    """
    if size is None:
        size = 6 if robust else 4
    if size not in CORRELATION_SIZES:
        raise ValueError(f"unsupported correlation descriptor size {size!r}")
    first = space.u8(position)
    flag = first & 0xF0
    value_fc = first & 0x0F
    operator = space.u8(position + 1)
    offset = space.s16(position + 2)
    if flag not in _CORRELATION_TYPES:
        raise ParseError(f"invalid correlation type {flag:#04x}", position)
    constant: Optional[int] = None
    if flag == _CORRELATION_CONSTANT:
        constant = (operator << 16) | space.u16(position + 2)
    elif operator not in _CORRELATION_OPS:
        raise ParseError(f"invalid correlation operator {operator:#04x}", position + 1)
    range_flags: Optional[int] = None
    range_min: Optional[int] = None
    range_max: Optional[int] = None
    if size >= 6 and not space.contains(position, size):
        raise ParseError(f"truncated {size}-byte correlation descriptor", position)
    if size == 16:
        range_flags = space.u8(position + 6)
        if range_flags:
            range_min = space.u32(position + 8)
            range_max = space.u32(position + 12)
    return Correlation(value_fc, flag, operator, offset, size > 4, size, constant, range_flags, range_min, range_max)


# --------------------------------------------------------------------------- the union_arm_selector


@dataclass(frozen=True)
class ArmBlock:
    """A decoded ``union_arm_selector``: the memory size, the cased arms and the default arm."""

    memory_size: int
    arms: Tuple[Arm, ...]
    default: Arm
    end: int                 # address just past the default-arm word

    @property
    def has_default(self) -> bool:
        return self.default.kind not in ("no-default",)

    @property
    def default_is_empty(self) -> bool:
        return self.default.kind == "empty"


def decode_arm_block(space: AddressSpace, arms_base: int, work: Optional[List[int]] = None) -> ArmBlock:
    """Decode the ``union_arm_selector`` at ``arms_base`` (the start of the arms block).

    Layout (the stable MIDL ABI): ``memory_size`` (2 bytes), the arm count
    (2 bytes, low 12 bits), then that many ``(case value: 4 bytes, arm type:
    2 bytes)`` records, then the trailing default-arm word (2 bytes).  Raises
    :class:`LimitError` when the count exceeds :data:`MAX_ARMS` and
    :class:`ParseError` when any field is unmapped.  ``work``, when given, is a
    one-element list the decoder adds the arm count to, so a caller scanning a
    whole section can bound the total arm-decoding work it does.
    """
    memory_size = space.u16(arms_base)
    count_word = space.u16(arms_base + 2)
    num_arms = count_word & 0x0FFF
    if num_arms > MAX_ARMS:
        raise LimitError(f"union declares too many arms ({num_arms})", arms_base + 2)
    if work is not None:
        work[0] += num_arms
    pos = arms_base + 4
    arms: List[Arm] = []
    for _ in range(num_arms):
        case_value = space.u32(pos)
        arm = classify_arm(space, pos + 4, case_value)
        arms.append(arm)
        pos += 6
    default = classify_arm(space, pos, None)
    return ArmBlock(memory_size, tuple(arms), default, pos + 2)
