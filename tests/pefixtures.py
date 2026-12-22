"""Synthetic PE images with crafted NDR union format strings, built in memory for the tests.

No compiler, linker or Windows DLL contributes a byte: :func:`build_pe` writes a
minimal PE32+ header and section table around a format-string blob that
:class:`FormatString` lays out exactly as the MIDL ABI describes a union.  The
scanner then has real, documented unions to decode at known addresses.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

# FC opcodes used by the fixtures (the stable MIDL ABI).
FC_LONG = 0x08
FC_ULONG = 0x09
FC_SHORT = 0x06
FC_UP = 0x12            # a unique pointer (used as a pointer-arm target)
FC_RP = 0x11
FC_STRUCT = 0x15        # a simple struct (used as an aggregate-arm target)
FC_BOGUS_STRUCT = 0x1A
FC_ENCAPSULATED_UNION = 0x2A
FC_NON_ENCAPSULATED_UNION = 0x2B

MAGIC_SIMPLE = 0x80

# Correlation-type flags.
FC_NORMAL_CONFORMANCE = 0x00
FC_TOP_LEVEL_CONFORMANCE = 0x20
FC_CONSTANT_CONFORMANCE = 0x40

PAGE = 0x1000
DEFAULT_BASE = 0x180000000


def simple(fc: int) -> Tuple[str, int]:
    """A simple (base-type) arm of FC type ``fc``."""
    return ("simple", fc)


def pointer(target: int) -> Tuple[str, int]:
    """An offset arm pointing at the descriptor placed at blob offset ``target``."""
    return ("offset", target)


def empty() -> Tuple[str, int]:
    return ("empty", 0)


def no_default() -> Tuple[str, int]:
    return ("none", 0)


class FormatString:
    """A growable NDR type-format-string blob with records placed at known offsets."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self._fixups: List[Tuple[int, int]] = []  # (absolute arm-field offset, absolute target offset)

    def raw(self, data: bytes) -> int:
        offset = len(self.buf)
        self.buf += bytes(data)
        return offset

    def pad(self, count: int) -> int:
        return self.raw(b"\x00" * count)

    def pointer_descriptor(self, fc: int = FC_UP) -> int:
        """A minimal pointer descriptor (only its opcode byte is read when classifying an arm)."""
        return self.raw(bytes([fc, 0x08, 0x00, 0x00]))

    def struct_descriptor(self, fc: int = FC_STRUCT) -> int:
        return self.raw(bytes([fc, 0x00, 0x08, 0x00]))

    def _arm_word(self, arm: Tuple[str, int], field_offset: int) -> bytes:
        kind, value = arm
        if kind == "simple":
            return struct.pack("<H", (MAGIC_SIMPLE << 8) | (value & 0xFF))
        if kind == "empty":
            return struct.pack("<H", 0)
        if kind == "none":
            return struct.pack("<H", 0xFFFF)
        if kind == "offset":
            self._fixups.append((field_offset, value))
            return struct.pack("<H", 0)  # patched once the whole blob is laid out
        raise ValueError(f"unknown arm kind {kind!r}")

    def _arm_block(self, body: bytearray, start: int, arms: Sequence[Tuple[str, int]],
                   default: Tuple[str, int], memory_size: int) -> None:
        body += struct.pack("<H", memory_size)
        body += struct.pack("<H", len(arms) & 0x0FFF)
        for case, arm in enumerate(arms):
            body += struct.pack("<I", case + 1)
            field = start + len(body)
            body += self._arm_word(arm, field)
        field = start + len(body)
        body += self._arm_word(default, field)

    def encapsulated_union(self, switch_fc: int, arms: Sequence[Tuple[str, int]],
                           default: Tuple[str, int] = empty(), increment: int = 4, memory_size: int = 8) -> int:
        start = len(self.buf)
        body = bytearray()
        body.append(FC_ENCAPSULATED_UNION)
        body.append(((increment & 0xF) << 4) | (switch_fc & 0xF))
        self._arm_block(body, start, list(arms), default, memory_size)
        self.buf += body
        return start

    def non_encapsulated_union(self, switch_fc: int, arms: Sequence[Tuple[str, int]],
                               default: Tuple[str, int] = empty(), *, constant_switch: bool = False,
                               corr_offset: int = -8, corr_op: int = 0x00, memory_size: int = 8,
                               corr_size: int = 4, corr_flags: int = 0x0001,
                               corr_range: Optional[Tuple[int, int]] = None) -> int:
        """A non-encapsulated union whose correlation descriptor has ``corr_size`` bytes (4, 6 or 16).

        The 6-byte form appends the 2 robust flag bytes ``corr_flags``; the
        16-byte form appends 10 more range bytes (a flag byte, a zero byte, then
        the 32-bit minimum and maximum of ``corr_range``, or all zero for none).
        """
        start = len(self.buf)
        body = bytearray()
        body.append(FC_NON_ENCAPSULATED_UNION)
        body.append(switch_fc & 0xFF)
        flag = FC_CONSTANT_CONFORMANCE if constant_switch else FC_TOP_LEVEL_CONFORMANCE
        body.append(flag | (switch_fc & 0x0F))      # correlation byte 0: type flag | value fc
        body.append(corr_op & 0xFF)                  # operator (FC_ZERO, or FC_CALLBACK 0x59)
        body += struct.pack("<h", corr_offset)       # signed offset to the describing field
        if corr_size >= 6:
            body += struct.pack("<H", corr_flags)    # robust correlation flags
        if corr_size == 16:
            if corr_range is None:
                body += b"\x00" * 10
            else:
                body += bytes([0x01, 0x00]) + struct.pack("<II", corr_range[0], corr_range[1])
        elif corr_size not in (4, 6):
            raise ValueError(f"unsupported correlation size {corr_size}")
        body += struct.pack("<h", 2)                 # arms_offset: the arm block starts right after this field
        self._arm_block(body, start, list(arms), default, memory_size)
        self.buf += body
        return start

    def finish(self) -> bytes:
        for field_offset, target in self._fixups:
            delta = target - field_offset
            if not -0x8000 <= delta < 0x8000:
                raise ValueError(f"arm offset {delta} does not fit in a signed 16-bit field")
            struct.pack_into("<h", self.buf, field_offset, delta)
        self._fixups = []
        return bytes(self.buf)


@dataclass(frozen=True)
class SectionSpec:
    name: str
    rva: int
    data: bytes
    characteristics: int


# Characteristics flags.
_SCN_CNT_CODE = 0x00000020
_SCN_CNT_INITIALIZED = 0x00000040
_SCN_MEM_EXECUTE = 0x20000000
_SCN_MEM_READ = 0x40000000
_SCN_MEM_WRITE = 0x80000000
RDATA_FLAGS = _SCN_CNT_INITIALIZED | _SCN_MEM_READ
DATA_FLAGS = _SCN_CNT_INITIALIZED | _SCN_MEM_READ | _SCN_MEM_WRITE
TEXT_FLAGS = _SCN_CNT_CODE | _SCN_MEM_EXECUTE | _SCN_MEM_READ


def _align(value: int, alignment: int) -> int:
    return value + (-value % alignment)


def build_pe(sections: Sequence[SectionSpec], base: int = DEFAULT_BASE, pe32plus: bool = True,
             machine: int = 0x8664) -> bytes:
    """A minimal PE image mapping each :class:`SectionSpec` at its RVA (headers in the first 0x400 bytes)."""
    header_size = 0x400
    size_optional = 0xF0
    ordered = sorted(sections, key=lambda s: s.rva)
    raw = header_size
    placed: List[Tuple[SectionSpec, int, int]] = []  # (spec, raw pointer, raw size)
    for spec in ordered:
        raw_size = _align(len(spec.data), 0x200)
        placed.append((spec, raw, raw_size))
        raw += raw_size
    out = bytearray(raw)
    for spec, ptr, _raw_size in placed:
        out[ptr:ptr + len(spec.data)] = spec.data
    # DOS header + PE signature.
    out[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", out, 0x3C, pe_off)
    optional = bytearray(size_optional)
    magic = 0x20B if pe32plus else 0x10B
    struct.pack_into("<H", optional, 0, magic)
    if pe32plus:
        struct.pack_into("<Q", optional, 24, base)
    else:
        struct.pack_into("<I", optional, 28, base)
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", machine, len(ordered), 0, 0, 0, size_optional, 0x0022)
    table = bytearray()
    for spec, ptr, raw_size in placed:
        table += struct.pack("<8sIIIIIIHHI", spec.name.encode("ascii")[:8].ljust(8, b"\x00"),
                             len(spec.data), spec.rva, raw_size, ptr, 0, 0, 0, 0, spec.characteristics)
    header = coff + bytes(optional) + bytes(table)
    out[pe_off:pe_off + len(header)] = header
    return bytes(out)


def pe_with_format_string(blob: bytes, *, rva: int = PAGE, name: str = ".rdata",
                          characteristics: int = RDATA_FLAGS, base: int = DEFAULT_BASE,
                          extra: Optional[Sequence[SectionSpec]] = None) -> Tuple[bytes, int]:
    """A PE whose section holds ``blob`` at ``rva``; returns ``(image bytes, virtual address of the blob)``."""
    sections = [SectionSpec(name, rva, blob, characteristics)]
    if extra:
        sections.extend(extra)
    return build_pe(sections, base=base), base + rva
