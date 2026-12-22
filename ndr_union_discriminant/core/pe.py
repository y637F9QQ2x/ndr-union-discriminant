"""A bounded reader for Windows PE images and a sparse little-endian address space.

The auditor works over the bytes of a PE's initialized-data sections, where the
MIDL compiler lays the NDR ``TypeFormatString`` down as a byte array.  This
module does two things, both with no third-party code and no file I/O:

* :func:`load_pe` parses just enough of a PE/COFF image (DOS stub, PE signature,
  COFF and optional headers, section table) to map each section's raw bytes at
  its virtual address, with every field bounds-checked against the file size.
* :class:`AddressSpace` holds those mapped regions and answers bounds-checked
  little-endian reads.  NDR format strings store their 16-bit ``NdrFcShort``
  words little-endian in the image on every Windows architecture, so reads are
  always little-endian regardless of the image's target machine.

Nothing here trusts a size or offset taken from the file: a count times a
minimum record size is checked against the bytes that remain, and a read that
would leave its region raises :class:`ParseError` rather than ``IndexError``.
"""

from __future__ import annotations

import bisect
import heapq
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

from .errors import LimitError, ParseError

__all__ = [
    "MAX_IMAGE_BYTES", "MAX_SECTIONS", "AddressSpace", "PEImage", "Region", "SectionInfo", "load_pe",
]

#: Hard cap on the total bytes mapped from one image (a tiny file must not reserve gigabytes).
MAX_IMAGE_BYTES = 1 << 31
#: Hard cap on the number of section headers trusted from the COFF header.
MAX_SECTIONS = 4096

# PE/COFF constants (public ABI).
_DOS_MAGIC = b"MZ"
_PE_MAGIC = b"PE\x00\x00"
_PE32 = 0x10B
_PE32_PLUS = 0x20B
_SCN_CNT_CODE = 0x00000020
_SCN_CNT_INITIALIZED = 0x00000040
_SCN_CNT_UNINITIALIZED = 0x00000080
_SCN_MEM_EXECUTE = 0x20000000
_SCN_MEM_READ = 0x40000000
_SCN_MEM_WRITE = 0x80000000


@dataclass(frozen=True)
class Region:
    """``data`` is mapped at the virtual address ``start``; the flags describe the memory protection."""

    start: int
    data: bytes = field(repr=False)
    name: str = ""
    readable: bool = True
    writable: bool = False
    executable: bool = False

    @property
    def end(self) -> int:
        return self.start + len(self.data)

    def __len__(self) -> int:
        return len(self.data)

    def contains(self, addr: int, size: int = 1) -> bool:
        return size >= 0 and self.start <= addr and addr + size <= self.end


@dataclass(frozen=True)
class SectionInfo:
    """One section header, as read from the file (``raw_size`` is how many bytes were mapped)."""

    name: str
    address: int
    virtual_size: int
    raw_size: int
    readable: bool
    writable: bool
    executable: bool
    contains_code: bool


class AddressSpace:
    """Non-overlapping byte regions sorted by address, with bounds-checked little-endian reads.

    Regions are taken in address order (longer first for equal starts); the
    bytes of a region that an earlier-starting region already covers are
    dropped, so reads are unambiguous.
    """

    def __init__(self, regions: Sequence[Region] = ()) -> None:
        cleaned: List[Region] = []
        for region in sorted((r for r in regions if len(r.data)), key=lambda r: (r.start, -len(r.data))):
            if region.start < 0:
                continue
            data = bytes(region.data)
            start = region.start
            if cleaned and start < cleaned[-1].end:
                if start + len(data) <= cleaned[-1].end:
                    continue
                cut = cleaned[-1].end - start
                data = data[cut:]
                start = cleaned[-1].end
            cleaned.append(Region(start, data, region.name, region.readable, region.writable, region.executable))
        self._regions: Tuple[Region, ...] = tuple(cleaned)
        self._starts = [r.start for r in cleaned]

    @classmethod
    def from_bytes(cls, data: bytes, base: int = 0, name: str = "") -> "AddressSpace":
        return cls([Region(base, bytes(data), name)])

    @property
    def regions(self) -> Tuple[Region, ...]:
        return self._regions

    @property
    def size(self) -> int:
        return sum(len(r.data) for r in self._regions)

    def region_at(self, addr: int) -> Optional[Region]:
        index = bisect.bisect_right(self._starts, addr) - 1
        if index >= 0 and self._regions[index].contains(addr):
            return self._regions[index]
        return None

    def contains(self, addr: int, size: int = 1) -> bool:
        region = self.region_at(addr)
        return region is not None and region.contains(addr, size)

    def read(self, addr: int, size: int) -> bytes:
        """``size`` bytes at ``addr``; raises :class:`ParseError` unless all of them lie in one region."""
        if size < 0:
            raise ParseError("negative read size", addr)
        region = self.region_at(addr)
        if region is None or not region.contains(addr, size):
            raise ParseError(f"cannot read {size} bytes", addr)
        offset = addr - region.start
        return region.data[offset:offset + size]

    def u8(self, addr: int) -> int:
        return self.read(addr, 1)[0]

    def u16(self, addr: int) -> int:
        data = self.read(addr, 2)
        return data[0] | (data[1] << 8)

    def u32(self, addr: int) -> int:
        data = self.read(addr, 4)
        return data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)

    def s16(self, addr: int) -> int:
        value = self.u16(addr)
        return value - 0x10000 if value & 0x8000 else value

    def byte_at(self, addr: int) -> Optional[int]:
        """The byte at ``addr``, or ``None`` when it is not mapped (no exception)."""
        region = self.region_at(addr)
        if region is None:
            return None
        return region.data[addr - region.start]


@dataclass(frozen=True)
class PEImage:
    """A parsed PE image: the mapped :class:`AddressSpace` and the metadata the report needs."""

    space: AddressSpace
    machine: int
    ptrsize: int
    image_base: int
    sections: Tuple[SectionInfo, ...]
    coverage_warnings: Tuple[str, ...] = ()

    def section_at(self, addr: int) -> Optional[SectionInfo]:
        for section in self.sections:
            if section.address <= addr < section.address + max(section.virtual_size, section.raw_size):
                return section
        return None

    def section_lookup(self) -> Callable[[int], Optional[SectionInfo]]:
        """A fast ``address -> section`` function that returns exactly what :meth:`section_at` returns.

        :meth:`section_at` scans every header, which a scan calling it once per
        candidate cannot afford for an image with thousands of section headers.
        This builds, once, the elementary address intervals between section
        boundaries with the first (lowest-index) section covering each, so a
        lookup is one bisection.  Building it is ``O(n log n)`` in the headers.
        """
        spans = [(s.address, s.address + max(s.virtual_size, s.raw_size), i) for i, s in enumerate(self.sections)]
        spans = [span for span in spans if span[1] > span[0]]
        bounds = sorted({start for start, _end, _i in spans} | {end for _start, end, _i in spans})
        by_start = sorted(spans)
        active: List[Tuple[int, int]] = []  # (header index, end), the lowest index on top
        owners: List[int] = []
        next_span = 0
        for bound in bounds:
            while next_span < len(by_start) and by_start[next_span][0] <= bound:
                start, end, index = by_start[next_span]
                heapq.heappush(active, (index, end))
                next_span += 1
            while active and active[0][1] <= bound:
                heapq.heappop(active)
            owners.append(active[0][0] if active else -1)
        sections = self.sections

        def lookup(addr: int) -> Optional[SectionInfo]:
            slot = bisect.bisect_right(bounds, addr) - 1
            if slot < 0 or owners[slot] < 0:
                return None
            return sections[owners[slot]]

        return lookup


def _u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise ParseError("truncated header", offset)
    return data[offset] | (data[offset + 1] << 8)


def _u32(data: bytes, offset: int) -> int:
    if offset + 4 > len(data):
        raise ParseError("truncated header", offset)
    return int.from_bytes(data[offset:offset + 4], "little")


def _u64(data: bytes, offset: int) -> int:
    if offset + 8 > len(data):
        raise ParseError("truncated header", offset)
    return int.from_bytes(data[offset:offset + 8], "little")


def is_pe(data: bytes) -> bool:
    """A cheap check: the DOS magic, a PE offset in range and the PE signature."""
    if len(data) < 0x40 or data[:2] != _DOS_MAGIC:
        return False
    try:
        pe_off = _u32(data, 0x3C)
    except ParseError:
        return False
    return pe_off + 4 <= len(data) and data[pe_off:pe_off + 4] == _PE_MAGIC


def load_pe(data: bytes) -> PEImage:
    """Parse ``data`` as a PE image and map its sections; raise :class:`ParseError` when it is not one.

    Only the raw bytes a section actually backs are mapped (uninitialized tails
    become nothing), the total is capped at :data:`MAX_IMAGE_BYTES`, and every
    offset and size is validated against the file length before use.
    """
    data = bytes(data)
    if len(data) < 0x40 or data[:2] != _DOS_MAGIC:
        raise ParseError("not a PE image: missing the DOS magic", 0)
    pe_off = _u32(data, 0x3C)
    if pe_off < 0 or pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != _PE_MAGIC:
        raise ParseError("not a PE image: missing the PE signature", pe_off)
    machine = _u16(data, pe_off + 4)
    num_sections = _u16(data, pe_off + 6)
    size_optional = _u16(data, pe_off + 20)
    if num_sections > MAX_SECTIONS:
        raise LimitError(f"too many sections ({num_sections})", pe_off + 6)
    opt_off = pe_off + 24
    magic = _u16(data, opt_off)
    if magic == _PE32:
        ptrsize, image_base = 4, _u32(data, opt_off + 28)
    elif magic == _PE32_PLUS:
        ptrsize, image_base = 8, _u64(data, opt_off + 24)
    else:
        raise ParseError(f"unknown optional-header magic {magic:#06x}", opt_off)
    table = opt_off + size_optional
    if table + num_sections * 40 > len(data):
        raise ParseError("the section table runs past the end of the file", table)
    regions: List[Region] = []
    sections: List[SectionInfo] = []
    clipped: List[str] = []
    dropped_bytes = 0
    total = 0
    for index in range(num_sections):
        base = table + index * 40
        raw_name = data[base:base + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("latin-1", "replace")
        virtual_size = _u32(data, base + 8)
        rva = _u32(data, base + 12)
        size_raw = _u32(data, base + 16)
        ptr_raw = _u32(data, base + 20)
        flags = _u32(data, base + 36)
        readable = bool(flags & _SCN_MEM_READ) or not (flags & (_SCN_MEM_READ | _SCN_MEM_WRITE | _SCN_MEM_EXECUTE))
        writable = bool(flags & _SCN_MEM_WRITE)
        executable = bool(flags & (_SCN_MEM_EXECUTE | _SCN_CNT_CODE))
        contains_code = bool(flags & _SCN_CNT_CODE)
        address = image_base + rva
        # How many on-disk bytes this section really backs, clamped to the file and to the virtual size.
        available = 0 if ptr_raw >= len(data) else min(size_raw, len(data) - ptr_raw)
        wanted = available if virtual_size == 0 else min(available, virtual_size)
        take = wanted
        if take > 0 and total + take > MAX_IMAGE_BYTES:
            take = max(0, MAX_IMAGE_BYTES - total)
        if rva > 0 and wanted > take:
            # The image's mapped bytes exceed the scan cap; this section is not fully mapped.
            clipped.append(name or f"section {index}")
            dropped_bytes += wanted - take
        if take > 0 and rva > 0:
            regions.append(Region(address, data[ptr_raw:ptr_raw + take], name, readable, writable, executable))
            total += take
        sections.append(SectionInfo(name, address, virtual_size, take, readable, writable, executable, contains_code))
    coverage: Tuple[str, ...] = ()
    if clipped:
        shown = ", ".join(clipped[:16]) + (", ..." if len(clipped) > 16 else "")
        coverage = (f"the image's mapped sections exceed the {MAX_IMAGE_BYTES} byte scan cap; at least "
                    f"{dropped_bytes} bytes across {len(clipped)} section(s) were not mapped and not scanned "
                    f"({shown})",)
    return PEImage(AddressSpace(regions), machine, ptrsize, image_base, tuple(sections), coverage)
