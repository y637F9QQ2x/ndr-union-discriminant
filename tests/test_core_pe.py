from __future__ import annotations

import struct

import pytest

from ndr_union_discriminant.core.errors import LimitError, ParseError
from ndr_union_discriminant.core.pe import (AddressSpace, Region, load_pe, is_pe)

from pefixtures import RDATA_FLAGS, SectionSpec, build_pe, pe_with_format_string


def test_region_geometry_and_contains():
    region = Region(0x1000, b"abcd", ".rdata")
    assert region.end == 0x1004 and len(region) == 4
    assert region.contains(0x1000, 4) and not region.contains(0x1000, 5)
    assert not region.contains(0x0FFF) and not region.contains(0x1000, -1)


def test_address_space_reads_and_overlap_resolution():
    space = AddressSpace([Region(0x10, b"\x01\x02\x03\x04\x05\x06\x07\x08"), Region(0x14, b"ZZZZ")])
    # the later, shorter region overlaps the first and is dropped where covered
    assert space.size == 8
    assert space.u8(0x10) == 1
    assert space.u16(0x10) == 0x0201
    assert space.u32(0x10) == 0x04030201
    assert space.s16(0x10) == 0x0201
    assert space.read(0x11, 2) == b"\x02\x03"


def test_address_space_signed_and_byte_at():
    space = AddressSpace.from_bytes(b"\x00\x80", base=0x100)
    assert space.s16(0x100) == -0x8000
    assert space.byte_at(0x100) == 0x00 and space.byte_at(0x999) is None
    assert space.contains(0x100, 2) and not space.contains(0x100, 3)


def test_address_space_rejects_out_of_bounds():
    space = AddressSpace.from_bytes(b"ab", base=0)
    with pytest.raises(ParseError):
        space.read(0, 3)
    with pytest.raises(ParseError):
        space.read(5, 1)
    with pytest.raises(ParseError):
        space.read(0, -1)


def test_address_space_skips_empty_and_negative_regions():
    space = AddressSpace([Region(-5, b"xx"), Region(0x10, b""), Region(0x20, b"ok")])
    assert [r.start for r in space.regions] == [0x20]


def test_address_space_trims_a_partial_overlap():
    space = AddressSpace([Region(0x10, b"\x01" * 8), Region(0x14, b"\x02" * 8)])
    # the later region keeps only the bytes past the first region's end (0x18)
    assert space.size == 12 and space.read(0x18, 4) == b"\x02\x02\x02\x02"
    assert space.read(0x14, 1) == b"\x01"


def test_section_at_returns_none_outside_any_section():
    image, _va = pe_with_format_string(b"\x00" * 16, rva=0x1000)
    pe = load_pe(image)
    assert pe.section_at(0xDEAD0000) is None


def test_load_pe_maps_sections():
    blob = b"\x2a\x08" + b"\x00" * 30
    image, va = pe_with_format_string(blob, rva=0x1000, name=".rdata")
    pe = load_pe(image)
    assert pe.ptrsize == 8 and pe.image_base == 0x180000000
    assert pe.space.u8(va) == 0x2A
    section = pe.section_at(va)
    assert section is not None and section.name == ".rdata" and not section.executable


def test_load_pe_pe32():
    blob = b"\x00" * 16
    data = build_pe([SectionSpec(".rdata", 0x1000, blob, RDATA_FLAGS)], base=0x400000, pe32plus=False)
    pe = load_pe(data)
    assert pe.ptrsize == 4 and pe.image_base == 0x400000


def test_load_pe_rejects_non_pe():
    with pytest.raises(ParseError, match="DOS magic"):
        load_pe(b"not a pe at all")
    bad = bytearray(build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)]))
    bad[0x80:0x84] = b"XXXX"  # clobber the PE signature
    with pytest.raises(ParseError, match="PE signature"):
        load_pe(bytes(bad))


def test_load_pe_rejects_unknown_optional_magic():
    data = bytearray(build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)]))
    struct.pack_into("<H", data, 0x80 + 24, 0x9999)  # optional header magic
    with pytest.raises(ParseError, match="optional-header magic"):
        load_pe(bytes(data))


def test_load_pe_rejects_too_many_sections():
    data = bytearray(build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)]))
    struct.pack_into("<H", data, 0x80 + 6, 0xFFFF)  # number of sections in the COFF header
    with pytest.raises(LimitError, match="too many sections"):
        load_pe(bytes(data))


def test_load_pe_rejects_truncated_section_table():
    data = build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)])
    with pytest.raises(ParseError):
        load_pe(data[:0x82])  # not even the COFF header is complete


def test_load_pe_tolerates_a_section_pointing_past_the_file():
    data = bytearray(build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)]))
    struct.pack_into("<I", data, 0x80 + 24 + 0xF0 + 20, 0x9999999)  # PointerToRawData out of range
    pe = load_pe(bytes(data))  # the section is simply not mapped
    assert pe.section_at(0x180001000) is not None  # the header is still recorded
    assert pe.space.byte_at(0x180001000) is None


def test_load_pe_rejects_truncated_image_base():
    data = build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)])
    # cut the file inside the optional header, before the 64-bit image base is complete
    with pytest.raises(ParseError, match="truncated header"):
        load_pe(data[:0x80 + 24 + 20])


def test_is_pe():
    data = build_pe([SectionSpec(".rdata", 0x1000, b"\x00" * 8, RDATA_FLAGS)])
    assert is_pe(data)
    assert not is_pe(b"MZ")
    assert not is_pe(b"XX" + b"\x00" * 200)


def _image_with_sections(specs):
    from ndr_union_discriminant.core.pe import PEImage, SectionInfo
    sections = tuple(SectionInfo(name, address, vsize, rsize, True, False, False, False)
                     for name, address, vsize, rsize in specs)
    return PEImage(AddressSpace(), 0x8664, 8, 0, sections)


def test_section_lookup_matches_section_at_for_overlapping_and_empty_sections():
    import random
    rng = random.Random(1234)
    for _round in range(200):
        specs = []
        for index in range(rng.randrange(0, 12)):
            specs.append((f"s{index}", rng.randrange(0, 64), rng.choice([0, 0, 1, 3, 8, 20]),
                          rng.choice([0, 1, 5, 16])))
        image = _image_with_sections(specs)
        lookup = image.section_lookup()
        for addr in range(-2, 100):
            assert lookup(addr) is image.section_at(addr), (specs, addr)


def test_section_lookup_first_header_wins_on_overlap():
    image = _image_with_sections([("outer", 0x1000, 0x100, 0), ("inner", 0x1010, 0x10, 0), ("tail", 0x1100, 0, 8)])
    lookup = image.section_lookup()
    assert lookup(0x1010).name == "outer" and lookup(0x1104).name == "tail" and lookup(0x1108) is None
