"""Builds small COFF object files in memory for the tests.

Every object the COFF tests parse is written by ``build_coff``, so no compiled
object is stored in the repository. The layout is the one in Microsoft's
"PE Format" specification: file header, section headers, section data,
relocations, symbol table, string table.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

AMD64 = 0x8664
I386 = 0x014C
ARM64 = 0xAA64

# Storage classes and the function type.
EXTERNAL = 2
STATIC = 3
FILE = 103
WEAK_EXTERNAL = 105
FUNCTION = 0x20

TEXT_FLAGS = 0x60500020  # CNT_CODE | ALIGN_16BYTES | MEM_EXECUTE | MEM_READ
RDATA_FLAGS = 0x40300040  # CNT_INITIALIZED_DATA | ALIGN_4BYTES | MEM_READ
DATA_FLAGS = 0xC0300040  # RDATA_FLAGS | MEM_WRITE
BSS_FLAGS = 0xC0300080  # CNT_UNINITIALIZED_DATA | ALIGN_4BYTES | MEM_READ | MEM_WRITE
COMDAT = 0x00001000
NRELOC_OVFL = 0x01000000

_BIGOBJ_CLASS_ID = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")


@dataclass
class Section:
    name: str
    data: bytes = b""
    flags: int = TEXT_FLAGS
    # (offset in the section, symbol table index, type)
    relocations: list[tuple[int, int, int]] = field(default_factory=list)
    # The size of a section without file data.
    uninitialized_size: int = 0


@dataclass
class Symbol:
    name: str
    section: int = 0
    value: int = 0
    type: int = 0
    storage: int = EXTERNAL
    aux: tuple[bytes, ...] = ()


def build_coff(
    machine: int, sections: list[Section], symbols: list[Symbol], bigobj=False
) -> bytes:
    """Serialise one COFF object. Symbol indexes count auxiliary records."""
    strings = bytearray()

    def string_offset(name: str) -> int:
        offset = 4 + len(strings)
        strings.extend(name.encode() + b"\0")
        return offset

    header_size = 56 if bigobj else 20
    cursor = header_size + 40 * len(sections)
    headers, body = [], bytearray()
    for section in sections:
        name = section.name.encode()
        if len(name) > 8:
            name = f"/{string_offset(section.name)}".encode()
        flags, count = section.flags, len(section.relocations)
        records = section.relocations
        if count >= 0xFFFF:
            # The first record then carries the count, itself included.
            records = [(count + 1, 0, 0), *records]
            flags, count = flags | NRELOC_OVFL, 0xFFFF
        data_offset = cursor + len(body) if section.data else 0
        body += section.data
        relocation_offset = cursor + len(body) if records else 0
        for record in records:
            body += struct.pack("<IIH", *record)
        headers.append(
            struct.pack(
                "<8sIIIIIIHHI",
                name,
                0,
                0,
                len(section.data) or section.uninitialized_size,
                data_offset,
                relocation_offset,
                0,
                count,
                0,
                flags,
            )
        )
    table = bytearray()
    for symbol in symbols:
        name = symbol.name.encode()
        if len(name) > 8:
            name = struct.pack("<II", 0, string_offset(symbol.name))
        layout, width = ("<8sIiHBB", 20) if bigobj else ("<8sIhHBB", 18)
        table += struct.pack(
            layout,
            name,
            symbol.value,
            symbol.section,
            symbol.type,
            symbol.storage,
            len(symbol.aux),
        )
        for record in symbol.aux:
            table += record.ljust(width, b"\0")
    record_count = sum(1 + len(symbol.aux) for symbol in symbols)
    table_offset = cursor + len(body) if symbols else 0
    if bigobj:
        header = struct.pack("<HHHHI", 0, 0xFFFF, 2, machine, 0x5F000000) + _BIGOBJ_CLASS_ID
        header += struct.pack("<IIII", 0, 0, 0, 0)
        header += struct.pack("<III", len(sections), table_offset, record_count)
    else:
        header = struct.pack(
            "<HHIIIHH", machine, len(sections), 0x5F000000, table_offset, record_count, 0, 0
        )
    string_table = struct.pack("<I", 4 + len(strings)) + bytes(strings)
    return header + b"".join(headers) + bytes(body) + bytes(table) + string_table


def undefined(*names: str) -> list[Symbol]:
    """Undefined external symbols, the form every import of an object takes."""
    return [Symbol(name) for name in names]
