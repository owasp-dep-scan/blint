"""Absolute ``lea`` operands of linked i386 files as call-site arguments.

clang writes ``lea eax, [address]`` for the address of a string at -O0. The
text does not say that the number is an address, so a linked file has to have
something mapped there.
"""

import struct

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.binary_pe import i386_address_test

BASE = 0x08048000
CODE, TEXT = BASE + 0x1000, BASE + 0x2000
PIE_CODE, PIE_TEXT = 0x1000, 0x2000


def _elf(operand: int, dynamic: bool = False, relocation_type: int = 0) -> bytes:
    """An i386 ELF file: ``go`` passes ``lea eax, [operand]`` to ``ext``."""
    base = 0 if dynamic else BASE
    code = b"".join(
        (
            b"\x83\xec\x04",  # sub esp, 4
            b"\x8d\x05" + struct.pack("<I", operand),  # lea eax, [operand]
            b"\x89\x04\x24",  # mov dword ptr [esp], eax
            b"\xe8\x04\0\0\0",  # call ext
            b"\x83\xc4\x04\xc3",  # add esp, 4; ret
            b"\x31\xc0\xc3",  # ext: xor eax, eax; ret
        )
    )
    ext = len(code) - 3
    data = b"\0" * 16 + b"plain message\0"
    data_at = base + 0x2000 - 16
    # DT_REL, DT_RELSZ, DT_RELENT, DT_NULL and one relocation of the operand.
    relocation = struct.pack("<II", base + 0x1000 + 5, relocation_type)
    entries = [(17, base + 0x3100), (18, 8), (19, 8), (0, 0)]
    table = b"".join(struct.pack("<II", *entry) for entry in entries)
    strings = b"\0go\0ext\0"
    symbols = b"\0" * 16
    for name, start, size in ((1, 0, ext), (4, ext, 3)):
        symbols += struct.pack("<IIIBBH", name, base + 0x1000 + start, size, 0x12, 0, 1)
    names = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0"
    file = bytearray(0x4000)

    def put(offset: int, content: bytes) -> None:
        file[offset : offset + len(content)] = content

    put(0x1000, code)
    put(0x2000 - 16, data)
    if relocation_type:
        put(0x3000, table)
        put(0x3100, relocation)
    put(0x3200, symbols)
    put(0x3300, strings)
    put(0x3400, names)
    sections = [
        (0,) * 10,
        (1, 1, 6, base + 0x1000, 0x1000, len(code), 0, 0, 16, 0),
        (7, 1, 2, data_at, 0x2000 - 16, len(data), 0, 0, 16, 0),
        (15, 2, 0, 0, 0x3200, len(symbols), 4, 1, 4, 16),
        (23, 3, 0, 0, 0x3300, len(strings), 0, 0, 1, 0),
        (31, 3, 0, 0, 0x3400, len(names), 0, 0, 1, 0),
    ]
    for index, section in enumerate(sections):
        put(0x3500 + 40 * index, struct.pack("<10I", *section))
    segments = [(1, 0, base, base, 0x4000, 0x4000, 7, 0x1000)]
    if relocation_type:
        segments.append((2, 0x3000, base + 0x3000, base + 0x3000, len(table), len(table), 6, 4))
    for index, segment in enumerate(segments):
        put(52 + 32 * index, struct.pack("<8I", *segment))
    ident = b"\x7fELF\x01\x01\x01".ljust(16, b"\0")
    kind = 3 if dynamic else 2
    counts = (52, 32, len(segments), 40, len(sections), len(sections) - 1)
    put(0, ident + struct.pack("<HHIIIII6H", kind, 3, 1, base + 0x1000, 52, 0x3500, 0, *counts))
    return bytes(file)


@pytest.fixture
def arguments(tmp_path):
    def run(data: bytes) -> list[tuple]:
        path = tmp_path / "code.elf"
        path.write_bytes(data)
        metadata = parse(str(path), disassemble=True)
        names = [r["name"] for r in metadata["disassembled_functions"].values()]
        assert "go" in names
        return [
            (entry["callee"], entry["argument"], entry["value"], entry.get("string"))
            for entry in metadata.get("call_site_arguments", [])
        ]

    return run


@pytest.mark.needs_disassembler
def test_an_absolute_lea_of_a_mapped_address_is_an_argument(arguments):
    assert arguments(_elf(TEXT)) == [("ext", 0, TEXT, "plain message")]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("operand", [0x29, 0x7000_0000, BASE + 0x4000])
def test_an_absolute_lea_of_another_number_is_not(arguments, operand):
    assert arguments(_elf(operand)) == []


@pytest.mark.needs_disassembler
def test_a_file_that_can_move_needs_a_relocation(arguments):
    """Its addresses start at zero, where any small number is mapped."""
    assert arguments(_elf(PIE_TEXT, dynamic=True)) == []
    found = arguments(_elf(PIE_TEXT, dynamic=True, relocation_type=8))  # R_386_RELATIVE
    assert found == [("ext", 0, PIE_TEXT, "plain message")]


@pytest.mark.needs_disassembler
def test_the_addend_of_a_symbol_is_no_address(arguments):
    """R_386_32 adds the address of a symbol to the number."""
    assert arguments(_elf(PIE_TEXT, dynamic=True, relocation_type=1)) == []


def _pe(machine: int) -> lief.PE.Binary:
    """A header and one section, at 0x400000 + 0x1000."""
    header = b"MZ".ljust(60, b"\0") + struct.pack("<I", 64) + b"PE\0\0"
    header += struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 224, 0x0102)
    optional = struct.pack("<HBBIIIIIII", 0x10B, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0, 0x400000)
    optional += struct.pack(
        "<IIHHHHHHIIIIHH", 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0
    )
    optional += struct.pack("<6I", 0, 0, 0, 0, 0, 16) + b"\0" * 128
    section = struct.pack(
        "<8sIIIIIIHHI", b".rdata", 0x300, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040
    )
    data = (header + optional + section).ljust(0x200, b"\0") + b"x" * 0x200
    parsed = lief.PE.parse(data)
    assert parsed is not None
    return parsed


def test_what_is_an_address_in_a_pe_file():
    is_address = i386_address_test(_pe(0x14C))
    assert is_address is not None
    values = (0x400FFF, 0x401000, 0x4012FF, 0x401300, 0x1000)
    assert [is_address(value, 0) for value in values] == [False, True, True, False, False]


def test_only_i386_images_have_the_test():
    assert i386_address_test(_pe(0x8664)) is None
    assert i386_address_test(None) is None
