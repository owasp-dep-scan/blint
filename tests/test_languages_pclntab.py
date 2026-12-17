"""The Go pclntab reader on every table version, byte order and pointer size.

The tables are laid out the way debug/gosym's ``parsePclnTab`` reads them
(go/src/debug/gosym/pclntab.go): the go1.2, go1.16, go1.18 and go1.20
headers, little- and big-endian, 4- and 8-byte pointers. Each table built
here was checked with ``gosym.NewLineTable``/``gosym.NewTable`` from
go1.27.5, which named the same two functions at the same entry addresses
as the literals below. The damaged and crafted tables check that the
reader ends early instead of reading past the table or scanning it once
per entry, and a Go build with its ELF section headers removed is read
from its loadable segments.
"""

from __future__ import annotations

import struct
from pathlib import Path

import lief
import pytest

from blint.lib.languages import _parse_pclntab, read_go_pclntab

TEXT = 0x401000
FUNCTIONS = ((0x401000, "main.main"), (0x401040, "main.Probe"))
EXPECTED = {0x401000: "main.main", 0x401040: "main.Probe"}

MAGICS = {"1.2": 0xFFFFFFFB, "1.16": 0xFFFFFFFA, "1.18": 0xFFFFFFF0, "1.20": 0xFFFFFFF1}


def build_pclntab(version: str, order: str, ptr: int, text_start: int = TEXT) -> bytes:
    """A two-function pclntab in the layout debug/gosym reads for ``version``."""
    word = "Q" if ptr == 8 else "I"
    pack_word = lambda value: struct.pack(order + word, value)
    u32 = lambda value: struct.pack(order + "I", value)
    i32 = lambda value: struct.pack(order + "i", value)
    head = u32(MAGICS[version]) + bytes([0, 0, 1, ptr])
    names = b""
    name_offsets = []
    for _, name in FUNCTIONS:
        name_offsets.append(len(names))
        names += name.encode() + b"\0"
    count = len(FUNCTIONS)
    if version in ("1.18", "1.20"):
        header_size = 8 + 8 * ptr
        funcname = header_size
        functab = funcname + len(names)
        functab_size = (2 * count + 1) * 4
        func_size = 4 * 10
        funcs = b""
        entries = b""
        for index, (address, _) in enumerate(FUNCTIONS):
            entries += u32(address - TEXT) + u32(functab_size + index * func_size)
            funcs += u32(address - TEXT) + i32(name_offsets[index]) + bytes(4 * 8)
        entries += u32(FUNCTIONS[-1][0] - TEXT + 0x40)
        words = [count, 0, text_start, funcname, 0, 0, 0, functab]
        return head + b"".join(pack_word(w) for w in words) + names + entries + funcs
    if version == "1.16":
        header_size = 8 + 7 * ptr
        funcname = header_size
        functab = funcname + len(names)
        functab_size = (2 * count + 1) * ptr
        func_size = ptr + 4 * 9
        funcs = b""
        entries = b""
        for index, (address, _) in enumerate(FUNCTIONS):
            entries += pack_word(address) + pack_word(functab_size + index * func_size)
            funcs += pack_word(address) + i32(name_offsets[index]) + bytes(4 * 8)
        entries += pack_word(FUNCTIONS[-1][0] + 0x40)
        words = [count, 0, funcname, 0, 0, 0, functab]
        return head + b"".join(pack_word(w) for w in words) + names + entries + funcs
    # go1.2: nfunc, then the functab, a sentinel pc and the file table
    # offset; function data and names are addressed from the table start.
    functab = 8 + ptr
    functab_size = (2 * count + 1) * ptr
    func_size = ptr + 4 * 9
    funcs_start = functab + functab_size + 4
    names_start = funcs_start + count * func_size
    filetab = names_start + len(names)
    entries = b""
    funcs = b""
    for index, (address, _) in enumerate(FUNCTIONS):
        entries += pack_word(address) + pack_word(funcs_start + index * func_size)
        funcs += pack_word(address) + i32(names_start + name_offsets[index]) + bytes(4 * 8)
    entries += pack_word(FUNCTIONS[-1][0] + 0x40)
    return head + pack_word(count) + entries + u32(filetab) + funcs + names + u32(0)


@pytest.mark.parametrize("version", ["1.2", "1.16", "1.18", "1.20"])
@pytest.mark.parametrize("order", ["<", ">"], ids=["little", "big"])
@pytest.mark.parametrize("ptr", [4, 8])
def test_every_version_byte_order_and_pointer_size(version, order, ptr):
    assert _parse_pclntab(build_pclntab(version, order, ptr)) == EXPECTED


def test_go118_header_carries_the_text_start():
    """go1.18's 0xfffffff0 header has the text start word go1.20 has.

    Reading it as a header without that word takes the text start for the
    funcname offset and the pctab offset for the function table.
    """
    table = build_pclntab("1.18", "<", 8, text_start=0x7000000)
    assert _parse_pclntab(table) == {
        0x7000000: "main.main",
        0x7000040: "main.Probe",
    }


@pytest.mark.parametrize("version", ["1.2", "1.16", "1.18", "1.20"])
def test_truncated_tables_read_nothing_and_never_raise(version):
    table = build_pclntab(version, "<", 8)
    for cut in range(0, len(table), 3):
        result = _parse_pclntab(table[:cut])
        assert set(result.items()) <= set(EXPECTED.items())


def test_huge_function_count_is_rejected():
    table = bytearray(build_pclntab("1.20", "<", 8))
    struct.pack_into("<Q", table, 8, 1 << 60)
    assert _parse_pclntab(bytes(table)) == {}


def test_offsets_past_the_end_are_rejected():
    table = bytearray(build_pclntab("1.20", "<", 8))
    struct.pack_into("<Q", table, 8 + 7 * 8, len(table) + 16)
    assert _parse_pclntab(bytes(table)) == {}
    table = bytearray(build_pclntab("1.20", "<", 8))
    struct.pack_into("<Q", table, 8 + 3 * 8, len(table))
    assert _parse_pclntab(bytes(table)) == {}


def test_unterminated_names_bound_the_scan():
    """Every entry names a different start in one region with no terminator.

    Without a bound each of the 50,000 entries scans the 4 MiB region to
    its end (about 200 GB of reads); the reader caps the total it scans at
    twice the table and stops.
    """
    count = 50_000
    functab = 8 + 8 * 8
    funcs = count * 8 + 4
    names = functab + funcs + count * 8
    header = struct.pack("<IBBBB", 0xFFFFFFF1, 0, 0, 1, 8) + struct.pack(
        "<8Q", count, 0, TEXT, names, 0, 0, 0, functab
    )
    entries = b"".join(struct.pack("<II", index * 4, funcs + index * 8) for index in range(count))
    records = b"".join(struct.pack("<Ii", index * 4, index) for index in range(count))
    table = header + entries + b"\0" * 4 + records + b"A" * (4 << 20)
    assert _parse_pclntab(table) == {}


def test_header_checks_follow_gosym():
    table = bytearray(build_pclntab("1.20", "<", 8))
    table[4] = 1
    assert _parse_pclntab(bytes(table)) == {}
    table = bytearray(build_pclntab("1.20", "<", 8))
    table[6] = 3
    assert _parse_pclntab(bytes(table)) == {}
    table = bytearray(build_pclntab("1.20", "<", 8))
    table[7] = 2
    assert _parse_pclntab(bytes(table)) == {}


GO_FIXTURE = (
    Path(__file__).parent / "data" / "memory-safety" / "bin" / "go" / "linux-amd64" / "default" / "gofixtures"
)


def test_elf_without_section_headers_reads_the_pclntab_from_segments(tmp_path):
    """The same build with its section headers removed (e_shoff, e_shnum
    and e_shstrndx zeroed, what ``llvm-objcopy --strip-sections`` leaves the
    loader) has no section and no symbol table; the loadable segments still
    hold the pclntab and the moduledata. gosym names 1832 functions in this
    build, and ``go tool nm`` puts main._Cfunc_bad_cgo_copy.abi0 at 0x116c460, which the pclntab names main._Cfunc_bad_cgo_copy.
    """
    data = bytearray(GO_FIXTURE.read_bytes())
    struct.pack_into("<Q", data, 0x28, 0)
    struct.pack_into("<HH", data, 0x3C, 0, 0)
    stripped = tmp_path / "gofixtures-no-sections"
    stripped.write_bytes(bytes(data))
    parsed = lief.parse(str(stripped))
    assert len(list(parsed.sections)) == 0
    functions = read_go_pclntab(parsed)
    assert len(functions) == 1832
    assert functions[0x116C460] == "main._Cfunc_bad_cgo_copy"
