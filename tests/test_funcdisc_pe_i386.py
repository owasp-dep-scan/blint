"""Function discovery in 32-bit x86 PE images, which carry no .pdata.

A function that no call names (a table entry, a callback) has no start in
such an image except the ones the code itself shows. The fixtures:

``tests/data/memory-safety/pe-i386`` (``build.sh`` rebuilds it with LLVM 23
and zig): ``i386_funcs.c`` linked with and without a frame pointer and with
clang-cl ``/hotpatch``, ``msvc_style.s`` (int3 padding, ``mov edi, edi``
hot-patch slots, frameless leaves, a nop-aligned loop head), and the
memory-safety fixture sources linked without a runtime at -O0 and -O2. The
``unstripped`` twin keeps the COFF symbol table, the ``stripped`` one is the
same image with ``llvm-strip -s``.

``zig/windows-i386-gnu`` under ``tests/data/memory-safety`` holds mingw
builds whose function ranges come from DWARF (``truth/``).
"""

from __future__ import annotations

import json
from pathlib import Path

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.funcdisc import complete
from blint.lib.funcdisc.complete import find_pe_gap_candidates

pytestmark = pytest.mark.needs_disassembler

DATA = Path(__file__).resolve().parent / "data" / "memory-safety"
I386 = DATA / "pe-i386"
ZIG = "zig/windows-i386-gnu"
IMAGE_BASE = 0x10000000

# Function starts as llvm-nm shows them for the unstripped images (image-relative).
EXPECTED = {
    "funcs_frame.dll": [0x1000, 0x1030, 0x1040, 0x1070, 0x10B0, 0x1100],
    "funcs_frameless.dll": [0x1000, 0x1030, 0x1040, 0x1070, 0x10B0, 0x10F0],
    "funcs_hotpatch.dll": [0x1000, 0x1060, 0x1070, 0x1090, 0x1130, 0x11C0],
    "msvc_style.dll": [0x1000, 0x1020, 0x1030, 0x1040, 0x1050, 0x1070],
}


def _found(path: Path) -> set[int]:
    metadata = parse(str(path), True)
    return {
        int(entry["address"], 16)
        for key in ("functions", "discovered_functions")
        for entry in metadata.get(key) or []
    }


def _symbol_starts(path: Path) -> dict[int, str]:
    binary = lief.PE.parse(str(path))
    starts = {}
    for symbol in binary.symbols:
        if symbol.section_idx <= 0 or symbol.name.startswith("."):
            continue
        section = binary.sections[symbol.section_idx - 1]
        if section.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE):
            starts[int(section.virtual_address) + int(symbol.value)] = symbol.name
    return starts


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_stripped_images_name_every_function(name):
    assert sorted(_found(I386 / "stripped" / name)) == EXPECTED[name]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_expected_starts_are_the_symbol_table(name):
    assert sorted(_symbol_starts(I386 / "unstripped" / name)) == EXPECTED[name]


@pytest.mark.parametrize("opt", ["O0", "O2"])
def test_frameless_builds_match_the_symbol_table(opt):
    name = f"fixtures_{opt}_frameless.dll"
    symbols = _symbol_starts(I386 / "unstripped" / name)
    found = _found(I386 / "stripped" / name)
    assert len(symbols) == 103
    # At -O2 bad_frame_address_stored_to_heap compiles to 16 bytes of nop
    # padding with nothing in it, so no code starts there.
    empty = {address for address, symbol in symbols.items() if symbol == "_bad_frame_address_stored_to_heap"}
    assert found == set(symbols) - (empty if opt == "O2" else set())


@pytest.mark.parametrize(
    "rel",
    [
        "plain-O0/binary__bin05_index_bounds",
        "plain-O2/binary__bin01_libc_call_sizes",
        "plain-O2/binary__bin14_api_summaries",
    ],
)
def test_mingw_builds_find_every_dwarf_function_and_none_inside_one(rel):
    truth = json.loads((DATA / "truth" / ZIG / f"{rel}.json").read_text())
    ranges = {
        int(entry["low"], 16) - IMAGE_BASE: int(entry["high"], 16) - IMAGE_BASE
        for entry in truth["functions"]
    }
    found = _found(DATA / "stripped" / ZIG / f"{rel}.dll")
    assert set(ranges) <= found
    assert not [a for a in found for low, high in ranges.items() if low < a < high]


def test_a_branch_target_after_a_nop_pad_is_not_a_function():
    # msvc_style.dll's loop head sits at 0x1060 behind a nop pad after a jmp.
    assert 0x1060 not in _found(I386 / "stripped" / "msvc_style.dll")


def test_byte_scan_without_a_decoder_finds_the_frame_setups(monkeypatch):
    from blint.lib import disassembler

    monkeypatch.setattr(disassembler, "NYXSTONE_AVAILABLE", False)
    binary = lief.PE.parse(str(I386 / "stripped" / "msvc_style.dll"))
    assert find_pe_gap_candidates(binary, "i686-pc-windows-msvc", [], set()) == [0x1020]
    binary = lief.PE.parse(str(I386 / "stripped" / "funcs_hotpatch.dll"))
    assert find_pe_gap_candidates(binary, "i686-pc-windows-msvc", [], set()) == EXPECTED["funcs_hotpatch.dll"]
    assert complete._is_i386_target("i686-pc-windows-msvc")
    assert not complete._is_i386_target("x86_64-pc-windows-msvc")
