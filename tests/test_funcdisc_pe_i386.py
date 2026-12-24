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
import random
import struct
from pathlib import Path

import lief
import pytest

from blint.lib.binary import parse
from blint.lib.funcdisc import complete
from blint.lib.funcdisc.complete import find_pe_gap_candidates
from blint.lib.memsafe.isa.decode import decode_function_bytes
from blint.lib.pe_dotnet import find_cli_directory
from blint.lib.pe_dotnet_shape import COMIMAGE_FLAGS_ILONLY, COMIMAGE_FLAGS_NATIVE_ENTRYPOINT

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


TARGET = "i686-pc-windows-msvc"


def _whole_remainder_decode(content: bytes, base: int) -> list:
    """The same decode without windows: each call sees the rest of the section."""
    out = []
    offset = 0
    while offset < len(content):
        chunk = decode_function_bytes(
            content[offset:], address=base + offset, arch_target=TARGET, stop_at_undecodable=True
        )
        if chunk:
            out.extend(chunk)
            offset = chunk[-1].address - base + chunk[-1].size
        offset += 1 if offset < len(content) else 0
    return out


def _scan_fields(instructions: list) -> list[tuple]:
    """What the start scan reads. A ``lock`` prefix is a record of its own."""
    return [(i.address, i.size, i.mnemonic, i.operand_text, i.kind, i.target) for i in instructions]


@pytest.mark.parametrize("seed", range(4))
def test_windows_decode_the_same_instructions_as_the_whole_section(seed):
    rng = random.Random(seed)
    prefixes = bytes.fromhex("6667f0f2f32e363e2664650f9bc4c562")
    for _ in range(15):
        prefix_share = rng.random()
        content = bytes(
            rng.choice(prefixes) if rng.random() < prefix_share else rng.randrange(256)
            for _ in range(rng.randrange(1, 900))
        )
        assert _scan_fields(complete._i386_decode(content, 0x1000, TARGET)) == _scan_fields(
            _whole_remainder_decode(content, 0x1000)
        )


@pytest.mark.parametrize("lead", range(complete.I386_MAX_INSTRUCTION_BYTES + 1))
def test_an_instruction_across_a_window_border_is_decoded_whole(lead):
    # Ten-byte `mov dword ptr [ebp - 4], imm32` forms at every offset from a border.
    body = b"\x90" * lead + bytes.fromhex("c785fcffffff78563412") * 1000
    decoded = complete._i386_decode(body, 0x1000, TARGET)
    assert [ins.size for ins in decoded] == [1] * lead + [10] * 1000


def test_decode_work_grows_linearly_with_undecodable_bytes(monkeypatch):
    # Two bytes of code, then `lea eax, eax`, which does not exist.
    unit = b"\x90\x40\x8d\xc0"
    handed_over = 0

    def counting(raw_bytes, **kwargs):
        nonlocal handed_over
        handed_over += len(raw_bytes)
        return decode_function_bytes(raw_bytes, **kwargs)

    monkeypatch.setattr("blint.lib.memsafe.isa.decode.decode_function_bytes", counting)
    work = {}
    for repeats in (1000, 2000, 4000):
        handed_over = 0
        complete._i386_decode(unit * repeats, 0x1000, TARGET)
        work[repeats] = handed_over
    assert work[2000] <= 2.1 * work[1000]
    assert work[4000] <= 2.1 * work[2000]
    assert work[4000] <= complete.I386_MIN_WINDOW * len(unit) * 4000


def _managed_image(tmp_path: Path, flags: int, native_header_rva: int = 0) -> lief.PE.Binary:
    """unsigned.dll with the CLI header's flags and ManagedNativeHeader replaced."""
    source = DATA.parent / "pe" / "dotnet-strongname" / "unsigned.dll"
    binary = lief.PE.parse(str(source))
    rva, _size = find_cli_directory(binary)
    offset = binary.rva_to_offset(rva)
    data = bytearray(source.read_bytes())
    assert struct.unpack_from("<I", data, offset + 16)[0] & COMIMAGE_FLAGS_ILONLY
    struct.pack_into("<I", data, offset + 16, flags)
    struct.pack_into("<I", data, offset + 64, native_header_rva)
    patched = tmp_path / "patched.dll"
    patched.write_bytes(data)
    return lief.PE.parse(str(patched))


def test_an_il_only_assembly_is_not_scanned_for_x86_code(tmp_path, monkeypatch):
    def unexpected(*_args):
        raise AssertionError("an IL-only assembly was decoded as x86")

    monkeypatch.setattr(complete, "_i386_gap_starts", unexpected)
    binary = _managed_image(tmp_path, COMIMAGE_FLAGS_ILONLY)
    assert find_pe_gap_candidates(binary, TARGET, [], set()) == []


@pytest.mark.parametrize(
    ("flags", "native_header_rva"),
    [
        (0, 0),
        (COMIMAGE_FLAGS_ILONLY | COMIMAGE_FLAGS_NATIVE_ENTRYPOINT, 0),
        (COMIMAGE_FLAGS_ILONLY, 0x2000),
    ],
    ids=["mixed-mode", "native-entry-point", "managed-native-header"],
)
def test_a_managed_image_with_native_code_is_scanned(tmp_path, flags, native_header_rva):
    binary = _managed_image(tmp_path, flags, native_header_rva)
    assert find_pe_gap_candidates(binary, TARGET, [], set())
