"""Stubbed functions and the TLS certificate check state.

The files are small ELF images laid out by hand from the ELF, DWARF, AAPCS64
and EHABI32 documents, so every address and size below is a literal the
detector has to reproduce. The entry encodings were assembled with LLVM.
"""

import random
import struct
import warnings
from pathlib import Path

import lief
import pytest

from blint.config import BlintOptions
from blint.lib.analysis import initialize_rules, run_checks
from blint.lib.binary import parse
from blint.lib.stubbed_functions import (
    MAX_STUB_RECORDS,
    _decode_arm32_entry,
    _decode_arm64_entry,
    _decode_x86_64_entry,
    attach_stub_facts,
)
from blint.lib.tls_verify_state import _arm32_references, _arm64_references

ANDROID = Path(__file__).parent / "data" / "android"

# Fixed layout: file offset equals virtual address, one R+X and one R+W LOAD.
CLIENT, SERVER = 0x200, 0x210
HDR, FRAME, EXTAB, TEXT, DATA, DYNAMIC, RELOCS, SYMBOLS = (
    0x300, 0x500, 0xE00, 0x1000, 0x3000, 0x3400, 0x3600, 0x3E00,
)  # fmt: skip
IMAGE_SIZE = 0x4000

# DW_CFA_advance_loc 1 unit, DW_CFA_def_cfa_offset 32: a frame after the
# first arm64 instruction, or after a one-byte x86 push.
FRAME_CFI = b"\x41\x0e\x20"
# The same after three units, as Android's arm64 compilers write a prologue.
LATE_FRAME_CFI = b"\x43\x0e\x20"
NO_FRAME = b""
EXIDX_FRAME = 0x80A8B0B0  # pop {r4, r14}; finish
EXIDX_LEAF = 0x80B0B0B0  # finish
EXIDX_CANTUNWIND = 1

MACHINES = {"arm64": 183, "x86_64": 62, "arm32": 40}
CLEAN = {
    # sub sp, sp, #32; stp x29, x30, [sp, #16]
    "arm64": bytes.fromhex("ff8300d1fd7b01a9"),
    # push rbp; mov rbp, rsp
    "x86_64": bytes.fromhex("554889e5"),
    # push {r4, lr}; mov r4, r0
    "arm32": bytes.fromhex("10b50446"),
}
RETURN_ZERO = {
    "arm64": bytes.fromhex("00008052c0035fd6"),
    "x86_64": bytes.fromhex("31c0c3"),
    "arm32": bytes.fromhex("00207047"),
}
RETURN_VOID = {
    "arm64": bytes.fromhex("c0035fd6"),
    "x86_64": bytes.fromhex("c3"),
    "arm32": bytes.fromhex("7047"),
}
# ldr x8, [x0] / mov rax, [rdi] / ldr r1, [r0]; nop.w is no padding pattern.
FILLER = {
    "arm64": bytes.fromhex("080040f9"),
    "x86_64": bytes.fromhex("488b07"),
    "arm32": bytes.fromhex("0168"),
}
NOP = {
    "arm64": bytes.fromhex("1f2003d5"),
    "x86_64": b"\x90",
    "arm32": bytes.fromhex("00bf"),
}


def body(arch, head, size, filler=None):
    unit = filler or FILLER[arch]
    return (head + unit * size)[:size]


def build(arch, functions, pointers=(), strings=True, header=True, thumb=1):
    """An ELF image; ``functions`` holds ``(address, code, extent, unwind)``.

    ``unwind`` is the FDE's call-frame program, or the second word of the
    exception index row on 32-bit Arm, or None for a function without either.
    ``pointers`` holds ``(slot, target)`` filled in by relative relocations.
    """
    image = bytearray(IMAGE_SIZE)
    if strings:
        image[CLIENT : CLIENT + 11] = b"ssl_client\0"
        image[SERVER : SERVER + 11] = b"ssl_server\0"
    for address, code, _, _ in functions:
        image[address : address + len(code)] = code
    listed = sorted((item for item in functions if item[3] is not None), key=lambda i: i[0])
    is_arm = arch == "arm32"
    if is_arm:
        table_size = 8 * len(listed)
        for index, (address, _, _, unwind) in enumerate(listed):
            row = HDR + 8 * index
            struct.pack_into("<II", image, row, (address - row) & 0x7FFFFFFF, unwind)
        table = (0x70000001, HDR, table_size)
    else:
        code_alignment, return_register = (4, 30) if arch == "arm64" else (1, 16)
        cie = b"\0\0\0\0\x01zR\0" + bytes((code_alignment, 0x78, return_register, 1, 0x1B))
        cie += b"\0" * (-len(cie) % 4)
        image[FRAME : FRAME + 4 + len(cie)] = struct.pack("<I", len(cie)) + cie
        cursor = FRAME + 4 + len(cie)
        rows = []
        for address, _, extent, unwind in listed:
            record = struct.pack("<iI", address - (cursor + 8), extent) + b"\0" + unwind
            record += b"\0" * (-len(record) % 4)
            struct.pack_into("<II", image, cursor, len(record) + 4, cursor + 4 - FRAME)
            image[cursor + 8 : cursor + 8 + len(record)] = record
            rows.append(struct.pack("<ii", address - HDR, cursor - HDR))
            cursor += 8 + len(record)
        assert cursor < EXTAB and HDR + 12 + 8 * len(rows) <= FRAME
        if header:
            head = b"\x01\x1b\x03\x3b" + struct.pack("<iI", FRAME - (HDR + 4), len(rows))
            image[HDR : HDR + 12 + 8 * len(rows)] = head + b"".join(rows)
        table = (0x6474E550, HDR, 12 + 8 * len(rows))
    word = "<I" if is_arm else "<Q"
    relocations = b""
    for slot, target in pointers:
        if is_arm:
            relocations += struct.pack("<II", slot, 23)
            struct.pack_into("<I", image, slot, target | thumb)
        else:
            kind = 1027 if arch == "arm64" else 8
            relocations += struct.pack("<QQQ", slot, kind, target)
    image[RELOCS : RELOCS + len(relocations)] = relocations
    tags = (17, 18, 19) if is_arm else (7, 8, 9)
    entries = [
        (tags[0], RELOCS), (tags[1], len(relocations)), (tags[2], 8 if is_arm else 24),
        (5, SYMBOLS + 0x80), (6, SYMBOLS), (10, 1), (11, 16 if is_arm else 24), (0, 0),
    ]  # fmt: skip
    width = struct.calcsize(word)
    for index, value in enumerate(item for pair in entries for item in pair):
        struct.pack_into(word, image, DYNAMIC + index * width, value)
    segments = [
        (1, 5, 0, DATA),
        (1, 6, DATA, IMAGE_SIZE - DATA),
        (2, 6, DYNAMIC, 2 * width * len(entries)),
        (table[0], 4, table[1], table[2]),
    ]
    ident = b"\x7fELF" + bytes((1 if is_arm else 2, 1, 1)) + b"\0" * 9
    machine = MACHINES[arch]
    if is_arm:
        image[:52] = ident + struct.pack(
            "<HHIIIIIHHHHHH", 3, machine, 1, 0, 52, 0, 0x05000000, 52, 32, len(segments), 40, 0, 0
        )
        for index, (kind, flags, address, size) in enumerate(segments):
            struct.pack_into(
                "<8I",
                image,
                52 + 32 * index,
                kind,
                address,
                address,
                address,
                size,
                size,
                flags,
                4096,
            )
    else:
        image[:64] = ident + struct.pack(
            "<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0, 64, 56, len(segments), 64, 0, 0
        )
        for index, (kind, flags, address, size) in enumerate(segments):
            struct.pack_into(
                "<IIQQQQQQ", image, 64 + 56 * index,
                kind, flags, address, address, address, size, size, 4096,
            )  # fmt: skip
    return bytes(image)


def facts(image, metadata=None):
    metadata = {} if metadata is None else metadata
    attach_stub_facts(metadata, lief.ELF.parse(image))
    return metadata


def stubs(image, metadata=None):
    return facts(image, metadata)["stubbed_functions"]


def frame(arch):
    return EXIDX_FRAME if arch == "arm32" else FRAME_CFI


ALL = pytest.mark.parametrize("arch", ["arm64", "x86_64", "arm32"])
EXACT = pytest.mark.parametrize("arch", ["arm64", "x86_64"])

# ---------------------------------------------------------- negative controls


@ALL
def test_ordinary_functions_are_silent(arch):
    functions = [
        (TEXT, body(arch, CLEAN[arch], 0x80), 0x80, frame(arch)),
        (TEXT + 0x80, body(arch, CLEAN[arch], 0x80), 0x80, frame(arch)),
    ]
    block = stubs(build(arch, functions))
    assert block["count"] == 0
    assert block["functions_checked"] == 2
    assert "functions" not in block


@EXACT
def test_constant_function_with_its_own_extent_is_silent(arch):
    code = RETURN_ZERO[arch]
    functions = [
        (TEXT, code, len(code), NO_FRAME),
        (TEXT + 0x20, body(arch, CLEAN[arch], 0x80), 0x80, FRAME_CFI),
    ]
    assert stubs(build(arch, functions)) == {
        "assessed": True, "functions_checked": 2, "count": 0,
    }  # fmt: skip


@EXACT
def test_alignment_padding_after_a_constant_function_is_silent(arch):
    code = body(arch, RETURN_ZERO[arch], 0x40, NOP[arch])
    block = stubs(build(arch, [(TEXT, code, 0x40, NO_FRAME)]))
    assert block["count"] == 0
    assert block["excluded"] == {"only_padding_follows": 1}


def test_x86_multi_byte_nops_are_padding():
    # nopw cs:[rax+rax*1+0x0]; nop DWORD PTR [rax+0x0]; int3
    filler = bytes.fromhex("662e0f1f8400000000000f1f8000000000cc")
    block = stubs(
        build("x86_64", [(TEXT, body("x86_64", b"\xc3", 0x40, filler)[:55], 55, NO_FRAME)])
    )
    assert block["count"] == 0
    assert block["excluded"] == {"only_padding_follows": 1}


@EXACT
def test_second_function_start_inside_the_extent(arch):
    """One FDE over two entry points, as hand-written assembly has it."""
    code = body(arch, RETURN_ZERO[arch], 0x80)
    inner = {"type": "FUNC", "is_function": True, "name": "second", "value": hex(TEXT + 0x20)}
    image = build(arch, [(TEXT, code, 0x80, NO_FRAME)])
    block = stubs(image, {"symtab_symbols": [inner]})
    assert (block["count"], block["excluded"]) == (0, {"second_entry_point": 1})
    label = {**inner, "type": "NOTYPE", "is_function": False}
    assert stubs(image, {"dynamic_symbols": [label]})["count"] == 0
    # An Arm mapping symbol marks code, it does not enter it.
    assert stubs(image, {"symtab_symbols": [{**label, "name": "$x"}]})["count"] == 1


@EXACT
def test_relocated_pointer_into_the_extent(arch):
    code = body(arch, RETURN_ZERO[arch], 0x80)
    image = build(arch, [(TEXT, code, 0x80, NO_FRAME)], pointers=[(DATA, TEXT + 0x20)])
    assert stubs(image)["excluded"] == {"second_entry_point": 1}


@EXACT
def test_symbol_shorter_than_the_extent(arch):
    code = body(arch, RETURN_ZERO[arch], 0x80)
    symbol = {
        "is_function": True, "name": "short", "value": hex(TEXT), "size": len(RETURN_ZERO[arch]),
    }  # fmt: skip
    block = stubs(build(arch, [(TEXT, code, 0x80, NO_FRAME)]), {"symtab_symbols": [symbol]})
    assert (block["count"], block["excluded"]) == (0, {"symbol_smaller_than_extent": 1})


@pytest.mark.parametrize(
    ("arch", "branch"),
    [
        # bl, b, b.eq, cbz x0 and tbz w0, #0 from TEXT + 0x90 to TEXT + 0x20
        ("arm64", "e4ffff97"),
        ("arm64", "e4ffff17"),
        ("arm64", "80fcff54"),
        ("arm64", "80fcffb4"),
        ("arm64", "80fc0736"),
        # call, jmp and je
        ("x86_64", "e88bffffff"),
        ("x86_64", "e98bffffff"),
        ("x86_64", "0f848affffff"),
    ],
)
def test_direct_branch_into_the_extent(arch, branch):
    branch = bytes.fromhex(branch)
    caller = body(arch, b"", 0x10, FILLER["arm64"]) + branch
    functions = [
        (TEXT, body(arch, RETURN_ZERO[arch], 0x80), 0x80, NO_FRAME),
        (TEXT + 0x80, caller + FILLER[arch] * 8, 0x40, NO_FRAME),
    ]
    block = stubs(build(arch, functions))
    assert (block["count"], block["excluded"]) == (0, {"entered_by_branch": 1})


@pytest.mark.parametrize("unwind", [EXIDX_LEAF, EXIDX_CANTUNWIND])
def test_arm32_leaf_followed_by_folded_functions_is_not_claimed(unwind):
    """A row spans its folded neighbours, so a long leaf row proves nothing."""
    code = body("arm32", RETURN_ZERO["arm32"], 0x80)
    functions = [
        (TEXT, code, 0, unwind),
        (TEXT + 0x80, body("arm32", CLEAN["arm32"], 0x40), 0, EXIDX_FRAME),
    ]
    assert stubs(build("arm32", functions)) == {
        "assessed": "partial",
        "reason": "arm32_unwind_table_has_no_extents",
        "functions_checked": 2,
        "count": 0,
        "entries_not_assessed": 1,
    }


@pytest.mark.parametrize(
    ("decode", "code"),
    [
        (_decode_arm64_entry, "fd7bbfa920008052c0035fd6"),  # stp first
        (_decode_arm64_entry, "21008052c0035fd6"),  # mov w1, #1
        (_decode_arm64_entry, "2000805220005fd6"),  # ret x1
        (_decode_arm64_entry, "2000805204000014"),  # b
        (_decode_arm64_entry, "400000b400008052c0035fd6"),  # cbz first
        (_decode_arm64_entry, "20008052"),
        (_decode_arm64_entry, ""),
        (_decode_x86_64_entry, "31c9c3"),  # xor ecx, ecx
        (_decode_x86_64_entry, "b801000000eb05"),  # jmp
        (_decode_x86_64_entry, "5531c0c3"),  # push rbp first
        (_decode_x86_64_entry, "b80100"),
        (_decode_arm32_entry, "80b5012070470000"),  # push first
        (_decode_arm32_entry, "0121704700000000"),  # movs r1, #1
        (_decode_arm32_entry, "0120184700000000"),  # bx r3
        (_decode_arm32_entry, "0110a0e31eff2fe1"),  # mov r1, #1 (ARM)
        (_decode_arm32_entry, "002070"),
    ],
)
def test_entries_that_do_not_return_a_constant(decode, code):
    assert decode(bytes.fromhex(code), 0) is None


# ------------------------------------------------------------------ positives


@pytest.mark.parametrize(
    ("decode", "code", "expected"),
    [
        (_decode_arm64_entry, "20008052c0035fd6", (8, 1)),
        (_decode_arm64_entry, "e0031f2ac0035fd6", (8, 0)),  # mov w0, wzr
        (_decode_arm64_entry, "e0031faac0035fd6", (8, 0)),  # mov x0, xzr
        (_decode_arm64_entry, "5f2403d520008052c0035fd6", (12, 1)),  # bti c
        (_decode_arm64_entry, "3f2303d500008052bf2303d5c0035fd6", (16, 0)),  # paciasp, autiasp
        (_decode_arm64_entry, "00008012c0035fd6", (8, 0xFFFFFFFF)),  # mov w0, #-1
        (_decode_arm64_entry, "a000a0d2ff0b5fd6", (8, 0x50000)),  # mov x0, #0x50000; retaa
        (_decode_arm64_entry, "c0035fd6", (4, None)),
        (_decode_x86_64_entry, "b801000000c3", (6, 1)),
        (_decode_x86_64_entry, "31c0c3", (3, 0)),
        (_decode_x86_64_entry, "6a0158c3", (4, 1)),
        (_decode_x86_64_entry, "b001c3", (3, 1)),
        (_decode_x86_64_entry, "f30f1efab801000000c3", (10, 1)),
        (_decode_x86_64_entry, "48c7c0ffffffffc3", (8, 0xFFFFFFFFFFFFFFFF)),
        (_decode_x86_64_entry, "48b88877665544332211c3", (11, 0x1122334455667788)),
        (_decode_x86_64_entry, "83c8ffc3", (4, 0xFFFFFFFF)),
        (_decode_x86_64_entry, "31c0f3c3", (4, 0)),
        (_decode_x86_64_entry, "c3", (1, None)),
        (_decode_arm32_entry, "0120704700000000", (4, 1)),
        (_decode_arm32_entry, "0020f74600000000", (4, 0)),  # mov pc, lr
        (_decode_arm32_entry, "4ff0000070470000", (6, 0)),  # mov.w
        (_decode_arm32_entry, "41f2342070470000", (6, 0x1234)),  # movw
        (_decode_arm32_entry, "4ff47f4070470000", (6, 0xFF00)),
        (_decode_arm32_entry, "6ff0000070470000", (6, 0xFFFFFFFF)),  # mvn
        (_decode_arm32_entry, "7047000000000000", (2, None)),
        (_decode_arm32_entry, "0100a0e31eff2fe1", (8, 1)),
        (_decode_arm32_entry, "0000e0e30ef0a0e1", (8, 0xFFFFFFFF)),
        (_decode_arm32_entry, "ff0ca0e31eff2fe1", (8, 0xFF00)),
        (_decode_arm32_entry, "340201e31eff2fe1", (8, 0x1234)),
    ],
)
def test_returning_entries(decode, code, expected):
    assert decode(bytes.fromhex(code), 0) == expected


@pytest.mark.parametrize(
    ("arch", "entry_size", "exact"), [("arm64", 8, True), ("x86_64", 3, True), ("arm32", 4, False)]
)
def test_patched_function(arch, entry_size, exact):
    functions = [
        (TEXT, body(arch, CLEAN[arch], 0x80), 0x80, frame(arch)),
        (TEXT + 0x80, body(arch, RETURN_ZERO[arch], 0x60), 0x60, frame(arch)),
        (TEXT + 0xE0, body(arch, CLEAN[arch], 0x40), 0x40, frame(arch)),
    ]
    metadata = {"dynamic_symbols": [{"is_function": True, "name": "verify", "value": "0x1080"}]}
    block = stubs(build(arch, functions), metadata)
    assert block["count"] == 1
    assert block["truncated"] is False
    assert block["functions"] == [
        {
            "name": "verify",
            "address": "0x1080",
            "extent_size": 0x60,
            "extent_exact": exact,
            "entry_size": entry_size,
            "returned_constant": 0,
            "evidence": "frame_never_built",
        }
    ]


@ALL
def test_void_stub(arch):
    functions = [
        (TEXT, body(arch, RETURN_VOID[arch], 0x80), 0x80, frame(arch)),
        (TEXT + 0x80, body(arch, CLEAN[arch], 0x40), 0x40, frame(arch)),
    ]
    (record,) = stubs(build(arch, functions))["functions"]
    assert record["returned_constant"] is None
    assert record["name"] == "sub_1000"


@EXACT
def test_unreachable_body_without_a_frame(arch):
    block = stubs(build(arch, [(TEXT, body(arch, RETURN_ZERO[arch], 0x80), 0x80, NO_FRAME)]))
    assert [item["evidence"] for item in block["functions"]] == ["unreachable_body"]


def test_erased_body_is_claimed_only_with_a_frame():
    code = body("arm64", RETURN_ZERO["arm64"], 0x80, NOP["arm64"])
    (record,) = stubs(build("arm64", [(TEXT, code, 0x80, LATE_FRAME_CFI)]))["functions"]
    assert record["evidence"] == "frame_never_built"
    assert record["body_erased"] is True


def test_late_frame_with_surviving_code_is_the_weaker_evidence():
    code = body("arm64", RETURN_ZERO["arm64"], 0x80)
    (record,) = stubs(build("arm64", [(TEXT, code, 0x80, LATE_FRAME_CFI)]))["functions"]
    assert record["evidence"] == "unreachable_body"


@EXACT
def test_unreadable_search_table_without_sections(arch):
    image = build(
        arch, [(TEXT, body(arch, RETURN_ZERO[arch], 0x80), 0x80, FRAME_CFI)], header=False
    )
    assert stubs(image) == {"assessed": False, "reason": "unreadable_unwind_table"}


@pytest.mark.parametrize("break_table", [False, True])
def test_patched_ndk_library(break_table):
    """An NDK build: a function of 124 bytes at 0x788, search table at 0x5d0.

    With the version byte of the search table damaged, the same functions
    have to come from walking the frame records.
    """
    image = bytearray((ANDROID / "libhello.so").read_bytes())
    offset = lief.ELF.parse(bytes(image)).virtual_address_to_offset(0x788)
    if break_table:
        assert image[0x5D0] == 1
        image[0x5D0] = 9
    assert stubs(bytes(image)) == {"assessed": True, "functions_checked": 9, "count": 0}
    image[offset : offset + 8] = RETURN_ZERO["arm64"]
    (record,) = stubs(bytes(image))["functions"]
    assert record["address"] == "0x788"
    assert record["extent_size"] == 124


def test_unmodified_fixtures_are_silent():
    checked = 0
    for path in sorted(ANDROID.glob("*.so")):
        block = stubs(path.read_bytes())
        assert not block.get("count"), path.name
        checked += block.get("functions_checked", 0)
    assert checked > 500


def test_arm32_frame_record_in_the_extab():
    functions = [
        (TEXT, body("arm32", RETURN_ZERO["arm32"], 0x80), 0, EXTAB - (HDR + 4)),
        (TEXT + 0x80, body("arm32", CLEAN["arm32"], 0x40), 0, EXIDX_FRAME),
    ]
    image = bytearray(build("arm32", functions))
    # The generic model: a personality routine, then "pop {r4, r14}; finish".
    struct.pack_into("<II", image, EXTAB, 0x100, 0x00A8B0B0)
    assert stubs(bytes(image))["count"] == 1
    struct.pack_into("<II", image, EXTAB, 0x100, 0x00B0B0B0)
    assert stubs(bytes(image))["count"] == 0


def test_arm32_start_recovered_from_a_function_pointer():
    """The middle function of a folded run is known only from its pointer."""
    functions = [
        (TEXT, body("arm32", CLEAN["arm32"], 0x40), 0, EXIDX_FRAME),
        (TEXT + 0x40, body("arm32", RETURN_ZERO["arm32"], 0x40), 0, None),
        (TEXT + 0x80, body("arm32", CLEAN["arm32"], 0x40), 0, EXIDX_LEAF),
    ]
    assert stubs(build("arm32", functions))["count"] == 0
    block = stubs(build("arm32", functions, pointers=[(DATA, TEXT + 0x40)]))
    assert [item["address"] for item in block["functions"]] == ["0x1040"]


def test_listing_is_capped_and_the_count_is_not():
    # Each function is 0x20 bytes long, and the listing holds 64.
    functions = [
        (TEXT + 0x20 * index, body("arm32", RETURN_ZERO["arm32"], 0x20), 0, EXIDX_FRAME)
        for index in range(63)
    ]
    # Two more starts that only pointers name.
    extra = [(DATA, TEXT + 0x20 * 63), (DATA + 4, TEXT + 0x20 * 64), (DATA + 8, TEXT + 0x20 * 65)]
    functions += [
        (TEXT + 0x20 * index, body("arm32", RETURN_ZERO["arm32"], 0x20), 0, None)
        for index in (63, 64)
    ]
    block = stubs(build("arm32", functions, pointers=extra))
    assert MAX_STUB_RECORDS == 64
    assert block["count"] == 65
    assert len(block["functions"]) == 64
    assert block["truncated"] is True


@pytest.mark.parametrize(
    ("offset", "value", "reason"),
    [
        (18, 3, "architecture_not_supported"),
        (5, 2, "architecture_not_supported"),
        (64 + 4, 4, "no_loaded_code"),
    ],
)
def test_unassessed_files_say_so(offset, value, reason):
    """An i386 machine number, big-endian data, and no executable segment."""
    image = bytearray(build("arm64", [(TEXT, body("arm64", CLEAN["arm64"], 64), 64, FRAME_CFI)]))
    image[offset] = value
    assert stubs(bytes(image)) == {"assessed": False, "reason": reason}


# --------------------------------------------------- the TLS certificate check


def _adrp_add(site, address, register):
    pages = (address >> 12) - (site >> 12)
    adrp = 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 | register
    add = 0x91000000 | (address & 0xFFF) << 10 | register << 5 | register
    return struct.pack("<II", adrp, add)


def references(arch, start, addresses):
    """The code that takes ``addresses``, for a site eight bytes into ``start``."""
    site = start + 8
    if arch == "arm64":
        return b"".join(_adrp_add(site + 8 * i, item, 8 + i) for i, item in enumerate(addresses))
    if arch == "x86_64":
        # lea rdi, [rip + d32]
        return b"".join(
            b"\x48\x8d\x3d" + struct.pack("<i", item - (site + 7 * i + 7))
            for i, item in enumerate(addresses)
        )
    # ldr rN, [pc, #imm] per address, then add rN, pc, a branch, the literals.
    count = len(addresses)
    adds = site + 2 * count
    pool = (adds + 2 * count + 2 + 3) & ~3
    code = b"".join(
        struct.pack("<H", 0x4800 | i << 8 | (pool + 4 * i - ((site + 2 * i + 4) & ~3)) // 4)
        for i in range(count)
    )
    code += b"".join(struct.pack("<H", 0x4478 | i) for i in range(count)) + b"\xfe\xe7"
    code += b"\0" * (pool - site - len(code))
    return code + b"".join(
        struct.pack("<I", (item - (adds + 2 * i + 4)) & 0xFFFFFFFF)
        for i, item in enumerate(addresses)
    )


def test_other_ways_to_take_an_address():
    # adr x9, #-4096
    assert _arm64_references(0x2000, bytes.fromhex("0980ff10"), {0x1000}) == [(0x2000, 0x1000)]
    # movw r0, #0x1234; movt r0, #0x5678; add r0, pc
    code = bytes.fromhex("41f23420c5f278607844")
    assert _arm32_references(0x1000, code, {0x56782240}) == [(0x1008, 0x56782240)]
    # ldr.w r8, [pc, #4]; add r8, pc; b .; the literal
    code = bytes.fromhex("dff80480f844fee7") + struct.pack("<I", 0x500)
    assert _arm32_references(0x1000, code, {0x1508}) == [(0x1004, 0x1508)]
    # ldr r0, [pc, #4]; add r0, pc, r0; b .; the literal
    code = bytes.fromhex("04009fe500008fe0feffffea") + struct.pack("<I", 0x500)
    assert _arm32_references(0x1000, code, {0x150C}) == [(0x1004, 0x150C)]


def tls_image(arch, entry, both=(CLIENT, SERVER), table=True, erase=False, **options):
    """Five functions; the one at 0x1100 is the certificate check."""
    unwind = frame(arch)
    functions = []
    for index in range(5):
        start = TEXT + 0x80 * index
        code = body(arch, CLEAN[arch], 0x80)
        if start == 0x1100:
            head = CLEAN[arch] + FILLER["x86_64" if arch == "x86_64" else arch] * 8
            code = body(arch, head[:8] + references(arch, start, both), 0x80)
            if erase:
                code = body(arch, entry, 0x80, NOP[arch])
            code = entry + code[len(entry) :]
        functions.append((start, code, 0x80, unwind))
    width = 4 if arch == "arm32" else 8
    slots = [DATA + width * (index if table else 2 * index) for index in range(5)]
    pointers = [(slot, item[0]) for slot, item in zip(slots, functions, strict=True)]
    return build(arch, functions, pointers=pointers, **options)


@ALL
def test_tls_check_present(arch):
    metadata = facts(tls_image(arch, CLEAN[arch]))
    assert metadata["tls_certificate_check"] == {
        "state": "present",
        "evidence": 'method table member that references "ssl_client" and "ssl_server"',
        "functions": [
            {
                "address": "0x1100",
                "state": "present",
                "table_slot": "0x3008" if arch == "arm32" else "0x3010",
                "table_run_length": 5,
            }
        ],
        "function_count": 1,
    }
    assert metadata["stubbed_functions"]["count"] == 0


@ALL
def test_tls_check_stubbed(arch):
    metadata = facts(tls_image(arch, RETURN_ZERO[arch]))
    block = metadata["tls_certificate_check"]
    assert block["state"] == "stubbed"
    assert block["functions"][0]["address"] == "0x1100"
    assert block["functions"][0]["returned_constant"] == 0
    assert [item["address"] for item in metadata["stubbed_functions"]["functions"]] == ["0x1100"]


@ALL
def test_tls_check_erased_is_not_guessed(arch):
    block = facts(tls_image(arch, RETURN_ZERO[arch], erase=True))["tls_certificate_check"]
    assert block == {
        "state": "not_found",
        "reason": "no_function_references_both_strings",
        "stubbed_method_table_members": ["0x1100"],
        "stubbed_method_table_member_count": 1,
    }


@ALL
def test_tls_check_needs_both_strings_and_a_table(arch):
    one = facts(tls_image(arch, CLEAN[arch], both=(CLIENT, CLIENT)))["tls_certificate_check"]
    assert one == {"state": "not_found", "reason": "no_function_references_both_strings"}
    alone = facts(tls_image(arch, CLEAN[arch], table=False))["tls_certificate_check"]
    assert alone == {
        "state": "not_found", "reason": "referencing_function_not_in_a_method_table",
    }  # fmt: skip


@ALL
def test_tls_block_is_absent_without_the_strings(arch):
    image = tls_image(arch, CLEAN[arch], strings=False)
    assert "tls_certificate_check" not in facts(image)


def test_tls_check_is_not_assessed_without_an_unwind_table():
    image = bytearray(tls_image("arm64", RETURN_ZERO["arm64"], header=False))
    assert facts(bytes(image))["tls_certificate_check"] == {
        "state": "not_assessed", "reason": "unreadable_unwind_table",
    }  # fmt: skip


def test_tls_stub_that_the_detector_rejects_is_not_called_present():
    symbol = {"is_function": True, "name": "short", "value": "0x1100", "size": 8}
    functions = [
        (TEXT + 0x80 * i, body("arm64", CLEAN["arm64"], 0x80), 0x80, NO_FRAME) for i in range(5)
    ]
    code = RETURN_ZERO["arm64"] + references("arm64", 0x1100, (CLIENT, SERVER))
    functions[2] = (0x1100, body("arm64", code, 0x80), 0x80, NO_FRAME)
    image = build(
        "arm64", functions, pointers=[(DATA + 8 * i, item[0]) for i, item in enumerate(functions)]
    )
    block = facts(image, {"symtab_symbols": [symbol]})["tls_certificate_check"]
    assert block["state"] == "not_assessed"
    assert block["reason"] == "entry_returns_but_stub_not_confirmed"


# ------------------------------------------------------- rules and robustness


def _findings(tmp_path, image):
    path = tmp_path / "libsample.so"
    path.write_bytes(image)
    metadata = parse(str(path))
    initialize_rules(BlintOptions())
    found = {item["id"]: item for item in run_checks(str(path), metadata)}
    return metadata, {key: value for key, value in found.items() if "STUBBED" in key}


@ALL
def test_rules_on_a_parsed_file(arch, tmp_path):
    metadata, findings = _findings(tmp_path, tls_image(arch, CLEAN[arch]))
    assert metadata["tls_certificate_check"]["state"] == "present"
    assert findings == {}
    metadata, findings = _findings(tmp_path, tls_image(arch, RETURN_ZERO[arch]))
    assert metadata["stubbed_functions"]["functions"][0]["name"] == "sub_1100"
    assert sorted(findings) == ["CHECK_STUBBED_FUNCTIONS", "CHECK_STUBBED_TLS_VERIFY"]
    assert findings["CHECK_STUBBED_TLS_VERIFY"]["severity"] == "high"
    assert "0x1100" in findings["CHECK_STUBBED_TLS_VERIFY"]["title"]
    assert "returns the constant 0" in findings["CHECK_STUBBED_TLS_VERIFY"]["title"]
    assert findings["CHECK_STUBBED_FUNCTIONS"]["severity"] == "medium"
    assert "1 function: sub_1100 at 0x1100" in findings["CHECK_STUBBED_FUNCTIONS"]["title"]


def test_erased_check_fires_only_the_general_rule(tmp_path):
    _, findings = _findings(tmp_path, tls_image("arm64", RETURN_ZERO["arm64"], erase=True))
    assert sorted(findings) == ["CHECK_STUBBED_FUNCTIONS"]


@ALL
def test_damaged_files_never_raise(arch):
    image = tls_image(arch, RETURN_ZERO[arch])
    generator = random.Random(1)
    samples = [image[:size] for size in range(0x40, IMAGE_SIZE, 0x1F3)]
    for _ in range(120):
        damaged = bytearray(image)
        for _ in range(generator.randint(1, 12)):
            low, high = generator.choice([(16, 0x130), (HDR, FRAME + 0x100), (DATA, IMAGE_SIZE)])
            damaged[generator.randrange(low, high)] = generator.choice((0, 1, 0x7F, 0x80, 0xFF))
        samples.append(bytes(damaged))
    lief.logging.disable()
    try:
        assessed = 0
        for sample in samples:
            parsed = lief.ELF.parse(sample)
            if parsed is None or isinstance(parsed, lief.lief_errors):
                continue
            metadata = {}
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # lief on unknown enum values
                attach_stub_facts(metadata, parsed)
            block = metadata["stubbed_functions"]
            assert block["assessed"] in (True, "partial") or block["reason"]
            assessed += 1
        assert assessed > 60
    finally:
        lief.logging.enable()
