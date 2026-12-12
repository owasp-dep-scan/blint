"""The call-frame information reader and its program interpreter.

The program tests assemble FDE bytes the way a compiler writes them
and assert the rows the interpreter runs: the CFA rules, the saved
slots, the address each batch of rules holds from, the three
advance_loc widths, restores, the remember_state/restore_state pair,
the rules that leave a register without a CFA slot, and where a run
that cannot go on stops. The expected rows of the hand-built programs
are the ones llvm-dwarfdump prints for the same bytes assembled into
an object. The parser tests assemble CIE and FDE records: the CIE
pointer of each section, the pointer encodings and widths, the CIE
versions, malformed tails and the size caps. The ARM tests run EHABI
compact programs through the opcode table and the .ARM.extab
personality forms. The fixture tests assert rows read by hand from
llvm-dwarfdump output (--eh-frame for .eh_frame, --debug-frame for the
arm32 build's .debug_frame) for one named function per build and call
convention, and a fixed-seed fuzz run feeds mutated sections through
every entry point.

Only the engine test that passes one CFI per binary decodes
instructions, and it alone needs the disassembler.
"""

import struct
from pathlib import Path

import lief
import pytest

from blint.lib.memsafe.cfa import (
    CallFrameInfo,
    CfaRule,
    CfiError,
    ExidxFacts,
    Fde,
    _parse_cfi_section,
    _run_exidx_ops,
    read_arm_exidx,
    read_call_frame_info,
    run_fde,
    run_fde_bounded,
)

TESTS = Path(__file__).resolve().parent
FIXTURE_DIR = TESTS / "data" / "memory-safety"

# The DWARF register numbers the four models' CFI uses: the single
# flavour every producer of these fixtures writes.
RBX, RBP, RSP, R14, RIP = 3, 6, 7, 14, 16
EBX, EBP, ESP, EIP = 3, 5, 4, 8
W29, W30, WSP = 29, 30, 31
R11, SP32, LR = 11, 13, 14


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def make_fde(
    instructions: bytes = b"",
    initial: bytes = b"",
    start: int = 0x1000,
    end: int = 0x1100,
    code_alignment: int = 1,
    data_alignment: int = -8,
    ra_column: int = RIP,
    machine: str = "X86_64",
) -> Fde:
    return Fde(
        start=start,
        end=end,
        source="eh_frame",
        cie_version=1,
        code_alignment=code_alignment,
        data_alignment=data_alignment,
        ra_column=ra_column,
        address_size=8,
        initial_instructions=initial,
        instructions=instructions,
        machine=machine,
    )


def test_def_cfa_and_the_return_address_slot():
    # def_cfa rsp +8, then offset rip: the entry shape of every x86-64
    # function. The batch holds at the FDE's first address and replaces
    # the empty initial state there, so one row stands at that address,
    # as llvm-dwarfdump --eh-frame shows it: "0x1000: CFA=RSP+8:
    # RIP=[CFA-8]".
    program = bytes([0x0C, RSP, 8]) + bytes([0x80 | RIP]) + uleb(1)
    rows = run_fde(make_fde(instructions=program))
    assert len(rows) == 1
    applied = rows[-1]
    assert applied.address == 0x1000
    assert applied.cfa == CfaRule(register=RSP, offset=8)
    assert applied.saved == {RIP: -8}
    assert applied.ra == -8


def test_def_cfa_offset_and_register_after_advances():
    initial = bytes([0x0C, RSP, 8]) + bytes([0x80 | RIP]) + uleb(1)
    program = (
        bytes([0x44])  # advance_loc 4
        + bytes([0x0E]) + uleb(16)  # def_cfa_offset 16
        + bytes([0x43])  # advance_loc 3
        + bytes([0x0D, RBP])  # def_cfa_register rbp
    )
    rows = run_fde(make_fde(instructions=program, initial=initial))
    assert [(row.address, row.cfa) for row in rows] == [
        (0x1000, CfaRule(register=RSP, offset=8)),
        (0x1004, CfaRule(register=RSP, offset=16)),
        (0x1007, CfaRule(register=RBP, offset=16)),
    ]
    # A slot's offset is CFA-relative and survives a change of the CFA
    # rule's register, and so does the return address slot.
    assert all(row.saved == {RIP: -8} and row.ra == -8 for row in rows)


def test_advance_loc_widths():
    initial = bytes([0x0C, RSP, 8])
    program = (
        bytes([0x02, 5])  # advance_loc1 5
        + bytes([0x0C, RBP, 16])  # def_cfa rbp +16
        + bytes([0x03, 0x20, 0x00])  # advance_loc2 32
        + bytes([0x0E]) + uleb(24)  # def_cfa_offset 24
        + bytes([0x04, 0x40, 0x00, 0x00, 0x00])  # advance_loc4 64
        + bytes([0x0D, RSP])  # def_cfa_register rsp
    )
    rows = run_fde(make_fde(instructions=program, initial=initial))
    assert [(row.address, row.cfa) for row in rows] == [
        (0x1000, CfaRule(register=RSP, offset=8)),
        (0x1005, CfaRule(register=RBP, offset=16)),
        (0x1025, CfaRule(register=RBP, offset=24)),
        (0x1065, CfaRule(register=RSP, offset=24)),
    ]


def test_offset_restore_and_restore_extended():
    initial = bytes([0x0C, RSP, 8])
    program = (
        bytes([0x80 | RBX]) + uleb(2)  # offset rbx: CFA - 16
        + bytes([0x41])  # advance_loc 1
        + bytes([0xC0 | RBX])  # restore rbx
        + bytes([0x41])  # advance_loc 1
        + bytes([0x80 | R14]) + uleb(3)  # offset r14: CFA - 24
        + bytes([0x41])  # advance_loc 1
        + bytes([0x06, R14])  # restore_extended r14
    )
    rows = run_fde(make_fde(instructions=program, initial=initial))
    # The first batch holds at the FDE's first address and replaces the
    # initial state there. llvm-dwarfdump --eh-frame on these bytes:
    # 0x1000 RBX=[CFA-16], 0x1001 none, 0x1002 R14=[CFA-24], 0x1003 none.
    assert [(row.address, row.saved) for row in rows] == [
        (0x1000, {RBX: -16}),
        (0x1001, {}),
        (0x1002, {R14: -24}),
        (0x1003, {}),
    ]
    # No rule ever touched the return address column, so it stays in
    # its register on every row.
    assert all(row.ra is None for row in rows)


def test_remember_and_restore_state():
    initial = bytes([0x0C, RSP, 8]) + bytes([0x80 | RIP]) + uleb(1)
    program = (
        bytes([0x80 | RBX]) + uleb(2)  # offset rbx: CFA - 16
        + bytes([0x41])  # advance_loc 1
        + bytes([0x0A])  # remember_state
        + bytes([0x80 | RBX]) + uleb(4)  # offset rbx: CFA - 32
        + bytes([0x41])  # advance_loc 1
        + bytes([0x0B])  # restore_state
    )
    rows = run_fde(make_fde(instructions=program, initial=initial))
    # llvm-dwarfdump --eh-frame on these bytes: 0x1000 RBX=[CFA-16],
    # 0x1001 RBX=[CFA-32], 0x1002 RBX=[CFA-16], RIP=[CFA-8] on each.
    assert [(row.address, row.saved) for row in rows] == [
        (0x1000, {RBX: -16, RIP: -8}),
        (0x1001, {RBX: -32, RIP: -8}),
        # restore_state brings the snapshot back at the address the
        # restore stands on, the return address slot included.
        (0x1002, {RBX: -16, RIP: -8}),
    ]
    assert all(row.ra == -8 for row in rows)


def test_unmodelled_opcode_ends_the_run():
    initial = bytes([0x0C, RSP, 8])
    program = bytes([0x0E]) + uleb(16) + bytes([0x41]) + bytes([0x0E]) + uleb(24) + bytes([0x2F, 1, 1])
    # def_cfa_offset 16 holds from the start, the advance moves to
    # 0x1001, and DW_CFA_GNU_negative_offset_extended is not modelled:
    # the rows before the batch it sits in stand, the def_cfa_offset 24
    # of that batch is not reported, and nothing is reported from
    # 0x1001 on.
    fde = make_fde(instructions=program, initial=initial)
    rows, end = run_fde_bounded(fde)
    assert [(row.address, row.cfa) for row in rows] == [
        (0x1000, CfaRule(register=RSP, offset=16)),
    ]
    assert end == 0x1001
    cfi = CallFrameInfo([fde], [])
    assert cfi.row_at(fde, 0x1000).cfa == CfaRule(register=RSP, offset=16)
    assert cfi.row_at(fde, 0x1001) is None
    assert cfi.rows_end(fde) == 0x1001


def test_row_at_takes_the_last_row_at_or_before():
    initial = bytes([0x0C, RSP, 8])
    program = bytes([0x80 | RBX]) + uleb(2) + bytes([0x41]) + bytes([0x80 | RBX]) + uleb(4)
    fde = make_fde(instructions=program, initial=initial)
    cfi = CallFrameInfo([fde], [])
    # The first batch holds at the FDE's first address, and the second
    # from 0x1001 on.
    assert cfi.row_at(fde, 0x1000).saved == {RBX: -16}
    assert cfi.row_at(fde, 0x1001).saved == {RBX: -32}
    assert cfi.row_at(fde, 0x10FF).saved == {RBX: -32}
    assert cfi.row_at(fde, 0x10FF).cfa == CfaRule(register=RSP, offset=8)


def section_record(body: bytes) -> bytes:
    """One CFI record: its length and body."""
    return struct.pack("<I", len(body)) + body


def test_section_parser_resolves_the_cie_pointer_by_section():
    # An .eh_frame FDE names its CIE by the distance back from the
    # pointer field, and only that way: the CIE's section offset stored
    # in the field is another CIE's distance or none. An FDE whose
    # pointer names no CIE is skipped whole.
    def cie(initial: bytes) -> bytes:
        body = (
            bytes([1])  # version 1
            + b"zR\x00"  # augmentation
            + uleb(1)  # code alignment
            + sleb(-8)  # data alignment
            + uleb(RIP)  # return address column
            + uleb(1)  # augmentation data length
            + bytes([0x1B])  # DW_EH_PE_pcrel | sdata4
            + initial
        )
        return section_record(struct.pack("<I", 0) + body)

    cie_a = cie(bytes([0x0C, RSP, 8]))
    cie_b = cie(bytes([0x0C, RBP, 16]))
    cie_b_start = len(cie_a)
    ops = bytes([0x41]) + bytes([0x0E]) + uleb(24)

    # Record layout: CIE A, CIE B, FDE 1, FDE 2, FDE 3. Each record's
    # four-byte length field precedes its body, so the pointer field of
    # an FDE body sits four bytes past the record's own start.
    header = 4
    fde1_pos = len(cie_a) + len(cie_b)
    fde1_pointer = fde1_pos + header
    fde1_pc = fde1_pointer + 4
    fde1 = section_record(
        struct.pack("<I", fde1_pointer - cie_b_start)  # distance back to CIE B
        + struct.pack("<i", 0x5000 - fde1_pc)
        + struct.pack("<I", 0x40)
        + uleb(0)
        + ops
    )
    fde2_pos = fde1_pos + len(fde1)
    fde2_pointer = fde2_pos + header
    fde2_pc = fde2_pointer + 4
    fde2 = section_record(
        struct.pack("<I", cie_b_start)  # the CIE's section offset: not an .eh_frame pointer
        + struct.pack("<i", 0x6000 - fde2_pc)
        + struct.pack("<I", 0x40)
        + uleb(0)
        + ops
    )
    fde3_pos = fde2_pos + len(fde2)
    fde3_pointer = fde3_pos + header
    fde3 = section_record(
        struct.pack("<I", 0x12345678)  # names no CIE
        + struct.pack("<i", 0x7000 - fde3_pointer - 4)
        + struct.pack("<I", 0x40)
        + uleb(0)
        + ops
    )
    data = cie_a + cie_b + fde1 + fde2 + fde3
    fdes = _parse_cfi_section(data, 0, "eh_frame", 8)
    assert len(fdes) == 1, fdes
    first = fdes[0]
    assert (first.start, first.end) == (0x5000, 0x5040)
    assert first.code_alignment == 1 and first.data_alignment == -8
    assert first.ra_column == RIP
    assert first.initial_instructions == bytes([0x0C, RBP, 16])
    assert first.instructions == ops


def test_section_parser_reads_the_augmentation_data_in_its_letters_order():
    # The C++ producers name a personality and an LSDA in a zPLR CIE,
    # and the augmentation data carries one field per letter in the
    # order the letters name them: the personality first, as an
    # encoding byte plus its address, here indirect and pc-relative,
    # then the LSDA encoding, then the FDE encoding. Reading the LSDA
    # first would consume the personality's encoding byte and lose
    # every FDE this CIE describes.
    body = (
        bytes([1])  # version 1
        + b"zPLR\x00"  # augmentation
        + uleb(1)  # code alignment
        + sleb(-8)  # data alignment
        + uleb(RIP)  # return address column
        + uleb(7)  # augmentation data length
        + bytes([0x9B])  # personality: indirect | pcrel | sdata4
        + struct.pack("<i", 0x246)  # the personality's own field
        + bytes([0x1B])  # LSDA: pcrel | sdata4
        + bytes([0x1B])  # FDE: pcrel | sdata4
        + bytes([0x0C, RSP, 8])  # the CIE's own initial instructions
    )
    cie = section_record(struct.pack("<I", 0) + body)
    fde_pos = len(cie)
    fde_pointer = fde_pos + 4
    fde_pc = fde_pointer + 4
    fde = section_record(
        struct.pack("<I", fde_pointer)  # distance back to the CIE at the section start
        + struct.pack("<i", 0x5000 - fde_pc)
        + struct.pack("<I", 0x40)
        + uleb(0)
        + bytes([0x41])
    )
    fdes = _parse_cfi_section(cie + fde, 0, "eh_frame", 8)
    assert len(fdes) == 1, fdes
    assert (fdes[0].start, fdes[0].end) == (0x5000, 0x5040)
    assert fdes[0].initial_instructions == bytes([0x0C, RSP, 8])
    rows = run_fde(fdes[0])
    assert rows[0].cfa.register == RSP and rows[0].cfa.offset == 8


def fixture_rows(relative: str, function: str, expected: dict) -> dict:
    return {"relative": relative, "function": function, "expected": expected}


FIXTURE_ROWS = [
    fixture_rows(
        "bin/zig/linux-x86_64-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so",
        "bad_read_result_as_length",
        {
            # llvm-dwarfdump --eh-frame: "0x1a50: CFA=RSP+8: RIP=[CFA-8]"
            0x1A50: (RSP, 8, {RIP: -8}, -8),
            # "0x1a51: CFA=RSP+16: RBP=[CFA-16], RIP=[CFA-8]"
            0x1A51: (RSP, 16, {RBP: -16, RIP: -8}, -8),
            # "0x1a54: CFA=RBP+16: RBP=[CFA-16], RIP=[CFA-8]"
            0x1A54: (RBP, 16, {RBP: -16, RIP: -8}, -8),
            # "0x1a8a: CFA=RSP+8: RBP=[CFA-16], RIP=[CFA-8]"
            0x1A8A: (RSP, 8, {RBP: -16, RIP: -8}, -8),
        },
    ),
    fixture_rows(
        "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin10_returns_and_lifetimes.so",
        "bad_read_result_as_length",
        {
            # llvm-dwarfdump --eh-frame at 0x1a20, 0x1a21, 0x1a24,
            # 0x1a2b and 0x1a55: the frame pointer plus rbx and r14,
            # with the slots' CFA-relative offsets unchanged after the
            # epilogue hands the CFA back to rsp.
            0x1A20: (RSP, 8, {RIP: -8}, -8),
            0x1A21: (RSP, 16, {RBP: -16, RIP: -8}, -8),
            0x1A24: (RBP, 16, {RBP: -16, RIP: -8}, -8),
            0x1A2B: (RBP, 16, {RBX: -32, RBP: -16, R14: -24, RIP: -8}, -8),
            0x1A55: (RSP, 8, {RBX: -32, RBP: -16, R14: -24, RIP: -8}, -8),
        },
    ),
    fixture_rows(
        "bin/zig/linux-aarch64-gnu/plain-O0/binary__bin01_libc_call_sizes.so",
        "good_strncat_remaining",
        {
            # llvm-dwarfdump --eh-frame for pc=0001132c: the entry
            # state, the +80 frame, the frame-pointer rule with x30
            # and x29 below the CFA, the same slots under the sp rule,
            # and the epilogue that restores both.
            0x1132C: (WSP, 0, {}, None),
            0x11330: (WSP, 80, {}, None),
            0x11338: (W29, 16, {W30: -8, W29: -16}, -8),
            0x1138C: (WSP, 80, {W30: -8, W29: -16}, -8),
            0x11394: (WSP, 0, {}, None),
        },
    ),
    fixture_rows(
        "bin/zig/linux-i386-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so",
        "bad_read_result_as_length",
        {
            # llvm-dwarfdump --eh-frame at 0x1830, 0x1831, 0x1833,
            # 0x1837 and 0x188a: push ebp then mov ebp, esp, with ebx
            # saved below the frame pointer.
            0x1830: (ESP, 4, {EIP: -4}, -4),
            0x1831: (ESP, 8, {EBP: -8, EIP: -4}, -4),
            0x1833: (EBP, 8, {EBP: -8, EIP: -4}, -4),
            0x1837: (EBP, 8, {EBX: -12, EBP: -8, EIP: -4}, -4),
            0x188A: (ESP, 4, {EBX: -12, EBP: -8, EIP: -4}, -4),
        },
    ),
    fixture_rows(
        "bin/zig/linux-armhf-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so",
        "bad_read_result_as_length",
        {
            # llvm-dwarfdump --debug-frame at 0x10688, 0x1068c and
            # 0x10690: push {r11, lr} then mov r11, sp, and no
            # .eh_frame for this build at all.
            0x10688: (SP32, 0, {}, None),
            0x1068C: (SP32, 8, {LR: -4, R11: -8}, -4),
            0x10690: (R11, 8, {LR: -4, R11: -8}, -4),
        },
    ),
]


@pytest.mark.parametrize("case", FIXTURE_ROWS, ids=lambda c: f"{c['relative']}:{c['function']}")
def test_fixture_rows_match_dwarfdump(case):
    path = FIXTURE_DIR / case["relative"]
    parsed = lief.parse(str(path))
    assert parsed is not None, path
    symbol = next(s for s in parsed.symbols if s.name == case["function"] and s.size > 0)
    cfi = read_call_frame_info(parsed)
    fde = cfi.fde_covering(symbol.value)
    assert fde is not None, f"{case['function']}: no FDE covers {symbol.value:#x}"
    rows = {row.address: row for row in cfi.rows(fde)}
    for address, (reg, offset, saved, ra) in case["expected"].items():
        row = rows.get(address)
        assert row is not None, f"{case['function']}: no row at {address:#x}"
        assert row.cfa == CfaRule(register=reg, offset=offset), f"{case['function']} at {address:#x}"
        assert row.saved == saved, f"{case['function']} at {address:#x}"
        assert row.ra == ra, f"{case['function']} at {address:#x}"


def test_arm32_facts_come_from_debug_frame():
    # The arm32 build carries no .eh_frame; its facts are read from
    # .debug_frame, which the reader decompresses and parses by the
    # same rules.
    path = FIXTURE_DIR / "bin/zig/linux-armhf-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so"
    parsed = lief.parse(str(path))
    cfi = read_call_frame_info(parsed)
    assert cfi.fdes, "no .debug_frame FDEs parsed"
    assert all(fde.source == "debug_frame" for fde in cfi.fdes)


# -- hand-built sections ------------------------------------------------------


class EhFrame:
    """An .eh_frame section built record by record, at section address 0."""

    def __init__(self) -> None:
        self.data = b""

    def cie(
        self,
        initial: bytes = b"",
        *,
        encoding: int = 0x1B,
        daf: int = -8,
        version: int = 1,
        augmentation: bytes = b"zR",
        ra_raw: bytes | None = None,
    ) -> int:
        body = struct.pack("<I", 0) + bytes([version]) + augmentation + b"\x00" + uleb(1) + sleb(daf)
        body += ra_raw if ra_raw is not None else uleb(RIP)
        if augmentation.startswith(b"z"):
            aug_data = bytes([encoding]) if b"R" in augmentation else b""
            body += uleb(len(aug_data)) + aug_data
        body += initial
        offset = len(self.data)
        self.data += section_record(body)
        return offset

    def fde(
        self,
        cie_offset: int,
        ops: bytes,
        *,
        start: int = 0x1000,
        begin: bytes | None = None,
        size: bytes | None = None,
        augmented: bool = True,
    ) -> int:
        offset = len(self.data)
        pointer_field = offset + 4
        begin_field = offset + 8
        body = struct.pack("<I", pointer_field - cie_offset)
        body += begin if begin is not None else struct.pack("<i", start - begin_field)
        body += size if size is not None else struct.pack("<I", 0x100)
        if augmented:
            body += uleb(0)
        body += ops
        self.data += section_record(body)
        return offset


X86_INITIAL = bytes([0x0C, RSP, 8, 0x80 | RIP]) + uleb(1)


def test_def_cfa_sf_and_def_cfa_offset_sf_are_factored():
    # llvm-dwarfdump: 0x1001 CFA=RSP+16 and 0x1002 CFA=RSP+24 for
    # def_cfa_offset_sf -2 and def_cfa_sf rsp, -3 under a factor of -8.
    program = bytes([0x41, 0x13]) + sleb(-2) + bytes([0x41, 0x12, RSP]) + sleb(-3)
    rows = run_fde(make_fde(instructions=program, initial=X86_INITIAL))
    assert [(row.address, row.cfa) for row in rows] == [
        (0x1000, CfaRule(register=RSP, offset=8)),
        (0x1001, CfaRule(register=RSP, offset=16)),
        (0x1002, CfaRule(register=RSP, offset=24)),
    ]


def test_restore_returns_to_the_cie_rule():
    # The CIE saves rip at CFA-8; the FDE moves it, and both restore
    # forms bring CFA-8 back rather than dropping the register.
    program = bytes([0x41, 0x80 | RIP]) + uleb(2) + bytes([0x41, 0xC0 | RIP])
    program += bytes([0x41, 0x80 | RIP]) + uleb(3) + bytes([0x41, 0x06, RIP])
    rows = run_fde(make_fde(instructions=program, initial=X86_INITIAL))
    assert [(row.address, row.saved, row.ra) for row in rows] == [
        (0x1000, {RIP: -8}, -8),
        (0x1001, {RIP: -16}, -16),
        (0x1002, {RIP: -8}, -8),
        (0x1003, {RIP: -24}, -24),
        (0x1004, {RIP: -8}, -8),
    ]


def test_one_row_per_address():
    # Ops before the first advance replace the CIE's row at the FDE's
    # start, and a restore_state followed by more ops at one address
    # gives one row with all of them applied (llvm-dwarfdump: 0x1000
    # RSP+16 then 0x1001 RSP+24; 0x1003 CFA=RSP+32).
    first = bytes([0x0E, 16, 0x80 | RBP, 2, 0x41, 0x0E, 24])
    rows = run_fde(make_fde(instructions=first, initial=X86_INITIAL))
    assert [(row.address, row.cfa.offset) for row in rows] == [(0x1000, 16), (0x1001, 24)]
    restored = bytes([0x41, 0x0E, 16, 0x80 | RBP, 2, 0x41, 0x0A, 0x0E, 8, 0x41, 0x0B, 0x0E, 32])
    rows = run_fde(make_fde(instructions=restored, initial=X86_INITIAL))
    assert [(row.address, row.cfa.offset) for row in rows] == [
        (0x1000, 8),
        (0x1001, 16),
        (0x1002, 8),
        (0x1003, 32),
    ]
    assert rows[-1].saved == {RBP: -16, RIP: -8}


def test_remember_state_mid_batch_runs_on():
    # remember_state after another op in the same batch is an ordinary
    # op (llvm-dwarfdump: 0x1001 RSP+16, 0x1002 RSP+8, 0x1003 RSP+16).
    program = bytes([0x41, 0x0E, 16, 0x0A, 0x41, 0x0E, 8, 0x41, 0x0B])
    rows = run_fde(make_fde(instructions=program, initial=X86_INITIAL))
    assert [(row.address, row.cfa.offset) for row in rows] == [
        (0x1000, 8),
        (0x1001, 16),
        (0x1002, 8),
        (0x1003, 16),
    ]


def test_eh_frame_cie_pointer_has_no_section_offset_reading():
    # CIE A at 0 and CIE B at 0x18 are the real ones, and a decoy CIE C
    # sits at the offset that equals the FDE's pointer value. The FDE
    # names B by distance; llvm-dwarfdump reads cie=00000018.
    # The FDE pointer field at F + 4 holds F + 4 - cie_b, which equals
    # cie_c when CIE A is four bytes longer than CIE C and the FDE
    # follows C directly; four DW_CFA_nop bytes make up the difference.
    section = EhFrame()
    section.cie(bytes([0x0C, RSP, 8, 0, 0, 0, 0]), daf=-8)
    cie_b = section.cie(X86_INITIAL, daf=-4)
    cie_c = section.cie(bytes([0x0C, RSP, 8]), daf=-16)
    fde = section.fde(cie_b, bytes([0x41, 0x0E, 16, 0x86, 2]))
    assert fde + 4 - cie_b == cie_c
    fdes = _parse_cfi_section(section.data, 0, "eh_frame", 8)
    assert len(fdes) == 1
    assert fdes[0].data_alignment == -4
    assert run_fde(fdes[0])[-1].saved == {RIP: -4, RBP: -8}


def test_debug_frame_cie_pointer_is_a_section_offset():
    # .debug_frame stores the CIE's section offset, all ones marks a
    # CIE, and a CIE of version 3 stores no address size: the ELF class
    # gives it, here 8 bytes for both pc_begin and pc_range.
    cie_body = struct.pack("<I", 0xFFFFFFFF) + bytes([3]) + b"\x00" + uleb(1) + sleb(-8) + uleb(RIP) + X86_INITIAL
    data = section_record(cie_body)
    data += section_record(struct.pack("<I", 0) + struct.pack("<QQ", 0x401000, 0x40) + bytes([0x41, 0x0E, 16]))
    fdes = _parse_cfi_section(data, 0, "debug_frame", 8)
    assert [(fde.start, fde.end) for fde in fdes] == [(0x401000, 0x401040)]
    # A 32-bit class reads four-byte addresses from the same layout.
    data32 = section_record(cie_body) + section_record(struct.pack("<I", 0) + struct.pack("<II", 0x1000, 0x40))
    assert [(fde.start, fde.end) for fde in _parse_cfi_section(data32, 0, "debug_frame", 4)] == [(0x1000, 0x1040)]
    # Without the ELF class the width is unknown and nothing is read.
    assert _parse_cfi_section(data, 0, "debug_frame") == []


@pytest.mark.parametrize(
    "encoding,begin,size,expected",
    [
        # pcrel | sdata8: the range is eight bytes, without pcrel.
        (0x1C, lambda field: struct.pack("<q", 0x1000 - field), struct.pack("<Q", 0x20), (0x1000, 0x1020)),
        # udata2: the range is two bytes.
        (0x02, lambda field: struct.pack("<H", 0x1000), struct.pack("<H", 0x20), (0x1000, 0x1020)),
        # absptr on a 64-bit class: eight bytes each.
        (0x00, lambda field: struct.pack("<Q", 0x401000), struct.pack("<Q", 0x20), (0x401000, 0x401020)),
        # aligned: the cursor pads to the address width first.
        (
            0x50,
            lambda field: b"\x00" * (-field % 8) + struct.pack("<Q", 0x401000),
            struct.pack("<Q", 0x20),
            (0x401000, 0x401020),
        ),
    ],
)
def test_fde_pointer_and_range_widths(encoding, begin, size, expected):
    section = EhFrame()
    cie = section.cie(X86_INITIAL, encoding=encoding)
    field = len(section.data) + 8
    section.fde(cie, bytes([0x41, 0x0E, 16]), begin=begin(field), size=size)
    fdes = _parse_cfi_section(section.data, 0, "eh_frame", 8)
    assert [(fde.start, fde.end) for fde in fdes] == [expected]


@pytest.mark.parametrize("encoding", [0x2B, 0x3B, 0x43, 0x9B, 0x53])
def test_base_relative_and_indirect_fde_pointers_give_no_facts(encoding):
    # textrel, datarel and funcrel count from bases this reader does not
    # have, indirect names a word in memory, and aligned with a value
    # format is not an encoding: none is read as an absolute address.
    section = EhFrame()
    cie = section.cie(X86_INITIAL, encoding=encoding)
    section.fde(cie, bytes([0x41, 0x0E, 16]), begin=struct.pack("<i", 0x40), size=struct.pack("<I", 0x20))
    assert _parse_cfi_section(section.data, 0, "eh_frame", 8) == []


def test_cie_without_r_writes_absolute_fde_pointers():
    section = EhFrame()
    cie = section.cie(X86_INITIAL, augmentation=b"z")
    section.fde(cie, bytes([0x41]), begin=struct.pack("<Q", 0x401000), size=struct.pack("<Q", 0x10))
    fdes = _parse_cfi_section(section.data, 0, "eh_frame", 8)
    assert [(fde.start, fde.end) for fde in fdes] == [(0x401000, 0x401010)]


@pytest.mark.parametrize(
    "program",
    [
        bytes([0x41, 0x0E, 16, 0x02]),  # advance_loc1 without its operand
        bytes([0x41, 0x0E, 16, 0x03, 0x01]),  # advance_loc2 with one byte
        bytes([0x41, 0x0E, 16, 0x04, 0x01, 0x00, 0x00]),  # advance_loc4 with three
        bytes([0x41, 0x0E, 16, 0x05, 0x83]),  # offset_extended with a cut uleb
        bytes([0x41, 0x0E, 16, 0x10, RBX, 0x05, 0x01]),  # expression block past the end
    ],
)
def test_truncated_operands_stop_the_run(program):
    rows, end = run_fde_bounded(make_fde(instructions=program, initial=X86_INITIAL))
    assert [(row.address, row.cfa.offset) for row in rows] == [(0x1000, 8)]
    assert end == 0x1001


@pytest.mark.parametrize(
    "tail",
    [
        b"\xff\xff\xff\xff",  # a 64-bit length escape with no length
        b"\xff\xff\xff\xff\x01",
        b"\xf0\xff\xff\xff",  # a reserved length
        b"\x10\x00",  # half a length
        b"\x40\x00\x00\x00\x00",  # a record that runs past the section
    ],
)
def test_malformed_section_tail_keeps_the_parsed_fdes(tail):
    section = EhFrame()
    cie = section.cie(X86_INITIAL)
    section.fde(cie, bytes([0x41, 0x0E, 16]))
    for source in ("eh_frame", "debug_frame"):
        _parse_cfi_section(tail, 0, source, 8)
    fdes = _parse_cfi_section(section.data + tail, 0, "eh_frame", 8)
    assert [(fde.start, fde.end) for fde in fdes] == [(0x1000, 0x1100)]


def test_size_caps_stop_the_run():
    from blint.lib.memsafe import cfa

    # Rows: one advance per row past the cap keeps the rows before it.
    rows, end = run_fde_bounded(
        make_fde(instructions=bytes([0x0E, 16, 0x41]) * (cfa.MAX_ROWS + 10), end=0x100000, initial=X86_INITIAL)
    )
    assert len(rows) == cfa.MAX_ROWS
    assert end == 0x1000 + cfa.MAX_ROWS
    # Registers: the program stops at the first register past the cap.
    program = b"".join(bytes([0x05]) + uleb(reg) + uleb(1) for reg in range(cfa.MAX_REGISTERS + 1)) + b"\x41"
    assert run_fde_bounded(make_fde(instructions=bytes([0x41]) + program, initial=X86_INITIAL)) == (
        run_fde(make_fde(instructions=b"", initial=X86_INITIAL))[:1],
        0x1001,
    )
    # remember_state depth.
    deep = bytes([0x41]) + bytes([0x0A]) * (cfa.MAX_REMEMBER_DEPTH + 1)
    rows, end = run_fde_bounded(make_fde(instructions=deep, initial=X86_INITIAL))
    assert [row.address for row in rows] == [0x1000] and end == 0x1001


def test_cie_version_1_return_address_column_is_a_byte():
    section = EhFrame()
    cie = section.cie(bytes([0x0C, RSP, 8]), ra_raw=bytes([0x90]))
    section.fde(cie, bytes([0x41, 0x0E, 16]))
    fdes = _parse_cfi_section(section.data, 0, "eh_frame", 8)
    assert [fde.ra_column for fde in fdes] == [0x90]
    assert [row.cfa.offset for row in run_fde(fdes[0])] == [8, 16]


def test_eh_frame_64bit_length_records():
    # A 64-bit length escape, then a four-byte CIE id and pointer: the
    # pointer counts from its own field, twelve bytes into the record.
    cie_body = struct.pack("<I", 0) + b"\x01zR\x00" + uleb(1) + sleb(-8) + uleb(RIP) + uleb(1) + b"\x1b" + X86_INITIAL
    data = struct.pack("<IQ", 0xFFFFFFFF, len(cie_body)) + cie_body
    pointer_field = len(data) + 12
    fde_body = struct.pack("<I", pointer_field) + struct.pack("<i", 0x1000 - (pointer_field + 4))
    fde_body += struct.pack("<I", 0x10) + uleb(0) + bytes([0x41, 0x0E, 16])
    data += struct.pack("<IQ", 0xFFFFFFFF, len(fde_body)) + fde_body
    fdes = _parse_cfi_section(data, 0, "eh_frame", 8)
    assert [(fde.start, fde.end) for fde in fdes] == [(0x1000, 0x1010)]
    assert [row.cfa.offset for row in run_fde(fdes[0])] == [8, 16]


def test_big_endian_section():
    section = EhFrame()
    cie = section.cie(X86_INITIAL)
    section.fde(cie, bytes([0x41, 0x0E, 16]))
    # Swap every four-byte field the builder wrote: the lengths, the
    # CIE id and pointer, pc_begin and pc_range.
    little = section.data
    big = bytearray(little)
    pos = 0
    while pos < len(little):
        length = struct.unpack_from("<I", little, pos)[0]
        struct.pack_into(">I", big, pos, length)
        struct.pack_into(">I", big, pos + 4, struct.unpack_from("<I", little, pos + 4)[0])
        if struct.unpack_from("<I", little, pos + 4)[0]:
            struct.pack_into(">i", big, pos + 8, struct.unpack_from("<i", little, pos + 8)[0])
            struct.pack_into(">I", big, pos + 12, struct.unpack_from("<I", little, pos + 12)[0])
        pos += 4 + length
    fdes = _parse_cfi_section(bytes(big), 0, "eh_frame", 8, byteorder="big")
    assert [(fde.start, fde.end) for fde in fdes] == [(0x1000, 0x1100)]


def test_advance_in_the_cie_initial_instructions_gives_no_rows():
    rows, end = run_fde_bounded(make_fde(instructions=bytes([0x41]), initial=bytes([0x0C, RSP, 8, 0x41])))
    assert rows == [] and end == 0x1000


def test_def_cfa_expression_is_reported_as_an_expression():
    program = bytes([0x41, 0x0F, 2, 0x77, 0x08, 0x41, 0x0C, RSP, 8])
    rows = run_fde(make_fde(instructions=program, initial=X86_INITIAL))
    assert [row.cfa for row in rows] == [
        CfaRule(register=RSP, offset=8),
        CfaRule(expression=True),
        CfaRule(register=RSP, offset=8),
    ]


def test_rules_that_are_not_cfa_slots_make_the_slot_unknown():
    # register, expression, val_expression and val_offset leave the
    # register without a CFA slot and the run goes on.
    program = bytes([0x80 | RBX, 2, 0x80 | RBP, 3, 0x80 | R14, 4, 0x41])
    program += bytes([0x09, RBX, 0])  # register rbx in rax
    program += bytes([0x10, RBP, 1, 0x30])  # expression rbp
    program += bytes([0x16, R14, 1, 0x30])  # val_expression r14
    program += bytes([0x14, RIP, 1])  # val_offset rip
    program += bytes([0x2E, 16, 0x41, 0x0E, 16])  # GNU_args_size, then on
    rows = run_fde(make_fde(instructions=program, initial=X86_INITIAL))
    assert [(row.address, row.saved, row.unknown, row.ra) for row in rows] == [
        (0x1000, {RIP: -8, RBX: -16, RBP: -24, R14: -32}, frozenset(), -8),
        (0x1001, {}, frozenset({RBX, RBP, R14, RIP}), None),
        (0x1002, {}, frozenset({RBX, RBP, R14, RIP}), None),
    ]
    assert rows[-1].cfa == CfaRule(register=RSP, offset=16)


def test_negate_ra_state_only_on_aarch64():
    program = bytes([0x41, 0x2D, 0x0E, 16, 0x41])
    initial = bytes([0x0C, WSP, 0])
    aarch64 = run_fde(make_fde(instructions=program, initial=initial, machine="AARCH64"))
    assert [(row.address, row.cfa.offset) for row in aarch64] == [(0x1000, 0), (0x1001, 16), (0x1002, 16)]
    # On SPARC the same byte is GNU_window_save, which is not modelled.
    sparc = run_fde_bounded(make_fde(instructions=program, initial=initial, machine="SPARCV9"))
    assert [(row.address, row.cfa.offset) for row in sparc[0]] == [(0x1000, 0)] and sparc[1] == 0x1001


def test_fde_selection_prefers_the_exact_and_innermost_fde():
    def fde(start, end):
        return make_fde(instructions=bytes([0x41]), start=start, end=end, initial=X86_INITIAL)

    outer = fde(0x1000, 0x1100)
    inner = fde(0x1000, 0x1040)
    nested = fde(0x1080, 0x1090)
    later = fde(0x2000, 0x2010)
    cfi = CallFrameInfo([nested, later, outer, inner], [])
    found = cfi.fdes_of_function([(0x1000, 0x1100), (0x1000, 0x1100)])
    assert found[0] is outer and len(found) == len({id(f) for f in found}) == 3
    assert cfi.fde_covering(0x1084) is nested
    assert cfi.fde_covering(0x1050) is outer
    assert cfi.fde_covering(0x1000) is inner
    assert cfi.fde_covering(0x1100) is None
    assert cfi.fde_covering(0x2008) is later
    assert cfi.fde_covering(0x3000) is None


# -- ARM EHABI compact programs ------------------------------------------------


@pytest.mark.parametrize(
    "ops,saved,from_register,frame_bytes",
    [
        # vsp = rN for r7..r10 and r12, then pop {r4, lr}.
        ([0x97, 0xA8], {}, {4: (7, 0), 14: (7, 4)}, None),
        ([0x98, 0xA8], {}, {4: (8, 0), 14: (8, 4)}, None),
        ([0x9A, 0xA8], {}, {4: (10, 0), 14: (10, 4)}, None),
        ([0x9C, 0xA8], {}, {4: (12, 0), 14: (12, 4)}, None),
        # pop r4-r10 and r4-r11, entry-relative.
        ([0xA6], {r: -4 * (11 - r) for r in range(4, 11)}, {}, 28),
        ([0xA7], {r: -4 * (12 - r) for r in range(4, 12)}, {}, 32),
        # VPUSH d0-d15 (128 bytes), then pop {r4, lr}.
        ([0xC9, 0x0F, 0xA8], {4: -8, 14: -4}, {}, 136),
        # VPUSH d8-d9, then pop {r4, lr}.
        ([0xD1, 0xA8], {4: -8, 14: -4}, {}, 24),
        # pop {pc} via mask bit 11 moves the vsp.
        ([0x88, 0x00, 0xA8], {15: -12, 4: -8, 14: -4}, {}, 12),
        ([0x80, 0x20, 0xA8], {9: -12, 4: -8, 14: -4}, {}, 12),
        # vsp += 16 then pop {r4, lr}: the frame is 24 bytes.
        ([0x03, 0xA8], {4: -8, 14: -4}, {}, 24),
        # vsp = r11, vsp -= 8, pop {r4, r10, fp, lr} (llvm-readelf --unwind).
        ([0x9B, 0x41, 0x84, 0xC1], {}, {4: (11, -8), 10: (11, -4), 11: (11, 0), 14: (11, 4)}, None),
        # 0xB1 pops r0-r3 under a mask, 0xB2 adds 0x204 + (uleb << 2).
        ([0xB1, 0x05, 0xB2, 0x01], {0: -528, 2: -524}, {}, 528),
    ],
)
def test_exidx_opcode_table(ops, saved, from_register, frame_bytes):
    facts = _run_exidx_ops(bytes(ops), 0)
    assert facts == ExidxFacts(start=0, saved=saved, saved_from_register=from_register, frame_bytes=frame_bytes)


@pytest.mark.parametrize(
    "ops",
    [[0x9D], [0x9F], [0xB1, 0x10], [0xB1, 0x00], [0x80, 0x00], [0x82, 0x00], [0xB4], [0xC0], [0xC9], [0x02, 0x98, 0x00]],
)
def test_exidx_refuses_reserved_and_unplaceable_programs(ops):
    # Reserved vsp = r13/r15, spare 0xb1 masks, refuse-to-unwind, a pop
    # of sp, spare 0xb4, WMMX, a truncated operand.
    if ops == [0x02, 0x98, 0x00]:
        ops = [0xA8, 0x98]  # a pop before vsp = rN is placed against neither
    with pytest.raises(CfiError):
        _run_exidx_ops(bytes(ops), 0)


def _exidx_object(exidx: bytes, extab: bytes):
    from types import SimpleNamespace

    sections = {
        ".ARM.exidx": SimpleNamespace(content=exidx, virtual_address=0x0, flags=0),
        ".ARM.extab": SimpleNamespace(content=extab, virtual_address=0x100, flags=0),
    }
    return SimpleNamespace(
        get_section=lambda name: sections.get(name),
        header=SimpleNamespace(identity_class="ELF32", identity_data="LSB", machine_type=SimpleNamespace(name="ARM")),
    )


@pytest.mark.parametrize("index", [1, 2])
def test_exidx_personality_1_and_2_read_their_extra_words(index):
    # Function at 0x40, extab entry at 0x100: 0x8N019B41 then 0x84C1B0B0,
    # vsp = r11; vsp -= 8; pop {r4, r10, fp, lr}; finish.
    exidx = struct.pack("<II", 0x40, (0x100 - 4) & 0x7FFFFFFF)
    extab = struct.pack("<II", 0x80019B41 | (index << 24), 0x84C1B0B0)
    facts = read_arm_exidx(_exidx_object(exidx, extab))
    assert facts == [
        ExidxFacts(start=0x40, saved_from_register={4: (11, -8), 10: (11, -4), 11: (11, 0), 14: (11, 4)})
    ]
    # A count that runs past the section gives no facts.
    assert read_arm_exidx(_exidx_object(exidx, struct.pack("<I", 0x80029B41 | (index << 24)))) == []


def test_exidx_inline_entries_take_only_personality_0():
    inline0 = struct.pack("<II", 0x40, 0x80A8B0B0)
    assert read_arm_exidx(_exidx_object(inline0, b"")) == [ExidxFacts(start=0x40, saved={4: -8, 14: -4}, frame_bytes=8)]
    inline1 = struct.pack("<II", 0x40, 0x81A8B0B0)
    assert read_arm_exidx(_exidx_object(inline1, b"")) == []


# -- robustness ----------------------------------------------------------------


def test_fuzzed_sections_never_raise():
    """Mutated real sections and random bytes through every entry point.

    A fixed seed and a few hundred inputs keep the run short and the
    same every time. Nothing may escape the public entry points, and
    each FDE's rows stay inside its range, in address order, and no
    more numerous than its program's bytes.
    """
    import random
    from types import SimpleNamespace

    from blint.lib.memsafe import cfa

    rng = random.Random(20261211)
    seeds: list[tuple[str, int, bytes]] = []
    for relative in (
        "bin/zig/linux-x86_64-gnu/plain-O2/binary__bin10_returns_and_lifetimes.so",
        "bin/zig/linux-aarch64-gnu/plain-O0/binary__bin01_libc_call_sizes.so",
        "bin/zig/linux-armhf-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so",
        "bin/zig/linux-i386-gnu/plain-O0/binary__bin10_returns_and_lifetimes.so",
    ):
        parsed = lief.parse(str(FIXTURE_DIR / relative))
        width = 8 if "ELF64" in str(parsed.header.identity_class) else 4
        for name, source in ((".eh_frame", "eh_frame"), (".debug_frame", "debug_frame")):
            data = cfa._section_bytes(parsed, name)
            if data:
                seeds.append((source, width, data[:4096]))
    assert seeds

    def mutate(data: bytes) -> bytes:
        out = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            where = rng.randrange(len(out)) if out else 0
            kind = rng.random()
            if kind < 0.4 and out:
                out[where] = rng.randrange(256)
            elif kind < 0.55 and out:
                out[where : where + 4] = struct.pack("<I", rng.choice([0, 1, 0xFFFFFFFF, rng.randrange(1 << 32)]))
            elif kind < 0.7:
                out[where:where] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
            elif kind < 0.8 and out:
                del out[where : where + rng.randint(1, 16)]
            elif kind < 0.9 and out:
                out[where] = rng.choice([0x0A, 0x0B, 0x02, 0x03, 0x04, 0x05, 0x0F, 0x10, 0x12, 0x13, 0x2D, 0x2E, 0xC0])
            else:
                del out[where:]
        return bytes(out)

    for _ in range(300):
        if rng.random() < 0.85:
            source, width, data = rng.choice(seeds)
            data = mutate(data)
        else:
            source, width = rng.choice(["eh_frame", "debug_frame"]), rng.choice([4, 8])
            data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 400)))
        machine = rng.choice(["X86_64", "AARCH64", "ARM", "SPARCV9"])
        fdes = _parse_cfi_section(data, rng.choice([0, 0x1000, 0xFFFFFFF0]), source, width, machine)
        info = CallFrameInfo(fdes[:20], [])
        for fde in info.fdes:
            rows = info.rows(fde)
            assert len(rows) <= len(fde.instructions) + 1
            addresses = [row.address for row in rows]
            assert addresses == sorted(set(addresses))
            if fde.end > fde.start:
                assert all(fde.start <= address < fde.end for address in addresses)
            info.row_at(fde, fde.start + rng.randrange(0x40))
            info.fde_covering(fde.start)
        info.fdes_of_function([(rng.randrange(0x10000), rng.randrange(0x10000))])

    for _ in range(300):
        exidx = bytes(rng.randrange(256) for _ in range(8 * rng.randint(0, 4)))
        extab = bytes(rng.randrange(256) for _ in range(rng.randint(0, 32)))
        read_arm_exidx(_exidx_object(exidx, extab))
        read_arm_exidx(SimpleNamespace(get_section=lambda name: None, header=None))


@pytest.mark.needs_disassembler
def test_analyze_function_takes_one_cfi_per_binary(monkeypatch):
    # The caller builds the binary's CFI once and hands it to every
    # function; the engine does not read the sections again.
    from blint.lib.memsafe import frames
    from blint.lib.memsafe.engine import analyze_function

    path = TESTS / "data" / "memory-safety-cold" / "bin" / "x86_64" / "cold.so"
    parsed = lief.parse(str(path))
    cfi = read_call_frame_info(parsed)
    symbol = next(s for s in parsed.symbols if s.name == "process" and s.size > 0)

    def unexpected(_parsed):
        raise AssertionError("the CFI was read again")

    monkeypatch.setattr(frames, "read_call_frame_info", unexpected)
    result = analyze_function(
        parsed, address=symbol.value, size=symbol.size, arch_target="x86_64-linux-gnu", name="process", cfi=cfi
    )
    assert result.frame is not None
    assert result.frame.cfa_source == "eh_frame"


def test_exidx_slots_resolve_through_the_prologue_frame_pointer():
    from blint.lib.memsafe.frames import _exidx_slots

    # vsp = r7; pop {r4, r7, lr} with the prologue's r7 at entry - 8.
    entry = ExidxFacts(start=0, saved_from_register={4: (7, -4), 7: (7, 0), 14: (7, 4)})
    slots = _exidx_slots(entry, ("r7", -8), 4)
    assert [(slot.offset, slot.family, slot.kind) for slot in slots] == [
        (-12, "r4", "callee-saved"),
        (-8, "r7", "callee-saved"),
        (-4, "lr", "return-address"),
    ]
    # A base register the prologue did not set up leaves the slots
    # unplaced, and a partial list is not returned.
    assert _exidx_slots(entry, ("r11", -8), 4) is None
    assert _exidx_slots(entry, None, 4) is None
    # Entry-relative slots stand as they are, pc's slot being the
    # return address.
    plain = ExidxFacts(start=0, saved={4: -8, 15: -4}, frame_bytes=8)
    assert [(slot.offset, slot.kind) for slot in _exidx_slots(plain, None, 4)] == [
        (-8, "callee-saved"),
        (-4, "return-address"),
    ]
