"""Hand-checked rows for the AArch64 operand model, run through both builders.

Each row is a reproducer from the reviews or a form a fix touches, with
its fields checked against the Arm Architecture Reference Manual (see
``test_memsafe_isa_expected``).
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import (
    InstructionKind,
    MemoryDirection,
    WritebackMode,
    decode_function_bytes,
)
from tests.test_memsafe_isa_arm import Mem, Row, a64

pytestmark = pytest.mark.needs_disassembler

_W = MemoryDirection.WRITE
_POST = WritebackMode.POST

ROWS: tuple[Row, ...] = (
    # A destination that is also the first source still reads it.
    a64("cinc_same_register", "0014809a", "cinc x0, x0, eq", reads=("x0", "flags"), writes=("x0",), condition="eq"),
    a64("smlal_by_element", "ad214c0f", "smlal v13.4s, v13.4h, v12.h[0]", reads=("v13", "v12"), writes=("v13",)),
    a64(
        "usdot_vector",
        "029c820e",
        "usdot v2.2s, v0.8b, v2.8b",
        reads=("v2", "v0"),
        writes=("v2",),
        zero_extended=("v2",),
    ),
    a64("sudot_by_element", "e6fa374f", "sudot v6.4s, v23.16b, v23.4b[3]", reads=("v6", "v23"), writes=("v6",)),
    a64(
        "caspl_pair",
        "acff3e48",
        "caspl x30, xzr, x12, x13, [x29]",
        reads=("x29", "x30", "xzr", "x12", "x13"),
        writes=("x30", "xzr"),
        mem=(Mem("x29", width=16, direction=MemoryDirection.READ_WRITE),),
    ),
    a64(
        "umaxv_scalar_result",
        "ac238904",
        "umaxv s12, p0, z29.s",
        reads=("p0", "z29"),
        writes=("v12",),
        zero_extended=("v12",),
    ),
    a64(
        "stlxp_zero_source",
        "ffe729c8",
        "stlxp w9, xzr, x25, [sp]",
        reads=("sp", "xzr", "x25"),
        writes=("x9",),
        zero_extended=("x9",),
        mem=(Mem("sp", width=16, direction=_W),),
    ),
    a64("msr_daifset_immediate", "df4203d5", "msr DAIFSet, #2"),
    a64("msr_spsel_immediate", "bf4100d5", "msr SPSel, #1"),
    a64("ret_register", "a0005fd6", "ret x5", reads=("x5",), kind=InstructionKind.RETURN),
    a64(
        "ldr_scaled_index_lsl_zero",
        "d678623c",
        "ldr b22, [x6, x2, lsl #0]",
        reads=("x6", "x2"),
        writes=("v22",),
        zero_extended=("v22",),
        mem=(Mem("x6", index="x2", width=1, shift_op="lsl"),),
    ),
    a64(
        "strb_post_index_negative",
        "7c271d38",
        "strb w28, [x27], #-46",
        reads=("x28", "x27"),
        writes=("x27",),
        mem=(Mem("x27", width=1, direction=_W, wb=_POST, wb_offset=-46),),
    ),
    a64(
        "stg_post_index",
        "41f43fd9",
        "stg x1, [x2], #-16",
        reads=("x2", "x1"),
        writes=("x2",),
        mem=(Mem("x2", width=16, direction=_W, wb=_POST, wb_offset=-16, tag_only=True),),
    ),
    a64(
        "str_pre_index_other_base",
        "594f1db8",
        "str w25, [x26, #-44]!",
        reads=("x25", "x26"),
        writes=("x26",),
        mem=(
            Mem(
                "x26",
                disp=-44,
                width=4,
                direction=_W,
                wb=WritebackMode.PRE,
                wb_offset=-44,
            ),
        ),
    ),
    a64(
        "stgp_pair_is_a_data_store",
        "61880069",
        "stgp x1, x2, [x3, #16]",
        reads=("x1", "x2", "x3"),
        mem=(Mem("x3", disp=16, width=16, direction=_W),),
    ),
    a64(
        "stzg_post_index",
        "411460d9",
        "stzg x1, [x2], #16",
        reads=("x1", "x2"),
        writes=("x2",),
        mem=(Mem("x2", width=16, direction=_W, wb=_POST, wb_offset=16),),
    ),
    a64(
        "ldr_q_post_index",
        "2004c13c",
        "ldr q0, [x1], #16",
        reads=("x1",),
        writes=("x1", "v0"),
        mem=(Mem("x1", width=16, wb=_POST, wb_offset=16),),
    ),
    # DC GVA changes allocation tags only; DC GZVA writes zero data and tags.
    a64(
        "dc_gva_tags_only",
        "61740bd5",
        "dc gva, x1",
        reads=("x1",),
        mem=(Mem("x1", width=None, direction=_W, tag_only=True),),
    ),
    a64(
        "dc_gzva_zero_data",
        "82740bd5",
        "dc gzva, x2",
        reads=("x2",),
        mem=(Mem("x2", width=None, direction=_W),),
    ),
    a64(
        "str_zero_index",
        "a85b3fb8",
        "str w8, [x29, wzr, uxtw #2]",
        reads=("x8", "x29", "xzr"),
        mem=(Mem("x29", index="xzr", scale=4, width=4, direction=_W, shift_op="uxtw"),),
    ),
    a64("ldsminal_zero_source", "d952ffb8", "ldsminal wzr, w25, [x22]", reads=("xzr", "x22"), writes=("x25",), zero_extended=("x25",), mem=(Mem("x22", width=4, direction=MemoryDirection.READ_WRITE),)),
)

SOURCE_DIFFERENCES: dict[tuple[str, str], tuple[dict, str]] = {}

# The structured builder refuses nothing on purpose for AArch64: the fork
# reports every form completely.
REFUSALS: dict[str, tuple[str, str]] = {}

_ADDRESS = 0x1000

# hex -> (printed text, registers read, registers written, immediates,
# condition, operand shift). A register is its printed spelling, with ``*``
# for an implicit one and ``z`` for a write that zeroes the rest of the
# register. Every value is the one the Arm Architecture Reference Manual
# gives for the form and both builders must agree on it.
_SPELLED: dict[str, tuple] = {
    "0014809a": ("cinc x0, x0, eq", ["nzcv*", "x0"], ["x0"], [], "eq", None),
    "ad214c0f": ("smlal v13.4s, v13.4h, v12.h[0]", ["v12.h[0]", "v13.4h", "v13.4s"], ["v13.4s"], [], None, None),
    "029c820e": ("usdot v2.2s, v0.8b, v2.8b", ["v0.8b", "v2.2s", "v2.8b"], ["v2.2sz"], [], None, None),
    "e6fa374f": ("sudot v6.4s, v23.16b, v23.4b[3]", ["v23.16b", "v23.4b[3]", "v6.4s"], ["v6.4s"], [], None, None),
    "acff3e48": ("caspl x30, xzr, x12, x13, [x29]", ["x12", "x13", "x29", "x30", "xzr"], ["x30", "xzr"], [], None, None),
    "ac238904": ("umaxv s12, p0, z29.s", ["p0", "z29.s"], ["s12z"], [], None, None),
    "ffe729c8": ("stlxp w9, xzr, x25, [sp]", ["sp", "x25", "xzr"], ["w9z"], [], None, None),
    "e17f1fc8": ("stxr wzr, x1, [sp]", ["sp", "x1"], ["wzr"], [], None, None),
    "df4203d5": ("msr DAIFSet, #2", [], [], [2], None, None),
    "bf4100d5": ("msr SPSel, #1", [], [], [1], None, None),
    "a0005fd6": ("ret x5", ["x5"], [], [], None, None),
    "8ddd75c1": ("sqrshrn z13.b, { z12.s - z15.s }, #11", ["z12.s", "z13.s", "z14.s", "z15.s"], ["z13.b"], [11], None, None),
    "a98dbd52": ("mov w9, #-328400896", [], ["w9z"], [-328400896], None, None),
    "be35062f": ("bic v30.2s, #205, lsl #8", ["v30.2s"], ["v30.2sz"], [205], None, ("lsl", 8)),
    "cd145c05": ("mov z13.h, p12/z, #-90", ["p12/z"], ["z13.h"], [-90], None, None),
    "56f1a625": ("sqsub z22.s, z22.s, #35328", ["z22.s"], ["z22.s"], [35328], None, None),
    "d952ffb8": ("ldsminal wzr, w25, [x22]", ["wzr", "x22"], ["w25z"], [], None, None),
    "ff6f14f2": ("tst xzr, #0xfffff0fffffff0ff", ["xzr"], ["nzcv*"], [0xFFFFF0FFFFFFF0FF], None, None),
    "598ae07e": ("cmge d25, d18, #0", ["d18"], ["d25z"], [0], None, None),
    "3f6224cb": ("sub sp, x17, x4", ["x17", "x4"], ["sp"], [], None, None),
    "ea4b334b": ("sub w10, wsp, w19, lsl #2", ["w19", "wsp"], ["w10z"], [], None, ("lsl", 2)),
    "ff3fe7aa": ("mvn xzr, x7, ror #15", ["x7"], ["xzr"], [], None, ("ror", 15)),
    "1be36b04": ("cnth x27, #24, mul #12", ["vg*"], ["x27"], [24, 12], None, None),
    "eee36b04": ("cnth x14, all, mul #12", ["vg*"], ["x14"], [31, 12], None, None),
    "dce0ec04": ("cntd x28, vl6, mul #13", ["vg*"], ["x28"], [6, 13], None, None),
    # The printer leaves out the pattern all and the multiplier 1; both are encoded.
    "e0e3e004": ("cntd x0", ["vg*"], ["x0"], [31, 1], None, None),
    "20e0e004": ("cntd x0, vl1", ["vg*"], ["x0"], [1, 1], None, None),
    "bf3b03d5": ("dmb ish", [], [], [11], None, None),
    "df3f03d5": ("isb", [], [], [15], None, None),
    "df11a578": (
        "ldclrah w5, wzr, [x14] // acquire semantics dropped since destination is zero",
        ["w5", "x14"],
        ["wzr"],
        [],
        None,
        None,
    ),
    "0ca325c1": (
        "add { z12.b, z13.b }, { z12.b, z13.b }, z5.b",
        ["z12.b", "z13.b", "z5.b"],
        ["z12.b", "z13.b"],
        [],
        None,
        None,
    ),
    "4f8cc105": ("mov z15.h, #-32765", [], ["z15.h"], [-32765], None, None),
    "0147c205": ("mov z1.d, #0xff01ffffffffffff", [], ["z1.d"], [0xFF01FFFFFFFFFFFF], None, None),
    "00423bd5": ("mrs x0, NZCV", ["nzcv"], ["x0"], [], None, None),
    "01421bd5": ("msr NZCV, x1", ["x1"], ["nzcv"], [], None, None),
    "475229d5": ("sysl x7, #1, c5, c2, #2", [], ["x7"], [1, 2], None, None),
    "000480f9": ("prfm pldl1keep, [x0, #8]", ["x0"], [], [0], None, None),
    "d8a98bf9": ("prfm ir, [x14, #5968]", ["x14"], [], [24], None, None),
    "e0030091": ("mov x0, sp", ["sp"], ["x0"], [], None, None),
    "d678623c": ("ldr b22, [x6, x2, lsl #0]", ["x2", "x6"], ["b22z"], [], None, None),
    "7c271d38": ("strb w28, [x27], #-46", ["w28", "x27"], ["x27"], [], None, None),
    "41f43fd9": ("stg x1, [x2], #-16", ["x1", "x2"], ["x2"], [], None, None),
    "594f1db8": ("str w25, [x26, #-44]!", ["w25", "x26"], ["x26"], [], None, None),
    "a85b3fb8": ("str w8, [x29, wzr, uxtw #2]", ["w8", "wzr", "x29"], [], [], None, None),
    "61880069": ("stgp x1, x2, [x3, #16]", ["x1", "x2", "x3"], [], [], None, None),
    "411460d9": ("stzg x1, [x2], #16", ["x1", "x2"], ["x2"], [], None, None),
    "2004c13c": ("ldr q0, [x1], #16", ["x1"], ["q0", "x1"], [], None, None),
    "61740bd5": ("dc gva, x1", ["x1"], [], [], None, None),
    "82740bd5": ("dc gzva, x2", ["x2"], [], [], None, None),
    "e3f4054f": ("fmov v3.4s, #-11.50000000", [], ["v3.4s"], [], None, None),
}


def _spelling(reg) -> str:
    return reg.name + ("*" if reg.implicit else "") + ("z" if reg.zero_extends else "")


def _decode(raw_hex: str, source: str):
    return decode_function_bytes(
        bytes.fromhex(raw_hex),
        address=_ADDRESS,
        arch_target="aarch64-linux-gnu",
        mode=None,
        source=source,
    )[0]


@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize("raw_hex", _SPELLED)
def test_printed_spelling_immediates_and_modifiers(raw_hex: str, source: str) -> None:
    text, reads, writes, immediates, condition, shift = _SPELLED[raw_hex]
    ins = _decode(raw_hex, source)
    assert ins.parsed is True, ins.not_parsed_detail
    assert " ".join(f"{ins.mnemonic} {ins.operand_text}".split()) == text
    reads = sorted(reads)
    assert sorted(_spelling(r) for r in ins.regs_read) == reads
    assert sorted(_spelling(r) for r in ins.regs_written) == writes
    assert [i.value for i in ins.immediates] == immediates
    assert ins.extras.condition == condition
    assert ins.extras.operand_shift == shift


@pytest.mark.parametrize("source", ("text", "structured"))
def test_adrp_wraps_below_zero_in_64_bits(source: str) -> None:
    ins = _decode("6c0fd390", source)
    assert ins.parsed is True
    # The page of 0x1000 plus the offset of -1507934208 lies below zero.
    expected = (_ADDRESS - 1507934208) % (1 << 64)
    assert ins.immediates[0].value == -1507934208
    assert ins.immediates[0].resolved_address == expected
    assert ins.pc_relative_target == expected


@pytest.mark.parametrize("raw_hex", ("004c8085",))
def test_vector_length_displacement_is_recorded_on_the_structured_path(raw_hex: str) -> None:
    """``str z0, [x0, #1, mul vl]`` keeps the displacement in its units."""
    ins = _decode(raw_hex, "structured")
    assert ins.parsed is True, ins.not_parsed_detail
    (acc,) = ins.memory
    assert acc.displacement == 0
    assert acc.displacement_in_vl_units is True
    assert acc.vl_scaled is True
    assert acc.width is None


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_multiply_alias_with_a_zero_destination_hides_only_the_accumulator(source: str) -> None:
    """umnegl xzr, wzr, w5 is umsubl xzr, wzr, w5, xzr: the printed zero sources are read."""
    (ins,) = decode_function_bytes(
        bytes.fromhex("ffffa59b"),
        address=0x1000,
        arch_target="aarch64-linux-gnu",
        source=source,
    )
    assert ins.parsed
    assert sorted(r.name for r in ins.regs_read) == ["w5", "wzr"]


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
@pytest.mark.parametrize(
    ("assembly", "value"),
    [
        ("movi d0, #0x00ff000000ff00", 0x00FF000000FF00),
        ("movi v0.2d, #0xff00ff00ff00ff00", 0xFF00FF00FF00FF00),
        ("movi v0.4s, #1, lsl #8", 1),
    ],
)
def test_movi_records_the_printed_constant(source: str, assembly: str, value: int) -> None:
    """The 64-bit forms print the expanded constant; the others print imm8 and a shift."""
    from nyxstone import Nyxstone

    raw = bytes(Nyxstone("aarch64-linux-gnu").assemble(assembly, 0))
    (ins,) = decode_function_bytes(
        raw, address=0x1000, arch_target="aarch64-linux-gnu", source=source
    )
    assert [imm.value for imm in ins.immediates] == [value]


# Store-exclusives whose status register is a transferred register or the
# base register (``stxr w0, x0, [x1]``, ``stxp w1, x2, x1, [x3]``): the
# manual makes them CONSTRAINED UNPREDICTABLE. The structured builder takes
# the fork's ``unpredictable`` marker; the text builder, which has no marker,
# applies the same rule itself. A status register that only matches the stack pointer's number
# does not count.
_UNPREDICTABLE_STORE_EXCLUSIVE = (
    "207c00c8",  # stxr w0, x0, [x1]
    "217c01c8",  # stxr w1, x1, [x1]
    "837c0308",  # stxrb w3, w3, [x4]
    "620421c8",  # stxp w1, x2, x1, [x3]
    "220c21c8",  # stxp w1, x2, x3, [x1]
)


@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize("raw_hex", _UNPREDICTABLE_STORE_EXCLUSIVE)
def test_store_exclusive_overlap_is_not_parsed(raw_hex: str, source: str) -> None:
    ins = _decode(raw_hex, source)
    assert ins.parsed is False
    assert "UNPREDICTABLE" in (ins.not_parsed_detail or "")


def test_every_row_is_also_compared_by_register_name_width_and_implicitness() -> None:
    covered = set(_SPELLED)
    missing = [row.label for row in ROWS if row.raw_hex not in covered]
    assert not missing, missing


@pytest.mark.parametrize("source", ("text", "structured"))
def test_sme_za_store_is_a_vector_length_scaled_write(source: str) -> None:
    """``str za[w12, 0], [x16]`` writes SVL bytes through x16 on both paths."""
    ins = _decode("006220e1", source)
    assert ins.parsed
    (mem,) = ins.memory
    assert mem.direction == MemoryDirection.WRITE
    assert mem.base is not None and mem.base.family == "x16"
    assert mem.vl_scaled
    assert mem.width is None
    assert "za" in {reg.family for reg in ins.regs_read}


@pytest.mark.parametrize("source", ("text", "structured"))
def test_branch_below_zero_wraps_the_target_in_64_bits(source: str) -> None:
    """14d14716 at 0x10000 branches by -115391408, below address zero."""
    (ins,) = decode_function_bytes(
        bytes.fromhex("14d14716"),
        address=0x10000,
        arch_target="aarch64-linux-gnu",
        source=source,
    )
    assert ins.parsed
    assert ins.immediates[0].value == -115391408
    assert ins.immediates[0].resolved_address == (0x10000 - 115391408) % (1 << 64)
    assert ins.target == (0x10000 - 115391408) % (1 << 64)


@pytest.mark.parametrize("source", ("text", "structured"))
def test_literal_load_below_zero_wraps_the_address_in_64_bits(source: str) -> None:
    """55198b9c at 0x10000 loads from -957656 relative to the pc."""
    (ins,) = decode_function_bytes(
        bytes.fromhex("55198b9c"),
        address=0x10000,
        arch_target="aarch64-linux-gnu",
        source=source,
    )
    assert ins.parsed
    assert ins.memory[0].pc_relative_address == (0x10000 - 957656) % (1 << 64)


# A load or store with base update whose transferred register is the base is
# CONSTRAINED UNPREDICTABLE (the manual's ``wback && n == t``). LLVM does not
# decode the load and pair forms at all, so only the stores reach the builders.
_WRITEBACK_OVERLAP = (
    "394f1db8",  # str w25, [x25, #-44]!
    "9c271d38",  # strb w28, [x28], #-46
)


@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize("raw_hex", _WRITEBACK_OVERLAP)
def test_writeback_onto_a_transferred_register_is_refused(raw_hex: str, source: str) -> None:
    ins = _decode(raw_hex, source)
    assert ins.parsed is False
    assert ins.not_parsed_detail == "the encoding is UNPREDICTABLE"


@pytest.mark.parametrize("source", ("text", "structured"))
def test_writeback_on_the_stack_pointer_is_not_an_overlap(source: str) -> None:
    """``str x0, [sp, #-16]!`` has the base register 31, which is not xzr's alias of x0."""
    ins = _decode("e00f1ff8", source)
    assert ins.parsed is True
