"""Hand-checked rows for the MIPS operand model, run through both builders.

Each row is a reproducer from the reviews or a form a fix touches, with its
fields checked against the MIPS32/MIPS64 manuals (see
``test_memsafe_isa_expected``).
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa import decode_function_bytes
from blint.lib.memsafe.isa.model import InstructionKind
from tests.test_memsafe_isa_rmp import MIPS32EL, MIPS64EL, Mem, Row
from tests.test_memsafe_isa_rmp import P as PREFETCH
from tests.test_memsafe_isa_rmp import R as READ
from tests.test_memsafe_isa_rmp import W as WRITE

K = InstructionKind

ROWS: tuple[Row, ...] = (
    # JALR (MIPS32 manual): rd receives the return address, and rd = $zero
    # writes nothing, so ``jr $25`` is a jump, ``jr $ra`` a return and
    # ``jalr $4, $25`` writes only $4.
    Row("mips_jalr_zero_t9_is_jr", MIPS32EL, 0x1000, "09002003", "jr $25", K.INDIRECT_JUMP, reads=("$25",), delay=True),
    Row("mips_jalr_zero_ra_is_jr_ra", MIPS32EL, 0x1000, "0900e003", "jr $ra", K.RETURN, reads=("$ra",), delay=True),
    Row("mips_jalr_rd_a0", MIPS32EL, 0x1000, "09202003", "jalr $4, $25", K.INDIRECT_CALL, reads=("$25",), writes=("$4",), delay=True),
    Row("mips_jalr_hb_rd_zero", MIPS32EL, 0x1000, "09042003", "jalr.hb $zero, $25", K.INDIRECT_JUMP, reads=("$25",), delay=True),
    Row("mips_jalr_ra_alias", MIPS32EL, 0x1000, "09f82003", "jalr $25", K.INDIRECT_CALL, reads=("$25",), writes=("$ra",), delay=True),
    Row("mips_jr_ra", MIPS32EL, 0x1000, "0800e003", "jr $ra", K.RETURN, reads=("$ra",), delay=True),
    # The condition code of the two operand compare and the one operand
    # branch is $fcc0 (implicit); a printed $fccN is explicit.
    Row("mips_c_eq_s_fcc0", MIPS32EL, 0x1000, "32000146", "c.eq.s $f0, $f1", reads=("$f0", "$f1"), writes=("$fcc0", "$fcsr")),
    Row("mips_c_eq_s_fcc7", MIPS64EL, 0x1000, "32070246", "c.eq.s $fcc7, $f0, $f2", reads=("$f0", "$f2"), writes=("$fcc7", "$fcsr")),
    Row("mips_bc1t_fcc0", MIPS32EL, 0x1000, "02000145", "bc1t 12", K.COND_BRANCH, reads=("$fcc0",), imms=(12,), target=0x100C, delay=True),
    Row("mips_bc1f_fcc1", MIPS64EL, 0x1000, "04000445", "bc1f $fcc1, 20", K.COND_BRANCH, reads=("$fcc1",), imms=(20,), target=0x1014, delay=True),
    # Break and syscall codes: the code fields without trailing zeros.
    Row("mips_break_plain", MIPS64EL, 0x1000, "0d000000", "break", K.TRAP, imms=()),
    Row("mips_break_7", MIPS64EL, 0x1000, "0d000700", "break 7", K.TRAP, imms=(7,)),
    Row("mips_break_0_5", MIPS64EL, 0x1000, "4d010000", "break 0, 5", K.TRAP, imms=(0, 5)),
    Row("mips_break_801_856", MIPS64EL, 0x1000, "0dd62103", "break 801, 856", K.TRAP, imms=(801, 856)),
    Row("mips_syscall_5", MIPS32EL, 0x1000, "4c010000", "syscall 5", imms=(5,)),
    # tltiu is a conditional trap.
    Row("mips_tltiu_5", MIPS64EL, 0x1000, "05008b04", "tltiu $4, 5", K.TRAP, reads=("$4",), imms=(5,), conditional=True),
    # PREF: the access is a prefetch of base + offset, the hint is the immediate.
    Row(
        "mips_pref_hint_4",
        MIPS32EL,
        0x1000,
        "1000a4cc",
        "pref 4, 16($5)",
        reads=("$5",),
        mem=(Mem("$5", 16, None, PREFETCH),),
        imms=(4,),
    ),
    # INS reads the destination it modifies; EXT does not.
    Row("mips_ins", MIPS32EL, 0x1000, "0459627c", "ins $2, $3, 4, 8", reads=("$2", "$3"), writes=("$2",), imms=(4, 8)),
    Row("mips_ext", MIPS32EL, 0x1000, "0039627c", "ext $2, $3, 4, 8", reads=("$3",), writes=("$2",), imms=(4, 8)),
    Row("mips_dins_4_8", MIPS64EL, 0x1000, "0759627c", "dins $2, $3, 4, 8", reads=("$2", "$3"), writes=("$2",), imms=(4, 8)),
    # MUL leaves HI and LO UNPREDICTABLE (MIPS32 manual), so it writes them.
    Row("mips_mul_writes_hi_lo", MIPS32EL, 0x1000, "0220a670", "mul $4, $5, $6", reads=("$5", "$6"), writes=("$4", "hi", "lo")),
    # DSLL32 shifts by 32 + sa; the model records the encoded 5-bit field.
    Row("mips_dsll32_encoded_field", MIPS64EL, 0x1000, "fc200500", "dsll32 $4, $5, 3", reads=("$5",), writes=("$4",), imms=(3,)),
    # FP arithmetic that rounds reads the FCSR (rounding mode and exception
    # enables); the FCSR is FCR31, not $31 ($ra). Arithmetic, conversions,
    # truncations and compares also write it (cause and flag bits); the
    # operations that never raise (abs, mov, neg) touch it not at all, and
    # trunc fixes its rounding mode, so it reads no mode.
    Row("mips_mul_s_reads_fcsr", MIPS64EL, 0x1000, "02080246", "mul.s $f0, $f1, $f2", reads=("$f1", "$f2", "$fcsr"), writes=("$f0", "$fcsr")),
    Row("mips_add_d_reads_fcsr", MIPS64EL, 0x1000, "00102446", "add.d $f0, $f2, $f4", reads=("$f2", "$f4", "$fcsr"), writes=("$f0", "$fcsr")),
    Row("mips_sqrt_s_reads_fcsr", MIPS64EL, 0x1000, "04100046", "sqrt.s $f0, $f2", reads=("$f2", "$fcsr"), writes=("$f0", "$fcsr")),
    Row("mips_cvt_s_d_reads_fcsr", MIPS64EL, 0x1000, "20102046", "cvt.s.d $f0, $f2", reads=("$f2", "$fcsr"), writes=("$f0", "$fcsr")),
    Row("mips_madd_s_reads_fcsr", MIPS64EL, 0x1000, "2020464c", "madd.s $f0, $f2, $f4, $f6", reads=("$f2", "$f4", "$f6", "$fcsr"), writes=("$f0", "$fcsr")),
    Row("mips_abs_s_no_fcsr", MIPS64EL, 0x1000, "05100046", "abs.s $f0, $f2", reads=("$f2",), writes=("$f0",)),
    Row("mips_trunc_w_s_no_fcsr", MIPS64EL, 0x1000, "0d100046", "trunc.w.s $f0, $f2", reads=("$f2",), writes=("$f0", "$fcsr")),
    # LDXC1/SDXC1 (MIPS64 r2): the access is base + index, 8 bytes.
    Row(
        "mips_ldxc1",
        MIPS64EL,
        0x1000,
        "0100c54c",
        "ldxc1 $f0, $5($6)",
        reads=("$6", "$5"),
        writes=("$f0",),
        mem=(Mem("$6", 0, 8, READ, index="$5"),),
    ),
    Row(
        "mips_sdxc1",
        MIPS64EL,
        0x1000,
        "0900c54c",
        "sdxc1 $f0, $5($6)",
        reads=("$6", "$5", "$f0"),
        mem=(Mem("$6", 0, 8, WRITE, index="$5"),),
    ),
)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
def test_unpredictable_bit_field_is_not_parsed(source: str) -> None:
    """``ins $1, $ra, 13, 60`` has msb < lsb (UNPREDICTABLE): neither builder parses it."""
    ins = decode_function_bytes(
        bytes.fromhex("4443e17f"), address=0x1000, arch_target=MIPS64EL, source=source
    )[0]
    assert ins.parsed is False
    assert "bit-field" in (ins.not_parsed_detail or "")


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
@pytest.mark.parametrize("cpu", ("", "mips32r2", "mips64r2"))
def test_pc_relative_branch_writes_no_register_whatever_the_cpu(source: str, cpu: str) -> None:
    """``beqz $4, 16`` writes nothing: no assembler temporary ($1), on any ELF-derived cpu."""
    ins = decode_function_bytes(
        bytes.fromhex("03008010"),
        address=0x1000,
        arch_target=MIPS64EL,
        cpu=cpu,
        source=source,
    )[0]
    assert (ins.mnemonic, ins.operand_text) == ("beqz", "$4, 16")
    assert ins.kind == K.COND_BRANCH
    assert [reg.name for reg in ins.regs_read] == ["$4"]
    assert ins.regs_written == ()
    assert ins.target == 0x1010
    assert ins.extras.has_delay_slot is True


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
def test_branch_likely_on_the_zero_register_is_an_unconditional_jump(source: str) -> None:
    """``beql $zero, $zero`` always branches, and still prints as ``beqzl $zero``."""
    ins = decode_function_bytes(
        bytes.fromhex("6b2e0050"), address=0x1000, arch_target=MIPS64EL, source=source
    )[0]
    assert (ins.mnemonic, ins.operand_text) == ("beqzl", "$zero, 47536")
    assert ins.kind == K.JUMP


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
def test_branch_below_zero_wraps_at_the_register_width(source: str) -> None:
    """``b`` at 0x10000 with offset -131068 reaches 0xffff0004 on MIPS32, an offset kept signed."""
    ins = decode_function_bytes(
        bytes.fromhex("00800010"), address=0x10000, arch_target=MIPS32EL, source=source
    )[0]
    assert ins.parsed is True
    assert ins.target == 0xFFFF0004
    assert [im.value for im in ins.immediates] == [-131068]
    wide = decode_function_bytes(
        bytes.fromhex("00800010"), address=0x10000, arch_target=MIPS64EL, source=source
    )[0]
    assert wide.target == 0xFFFFFFFFFFFF0004


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ("text", "structured"))
def test_jump_in_the_last_slot_of_a_region_uses_the_delay_slot_region(source: str) -> None:
    """``j`` at 0x0ffffffc runs its delay slot at 0x10000000, so it jumps into that region."""
    raw = bytes.fromhex("00010008")
    last = decode_function_bytes(raw, address=0x0FFFFFFC, arch_target=MIPS32EL, source=source)[0]
    assert last.parsed is True
    assert last.target == 0x10000400
    inside = decode_function_bytes(raw, address=0x1000, arch_target=MIPS32EL, source=source)[0]
    assert inside.parsed is True
    assert inside.target == 0x400
