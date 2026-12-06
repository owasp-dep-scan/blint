"""Hand-checked rows for the PowerPC operand model, run through both builders.

Each row is a reproducer from the reviews or a form a fix touches, with its
fields checked against the Power ISA 3.0B (see ``test_memsafe_isa_expected``).
The address is 0x10000 throughout, so a relative target is 0x10000 plus the
printed offset.
"""

from __future__ import annotations

import pytest

from blint.lib.memsafe.isa.model import Instruction, WritebackMode
from tests.test_memsafe_isa_rmp import PPC, K, Mem, R, Row, W, _assert_row

PRE = WritebackMode.PRE

A = 0x10000

# fmt: off
ROWS: tuple[Row, ...] = (
    # Fixed-point compares write the CR field they name (CR0 when the field
    # is left out) and read XER[SO] (3.3.10).
    Row("ppc_cmpw_two_operands_write_cr0", PPC, A, "0020037c", "cmpw 3, 4",
        reads=("r3", "r4", "xer"), writes=("cr0",), imms=()),
    Row("ppc_cmpwi_crf2", PPC, A, "0500032d", "cmpwi 2, 3, 5",
        reads=("r3", "xer"), writes=("cr2",), imms=(5,)),
    # Record forms write CR0 (fixed-point, 1.3.2), CR1 (floating-point) or
    # CR6 (vector compares).
    Row("ppc_rlwinm_record_writes_cr0", PPC, A, "3b108354", "rlwinm. 3, 4, 2, 0, 29",
        reads=("r4", "xer"), writes=("r3", "cr0"), imms=(2, 0, 29)),
    Row("ppc_sub_record_swaps_operands", PPC, A, "5128647c", "sub. 3, 5, 4",
        reads=("r4", "r5", "xer"), writes=("r3", "cr0")),
    Row("ppc_fmr_record_writes_cr1", PPC, A, "911020fc", "fmr. 1, 2",
        reads=("f2",), writes=("f1", "cr1")),
    Row("ppc_vcmpgtub_record_writes_cr6", PPC, A, "061e2210", "vcmpgtub. 1, 2, 3",
        reads=("v2", "v3"), writes=("v1", "cr6")),
    Row("ppc_xvcmpeqdp_record_writes_cr6", PPC, A, "181f22f0", "xvcmpeqdp. 1, 2, 3",
        reads=("vs2", "vs3"), writes=("vs1", "cr6")),
    # isel reads the CR bit it tests: bit 14 is CR3[EQ]; iseleq tests CR0[EQ].
    Row("ppc_isel_bit14_reads_cr3", PPC, A, "9e2b647c", "isel 3, 4, 5, 14",
        reads=("r4", "r5", "cr3"), writes=("r3",)),
    Row("ppc_iseleq_reads_cr0", PPC, A, "9e28647c", "iseleq 3, 4, 5",
        reads=("r4", "r5", "cr0"), writes=("r3",)),
    # CR moves and logicals name their fields.
    # crset is creqv with the bit as every operand, so it reads the bit it sets.
    Row("ppc_crset_reads_and_writes_the_bit", PPC, A, "422aa54c", "crset 5",
        reads=("cr1",), writes=("cr1",)),
    Row("ppc_crmove", PPC, A, "8213224c", "crmove 1, 2",
        reads=("cr0",), writes=("cr0",)),
    Row("ppc_mcrf", PPC, A, "00000c4d", "mcrf 2, 3",
        reads=("cr3",), writes=("cr2",)),
    Row("ppc_mtcrf_all_fields_is_mtcr", PPC, A, "20f16f7c", "mtcr 3",
        reads=("r3",), writes=("cr",), imms=(255,)),
    # mfocrf and mtocrf move one CR field; the FXM mask has one bit set,
    # 128 for CR0 and 1 for CR7.
    Row("ppc_mfocrf_cr0", PPC, A, "2600787c", "mfocrf 3, 128",
        reads=("cr0",), writes=("r3",), imms=(128,)),
    Row("ppc_mfocrf_cr7", PPC, A, "2610707c", "mfocrf 3, 1",
        reads=("cr7",), writes=("r3",), imms=(1,)),
    Row("ppc_mtocrf_cr0", PPC, A, "2001787c", "mtocrf 128, 3",
        reads=("r3",), writes=("cr0",), imms=(128,)),
    # Conditional branches: BO 12 tests the CR bit, BO 4 tests its negation,
    # BO 19 decrements CTR and ignores the CR bit, bdnz and bdz decrement CTR.
    Row("ppc_bt_cr0_eq", PPC, A, "08008241", "bt 2, .+8", K.COND_BRANCH,
        reads=("cr0",), imms=(8,), target=A + 8),
    Row("ppc_bf_cr7_eq", PPC, A, "08009e40", "bf 30, .+8", K.COND_BRANCH,
        reads=("cr7",), imms=(8,), target=A + 8),
    Row("ppc_bcl_19_decrements_ctr", PPC, A, "09006c42", "bcl 19, 12, .+8", K.CALL,
        reads=("ctr",), writes=("ctr", "lr"), imms=(19, 12, 8), target=A + 8,
        conditional=True),
    Row("ppc_bdnz_backwards", PPC, A, "f8ff0042", "bdnz .-8", K.COND_BRANCH,
        reads=("ctr",), writes=("ctr",), imms=(-8,), target=A - 8),
    Row("ppc_bdz", PPC, A, "08004042", "bdz .+8", K.COND_BRANCH,
        reads=("ctr",), writes=("ctr",), imms=(8,), target=A + 8),
    # Absolute branches go to the printed address.
    Row("ppc_ba_absolute", PPC, A, "02010048", "ba 0x100", K.JUMP,
        imms=(0x100,), target=0x100),
    Row("ppc_bla_absolute", PPC, A, "03010048", "bla 0x100", K.CALL,
        writes=("lr",), imms=(0x100,), target=0x100),
    Row("ppc_bta_absolute", PPC, A, "02018241", "bta 2, 0x100", K.COND_BRANCH,
        reads=("cr0",), imms=(0x100,), target=0x100),
    # The trap option: tweq is tw 4, and the immediate form adds the si field.
    Row("ppc_tweq_carries_to", PPC, A, "0820837c", "tweq 3, 4", K.TRAP,
        reads=("r3", "r4"), imms=(4,), conditional=True),
    Row("ppc_twnei_carries_to", PPC, A, "0500030f", "twnei 3, 5", K.TRAP,
        reads=("r3",), imms=(24, 5), conditional=True),
    Row("ppc_tdlgt_carries_to", PPC, A, "8820237c", "tdlgt 3, 4", K.TRAP,
        reads=("r3", "r4"), imms=(1,), conditional=True),
    # The rotate and shift mnemonics record the fields the rotate encodes:
    # sldi n is rldicr n, 63-n and srwi n is rlwinm 32-n, n, 31.
    Row("ppc_sldi_fields", PPC, A, "46b28378", "sldi 3, 4, 54",
        reads=("r4",), writes=("r3",), imms=(54, 9)),
    Row("ppc_srwi_fields", PPC, A, "7ed98354", "srwi 3, 4, 5",
        reads=("r4",), writes=("r3",), imms=(27, 5, 31)),
    Row("ppc_slwi_fields", PPC, A, "34288354", "slwi 3, 4, 5",
        reads=("r4",), writes=("r3",), imms=(5, 0, 26)),
    Row("ppc_clrldi_fields", PPC, A, "40018378", "clrldi 3, 4, 5",
        reads=("r4",), writes=("r3",), imms=(0, 5)),
    Row("ppc_rotldi_fields", PPC, A, "00288378", "rotldi 3, 4, 5",
        reads=("r4",), writes=("r3",), imms=(5, 0)),
    Row("ppc_rotlwi_fields", PPC, A, "3e288354", "rotlwi 3, 4, 5",
        reads=("r4",), writes=("r3",), imms=(5, 0, 31)),
    # The spellings that print none of their fields: rotld is rldcl with MB = 0
    # (rotlw: rlwnm with MB = 0, ME = 31), xxmrgld is xxpermdi with DM = 3.
    Row("ppc_rotld_hidden_mb", PPC, A, "10288378", "rotld 3, 4, 5",
        reads=("r4", "r5"), writes=("r3",), imms=(0,)),
    Row("ppc_rotlw_hidden_mb_me", PPC, A, "3e28835c", "rotlw 3, 4, 5",
        reads=("r4", "r5"), writes=("r3",), imms=(0, 31)),
    Row("ppc_xxmrgld_hidden_dm", PPC, A, "502b64f0", "xxmrgld 3, 4, 5",
        reads=("vs4", "vs5"), writes=("vs3",), imms=(3,)),
    Row("ppc_xxswapd_hidden_dm", PPC, A, "502264f0", "xxswapd 3, 4",
        reads=("vs4",), writes=("vs3",), imms=(2,)),
    # addis stores si << 16.
    Row("ppc_addis_shifts_the_immediate", PPC, A, "3412643c", "addis 3, 4, 4660",
        reads=("r4",), writes=("r3",), imms=(4660 << 16,)),
    # Base register 0 is the constant 0, not r0, and counts as no base.
    Row("ppc_ld_ra0_reads_nothing", PPC, A, "080060e8", "ld 3, 8(0)",
        writes=("r3",), mem=(Mem(None, 8, 8, R),)),
    Row("ppc_lwz_ra0_negative_displacement", PPC, A, "f8ff6080", "lwz 3, -8(0)",
        writes=("r3",), mem=(Mem(None, -8, 4, R),)),
    # addi with RA = 0 prints as li and reads no register.
    Row("ppc_li_is_addi_with_ra0", PPC, A, "05006038", "li 3, 5",
        writes=("r3",), imms=(5,)),
    # The printed 0 of a branch is CR bit 0 (CR0LT), not the constant 0 of
    # RA = 0: the branch reads CR field 0 and no memory or base is involved.
    Row("ppc_bf_cr0_lt_is_a_cr_bit", PPC, A, "08008040", "bf 0, .+8", K.COND_BRANCH,
        reads=("cr0",), imms=(8,), target=A + 8),
    # xxlor 33 is VSX register 33, which LLVM names with the Altivec alias
    # v1; the model spells it vs33 where vcmpgtub 1, 2, 3 names the Altivec v1.
    Row("ppc_xxlor_vs33_is_not_altivec_v1", PPC, A, "971c22f0", "xxlor 33, 34, 35",
        reads=("vs34", "vs35"), writes=("vs33",)),
    Row("ppc_xxlor_vs1_is_not_altivec_v1", PPC, A, "901c22f0", "xxlor 1, 2, 3",
        reads=("vs2", "vs3"), writes=("vs1",)),
    # lmw names the first register; r29 to r31 follow.
    Row("ppc_lmw_28", PPC, A, "080084bb", "lmw 28, 8(4)",
        reads=("r4",), writes=("r28", "r29", "r30", "r31"), mem=(Mem("r4", 8, 16, R),)),
    # Update forms write the base back.
    Row("ppc_lwzu", PPC, A, "08006484", "lwzu 3, 8(4)",
        reads=("r4",), writes=("r3", "r4"), mem=(Mem("r4", 8, 4, R, writeback=PRE, writeback_offset=8),)),
    Row("ppc_lwzux", PPC, A, "6e28647c", "lwzux 3, 4, 5",
        reads=("r4", "r5"), writes=("r3", "r4"), mem=(Mem("r4", 0, 4, R, index="r5", writeback=PRE),)),
    Row("ppc_lhax_sign_extends", PPC, A, "ae2a647c", "lhax 3, 4, 5",
        reads=("r4", "r5"), writes=("r3",), mem=(Mem("r4", 0, 2, R, index="r5", signed=True),)),
    Row("ppc_stdux", PPC, A, "6a29647c", "stdux 3, 4, 5",
        reads=("r3", "r4", "r5"), writes=("r4",), mem=(Mem("r4", 0, 8, W, index="r5", writeback=PRE),)),
    # A store-conditional is a store and sets CR0 from the outcome and XER[SO]
    # (3.3.4.1); the fork reports the access as a write.
    Row("ppc_stwcx_is_a_store", PPC, A, "2d29647c", "stwcx. 3, 4, 5",
        reads=("r3", "r4", "r5", "xer"), writes=("cr0",),
        mem=(Mem("r4", 0, 4, W, index="r5"),)),
    # lxsiwzx and lxsiwax load one word (zero- or sign-extended) and stxsiwx
    # stores one.
    Row("ppc_lxsiwzx_loads_a_word", PPC, A, "1828647c", "lxsiwzx 3, 4, 5",
        reads=("r4", "r5"), writes=("vs3",), mem=(Mem("r4", 0, 4, R, index="r5"),)),
    Row("ppc_lxsiwax_sign_extends", PPC, A, "9828647c", "lxsiwax 3, 4, 5",
        reads=("r4", "r5"), writes=("vs3",),
        mem=(Mem("r4", 0, 4, R, index="r5", signed=True),)),
    Row("ppc_stxsiwx_stores_a_word", PPC, A, "1829647c", "stxsiwx 3, 4, 5",
        reads=("r4", "r5", "vs3"), mem=(Mem("r4", 0, 4, W, index="r5"),)),
    # The fields the printer leaves out are the encoded ones: sync and lwsync
    # carry L (0 and 1), mfxer and mtxer the SPR field as the fork gives it
    # (1), and sync 3 prints its L. mflr and mtctr carry nothing in the fork.
    Row("ppc_sync_hidden_l", PPC, A, "ac04007c", "sync", imms=(0,)),
    Row("ppc_lwsync_hidden_l", PPC, A, "ac04207c", "lwsync", imms=(1,)),
    Row("ppc_sync_3_prints_l", PPC, A, "ac04607c", "sync 3", imms=(3,)),
    Row("ppc_mfxer_hidden_spr", PPC, A, "a602617c", "mfxer 3",
        reads=("xer",), writes=("r3",), imms=(1,)),
    Row("ppc_mtxer_hidden_spr", PPC, A, "a603617c", "mtxer 3",
        reads=("r3",), writes=("xer",), imms=(1,)),
    Row("ppc_mflr_has_no_immediate", PPC, A, "a602687c", "mflr 3",
        reads=("lr",), writes=("r3",), imms=()),
    Row("ppc_mtctr_has_no_immediate", PPC, A, "a603697c", "mtctr 3",
        reads=("r3",), writes=("ctr",), imms=()),
    # A branch below address 0 wraps at 64 bits: the immediate is the signed
    # offset and the target the masked sum.
    Row("ppc_b_below_zero", PPC, A, "3c8f3c4a", "b .-29585604", K.JUMP,
        imms=(-29585604,), target=(A - 29585604) & 0xFFFFFFFFFFFFFFFF),
)
# fmt: on

# The registers the instruction does not name in its operands.
IMPLICIT_REGISTERS: dict[str, tuple[str, ...]] = {
    "ppc_cmpw_two_operands_write_cr0": ("xer",),
    "ppc_cmpwi_crf2": ("xer",),
    "ppc_rlwinm_record_writes_cr0": ("xer", "cr0"),
    "ppc_sub_record_swaps_operands": ("xer", "cr0"),
    "ppc_fmr_record_writes_cr1": ("cr1",),
    "ppc_vcmpgtub_record_writes_cr6": ("cr6",),
    "ppc_xvcmpeqdp_record_writes_cr6": ("cr6",),
    "ppc_mtcrf_all_fields_is_mtcr": ("cr",),
    "ppc_bcl_19_decrements_ctr": ("ctr", "lr"),
    "ppc_bdnz_backwards": ("ctr",),
    "ppc_bdz": ("ctr",),
    "ppc_bla_absolute": ("lr",),
    "ppc_lmw_28": ("r29", "r30", "r31"),
    "ppc_stwcx_is_a_store": ("xer", "cr0"),
    "ppc_mfxer_hidden_spr": ("xer",),
    "ppc_mtxer_hidden_spr": ("xer",),
    "ppc_mflr_has_no_immediate": ("lr",),
    "ppc_mtctr_has_no_immediate": ("ctr",),
}

# The forms the structured builder refuses because the fork reports them
# wrongly: none now.
REFUSALS: dict[str, tuple[str, str]] = {}


def _width(name: str) -> int:
    """The register width of a model name (CR fields have none)."""
    if name.startswith("cr"):
        return 0
    if name[:2] == "vs" or (name[0] == "v" and name[1:].isdigit()):
        return 128
    return 64


def check_ppc_row(row: Row, ins: Instruction) -> None:
    """The shared row check plus the width and implicit flag of every register."""
    _assert_row(row, ins)
    implicit = set(IMPLICIT_REGISTERS.get(row.label, ()))
    for reg in (*ins.regs_read, *ins.regs_written):
        assert reg.width == _width(reg.name), f"{row.label}: {reg.name} width {reg.width}"
        assert reg.implicit is (reg.name in implicit), f"{row.label}: {reg.name} implicit"


# bcctr with BO bit 2 clear uses CTR as the target and as the counter, which
# the Power ISA makes an invalid form (2.4, Branch Conditional to Count Register).
INVALID_BCCTR = ("2004004d", "bcctr 8, 0")


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_bcctr_with_bo_bit_2_clear_is_not_parsed(source: str) -> None:
    from blint.lib.memsafe.isa import decode_function_bytes

    (ins,) = decode_function_bytes(
        bytes.fromhex(INVALID_BCCTR[0]),
        address=A,
        arch_target="ppc64le-unknown-linux-gnu",
        source=source,
    )
    assert ins.parsed is False
    marker = "UNPREDICTABLE" if source == "structured" else "invalid encoding"
    assert marker in (ins.not_parsed_detail or "")


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r.label)
def test_rows_hold_register_details(row: Row) -> None:
    from blint.lib.memsafe.isa import parse_instruction

    ins = parse_instruction(
        row.text, arch=row.triple, address=row.address, raw_bytes=bytes.fromhex(row.raw_hex)
    )
    check_ppc_row(row, ins)


@pytest.mark.needs_disassembler
@pytest.mark.parametrize("source", ["text", "structured"])
def test_record_form_rotate_alias_records_the_encoded_fields(source: str) -> None:
    """clrldi. 27, 28, 32 is rldicl. 27, 28, 0, 32: both fields are recorded."""
    from nyxstone import Nyxstone

    from blint.lib.memsafe.isa import decode_function_bytes

    raw = bytes(Nyxstone("powerpc64le-linux-gnu").assemble("clrldi. 27, 28, 32", 0))
    (ins,) = decode_function_bytes(
        raw, address=0x1000, arch_target="powerpc64le-linux-gnu", source=source
    )
    assert [imm.value for imm in ins.immediates] == [0, 32]
